"""Setup Wizard & Hot-Reloadable System Settings API routes (`/api/setup/*`, `/api/settings/*`).

Security guarantees:
- All secrets (`gateway_api_secret`, `clash_api.secret`, SSH private key, `UNIFI_API_KEY`) are
  stored exclusively in SECRETS_DIR with 0600 permissions and NEVER returned by GET endpoints.
- All error responses redact secret strings before returning to the client.
"""
from __future__ import annotations

import asyncio
import copy
import json
import os
import re
import subprocess
import tempfile
import time
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any, Literal

import httpx
from fastapi import APIRouter, Body, HTTPException, Query, Request
from pydantic import BaseModel, Field

from ..config import DNSProvider
from ..device_registry import (
    _sanitize_unifi_error,
    delete_unifi_env,
    fetch_unifi_clients,
    parse_unifi_env_full,
    save_unifi_env,
)
from ..gateway_driver import (
    LegacySSHDriver,
    NativeAgentDriver,
    overlay_detect_error,
    refresh_gateway_driver,
    sanitize_secret,
)
from ..kernel_capabilities import (
    KernelCapabilityResolver,
    parse_clash_api_singbox_version,
    parse_singbox_version_output,
)
from ..remote_access import (
    ERROR_CODE_MESSAGES,
    RemoteAccessError,
    validate_overlay_against_remote_access,
)
from ..runtime_settings import (
    DEFAULT_GATEWAY_CTL_SOCKET,
    DelayTestUrlError,
    RuntimeSettingsStore,
    extract_ssh_host_and_port,
    reject_control_chars,
    validate_gateway_driver,
    validate_router_ssh,
    validate_unix_socket_path,
    validate_url_field,
)

router = APIRouter(tags=["settings"])

OVERLAY_PRESETS: dict[str, dict[str, Any]] = {
    "native_gateway": {
        "tproxy_port": 7895,
        "dns_port": 1053,
        "mixed_port": 7890,
        "clash_api_listen": "127.0.0.1:9095",
        "cache_file_path": "/var/lib/policygate-gateway/cache.db",
        "default_mark": 512,
        "native_gateway": True,
    },
    "openwrt_momo": {
        "tproxy_port": 7895,
        "dns_port": 1053,
        "mixed_port": 7890,
        "clash_api_listen": "127.0.0.1:9095",
        "cache_file_path": "/etc/momo/run/cache.db",
    },
    "linux_singbox": {
        "tproxy_port": 7895,
        "dns_port": 1053,
        "mixed_port": 7890,
        "clash_api_listen": "127.0.0.1:9095",
        "cache_file_path": "/var/lib/sing-box/cache.db",
    },
}

DEFAULT_ROUTE_PREPEND_RULES: list[dict[str, Any]] = [
    {"inbound": "dns-in", "action": "hijack-dns"},
    {"protocol": "dns", "action": "hijack-dns"},
    {"action": "sniff", "sniffer": ["http", "tls", "quic"], "timeout": "300ms"},
]

STARTER_CLIENT_OVERLAY: dict[str, Any] = {
    "groups": [],
    "rules_prepend": [],
    "nodes": {"clash": [], "surge": []},
    "surge": {
        "general_extra": {
            "loglevel": "notify",
            "skip-proxy": "127.0.0.1, localhost, 192.168.0.0/16, 10.0.0.0/8",
            "ipv6": "false",
            "dns-server": "223.5.5.5, 119.29.29.29, system",
        },
        "extra_groups": [],
    },
}

_LISTEN_ADDR_RE = re.compile(r"^(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9.:-]+):([0-9]{1,5})$")
_LEGACY_SSH_KEY_NAMES = ("id_ed25519", "id_rsa", "id_ecdsa")


# ---------------- Request Schemas ----------------


class SetupCompleteRequest(BaseModel):
    deployment_mode: Literal["pbr_router", "side_router", "client_only"] | None = None
    gateway_driver: Literal["", "native_agent", "legacy_ssh"] | None = None
    sub_base_url: str | None = None


class ConnAgentItem(BaseModel):
    name: str
    url: str


class RuntimeSettingsUpdateRequest(BaseModel):
    dns_provider: DNSProvider | None = None
    setup_completed: bool | None = None
    deployment_mode: Literal["pbr_router", "side_router", "client_only"] | None = None
    gateway_driver: Literal["", "native_agent", "legacy_ssh"] | None = None
    gateway_ctl_socket: str | None = None
    gateway_ctl_url: str | None = None
    gateway_ctl_token: str | None = None
    clear_gateway_ctl_token: bool = False
    sub_base_url: str | None = None
    gateway_api_url: str | None = None
    momo_api_url: str | None = None
    gateway_api_secret: str | None = None
    clear_gateway_api_secret: bool = False
    router_ssh: str | None = None
    gateway_reload_cmd: str | None = None
    gateway_local_check_url: str | None = None
    sub_fetch_proxy: str | None = None
    conn_agents: list[ConnAgentItem] | None = None
    diag_domestic_domain: str | None = None
    diag_overseas_domain: str | None = None
    diag_dns_server: str | None = None
    diag_pbr_probe_enabled: bool | None = None
    delay_test_url: str | None = None
    target_singbox_version: Literal["auto", "1.12", "1.13", "1.14"] | None = None
    kernel_feature_toggles: dict[str, bool] | None = None


class GatewayTestRequest(BaseModel):
    url: str | None = None
    secret: str | None = None
    use_saved_secret: bool = True
    gateway_driver: Literal["", "native_agent", "legacy_ssh"] | None = None
    gateway_ctl_socket: str | None = None
    gateway_ctl_url: str | None = None
    gateway_ctl_token: str | None = None
    use_saved_ctl_token: bool = True


class GatewayOverlayUpdateRequest(BaseModel):
    preset: Literal["native_gateway", "openwrt_momo", "linux_singbox", "custom"] = "native_gateway"
    tproxy_port: int = Field(default=7895, ge=1, le=65535)
    dns_port: int = Field(default=1053, ge=1, le=65535)
    mixed_port: int = Field(default=7890, ge=1, le=65535)
    mixed_listen: Literal["127.0.0.1", "::1"] | None = None
    clash_api_listen: str = "127.0.0.1:9095"
    cache_file_path: str = "/var/lib/policygate-gateway/cache.db"
    default_mark: int | None = Field(default=None, ge=0, le=2147483647)
    clash_api_secret: str | None = None
    clear_clash_api_secret: bool = False
    sync_gateway_secret: bool = True


class GatewayOverlayDetectRequest(BaseModel):
    router_ssh: str | None = None
    gateway_driver: Literal["", "native_agent", "legacy_ssh"] | None = None
    gateway_ctl_socket: str | None = None
    gateway_ctl_url: str | None = None
    gateway_ctl_token: str | None = None
    use_saved_ctl_token: bool = True


class SSHGenerateRequest(BaseModel):
    rotate: bool = False


class SSHTestRequest(BaseModel):
    router_ssh: str | None = None
    scan_host_key: bool = True


class UniFiConfigUpdateRequest(BaseModel):
    url: str = Field(..., min_length=1)
    api_key: str | None = None
    clear_api_key: bool = False
    site: str = "default"
    verify_ssl: bool = False


class UniFiConfigTestRequest(BaseModel):
    url: str | None = None
    api_key: str | None = None
    use_saved_key: bool = True
    site: str | None = None
    verify_ssl: bool | None = None


# ---------------- Helpers ----------------


def _get_rt(request: Request) -> RuntimeSettingsStore:
    rt = getattr(request.app.state, "runtime_settings", None)
    if isinstance(rt, RuntimeSettingsStore):
        return rt
    return RuntimeSettingsStore(request.app.state.settings, store=request.app.state.store)


def _atomic_write_file(path: Path, text: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp-{uuid.uuid4().hex[:8]}")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _atomic_write_json(path: Path, data: Any, mode: int = 0o600) -> None:
    _atomic_write_file(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n", mode=mode)


def _unsafe_mixed(inbound: dict[str, Any]) -> bool:
    if str(inbound.get("type")).strip().lower() != "mixed":
        return False
    if inbound.get("listen") in ("127.0.0.1", "::1", "localhost"):
        return False
    users = inbound.get("users")
    return not isinstance(users, list) or not users or not all(
        isinstance(user, dict)
        and all(isinstance(user.get(k), str) and user[k].strip() for k in ("username", "password"))
        for user in users
    )


def _inspect_overlay(store: Any, rt: RuntimeSettingsStore | None = None) -> dict[str, Any]:
    raw_overlay = store.load_singbox_overlay() or {}
    has_content = isinstance(raw_overlay, dict) and bool(raw_overlay)
    inbounds = raw_overlay.get("inbounds") if isinstance(raw_overlay.get("inbounds"), list) else []

    default_preset_key = (
        "native_gateway"
        if (rt is not None and rt.effective_gateway_driver() == "native_agent")
        else "native_gateway"
    )
    default_preset = OVERLAY_PRESETS[default_preset_key]
    tproxy_port = default_preset["tproxy_port"]
    dns_port = default_preset["dns_port"]
    mixed_port = None

    for ib in inbounds:
        if not isinstance(ib, dict):
            continue
        itag = ib.get("tag")
        lport = ib.get("listen_port")
        if not isinstance(lport, int):
            continue
        if itag == "tproxy-in":
            tproxy_port = lport
        elif itag == "dns-in":
            dns_port = lport
        elif itag == "mixed-in":
            mixed_port = lport

    if mixed_port is None:
        mixed_port = default_preset["mixed_port"]

    exp = raw_overlay.get("experimental") if isinstance(raw_overlay.get("experimental"), dict) else {}
    capi = exp.get("clash_api") if isinstance(exp.get("clash_api"), dict) else {}
    cfile = exp.get("cache_file") if isinstance(exp.get("cache_file"), dict) else {}

    clash_api_listen = str(capi.get("external_controller") or default_preset["clash_api_listen"]).strip()
    clash_api_secret_set = bool(str(capi.get("secret") or "").strip())
    cache_file_path = str(cfile.get("path") or default_preset["cache_file_path"]).strip()

    raw_route = raw_overlay.get("route") if isinstance(raw_overlay.get("route"), dict) else {}
    raw_mark = raw_overlay.get("default_mark")
    if raw_mark is None:
        raw_mark = raw_route.get("default_mark")
    default_mark = int(raw_mark) if isinstance(raw_mark, int) and not isinstance(raw_mark, bool) else (
        512 if (not has_content or raw_overlay.get("native_gateway") is True) else None
    )

    preset = "custom"
    for p_name, p_vals in OVERLAY_PRESETS.items():
        if (
            tproxy_port == p_vals["tproxy_port"]
            and dns_port == p_vals["dns_port"]
            and mixed_port == p_vals["mixed_port"]
            and clash_api_listen in (p_vals["clash_api_listen"], "0.0.0.0:9095")
            and cache_file_path == p_vals["cache_file_path"]
        ):
            preset = p_name
            break

    client_overlay = store.load_client_overlay() or {}
    return {
        "exists": has_content,
        "filename": store.singbox_overlay_path.name,
        "preset": preset,
        "tproxy_port": tproxy_port,
        "dns_port": dns_port,
        "mixed_port": mixed_port,
        "mixed_needs_loopback": any(_unsafe_mixed(ib) for ib in inbounds if isinstance(ib, dict)),
        "clash_api_listen": clash_api_listen,
        "clash_api_secret_set": clash_api_secret_set,
        "cache_file_path": cache_file_path,
        "default_mark": default_mark,
        "client_overlay_exists": isinstance(client_overlay, dict) and bool(client_overlay),
    }


def _build_native_probe_driver(
    request: Request,
    rt: RuntimeSettingsStore,
    *,
    ctl_socket: str | None = None,
    ctl_url: str | None = None,
    ctl_token: str | None = None,
    use_saved_ctl_token: bool = True,
) -> NativeAgentDriver:
    """Construct a NativeAgentDriver honoring request-scoped overrides without mutating saved settings."""
    if ctl_socket is not None:
        eff_socket = validate_unix_socket_path(ctl_socket)
    else:
        eff_socket = rt.gateway_ctl_socket()

    if ctl_url is not None:
        eff_url = validate_url_field(ctl_url, "原生网关控制口地址 (GATEWAY_CTL_URL)", allow_empty=True)
    else:
        eff_url = rt.gateway_ctl_url()

    if ctl_socket is None and ctl_url:
        eff_socket = ""
    if not eff_socket and not eff_url:
        raise ValueError("跨机 HTTP 模式需要控制口地址")
    same_target = (eff_socket or eff_url) == (rt.gateway_ctl_socket() or rt.gateway_ctl_url())
    if ctl_token:
        eff_token = reject_control_chars(ctl_token, "原生网关控制口密钥")
    elif not same_target:
        raise ValueError("探测新控制口需显式输入密钥")
    elif use_saved_ctl_token:
        eff_token = rt.effective_gateway_ctl_token() if eff_socket else rt.gateway_ctl_token()
    else:
        eff_token = ""

    return NativeAgentDriver(
        base_url=rt.gateway_api_url(),
        control_socket=eff_socket,
        control_url=eff_url,
        control_token=eff_token,
        control_token_file="",
        store=None,
        runtime_settings=None,
    )


def _validate_listen_addr(value: str) -> str:
    cleaned = reject_control_chars(str(value or ""), "Clash API 监听地址").strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("Clash API 监听地址格式无效（示例：127.0.0.1:9095）")
    m = _LISTEN_ADDR_RE.match(cleaned)
    if not m:
        raise ValueError("Clash API 监听地址格式无效（示例：127.0.0.1:9095）")
    port = int(m.group(1))
    if not (1 <= port <= 65535):
        raise ValueError("Clash API 监听端口必须在 1 到 65535 之间")
    return cleaned


def _validate_cache_path(value: str) -> str:
    cleaned = reject_control_chars(str(value or ""), "缓存文件路径").strip()
    if not cleaned:
        raise ValueError("缓存文件路径不能为空")
    if any(ch.isspace() for ch in cleaned) or not cleaned.startswith("/"):
        raise ValueError("缓存文件路径必须是绝对路径且不能包含空白字符（示例：/etc/momo/run/cache.db）")
    return cleaned


def _ssh_paths(secrets_dir: Path) -> tuple[Path, Path, Path, Path]:
    ssh_dir = secrets_dir / "ssh"
    return ssh_dir, ssh_dir / "id_ed25519", ssh_dir / "id_ed25519.pub", ssh_dir / "known_hosts"


def _has_legacy_ssh_key() -> bool:
    root_ssh = Path("/root/.ssh")
    return any((root_ssh / name).is_file() for name in _LEGACY_SSH_KEY_NAMES)


def _get_ssh_fingerprint(pub_path: Path) -> str:
    if not pub_path.is_file():
        return ""
    try:
        proc = subprocess.run(
            ["ssh-keygen", "-lf", str(pub_path)],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            parts = proc.stdout.strip().split()
            return parts[1] if len(parts) >= 2 else proc.stdout.strip()
    except Exception:
        pass
    return ""


def _build_ssh_status(rt: RuntimeSettingsStore) -> dict[str, Any]:
    _ssh_dir, priv_path, pub_path, kh_path = _ssh_paths(rt.secrets_dir)
    has_managed = priv_path.is_file()
    has_legacy = _has_legacy_ssh_key()
    active_source = "managed" if has_managed else ("legacy" if has_legacy else "none")

    public_key = ""
    if pub_path.is_file():
        try:
            public_key = pub_path.read_text(encoding="utf-8").strip()
        except OSError:
            public_key = ""

    fingerprint = _get_ssh_fingerprint(pub_path) if public_key else ""

    known_hosts_count = 0
    if kh_path.is_file():
        try:
            known_hosts_count = sum(
                1 for line in kh_path.read_text(encoding="utf-8").splitlines() if line.strip() and not line.strip().startswith("#")
            )
        except OSError:
            known_hosts_count = 0

    install_dropbear = ""
    install_openssh = ""
    if public_key:
        safe_pub = public_key.replace("'", "")
        install_dropbear = (
            f"mkdir -p /etc/dropbear && echo '{safe_pub}' >> /etc/dropbear/authorized_keys "
            "&& chmod 600 /etc/dropbear/authorized_keys"
        )
        install_openssh = (
            f"mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '{safe_pub}' >> ~/.ssh/authorized_keys "
            "&& chmod 600 ~/.ssh/authorized_keys"
        )

    return {
        "has_managed_key": has_managed,
        "has_legacy_key": has_legacy,
        "active_key_source": active_source,
        "public_key": public_key,
        "fingerprint": fingerprint,
        "known_hosts_count": known_hosts_count,
        "router_ssh": rt.router_ssh(),
        "gateway_reload_cmd": rt.gateway_reload_cmd(),
        "gateway_local_check_url": rt.gateway_local_check_url(),
        "install_cmd_dropbear": install_dropbear,
        "install_cmd_openssh": install_openssh,
    }


def _merge_known_hosts_entry(kh_path: Path, host: str, port: int, scanned_lines: list[str]) -> bool:
    if not scanned_lines:
        return False
    kh_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(kh_path.parent, 0o700)
    except OSError:
        pass

    host_tokens = {host}
    if port != 22:
        host_tokens.add(f"[{host}]:{port}")

    existing_lines: list[str] = []
    if kh_path.is_file():
        try:
            existing_lines = kh_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            existing_lines = []

    kept: list[str] = []
    for raw in existing_lines:
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            kept.append(raw)
            continue
        first_col = line.split(None, 1)[0]
        entry_hosts = {h.strip() for h in first_col.split(",") if h.strip()}
        if entry_hosts & host_tokens:
            continue
        kept.append(line)

    dedup_new: list[str] = []
    seen_new: set[str] = set()
    for raw in scanned_lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line not in seen_new:
            seen_new.add(line)
            dedup_new.append(line)

    if not dedup_new:
        return False

    content = "\n".join(kept + dedup_new) + "\n"
    _atomic_write_file(kh_path, content, mode=0o644)
    return True


# ---------------- Setup Wizard Routes ----------------


@router.get("/api/setup/status")
def get_setup_status(request: Request) -> dict[str, Any]:
    rt = _get_rt(request)
    return rt.get_setup_status(
        store=request.app.state.store,
        subscriptions_svc=getattr(request.app.state, "subscriptions", None),
        agh_client=getattr(request.app.state, "agh_client", None),
    )


def _guard_remote_access_driver_change(request: Request, raw_patch: dict[str, Any]) -> None:
    store = request.app.state.store
    settings = request.app.state.settings
    rt = _get_rt(request)
    ra_store = store.remote_access

    touches_driver = any(
        k in raw_patch and raw_patch[k] is not None
        for k in ("deployment_mode", "gateway_driver", "gateway_ctl_socket", "gateway_ctl_url")
    )
    if not touches_driver:
        return

    if ra_store.is_admin_auth_locked(settings):
        raise HTTPException(
            status_code=403,
            detail={
                "code": "RA_ADMIN_AUTH_MISSING",
                "detail": ERROR_CODE_MESSAGES["RA_ADMIN_AUTH_MISSING"],
            },
        )

    if not ra_store.is_ever_enabled_or_active():
        return

    next_mode = raw_patch.get("deployment_mode") or rt.deployment_mode()
    next_driver = raw_patch.get("gateway_driver")
    if next_driver is None or next_driver == "":
        next_driver = rt.effective_gateway_driver()
    next_url = (
        str(raw_patch["gateway_ctl_url"] or "").strip()
        if ("gateway_ctl_url" in raw_patch and raw_patch["gateway_ctl_url"] is not None)
        else rt.gateway_ctl_url()
    )
    if "gateway_ctl_socket" in raw_patch and raw_patch["gateway_ctl_socket"] is not None:
        next_socket = str(raw_patch["gateway_ctl_socket"] or "").strip()
    elif rt._has_explicit_ctl_socket(rt.load_panel_data()):
        next_socket = rt.gateway_ctl_socket()
    else:
        next_socket = "" if next_url else DEFAULT_GATEWAY_CTL_SOCKET
    if next_mode == "client_only" or next_driver != "native_agent" or not next_socket or not next_socket.startswith("/"):
        raise HTTPException(
            status_code=409,
            detail={
                "code": "RA_DRIVER_SWITCH_BLOCKED",
                "detail": ERROR_CODE_MESSAGES["RA_DRIVER_SWITCH_BLOCKED"],
            },
        )


@router.post("/api/setup/complete")
def post_setup_complete(payload: SetupCompleteRequest, request: Request) -> dict[str, Any]:
    rt = _get_rt(request)
    patch: dict[str, Any] = {"setup_completed": True}
    if payload.deployment_mode is not None:
        patch["deployment_mode"] = payload.deployment_mode
    if payload.gateway_driver is not None:
        patch["gateway_driver"] = payload.gateway_driver
    if payload.sub_base_url is not None:
        patch["sub_base_url"] = payload.sub_base_url
    _guard_remote_access_driver_change(request, patch)
    try:
        rt.update(patch)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    refresh_gateway_driver(request.app.state)
    collector = getattr(request.app.state, "traffic_collector", None)
    if collector is not None and hasattr(collector, "trigger_reconnect"):
        collector.trigger_reconnect()

    return rt.get_setup_status(
        store=request.app.state.store,
        subscriptions_svc=getattr(request.app.state, "subscriptions", None),
        agh_client=getattr(request.app.state, "agh_client", None),
    )


# ---------------- General Runtime Settings Routes ----------------


@router.get("/api/settings")
@router.get("/api/settings/runtime")
def get_runtime_settings(request: Request) -> dict[str, Any]:
    rt = _get_rt(request)
    return rt.get_sanitized_settings()


@router.put("/api/settings")
@router.put("/api/settings/runtime")
def put_runtime_settings(payload: RuntimeSettingsUpdateRequest, request: Request) -> dict[str, Any]:
    rt = _get_rt(request)
    raw_patch = payload.model_dump(exclude_unset=True)
    _guard_remote_access_driver_change(request, raw_patch)
    if "conn_agents" in raw_patch and raw_patch["conn_agents"] is not None:
        raw_patch["conn_agents"] = [
            {"name": item["name"], "url": item["url"]} for item in raw_patch["conn_agents"]
        ]
    try:
        with rt.lock:
            updated = rt.update(raw_patch)
            if payload.delay_test_url is not None:
                request.app.state.settings = replace(
                    request.app.state.settings, delay_test_url=updated["delay_test_url"]
                )
    except DelayTestUrlError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    refresh_gateway_driver(request.app.state)

    if any(
        k in raw_patch
        for k in (
            "deployment_mode",
            "gateway_driver",
            "gateway_ctl_socket",
            "gateway_ctl_url",
            "gateway_ctl_token",
            "clear_gateway_ctl_token",
            "gateway_api_url",
            "momo_api_url",
            "gateway_api_secret",
            "clear_gateway_api_secret",
        )
    ):
        collector = getattr(request.app.state, "traffic_collector", None)
        if collector is not None and hasattr(collector, "trigger_reconnect"):
            collector.trigger_reconnect()

    return updated


@router.get("/api/gateway/capabilities")
async def get_gateway_capabilities(
    request: Request,
    refresh: bool = Query(default=False),
) -> dict[str, Any]:
    kc = getattr(request.app.state, "kernel_capabilities", None)
    if kc is None:
        rt = _get_rt(request)
        kc = KernelCapabilityResolver(
            request.app.state.settings,
            rt,
            lambda: getattr(request.app.state, "gateway_driver", None),
            data_dir=request.app.state.settings.data_dir,
        )
        request.app.state.kernel_capabilities = kc
    return await asyncio.to_thread(kc.resolve, refresh=bool(refresh), allow_probe=True)


# ---------------- Gateway Test & Overlay Routes ----------------


@router.post("/api/settings/gateway/test")
async def post_test_gateway(payload: GatewayTestRequest, request: Request) -> dict[str, Any]:
    rt = _get_rt(request).snapshot()
    try:
        req_driver = (
            validate_gateway_driver(payload.gateway_driver)
            if payload.gateway_driver is not None
            else ""
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    explicit_url = payload.url.strip() if (payload.url is not None and payload.url.strip() != "") else ""
    active_driver = req_driver or (
        rt.effective_gateway_driver() if not explicit_url else "legacy_ssh"
    )

    if (explicit_url and explicit_url.rstrip("/") != rt.gateway_api_url() and not payload.secret
            and payload.use_saved_secret and rt.gateway_api_secret()):
        raise HTTPException(400, "探测新 Clash API 地址需显式输入密钥")
    if active_driver == "native_agent":
        try:
            native_drv = _build_native_probe_driver(
                request,
                rt,
                ctl_socket=payload.gateway_ctl_socket,
                ctl_url=payload.gateway_ctl_url,
                ctl_token=payload.gateway_ctl_token,
                use_saved_ctl_token=payload.use_saved_ctl_token,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        t0 = time.monotonic()
        info = await asyncio.to_thread(native_drv.get_gateway_info)
        health = await asyncio.to_thread(native_drv.get_gateway_health)
        latency_ms = int((time.monotonic() - t0) * 1000)

        if not info.get("ok"):
            return {
                "ok": False,
                "driver": "native_agent",
                "version": None,
                "latency_ms": latency_ms,
                "status_code": None,
                "singbox_version": None,
                "singbox_tags": [],
                "capabilities": {},
                "network_mode": None,
                "proxy_engine": None,
                "lkg_available": False,
                "health": health if isinstance(health, dict) else None,
                "clash_api_ok": None,
                "error": str(info.get("error") or "无法连接原生网关控制口"),
            }

        singbox_info = info.get("singbox") if isinstance(info.get("singbox"), dict) else {}
        active_cfg = info.get("active_config") if isinstance(info.get("active_config"), dict) else {}
        sb_ver = str(singbox_info.get("version") or "").strip() or None
        raw_tags = singbox_info.get("tags")
        sb_tags = [str(t).strip() for t in raw_tags if str(t).strip()] if isinstance(raw_tags, list) else []
        rt_hints = singbox_info.get("runtime") if isinstance(singbox_info.get("runtime"), dict) else (
            info.get("runtime") if isinstance(info.get("runtime"), dict) else {}
        )
        kc = getattr(request.app.state, "kernel_capabilities", None)
        if kc is not None and sb_ver:
            kc.record_probe(
                settings_generation=rt.generation,
                version=sb_ver,
                source="native_agent_live",
                tags=sb_tags,
                tags_known=True,
                network_mode=info.get("network_mode"),
                proxy_engine=info.get("proxy_engine"),
                runtime_hints=rt_hints,
                driver_name="native_agent",
                endpoint=native_drv.control_endpoint,
            )

        clash_api_ok: bool | None = None
        clash_url = explicit_url or rt.gateway_api_url()
        if clash_url:
            try:
                validated_clash = validate_url_field(clash_url, "网关 Clash API 地址", allow_empty=False)
                sec = (
                    reject_control_chars(payload.secret, "网关 Clash API 密钥")
                    if (payload.secret is not None and payload.secret != "")
                    else (rt.gateway_api_secret() if payload.use_saved_secret else "")
                )
                c_headers = {"Authorization": f"Bearer {sec}"} if sec else {}
                async with httpx.AsyncClient(timeout=4.0, trust_env=False) as client:
                    c_resp = await client.get(f"{validated_clash}/version", headers=c_headers)
                clash_api_ok = c_resp.status_code == 200
            except Exception:
                clash_api_ok = False

        return {
            "ok": True,
            "driver": "native_agent",
            "endpoint": native_drv.control_endpoint,
            "version": f"sing-box {sb_ver}" if sb_ver else "sing-box 在线",
            "latency_ms": latency_ms,
            "status_code": 200,
            "singbox_version": sb_ver,
            "singbox_tags": sb_tags,
            "capabilities": singbox_info.get("capabilities") if isinstance(singbox_info.get("capabilities"), dict) else {},
            "network_mode": info.get("network_mode"),
            "proxy_engine": info.get("proxy_engine"),
            "lkg_available": bool(active_cfg.get("lkg_available", False)),
            "health": health if isinstance(health, dict) else None,
            "clash_api_ok": clash_api_ok,
            "error": None,
        }

    raw_url = explicit_url or rt.gateway_api_url()
    try:
        url = validate_url_field(raw_url, "网关 Clash API 地址", allow_empty=False)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if payload.secret is not None and payload.secret != "":
        try:
            secret = reject_control_chars(payload.secret, "网关 Clash API 密钥")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    elif payload.use_saved_secret:
        secret = rt.gateway_api_secret()
    else:
        secret = ""

    headers = {"Authorization": f"Bearer {secret}"} if secret else {}
    target = f"{url}/version"
    t0 = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            resp = await client.get(target, headers=headers)
        latency_ms = int((time.monotonic() - t0) * 1000)
        if resp.status_code == 200:
            data = resp.json() if resp.content else {}
            version = str(data.get("version") or "").strip() if isinstance(data, dict) else ""
            kc = getattr(request.app.state, "kernel_capabilities", None)
            singbox_version = parse_clash_api_singbox_version(data)
            if kc is not None and singbox_version:
                kc.record_probe(
                    settings_generation=rt.generation,
                    version=singbox_version,
                    source="clash_api_version",
                    tags_known=False,
                    driver_name="legacy_ssh",
                    endpoint=f"{rt.router_ssh()}|{url}",
                )
            return {
                "ok": True,
                "driver": "legacy_ssh",
                "version": version or "在线",
                "latency_ms": latency_ms,
                "status_code": 200,
                "error": None,
            }
        if resp.status_code in {401, 403}:
            return {
                "ok": False,
                "driver": "legacy_ssh",
                "version": None,
                "latency_ms": latency_ms,
                "status_code": resp.status_code,
                "error": f"网关 Clash API 鉴权失败（HTTP {resp.status_code}），请核对 Clash API 密钥是否与网关当前配置一致",
            }
        return {
            "ok": False,
            "driver": "legacy_ssh",
            "version": None,
            "latency_ms": latency_ms,
            "status_code": resp.status_code,
            "error": f"网关返回异常状态码 HTTP {resp.status_code}",
        }
    except httpx.TimeoutException:
        latency_ms = int((time.monotonic() - t0) * 1000)
        return {
            "ok": False,
            "driver": "legacy_ssh",
            "version": None,
            "latency_ms": latency_ms,
            "status_code": None,
            "error": "连接网关 Clash API 超时（5 秒），请检查地址、端口及防火墙放行",
        }
    except Exception as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        return {
            "ok": False,
            "driver": "legacy_ssh",
            "version": None,
            "latency_ms": latency_ms,
            "status_code": None,
            "error": f"无法连接网关 Clash API：{sanitize_secret(exc, secret)}",
        }


@router.get("/api/settings/gateway/overlay")
def get_gateway_overlay(request: Request) -> dict[str, Any]:
    rt = _get_rt(request)
    return _inspect_overlay(request.app.state.store, rt=rt)


@router.put("/api/settings/gateway/overlay")
def put_gateway_overlay(payload: GatewayOverlayUpdateRequest, request: Request) -> dict[str, Any]:
    store = request.app.state.store
    rt = _get_rt(request)

    try:
        listen_addr = _validate_listen_addr(payload.clash_api_listen)
        cache_path = _validate_cache_path(payload.cache_file_path)
        new_secret: str | None = None
        if payload.clash_api_secret is not None:
            new_secret = reject_control_chars(payload.clash_api_secret, "Clash API 密钥")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    existing = store.load_singbox_overlay() or {}
    overlay: dict[str, Any] = copy.deepcopy(existing) if isinstance(existing, dict) else {}

    if not isinstance(overlay.get("log"), dict):
        overlay["log"] = {"level": "info", "timestamp": True}

    # Update or insert the 3 standard inbounds while preserving any user-defined custom inbounds
    raw_inbounds = overlay.get("inbounds")
    inbounds: list[dict[str, Any]] = [
        copy.deepcopy(ib) for ib in (raw_inbounds if isinstance(raw_inbounds, list) else []) if isinstance(ib, dict)
    ]

    canonical = {"tproxy-in": "tproxy", "dns-in": "direct", "mixed-in": "mixed", "tun-in": "tun"}
    by_tag = {}
    for inbound in inbounds:
        tag = inbound.get("tag")
        if isinstance(tag, str) and tag in canonical:
            if inbound.get("type") != canonical[tag]:
                raise HTTPException(422, f"入站 {tag} 类型冲突，应为 {canonical[tag]}")
            if tag in by_tag:
                raise HTTPException(422, f"入站标签重复：{tag}")
            by_tag[tag] = inbound

    def _upsert_inbound(tag: str, listen: str, port: int) -> None:
        if tag in by_tag:
            by_tag[tag]["listen_port"] = port
        else:
            inbounds.append({"type": canonical[tag], "tag": tag, "listen": listen, "listen_port": port})

    _upsert_inbound("tproxy-in", "::", payload.tproxy_port)
    _upsert_inbound("dns-in", "::", payload.dns_port)
    _upsert_inbound("mixed-in", payload.mixed_listen or "127.0.0.1", payload.mixed_port)
    for inbound in inbounds:
        if not _unsafe_mixed(inbound):
            continue
        if inbound.get("tag") != "mixed-in":
            raise HTTPException(422, "请为自定义非回环 Mixed 入站配置认证")
        if payload.mixed_listen is None:
            raise HTTPException(422, "非回环 Mixed 代理必须配置 users 用户名和密码，或勾选仅限本机访问")
        # Only repair unauthenticated listeners. Preserve custom authenticated proxies.
        inbound["listen"] = payload.mixed_listen
    overlay["inbounds"] = inbounds

    if not isinstance(overlay.get("route_prepend_rules"), list) or not overlay["route_prepend_rules"]:
        overlay["route_prepend_rules"] = copy.deepcopy(DEFAULT_ROUTE_PREPEND_RULES)

    # Native gateway anti-loop default_mark handling (512 == 0x0200)
    if payload.preset == "native_gateway":
        overlay["native_gateway"] = True
        overlay["default_mark"] = payload.default_mark if payload.default_mark is not None else 512
    elif payload.default_mark is not None:
        if payload.default_mark > 0:
            overlay["default_mark"] = payload.default_mark
        else:
            overlay.pop("default_mark", None)
            overlay.pop("native_gateway", None)
    elif payload.preset in ("openwrt_momo", "linux_singbox"):
        overlay.pop("native_gateway", None)
        overlay.pop("default_mark", None)

    exp = overlay.get("experimental") if isinstance(overlay.get("experimental"), dict) else {}
    cfile = exp.get("cache_file") if isinstance(exp.get("cache_file"), dict) else {}
    cfile["enabled"] = True
    cfile["path"] = cache_path
    exp["cache_file"] = cfile

    capi = exp.get("clash_api") if isinstance(exp.get("clash_api"), dict) else {}
    capi["external_controller"] = listen_addr

    secret_changed = False
    effective_secret = str(capi.get("secret") or "")
    if payload.clear_clash_api_secret:
        capi["secret"] = ""
        effective_secret = ""
        secret_changed = True
    elif new_secret is not None and new_secret != "":
        capi["secret"] = new_secret
        effective_secret = new_secret
        secret_changed = True
    else:
        capi["secret"] = effective_secret

    if listen_addr.rsplit(":", 1)[0].lower() not in ("127.0.0.1", "[::1]", "localhost") and not effective_secret.strip():
        raise HTTPException(422, "Clash API 监听非回环地址时必须设置非空密钥")
    exp["clash_api"] = capi
    overlay["experimental"] = exp

    try:
        ra_configs = [store.remote_access.load_draft(), store.remote_access.load_active()]
        validate_overlay_against_remote_access(overlay, ra_configs)
    except RemoteAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload()) from exc

    _atomic_write_json(store.singbox_overlay_path, overlay, mode=0o600)

    # Auto-seed client-overlay.json if missing or empty
    existing_client_overlay = store.load_client_overlay() or {}
    if not isinstance(existing_client_overlay, dict) or not existing_client_overlay:
        _atomic_write_json(store.client_overlay_path, STARTER_CLIENT_OVERLAY, mode=0o600)

    if payload.sync_gateway_secret and secret_changed:
        rt.set_gateway_api_secret_direct(effective_secret)
        collector = getattr(request.app.state, "traffic_collector", None)
        if collector is not None and hasattr(collector, "trigger_reconnect"):
            collector.trigger_reconnect()

    return _inspect_overlay(store, rt=rt)


@router.post("/api/settings/gateway/overlay/detect")
async def post_detect_gateway_overlay(
    request: Request,
    payload: GatewayOverlayDetectRequest = Body(default_factory=GatewayOverlayDetectRequest),
) -> dict[str, Any]:
    rt = _get_rt(request).snapshot()
    try:
        req_driver = (
            validate_gateway_driver(payload.gateway_driver)
            if payload.gateway_driver is not None
            else ""
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if req_driver:
        detect_driver = req_driver
    elif payload.router_ssh is not None and payload.router_ssh.strip() != "":
        detect_driver = "legacy_ssh"
    else:
        detect_driver = rt.effective_gateway_driver()

    if detect_driver == "native_agent":
        try:
            native_drv = _build_native_probe_driver(
                request,
                rt,
                ctl_socket=payload.gateway_ctl_socket,
                ctl_url=payload.gateway_ctl_url,
                ctl_token=payload.gateway_ctl_token,
                use_saved_ctl_token=payload.use_saved_ctl_token,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        res = await asyncio.to_thread(native_drv.probe_singbox_overlay)
        if isinstance(res, dict) and res.get("ok") and res.get("singbox_version"):
            kc = getattr(request.app.state, "kernel_capabilities", None)
            if kc is not None:
                kc.record_probe(
                    settings_generation=rt.generation,
                    version=res.get("singbox_version"),
                    source="native_agent_live",
                    tags=res.get("singbox_tags") or [],
                    tags_known=True,
                    network_mode=res.get("network_mode"),
                    proxy_engine=res.get("proxy_engine"),
                    driver_name="native_agent",
                    endpoint=native_drv.control_endpoint,
                )
        return {**res, "endpoint": native_drv.control_endpoint}

    raw_target = (
        payload.router_ssh
        if (payload.router_ssh is not None and payload.router_ssh.strip() != "")
        else rt.router_ssh()
    )
    try:
        target = validate_router_ssh(raw_target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not target:
        return overlay_detect_error("请先配置网关 SSH 地址")

    driver = getattr(request.app.state, "gateway_driver", None)
    if not isinstance(driver, LegacySSHDriver):
        driver = LegacySSHDriver(
            base_url=rt.gateway_api_url(),
            router_ssh=target,
            store=request.app.state.store,
            runtime_settings=rt,
            secrets_dir=rt.secrets_dir,
        )

    return await asyncio.to_thread(driver.probe_singbox_overlay, target_override=target, timeout=8)


# ---------------- Managed SSH Key & Test Routes ----------------


@router.get("/api/settings/ssh")
def get_ssh_settings(request: Request) -> dict[str, Any]:
    rt = _get_rt(request)
    return _build_ssh_status(rt)


@router.post("/api/settings/ssh/generate")
def post_generate_ssh_key(payload: SSHGenerateRequest, request: Request) -> dict[str, Any]:
    rt = _get_rt(request)
    ssh_dir, priv_path, pub_path, _kh_path = _ssh_paths(rt.secrets_dir)
    ssh_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(ssh_dir, 0o700)
    except OSError:
        pass

    if not priv_path.is_file() or payload.rotate:
        with tempfile.TemporaryDirectory(prefix="pp-keygen-", dir=str(ssh_dir)) as td:
            tmp_priv = Path(td) / "id_ed25519"
            tmp_pub = Path(td) / "id_ed25519.pub"
            proc = subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "policygate-panel", "-f", str(tmp_priv)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if proc.returncode != 0 or not tmp_priv.is_file() or not tmp_pub.is_file():
                err = (proc.stderr or proc.stdout or "ssh-keygen failed").strip()
                raise HTTPException(status_code=500, detail=f"SSH 密钥生成失败：{err}")
            os.chmod(tmp_priv, 0o600)
            os.chmod(tmp_pub, 0o644)
            os.replace(tmp_priv, priv_path)
            os.replace(tmp_pub, pub_path)

    return _build_ssh_status(rt)


@router.post("/api/settings/ssh/test")
async def post_test_ssh(payload: SSHTestRequest, request: Request) -> dict[str, Any]:
    rt = _get_rt(request).snapshot()
    raw_target = payload.router_ssh if (payload.router_ssh is not None and payload.router_ssh.strip() != "") else rt.router_ssh()
    try:
        target = validate_router_ssh(raw_target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not target:
        raise HTTPException(status_code=400, detail="请先填写网关 SSH 地址（例如 root@192.168.1.2）")

    _ssh_dir, priv_path, _pub_path, kh_path = _ssh_paths(rt.secrets_dir)
    active_key_source = "managed" if priv_path.is_file() else ("legacy" if _has_legacy_ssh_key() else "none")
    host, port = extract_ssh_host_and_port(target)

    t0 = time.monotonic()
    host_key_saved = False

    def _run_test_sync() -> dict[str, Any]:
        nonlocal host_key_saved
        if payload.scan_host_key:
            scan_cmd = ["ssh-keyscan", "-T", "5"]
            if port != 22:
                scan_cmd.extend(["-p", str(port)])
            scan_cmd.append(host)
            try:
                scan_proc = subprocess.run(scan_cmd, capture_output=True, text=True, timeout=8)
                if scan_proc.returncode == 0 and scan_proc.stdout.strip():
                    scanned_lines = [
                        line.strip()
                        for line in scan_proc.stdout.splitlines()
                        if line.strip() and not line.strip().startswith("#")
                    ]
                    host_key_saved = _merge_known_hosts_entry(kh_path, host, port, scanned_lines)
            except Exception:
                host_key_saved = False

        driver = getattr(request.app.state, "gateway_driver", None)
        if not isinstance(driver, LegacySSHDriver):
            driver = LegacySSHDriver(
                base_url=rt.gateway_api_url(),
                router_ssh=target,
                store=request.app.state.store,
                runtime_settings=rt,
                secrets_dir=rt.secrets_dir,
            )

        ssh_cmd = driver.build_ssh_cmd(
            (
                "echo SSH_OK && ("
                "SINGBOX_BIN=$(command -v sing-box 2>/dev/null || true); "
                "if [ -z \"$SINGBOX_BIN\" ]; then "
                "for p in /usr/bin/sing-box /usr/local/bin/sing-box /opt/bin/sing-box; do "
                "if [ -x \"$p\" ]; then SINGBOX_BIN=\"$p\"; break; fi; done; fi; "
                "if [ -n \"$SINGBOX_BIN\" ]; then \"$SINGBOX_BIN\" version 2>&1; fi || true)"
            ),
            connect_timeout=6,
            target_override=target,
        )
        try:
            proc = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=12)
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "ssh_ok": False,
                "host_key_saved": host_key_saved,
                "singbox_version": None,
                "singbox_semver": None,
                "singbox_tags": [],
                "tags_known": False,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "active_key_source": active_key_source,
                "error": "SSH 连接超时（12 秒），请检查网关 IP、SSH 端口及网络连通性",
            }
        except Exception as exc:
            return {
                "ok": False,
                "ssh_ok": False,
                "host_key_saved": host_key_saved,
                "singbox_version": None,
                "singbox_semver": None,
                "singbox_tags": [],
                "tags_known": False,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "active_key_source": active_key_source,
                "error": f"SSH 执行异常：{exc}",
            }

        latency_ms = int((time.monotonic() - t0) * 1000)
        raw_stdout = proc.stdout or ""
        lines = [ln.strip() for ln in raw_stdout.splitlines() if ln.strip()]
        ssh_ok = proc.returncode == 0 and any(ln == "SSH_OK" for ln in lines)
        non_marker_lines = [ln for ln in lines if ln != "SSH_OK"]
        sb_ver = non_marker_lines[0] if non_marker_lines else None
        parsed_sb = parse_singbox_version_output("\n".join(non_marker_lines))
        if ssh_ok:
            kc = getattr(request.app.state, "kernel_capabilities", None)
            if kc is not None and parsed_sb.get("version"):
                kc.record_probe(
                    settings_generation=rt.generation,
                    version=parsed_sb["version"],
                    source="legacy_ssh_live",
                    tags=parsed_sb.get("tags") or [],
                    tags_known=bool(parsed_sb.get("tags_known", False)),
                    driver_name="legacy_ssh",
                    endpoint=f"{target}|{rt.gateway_api_url()}",
                )
            return {
                "ok": True,
                "ssh_ok": True,
                "host_key_saved": host_key_saved,
                "singbox_version": sb_ver,
                "singbox_semver": parsed_sb.get("version"),
                "singbox_tags": parsed_sb.get("tags") or [],
                "tags_known": bool(parsed_sb.get("tags_known", False)),
                "latency_ms": latency_ms,
                "active_key_source": active_key_source,
                "error": None,
            }
        err_text = (proc.stderr or proc.stdout or f"SSH exit code {proc.returncode}").strip()
        return {
            "ok": False,
            "ssh_ok": False,
            "host_key_saved": host_key_saved,
            "singbox_version": None,
            "singbox_semver": None,
            "singbox_tags": [],
            "tags_known": False,
            "latency_ms": latency_ms,
            "active_key_source": active_key_source,
            "error": err_text,
        }

    return await asyncio.to_thread(_run_test_sync)


# ---------------- UniFi Config Routes ----------------


@router.get("/api/settings/unifi")
def get_unifi_settings(request: Request) -> dict[str, Any]:
    registry = request.app.state.device_registry
    return registry.get_unifi_sanitized_config()


@router.put("/api/settings/unifi")
def put_unifi_settings(payload: UniFiConfigUpdateRequest, request: Request) -> dict[str, Any]:
    registry = request.app.state.device_registry
    try:
        save_unifi_env(
            registry.unifi_env_path,
            url=payload.url,
            api_key=payload.api_key,
            site=payload.site,
            verify_ssl=payload.verify_ssl,
            preserve_existing_key=True,
            clear_api_key=payload.clear_api_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return registry.get_unifi_sanitized_config()


@router.delete("/api/settings/unifi")
def delete_unifi_settings(request: Request) -> dict[str, Any]:
    registry = request.app.state.device_registry
    deleted = delete_unifi_env(registry.unifi_env_path)
    registry.clear_unifi_cache()
    return {
        "ok": True,
        "deleted": deleted,
        **registry.get_unifi_sanitized_config(),
    }


@router.post("/api/settings/unifi/test")
async def post_test_unifi_settings(payload: UniFiConfigTestRequest, request: Request) -> dict[str, Any]:
    registry = request.app.state.device_registry
    saved = parse_unifi_env_full(registry.unifi_env_path)

    raw_url = payload.url if (payload.url is not None and payload.url.strip() != "") else str(saved["host"] or "")
    try:
        host = validate_url_field(raw_url, "UniFi 控制器地址", allow_empty=False)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if payload.api_key is not None and payload.api_key.strip() != "":
        try:
            api_key = reject_control_chars(payload.api_key, "UniFi API Key").strip()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    elif payload.use_saved_key:
        api_key = str(saved["api_key"] or "")
    else:
        api_key = ""

    if not api_key:
        raise HTTPException(status_code=400, detail="请先填写 UniFi API Key")

    site = (payload.site or saved["site"] or "default").strip() or "default"
    verify_ssl = saved["verify_ssl"] if payload.verify_ssl is None else bool(payload.verify_ssl)

    t0 = time.monotonic()
    try:
        clients = await fetch_unifi_clients(host, api_key, site=site, verify_ssl=verify_ssl, timeout=6.0)
        latency_ms = int((time.monotonic() - t0) * 1000)
        return {
            "ok": True,
            "device_count": len(clients),
            "latency_ms": latency_ms,
            "error": None,
        }
    except Exception as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        return {
            "ok": False,
            "device_count": 0,
            "latency_ms": latency_ms,
            "error": _sanitize_unifi_error(exc, api_key),
        }
