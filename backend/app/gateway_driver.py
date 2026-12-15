"""GatewayDriver abstraction for decoupling PolicyGate control plane from gateway transport.

Provides:
- `LegacySSHDriver` (default, `GATEWAY_DRIVER=legacy_ssh`): wraps Clash/sing-box/Mihomo HTTP & WS API
  plus optional SSH operations (remote `sing-box check`, service reload, failover logs, read-only PBR probe).
- `NativeAgentDriver` (`GATEWAY_DRIVER=native_agent`): communicates with the containerized
  `gateway-ctl` control daemon over Unix domain socket or internal HTTP API with Bearer authentication.
"""
from __future__ import annotations

import inspect
import json
import logging
import re
import shlex
import subprocess
import time
from abc import ABC, abstractmethod
from copy import copy
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import httpx
import websockets

from .config import DEFAULT_DELAY_TEST_URL, Settings
from .remote_access import sanitize_sensitive_text
from .runtime_settings import (
    DEFAULT_GATEWAY_CTL_SOCKET,
    DEFAULT_GATEWAY_LOCAL_CHECK_URL,
    DEFAULT_GATEWAY_RELOAD_CMD,
    parse_router_ssh,
    validate_gateway_reload_cmd,
    validate_url_field,
)

logger = logging.getLogger("policy-panel.gateway")

# In-memory 15s cache for router SSH failover logs (keyed by router_ssh target)
_FAILOVER_CACHE: dict[str, tuple[float, list[dict[str, Any]]]] = {}
_FAILOVER_TTL_SEC = 15.0

_LOGREAD_LINE_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+"
    r"(?P<facility>\S+)\s+(?P<tag>[^:]+):\s*(?P<msg>.*)$"
)


def sanitize_secret(exc: Exception | str, secret: str = "") -> str:
    msg = str(exc) if isinstance(exc, Exception) else str(exc or "")
    if not msg and isinstance(exc, Exception):
        msg = exc.__class__.__name__
    if secret:
        msg = msg.replace(secret, "***")
    return msg


def redact_secrets(value: Exception | str, *secrets: str) -> str:
    msg = sanitize_secret(value)
    for sec in secrets:
        if sec:
            msg = msg.replace(sec, "***")
    return msg


_DNS_CANDIDATE_PORTS = frozenset({53, 1053, 5353, 7874})

_REMOTE_SINGBOX_VERSION_CMD = (
    "SINGBOX_BIN=$(command -v sing-box 2>/dev/null || true); "
    "if [ -z \"$SINGBOX_BIN\" ]; then "
    "for p in /usr/bin/sing-box /usr/local/bin/sing-box /opt/bin/sing-box; do "
    "if [ -x \"$p\" ]; then SINGBOX_BIN=\"$p\"; break; fi; done; fi; "
    "if [ -n \"$SINGBOX_BIN\" ]; then \"$SINGBOX_BIN\" version 2>&1; else printf 'POLICYGATE_SINGBOX_MISSING\\n'; fi"
)

_REMOTE_OVERLAY_PROBE_CMD = (
    "_pg_find_cfg() { "
    "(ps w 2>/dev/null || ps aux 2>/dev/null) | while IFS= read -r ln; do "
    "case \"$ln\" in *POLICYGATE_CFG_PATH*) continue ;; *sing-box*) : ;; *) continue ;; esac; "
    "set -- junk $ln; shift; prev=''; cpath=''; dpath=''; has_sb=0; "
    "for tok in \"$@\"; do "
    "case \"$tok\" in sing-box|*/sing-box) has_sb=1 ;; esac; "
    "case \"$prev\" in -c|--config) cpath=\"$tok\" ;; -D|--directory) dpath=\"$tok\" ;; esac; "
    "case \"$tok\" in --config=*) cpath=\"${tok#--config=}\" ;; -c=*) cpath=\"${tok#-c=}\" ;; "
    "--directory=*) dpath=\"${tok#--directory=}\" ;; -D=*) dpath=\"${tok#-D=}\" ;; esac; "
    "prev=\"$tok\"; done; "
    "if [ \"$has_sb\" -eq 1 ]; then "
    "if [ -n \"$cpath\" ] && [ -r \"$cpath\" ]; then printf '%s\\n' \"$cpath\"; break; fi; "
    "if [ -n \"$dpath\" ] && [ -r \"$dpath/config.json\" ]; then printf '%s\\n' \"$dpath/config.json\"; break; fi; "
    "fi; done; "
    "}; "
    "CFG=$(_pg_find_cfg); "
    "if [ -z \"$CFG\" ]; then "
    "for p in /etc/momo/run/config.json /var/lib/sing-box/config.json /etc/sing-box/config.json /etc/homeproxy/sing-box-c.json; do "
    "if [ -r \"$p\" ]; then CFG=\"$p\"; break; fi; done; fi; "
    "if [ -n \"$CFG\" ] && [ -r \"$CFG\" ]; then printf 'POLICYGATE_CFG_PATH=%s\\n' \"$CFG\"; head -c 524288 \"$CFG\"; "
    "else printf 'POLICYGATE_CFG_MISSING\\n'; fi"
)


def overlay_detect_error(error: str, *, config_path: str | None = None) -> dict[str, Any]:
    return {
        "ok": False,
        "config_path": config_path,
        "preset": None,
        "tproxy_port": None,
        "dns_port": None,
        "mixed_port": None,
        "clash_api_listen": None,
        "clash_api_secret_set": False,
        "cache_file_path": None,
        "error": error,
    }


def _valid_listen_port(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and 1 <= value <= 65535:
        return value
    if isinstance(value, str) and value.strip().isdigit():
        port = int(value.strip())
        if 1 <= port <= 65535:
            return port
    return None


def parse_singbox_config_overlay(raw_json: str, config_path: str = "") -> dict[str, Any]:
    """Parse a sing-box JSON config string and extract ONLY non-secret overlay parameters."""
    cleaned_path = (config_path or "").strip() or None
    try:
        doc = json.loads(raw_json)
    except Exception:
        return overlay_detect_error(
            "远端配置文件不是有效的 JSON（可能超过 512KB 截断或格式有误）",
            config_path=cleaned_path,
        )
    if not isinstance(doc, dict):
        return overlay_detect_error("远端配置文件根节点不是 JSON 对象", config_path=cleaned_path)

    inbounds = doc.get("inbounds") if isinstance(doc.get("inbounds"), list) else []
    tproxy_port: int | None = None
    dns_tagged_port: int | None = None
    dns_wellknown_port: int | None = None
    dns_first_direct_port: int | None = None
    mixed_port: int | None = None
    socks_port: int | None = None
    http_port: int | None = None

    for ib in inbounds:
        if not isinstance(ib, dict):
            continue
        itype = str(ib.get("type") or "").strip().lower()
        itag = str(ib.get("tag") or "").strip().lower()
        port = _valid_listen_port(ib.get("listen_port"))
        if port is None:
            continue
        if itype == "tproxy" and tproxy_port is None:
            tproxy_port = port
        elif itype == "direct":
            if dns_first_direct_port is None:
                dns_first_direct_port = port
            if "dns" in itag and dns_tagged_port is None:
                dns_tagged_port = port
            if port in _DNS_CANDIDATE_PORTS and dns_wellknown_port is None:
                dns_wellknown_port = port
        elif itype == "mixed" and mixed_port is None:
            mixed_port = port
        elif itype == "socks" and socks_port is None:
            socks_port = port
        elif itype == "http" and http_port is None:
            http_port = port

    dns_port = dns_tagged_port or dns_wellknown_port or dns_first_direct_port
    effective_mixed_port = mixed_port or socks_port or http_port

    exp = doc.get("experimental") if isinstance(doc.get("experimental"), dict) else {}
    capi = exp.get("clash_api") if isinstance(exp.get("clash_api"), dict) else {}
    cfile = exp.get("cache_file") if isinstance(exp.get("cache_file"), dict) else {}

    clash_api_listen = str(capi.get("external_controller") or "").strip() or None
    clash_api_secret_set = bool(str(capi.get("secret") or "").strip())
    cache_file_path = str(cfile.get("path") or "").strip() or None

    if all(
        v is None
        for v in (tproxy_port, dns_port, effective_mixed_port, clash_api_listen, cache_file_path)
    ):
        return overlay_detect_error(
            f"已读取 {cleaned_path or '远端配置'}，但未发现 sing-box 入站端口或 Clash API 参数",
            config_path=cleaned_path,
        )

    cfg_lower = (cleaned_path or "").lower()
    cache_lower = (cache_file_path or "").lower()
    if "/policygate-gateway" in cfg_lower or "/policygate-gateway" in cache_lower:
        preset = "native_gateway"
    elif "/momo/" in cfg_lower or "/momo/" in cache_lower:
        preset = "openwrt_momo"
    elif (
        "/var/lib/sing-box" in cfg_lower
        or "/etc/sing-box" in cfg_lower
        or "/var/lib/sing-box" in cache_lower
        or "/etc/sing-box" in cache_lower
    ):
        preset = "linux_singbox"
    else:
        preset = "custom"

    return {
        "ok": True,
        "config_path": cleaned_path,
        "preset": preset,
        "tproxy_port": tproxy_port,
        "dns_port": dns_port,
        "mixed_port": effective_mixed_port,
        "clash_api_listen": clash_api_listen,
        "clash_api_secret_set": clash_api_secret_set,
        "cache_file_path": cache_file_path,
        "error": None,
    }


def http_to_ws_url(base_http_url: str, path: str, query_string: str = "") -> str:
    base = (base_http_url or "").strip().rstrip("/")
    if base.startswith("https://"):
        ws_base = "wss://" + base[len("https://"):]
    elif base.startswith("http://"):
        ws_base = "ws://" + base[len("http://"):]
    elif base.startswith(("ws://", "wss://")):
        ws_base = base
    else:
        ws_base = "ws://" + base
    cleaned_path = path.lstrip("/")
    url = f"{ws_base}/{cleaned_path}" if cleaned_path else ws_base
    if query_string:
        url = f"{url}?{query_string}"
    return url


def ws_connect_kwargs(headers: dict[str, str]) -> dict[str, Any]:
    """Build websockets.connect kwargs compatible with websockets 12..17+."""
    kwargs: dict[str, Any] = {
        "open_timeout": 8,
        "close_timeout": 2,
        "max_size": 16 * 1024 * 1024,
    }
    sig = inspect.signature(websockets.connect)
    if "proxy" in sig.parameters:
        kwargs["proxy"] = None
    if headers:
        if "additional_headers" in sig.parameters:
            kwargs["additional_headers"] = headers
        else:
            kwargs["extra_headers"] = headers
    return kwargs


def parse_failover_log_line(raw_line: str) -> dict[str, Any] | None:
    line = raw_line.strip()
    if not line:
        return None
    m = _LOGREAD_LINE_RE.match(line)
    if m:
        ts = m.group("ts")
        msg = m.group("msg").strip()
    else:
        ts = ""
        msg = line

    lower = msg.lower()
    if "node up:" in lower or " up:" in lower:
        level = "up"
    elif "node down" in lower or "no healthy" in lower or " down:" in lower:
        level = "down"
    elif "->" in msg and ("group " in lower or "switch" in lower):
        level = "switch"
    else:
        level = "info"

    return {
        "timestamp": ts,
        "level": level,
        "message": msg,
        "raw": line,
    }


def extract_clash_secret_from_store(store: Any, overlay: dict[str, Any] | None = None) -> str:
    """Read optional experimental.clash_api.secret from sing-box overlay in SECRETS_DIR."""
    try:
        if overlay is None:
            overlay = store.load_singbox_overlay() or {}
        if isinstance(overlay, dict):
            exp = overlay.get("experimental") or {}
            if isinstance(exp, dict):
                capi = exp.get("clash_api") or {}
                if isinstance(capi, dict):
                    return str(capi.get("secret") or "").strip()
    except Exception:
        pass
    return ""


class GatewayDriver(ABC):
    """Abstract base class encapsulating gateway Clash/sing-box/Mihomo API & host control operations."""

    driver_name: str = "abstract"

    def __init__(self, base_url: str, store: Any = None, runtime_settings: Any = None) -> None:
        self._base_url = (base_url or "").strip().rstrip("/")
        self.store = store
        self.runtime_settings = runtime_settings

    def frozen(self, overlay: dict[str, Any] | None = None) -> GatewayDriver:
        """Bind credentials and connection parameters for a single operation."""
        driver = copy(self)
        if self.runtime_settings is not None:
            driver.runtime_settings = self.runtime_settings.snapshot(overlay)
        else:
            driver._clash_secret = extract_clash_secret_from_store(self.store, overlay)
        if isinstance(driver, NativeAgentDriver):
            driver.last_validate_warnings = []
            driver._frozen_token = driver._resolve_control_token()
        return driver

    @property
    def base_url(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.gateway_api_url()
        return self._base_url

    @base_url.setter
    def base_url(self, value: str) -> None:
        self._base_url = (value or "").strip().rstrip("/")

    @property
    def deployment_mode(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.deployment_mode()
        return "pbr_router"

    @property
    def ws_base_url(self) -> str:
        return http_to_ws_url(self.base_url, "") if self.base_url else ""

    @property
    def ssh_available(self) -> bool:
        return False

    @property
    def control_available(self) -> bool:
        return self.ssh_available

    def metadata(self) -> dict[str, Any]:
        """Return safe, non-sensitive gateway metadata for API & UI consumption."""
        return {
            "driver_name": self.driver_name,
            "deployment_mode": self.deployment_mode,
            "base_url": self.base_url,
            "ws_base_url": self.ws_base_url,
            "ssh_available": self.ssh_available,
            "control_available": self.control_available,
        }

    def get_clash_secret(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.gateway_api_secret()
        if hasattr(self, "_clash_secret"):
            return self._clash_secret
        return extract_clash_secret_from_store(self.store)

    def get_clash_headers(self, secret: str | None = None) -> dict[str, str]:
        sec = self.get_clash_secret() if secret is None else secret
        return {"Authorization": f"Bearer {sec}"} if sec else {}

    def build_http_url(self, subpath: str, query_string: str = "") -> str:
        cleaned = subpath.lstrip("/")
        url = f"{self.base_url}/{cleaned}" if cleaned else self.base_url
        if query_string:
            url = f"{url}?{query_string}"
        return url

    def build_ws_url(self, stream_path: str, query_string: str = "") -> str:
        return http_to_ws_url(self.base_url, stream_path, query_string)

    def get_ws_connect_kwargs(self, secret: str | None = None) -> dict[str, Any]:
        return ws_connect_kwargs(self.get_clash_headers(secret=secret))

    async def _get_json(
        self,
        subpath: str,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        headers = self.get_clash_headers()
        url = self.build_http_url(subpath)
        if client is not None:
            resp = await client.get(url, headers=headers)
        else:
            async with httpx.AsyncClient(timeout=timeout, trust_env=False) as owned:
                resp = await owned.get(url, headers=headers)
        if resp.status_code >= 400:
            raise RuntimeError(f"Gateway /{subpath.lstrip('/')} returned HTTP {resp.status_code}")
        data = resp.json()
        return data if isinstance(data, dict) else {}

    async def get_version(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        return await self._get_json("version", client=client, timeout=timeout)

    async def get_proxies(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        return await self._get_json("proxies", client=client, timeout=timeout)

    async def get_connections(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        return await self._get_json("connections", client=client, timeout=timeout)

    async def test_proxy_delay(
        self,
        name: str,
        *,
        url: str = DEFAULT_DELAY_TEST_URL,
        timeout_ms: int = 5000,
        client: httpx.AsyncClient | None = None,
    ) -> dict[str, Any]:
        secret = self.get_clash_secret()
        headers = self.get_clash_headers(secret=secret)
        encoded = quote(name, safe="")
        qs = urlencode({"url": url, "timeout": timeout_ms})
        target = self.build_http_url(f"proxies/{encoded}/delay", qs)
        http_timeout = max(3.0, (timeout_ms / 1000.0) + 2.5)

        async def _do(c: httpx.AsyncClient) -> dict[str, Any]:
            try:
                resp = await c.get(target, headers=headers)
                if resp.status_code == 200:
                    data = resp.json()
                    delay = data.get("delay") if isinstance(data, dict) else None
                    if isinstance(delay, (int, float)) and delay > 0:
                        return {"delay_ms": int(delay)}
                    return {"delay_ms": None, "error": "timeout"}
                try:
                    err_data = resp.json()
                    err_msg = str(err_data.get("message") or f"HTTP {resp.status_code}")
                except Exception:
                    err_msg = f"HTTP {resp.status_code}"
                return {"delay_ms": None, "error": err_msg}
            except Exception as exc:
                return {"delay_ms": None, "error": sanitize_secret(exc, secret)}

        if client is not None:
            return await _do(client)
        async with httpx.AsyncClient(timeout=http_timeout, trust_env=False) as owned:
            return await _do(owned)

    @abstractmethod
    def validate_remote_config(self, singbox_json: str) -> tuple[str, str]:
        """Non-destructively validate sing-box JSON on the remote gateway.

        Returns `(status, detail)` where `status` is one of `"ok"`, `"skipped"`, `"error"`.
        """

    @abstractmethod
    def reload_gateway(self) -> tuple[bool, str]:
        """Reload proxy service on the gateway and wait for API readiness.

        Returns `(ok, detail)`.
        """

    def apply_config(self, singbox_json: str, *, commit_sha: str = "") -> tuple[bool, str]:
        """Apply rendered sing-box config to the gateway.

        Default implementation delegates to `reload_gateway()` for pull-based drivers.
        """
        return self.reload_gateway()

    @abstractmethod
    def get_failover_logs(self, limit: int = 30) -> list[dict[str, Any]]:
        """Retrieve recent failover/gateway health logs (newest first)."""

    @abstractmethod
    def probe_pbr_return(self) -> dict[str, Any]:
        """Non-destructive read-only probe of symmetric PBR return / nftables `pbr_return` / `ip rule`."""


class LegacySSHDriver(GatewayDriver):
    """GatewayDriver using Clash HTTP/WS API + optional SSH control channel."""

    driver_name = "legacy_ssh"

    def __init__(
        self,
        base_url: str,
        *,
        router_ssh: str = "",
        store: Any = None,
        pbr_probe_enabled: bool = True,
        reload_cmd: str = DEFAULT_GATEWAY_RELOAD_CMD,
        local_check_url: str = DEFAULT_GATEWAY_LOCAL_CHECK_URL,
        runtime_settings: Any = None,
        secrets_dir: Path | None = None,
    ) -> None:
        super().__init__(base_url=base_url, store=store, runtime_settings=runtime_settings)
        self._router_ssh = (router_ssh or "").strip()
        self._pbr_probe_enabled = bool(pbr_probe_enabled)
        self._reload_cmd = (reload_cmd or DEFAULT_GATEWAY_RELOAD_CMD).strip()
        self._local_check_url = (local_check_url or DEFAULT_GATEWAY_LOCAL_CHECK_URL).strip()
        self._secrets_dir = Path(secrets_dir).resolve() if secrets_dir is not None else None

    @property
    def secrets_dir(self) -> Path | None:
        if self.runtime_settings is not None:
            return self.runtime_settings.secrets_dir
        if self._secrets_dir is not None:
            return self._secrets_dir
        if self.store is not None and getattr(self.store, "secrets_dir", None):
            return Path(self.store.secrets_dir).resolve()
        return None

    @property
    def router_ssh(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.router_ssh()
        return self._router_ssh

    @router_ssh.setter
    def router_ssh(self, value: str) -> None:
        self._router_ssh = (value or "").strip()

    @property
    def reload_cmd(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.gateway_reload_cmd()
        return self._reload_cmd

    @property
    def local_check_url(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.gateway_local_check_url()
        return self._local_check_url

    @property
    def pbr_probe_enabled(self) -> bool:
        if self.runtime_settings is not None:
            return self.runtime_settings.effective_diag_pbr_probe_enabled()
        return self._pbr_probe_enabled

    @property
    def ssh_available(self) -> bool:
        return bool(self.router_ssh) and self.deployment_mode != "client_only"

    def metadata(self) -> dict[str, Any]:
        base = super().metadata()
        base["pbr_probe_enabled"] = bool(self.ssh_available and self.pbr_probe_enabled)
        return base

    def build_ssh_cmd(
        self,
        remote_cmd: str,
        *,
        connect_timeout: int = 5,
        target_override: str | None = None,
    ) -> list[str]:
        """Build safe OpenSSH argv preferring managed SECRETS_DIR/ssh key & known_hosts with /root/.ssh fallback."""
        raw_target = (self.router_ssh if target_override is None else target_override).strip()
        dest, port = parse_router_ssh(raw_target)
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={connect_timeout}",
        ]
        if port is not None:
            cmd.extend(["-p", str(port)])

        sdir = self.secrets_dir
        if sdir is not None:
            managed_key = sdir / "ssh" / "id_ed25519"
            if managed_key.is_file():
                cmd.extend(["-i", str(managed_key), "-o", "IdentitiesOnly=yes"])
            managed_kh = sdir / "ssh" / "known_hosts"
            if managed_kh.is_file():
                kh_paths = [str(managed_kh)]
                legacy_kh = Path("/root/.ssh/known_hosts")
                if legacy_kh.is_file():
                    kh_paths.append(str(legacy_kh))
                cmd.extend(["-o", f"UserKnownHostsFile={' '.join(kh_paths)}"])

        cmd.extend([dest, remote_cmd])
        return cmd

    def validate_remote_config(self, singbox_json: str) -> tuple[str, str]:
        if self.deployment_mode == "client_only":
            return "skipped", "当前为纯客户端订阅模式，跳过远端网关 sing-box 校验"
        target = self.router_ssh
        if not target:
            return "skipped", "未配置网关 SSH，跳过远端网关 sing-box 校验"
        try:
            proc = subprocess.run(
                self.build_ssh_cmd(
                    'umask 077; tmp=$(mktemp) || exit 1; '
                    "trap 'rm -f \"$tmp\"' EXIT; "
                    'cat > "$tmp" || exit 1; sing-box check -c "$tmp"',
                    connect_timeout=5,
                    target_override=target,
                ),
                input=singbox_json,
                capture_output=True,
                text=True,
                timeout=25,
            )
            if proc.returncode == 0:
                return "ok", f"路由器 {target} sing-box check 通过"
            return "error", f"路由器 sing-box check 失败: {(proc.stderr or proc.stdout).strip()}"
        except Exception as exc:
            return "error", f"路由器 SSH 校验失败（{exc}）"

    def reload_gateway(self) -> tuple[bool, str]:
        if self.deployment_mode == "client_only":
            return False, "当前为纯客户端订阅模式，跳过网关重载"
        target = self.router_ssh
        if not target:
            return False, "未配置网关 SSH，跳过网关重载"
        try:
            reload_cmd = shlex.join(validate_gateway_reload_cmd(self.reload_cmd).split())
            health_url = validate_url_field(self.local_check_url, "健康检查 URL", allow_empty=False,
                                            strip_trailing_slash=False)
            # Authenticate only the gateway's own loopback Clash /version endpoint.
            # A custom health URL must never receive the saved API secret. Pass the
            # header through SSH and curl stdin so it stays out of both argv lists.
            api_port = urlsplit(self.base_url).port
            secret = ""
            if api_port and health_url == f"http://127.0.0.1:{api_port}/version":
                secret = self.get_clash_secret()
            if "\r" in secret or "\n" in secret:
                raise ValueError("网关 Clash API 密钥包含非法换行符")
            read_header = "IFS= read -r header || exit 1; " if secret else ""
            curl = ("""printf '%s\\n' "$header" | curl -fsS --noproxy '*' -H @-"""
                    if secret else "curl -fsS")
            remote_cmd = (
                f"{read_header}{reload_cmd} >/dev/null 2>&1 || exit 1; "
                "for i in $(seq 1 40); do "
                f"code=$({curl} -m2 -o /dev/null -w '%{{http_code}}' -- {shlex.quote(health_url)}) "
                '&& case "$code" in 2??) exit 0;; esac; sleep 1; done; exit 1'
            )
            proc = subprocess.run(
                self.build_ssh_cmd(remote_cmd, connect_timeout=5, target_override=target),
                input=f"Authorization: Bearer {secret}\n" if secret else None,
                capture_output=True,
                text=True,
                timeout=50,
            )
            if proc.returncode == 0:
                return True, "网关服务已重载生效"
            detail = sanitize_secret((proc.stderr or proc.stdout).strip(), secret)
            return False, f"网关重载失败: {detail}"
        except Exception as exc:
            return False, f"网关重载异常: {exc}"

    def get_failover_logs(self, limit: int = 30) -> list[dict[str, Any]]:
        target = self.router_ssh
        if not target or self.deployment_mode == "client_only":
            return []
        now = time.monotonic()
        cached = _FAILOVER_CACHE.get(target)
        if cached and (now - cached[0]) < _FAILOVER_TTL_SEC:
            return cached[1][:limit]

        try:
            proc = subprocess.run(
                self.build_ssh_cmd(
                    f"logread | grep -i failover | tail -n {shlex.quote(str(max(1, min(limit, 200))))}",
                    connect_timeout=4,
                    target_override=target,
                ),
                capture_output=True,
                text=True,
                timeout=8,
            )
            if proc.returncode != 0 and not proc.stdout:
                return cached[1][:limit] if cached else []
            parsed: list[dict[str, Any]] = []
            for raw_line in proc.stdout.splitlines():
                entry = parse_failover_log_line(raw_line)
                if entry:
                    parsed.append(entry)
            parsed.reverse()
            _FAILOVER_CACHE[target] = (now, parsed)
            return parsed[:limit]
        except Exception as exc:
            logger.debug("Gateway SSH failover log fetch failed: %s", exc)
            return cached[1][:limit] if cached else []

    def probe_pbr_return(self) -> dict[str, Any]:
        """Strictly read-only SSH probe for nftables `pbr_return` table & `ip rule` policy routing."""
        mode = self.deployment_mode
        if mode == "client_only":
            return {
                "status": "skipped",
                "summary": "当前为纯客户端订阅模式，无需探测网关对称回程（PBR Return）",
                "details": {
                    "driver": self.driver_name,
                    "deployment_mode": mode,
                    "ssh_configured": bool(self.router_ssh),
                    "pbr_probe_enabled": False,
                },
            }
        target = self.router_ssh
        pbr_enabled = self.pbr_probe_enabled
        if not target or not pbr_enabled:
            if not pbr_enabled and mode == "side_router":
                summary = "当前为传统旁路由模式，默认跳过对称回程探测（可在「系统设置」中手动开启）"
            else:
                summary = "未配置网关 SSH 或已关闭对称回程探测，已跳过"
            return {
                "status": "skipped",
                "summary": summary,
                "details": {
                    "driver": self.driver_name,
                    "deployment_mode": mode,
                    "ssh_configured": bool(target),
                    "pbr_probe_enabled": pbr_enabled,
                },
            }

        cmd = (
            "nft list tables 2>/dev/null; "
            "echo '__PBR_TABLE__'; "
            "nft list table inet pbr_return 2>/dev/null | head -n 40; "
            "echo '__IP_RULE__'; "
            "ip rule show 2>/dev/null | head -n 30"
        )
        try:
            proc = subprocess.run(
                self.build_ssh_cmd(cmd, connect_timeout=4, target_override=target),
                capture_output=True,
                text=True,
                timeout=6,
            )
            if proc.returncode != 0 and not proc.stdout.strip():
                err = (proc.stderr or f"SSH exit code {proc.returncode}").strip()
                return {
                    "status": "error",
                    "summary": f"网关 SSH 探测失败：{err}",
                    "details": {"driver": self.driver_name, "error": err},
                }

            stdout = proc.stdout or ""
            tables_raw = ""
            pbr_table_raw = ""
            ip_rule_raw = ""
            if "__PBR_TABLE__" in stdout:
                tables_raw, rest = stdout.split("__PBR_TABLE__", 1)
                if "__IP_RULE__" in rest:
                    pbr_table_raw, ip_rule_raw = rest.split("__IP_RULE__", 1)
                else:
                    pbr_table_raw = rest
            else:
                tables_raw = stdout

            tables = [line.strip() for line in tables_raw.splitlines() if line.strip()]
            pbr_lines = [line.rstrip() for line in pbr_table_raw.splitlines() if line.strip()]
            ip_rules = [line.strip() for line in ip_rule_raw.splitlines() if line.strip()]

            has_pbr_table = any("pbr_return" in t for t in tables) or bool(pbr_lines)
            pbr_ip_rules = [
                r for r in ip_rules
                if any(tok in r.lower() for tok in ("fwmark", "lookup", "from "))
                and "lookup main" not in r.lower()
                and "lookup local" not in r.lower()
                and "lookup default" not in r.lower()
            ]

            details = {
                "driver": self.driver_name,
                "pbr_return_table_present": has_pbr_table,
                "nft_tables_count": len(tables),
                "pbr_table_preview": pbr_lines[:12],
                "policy_ip_rules": pbr_ip_rules[:12],
                "total_ip_rules": len(ip_rules),
            }

            if has_pbr_table and pbr_ip_rules:
                return {
                    "status": "ok",
                    "summary": f"已检测到 nftables pbr_return 表及 {len(pbr_ip_rules)} 条策略路由规则",
                    "details": details,
                }
            if has_pbr_table:
                return {
                    "status": "ok",
                    "summary": "已检测到 nftables pbr_return 表（只读校验正常）",
                    "details": details,
                }
            if pbr_ip_rules:
                return {
                    "status": "warn",
                    "summary": f"检测到 {len(pbr_ip_rules)} 条策略路由规则，但未发现 nftables pbr_return 表",
                    "details": details,
                }
            return {
                "status": "warn",
                "summary": "网关可达，但未检测到 pbr_return 表或策略回程规则",
                "details": details,
            }
        except subprocess.TimeoutExpired:
            return {
                "status": "error",
                "summary": "网关 SSH 对称回程探测超时",
                "details": {"driver": self.driver_name, "error": "SSH timeout"},
            }
        except Exception as exc:
            return {
                "status": "error",
                "summary": f"对称回程探测异常：{exc}",
                "details": {"driver": self.driver_name, "error": str(exc)},
            }

    def probe_singbox_overlay(
        self,
        *,
        target_override: str | None = None,
        timeout: int = 8,
    ) -> dict[str, Any]:
        """Read-only BusyBox-compatible SSH probe for active sing-box ports & cache path."""
        target = (self.router_ssh if target_override is None else target_override).strip()
        if not target:
            return overlay_detect_error("请先配置网关 SSH 地址")

        known_secrets = tuple(
            s for s in (self.get_clash_secret(), extract_clash_secret_from_store(self.store)) if s
        )
        ssh_cmd = self.build_ssh_cmd(
            _REMOTE_OVERLAY_PROBE_CMD,
            connect_timeout=min(6, max(1, timeout)),
            target_override=target,
        )
        try:
            proc = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return overlay_detect_error(f"SSH 自动探测超时（{timeout} 秒），请检查网关连通性")
        except Exception as exc:
            return overlay_detect_error(f"SSH 探测执行异常：{redact_secrets(exc, *known_secrets)}")

        stdout = proc.stdout or ""
        marker = "POLICYGATE_CFG_PATH="
        if marker in stdout:
            _prefix, after_marker = stdout.split(marker, 1)
            cfg_line, _, raw_json = after_marker.partition("\n")
            cfg_path = cfg_line.strip()
            if raw_json.strip():
                return parse_singbox_config_overlay(raw_json, config_path=cfg_path)
            return overlay_detect_error(
                f"已定位配置文件 {cfg_path or ''}，但未能读取到配置内容",
                config_path=cfg_path or None,
            )

        if "POLICYGATE_CFG_MISSING" in stdout:
            return overlay_detect_error(
                "已在网关执行探测，但未找到运行中的 sing-box 配置文件（已检查常见路径）"
            )

        if proc.returncode != 0:
            err_raw = (proc.stderr or proc.stdout or f"SSH exit code {proc.returncode}").strip()
            err_clean = redact_secrets(err_raw, *known_secrets)
            return overlay_detect_error(f"SSH 探测失败：{err_clean}")

        return overlay_detect_error("未能从网关读取到有效的 sing-box 配置")

    def probe_singbox_version(
        self,
        *,
        target_override: str | None = None,
        timeout: int = 8,
    ) -> dict[str, Any]:
        """Strictly read-only SSH probe for full `sing-box version` output (preserving `Tags:` line)."""
        from .kernel_capabilities import parse_singbox_version_output

        target = (self.router_ssh if target_override is None else target_override).strip()
        if not target:
            return {
                "ok": False,
                "version": None,
                "raw": "",
                "tags": [],
                "tags_known": False,
                "error": "未配置网关 SSH 地址",
            }
        known_secrets = tuple(
            s for s in (self.get_clash_secret(), extract_clash_secret_from_store(self.store)) if s
        )
        ssh_cmd = self.build_ssh_cmd(
            _REMOTE_SINGBOX_VERSION_CMD,
            connect_timeout=min(5, max(1, timeout)),
            target_override=target,
        )
        try:
            proc = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "version": None,
                "raw": "",
                "tags": [],
                "tags_known": False,
                "error": f"SSH 探测 sing-box 版本超时（{timeout} 秒）",
            }
        except Exception as exc:
            return {
                "ok": False,
                "version": None,
                "raw": "",
                "tags": [],
                "tags_known": False,
                "error": f"SSH 探测 sing-box 版本异常：{redact_secrets(exc, *known_secrets)}",
            }

        stdout = (proc.stdout or "").strip()
        if "POLICYGATE_SINGBOX_MISSING" in stdout:
            return {
                "ok": False,
                "version": None,
                "raw": stdout,
                "tags": [],
                "tags_known": False,
                "error": "远端网关未找到 sing-box 可执行文件",
            }
        if proc.returncode != 0 and not stdout:
            err_raw = (proc.stderr or f"SSH exit code {proc.returncode}").strip()
            return {
                "ok": False,
                "version": None,
                "raw": "",
                "tags": [],
                "tags_known": False,
                "error": f"SSH 探测失败：{redact_secrets(err_raw, *known_secrets)}",
            }

        parsed = parse_singbox_version_output(stdout)
        if not parsed.get("version"):
            return {
                "ok": False,
                "version": None,
                "raw": stdout,
                "tags": parsed.get("tags") or [],
                "tags_known": bool(parsed.get("tags_known", False)),
                "error": "未能从 sing-box version 输出中解析版本号",
            }
        return {
            "ok": True,
            "version": parsed["version"],
            "raw": parsed["raw"],
            "tags": parsed["tags"],
            "tags_known": parsed["tags_known"],
            "error": None,
        }


class BuiltinDNSError(RuntimeError):
    """Control transport unavailable or gateway-ctl rejected the operation."""


class NativeAgentDriver(GatewayDriver):
    """GatewayDriver talking to the containerized `gateway-ctl` daemon via UDS or HTTP + Bearer token.

    Supported `gateway-ctl` `/v1/*` endpoints:
      - `GET  /v1/healthz`      -> daemon readiness & sing-box process status (`get_gateway_health`)
      - `GET  /v1/info`         -> version, capabilities, active config overlay (`get_gateway_info`)
      - `POST /v1/validate`     -> non-destructive `sing-box check` (`validate_remote_config`)
      - `POST /v1/apply`        -> atomic config apply with LKG auto-rollback (`apply_config`)
      - `POST /v1/reload`       -> validate & reload active config (`reload_gateway`)
      - `POST /v1/rollback`     -> restore LKG backup & restart (`rollback_gateway`)
      - `GET  /v1/logs`         -> in-memory ring-buffer logs (`get_failover_logs`)
      - `GET  /v1/diagnostics`  -> read-only dataplane / sysctl / PBR inspection (`probe_pbr_return`)

    Clash HTTP & WebSocket endpoints remain directly accessible via `base_url`.
    """

    driver_name = "native_agent"

    def __init__(
        self,
        base_url: str,
        *,
        control_socket: str = "",
        control_url: str = "",
        control_token: str = "",
        control_token_file: str = "/run/secrets/gateway-ctl/token",
        store: Any = None,
        runtime_settings: Any = None,
        request_timeout: float = 20.0,
    ) -> None:
        super().__init__(base_url=base_url, store=store, runtime_settings=runtime_settings)
        self._control_socket = (control_socket or "").strip()
        self._control_url = (control_url or "").strip().rstrip("/")
        self._control_token = (control_token or "").strip()
        self.control_token_file = (control_token_file or "").strip()
        self.request_timeout = float(request_timeout)
        self.last_validate_warnings: list[str] = []

    @property
    def control_socket(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.gateway_ctl_socket()
        return self._control_socket

    @control_socket.setter
    def control_socket(self, value: str) -> None:
        self._control_socket = (value or "").strip()

    @property
    def control_url(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.gateway_ctl_url()
        return self._control_url

    @control_url.setter
    def control_url(self, value: str) -> None:
        self._control_url = (value or "").strip().rstrip("/")

    @property
    def control_token(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.gateway_ctl_token()
        return self._control_token

    @control_token.setter
    def control_token(self, value: str) -> None:
        self._control_token = (value or "").strip()

    def _use_http_control(self) -> bool:
        return not bool(self.control_socket)

    @property
    def is_uds_transport(self) -> bool:
        return bool(self.control_socket) and not self._use_http_control()

    @property
    def control_available(self) -> bool:
        return self.deployment_mode != "client_only" and bool(self.control_socket or self.control_url)

    @property
    def control_endpoint(self) -> str:
        if self._use_http_control() and self.control_url:
            return self.control_url
        if self.control_socket:
            return f"unix://{self.control_socket}"
        if self.control_url:
            return self.control_url
        return f"unix://{DEFAULT_GATEWAY_CTL_SOCKET}"

    def _resolve_control_token(self) -> str:
        if hasattr(self, "_frozen_token"):
            return self._frozen_token
        tok = self.control_token
        if tok:
            return tok
        if self._use_http_control():
            return ""
        if self.runtime_settings is not None:
            file_tok = self.runtime_settings.gateway_ctl_token_from_file()
            if file_tok:
                return file_tok
        candidates: list[Path] = []
        if self.control_token_file:
            candidates.append(Path(self.control_token_file))
        if self.store is not None and getattr(self.store, "secrets_dir", None):
            candidates.append(Path(self.store.secrets_dir) / "gateway-ctl.token")
        for path in candidates:
            try:
                if path.is_file():
                    file_tok = path.read_text(encoding="utf-8").strip()
                    if file_tok:
                        return file_tok
            except OSError:
                continue
        return ""

    def _make_control_client(self, timeout: float) -> httpx.Client:
        if not self._use_http_control() and self.control_socket:
            transport = httpx.HTTPTransport(uds=self.control_socket)
            return httpx.Client(
                transport=transport,
                base_url="http://gateway-ctl.local",
                timeout=timeout,
                trust_env=False,
            )
        return httpx.Client(
            base_url=self.control_url,
            timeout=timeout,
            trust_env=False,
        )

    def _request_control(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> tuple[int, dict[str, Any] | None, str]:
        if not self.control_socket and not self.control_url:
            return 0, None, "未配置 gateway-ctl 控制口（GATEWAY_CTL_SOCKET 或 GATEWAY_CTL_URL）"

        token = self._resolve_control_token()
        extra_secs: list[str] = []
        if token:
            extra_secs.append(token)
        clash_sec = self.get_clash_secret()
        if clash_sec:
            extra_secs.append(clash_sec)
        if isinstance(json_body, dict):
            kpem = json_body.get("key_pem")
            if isinstance(kpem, str) and kpem:
                extra_secs.append(kpem)
                for ln in kpem.splitlines():
                    s_ln = ln.strip()
                    if len(s_ln) >= 16 and not s_ln.startswith("-----"):
                        extra_secs.append(s_ln)
        known_secrets = tuple(extra_secs)
        headers: dict[str, str] = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        req_timeout = timeout if timeout is not None else self.request_timeout
        try:
            with self._make_control_client(req_timeout) as client:
                resp = client.request(
                    method=method,
                    url=path,
                    headers=headers,
                    json=json_body,
                    params=params,
                )
        except httpx.TimeoutException as exc:
            return 0, None, f"gateway-ctl 请求超时：{redact_secrets(exc, *known_secrets)}"
        except Exception as exc:
            return 0, None, f"无法连接 gateway-ctl（{self.control_endpoint}）：{redact_secrets(exc, *known_secrets)}"

        data: dict[str, Any] | None = None
        try:
            parsed = resp.json()
            if isinstance(parsed, dict):
                data = parsed
        except Exception:
            data = None

        err_msg = ""
        if data is not None and data.get("error"):
            err_msg = redact_secrets(str(data.get("error")), *known_secrets)
        elif resp.status_code >= 400:
            body_preview = redact_secrets((resp.text or "").strip()[:300], *known_secrets)
            err_msg = body_preview or f"HTTP {resp.status_code}"

        return resp.status_code, data, err_msg

    def metadata(self) -> dict[str, Any]:
        base = super().metadata()
        base["control_endpoint"] = self.control_endpoint
        base["control_token_configured"] = bool(self._resolve_control_token())
        base["is_uds_transport"] = self.is_uds_transport
        return base

    def _dns_request(self, method: str, endpoint: str, **kwargs: Any) -> dict[str, Any]:
        code, data, error = self._request_control(method, f"/v1/dns/{endpoint}", **kwargs)
        if code in (400, 409, 422):
            raise ValueError(error or "内置 DNS 参数无效")
        if not 200 <= code < 300 or data is None or data.get("ok") is False:
            raise BuiltinDNSError(error or "内置 DNS 接口不可用")
        return data

    def get_builtin_dns_status(self) -> dict[str, Any]:
        return self._dns_request("GET", "status", timeout=min(2.0, self.request_timeout))

    def get_builtin_dns_querylog(
        self, *, limit: int = 100, search: str = "", status: str = "", older_than: str = "",
    ) -> dict[str, Any]:
        return self._dns_request("GET", "querylog", params={
            "limit": limit, "search": search, "status": status, "older_than": older_than,
        })

    def list_builtin_dns_rewrites(self) -> dict[str, Any]:
        return self._dns_request("GET", "rewrites")

    def add_builtin_dns_rewrite(self, domain: str, answer: str) -> dict[str, Any]:
        return self._dns_request("POST", "rewrites", json_body={"domain": domain, "answer": answer})

    def update_builtin_dns_rewrite(self, target: dict[str, Any], update: dict[str, Any]) -> dict[str, Any]:
        return self._dns_request("PUT", "rewrites", json_body={"target": target, "update": update})

    def delete_builtin_dns_rewrite(self, domain: str, answer: str) -> dict[str, Any]:
        return self._dns_request("DELETE", "rewrites", json_body={"domain": domain, "answer": answer})

    def clear_builtin_dns_cache(self) -> dict[str, Any]:
        return self._dns_request("POST", "cache/clear")

    def get_remote_access_status(self) -> dict[str, Any]:
        """Read-only UDS+Bearer capability & active generation query against gateway-ctl."""
        if self.deployment_mode == "client_only":
            return {
                "ok": False,
                "managed_remote_access_supported": False,
                "error_code": "RA_CLIENT_ONLY_UNSUPPORTED",
            }
        if not self.is_uds_transport:
            return {
                "ok": False,
                "managed_remote_access_supported": False,
                "error_code": "RA_UDS_TRANSPORT_REQUIRED",
            }
        status, data, _err = self._request_control("GET", "/v1/remote-access/status", timeout=6.0)
        if status == 200 and isinstance(data, dict):
            res = dict(data)
            res.setdefault("ok", True)
            return res
        if status == 404:
            return {
                "ok": False,
                "managed_remote_access_supported": False,
                "error_code": "RA_GATEWAY_CAPABILITY_MISSING",
            }
        if status in (401, 403):
            code = str((data or {}).get("error_code") or "GW_AUTH_FAILED")
            return {
                "ok": False,
                "managed_remote_access_supported": False,
                "error_code": code,
            }
        return {
            "ok": False,
            "managed_remote_access_supported": False,
            "error_code": "GW_UNREACHABLE",
        }

    def preflight_remote_access(self, payload: dict[str, Any]) -> dict[str, Any]:
        """UDS+Bearer preflight check against gateway-ctl (/v1/remote-access/preflight)."""
        if self.deployment_mode == "client_only":
            return {"ok": False, "error_code": "RA_CLIENT_ONLY_UNSUPPORTED"}
        if not self.is_uds_transport:
            return {"ok": False, "error_code": "RA_UDS_TRANSPORT_REQUIRED"}
        status, data, _err = self._request_control(
            "POST",
            "/v1/remote-access/preflight",
            json_body=payload,
            timeout=10.0,
        )
        if status == 200 and isinstance(data, dict):
            return dict(data)
        if status == 404:
            return {"ok": False, "error_code": "RA_GATEWAY_CAPABILITY_MISSING"}
        if status in (401, 403):
            return {"ok": False, "error_code": str((data or {}).get("error_code") or "GW_AUTH_FAILED")}
        return {"ok": False, "error_code": str((data or {}).get("error_code") or "GW_UNREACHABLE")}

    def probe_remote_access_endpoint(self, endpoint_id: str) -> dict[str, Any]:
        """UDS+Bearer SSRF-locked local TLS/SNI probe for a published endpoint (/v1/remote-access/probe)."""
        if self.deployment_mode == "client_only":
            return {"ok": False, "handshake_ok": False, "error_code": "RA_CLIENT_ONLY_UNSUPPORTED"}
        if not self.is_uds_transport:
            return {"ok": False, "handshake_ok": False, "error_code": "RA_UDS_TRANSPORT_REQUIRED"}
        status, data, _err = self._request_control(
            "POST",
            "/v1/remote-access/probe",
            json_body={"endpoint_id": str(endpoint_id).strip()},
            timeout=10.0,
        )
        if status in (200, 400, 404) and isinstance(data, dict):
            return dict(data)
        if status in (401, 403):
            return {
                "ok": False,
                "handshake_ok": False,
                "error_code": str((data or {}).get("error_code") or "GW_AUTH_FAILED"),
            }
        return {"ok": False, "handshake_ok": False, "error_code": "GW_UNREACHABLE"}

    def refresh_remote_access_cert(self) -> dict[str, Any]:
        """UDS+Bearer trigger for manual Mode A certificate check & hot reload."""
        if self.deployment_mode == "client_only":
            return {"ok": False, "error_code": "RA_CLIENT_ONLY_UNSUPPORTED"}
        if not self.is_uds_transport:
            return {"ok": False, "error_code": "RA_UDS_TRANSPORT_REQUIRED"}
        status, data, _err = self._request_control(
            "POST",
            "/v1/remote-access/cert-refresh",
            json_body={},
            timeout=20.0,
        )
        if status == 200 and isinstance(data, dict):
            return dict(data)
        if status == 404:
            return {"ok": False, "error_code": "RA_GATEWAY_CAPABILITY_MISSING"}
        return {"ok": False, "error_code": str((data or {}).get("error_code") or "GW_UNREACHABLE")}

    def stage_managed_cert(self, payload: dict[str, Any]) -> dict[str, Any]:
        """UDS+Bearer ONLY atomic staging for a Mode B production certificate (/v1/remote-access/certs/stage-managed)."""
        if self.deployment_mode == "client_only":
            return {"ok": False, "error_code": "RA_CLIENT_ONLY_UNSUPPORTED"}
        if not self.is_uds_transport:
            return {"ok": False, "error_code": "RA_UDS_TRANSPORT_REQUIRED"}
        src_gen = str(payload.get("source_generation") or "").strip().lower()
        if src_gen.startswith(("acme-stg-", "staging")) or "-staging-" in src_gen:
            return {"ok": False, "error_code": "RA_ACME_STAGING_CERT_FORBIDDEN"}
        status, data, _err = self._request_control(
            "POST",
            "/v1/remote-access/certs/stage-managed",
            json_body=payload,
            timeout=15.0,
        )
        if status in (200, 400, 409, 413, 422, 500) and isinstance(data, dict):
            return dict(data)
        if status == 404:
            return {"ok": False, "error_code": "RA_GATEWAY_CAPABILITY_MISSING"}
        if status in (401, 403):
            return {"ok": False, "error_code": str((data or {}).get("error_code") or "GW_AUTH_FAILED")}
        return {"ok": False, "error_code": str((data or {}).get("error_code") or "GW_UNREACHABLE")}

    def install_managed_cert(self, payload: dict[str, Any]) -> dict[str, Any]:
        """UDS+Bearer ONLY atomic hot-reload delivery for a renewed Mode B production cert (/v1/remote-access/certs/install-managed)."""
        if self.deployment_mode == "client_only":
            return {"ok": False, "error_code": "RA_CLIENT_ONLY_UNSUPPORTED"}
        if not self.is_uds_transport:
            return {"ok": False, "error_code": "RA_UDS_TRANSPORT_REQUIRED"}
        src_gen = str(payload.get("source_generation") or "").strip().lower()
        if src_gen.startswith(("acme-stg-", "staging")) or "-staging-" in src_gen:
            return {"ok": False, "error_code": "RA_ACME_STAGING_CERT_FORBIDDEN"}
        status, data, _err = self._request_control(
            "POST",
            "/v1/remote-access/certs/install-managed",
            json_body=payload,
            timeout=30.0,
        )
        if status in (200, 400, 408, 409, 413, 422, 500, 503) and isinstance(data, dict):
            return dict(data)
        if status == 404:
            return {"ok": False, "error_code": "RA_GATEWAY_CAPABILITY_MISSING"}
        if status in (401, 403):
            return {"ok": False, "error_code": str((data or {}).get("error_code") or "GW_AUTH_FAILED")}
        return {"ok": False, "error_code": str((data or {}).get("error_code") or "GW_UNREACHABLE")}

    def probe_wan(self) -> dict[str, Any]:
        """UDS+Bearer ONLY direct WAN probe against local gateway-ctl (/v1/remote-access/wan-probe)."""
        if self.deployment_mode == "client_only":
            return {"ok": False, "error_code": "RA_CLIENT_ONLY_UNSUPPORTED"}
        if not self.is_uds_transport:
            return {"ok": False, "error_code": "RA_UDS_TRANSPORT_REQUIRED"}
        status, data, _err = self._request_control(
            "GET",
            "/v1/remote-access/wan-probe",
            timeout=12.0,
        )
        if status == 200 and isinstance(data, dict):
            res = dict(data)
            res.setdefault("ok", True)
            return res
        if status == 404:
            return {"ok": False, "error_code": "RA_GATEWAY_CAPABILITY_MISSING"}
        if status == 429:
            out: dict[str, Any] = {
                "ok": False,
                "error_code": str((data or {}).get("error_code") or "RA_WAN_PROBE_RATE_LIMITED"),
            }
            if isinstance(data, dict) and data.get("retry_after") is not None:
                out["retry_after"] = data["retry_after"]
            return out
        if status in (401, 403):
            return {"ok": False, "error_code": str((data or {}).get("error_code") or "GW_AUTH_FAILED")}
        return {"ok": False, "error_code": str((data or {}).get("error_code") or "GW_UNREACHABLE")}

    def get_gateway_health(self) -> dict[str, Any]:
        if not self.control_available:
            return {
                "ok": False,
                "status": "unconfigured",
                "error": "未配置 gateway-ctl 控制口",
            }
        status, data, err = self._request_control("GET", "/v1/healthz", timeout=5.0)
        if status in (200, 503) and data is not None:
            return data
        if status in (401, 403):
            return {"ok": False, "status": "unauthorized", "error": "gateway-ctl 鉴权失败（请检查 Bearer Token）"}
        return {"ok": False, "status": "unreachable", "error": err or f"HTTP {status}"}

    def get_gateway_info(self) -> dict[str, Any]:
        if not self.control_available:
            return {"ok": False, "error": "未配置 gateway-ctl 控制口"}
        status, data, err = self._request_control("GET", "/v1/info", timeout=8.0)
        if status == 200 and data is not None:
            result = dict(data)
            result.setdefault("ok", True)
            return result
        if status in (401, 403):
            return {"ok": False, "error": "gateway-ctl 鉴权失败（请检查 Bearer Token）"}
        return {"ok": False, "error": err or f"获取网关信息失败（HTTP {status}）"}

    def probe_singbox_overlay(self) -> dict[str, Any]:
        """Zero-SSH native probe via `GET /v1/info` and `GET /v1/healthz`."""
        info = self.get_gateway_info()
        if not info.get("ok"):
            err_res = overlay_detect_error(str(info.get("error") or "无法连接原生网关控制口"))
            err_res["driver"] = self.driver_name
            return err_res

        health = self.get_gateway_health()
        singbox_info = info.get("singbox") if isinstance(info.get("singbox"), dict) else {}
        active_cfg = info.get("active_config") if isinstance(info.get("active_config"), dict) else {}
        ov = active_cfg.get("overlay") if isinstance(active_cfg.get("overlay"), dict) else {}

        tproxy_port = _valid_listen_port(ov.get("tproxy_port"))
        dns_port = _valid_listen_port(ov.get("dns_port"))
        mixed_port = _valid_listen_port(ov.get("mixed_port"))
        clash_api_listen = str(ov.get("clash_api_listen") or "").strip() or None
        clash_api_secret_set = bool(ov.get("clash_api_secret_set", False))
        cache_file_path = str(ov.get("cache_file_path") or "").strip() or "/var/lib/policygate-gateway/cache.db"
        cfg_path = str(active_cfg.get("path") or "").strip() or "/var/lib/policygate-gateway/config.json"

        raw_tags = singbox_info.get("tags")
        tags = [str(t).strip() for t in raw_tags if str(t).strip()] if isinstance(raw_tags, list) else []
        capabilities = singbox_info.get("capabilities") if isinstance(singbox_info.get("capabilities"), dict) else {}

        return {
            "ok": True,
            "driver": self.driver_name,
            "config_path": cfg_path,
            "preset": "native_gateway",
            "tproxy_port": tproxy_port or 7895,
            "dns_port": dns_port or 1053,
            "mixed_port": mixed_port or 7890,
            "clash_api_listen": clash_api_listen or "127.0.0.1:9095",
            "clash_api_secret_set": clash_api_secret_set,
            "cache_file_path": cache_file_path,
            "singbox_version": str(singbox_info.get("version") or "").strip() or None,
            "singbox_tags": tags,
            "capabilities": capabilities,
            "network_mode": str(info.get("network_mode") or "").strip() or None,
            "proxy_engine": str(info.get("proxy_engine") or "").strip() or None,
            "agent_version": str(info.get("agent_version") or "").strip() or None,
            "arch": str(info.get("arch") or "").strip() or None,
            "lkg_available": bool(active_cfg.get("lkg_available", False)),
            "commit_sha": str(active_cfg.get("commit_sha") or "").strip(),
            "health": health if isinstance(health, dict) else None,
            "error": None,
        }

    def validate_remote_config(
        self,
        singbox_json: str,
        *,
        managed_remote_access: bool = False,
        revoked_users: list[str] | None = None,
        cert_binding: dict[str, Any] | None = None,
    ) -> tuple[str, str]:
        self.last_validate_warnings = []
        if self.deployment_mode == "client_only":
            return "skipped", "当前为纯客户端订阅模式，跳过原生网关 sing-box 校验"
        if not self.control_available:
            return "skipped", "未配置 gateway-ctl 控制口，跳过原生网关 sing-box 校验"

        body: dict[str, Any] = {"config_json": singbox_json, "substitute_missing_certs": False}
        if managed_remote_access:
            body["managed_remote_access"] = True
        if revoked_users:
            body["revoked_users"] = list(revoked_users)
        if cert_binding:
            body["cert_binding"] = dict(cert_binding)

        status, data, err = self._request_control(
            "POST",
            "/v1/validate",
            json_body=body,
            timeout=max(20.0, self.request_timeout),
        )
        if status in (401, 403):
            return "error", "gateway-ctl 鉴权失败（请检查控制面 Bearer Token）"
        if status == 200 and data is not None:
            raw_warns = data.get("warnings")
            if isinstance(raw_warns, list):
                self.last_validate_warnings = [
                    sanitize_sensitive_text(str(w).strip()) for w in raw_warns if str(w).strip()
                ]
            if data.get("ok"):
                ver = str(data.get("singbox_version") or "").strip()
                ver_label = f"sing-box {ver}" if ver and ver != "unknown" else "sing-box"
                return "ok", f"原生网关 {ver_label} 校验通过"
            err_code = str(data.get("error_code") or "").strip()
            if managed_remote_access:
                return "error", f"[{err_code or 'VAL_SINGBOX_FAILED'}] 原生网关受管配置校验未通过"
            detail = sanitize_sensitive_text(err or "未知校验错误")
            return "error", f"原生网关 sing-box 校验失败: {detail}"
        if managed_remote_access:
            return "error", "[VAL_SINGBOX_FAILED] 原生网关校验请求失败"
        return "error", f"原生网关校验请求失败: {sanitize_sensitive_text(err or f'HTTP {status}')}"

    def apply_config_detailed(
        self,
        singbox_json: str,
        *,
        commit_sha: str = "",
        generation: str = "",
        expected_active_sha256: str = "",
        managed_remote_access: bool = False,
        revoked_users: list[str] | None = None,
        cert_binding: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self.deployment_mode == "client_only":
            return {
                "ok": False,
                "applied": False,
                "rolled_back": False,
                "status_code": 0,
                "active_sha256": "",
                "generation": "",
                "applied_at": None,
                "pid": None,
                "error_code": "RA_CLIENT_ONLY_UNSUPPORTED",
                "detail": "当前为纯客户端订阅模式，跳过原生网关配置下发",
                "transport_uncertain": False,
            }
        if not self.control_available:
            return {
                "ok": False,
                "applied": False,
                "rolled_back": False,
                "status_code": 0,
                "active_sha256": "",
                "generation": "",
                "applied_at": None,
                "pid": None,
                "error_code": "GW_UNREACHABLE",
                "detail": "未配置 gateway-ctl 控制口，跳过原生网关配置下发",
                "transport_uncertain": False,
            }

        body: dict[str, Any] = {
            "config_json": singbox_json,
            "commit_sha": commit_sha,
            "verify_timeout_sec": 10,
        }
        if generation:
            body["generation"] = generation
        if expected_active_sha256:
            body["expected_active_sha256"] = expected_active_sha256
        if managed_remote_access:
            body["managed_remote_access"] = True
        if revoked_users:
            body["revoked_users"] = list(revoked_users)
        if cert_binding:
            body["cert_binding"] = dict(cert_binding)

        status, data, err = self._request_control(
            "POST",
            "/v1/apply",
            json_body=body,
            timeout=max(25.0, self.request_timeout),
        )
        safe_err = sanitize_sensitive_text(err)
        err_code = str((data or {}).get("error_code") or "").strip()
        active_sha = str((data or {}).get("active_sha256") or "").strip()
        resp_gen = str((data or {}).get("generation") or "").strip()
        applied_at = (data or {}).get("applied_at")
        pid = (data or {}).get("pid")
        rolled_back = bool((data or {}).get("rolled_back", False))

        if status == 0:
            return {
                "ok": False,
                "applied": False,
                "rolled_back": False,
                "status_code": 0,
                "active_sha256": "",
                "generation": "",
                "applied_at": None,
                "pid": None,
                "error_code": "GW_TRANSPORT_UNCERTAIN",
                "detail": "原生网关响应中断或超时，状态待对账" if managed_remote_access else f"原生网关配置应用失败：{safe_err or 'HTTP 0'}",
                "transport_uncertain": True,
            }
        if status in (401, 403):
            return {
                "ok": False,
                "applied": False,
                "rolled_back": False,
                "status_code": status,
                "active_sha256": active_sha,
                "generation": resp_gen,
                "applied_at": applied_at,
                "pid": pid,
                "error_code": err_code or "GW_AUTH_FAILED",
                "detail": "gateway-ctl 鉴权失败（请检查控制面 Bearer Token）",
                "transport_uncertain": False,
            }
        if status == 409:
            return {
                "ok": False,
                "applied": False,
                "rolled_back": False,
                "status_code": 409,
                "active_sha256": active_sha,
                "generation": resp_gen,
                "applied_at": applied_at,
                "pid": pid,
                "error_code": err_code or "GW_CONFLICT",
                "detail": "原生网关正在执行另一次配置应用，请稍后重试（409 Conflict）",
                "transport_uncertain": False,
            }
        if status == 422:
            detail_422 = (
                f"[{err_code or 'VAL_SINGBOX_FAILED'}] 原生网关预检未通过，线上进程保持运行"
                if managed_remote_access
                else f"原生网关预检未通过，线上进程保持运行：{safe_err or 'sing-box check failed'}"
            )
            return {
                "ok": False,
                "applied": False,
                "rolled_back": False,
                "status_code": 422,
                "active_sha256": active_sha,
                "generation": resp_gen,
                "applied_at": applied_at,
                "pid": pid,
                "error_code": err_code or "VAL_SINGBOX_FAILED",
                "detail": detail_422,
                "transport_uncertain": False,
            }
        if status == 200 and data is not None and data.get("ok"):
            pid_note = f"（PID {pid}）" if pid else ""
            return {
                "ok": True,
                "applied": bool(data.get("applied", True)),
                "rolled_back": rolled_back,
                "status_code": 200,
                "active_sha256": active_sha,
                "generation": resp_gen,
                "applied_at": applied_at,
                "pid": pid,
                "error_code": "",
                "detail": f"原生网关已原子应用配置并探活通过{pid_note}",
                "transport_uncertain": False,
            }
        if rolled_back:
            detail_rb = (
                f"[{err_code or 'RA_GATEWAY_APPLY_FAILED'}] 原生网关新配置探活失败，已自动回滚至 LKG"
                if managed_remote_access
                else f"原生网关新配置探活失败，已自动回滚至 LKG：{safe_err or 'runtime verification failed'}"
            )
            return {
                "ok": False,
                "applied": False,
                "rolled_back": True,
                "status_code": status,
                "active_sha256": active_sha,
                "generation": resp_gen,
                "applied_at": applied_at,
                "pid": pid,
                "error_code": err_code or "RA_GATEWAY_APPLY_FAILED",
                "detail": detail_rb,
                "transport_uncertain": False,
            }
        detail_fail = (
            f"[{err_code or 'RA_GATEWAY_APPLY_FAILED'}] 原生网关配置应用失败"
            if managed_remote_access
            else f"原生网关配置应用失败：{safe_err or f'HTTP {status}'}"
        )
        return {
            "ok": False,
            "applied": False,
            "rolled_back": False,
            "status_code": status,
            "active_sha256": active_sha,
            "generation": resp_gen,
            "applied_at": applied_at,
            "pid": pid,
            "error_code": err_code or "RA_GATEWAY_APPLY_FAILED",
            "detail": detail_fail,
            "transport_uncertain": False,
        }

    def apply_config(self, singbox_json: str, *, commit_sha: str = "") -> tuple[bool, str]:
        res = self.apply_config_detailed(singbox_json, commit_sha=commit_sha)
        return bool(res["ok"]), str(res["detail"])

    def reload_gateway(self) -> tuple[bool, str]:
        if self.deployment_mode == "client_only":
            return False, "当前为纯客户端订阅模式，跳过原生网关重载"
        if not self.control_available:
            return False, "未配置 gateway-ctl 控制口，跳过原生网关重载"

        status, data, err = self._request_control(
            "POST",
            "/v1/reload",
            json_body={"verify_timeout_sec": 10},
            timeout=max(25.0, self.request_timeout),
        )
        if status in (401, 403):
            return False, "gateway-ctl 鉴权失败（请检查控制面 Bearer Token）"
        if status == 409:
            return False, "原生网关正在执行另一次重载操作（409 Conflict）"
        if status == 200 and data is not None and data.get("ok"):
            pid = data.get("pid")
            pid_note = f"（PID {pid}）" if pid else ""
            return True, f"原生网关已重载生效{pid_note}"
        return False, f"原生网关重载失败：{err or f'HTTP {status}'}"

    def rollback_gateway(self) -> tuple[bool, str]:
        if self.deployment_mode == "client_only":
            return False, "当前为纯客户端订阅模式，跳过原生网关回滚"
        if not self.control_available:
            return False, "未配置 gateway-ctl 控制口，跳过原生网关回滚"

        status, data, err = self._request_control(
            "POST",
            "/v1/rollback",
            json_body={"verify_timeout_sec": 10},
            timeout=max(25.0, self.request_timeout),
        )
        if status in (401, 403):
            return False, "gateway-ctl 鉴权失败（请检查控制面 Bearer Token）"
        if status == 404:
            return False, "原生网关不存在可回滚的 LKG 备份配置"
        if status == 409:
            return False, "原生网关正在执行另一次操作（409 Conflict）"
        if status == 200 and data is not None and data.get("ok"):
            pid = data.get("pid")
            pid_note = f"（PID {pid}）" if pid else ""
            return True, f"原生网关已回滚至 LKG 配置并探活通过{pid_note}"
        return False, f"原生网关回滚失败：{err or f'HTTP {status}'}"

    def get_failover_logs(self, limit: int = 30) -> list[dict[str, Any]]:
        if not self.control_available:
            return []
        clamped = max(1, min(int(limit), 500))
        status, data, _err = self._request_control(
            "GET",
            "/v1/logs",
            params={"source": "all", "tail": clamped},
            timeout=6.0,
        )
        if status != 200 or not isinstance(data, dict):
            return []
        raw_entries = data.get("entries")
        if not isinstance(raw_entries, list):
            return []
        result: list[dict[str, Any]] = []
        for item in raw_entries:
            if not isinstance(item, dict):
                continue
            ts = str(item.get("timestamp") or "")
            level = str(item.get("level") or "info")
            msg = str(item.get("message") or "")
            src = str(item.get("source") or "agent")
            result.append(
                {
                    "timestamp": ts,
                    "level": level,
                    "source": src,
                    "message": msg,
                    "raw": f"[{src}] {msg}",
                }
            )
        result.reverse()
        return result[:clamped]

    def probe_pbr_return(self) -> dict[str, Any]:
        mode = self.deployment_mode
        if mode == "client_only":
            return {
                "status": "skipped",
                "summary": "当前为纯客户端订阅模式，无需探测网关对称回程（PBR Return）",
                "details": {
                    "driver": self.driver_name,
                    "deployment_mode": mode,
                    "control_endpoint": self.control_endpoint,
                },
            }
        if not self.control_available:
            return {
                "status": "skipped",
                "summary": "未配置 gateway-ctl 控制口，已跳过原生网关诊断探测",
                "details": {
                    "driver": self.driver_name,
                    "deployment_mode": mode,
                    "control_endpoint": self.control_endpoint,
                },
            }

        status, data, err = self._request_control("GET", "/v1/diagnostics", timeout=8.0)
        if status in (401, 403):
            return {
                "status": "error",
                "summary": "gateway-ctl 鉴权失败（请检查控制面 Bearer Token）",
                "details": {"driver": self.driver_name, "error": "unauthorized"},
            }
        if status != 200 or not isinstance(data, dict):
            return {
                "status": "error",
                "summary": f"原生网关诊断探测失败：{err or f'HTTP {status}'}",
                "details": {"driver": self.driver_name, "error": err or f"HTTP {status}"},
            }

        pbr = data.get("pbr_return") if isinstance(data.get("pbr_return"), dict) else {}
        dataplane = data.get("dataplane") if isinstance(data.get("dataplane"), dict) else {}
        sysctls = data.get("sysctls") if isinstance(data.get("sysctls"), dict) else {}
        pbr_status = str(pbr.get("status") or "warn")
        pbr_summary = str(pbr.get("summary") or "原生网关已完成诊断探测")
        send_redir = dataplane.get("send_redirects_disabled")
        if not isinstance(send_redir, bool):
            sr_all = sysctls.get("send_redirects_all")
            sr_lan = sysctls.get("send_redirects_lan")
            if sr_all is not None or sr_lan is not None:
                send_redir = (sr_all is None or sr_all == 0) and (sr_lan is None or sr_lan == 0)
            else:
                send_redir = None
        details = {
            "driver": self.driver_name,
            "network_mode": data.get("network_mode"),
            "proxy_engine": data.get("proxy_engine"),
            "sysctls": sysctls,
            "dataplane": dataplane,
            "dns_inbound": data.get("dns_inbound"),
            "send_redirects_disabled": send_redir,
            "pbr_return_status": pbr_status,
            "pbr_return_table_present": bool(pbr.get("table_present", False)),
            "pbr_return_rule_present": bool(pbr.get("rule_present", False)),
            "policy_ip_rules": pbr.get("policy_ip_rules") or [],
            "pbr_table_preview": pbr.get("table_preview") or [],
            "packet_counters": pbr.get("packet_counters") or {},
        }
        return {
            "status": pbr_status,
            "summary": pbr_summary,
            "details": details,
        }


def create_gateway_driver(
    settings: Settings,
    store: Any = None,
    runtime_settings: Any = None,
) -> GatewayDriver:
    """Instantiate the configured GatewayDriver from Settings (with optional hot-reloadable RuntimeSettingsStore)."""
    if runtime_settings is not None:
        driver_kind = runtime_settings.effective_gateway_driver()
    else:
        raw_kind = (settings.gateway_driver or "").strip().lower()
        if raw_kind:
            driver_kind = raw_kind
        else:
            has_ctl = bool(
                (settings.gateway_ctl_url or "").strip()
                or (settings.gateway_ctl_socket or "").strip()
                or Path(DEFAULT_GATEWAY_CTL_SOCKET).exists()
            )
            driver_kind = "native_agent" if has_ctl else "legacy_ssh"

    base_url = runtime_settings.gateway_api_url() if runtime_settings is not None else settings.effective_gateway_api_url()
    if driver_kind == "legacy_ssh":
        return LegacySSHDriver(
            base_url=base_url,
            router_ssh=settings.router_ssh,
            store=store,
            pbr_probe_enabled=settings.diag_pbr_probe_enabled,
            reload_cmd=settings.gateway_reload_cmd,
            local_check_url=settings.gateway_local_check_url,
            runtime_settings=runtime_settings,
            secrets_dir=settings.secrets_dir,
        )
    if driver_kind == "native_agent":
        ctl_socket = (
            runtime_settings.gateway_ctl_socket()
            if runtime_settings is not None
            else (settings.gateway_ctl_socket or "")
        )
        ctl_url = (
            runtime_settings.gateway_ctl_url()
            if runtime_settings is not None
            else settings.gateway_ctl_url
        )
        ctl_token = (
            runtime_settings.gateway_ctl_token()
            if runtime_settings is not None
            else settings.gateway_ctl_token
        )
        return NativeAgentDriver(
            base_url=base_url,
            control_socket=ctl_socket,
            control_url=ctl_url,
            control_token=ctl_token,
            control_token_file=settings.gateway_ctl_token_file,
            store=store,
            runtime_settings=runtime_settings,
        )
    raise ValueError(f"Unsupported GATEWAY_DRIVER: {driver_kind!r} (expected 'legacy_ssh' or 'native_agent')")


def refresh_gateway_driver(app_state: Any) -> GatewayDriver:
    """Hot-rebuild and atomically swap `app_state.gateway_driver` without restarting the container."""
    cfg = app_state.settings
    store = getattr(app_state, "store", None)
    rt = getattr(app_state, "runtime_settings", None)
    driver = create_gateway_driver(cfg, store=store, runtime_settings=rt)
    app_state.gateway_driver = driver
    kc = getattr(app_state, "kernel_capabilities", None)
    if kc is not None and hasattr(kc, "invalidate"):
        kc.invalidate()
    return driver
