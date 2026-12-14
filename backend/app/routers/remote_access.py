"""Managed Remote Access Phase 1A/1B REST API routes (/api/remote-access/*)."""
from __future__ import annotations

import asyncio
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body, Header, HTTPException, Query, Request, Response
from pydantic import ValidationError

from ..acme_manager import ACMEError, ACMEManager
from ..auth import verify_write_same_origin
from ..device_registry import _parse_unifi_bool, _sanitize_unifi_error, fetch_unifi_wan_interfaces, parse_unifi_env_full
from ..dns_providers import DNSProviderError, create_dns_provider_adapter, preview_dns_provider_for_fqdn
from ..remote_access import (
    ERROR_CODE_MESSAGES,
    EmergencyDisableRequest,
    IssueDeviceTokenRequest,
    ManagedACMECleanupTxtRequest,
    ManagedACMEIssueRequest,
    ManagedACMERenewNowRequest,
    ManagedDDNSSyncRequest,
    ManagedDNSCredentialsUpdateRequest,
    ManagedVerifyProviderRequest,
    RemoteAccessCheckRequest,
    RemoteAccessDraftUpdateRequest,
    RemoteAccessError,
    RemoteAccessProbeRequest,
    RevokeGrantRequest,
    _extract_port_from_addr,
    build_gateway_preflight_payload,
    build_gateway_stage_managed_payload,
    build_port_forwarding_guide,
    classify_dns_answers_ssrf_safe,
    has_missing_external_cert_source,
    inspect_client_overlay_conflicts,
    inspect_legacy_vmess_inbound,
    normalize_and_validate_fqdn,
    parse_utc_iso,
    reconcile_pending_intent,
    sanitize_sensitive_text,
    validate_grants_against_policy,
    validate_mode_a_cert_source_required,
    validate_overlay_against_remote_access,
    validate_remote_access_against_overlay,
)

router = APIRouter(prefix="/api/remote-access", tags=["remote-access"])


def _raise_ra(code: str, detail: str | None = None, status_code: int = 400) -> None:
    err = RemoteAccessError(code, detail, status_code=status_code)
    raise HTTPException(status_code=err.status_code, detail=err.to_payload())


def _enforce_not_locked(request: Request) -> None:
    store = request.app.state.store
    settings = request.app.state.settings
    if store.remote_access.is_admin_auth_locked(settings):
        raise HTTPException(
            status_code=403,
            detail={
                "code": "RA_ADMIN_AUTH_MISSING",
                "detail": ERROR_CODE_MESSAGES["RA_ADMIN_AUTH_MISSING"],
                "emergency_disable_path": "/api/remote-access/emergency-disable",
            },
        )


def _enforce_write_csrf(request: Request) -> None:
    settings = request.app.state.settings
    auth_enabled = bool(str(settings.admin_auth_token or "").strip())
    if not verify_write_same_origin(request, require_csrf_on_cookie=auth_enabled):
        _raise_ra("RA_CSRF_REJECTED", status_code=403)


async def _enforce_not_locked_async(request: Request) -> None:
    store = request.app.state.store
    settings = request.app.state.settings
    if str(getattr(settings, "admin_auth_token", "") or "").strip():
        return
    locked = await asyncio.to_thread(store.remote_access.is_admin_auth_locked, settings)
    if locked:
        raise HTTPException(
            status_code=403,
            detail={
                "code": "RA_ADMIN_AUTH_MISSING",
                "detail": ERROR_CODE_MESSAGES["RA_ADMIN_AUTH_MISSING"],
                "emergency_disable_path": "/api/remote-access/emergency-disable",
            },
        )


def _enforce_managed_admin_write(request: Request) -> None:
    """Enforce Fail-Closed lock, mandatory non-empty ADMIN_TOKEN, and same-origin/CSRF for Mode B APIs."""
    _enforce_not_locked(request)
    settings = request.app.state.settings
    if not str(settings.admin_auth_token or "").strip():
        _raise_ra("RA_ADMIN_AUTH_REQUIRED", status_code=403)
    _enforce_write_csrf(request)


async def _enforce_managed_admin_write_async(request: Request) -> None:
    """Async event-loop-safe guard for Mode B APIs (offloads Fail-Closed lock check off event loop)."""
    await _enforce_not_locked_async(request)
    settings = request.app.state.settings
    if not str(settings.admin_auth_token or "").strip():
        _raise_ra("RA_ADMIN_AUTH_REQUIRED", status_code=403)
    _enforce_write_csrf(request)


async def _enforce_managed_admin_read_async(request: Request) -> None:
    """Async event-loop-safe read-only guard for Mode B APIs (Fail-Closed lock + mandatory ADMIN_TOKEN)."""
    await _enforce_not_locked_async(request)
    settings = request.app.state.settings
    if not str(settings.admin_auth_token or "").strip():
        _raise_ra("RA_ADMIN_AUTH_REQUIRED", status_code=403)


def _resolve_unifi_env_path(request: Request) -> Path:
    reg = getattr(request.app.state, "device_registry", None)
    if reg is not None and getattr(reg, "unifi_env_path", None) is not None:
        return Path(reg.unifi_env_path)
    settings = getattr(request.app.state, "settings", None)
    if settings is not None:
        eff_fn = getattr(settings, "effective_unifi_env_path", None)
        if callable(eff_fn):
            return Path(eff_fn())
    return Path(request.app.state.store.secrets_dir) / "unifi.env"


def _fetch_unifi_wans_sync(request: Request, unifi_env_path: Path) -> dict[str, Any]:
    ddns_mgr = getattr(request.app.state, "ddns_manager", None)
    fetcher = getattr(ddns_mgr, "_unifi_wan_fetcher", None) if ddns_mgr is not None else None
    if callable(fetcher):
        return fetcher(unifi_env_path)
    return fetch_unifi_wan_interfaces(unifi_env_path)


def _parse_if_match_revision(if_match: str | None) -> int | None:
    if if_match is None:
        return None
    cleaned = if_match.strip()
    if not cleaned:
        return None
    if cleaned.startswith("W/"):
        cleaned = cleaned[2:].strip()
    if cleaned.startswith('"') and cleaned.endswith('"') and len(cleaned) >= 2:
        cleaned = cleaned[1:-1].strip()
    if not cleaned.isdigit():
        _raise_ra("RA_REVISION_CONFLICT", "If-Match 版本头格式无效", status_code=412)
    return int(cleaned)


@router.get("")
def get_remote_access(
    request: Request,
    response: Response,
    probe_gateway: bool = Query(default=False),
) -> dict[str, Any]:
    _enforce_not_locked(request)
    store = request.app.state.store
    settings = request.app.state.settings
    rt = getattr(request.app.state, "runtime_settings", None)
    driver = getattr(request.app.state, "gateway_driver", None)

    reconcile_pending_intent(store, driver)
    state = store.remote_access.build_sanitized_state(
        settings=settings,
        runtime_settings=rt,
        gateway_driver=driver,
        probe_gateway=probe_gateway,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["ETag"] = f'"{state["draft"]["revision"]}"'
    return state


@router.put("")
def put_remote_access(
    payload: RemoteAccessDraftUpdateRequest,
    request: Request,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
) -> dict[str, Any]:
    _enforce_not_locked(request)
    _enforce_write_csrf(request)

    store = request.app.state.store
    settings = request.app.state.settings
    rt = getattr(request.app.state, "runtime_settings", None)
    driver = getattr(request.app.state, "gateway_driver", None)

    header_rev = _parse_if_match_revision(if_match)
    body_rev = payload.expected_revision
    if header_rev is None and body_rev is None:
        _raise_ra("RA_PRECONDITION_REQUIRED", status_code=428)
    if header_rev is not None and body_rev is not None and header_rev != body_rev:
        _raise_ra("RA_REVISION_CONFLICT", "If-Match 与 expected_revision 不一致", status_code=412)
    expected_rev = header_rev if header_rev is not None else int(body_rev)  # type: ignore[arg-type]

    try:
        current_draft = store.remote_access.load_draft()
        candidate = payload.to_config(
            revision=expected_rev,
            existing_takeover=current_draft.legacy_takeover,
        )
        validate_mode_a_cert_source_required(candidate)
    except RemoteAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload()) from exc
    except (ValidationError, ValueError) as exc:
        safe = sanitize_sensitive_text(exc, store.collect_known_secrets())
        _raise_ra("RA_VALIDATION_FAILED", safe, status_code=422)

    if candidate.enabled:
        caps = store.remote_access.evaluate_capabilities(
            settings=settings,
            runtime_settings=rt,
            gateway_driver=driver,
            probe_gateway=False,
        )
        if not caps["ready_to_enable"]:
            first = caps["blocking_reasons"][0]
            status_code = 403 if first["code"] == "RA_ADMIN_AUTH_REQUIRED" else 409
            _raise_ra(first["code"], first["message"], status_code=status_code)

    extra_ports: dict[int, str] = {}
    if rt is not None:
        ctl_url = rt.gateway_ctl_url()
        if ctl_url:
            p = _extract_port_from_addr(ctl_url.split("://", 1)[-1].split("/", 1)[0])
            if p is not None:
                extra_ports[p] = "gateway_ctl_url"

    try:
        validate_remote_access_against_overlay(
            candidate,
            store.load_singbox_overlay(),
            extra_excluded_ports=extra_ports,
        )
        validate_grants_against_policy(candidate, store.read_draft_policy())
        store.remote_access.save_draft(candidate, expected_revision=expected_rev)
    except RemoteAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload()) from exc
    except ValueError as exc:
        safe = sanitize_sensitive_text(exc, store.collect_known_secrets())
        _raise_ra("RA_VALIDATION_FAILED", safe, status_code=422)

    state = store.remote_access.build_sanitized_state(
        settings=settings,
        runtime_settings=rt,
        gateway_driver=driver,
        probe_gateway=False,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["ETag"] = f'"{state["draft"]["revision"]}"'
    return state


@router.post("/grants/{grant_id}/tokens")
def issue_grant_token(
    grant_id: str,
    payload: IssueDeviceTokenRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    _enforce_not_locked(request)
    _enforce_write_csrf(request)
    store = request.app.state.store
    try:
        issued = store.remote_access.issue_device_token(
            grant_id=grant_id,
            target=payload.target,
            expires_in_days=payload.expires_in_days,
            generation_policy=payload.generation_policy,
        )
    except RemoteAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload()) from exc

    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"
    return issued


@router.post("/grants/{grant_id}/revoke")
def revoke_grant(
    grant_id: str,
    request: Request,
    response: Response,
    payload: RevokeGrantRequest = Body(default_factory=RevokeGrantRequest),
) -> dict[str, Any]:
    _enforce_not_locked(request)
    _enforce_write_csrf(request)
    store = request.app.state.store
    try:
        result = store.remote_access.revoke_grant(grant_id, reason=payload.reason)
    except RemoteAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload()) from exc

    response.headers["Cache-Control"] = "no-store"
    return result


@router.delete("/tokens/{token_id}")
def delete_device_token(
    token_id: str,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    _enforce_not_locked(request)
    _enforce_write_csrf(request)
    store = request.app.state.store
    try:
        result = store.remote_access.revoke_token(token_id)
    except RemoteAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload()) from exc

    response.headers["Cache-Control"] = "no-store"
    return result


_PROXY_HEADERS = (
    "x-forwarded-for",
    "x-real-ip",
    "forwarded",
    "via",
    "x-forwarded-host",
    "x-forwarded-proto",
)


@router.post("/emergency-disable")
def emergency_disable_remote_access(
    payload: EmergencyDisableRequest,
    request: Request,
    response: Response,
    x_emergency_token: str | None = Header(default=None, alias="X-Emergency-Disable-Token"),
) -> dict[str, Any]:
    """Local-only emergency disable escape hatch requiring direct loopback + host-local one-time sentinel file."""
    for hdr in _PROXY_HEADERS:
        if hdr in request.headers:
            _raise_ra("RA_EMERGENCY_LOCAL_ONLY", "检测到反向代理请求头，拒绝经代理触发紧急停用", status_code=403)
    client_host = (request.client.host if request.client else "").strip().lower()
    if client_host not in {"127.0.0.1", "::1", "localhost", "testclient"}:
        _raise_ra("RA_EMERGENCY_LOCAL_ONLY", status_code=403)
    if not verify_write_same_origin(request, require_csrf_on_cookie=False):
        _raise_ra("RA_CSRF_REJECTED", status_code=403)
    if not payload.confirm:
        _raise_ra("RA_EMERGENCY_LOCAL_ONLY", "请显式传入 confirm=true 以确认紧急停用", status_code=400)

    store = request.app.state.store
    supplied_sentinel = (x_emergency_token or payload.sentinel_token or "").strip()
    with store.live_lock:
        if not store.remote_access.verify_and_consume_emergency_sentinel(supplied_sentinel):
            _raise_ra(
                "RA_EMERGENCY_LOCAL_ONLY",
                "缺少或无效的本机一次性哨兵凭证（请先在宿主机写入 SECRETS_DIR/remote-access/emergency_disable.token 或直接运行本机 CLI: python -m app.remote_access emergency-disable）",
                status_code=403,
            )
        result = store.remote_access.emergency_disable()
    response.headers["Cache-Control"] = "no-store"
    return result


def _resolve_fqdn_records_sync(fqdn: str) -> tuple[list[str], list[str], str | None]:
    """Read-only DNS A/AAAA lookup strictly for an already-published FQDN."""
    v4: list[str] = []
    v6: list[str] = []
    err: str | None = None
    try:
        infos = socket.getaddrinfo(fqdn, None, proto=socket.IPPROTO_TCP)
        for family, _type, _proto, _canon, sockaddr in infos:
            ip = str(sockaddr[0])
            if family == socket.AF_INET and ip not in v4:
                v4.append(ip)
            elif family == socket.AF_INET6 and ip not in v6:
                v6.append(ip)
    except OSError as exc:
        err = exc.__class__.__name__
    return v4, v6, err


@router.post("/check")
async def check_remote_access(
    request: Request,
    response: Response,
    payload: RemoteAccessCheckRequest = Body(default_factory=RemoteAccessCheckRequest),
) -> dict[str, Any]:
    """Run gateway preflight, overlay/client conflict inspection, and build main-router port-forwarding guide."""
    await _enforce_not_locked_async(request)
    _enforce_write_csrf(request)

    store = request.app.state.store
    settings = request.app.state.settings
    rt = getattr(request.app.state, "runtime_settings", None)
    driver = getattr(request.app.state, "gateway_driver", None)
    acme_mgr = getattr(request.app.state, "acme_manager", None)
    ddns_mgr = getattr(request.app.state, "ddns_manager", None)

    def _run_check_sync() -> dict[str, Any]:
        cfg = store.remote_access.load_active() if payload.use_active else store.remote_access.load_draft()
        caps = store.remote_access.evaluate_capabilities(
            settings=settings,
            runtime_settings=rt,
            gateway_driver=driver,
            probe_gateway=False,
        )

        overlay = store.load_singbox_overlay()
        client_overlay = store.load_client_overlay()
        policy = store.read_draft_policy()

        config_errors: list[dict[str, str]] = []
        missing_cert_source = has_missing_external_cert_source(cfg)
        if missing_cert_source:
            config_errors.append(
                {
                    "code": "RA_CERT_MISSING",
                    "message": "启用外部证书模式（Mode A）时必须完整配置 cert_source.external_chain_relpath 和 cert_source.external_key_relpath",
                }
            )
        try:
            validate_overlay_against_remote_access(overlay, [cfg])
            if cfg.endpoints:
                validate_remote_access_against_overlay(cfg, overlay)
            validate_grants_against_policy(cfg, policy)
        except RemoteAccessError as exc:
            config_errors.append({"code": exc.code, "message": exc.detail})
        except ValueError as exc:
            safe = sanitize_sensitive_text(exc, store.collect_known_secrets())
            config_errors.append({"code": "RA_VALIDATION_FAILED", "message": safe})

        client_conflicts = inspect_client_overlay_conflicts(cfg, client_overlay)
        legacy_inventory = inspect_legacy_vmess_inbound(
            overlay,
            overlay_filename=store.singbox_overlay_path.name,
            takeover=cfg.legacy_takeover,
        )
        forwarding_guide = build_port_forwarding_guide(cfg)

        gateway_preflight: dict[str, Any] | None = None
        cert_binding: dict[str, Any] | None = None
        dns_zone_summary: dict[str, Any] | None = None
        managed_prod_cert: dict[str, Any] | None = None
        unifi_wan_check: dict[str, Any] | None = None

        if cfg.mode == "managed":
            eff_acme = acme_mgr if isinstance(acme_mgr, ACMEManager) else ACMEManager(
                store=store,
                gateway_driver_getter=lambda: driver,
            )
            creds_doc = store.remote_access.get_dns_credentials_raw()
            if not isinstance(creds_doc, dict):
                config_errors.append(
                    {
                        "code": "DNS_CREDENTIALS_MISSING",
                        "message": ERROR_CODE_MESSAGES["DNS_CREDENTIALS_MISSING"],
                    }
                )
            elif cfg.fqdn:
                adapter_factory = (
                    eff_acme._adapter_factory
                    if callable(getattr(eff_acme, "_adapter_factory", None))
                    else (
                        ddns_mgr._adapter_factory
                        if ddns_mgr is not None and callable(getattr(ddns_mgr, "_adapter_factory", None))
                        else create_dns_provider_adapter
                    )
                )
                try:
                    adapter = adapter_factory(str(creds_doc["provider"]), dict(creds_doc["credentials"]))
                    zone = adapter.verify_and_discover_zone(cfg.fqdn)
                    dns_zone_summary = zone.to_summary()
                except DNSProviderError as exc:
                    safe_msg = sanitize_sensitive_text(exc.message, store.collect_known_secrets())
                    config_errors.append({"code": exc.code, "message": safe_msg})

            if cfg.ddns_enabled and cfg.ddns_ip_source == "unifi_wan":
                unifi_env_path = _resolve_unifi_env_path(request)
                unifi_cfg_raw = parse_unifi_env_full(unifi_env_path)
                unifi_api_key = str(unifi_cfg_raw.get("api_key") or "")
                wan_key = str(cfg.ddns_unifi_wan or "").strip().lower()
                if not caps.get("unifi_configured"):
                    msg = ERROR_CODE_MESSAGES["DDNS_UNIFI_UNCONFIGURED"]
                    config_errors.append({"code": "DDNS_UNIFI_UNCONFIGURED", "message": msg})
                    unifi_wan_check = {
                        "ok": False,
                        "configured": False,
                        "wan_key": wan_key,
                        "error_code": "DDNS_UNIFI_UNCONFIGURED",
                        "message": msg,
                        "warnings": [],
                        "wan": None,
                    }
                elif not wan_key:
                    msg = "已选择 UniFi 网关 WAN 口作为 DDNS 来源，但尚未指定目标 WAN 接口（如 wan1、wan2）"
                    config_errors.append({"code": "DDNS_UNIFI_WAN_NOT_FOUND", "message": msg})
                    unifi_wan_check = {
                        "ok": False,
                        "configured": True,
                        "wan_key": "",
                        "error_code": "DDNS_UNIFI_WAN_NOT_FOUND",
                        "message": msg,
                        "warnings": [],
                        "wan": None,
                    }
                else:
                    try:
                        wan_resp = _fetch_unifi_wans_sync(request, unifi_env_path)
                    except Exception as exc:
                        safe_err = sanitize_sensitive_text(
                            _sanitize_unifi_error(exc, unifi_api_key),
                            store.collect_known_secrets() + ([unifi_api_key] if unifi_api_key else []),
                        )
                        msg = f"{ERROR_CODE_MESSAGES['DDNS_UNIFI_API_ERROR']}（{safe_err}）"
                        config_errors.append({"code": "DDNS_UNIFI_API_ERROR", "message": msg})
                        unifi_wan_check = {
                            "ok": False,
                            "configured": True,
                            "wan_key": wan_key,
                            "error_code": "DDNS_UNIFI_API_ERROR",
                            "message": msg,
                            "warnings": [],
                            "wan": None,
                        }
                    else:
                        if not isinstance(wan_resp, dict) or not wan_resp.get("configured"):
                            msg = ERROR_CODE_MESSAGES["DDNS_UNIFI_UNCONFIGURED"]
                            config_errors.append({"code": "DDNS_UNIFI_UNCONFIGURED", "message": msg})
                            unifi_wan_check = {
                                "ok": False,
                                "configured": False,
                                "wan_key": wan_key,
                                "error_code": "DDNS_UNIFI_UNCONFIGURED",
                                "message": msg,
                                "warnings": [],
                                "wan": None,
                            }
                        else:
                            wans = wan_resp.get("wans") if isinstance(wan_resp.get("wans"), list) else []
                            target_wan = next(
                                (w for w in wans if isinstance(w, dict) and str(w.get("wan_key") or "").lower() == wan_key),
                                None,
                            )
                            if target_wan is None:
                                msg = f"在 UniFi 网关中未找到指定的 WAN 接口 {wan_key}"
                                config_errors.append({"code": "DDNS_UNIFI_WAN_NOT_FOUND", "message": msg})
                                unifi_wan_check = {
                                    "ok": False,
                                    "configured": True,
                                    "wan_key": wan_key,
                                    "error_code": "DDNS_UNIFI_WAN_NOT_FOUND",
                                    "message": msg,
                                    "warnings": [],
                                    "wan": None,
                                }
                            elif not _parse_unifi_bool(target_wan.get("enable"), default=True) or not _parse_unifi_bool(
                                target_wan.get("up"), default=False
                            ):
                                msg = f"所选 UniFi 网关接口 {wan_key} 当前处于离线或停用状态"
                                config_errors.append({"code": "DDNS_UNIFI_WAN_DOWN", "message": msg})
                                unifi_wan_check = {
                                    "ok": False,
                                    "configured": True,
                                    "wan_key": wan_key,
                                    "error_code": "DDNS_UNIFI_WAN_DOWN",
                                    "message": msg,
                                    "warnings": [],
                                    "wan": target_wan,
                                }
                            else:
                                cfg_fams = set(cfg.families or ["ipv4"])
                                has_pub_v4 = bool(target_wan.get("is_public_ipv4"))
                                has_pub_v6 = bool(target_wan.get("is_public_ipv6"))
                                wan_warnings: list[str] = []
                                if "ipv4" in cfg_fams and not has_pub_v4:
                                    cat = str(target_wan.get("ipv4_category") or "none")
                                    msg = f"所选 UniFi 网关接口 {wan_key} 当前无公网 IPv4（类型：{cat}），DDNS 将拒绝写入"
                                    config_errors.append({"code": "DDNS_UNIFI_WAN_NOT_PUBLIC", "message": msg})
                                    unifi_wan_check = {
                                        "ok": False,
                                        "configured": True,
                                        "wan_key": wan_key,
                                        "error_code": "DDNS_UNIFI_WAN_NOT_PUBLIC",
                                        "message": msg,
                                        "warnings": wan_warnings,
                                        "wan": target_wan,
                                    }
                                elif "ipv6" in cfg_fams and not has_pub_v6 and "ipv4" not in cfg_fams:
                                    msg = f"所选 UniFi 网关接口 {wan_key} 当前无全局公网 IPv6 地址，DDNS 将拒绝写入"
                                    config_errors.append({"code": "DDNS_UNIFI_WAN_NOT_PUBLIC", "message": msg})
                                    unifi_wan_check = {
                                        "ok": False,
                                        "configured": True,
                                        "wan_key": wan_key,
                                        "error_code": "DDNS_UNIFI_WAN_NOT_PUBLIC",
                                        "message": msg,
                                        "warnings": wan_warnings,
                                        "wan": target_wan,
                                    }
                                else:
                                    if "ipv6" in cfg_fams and not has_pub_v6:
                                        wan_warnings.append(
                                            f"所选 UniFi 网关接口 {wan_key} 当前未检测到全局公网 IPv6，IPv6 (AAAA) 记录将暂缓写入"
                                        )
                                    ip_hint = str(target_wan.get("ipv4") or ((target_wan.get("ipv6") or [""])[0]))
                                    unifi_wan_check = {
                                        "ok": True,
                                        "configured": True,
                                        "wan_key": wan_key,
                                        "error_code": "",
                                        "message": f"UniFi 网关 {wan_key} 在线且具备公网 IP（{ip_hint}）",
                                        "warnings": wan_warnings,
                                        "wan": target_wan,
                                    }

            if cfg.fqdn:
                try:
                    managed_prod_cert = eff_acme.load_cert_for_gateway(cfg.fqdn, environment="production")
                except ACMEError as exc:
                    config_errors.append({"code": exc.code, "message": exc.detail})
            else:
                config_errors.append(
                    {
                        "code": "RA_ACME_PRODUCTION_CERT_REQUIRED",
                        "message": ERROR_CODE_MESSAGES["RA_ACME_PRODUCTION_CERT_REQUIRED"],
                    }
                )

            if (
                caps["ready_to_enable"]
                and managed_prod_cert is not None
                and driver is not None
                and hasattr(driver, "stage_managed_cert")
                and cfg.fqdn
                and cfg.endpoints
            ):
                stage_payload = build_gateway_stage_managed_payload(
                    cfg,
                    chain_pem=managed_prod_cert["chain_pem"],
                    key_pem=managed_prod_cert["key_pem"],
                    source_generation=managed_prod_cert["generation"],
                    overlay=overlay,
                )
                gateway_preflight = driver.stage_managed_cert(stage_payload)
                if isinstance(gateway_preflight, dict) and gateway_preflight.get("ok"):
                    cand_gen = str(
                        gateway_preflight.get("candidate_generation")
                        or gateway_preflight.get("cert_generation")
                        or ""
                    ).strip()
                    if cand_gen:
                        cert_binding = {
                            "mode": "managed",
                            "generation": cand_gen,
                            "fqdn": cfg.fqdn,
                            "source_generation": managed_prod_cert["generation"],
                        }
        elif (
            caps["ready_to_enable"]
            and not missing_cert_source
            and driver is not None
            and hasattr(driver, "preflight_remote_access")
            and cfg.fqdn
            and cfg.endpoints
        ):
            # Draft preflight NEVER mutates live active certificates; install_cert only stages a candidate generation.
            pf_payload = build_gateway_preflight_payload(
                cfg,
                overlay,
                stage_cert=bool(payload.install_cert),
            )
            gateway_preflight = driver.preflight_remote_access(pf_payload)
            if isinstance(gateway_preflight, dict) and gateway_preflight.get("ok"):
                cand_gen = str(gateway_preflight.get("cert_generation") or "").strip()
                if cand_gen:
                    cert_binding = {
                        "mode": cfg.mode,
                        "generation": cand_gen,
                        "fqdn": cfg.fqdn,
                        "external_chain_relpath": cfg.cert_source.external_chain_relpath,
                        "external_key_relpath": cfg.cert_source.external_key_relpath,
                    }

        blocking_error_code = ""
        if not caps["ready_to_enable"] and caps["blocking_reasons"]:
            blocking_error_code = caps["blocking_reasons"][0]["code"]
        elif config_errors:
            blocking_error_code = config_errors[0]["code"]
        elif isinstance(gateway_preflight, dict) and not gateway_preflight.get("ok"):
            blocking_error_code = str(gateway_preflight.get("error_code") or "RA_CERT_INVALID")

        overall_ok = (
            bool(caps["ready_to_enable"])
            and not config_errors
            and (gateway_preflight is None or bool(gateway_preflight.get("ok")))
        )

        store.remote_access.save_cached_health(
            {
                "source": "check",
                "ok": overall_ok,
                "error_code": blocking_error_code,
                "cert_leaf_sha256": ((gateway_preflight or {}).get("cert") or {}).get("leaf_sha256")
                or (gateway_preflight or {}).get("leaf_sha256"),
                "cert_status": ((gateway_preflight or {}).get("cert") or {}).get("status")
                or (gateway_preflight or {}).get("status"),
                "cert_days_remaining": ((gateway_preflight or {}).get("cert") or {}).get("days_remaining")
                if isinstance((gateway_preflight or {}).get("cert"), dict)
                else (gateway_preflight or {}).get("days_remaining"),
                "quic_supported": (gateway_preflight or {}).get("quic_supported"),
                "conflict_count": len(client_conflicts),
            }
        )

        return {
            "ok": overall_ok,
            "error_code": blocking_error_code,
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "capabilities": caps,
            "config_errors": config_errors,
            "dns_zone": dns_zone_summary,
            "unifi_wan_check": unifi_wan_check,
            "cert_binding": cert_binding,
            "acme_status": store.remote_access.get_acme_status_summary(target_fqdn=cfg.fqdn),
            "gateway_preflight": gateway_preflight,
            "client_overlay_conflicts": client_conflicts,
            "legacy_inventory": legacy_inventory,
            "port_forwarding_guide": forwarding_guide,
        }

    result = await asyncio.to_thread(_run_check_sync)
    response.headers["Cache-Control"] = "no-store"
    return result


@router.post("/probe")
async def probe_remote_access(
    payload: RemoteAccessProbeRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """SSRF-locked 4-tier self-check for an ALREADY PUBLISHED remote-access endpoint_id ONLY."""
    await _enforce_not_locked_async(request)
    _enforce_write_csrf(request)

    store = request.app.state.store
    driver = getattr(request.app.state, "gateway_driver", None)

    def _load_published_ep():
        active_rec = store.remote_access.load_active_record()
        active_cfg = store.remote_access.load_active()
        return active_rec, active_cfg

    active_rec, active_cfg = await asyncio.to_thread(_load_published_ep)
    if not active_cfg.enabled:
        _raise_ra("RA_ENDPOINT_NOT_PUBLISHED", "远程接入尚未发布生效，无法探活", status_code=404)

    ep = next((e for e in active_cfg.endpoints if e.id == payload.endpoint_id), None)
    if ep is None:
        _raise_ra("RA_ENDPOINT_NOT_PUBLISHED", f"端点 '{payload.endpoint_id}' 未在当前生效版本中发布", status_code=404)

    # Tier 1: local_config — real local TLS/SNI handshake on gateway bound listener via UDS+Bearer
    gw_probe: dict[str, Any] = {
        "ok": False,
        "handshake_ok": False,
        "error_code": "GW_UNREACHABLE",
    }
    if driver is not None and hasattr(driver, "probe_remote_access_endpoint"):
        gw_probe = await asyncio.to_thread(driver.probe_remote_access_endpoint, ep.id)

    local_ok = bool(gw_probe.get("ok") and gw_probe.get("handshake_ok"))
    local_tier = {
        "tier": "local_config",
        "status": "ok" if local_ok else ("warn" if gw_probe.get("error_code") == "RA_PROBE_QUIC_CLIENT_REQUIRED" else "error"),
        "handshake_ok": bool(gw_probe.get("handshake_ok", False)),
        "leaf_sha256": gw_probe.get("leaf_sha256") or "",
        "disk_leaf_sha256": gw_probe.get("disk_leaf_sha256") or "",
        "matches_disk": bool(gw_probe.get("matches_disk", False)),
        "tls_version": gw_probe.get("tls_version") or "",
        "latency_ms": gw_probe.get("latency_ms", 0),
        "error_code": gw_probe.get("error_code") or "",
        "summary": (
            "网关本地监听 TLS/SNI 握手通过，叶证书指纹与磁盘安装版本一致"
            if local_ok
            else (
                "Hysteria2 (UDP/QUIC) 监听已发布，需使用支持 QUIC 的外网客户端验证握手"
                if gw_probe.get("error_code") == "RA_PROBE_QUIC_CLIENT_REQUIRED"
                else f"网关本地 TLS/SNI 握手未通过（{gw_probe.get('error_code') or 'GW_UNREACHABLE'}）"
            )
        ),
    }

    # Tier 2: dns_and_wan — SSRF-safe read-only DNS resolution of the published active.fqdn ONLY
    try:
        v4_ips, v6_ips, dns_err = await asyncio.wait_for(
            asyncio.to_thread(_resolve_fqdn_records_sync, active_cfg.fqdn),
            timeout=4.0,
        )
    except asyncio.TimeoutError:
        v4_ips, v6_ips, dns_err = [], [], "TimeoutError"

    dns_tier = classify_dns_answers_ssrf_safe(
        active_cfg.fqdn,
        v4_ips,
        v6_ips,
        configured_families=active_cfg.families,
        endpoint_family=ep.family,
    )
    dns_tier["tier"] = "dns_and_wan"
    if dns_err:
        dns_tier["dns_error"] = dns_err

    # Tier 3: public_transport — ALWAYS honest; NEVER spoof external verification using local loopback!
    public_tier = {
        "tier": "public_transport",
        "status": "unverified_externally",
        "verified_externally": False,
        "loopback_spoofing_forbidden": True,
        "reason": "local_panel_cannot_prove_external_reachability",
        "summary": "公网未验证：面板侧内网回环测试存在无 NAT 回环假阴性与内部分流假阳性，不能替代外网验证；请用手机切蜂窝网络导入设备专属订阅实测连通性。",
    }

    # Tier 4: device_auth — offloaded off event loop (acquires ra_store.lock + writes cached health)
    now = datetime.now(timezone.utc)

    def _finalize_probe_sync() -> dict[str, Any]:
        rev = store.remote_access.load_revocations()
        ep_grants = [g for g in active_cfg.grants if g.endpoint_id == ep.id]
        active_grants = [
            g for g in ep_grants
            if g.enabled
            and g.id not in rev["grant_ids"]
            and g.opaque_user_id not in rev["opaque_user_ids"]
            and g.credential_ref not in rev["credential_refs"]
            and (parse_utc_iso(g.expires_at) is None or parse_utc_iso(g.expires_at) > now)  # type: ignore[operator]
        ]
        active_grant_ids = {g.id for g in active_grants}
        all_tokens = store.remote_access.list_tokens_sanitized()
        active_tokens = [
            t for t in all_tokens
            if not t["revoked"]
            and t.get("grant_id") in active_grant_ids
            and (parse_utc_iso(t.get("expires_at")) is None or parse_utc_iso(t.get("expires_at")) > now)  # type: ignore[operator]
        ]
        device_auth_tier = {
            "tier": "device_auth",
            "status": "ok" if (active_grants and active_tokens) else "warn",
            "active_generation": active_rec.get("active_generation") or "",
            "active_grant_count": len(active_grants),
            "active_token_count": len(active_tokens),
            "authorized_devices": sorted({g.device_id for g in active_grants}),
            "summary": (
                f"已激活 {len(active_grants)} 条设备授权与 {len(active_tokens)} 个有效专属令牌"
                if (active_grants and active_tokens)
                else "尚无有效设备授权或未签发设备专属订阅令牌"
            ),
        }

        overall_ok = local_tier["status"] == "ok" and device_auth_tier["status"] == "ok"
        store.remote_access.save_cached_health(
            {
                "source": "probe",
                "endpoint_id": ep.id,
                "ok": overall_ok,
                "error_code": local_tier["error_code"],
                "local_status": local_tier["status"],
                "dns_status": dns_tier["status"],
                "public_status": public_tier["status"],
                "device_auth_status": device_auth_tier["status"],
                "leaf_sha256": local_tier["leaf_sha256"],
                "matches_disk": local_tier["matches_disk"],
            }
        )
        return {
            "ok": overall_ok,
            "endpoint_id": ep.id,
            "tag": ep.inbound_tag,
            "protocol": ep.protocol,
            "fqdn": active_cfg.fqdn,
            "probed_at": now.isoformat(),
            "tiers": {
                "local_config": local_tier,
                "dns_and_wan": dns_tier,
                "public_transport": public_tier,
                "device_auth": device_auth_tier,
            },
        }

    result = await asyncio.to_thread(_finalize_probe_sync)
    response.headers["Cache-Control"] = "no-store"
    return result


@router.get("/legacy-import")
def get_legacy_import_inventory(
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Read-only sanitized inventory of legacy unmanaged vmess-in inbound in the active sing-box overlay."""
    _enforce_not_locked(request)
    store = request.app.state.store
    overlay = store.load_singbox_overlay()
    draft = store.remote_access.load_draft()
    active = store.remote_access.load_active()
    takeover = draft.legacy_takeover if draft.legacy_takeover.taken_over else active.legacy_takeover
    result = inspect_legacy_vmess_inbound(
        overlay,
        overlay_filename=store.singbox_overlay_path.name,
        takeover=takeover,
    )
    response.headers["Cache-Control"] = "no-store"
    return result


# ---------------- Phase 2A: Mode B DNS Credentials & Anti-Pollution DDNS APIs ----------------


@router.put("/managed/credentials")
def put_managed_dns_credentials(
    payload: ManagedDNSCredentialsUpdateRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Write-only endpoint to store or rotate Mode B DNS provider credentials (0600, never echoed)."""
    _enforce_managed_admin_write(request)
    store = request.app.state.store
    submitted_secrets = [
        v for v in (
            payload.api_token,
            payload.access_key_id,
            payload.access_key_secret,
            payload.secret_id,
            payload.secret_key,
        )
        if isinstance(v, str) and v
    ]
    try:
        creds = payload.extract_validated_credentials()
        summary = store.remote_access.save_dns_credentials(payload.provider, creds)
    except RemoteAccessError as exc:
        safe = sanitize_sensitive_text(exc.detail, store.collect_known_secrets() + submitted_secrets)
        _raise_ra(exc.code, safe, status_code=exc.status_code)
    except ValueError as exc:
        safe = sanitize_sensitive_text(exc, store.collect_known_secrets() + submitted_secrets)
        _raise_ra("DNS_CREDENTIALS_INVALID", safe, status_code=422)

    response.headers["Cache-Control"] = "no-store"
    return {
        "ok": True,
        "dns_credentials_summary": summary,
    }


@router.delete("/managed/credentials")
def delete_managed_dns_credentials(
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Explicitly clear stored Mode B DNS provider credentials."""
    _enforce_managed_admin_write(request)
    store = request.app.state.store
    try:
        result = store.remote_access.delete_dns_credentials()
    except RemoteAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload()) from exc

    response.headers["Cache-Control"] = "no-store"
    return result


@router.post("/managed/verify-provider")
async def verify_managed_dns_provider(
    request: Request,
    response: Response,
    payload: ManagedVerifyProviderRequest = Body(default_factory=ManagedVerifyProviderRequest),
) -> dict[str, Any]:
    """Read-only verification of stored DNS credentials, authoritative zone discovery, and conflict preview (ZERO writes)."""
    await _enforce_managed_admin_write_async(request)
    store = request.app.state.store
    ra_store = store.remote_access
    ddns_mgr = getattr(request.app.state, "ddns_manager", None)

    def _run_verify_sync() -> dict[str, Any]:
        creds_doc = ra_store.get_dns_credentials_raw()
        if not creds_doc:
            raise RemoteAccessError("DNS_CREDENTIALS_MISSING", status_code=400)

        draft = ra_store.load_draft()
        active = ra_store.load_active()
        raw_fqdn = payload.fqdn
        if raw_fqdn is None:
            raw_fqdn = active.fqdn if (active.enabled and active.mode == "managed" and active.fqdn) else draft.fqdn
        try:
            fqdn = normalize_and_validate_fqdn(raw_fqdn or "", allow_empty=False)
        except ValueError as exc:
            safe = sanitize_sensitive_text(exc, store.collect_known_secrets())
            raise RemoteAccessError("RA_VALIDATION_FAILED", safe, status_code=422) from exc

        provider = str(creds_doc["provider"])
        raw_creds = dict(creds_doc["credentials"])
        adapter_factory = (
            ddns_mgr._adapter_factory
            if ddns_mgr is not None and callable(getattr(ddns_mgr, "_adapter_factory", None))
            else create_dns_provider_adapter
        )

        ddns_state = ra_store.load_ddns_state()
        owned_ids: dict[str, str] = {}
        owned_zone_ids: dict[str, str] = {}
        for fam in ("ipv4", "ipv6"):
            fstate = (ddns_state.get("families") or {}).get(fam) or {}
            rid = str(fstate.get("owned_record_id") or "").strip()
            oprov = str(fstate.get("owned_provider") or "").strip().lower()
            ofqdn = str(fstate.get("owned_fqdn") or "").strip().lower()
            ozid = str(fstate.get("zone_id") or "").strip()
            if rid and oprov == provider and ofqdn == fqdn and ozid:
                owned_ids[fam] = rid
                owned_zone_ids[fam] = ozid

        target_families = active.families if (active.enabled and active.mode == "managed") else draft.families
        if not target_families:
            target_families = ["ipv4"]

        try:
            adapter = adapter_factory(provider, raw_creds)
            return preview_dns_provider_for_fqdn(
                adapter,
                fqdn,
                families=target_families,
                owned_record_ids=owned_ids,
                owned_zone_ids=owned_zone_ids,
            )
        except DNSProviderError as exc:
            safe_msg = sanitize_sensitive_text(exc.message, store.collect_known_secrets())
            out: dict[str, Any] = {
                "ok": False,
                "read_only": True,
                "provider": provider,
                "fqdn": fqdn,
                "error_code": exc.code,
                "error": safe_msg,
            }
            if exc.retry_after is not None:
                out["retry_after"] = exc.retry_after
            if exc.conflicts:
                out["conflicts"] = exc.conflicts
            return out

    response.headers["Cache-Control"] = "no-store"
    try:
        return await asyncio.to_thread(_run_verify_sync)
    except RemoteAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload()) from exc


@router.get("/managed/unifi-wans")
async def get_managed_unifi_wans(
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Read-only sanitized list of UniFi gateway WAN interfaces for Mode B DDNS selection."""
    await _enforce_managed_admin_read_async(request)
    store = request.app.state.store
    unifi_env_path = _resolve_unifi_env_path(request)

    def _run_fetch_sync() -> dict[str, Any]:
        unifi_cfg_raw = parse_unifi_env_full(unifi_env_path)
        api_key = str(unifi_cfg_raw.get("api_key") or "")
        try:
            data = _fetch_unifi_wans_sync(request, unifi_env_path)
        except Exception as exc:
            safe_err = sanitize_sensitive_text(
                _sanitize_unifi_error(exc, api_key),
                store.collect_known_secrets() + ([api_key] if api_key else []),
            )
            return {
                "ok": False,
                "configured": bool(unifi_cfg_raw.get("host") and api_key),
                "device_name": "",
                "wans": [],
                "fetched_at": None,
                "error_code": "DDNS_UNIFI_API_ERROR",
                "error": safe_err,
            }
        if not isinstance(data, dict) or not data.get("configured"):
            return {
                "ok": True,
                "configured": False,
                "device_name": "",
                "wans": [],
                "fetched_at": None,
                "error_code": "",
                "error": None,
            }
        return {
            "ok": True,
            "configured": True,
            "device_name": str(data.get("device_name") or ""),
            "wans": list(data.get("wans") or []),
            "fetched_at": data.get("fetched_at"),
            "error_code": "",
            "error": None,
        }

    result = await asyncio.to_thread(_run_fetch_sync)
    response.headers["Cache-Control"] = "no-store"
    return result


@router.post("/managed/ddns/sync")
async def sync_managed_ddns(
    request: Request,
    response: Response,
    payload: ManagedDDNSSyncRequest = Body(default_factory=ManagedDDNSSyncRequest),
) -> dict[str, Any]:
    """Explicitly trigger one anti-pollution Mode B DDNS probe & sync (still enforces WAN evidence, ownership & backoff)."""
    await _enforce_managed_admin_write_async(request)
    store = request.app.state.store
    ra_store = store.remote_access
    ddns_mgr = getattr(request.app.state, "ddns_manager", None)
    if ddns_mgr is None:
        from ..ddns_manager import DDNSManager

        ddns_mgr = DDNSManager(
            store=store,
            gateway_driver_getter=lambda: getattr(request.app.state, "gateway_driver", None),
            unifi_env_path=_resolve_unifi_env_path(request),
        )
        request.app.state.ddns_manager = ddns_mgr

    def _run_sync_in_thread() -> dict[str, Any]:
        if ra_store.is_emergency_disabled():
            raise RemoteAccessError("RA_EMERGENCY_DISABLED_LOCKED", status_code=409)
        if not ra_store.has_dns_credentials():
            raise RemoteAccessError("DNS_CREDENTIALS_MISSING", status_code=400)

        active = ra_store.load_active()
        draft = ra_store.load_draft()
        if active.enabled and active.mode == "managed" and active.fqdn:
            cfg = active
            cfg_source: str = "active"
        elif draft.mode == "managed" and draft.fqdn:
            cfg = draft
            cfg_source = "draft"
        else:
            raise RemoteAccessError(
                "RA_VALIDATION_FAILED",
                "请先配置托管模式（Mode B）与有效域名 FQDN 后再触发 DDNS 同步",
                status_code=400,
            )

        return ddns_mgr.sync_once(
            cfg,
            allow_takeover=bool(payload.allow_takeover),
            families_override=payload.families,
            verify_remote=True,
            config_source=cfg_source,  # type: ignore[arg-type]
        )

    response.headers["Cache-Control"] = "no-store"
    try:
        return await asyncio.to_thread(_run_sync_in_thread)
    except RemoteAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload()) from exc


# ---------------- Phase 2B: Built-in RFC 8555 ACME DNS-01 Certificate APIs ----------------


def _get_or_create_acme_manager(request: Request) -> ACMEManager:
    mgr = getattr(request.app.state, "acme_manager", None)
    if isinstance(mgr, ACMEManager):
        return mgr
    mgr = ACMEManager(
        store=request.app.state.store,
        gateway_driver_getter=lambda: getattr(request.app.state, "gateway_driver", None),
    )
    request.app.state.acme_manager = mgr
    return mgr


@router.post("/managed/acme/issue")
async def issue_managed_acme_cert(
    payload: ManagedACMEIssueRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Issue a Staging or Production RFC 8555 DNS-01 certificate (strictly enforces ToS, backoff & circuit)."""
    await _enforce_managed_admin_write_async(request)
    store = request.app.state.store
    ra_store = store.remote_access
    acme_mgr = _get_or_create_acme_manager(request)

    def _run_issue_in_thread() -> dict[str, Any]:
        if ra_store.is_emergency_disabled():
            raise RemoteAccessError("RA_EMERGENCY_DISABLED_LOCKED", status_code=409)
        if not ra_store.has_dns_credentials():
            raise RemoteAccessError("DNS_CREDENTIALS_MISSING", status_code=400)

        active = ra_store.load_active()
        draft = ra_store.load_draft()
        raw_fqdn = payload.fqdn
        if raw_fqdn is None:
            raw_fqdn = active.fqdn if (active.enabled and active.mode == "managed" and active.fqdn) else draft.fqdn
        try:
            fqdn = normalize_and_validate_fqdn(raw_fqdn or "", allow_empty=False)
        except ValueError as exc:
            safe = sanitize_sensitive_text(exc, store.collect_known_secrets())
            raise RemoteAccessError("RA_VALIDATION_FAILED", safe, status_code=422) from exc

        return acme_mgr.issue_certificate(
            environment=payload.environment,
            fqdn=fqdn,
            tos_accepted=bool(payload.tos_accepted),
            contact_email=payload.contact_email,
            force_renew=bool(payload.force_renew),
            reset_circuit=bool(payload.reset_circuit),
            deliver_if_active=True,
        )

    response.headers["Cache-Control"] = "no-store"
    try:
        return await asyncio.to_thread(_run_issue_in_thread)
    except ACMEError as exc:
        hdrs = {"Cache-Control": "no-store"}
        if exc.retry_after is not None:
            hdrs["Retry-After"] = str(exc.retry_after)
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload(), headers=hdrs) from exc
    except RemoteAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload()) from exc


@router.post("/managed/acme/renew-now")
async def renew_managed_acme_cert_now(
    request: Request,
    response: Response,
    payload: ManagedACMERenewNowRequest = Body(default_factory=ManagedACMERenewNowRequest),
) -> dict[str, Any]:
    """Check Production certificate renewal window or retry pending gateway delivery without wasting ACME quota."""
    await _enforce_managed_admin_write_async(request)
    acme_mgr = _get_or_create_acme_manager(request)

    def _run_renew_in_thread() -> dict[str, Any]:
        return acme_mgr.renew_now(
            force_renew=bool(payload.force_renew),
            reset_circuit=bool(payload.reset_circuit),
        )

    response.headers["Cache-Control"] = "no-store"
    try:
        return await asyncio.to_thread(_run_renew_in_thread)
    except ACMEError as exc:
        hdrs = {"Cache-Control": "no-store"}
        if exc.retry_after is not None:
            hdrs["Retry-After"] = str(exc.retry_after)
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload(), headers=hdrs) from exc
    except RemoteAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload()) from exc


@router.post("/managed/acme/cleanup-txt")
async def cleanup_managed_acme_txt(
    request: Request,
    response: Response,
    _payload: ManagedACMECleanupTxtRequest = Body(default_factory=ManagedACMECleanupTxtRequest),
) -> dict[str, Any]:
    """Manually trigger recovery cleanup for any pending `_acme-challenge` TXT entries in `pending_txt_cleanups.json`."""
    await _enforce_managed_admin_write_async(request)
    acme_mgr = _get_or_create_acme_manager(request)

    response.headers["Cache-Control"] = "no-store"
    try:
        return await asyncio.to_thread(acme_mgr.cleanup_pending_txt_records)
    except RemoteAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.to_payload()) from exc
