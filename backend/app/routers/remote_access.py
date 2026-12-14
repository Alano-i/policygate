"""Managed Remote Access Phase 1A REST API routes (/api/remote-access/*)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Header, HTTPException, Query, Request, Response
from pydantic import ValidationError

from ..auth import verify_write_same_origin
from ..remote_access import (
    ERROR_CODE_MESSAGES,
    EmergencyDisableRequest,
    IssueDeviceTokenRequest,
    RemoteAccessDraftUpdateRequest,
    RemoteAccessError,
    RevokeGrantRequest,
    _extract_port_from_addr,
    reconcile_pending_intent,
    sanitize_sensitive_text,
    validate_grants_against_policy,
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
        candidate = payload.to_config(revision=expected_rev)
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
