"""Subscription delivery endpoints (/sub and optional legacy compatibility route).

Always serves strictly from published live/ snapshot — NEVER from dirty draft.
Strictly READ-ONLY: never triggers state-mutating intent reconciliation or gateway RPCs.
All permission checks, generation-consistency checks, and artifact byte reads execute
atomically under store.live_lock -> remote_access.lock so concurrent publish transitions
can never tear authorization against artifact bytes.
"""
from __future__ import annotations

import hmac
from fastapi import APIRouter, HTTPException, Query, Request, Response

from ..device_id import device_published, validate_device_id
from ..remote_access import ERROR_CODE_MESSAGES, RemoteAccessConfigV1

router = APIRouter(tags=["subscription"])

MEDIA_TYPES = {
    "singbox": "application/json; charset=utf-8",
    "clash": "text/yaml; charset=utf-8",
    "surge": "text/plain; charset=utf-8",
}


def detect_target(
    target_param: str | None,
    user_agent: str | None,
    *,
    allow_default_singbox: bool = True,
) -> str | None:
    """Match subscription target detection, optionally refusing implicit singbox fallback."""
    if target_param:
        t = target_param.strip().lower()
        if t in {"singbox", "sing-box"}:
            return "singbox"
        if t in {"clash", "mihomo"}:
            return "clash"
        if t == "surge":
            return "surge"
        return t
    ua = (user_agent or "").lower()
    if "clash" in ua or "mihomo" in ua:
        return "clash"
    if "surge" in ua:
        return "surge"
    return "singbox" if allow_default_singbox else None


def _extract_supplied_token(request: Request, token: str | None) -> str:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        bearer = auth[7:].strip()
        if bearer:
            return bearer
    return (token or "").strip()


def _raise_short_error(status_code: int, code: str) -> None:
    raise HTTPException(
        status_code=status_code,
        detail={"code": code, "detail": ERROR_CODE_MESSAGES.get(code, code)},
    )


def _serve_atomic_subscription(
    request: Request,
    *,
    supplied_token: str,
    target_param: str | None,
    device_param: str | None,
    is_legacy: bool,
) -> Response:
    """Atomically read live metadata, permission policy, and verified artifact bytes under store.live_lock."""
    store = request.app.state.store
    user_agent = request.headers.get("user-agent")

    with store.live_lock:
        ra_store = store.remote_access
        with ra_store.lock:
            has_live = store.has_live()
            manifest = (store.load_live_manifest() or {}) if has_live else {}
            active_rec = ra_store.load_active_record() if ra_store.active_path.exists() else {
                "config": RemoteAccessConfigV1().model_dump(mode="json"),
                "active_generation": "",
                "active_sha256": "",
                "migrated": False,
                "ever_enabled": False,
                "emergency_disabled": False,
            }
            active_cfg = RemoteAccessConfigV1.model_validate(active_rec["config"])
            intent = (ra_store.load_intent() or {}) if ra_store.intent_path.exists() else {}

            migrated = bool(active_rec.get("migrated", False))
            ever_enabled = bool(active_rec.get("ever_enabled", False))
            emergency_disabled = bool(active_rec.get("emergency_disabled", False))
            ra_active_enabled = bool(active_cfg.enabled)
            is_private_storage = manifest.get("artifact_storage") == "private"
            intent_status = str(intent.get("status") or "clean")
            intent_locked = intent_status in {"pending", "gateway_applied", "uncertain"}
            isolated_mode = bool(
                ra_active_enabled or migrated or ever_enabled or emergency_disabled or is_private_storage or intent_locked
            )

            # ---- Path 1: Default unmigrated disabled mode (100% original behavior, zero regression) ----
            if not isolated_mode:
                if not is_legacy:
                    if not supplied_token:
                        raise HTTPException(status_code=401, detail="缺少订阅令牌 token")
                    if not store.verify_sub_token(supplied_token):
                        raise HTTPException(status_code=403, detail="订阅令牌无效或已禁用")
                target = detect_target(target_param, user_agent, allow_default_singbox=True)
                if target not in MEDIA_TYPES:
                    raise HTTPException(status_code=400, detail=f"不支持的订阅目标: {target}")
                try:
                    device = validate_device_id(device_param) if device_param is not None else ""
                except ValueError as exc:
                    raise HTTPException(400, str(exc)) from exc
                if not has_live:
                    raise HTTPException(status_code=503, detail="尚无已发布配置，请先在面板中完成首次发布")
                if device and not device_published(manifest, device, target):
                    raise HTTPException(404, "未发布该设备的订阅")
                try:
                    content = store.verified_artifact(target, device)
                except (OSError, UnicodeError):
                    content = None
                if content is None:
                    raise HTTPException(503, "已发布订阅制品缺失或摘要不符，已停止下发，请重新发布")
                return Response(
                    content=content,
                    media_type=MEDIA_TYPES[target],
                    headers={
                        "Cache-Control": "no-store",
                        "X-Policy-Commit": str(manifest.get("short_sha", "")),
                        "X-Policy-Target": target,
                    },
                )

            # ---- Path 2: Managed / Migrated / Emergency-Disabled Private Isolation Mode ----
            if not is_legacy and not supplied_token:
                _raise_short_error(401, "RA_TOKEN_MISSING")

            # Once migrated/enabled/emergency-disabled, NEVER allow implicit default-UA -> singbox or singbox target
            resolved_target = detect_target(target_param, user_agent, allow_default_singbox=False)
            if resolved_target is None:
                _raise_short_error(400, "RA_TARGET_REQUIRED")
            if resolved_target == "singbox":
                _raise_short_error(403, "RA_SINGBOX_SUB_DISABLED")
            if resolved_target not in {"clash", "surge"}:
                raise HTTPException(status_code=400, detail=f"不支持的订阅目标: {resolved_target}")

            norm_device = ""
            if device_param is not None and device_param != "":
                try:
                    norm_device = validate_device_id(device_param)
                except ValueError as exc:
                    raise HTTPException(400, str(exc)) from exc

            # Emergency-disabled state blocks ALL access to stale managed generations until a clean publish occurs
            if emergency_disabled:
                _raise_short_error(403, "RA_EMERGENCY_DISABLED_LOCKED")

            if not has_live:
                raise HTTPException(status_code=503, detail="尚无已发布配置，请先在面板中完成首次发布")

            manifest_gen = str(manifest.get("private_generation") or "")
            active_gen = str(active_rec.get("active_generation") or "")

            # Pre-migration private base fallback (e.g. first enablement explicitly rejected 422 after
            # ever_enabled=True): ONLY general/legacy non-device Clash/Surge may serve the verified
            # SECRETS_DIR/remote-access/base_fallback/ copy; singbox, default-UA, and device variants stay 403/400.
            if not is_private_storage and not manifest_gen and not active_gen:
                if norm_device:
                    _raise_short_error(403, "RA_DEVICE_TOKEN_REQUIRED")
                if not is_legacy and not store.verify_sub_token(supplied_token):
                    _raise_short_error(403, "RA_DEVICE_TOKEN_INVALID")
                if intent_locked:
                    _raise_short_error(503, "RA_PUBLISH_UNCERTAIN_LOCKED")
                fallback_content = ra_store.read_base_fallback(
                    resolved_target,
                    expected_commit_sha=str(manifest.get("commit_sha") or ""),
                )
                if fallback_content is None:
                    raise HTTPException(status_code=503, detail="已发布订阅代号与活动指针不一致，已停止下发")
                return Response(
                    content=fallback_content,
                    media_type=MEDIA_TYPES[resolved_target],
                    headers={
                        "Cache-Control": "no-store, private",
                        "Pragma": "no-cache",
                        "X-Policy-Commit": str(manifest.get("short_sha", "")),
                        "X-Policy-Target": resolved_target,
                    },
                )

            if not is_private_storage or not manifest_gen or manifest_gen != active_gen:
                if intent_locked:
                    _raise_short_error(503, "RA_PUBLISH_UNCERTAIN_LOCKED")
                raise HTTPException(status_code=503, detail="已发布订阅代号与活动指针不一致，已停止下发")

            gen_index = ra_store.load_generation_index(active_gen)
            if not gen_index:
                raise HTTPException(status_code=503, detail="私密订阅代索引缺失，已停止下发")
            gen_is_managed = bool(gen_index.get("remote_access_enabled", False))

            if norm_device:
                if is_legacy:
                    _raise_short_error(403, "RA_DEVICE_TOKEN_REQUIRED")
                if ra_active_enabled or gen_is_managed:
                    ok, err_code, _meta = ra_store.verify_device_token(
                        supplied_token,
                        device_id=norm_device,
                        target=resolved_target,
                        active_generation=active_gen,
                    )
                    if not ok:
                        if store.verify_sub_token(supplied_token):
                            _raise_short_error(403, "RA_DEVICE_TOKEN_REQUIRED")
                        _raise_short_error(403, err_code or "RA_DEVICE_TOKEN_INVALID")
                    if intent_locked:
                        _raise_short_error(503, "RA_PUBLISH_UNCERTAIN_LOCKED")
                else:
                    # Clean post-disable non-managed private generation (no managed credentials embedded)
                    if not store.verify_sub_token(supplied_token):
                        _raise_short_error(403, "RA_DEVICE_TOKEN_INVALID")
                if not device_published(manifest, norm_device, resolved_target):
                    raise HTTPException(404, "未发布该设备的订阅")
            else:
                if not is_legacy:
                    if not store.verify_sub_token(supplied_token):
                        _raise_short_error(403, "RA_DEVICE_TOKEN_INVALID")

            # Read & cryptographically verify the EXACT generation bound to this atomic snapshot
            try:
                content = ra_store.read_generation_artifact(
                    active_gen,
                    resolved_target,
                    norm_device,
                    verify_digest=True,
                    check_revocations=True,
                )
            except (OSError, UnicodeError):
                content = None
            if content is None:
                raise HTTPException(status_code=503, detail="已发布订阅制品缺失、已撤销或摘要不符，已停止下发")

            headers = {
                "Cache-Control": "no-store, private",
                "Pragma": "no-cache",
                "X-Policy-Commit": str(manifest.get("short_sha", "")),
                "X-Policy-Target": resolved_target,
                "X-Remote-Access-Generation": active_gen,
            }
            return Response(content=content, media_type=MEDIA_TYPES[resolved_target], headers=headers)


@router.get("/sub")
def get_subscription(
    request: Request,
    token: str | None = Query(default=None),
    target: str | None = Query(default=None),
    device: str | None = Query(default=None),
) -> Response:
    supplied = _extract_supplied_token(request, token)
    return _serve_atomic_subscription(
        request,
        supplied_token=supplied,
        target_param=target,
        device_param=device,
        is_legacy=False,
    )


def _handle_legacy_subscription(
    prefix: str,
    request: Request,
    token: str | None,
    target: str | None,
    device: str | None,
) -> Response:
    store = request.app.state.store
    expected = store.get_legacy_prefix()
    if not expected:
        raise HTTPException(status_code=404, detail="Legacy subscription route is not enabled")
    supplied_prefix = prefix.strip("/")
    if not hmac.compare_digest(supplied_prefix, expected):
        raise HTTPException(status_code=403, detail="Invalid legacy subscription prefix")
    if token is not None and not store.verify_sub_token(token):
        raise HTTPException(status_code=403, detail="订阅令牌无效或已禁用")
    return _serve_atomic_subscription(
        request,
        supplied_token=(token or "").strip(),
        target_param=target,
        device_param=device,
        is_legacy=True,
    )


@router.get("/{prefix:path}/share/file/proxy-config")
def get_legacy_subscription_share(
    prefix: str,
    request: Request,
    token: str | None = Query(default=None),
    target: str | None = Query(default=None),
    device: str | None = Query(default=None),
) -> Response:
    return _handle_legacy_subscription(prefix, request, token, target, device)


@router.get("/{prefix:path}/api/file/proxy-config")
def get_legacy_subscription_api(
    prefix: str,
    request: Request,
    token: str | None = Query(default=None),
    target: str | None = Query(default=None),
    device: str | None = Query(default=None),
) -> Response:
    return _handle_legacy_subscription(prefix, request, token, target, device)
