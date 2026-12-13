"""Subscription delivery endpoints (/sub and optional legacy compatibility route).

Always serves strictly from published live/ snapshot — NEVER from dirty draft.
"""
from __future__ import annotations

import hmac
from fastapi import APIRouter, HTTPException, Query, Request, Response

from ..device_id import device_published, validate_device_id

router = APIRouter(tags=["subscription"])

MEDIA_TYPES = {
    "singbox": "application/json; charset=utf-8",
    "clash": "text/yaml; charset=utf-8",
    "surge": "text/plain; charset=utf-8",
}


def detect_target(target_param: str | None, user_agent: str | None) -> str:
    """Match generator.js detectTarget() exactly."""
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
    return "singbox"


def _serve_live_subscription(request: Request, target_param: str | None, device_param: str | None) -> Response:
    store = request.app.state.store

    target = detect_target(target_param, request.headers.get("user-agent"))
    if target not in MEDIA_TYPES:
        raise HTTPException(status_code=400, detail=f"不支持的订阅目标: {target}")
    try:
        device = validate_device_id(device_param) if device_param is not None else ""
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    with store.live_lock:
        if not store.has_live():
            raise HTTPException(status_code=503, detail="尚无已发布配置，请先在面板中完成首次发布")
        manifest = store.load_live_manifest() or {}
        if device and not device_published(manifest, device, target):
            raise HTTPException(404, "未发布该设备的订阅")
        try:
            content = store.verified_artifact(target, device)
        except (OSError, UnicodeError):
            content = None
        if content is None:
            raise HTTPException(503, "已发布订阅制品缺失或摘要不符，已停止下发，请重新发布")

    headers = {
        "Cache-Control": "no-store",
        "X-Policy-Commit": str(manifest.get("short_sha", "")),
        "X-Policy-Target": target,
    }
    return Response(content=content, media_type=MEDIA_TYPES[target], headers=headers)


@router.get("/sub")
def get_subscription(
    request: Request,
    token: str | None = Query(default=None),
    target: str | None = Query(default=None),
    device: str | None = Query(default=None),
) -> Response:
    store = request.app.state.store
    supplied = token
    if not supplied:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            supplied = auth[7:].strip()
    if not supplied:
        raise HTTPException(status_code=401, detail="缺少订阅令牌 token")
    if not store.verify_sub_token(supplied):
        raise HTTPException(status_code=403, detail="订阅令牌无效或已禁用")
    return _serve_live_subscription(request, target, device)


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
    supplied = prefix.strip("/")
    if not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=403, detail="Invalid legacy subscription prefix")
    if token is not None and not store.verify_sub_token(token):
        raise HTTPException(status_code=403, detail="订阅令牌无效或已禁用")
    return _serve_live_subscription(request, target, device)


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
