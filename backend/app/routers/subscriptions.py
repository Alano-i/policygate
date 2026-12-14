"""External Subscriptions (外部订阅) REST API mounted under /api/subscriptions."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request

from ..models import SubscriptionCreateRequest, SubscriptionUpdateRequest
from ..validator import run_validation_pipeline

router = APIRouter(prefix="/api/subscriptions", tags=["subscriptions"])


def _make_auto_publish_callback(app_state: Any):
    async def _callback(sub: dict[str, Any]) -> dict[str, Any] | None:
        store = app_state.store
        renderer = app_state.renderer
        settings = app_state.settings
        rt = getattr(app_state, "runtime_settings", None)
        gateway_driver = getattr(app_state, "gateway_driver", None)
        control_enabled = bool(
            gateway_driver.control_available
            if gateway_driver is not None
            else (rt.router_ssh() if rt is not None else settings.router_ssh)
        )
        final_result: dict[str, Any] | None = None
        async for ev, data in run_validation_pipeline(
            store,
            renderer,
            settings,
            apply=True,
            message=f"同步外部订阅: {sub.get('name', sub.get('id', ''))}",
            check_remote=False,
            check_router=control_enabled,
            reload_gateway=control_enabled,
            gateway_driver=gateway_driver,
            use_active_remote_access=True,
        ):
            if ev == "result":
                final_result = data
        return final_result

    return _callback


def _list_payload(request: Request) -> dict[str, Any]:
    svc = request.app.state.subscriptions
    subs = svc.list_subscriptions()
    return {
        "subscriptions": subs,
        "fetch_proxy_configured": bool(svc.fetch_proxy),
    }


@router.get("")
def list_subscriptions(request: Request) -> dict[str, Any]:
    return _list_payload(request)


@router.post("")
async def create_subscription(payload: SubscriptionCreateRequest, request: Request) -> dict[str, Any]:
    svc = request.app.state.subscriptions
    try:
        created = svc.create_subscription(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    sync_result: dict[str, Any] | None = None
    if payload.sync_now:
        sync_result = await svc.sync_subscription(
            created["id"],
            auto_publish_callback=_make_auto_publish_callback(request.app.state),
        )
        created = sync_result["subscription"]

    return {
        "subscription": created,
        "sync_result": sync_result,
        **_list_payload(request),
    }


@router.put("/{sub_id}")
async def update_subscription(sub_id: str, payload: SubscriptionUpdateRequest, request: Request) -> dict[str, Any]:
    svc = request.app.state.subscriptions
    try:
        updated = svc.update_subscription(sub_id, payload.model_dump(exclude_unset=True))
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    sync_result: dict[str, Any] | None = None
    if payload.sync_now:
        sync_result = await svc.sync_subscription(
            sub_id,
            auto_publish_callback=_make_auto_publish_callback(request.app.state),
        )
        updated = sync_result["subscription"]

    return {
        "subscription": updated,
        "sync_result": sync_result,
        **_list_payload(request),
    }


@router.delete("/{sub_id}")
def delete_subscription(sub_id: str, request: Request) -> dict[str, Any]:
    svc = request.app.state.subscriptions
    ok = svc.delete_subscription(sub_id)
    if not ok:
        raise HTTPException(status_code=404, detail="订阅不存在")
    return {
        "ok": True,
        **_list_payload(request),
    }


@router.post("/sync-all")
async def sync_all_subscriptions(request: Request) -> dict[str, Any]:
    svc = request.app.state.subscriptions
    results = await svc.sync_all_enabled(
        auto_publish_callback=_make_auto_publish_callback(request.app.state),
    )
    return {
        "results": results,
        **_list_payload(request),
    }


@router.post("/{sub_id}/sync")
async def sync_one_subscription(sub_id: str, request: Request) -> dict[str, Any]:
    svc = request.app.state.subscriptions
    try:
        res = await svc.sync_subscription(
            sub_id,
            auto_publish_callback=_make_auto_publish_callback(request.app.state),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {
        **res,
        **_list_payload(request),
    }


@router.get("/{sub_id}/nodes")
def preview_subscription_nodes(sub_id: str, request: Request) -> dict[str, Any]:
    svc = request.app.state.subscriptions
    store = request.app.state.store
    policy = store.read_draft_policy()
    try:
        nodes = svc.preview_nodes(sub_id, policy)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    raw_sub = svc.get_subscription_raw(sub_id)
    meta = svc.load_all_meta().get(sub_id)
    return {
        "subscription": svc.sanitize_subscription(raw_sub, meta) if raw_sub else None,
        "nodes": nodes,
        "total": len(nodes),
    }
