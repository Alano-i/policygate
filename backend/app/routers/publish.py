"""Publish preview/apply (SSE streaming), diff, status, and Git history/rollback routes."""
from __future__ import annotations

import json
from typing import Any

import yaml
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse

from ..compiler import analyze_conflicts, compile_policy
from ..models import PublishApplyRequest, PublishPreviewRequest, RollbackRequest
from ..remote_access import (
    ERROR_CODE_MESSAGES,
    collect_protected_cidrs,
    format_short_error,
)
from ..validator import compute_structured_diff, gateway_status, run_validation_pipeline, sync_live_gateway

router = APIRouter(tags=["publish"])


def _sse_pack(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


def _guard_publish_not_locked(request: Request) -> None:
    store = request.app.state.store
    settings = request.app.state.settings
    if store.remote_access.is_admin_auth_locked(settings):
        raise HTTPException(
            status_code=403,
            detail={
                "code": "RA_ADMIN_AUTH_MISSING",
                "detail": ERROR_CODE_MESSAGES["RA_ADMIN_AUTH_MISSING"],
            },
        )


def build_features_flags(request: Request) -> dict[str, Any]:
    store = request.app.state.store
    settings = request.app.state.settings
    rt = getattr(request.app.state, "runtime_settings", None)
    iptv_svc = getattr(request.app.state, "iptv", None)
    device_registry = getattr(request.app.state, "device_registry", None)
    agh_client = getattr(request.app.state, "agh_client", None)
    vps_monitor = getattr(request.app.state, "vps_monitor", None)
    subscriptions_svc = getattr(request.app.state, "subscriptions", None)

    home_wg = store.load_home_wg() or {}
    home_wg_devices = home_wg.get("devices") if isinstance(home_wg, dict) else {}
    vps_count = len(vps_monitor.list_monitors()) if vps_monitor is not None else 0

    deployment_mode = rt.deployment_mode() if rt is not None else "pbr_router"
    gateway_driver_name = (
        rt.effective_gateway_driver()
        if rt is not None
        else (getattr(getattr(request.app.state, "gateway_driver", None), "driver_name", None) or "legacy_ssh")
    )
    conn_agents_map = rt.conn_agents_dict() if rt is not None else settings.conn_agents_dict()
    gateway_url = rt.gateway_api_url() if rt is not None else settings.effective_gateway_api_url()
    router_ssh = rt.router_ssh() if rt is not None else settings.router_ssh
    sub_base_url = rt.sub_base_url() if rt is not None else settings.sub_base_url
    fetch_proxy = rt.sub_fetch_proxy() if rt is not None else (subscriptions_svc.fetch_proxy if subscriptions_svc else "")
    setup_status = (
        rt.get_setup_status(store=store, subscriptions_svc=subscriptions_svc, agh_client=agh_client)
        if rt is not None
        else {"setup_completed": True, "needs_setup": False}
    )
    kc = getattr(request.app.state, "kernel_capabilities", None)
    gateway_kernel = (
        kc.build_summary()
        if (kc is not None and hasattr(kc, "build_summary"))
        else None
    )

    return {
        "deployment_mode": deployment_mode,
        "gateway_driver": gateway_driver_name,
        "iptv_enabled": bool(iptv_svc and iptv_svc.is_enabled),
        "unifi_configured": bool(device_registry and device_registry.is_unifi_configured()),
        "conn_agents_configured": bool(conn_agents_map),
        "conn_agents_count": len(conn_agents_map),
        "agh_configured": bool(agh_client and agh_client.is_configured()),
        "vps_monitors_count": vps_count,
        "home_wg_configured": bool(isinstance(home_wg_devices, dict) and len(home_wg_devices) > 0),
        "gateway_configured": bool(gateway_url),
        "ssh_configured": bool(router_ssh),
        "sub_base_url": sub_base_url,
        "fetch_proxy_configured": bool(fetch_proxy),
        "setup_completed": bool(setup_status.get("setup_completed", False)),
        "needs_setup": bool(setup_status.get("needs_setup", False)),
        "gateway_kernel": gateway_kernel,
        "remote_access_enabled": store.is_remote_access_enabled(),
        "remote_access_locked": store.remote_access.is_admin_auth_locked(settings),
    }


@router.get("/api/features")
def get_features(request: Request) -> dict[str, Any]:
    return build_features_flags(request)


@router.get("/api/status")
def get_system_status(request: Request) -> dict[str, Any]:
    store = request.app.state.store
    settings = request.app.state.settings
    rt = getattr(request.app.state, "runtime_settings", None)
    gateway_driver = getattr(request.app.state, "gateway_driver", None)
    manifest = store.load_live_manifest()
    router_ssh = rt.router_ssh() if rt is not None else settings.router_ssh
    deployment_mode = rt.deployment_mode() if rt is not None else "pbr_router"
    gateway_control_available = bool(
        gateway_driver.control_available
        if gateway_driver is not None
        else (bool(router_ssh) and deployment_mode != "client_only")
    )
    features = build_features_flags(request)
    return {
        "dirty": store.is_draft_dirty(),
        "has_live": store.has_live(),
        "live": manifest,
        **gateway_status(manifest, gateway_driver),
        "capabilities": {
            "node": False,  # Legacy status field retained for existing clients.
            "render": request.app.state.renderer.available(),
            "mihomo": settings.has_mihomo(),
            "singbox": settings.has_singbox(),
            "router_ssh_configured": bool(router_ssh) and deployment_mode != "client_only",
            "gateway_control_available": gateway_control_available,
        },
        "gateway": gateway_driver.metadata() if gateway_driver else None,
        "gateway_kernel": features.get("gateway_kernel"),
        "settings_generation": getattr(rt, "generation", 0),
        "features": features,
    }


@router.get("/api/publish/diff")
def get_publish_diff(request: Request) -> dict[str, Any]:
    _guard_publish_not_locked(request)
    store = request.app.state.store
    draft_yaml = store.read_draft_yaml()
    draft_policy = yaml.safe_load(draft_yaml) or {}
    compiled = compile_policy(draft_policy)
    compiled.errors.extend(c["message"] for c in analyze_conflicts(draft_policy) if c["severity"] == "error")
    manifest = store.load_live_manifest()
    rendered = None
    # Legacy manifests have no target profile to compare against. Their summary
    # stays policy-only until the first complete preview or publish.
    if compiled.ok and manifest and manifest.get("singbox_compat"):
        try:
            sb_ov = store.load_singbox_overlay()
            ra_draft = store.remote_access.load_draft()
            ra_mats = store.remote_access.build_render_materials(
                ra_draft,
                protected_cidrs=collect_protected_cidrs(
                    ra_draft,
                    singbox_overlay=sb_ov,
                    runtime_settings=getattr(request.app.state, "runtime_settings", None),
                ) if ra_draft.enabled else (),
            )
            r_kwargs: dict[str, Any] = {
                "singbox_compat": request.app.state.kernel_capabilities.build_generator_compat(),
            }
            if ra_mats is not None:
                r_kwargs["remote_access_materials"] = ra_mats
            rendered, _ = request.app.state.renderer.render_all_with_meta(
                compiled.rules_json, store.get_enabled_outbounds(), sb_ov,
                store.load_client_overlay(), store.load_home_wg(), draft_policy.get("devices"),
                **r_kwargs,
            )
        except RuntimeError as exc:
            compiled.errors.append(str(exc))
    diff = compute_structured_diff(
        draft_rules=compiled.rules_json,
        draft_yaml=draft_yaml,
        live_rules=store.read_live_rules(),
        live_yaml=store.read_live_yaml(),
        rendered_draft=rendered,
        live_rendered=store.get_all_live_rendered(list(rendered)) if rendered else None,
        live_manifest=manifest,
        nodes_changed=store.is_nodes_dirty(),
    )
    sync = gateway_status(manifest, request.app.state.gateway_driver)
    diff.update(sync)
    return {
        **sync,
        "dirty": store.is_draft_dirty(),
        "compile_ok": compiled.ok,
        "compile_errors": compiled.errors,
        "compile_warnings": compiled.warnings,
        "diff": diff,
        "live": manifest,
    }


@router.post("/api/publish/reapply")
def reapply_live(request: Request, sha: str) -> dict[str, Any]:
    _guard_publish_not_locked(request)
    store = request.app.state.store
    current = request.app.state.gateway_driver
    driver = current.frozen()
    with store.publish_lock:
        # Unconditionally block reapply before ANY public/private branch whenever an unfinished
        # remote-access intent or emergency-disable lock exists.
        if store.remote_access.has_pending_or_uncertain_intent():
            raise HTTPException(409, format_short_error("RA_PUBLISH_UNCERTAIN_LOCKED"))
        cur_intent = store.remote_access.load_intent() or {}
        if store.remote_access.is_emergency_disabled() or cur_intent.get("status") == "emergency_superseded":
            raise HTTPException(409, format_short_error("RA_EMERGENCY_DISABLED_LOCKED"))
        manifest = store.load_live_manifest()
        if not manifest or manifest["commit_sha"] != sha:
            raise HTTPException(409, "线上版本已变更，请刷新后重试")
        is_private = manifest.get("artifact_storage") == "private"
        ra_involved = bool(
            is_private
            or store.is_remote_access_enabled()
            or store.remote_access.is_private_isolation_active()
        )
        if ra_involved:
            if driver.driver_name != "native_agent" or driver.deployment_mode == "client_only":
                raise HTTPException(409, format_short_error("RA_NATIVE_DRIVER_REQUIRED"))
            if not getattr(driver, "is_uds_transport", False):
                raise HTTPException(409, format_short_error("RA_UDS_TRANSPORT_REQUIRED"))
        if is_private:
            gen = str(manifest.get("private_generation") or "")
            if not gen or not store.remote_access.load_generation_index(gen):
                raise HTTPException(409, "私密制品代目录缺失，请重新发布")
            if store.remote_access.load_active_record().get("active_generation") != gen:
                raise HTTPException(409, "线上私密制品代与活动指针不一致，请重新发布")
            if store.remote_access.check_generation_revocations(gen, "singbox"):
                raise HTTPException(409, format_short_error("RA_REVOKED_CREDENTIAL_IN_ARTIFACT"))
        elif not manifest.get("digests", {}).get("singbox"):
            raise HTTPException(409, "旧版制品没有校验摘要，请先重新发布")
        try:
            return sync_live_gateway(store, manifest, driver, current.runtime_settings, preflight=True)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc


@router.post("/api/publish/preview")
async def publish_preview(payload: PublishPreviewRequest, request: Request) -> StreamingResponse:
    _guard_publish_not_locked(request)
    store = request.app.state.store
    renderer = request.app.state.renderer
    settings = request.app.state.settings
    gateway_driver = getattr(request.app.state, "gateway_driver", None)
    kernel_capabilities = getattr(request.app.state, "kernel_capabilities", None)

    async def _gen():
        async for ev, data in run_validation_pipeline(
            store,
            renderer,
            settings,
            apply=False,
            check_remote=payload.check_remote,
            check_router=payload.check_router,
            gateway_driver=gateway_driver,
            kernel_capabilities=kernel_capabilities,
        ):
            yield _sse_pack(ev, data)

    return StreamingResponse(
        _gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/api/publish/apply")
async def publish_apply(payload: PublishApplyRequest, request: Request) -> StreamingResponse:
    _guard_publish_not_locked(request)
    store = request.app.state.store
    renderer = request.app.state.renderer
    settings = request.app.state.settings
    gateway_driver = getattr(request.app.state, "gateway_driver", None)
    kernel_capabilities = getattr(request.app.state, "kernel_capabilities", None)

    async def _gen():
        async for ev, data in run_validation_pipeline(
            store,
            renderer,
            settings,
            apply=True,
            message=payload.message,
            check_remote=payload.check_remote,
            check_router=payload.check_router,
            reload_gateway=payload.effective_reload_gateway,
            gateway_driver=gateway_driver,
            kernel_capabilities=kernel_capabilities,
        ):
            yield _sse_pack(ev, data)

    return StreamingResponse(
        _gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/api/history")
def list_history(request: Request) -> dict[str, Any]:
    store = request.app.state.store
    return {
        "commits": store.git_log(limit=50),
        "live": store.load_live_manifest(),
    }


@router.get("/api/history/{sha}")
def get_history_commit(sha: str, request: Request) -> dict[str, Any]:
    store = request.app.state.store
    try:
        policy_yaml = store.git_show_policy(sha)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    parsed = yaml.safe_load(policy_yaml) or {}
    compiled = compile_policy(parsed)
    diff_vs_live = compute_structured_diff(
        draft_rules=compiled.rules_json,
        draft_yaml=policy_yaml,
        live_rules=store.read_live_rules(),
        live_yaml=store.read_live_yaml(),
    )
    return {
        "sha": sha,
        "policy_yaml": policy_yaml,
        "diff_vs_live": diff_vs_live,
    }


@router.post("/api/history/{sha}/rollback")
async def rollback_history(sha: str, payload: RollbackRequest, request: Request) -> dict[str, Any]:
    if payload.auto_publish:
        _guard_publish_not_locked(request)
    store = request.app.state.store
    renderer = request.app.state.renderer
    settings = request.app.state.settings
    gateway_driver = getattr(request.app.state, "gateway_driver", None)
    kernel_capabilities = getattr(request.app.state, "kernel_capabilities", None)

    try:
        old_yaml = store.git_show_policy(sha)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    store.write_draft_yaml(old_yaml)

    if not payload.auto_publish:
        return {
            "ok": True,
            "published": False,
            "restored_sha": sha,
            "message": f"已将版本 {sha[:7]} 恢复到草稿区，请在「预演与发布」中校验并发布",
        }

    final_result: dict[str, Any] | None = None
    async for ev, data in run_validation_pipeline(
        store,
        renderer,
        settings,
        apply=True,
        message=f"Rollback to {sha[:7]}",
        check_remote=False,
        check_router=True,
        reload_gateway=payload.effective_reload_gateway,
        gateway_driver=gateway_driver,
        kernel_capabilities=kernel_capabilities,
        use_active_remote_access=True,
    ):
        if ev == "result":
            final_result = data

    if not final_result or not final_result.get("applied"):
        raise HTTPException(
            status_code=422,
            detail={
                "message": "回滚版本未通过校验，已恢复至草稿区但未发布",
                "errors": (final_result or {}).get("errors", []),
            },
        )
    return {
        "ok": True,
        "published": True,
        "restored_sha": sha,
        "new_commit_sha": final_result["commit_sha"],
        "short_sha": final_result["short_sha"],
    }
