"""Proxy node CRUD (strictly masked), URI import, region matching preview, and subscription links."""
from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from ..compiler import match_nodes_for_region
from ..models import NodeImportURIRequest, NodeReorderRequest, NodeStructuredRequest, NodeToggleRequest
from ..node_parser import build_outbound_from_structured, mask_node_record, parse_uris

router = APIRouter(prefix="/api/nodes", tags=["nodes"])


def _region_preview(policy: dict[str, Any], nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    regions = (policy.get("regions") or {}).get("list") or []
    preview: list[dict[str, Any]] = []
    for r in regions:
        if not isinstance(r, dict) or not r.get("name"):
            continue
        singbox_nodes = match_nodes_for_region(r, nodes, client="singbox")
        surge_nodes = match_nodes_for_region(r, nodes, client="surge")
        preview.append({
            "name": r["name"],
            "filter": r.get("filter", ""),
            "prefer": r.get("prefer", ""),
            "matched_all": [m["tag"] for m in singbox_nodes],
            "matched_surge": [m["tag"] for m in surge_nodes],
        })
    return preview


def _list_nodes_payload(request: Request) -> dict[str, Any]:
    store = request.app.state.store
    policy = store.read_draft_policy()
    manual_nodes = store.load_nodes()
    all_nodes = store.load_all_node_records()
    regions = _region_preview(policy, all_nodes)

    node_to_regions: dict[str, list[str]] = {}
    for reg in regions:
        for tag in reg["matched_all"]:
            node_to_regions.setdefault(tag, []).append(reg["name"])

    masked = [
        mask_node_record(n, matched_regions=node_to_regions.get((n.get("outbound") or {}).get("tag", ""), []))
        for n in manual_nodes
    ]
    return {
        "nodes": masked,
        "regions_preview": regions,
        "devices": policy.get("devices") or {},
        "subscription": store.get_primary_token_masked(),
    }


@router.get("")
def list_nodes(request: Request) -> dict[str, Any]:
    return _list_nodes_payload(request)


def _clean_tags(raw: list[str] | None) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in raw or []:
        t = str(item or "").strip()
        if t and t not in seen:
            seen.add(t)
            out.append(t)
    return out


@router.post("/import-uri")
def import_nodes_uri(payload: NodeImportURIRequest, request: Request) -> dict[str, Any]:
    store = request.app.state.store
    try:
        parsed_outbounds = parse_uris(payload.uris)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not parsed_outbounds:
        raise HTTPException(status_code=400, detail="未解析到有效节点 URI")

    nodes = store.load_nodes()
    added_ids: list[str] = []
    for ob in parsed_outbounds:
        nid = uuid.uuid4().hex[:12]
        nodes.append({"id": nid, "enabled": True, "outbound": ob, "note": "", "tier": "standard", "tags": []})
        added_ids.append(nid)
    store.save_nodes(nodes)
    resp = _list_nodes_payload(request)
    resp["imported_ids"] = added_ids
    return resp


@router.post("")
def create_node(payload: NodeStructuredRequest, request: Request) -> dict[str, Any]:
    store = request.app.state.store
    try:
        ob = build_outbound_from_structured(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    nodes = store.load_nodes()
    nid = uuid.uuid4().hex[:12]
    nodes.append({
        "id": nid,
        "enabled": payload.enabled,
        "outbound": ob,
        "note": payload.note,
        "tier": payload.tier,
        "tags": _clean_tags(payload.tags),
    })
    store.save_nodes(nodes)
    resp = _list_nodes_payload(request)
    resp["created_id"] = nid
    return resp


@router.put("/{node_id}")
def update_node(node_id: str, payload: NodeStructuredRequest, request: Request) -> dict[str, Any]:
    store = request.app.state.store
    nodes = store.load_nodes()
    for n in nodes:
        if n["id"] == node_id:
            try:
                ob = build_outbound_from_structured(payload.model_dump(), existing_outbound=n.get("outbound"))
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            n["outbound"] = ob
            n["enabled"] = payload.enabled
            n["note"] = payload.note
            n["tier"] = payload.tier
            n["tags"] = _clean_tags(payload.tags)
            store.save_nodes(nodes)
            return _list_nodes_payload(request)
    raise HTTPException(status_code=404, detail="节点不存在")


@router.patch("/{node_id}/toggle")
def toggle_node(node_id: str, payload: NodeToggleRequest, request: Request) -> dict[str, Any]:
    store = request.app.state.store
    nodes = store.load_nodes()
    for n in nodes:
        if n["id"] == node_id:
            n["enabled"] = payload.enabled
            store.save_nodes(nodes)
            return _list_nodes_payload(request)
    raise HTTPException(status_code=404, detail="节点不存在")


@router.post("/reorder")
def reorder_nodes(payload: NodeReorderRequest, request: Request) -> dict[str, Any]:
    store = request.app.state.store
    nodes = store.load_nodes()
    by_id = {n["id"]: n for n in nodes}
    ordered = [by_id[i] for i in payload.ids if i in by_id]
    remaining = [n for n in nodes if n["id"] not in set(payload.ids)]
    store.save_nodes(ordered + remaining)
    return _list_nodes_payload(request)


@router.delete("/{node_id}")
def delete_node(node_id: str, request: Request) -> dict[str, Any]:
    store = request.app.state.store
    nodes = store.load_nodes()
    new_nodes = [n for n in nodes if n["id"] != node_id]
    if len(new_nodes) == len(nodes):
        raise HTTPException(status_code=404, detail="节点不存在")
    store.save_nodes(new_nodes)
    return _list_nodes_payload(request)


@router.get("/subscription-links")
def get_subscription_links(
    request: Request,
    reveal: bool = Query(default=False, description="Explicitly reveal subscription token for copying"),
) -> dict[str, Any]:
    store = request.app.state.store
    settings = request.app.state.settings
    policy = store.read_draft_policy()
    devices = policy.get("devices") or {}

    rt = getattr(request.app.state, "runtime_settings", None)
    eff_base = rt.sub_base_url() if rt is not None else settings.sub_base_url
    base = eff_base or str(request.base_url).rstrip("/")
    masked_meta = store.get_primary_token_masked()
    tok_placeholder = "<TOKEN>"
    legacy_placeholder = "<LEGACY_PREFIX>"

    if reveal:
        raw = store.get_primary_token_raw()
        token_val = raw["token"] or tok_placeholder
        legacy_val = raw["legacy_prefix"]
    else:
        token_val = tok_placeholder
        legacy_val = legacy_placeholder if masked_meta["legacy_enabled"] else ""

    if store.is_remote_access_enabled():
        from datetime import datetime, timezone
        from ..remote_access import parse_utc_iso

        active_cfg = store.remote_access.load_active()
        rev = store.remote_access.load_revocations()
        now = datetime.now(timezone.utc)
        links = [
            {"label": "Mihomo (Clash 基础)", "target": "clash", "device": "", "url": f"{base}/sub?token={token_val}&target=clash"},
            {"label": "Surge (基础)", "target": "surge", "device": "", "url": f"{base}/sub?token={token_val}&target=surge"},
        ]
        seen_device_targets: set[tuple[str, str]] = set()
        for grant in active_cfg.grants:
            if not grant.enabled:
                continue
            if (
                grant.id in rev["grant_ids"]
                or grant.opaque_user_id in rev["opaque_user_ids"]
                or grant.credential_ref in rev["credential_refs"]
            ):
                continue
            grant_exp = parse_utc_iso(grant.expires_at)
            if grant_exp is not None and grant_exp <= now:
                continue
            dev_meta = devices.get(grant.device_id) if isinstance(devices, dict) else {}
            dev_label = dev_meta.get("name", grant.device_id) if isinstance(dev_meta, dict) else grant.device_id
            for tgt in grant.targets:
                key = (grant.device_id, tgt)
                if key in seen_device_targets:
                    continue
                seen_device_targets.add(key)
                active_tok_count = store.remote_access.count_active_tokens_for_device(grant.device_id, tgt)
                links.append({
                    "label": f"{dev_label} · {tgt}（专属设备令牌）",
                    "target": tgt,
                    "device": grant.device_id,
                    "grant_id": grant.id,
                    "requires_device_token": True,
                    "has_active_token": active_tok_count > 0,
                    "active_token_count": active_tok_count,
                    "url": f"{base}/sub?token=<DEVICE_TOKEN>&target={tgt}&device={grant.device_id}",
                })
        return {
            "revealed": reveal,
            "remote_access_enabled": True,
            "meta": masked_meta,
            "links": links,
            "legacy_url": "",
        }

    links = [
        {"label": "sing-box (代理网关)", "target": "singbox", "device": "", "url": f"{base}/sub?token={token_val}&target=singbox"},
        {"label": "Mihomo (Clash 通用)", "target": "clash", "device": "", "url": f"{base}/sub?token={token_val}&target=clash"},
        {"label": "Surge (通用)", "target": "surge", "device": "", "url": f"{base}/sub?token={token_val}&target=surge"},
    ]
    for dev_id, meta in devices.items():
        if not isinstance(meta, dict):
            continue
        for c in meta.get("clients") or []:
            tgt = "surge" if str(c).lower() == "surge" else "clash"
            links.append({
                "label": f"{meta.get('name', dev_id)} · {c}（含回家 WG）",
                "target": tgt,
                "device": dev_id,
                "url": f"{base}/sub?token={token_val}&target={tgt}&device={dev_id}",
            })

    legacy_url = f"{base}/{legacy_val}/share/file/proxy-config" if legacy_val else ""
    return {
        "revealed": reveal,
        "meta": masked_meta,
        "links": links,
        "legacy_url": legacy_url,
    }
