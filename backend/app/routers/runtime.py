"""Live gateway (sing-box / Mihomo) Clash API same-origin HTTP/WS proxy and runtime overview aggregator."""
from __future__ import annotations

import asyncio
import logging
from typing import Any
from urllib.parse import quote, urlencode

import httpx
import websockets
from fastapi import APIRouter, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse

from ..auth import authenticated, is_fail_closed_locked
from ..gateway_driver import (
    GatewayDriver,
    LegacySSHDriver,
    create_gateway_driver,
    extract_clash_secret_from_store,
    http_to_ws_url,
    parse_failover_log_line,
    sanitize_secret,
    ws_connect_kwargs,
)
from ..kernel_capabilities import parse_clash_api_singbox_version
from ..models import DelayTestRequest
from ..runtime_settings import DelayTestUrlError, validate_delay_test_url

logger = logging.getLogger("policy-panel.runtime")

router = APIRouter(tags=["runtime"])

ALLOWED_LOG_LEVELS = frozenset({"debug", "info", "warning", "error", "silent"})


def _get_clash_secret(store: Any) -> str:
    """Read optional experimental.clash_api.secret from sing-box overlay."""
    return extract_clash_secret_from_store(store)


def _clash_headers(secret: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {secret}"} if secret else {}


def _sanitize_error(exc: Exception, secret: str = "") -> str:
    return sanitize_secret(exc, secret)


def _http_to_ws_url(base_http_url: str, path: str, query_string: str = "") -> str:
    return http_to_ws_url(base_http_url, path, query_string)


def _ws_connect_kwargs(headers: dict[str, str]) -> dict[str, Any]:
    return ws_connect_kwargs(headers)


def _fetch_failover_logs_sync(router_ssh: str) -> list[dict[str, Any]]:
    driver = LegacySSHDriver(base_url="", router_ssh=router_ssh)
    return driver.get_failover_logs(limit=30)


_DEFAULT_FETCH_FAILOVER_LOGS = _fetch_failover_logs_sync


def _get_driver(app_state: Any) -> GatewayDriver:
    driver = getattr(app_state, "gateway_driver", None)
    if isinstance(driver, GatewayDriver):
        return driver
    rt = getattr(app_state, "runtime_settings", None)
    return create_gateway_driver(app_state.settings, store=app_state.store, runtime_settings=rt)


def _encode_subpath(request: Request, fallback_path: str) -> str:
    """Preserve exact percent-encoding for Clash proxy paths (e.g., emoji/CJK proxy names)."""
    raw_path = request.scope.get("raw_path")
    prefix = b"/api/clash/"
    if isinstance(raw_path, (bytes, bytearray)) and raw_path.startswith(prefix):
        tail = raw_path[len(prefix):]
        try:
            return tail.decode("ascii").lstrip("/")
        except UnicodeDecodeError:
            pass
    cleaned = fallback_path.lstrip("/")
    if not cleaned:
        return ""
    return "/".join(quote(seg, safe="") for seg in cleaned.split("/"))


def _extract_latest_delay(item: dict[str, Any]) -> tuple[int | None, str | None]:
    history = item.get("history")
    if isinstance(history, list) and history:
        last = history[-1]
        if isinstance(last, dict):
            d = last.get("delay")
            t = last.get("time")
            if isinstance(d, (int, float)) and d > 0:
                return int(d), str(t) if t else None
            return None, str(t) if t else None
    return None, None


def _resolve_chain_leaf(name: str, proxies_map: dict[str, Any]) -> tuple[str, int | None, bool]:
    """Follow `now` pointers through nested selector/urltest groups to find effective leaf node & delay."""
    visited: set[str] = set()
    curr = name
    while curr and curr not in visited and len(visited) < 10:
        visited.add(curr)
        obj = proxies_map.get(curr)
        if not isinstance(obj, dict):
            break
        nxt = obj.get("now")
        if nxt and nxt != curr and nxt in proxies_map:
            curr = str(nxt)
            continue
        break

    leaf_obj = proxies_map.get(curr) if isinstance(proxies_map.get(curr), dict) else {}
    delay, _ = _extract_latest_delay(leaf_obj)
    if delay is None and name in proxies_map and isinstance(proxies_map[name], dict):
        delay, _ = _extract_latest_delay(proxies_map[name])

    leaf_type = str(leaf_obj.get("type") or "").lower()
    raw_alive = leaf_obj.get("alive")
    if isinstance(raw_alive, bool):
        alive = raw_alive
    elif leaf_type in {"direct", "reject", "block"}:
        alive = True
    else:
        alive = delay is not None and delay > 0
    return curr, delay, alive


def _build_groups_and_proxies(
    proxies_map: dict[str, Any],
    policy: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    scene_names = [s["name"] for s in (policy.get("scenes") or []) if isinstance(s, dict) and s.get("name")]
    region_names = [
        r["name"]
        for r in ((policy.get("regions") or {}).get("list") or [])
        if isinstance(r, dict) and r.get("name")
    ]
    scene_set = set(scene_names)
    region_set = set(region_names)

    groups_by_name: dict[str, dict[str, Any]] = {}
    leaf_proxies: dict[str, dict[str, Any]] = {}

    for name, obj in proxies_map.items():
        if not isinstance(obj, dict):
            continue
        ptype = str(obj.get("type") or "")
        all_members = obj.get("all")
        if isinstance(all_members, list) and len(all_members) > 0:
            if name in scene_set:
                category = "scene"
            elif name in region_set:
                category = "region"
            elif name == "GLOBAL" or name.startswith("🍃"):
                category = "system"
            else:
                category = "utility"

            resolved_node, eff_delay, alive = _resolve_chain_leaf(name, proxies_map)
            own_delay, _ = _extract_latest_delay(obj)
            groups_by_name[name] = {
                "name": name,
                "type": ptype,
                "category": category,
                "now": str(obj.get("now") or ""),
                "all": [str(m) for m in all_members],
                "resolved_node": resolved_node,
                "delay": own_delay if own_delay is not None else eff_delay,
                "alive": alive,
                "selectable": ptype.lower() == "selector",
            }
        else:
            delay, tested_at = _extract_latest_delay(obj)
            raw_alive = obj.get("alive")
            if isinstance(raw_alive, bool):
                alive = raw_alive
            elif ptype.lower() in {"direct", "reject", "block"}:
                alive = True
            else:
                alive = delay is not None and delay > 0
            leaf_proxies[name] = {
                "name": name,
                "type": ptype,
                "delay": delay,
                "alive": alive,
                "last_tested_at": tested_at,
            }

    ordered_names: list[str] = []
    seen: set[str] = set()
    for n in scene_names + region_names:
        if n in groups_by_name and n not in seen:
            ordered_names.append(n)
            seen.add(n)
    for cat in ("utility", "system"):
        for n, g in groups_by_name.items():
            if g["category"] == cat and n not in seen:
                ordered_names.append(n)
                seen.add(n)

    groups = [groups_by_name[n] for n in ordered_names]
    return groups, leaf_proxies


# ---------------- Runtime Overview & Concurrent Delay Test ----------------


@router.get("/api/runtime/overview")
async def get_runtime_overview(request: Request) -> dict[str, Any]:
    store = request.app.state.store
    driver = _get_driver(request.app.state)
    if hasattr(driver, "frozen"):
        driver = driver.frozen()
    generation = getattr(getattr(driver, "runtime_settings", None), "generation", 0)
    endpoint = (driver.control_endpoint if driver.driver_name == "native_agent"
                else f"{getattr(driver, 'router_ssh', '')}|{driver.base_url}")
    deployment_mode = driver.deployment_mode
    base_url = driver.base_url
    secret = driver.get_clash_secret()
    headers = driver.get_clash_headers(secret=secret)

    if deployment_mode == "client_only" or not base_url:
        return {
            "online": False,
            "version": None,
            "momo_api_url": base_url,
            "gateway_api_url": base_url,
            "gateway_driver": driver.driver_name,
            "deployment_mode": deployment_mode,
            "gateway_configured": bool(base_url),
            "groups": [],
            "proxies": {},
            "connections_count": 0,
            "upload_total": 0,
            "download_total": 0,
            "memory_bytes": 0,
            "failover_logs": [],
            "error": None,
        }

    if driver.driver_name == "legacy_ssh" and _fetch_failover_logs_sync is not _DEFAULT_FETCH_FAILOVER_LOGS:
        failover_task = asyncio.to_thread(_fetch_failover_logs_sync, getattr(driver, "router_ssh", ""))
    else:
        failover_task = asyncio.to_thread(driver.get_failover_logs, 30)

    online = False
    version: str | None = None
    proxies_raw: dict[str, Any] = {}
    connections_count = 0
    upload_total = 0
    download_total = 0
    memory_bytes = 0
    error_msg: str | None = None

    try:
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            ver_req = client.get(driver.build_http_url("version"), headers=headers)
            prx_req = client.get(driver.build_http_url("proxies"), headers=headers)
            con_req = client.get(driver.build_http_url("connections"), headers=headers)
            ver_res, prx_res, con_res = await asyncio.gather(
                ver_req, prx_req, con_req, return_exceptions=True
            )

        if isinstance(ver_res, Exception):
            error_msg = _sanitize_error(ver_res, secret)
        elif ver_res.status_code == 200:
            online = True
            vdata = ver_res.json()
            if isinstance(vdata, dict):
                version = str(vdata.get("version") or "")
                singbox_version = parse_clash_api_singbox_version(vdata)
                kc = getattr(request.app.state, "kernel_capabilities", None)
                if singbox_version and kc is not None and hasattr(kc, "record_probe"):
                    kc.record_probe(
                        version=singbox_version,
                        driver_name=driver.driver_name, endpoint=endpoint, settings_generation=generation,
                        source="clash_api_version",
                        tags_known=False,
                    )
        else:
            error_msg = f"网关 /version 返回 HTTP {ver_res.status_code}"

        if not isinstance(prx_res, Exception) and prx_res.status_code == 200:
            pdata = prx_res.json()
            if isinstance(pdata, dict) and isinstance(pdata.get("proxies"), dict):
                proxies_raw = pdata["proxies"]
                online = True

        if not isinstance(con_res, Exception) and con_res.status_code == 200:
            cdata = con_res.json()
            if isinstance(cdata, dict):
                conns = cdata.get("connections") or []
                connections_count = len(conns) if isinstance(conns, list) else 0
                upload_total = int(cdata.get("uploadTotal") or 0)
                download_total = int(cdata.get("downloadTotal") or 0)
                memory_bytes = int(cdata.get("memory") or 0)
    except Exception as exc:
        error_msg = _sanitize_error(exc, secret)

    failover_logs = await failover_task
    try:
        policy = store.read_draft_policy()
    except Exception:
        policy = {}

    groups, leaf_proxies = _build_groups_and_proxies(proxies_raw, policy)

    return {
        "online": online,
        "version": version,
        "momo_api_url": base_url,
        "gateway_api_url": base_url,
        "gateway_driver": driver.driver_name,
        "deployment_mode": deployment_mode,
        "gateway_configured": bool(base_url),
        "groups": groups,
        "proxies": leaf_proxies,
        "connections_count": connections_count,
        "upload_total": upload_total,
        "download_total": download_total,
        "memory_bytes": memory_bytes,
        "failover_logs": failover_logs,
        "error": error_msg if not online else None,
    }


@router.post("/api/runtime/delay-test")
async def run_delay_test(payload: DelayTestRequest, request: Request) -> dict[str, Any]:
    driver = _get_driver(request.app.state)

    try:
        url = validate_delay_test_url(payload.url) if payload.url else request.app.state.settings.delay_test_url
    except DelayTestUrlError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    names = [n.strip() for n in payload.names if n and n.strip()]
    sem = asyncio.Semaphore(6)
    http_timeout = max(3.0, (payload.timeout_ms / 1000.0) + 2.5)

    async with httpx.AsyncClient(timeout=http_timeout, trust_env=False) as client:
        async def _probe_one(name: str) -> tuple[str, dict[str, Any]]:
            async with sem:
                res = await driver.test_proxy_delay(
                    name,
                    url=url,
                    timeout_ms=payload.timeout_ms,
                    client=client,
                )
                return name, res

        pairs = await asyncio.gather(*(_probe_one(n) for n in names))

    return {"results": dict(pairs)}


# ---------------- Same-Origin Clash WebSocket Proxy ----------------


async def _bridge_clash_ws(
    websocket: WebSocket,
    upstream_path: str,
    *,
    validate_log_level: bool = False,
) -> None:
    settings = websocket.app.state.settings
    driver = _get_driver(websocket.app.state)

    admin_tok = settings.admin_auth_token
    if is_fail_closed_locked(websocket):
        await websocket.close(code=1008, reason="RA_ADMIN_AUTH_MISSING")
        return
    if not authenticated(websocket):
        await websocket.close(code=1008, reason="Admin authentication required")
        return

    # Validate log level allowlist for /logs streams before accepting upstream connection
    normalized_pairs: list[tuple[str, str]] | None = None
    if validate_log_level:
        raw_level = (websocket.query_params.get("level") or "info").strip().lower()
        if raw_level not in ALLOWED_LOG_LEVELS:
            await websocket.close(code=1008, reason="Invalid log level")
            return
        normalized_pairs = [
            (k, v)
            for k, v in websocket.query_params.multi_items()
            if k not in {"token", "level"}
        ]
        normalized_pairs.append(("level", raw_level))

    await websocket.accept()
    if driver.deployment_mode == "client_only" or not driver.base_url:
        try:
            await websocket.close(code=1008, reason="Gateway not configured")
        except Exception:
            pass
        return
    secret = driver.get_clash_secret()

    if normalized_pairs is not None:
        forwarded_qs = urlencode(normalized_pairs)
    elif websocket.url.query:
        if admin_tok:
            pairs = [(k, v) for k, v in websocket.query_params.multi_items() if k != "token"]
            forwarded_qs = urlencode(pairs)
        else:
            forwarded_qs = websocket.url.query
    else:
        forwarded_qs = ""

    upstream_url = driver.build_ws_url(upstream_path, forwarded_qs)
    connect_kwargs = driver.get_ws_connect_kwargs(secret=secret)

    try:
        async with websockets.connect(upstream_url, **connect_kwargs) as upstream:
            async def upstream_to_client() -> None:
                async for msg in upstream:
                    if isinstance(msg, bytes):
                        await websocket.send_bytes(msg)
                    else:
                        await websocket.send_text(msg)

            async def client_to_upstream() -> None:
                while True:
                    data = await websocket.receive_text()
                    await upstream.send(data)

            t_up = asyncio.create_task(upstream_to_client())
            t_dn = asyncio.create_task(client_to_upstream())
            done, pending = await asyncio.wait({t_up, t_dn}, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                exc = task.exception()
                if exc and not isinstance(exc, (WebSocketDisconnect, asyncio.CancelledError, websockets.ConnectionClosed)):
                    logger.debug("Clash WS %s closed with error: %s", upstream_path, _sanitize_error(exc, secret))
    except WebSocketDisconnect:
        return
    except Exception as exc:
        logger.debug("Clash WS %s upstream failed: %s", upstream_path, _sanitize_error(exc, secret))
        try:
            await websocket.close(code=1011, reason="Upstream gateway Clash WS unavailable")
        except Exception:
            pass


@router.websocket("/api/clash/traffic")
async def ws_clash_traffic(websocket: WebSocket) -> None:
    await _bridge_clash_ws(websocket, "traffic")


@router.websocket("/api/clash/memory")
async def ws_clash_memory(websocket: WebSocket) -> None:
    await _bridge_clash_ws(websocket, "memory")


@router.websocket("/ws/connections")
@router.websocket("/api/clash/connections")
async def ws_clash_connections(websocket: WebSocket) -> None:
    await _bridge_clash_ws(websocket, "connections")


@router.websocket("/api/clash/logs")
async def ws_clash_logs(websocket: WebSocket) -> None:
    await _bridge_clash_ws(websocket, "logs", validate_log_level=True)


@router.websocket("/api/runtime/logs/ws")
async def ws_runtime_logs(websocket: WebSocket) -> None:
    await _bridge_clash_ws(websocket, "logs", validate_log_level=True)


# ---------------- Same-Origin Clash HTTP Proxy ----------------


@router.api_route("/api/clash/{path:path}", methods=["GET", "PUT", "POST", "DELETE", "PATCH"])
async def proxy_clash_http(path: str, request: Request) -> Response:
    driver = _get_driver(request.app.state)
    if driver.deployment_mode == "client_only" or not driver.base_url:
        return JSONResponse(
            status_code=503,
            content={"detail": "尚未配置代理网关 Clash API 地址（或当前为纯客户端模式）"},
        )
    secret = driver.get_clash_secret()

    encoded_subpath = _encode_subpath(request, path)
    target_url = driver.build_http_url(encoded_subpath, request.url.query)

    headers = driver.get_clash_headers(secret=secret)
    content_type = request.headers.get("content-type")
    if content_type:
        headers["Content-Type"] = content_type

    body = await request.body() if request.method in {"PUT", "POST", "PATCH", "DELETE"} else None

    try:
        async with httpx.AsyncClient(timeout=15.0, trust_env=False) as client:
            upstream_resp = await client.request(
                method=request.method,
                url=target_url,
                headers=headers,
                content=body if body else None,
            )
    except httpx.TimeoutException as exc:
        return JSONResponse(
            status_code=502,
            content={"detail": "网关 Clash API 请求超时", "error": _sanitize_error(exc, secret)},
        )
    except httpx.RequestError as exc:
        return JSONResponse(
            status_code=502,
            content={"detail": "无法连接到网关 Clash API", "error": _sanitize_error(exc, secret)},
        )

    if upstream_resp.status_code == 204:
        return Response(status_code=204)

    media_type = upstream_resp.headers.get("content-type", "application/json")
    return Response(
        content=upstream_resp.content,
        status_code=upstream_resp.status_code,
        media_type=media_type,
    )
