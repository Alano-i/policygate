"""FastAPI entrypoint for Policy Panel."""
from __future__ import annotations

import asyncio
import logging
import random
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import auth
from .acme_manager import ACMEManager
from .agh_client import AGHClient
from .config import Settings, load_settings
from .ddns_manager import DDNSManager
from .device_registry import DeviceRegistry
from .gateway_driver import create_gateway_driver, refresh_gateway_driver
from .iptv import IPTVService
from .kernel_capabilities import KernelCapabilityResolver
from .remote_access import (
    ERROR_CODE_MESSAGES,
    SecretRedactingLogFilter,
    reconcile_pending_intent,
    sanitize_sensitive_text,
)
from .renderer import Renderer
from .routers import (
    diagnostics,
    dns,
    iptv,
    nodes,
    policy,
    publish,
    remote_access,
    rulesets,
    runtime,
    settings as settings_router,
    subscription,
    subscriptions,
    traffic,
    vps,
)
from .ruleset_index import RulesetIndex, compute_next_refresh_at
from .runtime_settings import RuntimeSettingsStore
from .store import PolicyStore
from .subscriptions import SubscriptionService
from .traffic_stats import TrafficCollector
from .vps_monitor import VPSMonitorService

logger = logging.getLogger("policy-panel")

_SPA_RESERVED_EXACT_SEGMENTS = ("api", "sub", "iptv", "assets", "openapi.json")
_SPA_RESERVED_SEGMENT_PREFIXES = ("health", "docs", "redoc", "ws")


def _is_reserved_spa_path(full_path: str) -> bool:
    normalized = full_path.strip("/")
    if not normalized:
        return False
    first_segment = normalized.split("/", 1)[0].lower()
    if first_segment in _SPA_RESERVED_EXACT_SEGMENTS:
        return True
    if any(first_segment.startswith(prefix) for prefix in _SPA_RESERVED_SEGMENT_PREFIXES):
        return True
    return False


def _is_within_dir(path: Path, root_resolved: Path) -> bool:
    try:
        path.resolve().relative_to(root_resolved)
        return True
    except (OSError, ValueError):
        return False


def _has_static_file_extension(full_path: str) -> bool:
    normalized = full_path.strip("/")
    if not normalized:
        return False
    last_segment = normalized.rsplit("/", 1)[-1]
    return last_segment.startswith(".") or bool(Path(last_segment).suffix)


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or load_settings()

    store = PolicyStore(
        data_dir=cfg.data_dir,
        secrets_dir=cfg.secrets_dir,
        legacy_sub_prefix=cfg.legacy_sub_prefix,
    )
    runtime_settings = RuntimeSettingsStore(cfg, store=store)
    ruleset_index = RulesetIndex(data_dir=cfg.data_dir)
    ruleset_index.configure_auto_refresh(cfg.ruleset_auto_refresh, cfg.ruleset_refresh_time)
    vps_monitor = VPSMonitorService(data_dir=cfg.data_dir, secrets_dir=cfg.secrets_dir)
    device_registry = DeviceRegistry(
        data_dir=cfg.data_dir,
        secrets_dir=cfg.secrets_dir,
        store=store,
        unifi_env_path=cfg.effective_unifi_env_path(),
    )
    gateway_driver = create_gateway_driver(cfg, store=store, runtime_settings=runtime_settings)
    agh_client = AGHClient(agh_env_path=cfg.effective_agh_env_path())
    subscriptions_service = SubscriptionService(
        data_dir=cfg.data_dir,
        secrets_dir=cfg.secrets_dir,
        store=store,
        fetch_proxy=cfg.sub_fetch_proxy,
        allow_private_cidrs=cfg.subscription_allow_private_cidrs,
        runtime_settings=runtime_settings,
    )
    traffic_collector = TrafficCollector(
        data_dir=cfg.data_dir,
        momo_api_url=cfg.effective_gateway_api_url(),
        store=store,
        device_registry=device_registry,
        conn_agents=cfg.conn_agents_dict(),
        enabled=cfg.traffic_collector_enabled,
        runtime_settings=runtime_settings,
    )
    ddns_manager = DDNSManager(
        store=store,
        gateway_driver_getter=lambda: getattr(app.state, "gateway_driver", None),
        unifi_env_path=cfg.effective_unifi_env_path(),
    )
    acme_manager = ACMEManager(
        store=store,
        gateway_driver_getter=lambda: getattr(app.state, "gateway_driver", None),
    )

    async def _daily_refresh_loop() -> None:
        while True:
            target = compute_next_refresh_at(cfg.ruleset_refresh_time)
            ruleset_index.next_auto_refresh_at = target.isoformat()
            delay = max(1.0, (target - datetime.now().astimezone()).total_seconds())
            await asyncio.sleep(delay)
            try:
                logger.info("Starting scheduled daily ruleset index refresh (%s)", cfg.ruleset_refresh_time)
                await ruleset_index.refresh_all(force=True)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Scheduled ruleset refresh failed (keeping cached index): %s", exc)
                ruleset_index.record_error(f"scheduled refresh failed: {exc}")

    async def _vps_refresh_loop() -> None:
        # Initial delayed refresh (or stale warmup), then every 30 minutes
        await asyncio.sleep(5.0)
        while True:
            try:
                await vps_monitor.refresh(force=False)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Scheduled VPS quota refresh failed (keeping cached values): %s", exc)
            await asyncio.sleep(30 * 60)

    async def _unifi_sync_loop() -> None:
        await asyncio.sleep(3.0)
        while True:
            try:
                if device_registry.is_unifi_configured():
                    await device_registry.sync_unifi(force=False)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.debug("Scheduled UniFi sync failed: %s", exc)
            await asyncio.sleep(10 * 60)

    async def _subscriptions_refresh_loop() -> None:
        await asyncio.sleep(15.0)
        while True:
            try:
                raw_subs = subscriptions_service.load_raw_subscriptions()
                meta_map = subscriptions_service.load_all_meta()
                for sub in raw_subs:
                    sub_id = sub.get("id")
                    if not sub_id:
                        continue
                    if subscriptions_service.is_due_for_refresh(sub, meta_map.get(sub_id)):
                        await subscriptions_service.sync_subscription(
                            sub_id,
                            auto_publish_callback=subscriptions._make_auto_publish_callback(app.state),
                        )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Scheduled external subscription refresh failed: %s", exc)
            await asyncio.sleep(60.0)

    async def _ddns_sync_loop(stop_event: asyncio.Event) -> None:
        """Lightweight 5-minute jittered Mode B DDNS scheduler (all lock/file/IO work off event loop)."""
        while not stop_event.is_set() and not ddns_manager.is_shutting_down():
            delay = 300.0 + random.uniform(-30.0, 30.0)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=delay)
                break
            except asyncio.TimeoutError:
                pass
            if stop_event.is_set() or ddns_manager.is_shutting_down():
                break
            try:
                # Both precondition checks (ra_store.lock / disk reads) and sync run completely off the event loop!
                await asyncio.to_thread(ddns_manager.sync_background_tick)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Scheduled Mode B DDNS sync failed: %s", exc)

    async def _acme_renew_loop(stop_event: asyncio.Event) -> None:
        """Lightweight 6-hour jittered Mode B ACME renewal & pending TXT cleanup scheduler (zero network when inactive)."""
        # Startup crash-recovery: ONLY clean up leftover pending_txt_cleanups.json if present on disk (NEVER orders ACME!)
        try:
            has_leftover = await asyncio.to_thread(acme_manager.has_pending_txt_cleanups)
            if has_leftover and not stop_event.is_set() and not acme_manager.is_shutting_down():
                await asyncio.to_thread(acme_manager.cleanup_pending_txt_records)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Startup ACME pending TXT cleanup skipped: %s", exc)

        while not stop_event.is_set() and not acme_manager.is_shutting_down():
            delay = 6 * 3600.0 + random.uniform(-1800.0, 1800.0)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=delay)
                break
            except asyncio.TimeoutError:
                pass
            if stop_event.is_set() or acme_manager.is_shutting_down():
                break
            try:
                await asyncio.to_thread(acme_manager.renew_background_tick)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Scheduled Mode B ACME renewal tick failed: %s", exc)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if store.remote_access.root.exists():
            try:
                await asyncio.to_thread(reconcile_pending_intent, store, gateway_driver)
            except Exception as exc:
                logger.warning("Startup remote-access intent reconcile skipped: %s", exc)
        ddns_stop_event = asyncio.Event()
        acme_stop_event = asyncio.Event()
        bg_tasks: list[asyncio.Task] = []
        if cfg.auto_warmup_rulesets and ruleset_index.is_cache_stale(24 * 3600):
            bg_tasks.append(asyncio.create_task(ruleset_index.refresh_all(force=False)))
        if cfg.ruleset_auto_refresh:
            bg_tasks.append(asyncio.create_task(_daily_refresh_loop()))
        if cfg.vps_auto_refresh:
            bg_tasks.append(asyncio.create_task(_vps_refresh_loop()))
        if cfg.sub_auto_refresh:
            bg_tasks.append(asyncio.create_task(_subscriptions_refresh_loop()))
        if cfg.traffic_collector_enabled:
            bg_tasks.append(asyncio.create_task(traffic_collector.run_forever()))
            bg_tasks.append(asyncio.create_task(_unifi_sync_loop()))
        if cfg.ddns_auto_sync:
            bg_tasks.append(asyncio.create_task(_ddns_sync_loop(ddns_stop_event)))
        if cfg.acme_auto_renew:
            bg_tasks.append(asyncio.create_task(_acme_renew_loop(acme_stop_event)))
        try:
            yield
        finally:
            # Signal shutdown BEFORE cancelling tasks, then wait for any in-flight DDNS/ACME threads to exit cleanly.
            ddns_manager.request_shutdown()
            acme_manager.request_shutdown()
            ddns_stop_event.set()
            acme_stop_event.set()
            for t in bg_tasks:
                if not t.done():
                    t.cancel()
            if bg_tasks:
                await asyncio.gather(*bg_tasks, return_exceptions=True)
            poll_sec = max(0.01, float(getattr(ddns_manager, "shutdown_wait_poll_sec", 5.0)))
            waited_sec = 0.0
            while not await asyncio.to_thread(ddns_manager.wait_idle, poll_sec):
                waited_sec += poll_sec
                logger.warning(
                    "Shutdown waiting for in-flight DDNS sync thread to exit cleanly (waited %.2fs)",
                    waited_sec,
                )
            acme_poll_sec = max(0.01, float(getattr(acme_manager, "shutdown_wait_poll_sec", 5.0)))
            acme_waited_sec = 0.0
            while not await asyncio.to_thread(acme_manager.wait_idle, acme_poll_sec):
                acme_waited_sec += acme_poll_sec
                logger.warning(
                    "Shutdown waiting for in-flight ACME worker thread to exit cleanly (waited %.2fs)",
                    acme_waited_sec,
                )
            traffic_collector.close()

    app = FastAPI(
        title="PolicyGate",
        version="0.1.0",
        description="Self-hosted proxy subscription, routing policy & LAN gateway control plane",
        lifespan=lifespan,
    )

    delay_test_url = runtime_settings.delay_test_url()
    app.state.settings = cfg if delay_test_url == cfg.delay_test_url else replace(cfg, delay_test_url=delay_test_url)
    app.state.runtime_settings = runtime_settings
    app.state.store = store
    app.state.renderer = Renderer(
        engine_dir=cfg.engine_dir, node_bin=cfg.node_bin, delay_test_url=runtime_settings.delay_test_url
    )
    app.state.iptv = IPTVService(
        data_dir=cfg.data_dir,
        msd=cfg.iptv_msd,
        source_url=cfg.iptv_source_url,
    )
    app.state.ruleset_index = ruleset_index
    app.state.vps_monitor = vps_monitor
    app.state.subscriptions = subscriptions_service
    app.state.device_registry = device_registry
    app.state.traffic_collector = traffic_collector
    app.state.ddns_manager = ddns_manager
    app.state.acme_manager = acme_manager
    app.state.gateway_driver = gateway_driver
    app.state.kernel_capabilities = KernelCapabilityResolver(
        cfg,
        runtime_settings,
        lambda: getattr(app.state, "gateway_driver", None),
        data_dir=cfg.data_dir,
    )
    app.state.refresh_gateway_driver = lambda: refresh_gateway_driver(app.state)
    app.state.agh_client = agh_client

    # Install secret/query-token redacting filter on panel & access loggers
    def _collect_runtime_secrets() -> list[str]:
        found = store.collect_known_secrets()
        if cfg.admin_auth_token:
            found.append(cfg.admin_auth_token)
        try:
            from .device_registry import parse_unifi_env

            _, unifi_key = parse_unifi_env(cfg.effective_unifi_env_path())
            if unifi_key:
                found.append(unifi_key)
        except Exception:
            pass
        return found

    redacting_filter = SecretRedactingLogFilter(_collect_runtime_secrets)
    for log_name in (
        "policy-panel",
        "policy-panel.devices",
        "policy-panel.gateway",
        "policy-panel.remote-access",
        "policy-panel.dns",
        "policy-panel.ddns",
        "policy-panel.acme",
        "policy-panel.runtime",
        "uvicorn.access",
        "httpx",
    ):
        target_logger = logging.getLogger(log_name)
        target_logger.filters = [f for f in target_logger.filters if not isinstance(f, SecretRedactingLogFilter)]
        target_logger.addFilter(redacting_filter)

    @app.exception_handler(RequestValidationError)
    async def sanitized_validation_exception_handler(request: Request, exc: RequestValidationError):
        known = await asyncio.to_thread(store.collect_known_secrets)
        if cfg.admin_auth_token:
            known.append(cfg.admin_auth_token)
        if isinstance(exc.body, dict):
            for k, v in exc.body.items():
                if isinstance(v, str) and len(v) >= 4 and any(
                    tok in str(k).lower()
                    for tok in ("token", "secret", "password", "key", "uuid", "auth")
                ):
                    known.append(v)
        safe_errors = []
        for item in exc.errors():
            loc = [str(part) for part in (item.get("loc") or ())]
            err_type = str(item.get("type") or "value_error")
            msg = sanitize_sensitive_text(item.get("msg") or "invalid value", known)
            safe_errors.append({"loc": loc, "type": err_type, "msg": msg})
        return JSONResponse(
            status_code=422,
            content={
                "code": "REQUEST_VALIDATION_FAILED",
                "detail": safe_errors,
            },
            headers={"Cache-Control": "no-store"},
        )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def admin_auth_middleware(request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/"):
            is_locked = False
            if not str(cfg.admin_auth_token or "").strip():
                is_locked = await asyncio.to_thread(store.remote_access.is_admin_auth_locked, cfg)
            if is_locked:
                if path == "/api/remote-access/emergency-disable" and request.method == "POST":
                    return await call_next(request)
                return JSONResponse(
                    status_code=403,
                    content={
                        "code": "RA_ADMIN_AUTH_MISSING",
                        "detail": {
                            "code": "RA_ADMIN_AUTH_MISSING",
                            "detail": ERROR_CODE_MESSAGES["RA_ADMIN_AUTH_MISSING"],
                            "emergency_disable_path": "/api/remote-access/emergency-disable",
                        },
                    },
                    headers={"Cache-Control": "no-store"},
                )
            if not path.startswith("/api/auth/"):
                if not auth.authenticated(request):
                    return JSONResponse(status_code=401, content={"detail": "Admin authentication required"})
                if cfg.admin_auth_token and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                    strict_csrf = path.startswith("/api/remote-access")
                    if not auth.verify_write_same_origin(request, require_csrf_on_cookie=strict_csrf):
                        return JSONResponse(
                            status_code=403,
                            content={
                                "code": "RA_CSRF_REJECTED",
                                "detail": ERROR_CODE_MESSAGES["RA_CSRF_REJECTED"],
                            },
                        )
        return await call_next(request)

    app.include_router(auth.router)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # Register API, Runtime, Traffic Analytics, VPS Monitor, IPTV, Rulesets & subscription routers
    app.include_router(policy.router)
    app.include_router(nodes.router)
    app.include_router(subscriptions.router)
    app.include_router(publish.router)
    app.include_router(remote_access.router)
    app.include_router(rulesets.router)
    app.include_router(runtime.router)
    app.include_router(dns.router)
    app.include_router(diagnostics.router)
    app.include_router(settings_router.router)
    app.include_router(traffic.router)
    app.include_router(vps.router)
    app.include_router(iptv.router)
    app.include_router(subscription.router)

    # Serve built frontend static files if present
    dist_dir = Path(cfg.frontend_dist_dir)
    index_file = dist_dir / "index.html"
    if dist_dir.is_dir() and index_file.is_file():
        dist_dir_resolved = dist_dir.resolve()
        assets_dir = dist_dir / "assets"
        if assets_dir.is_dir() and _is_within_dir(assets_dir, dist_dir_resolved):
            app.mount(
                "/assets",
                StaticFiles(directory=str(assets_dir.resolve()), follow_symlink=False),
                name="assets",
            )

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str):
            # Do not shadow API, subscription, IPTV, assets, health, or docs paths
            if _is_reserved_spa_path(full_path):
                return JSONResponse(status_code=404, content={"detail": "Not found"})
            candidate = (dist_dir / full_path).resolve()
            if not _is_within_dir(candidate, dist_dir_resolved):
                return JSONResponse(status_code=404, content={"detail": "Not found"})
            if full_path and candidate.is_file():
                return FileResponse(str(candidate))
            # Missing static assets (paths with file extensions or dotfiles) must 404, not return index.html
            if _has_static_file_extension(full_path):
                return JSONResponse(status_code=404, content={"detail": "Not found"})
            index_resolved = index_file.resolve()
            if not _is_within_dir(index_resolved, dist_dir_resolved) or not index_resolved.is_file():
                return JSONResponse(status_code=404, content={"detail": "Not found"})
            return FileResponse(str(index_resolved))

    return app


app = create_app()
