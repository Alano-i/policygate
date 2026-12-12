"""FastAPI entrypoint for Policy Panel."""
from __future__ import annotations

import asyncio
import hmac
import logging
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from .agh_client import AGHClient
from .config import Settings, load_settings
from .device_registry import DeviceRegistry
from .gateway_driver import create_gateway_driver, refresh_gateway_driver
from .iptv import IPTVService
from .kernel_capabilities import KernelCapabilityResolver
from .renderer import Renderer
from .routers import (
    diagnostics,
    dns,
    iptv,
    nodes,
    policy,
    publish,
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

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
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
        try:
            yield
        finally:
            for t in bg_tasks:
                if not t.done():
                    t.cancel()
            if bg_tasks:
                await asyncio.gather(*bg_tasks, return_exceptions=True)
            traffic_collector.close()

    app = FastAPI(
        title="PolicyGate",
        version="0.1.0",
        description="Self-hosted proxy subscription, routing policy & LAN gateway control plane",
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.runtime_settings = runtime_settings
    app.state.store = store
    app.state.renderer = Renderer(engine_dir=cfg.engine_dir, node_bin=cfg.node_bin)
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
    app.state.gateway_driver = gateway_driver
    app.state.kernel_capabilities = KernelCapabilityResolver(
        cfg,
        runtime_settings,
        lambda: getattr(app.state, "gateway_driver", None),
        data_dir=cfg.data_dir,
    )
    app.state.refresh_gateway_driver = lambda: refresh_gateway_driver(app.state)
    app.state.agh_client = agh_client

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def admin_auth_middleware(request: Request, call_next):
        admin_tok = cfg.admin_auth_token
        if admin_tok and request.url.path.startswith("/api/"):
            supplied = request.headers.get("x-admin-token", "").strip()
            if not supplied:
                auth = request.headers.get("authorization", "")
                if auth.lower().startswith("bearer "):
                    supplied = auth[7:].strip()
            if not supplied or not hmac.compare_digest(supplied, admin_tok):
                return JSONResponse(status_code=401, content={"detail": "Admin authentication required"})
        return await call_next(request)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # Register API, Runtime, Traffic Analytics, VPS Monitor, IPTV, Rulesets & subscription routers
    app.include_router(policy.router)
    app.include_router(nodes.router)
    app.include_router(subscriptions.router)
    app.include_router(publish.router)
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
    if dist_dir.is_dir() and (dist_dir / "index.html").is_file():
        assets_dir = dist_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str):
            # Do not shadow API, IPTV, or subscription paths
            if (
                full_path.startswith("api/")
                or full_path.startswith("iptv/")
                or full_path == "sub"
            ):
                return JSONResponse(status_code=404, content={"detail": "Not found"})
            candidate = (dist_dir / full_path).resolve()
            try:
                candidate.relative_to(dist_dir.resolve())
            except ValueError:
                return JSONResponse(status_code=404, content={"detail": "Not found"})
            if full_path and candidate.is_file():
                return FileResponse(str(candidate))
            return FileResponse(str(dist_dir / "index.html"))

    return app


app = create_app()
