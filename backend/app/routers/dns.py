"""DNS management & connection configuration API routes (`/api/dns/*`)."""
from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from ..agh_client import AGHClient, AGHNotConfiguredError, AGHUpstreamError
from ..builtin_dns import BuiltinDNSClient, probe_builtin, resolve_provider
from ..gateway_driver import BuiltinDNSError, NativeAgentDriver
from ..models import (
    AGHConfigSaveRequest,
    AGHConfigTestRequest,
    AGHProtectionRequest,
    AGHRewriteDeleteRequest,
    AGHRewriteItem,
    AGHRewriteUpdateRequest,
)

router = APIRouter(prefix="/api/dns", tags=["dns"])


def _dns_client(request: Request) -> AGHClient | BuiltinDNSClient:
    state = request.app.state
    configured = state.runtime_settings.dns_provider()
    agh_configured = state.agh_client.is_configured() if configured == "auto" else False
    driver = state.gateway_driver
    status = None
    if configured == "builtin" or (configured == "auto" and not agh_configured):
        status = probe_builtin(driver)
    effective = resolve_provider(configured, agh_configured, bool(status and status.get("enabled")))
    if effective == "adguard":
        return state.agh_client
    return BuiltinDNSClient(
        driver if isinstance(driver, NativeAgentDriver) else None, status, disabled=effective == "disabled",
    )


DNSClient = Annotated[AGHClient | BuiltinDNSClient, Depends(_dns_client)]


def _handle_dns_error(exc: Exception) -> HTTPException:
    if isinstance(exc, AGHNotConfiguredError):
        return HTTPException(status_code=503, detail=str(exc))
    if isinstance(exc, ValueError):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, (AGHUpstreamError, BuiltinDNSError)):
        return HTTPException(status_code=502, detail=str(exc))
    return HTTPException(status_code=502, detail="DNS 接口调用异常")


@router.get("/config")
def get_dns_config(request: Request) -> dict[str, Any]:
    state = request.app.state
    config = state.agh_client.get_sanitized_config()
    provider = state.runtime_settings.dns_provider()
    status = probe_builtin(state.gateway_driver)
    available = bool(status and status.get("enabled"))
    effective = resolve_provider(provider, config["configured"], available)
    return {
        **config, "dns_provider": provider, "effective_provider": effective,
        "builtin_available": available, "builtin_status": status,
        "supports_protection": effective == "adguard",
    }


@router.post("/config/test")
async def test_dns_config(payload: AGHConfigTestRequest, request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    try:
        return await agh.test_connection(
            url=payload.url,
            username=payload.username,
            password=payload.password,
            timeout_seconds=payload.timeout_seconds,
            use_saved_password=payload.use_saved_password,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.put("/config")
def save_dns_config(payload: AGHConfigSaveRequest, request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    try:
        if payload.url or payload.dns_provider is None:
            if not payload.url:
                raise ValueError("请填写 AdGuard Home URL 或指定 DNS 服务")
            result = agh.save_config(
                url=payload.url,
                username=payload.username,
                password=payload.password,
                timeout_seconds=payload.timeout_seconds,
                preserve_existing_password=True,
                clear_password=payload.clear_password,
            )
            if payload.dns_provider is None:
                return result
        request.app.state.runtime_settings.update({"dns_provider": payload.dns_provider})
        return get_dns_config(request)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/config")
def delete_dns_config(request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    return agh.delete_config()


@router.get("/status")
async def get_dns_status(request: Request, dns: DNSClient) -> dict[str, Any]:
    registry = request.app.state.device_registry
    return await dns.get_status(device_registry=registry)


@router.get("/querylog")
async def get_dns_querylog(
    request: Request,
    dns: DNSClient,
    search: str = Query(default=""),
    status: str = Query(default=""),
    response_status: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=1000),
    older_than: str = Query(default=""),
    client: str = Query(default=""),
    mode: Literal["fast", "deep"] = Query(default="fast"),
) -> dict[str, Any]:
    registry = request.app.state.device_registry
    try:
        return await dns.get_querylog(
            device_registry=registry,
            search=search,
            response_status=response_status or status,
            limit=limit,
            older_than=older_than,
            client_filter=client,
            mode=mode,
        )
    except Exception as exc:
        raise _handle_dns_error(exc) from exc


@router.get("/rewrites")
async def list_dns_rewrites(dns: DNSClient) -> dict[str, Any]:
    try:
        return await dns.list_rewrites()
    except Exception as exc:
        raise _handle_dns_error(exc) from exc


@router.post("/rewrites")
async def add_dns_rewrite(payload: AGHRewriteItem, dns: DNSClient) -> dict[str, Any]:
    try:
        return await dns.add_rewrite(payload.domain, payload.answer, enabled=payload.enabled)
    except Exception as exc:
        raise _handle_dns_error(exc) from exc


@router.put("/rewrites")
async def update_dns_rewrite(payload: AGHRewriteUpdateRequest, dns: DNSClient) -> dict[str, Any]:
    try:
        return await dns.update_rewrite(payload.target.model_dump(), payload.update.model_dump())
    except Exception as exc:
        raise _handle_dns_error(exc) from exc


@router.delete("/rewrites")
async def delete_dns_rewrite(payload: AGHRewriteDeleteRequest, dns: DNSClient) -> dict[str, Any]:
    try:
        return await dns.delete_rewrite(payload.domain, payload.answer)
    except Exception as exc:
        raise _handle_dns_error(exc) from exc


@router.post("/cache/clear")
async def clear_dns_cache(dns: DNSClient) -> dict[str, Any]:
    try:
        return await dns.clear_cache()
    except Exception as exc:
        raise _handle_dns_error(exc) from exc


@router.post("/protection")
async def toggle_dns_protection(payload: AGHProtectionRequest, dns: DNSClient) -> dict[str, Any]:
    try:
        return await dns.set_protection(payload.enabled)
    except Exception as exc:
        raise _handle_dns_error(exc) from exc
