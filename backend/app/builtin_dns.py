"""Resolve the panel's DNS provider and adapt the gateway to the AGH response shape."""
from __future__ import annotations

import asyncio
from typing import Any

from .agh_client import AGHNotConfiguredError, empty_dns_status
from .config import DNSProvider
from .gateway_driver import BuiltinDNSError, NativeAgentDriver

_STATUS_FIELDS = {
    "enabled", "running", "listen", "upstream", "rewrites_count", "log_size",
    "log_capacity", "cache_entries", "num_dns_queries", "num_rewritten",
    "num_errors", "avg_processing_time_ms",
}


def resolve_provider(configured: DNSProvider, agh_configured: bool, available: bool) -> DNSProvider:
    if configured != "auto":
        return configured
    if agh_configured:
        return "adguard"
    return "builtin" if available else "disabled"


def probe_builtin(driver: Any) -> dict[str, Any] | None:
    if not isinstance(driver, NativeAgentDriver):
        return None
    try:
        status = driver.get_builtin_dns_status()
    except (BuiltinDNSError, ValueError):
        # Older gateway-ctl versions do not expose the DNS endpoints.
        return None
    return {key: status[key] for key in _STATUS_FIELDS if key in status}


class BuiltinDNSClient:
    """A per-request snapshot. Disabled reads retain the legacy empty result."""

    def __init__(self, driver: NativeAgentDriver | None, status: dict[str, Any] | None, *, disabled: bool):
        self.driver = driver
        self.status = status
        self.disabled = disabled

    def _require_driver(self) -> NativeAgentDriver:
        if self.disabled:
            raise AGHNotConfiguredError("DNS 管理已关闭或未配置 AdGuard Home 与内置 DNS")
        if not self.driver or not self.status or not self.status.get("enabled"):
            raise AGHNotConfiguredError("内置 DNS 未启用或无法连接，请检查原生网关设置")
        return self.driver

    async def get_status(self, device_registry: Any = None) -> dict[str, Any]:
        result = empty_dns_status()
        if self.disabled:
            return result
        status = self.status or {}
        available = bool(status.get("enabled"))
        return {
            **result, **status,
            "configured": True, "reachable": available,
            "upstream_dns": [status["upstream"]] if status.get("upstream") else [],
            "cache_enabled": available,
            "error": None if available else "内置 DNS 未启用或无法连接",
        }

    async def get_querylog(
        self, device_registry: Any, *, search: str, response_status: str, limit: int,
        older_than: str, client_filter: str, mode: str,
    ) -> dict[str, Any]:
        if self.disabled:
            return {"configured": False, "mode": mode, "scanned_count": 0, "items": [], "oldest": ""}
        client_filter = client_filter.strip().lower()
        data = await asyncio.to_thread(
            self._require_driver().get_builtin_dns_querylog,
            search=search, status=response_status, older_than=older_than,
            limit=1000 if client_filter else limit,
        )
        rows = data.get("items", [])
        wg_map = device_registry.get_wireguard_devices()
        items = []
        oldest = ""
        count = 0
        for row in rows:
            count += 1
            oldest = row.get("time", "")
            ip = row.get("client", "")
            device = device_registry.resolve_ip(ip, wg_map=wg_map)
            name = device["display_name"]
            if client_filter and client_filter not in ip.lower() and client_filter not in name.lower():
                continue
            question = row.get("question") or {}
            items.append({
                **row,
                "device_name": name, "device_source": device["source"],
                "domain": question.get("name", "").rstrip("."), "query_type": question.get("type", ""),
                "answers": [answer["value"] for answer in row.get("answer") or []],
                "cached": row.get("cached", False), "blocked": False, "rule": "",
            })
            if len(items) == limit:
                break
        total = data.get("total", len(rows))
        return {
            "configured": True, "mode": mode, "scanned_count": count, "items": items,
            "oldest": oldest if count < total else "", "total": total,
        }

    async def list_rewrites(self) -> dict[str, Any]:
        if self.disabled:
            return {"configured": False, "items": []}
        data = await asyncio.to_thread(self._require_driver().list_builtin_dns_rewrites)
        return {"configured": True, "items": [dict(item, enabled=True) for item in data["items"]]}

    async def add_rewrite(self, domain: str, answer: str, enabled: bool = True) -> dict[str, Any]:
        driver = self._require_driver()
        if not enabled:
            raise ValueError("内置 DNS 仅支持启用的重写规则")
        data = await asyncio.to_thread(driver.add_builtin_dns_rewrite, domain, answer)
        return {"ok": True, "item": dict(data.get("item", {"domain": domain, "answer": answer}), enabled=True)}

    async def update_rewrite(self, target: dict[str, Any], update: dict[str, Any]) -> dict[str, Any]:
        driver = self._require_driver()
        if not update.get("enabled", True):
            raise ValueError("内置 DNS 仅支持启用的重写规则")
        target.pop("enabled", None)
        update.pop("enabled", None)
        data = await asyncio.to_thread(driver.update_builtin_dns_rewrite, target, update)
        return {"ok": True, "fallback_used": False, "item": dict(data.get("item", update), enabled=True)}

    async def delete_rewrite(self, domain: str, answer: str) -> dict[str, Any]:
        return await asyncio.to_thread(self._require_driver().delete_builtin_dns_rewrite, domain, answer)

    async def clear_cache(self) -> dict[str, Any]:
        await asyncio.to_thread(self._require_driver().clear_builtin_dns_cache)
        return {"ok": True, "message": "已清空内置 DNS 缓存"}

    async def set_protection(self, enabled: bool) -> dict[str, Any]:
        if self.disabled:
            self._require_driver()
        raise ValueError("内置 DNS 不含广告拦截保护开关")
