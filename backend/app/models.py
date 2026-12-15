"""Pydantic models for Policy Panel REST API."""
from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field

from .config import DNSProvider


class PolicyUpdateRequest(BaseModel):
    policy: dict[str, Any] | None = None
    raw_yaml: str | None = None


class TestDomainRequest(BaseModel):
    query: str = Field(..., min_length=1, description="Domain, host:port, or full URL")


class QuickAddRequest(BaseModel):
    mode: Literal["merge_group", "new_inline", "new_geosite"]
    domain: str | None = None
    domains: list[str] | None = None
    match_type: Literal["domain_suffix", "domain", "domain_keyword"] = "domain_suffix"
    group_tag: str | None = None
    tag: str | None = None
    geosite: str | None = None
    geoip: str | None = None
    to: str | None = None
    why: str | None = None
    surge_list: str | list[str] | None = None
    surge_domain_suffix: list[str] | None = None
    insert_index: int | None = None


class ProbeRulesetRequest(BaseModel):
    kind: Literal["geosite", "geoip", "geoip-lite"] = "geosite"
    category: str = Field(..., min_length=1)
    surge_list: str | list[str] | None = None


class NodeImportURIRequest(BaseModel):
    uris: str = Field(..., min_length=1, description="One or more proxy URIs (newline separated or base64)")


class NodeStructuredRequest(BaseModel):
    tag: str = Field(..., min_length=1)
    type: Literal["trojan", "vless", "shadowsocks", "vmess", "hysteria2", "tuic", "anytls"]
    server: str = Field(..., min_length=1)
    server_port: int = Field(..., ge=1, le=65535)
    enabled: bool = True
    note: str = ""
    tier: Literal["standard", "premium", "bulk"] = "standard"
    tags: list[str] = Field(default_factory=list)
    # Protocol-specific (optional on update to preserve existing secret)
    password: str | None = None
    uuid: str | None = None
    method: str | None = None
    flow: str | None = None
    alter_id: int | None = None
    security: str | None = None
    # TLS / Reality
    tls_enabled: bool = True
    sni: str | None = None
    insecure: bool = False
    alpn: list[str] | None = None
    fingerprint: str | None = None
    reality_enabled: bool = False
    reality_public_key: str | None = None
    reality_short_id: str | None = None
    # Transport
    transport_type: Literal["", "ws", "grpc"] = ""
    ws_path: str | None = None
    ws_host: str | None = None
    grpc_service_name: str | None = None


class NodeToggleRequest(BaseModel):
    enabled: bool


class NodeReorderRequest(BaseModel):
    ids: list[str]


class PublishPreviewRequest(BaseModel):
    check_remote: bool = True
    check_router: bool = True


class PublishApplyRequest(BaseModel):
    message: str = ""
    check_remote: bool = True
    check_router: bool = True
    reload_momo: bool = True
    reload_gateway: bool | None = None

    @property
    def effective_reload_gateway(self) -> bool:
        return self.reload_gateway if self.reload_gateway is not None else self.reload_momo


class RollbackRequest(BaseModel):
    auto_publish: bool = False
    reload_momo: bool = False
    reload_gateway: bool | None = None

    @property
    def effective_reload_gateway(self) -> bool:
        return self.reload_gateway if self.reload_gateway is not None else self.reload_momo


class DelayTestRequest(BaseModel):
    names: list[str] = Field(..., min_length=1)
    url: str | None = None
    timeout_ms: int = Field(default=5000, ge=500, le=30000)


class VPSMonitorCreateRequest(BaseModel):
    id: str | None = None
    name: str = Field(..., min_length=1, max_length=100)
    node_name: str = ""
    provider: Literal["kiwivm", "solusvm"] = "kiwivm"
    veid: str = ""
    api_key: str = Field(..., min_length=1)
    api_hash: str = ""
    api_host: str = ""
    warn_threshold_pct: float = Field(default=80.0, ge=1.0, le=100.0)
    enabled: bool = True


class VPSMonitorUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    node_name: str | None = None
    provider: Literal["kiwivm", "solusvm"] | None = None
    veid: str | None = None
    api_key: str | None = None
    api_hash: str | None = None
    api_host: str | None = None
    warn_threshold_pct: float | None = Field(default=None, ge=1.0, le=100.0)
    enabled: bool | None = None


class VPSRefreshRequest(BaseModel):
    monitor_id: str | None = None


class VPSTestRequest(BaseModel):
    id: str | None = None
    provider: Literal["kiwivm", "solusvm"] = "kiwivm"
    veid: str = ""
    api_key: str = ""
    api_hash: str = ""
    api_host: str = ""


class DeviceAliasRequest(BaseModel):
    alias: str = Field(..., min_length=1, max_length=100)
    note: str = Field(default="", max_length=200)


class LiveConnectionEnrichItem(BaseModel):
    id: str
    network: str = "tcp"
    sourceIP: str = ""
    sourcePort: str | int = ""
    destinationIP: str = ""
    destinationPort: str | int = ""


class EnrichConnectionsRequest(BaseModel):
    connections: list[LiveConnectionEnrichItem] = Field(default_factory=list)


class AGHRewriteItem(BaseModel):
    domain: str = Field(..., min_length=1)
    answer: str = Field(..., min_length=1)
    enabled: bool = True


class AGHRewriteUpdateRequest(BaseModel):
    target: AGHRewriteItem
    update: AGHRewriteItem


class AGHRewriteDeleteRequest(BaseModel):
    domain: str = Field(..., min_length=1)
    answer: str = Field(..., min_length=1)


class AGHProtectionRequest(BaseModel):
    enabled: bool


class AGHConfigTestRequest(BaseModel):
    url: str = Field(..., min_length=1)
    username: str = ""
    password: str | None = None
    timeout_seconds: float = 5.0
    use_saved_password: bool = False


class AGHConfigSaveRequest(BaseModel):
    dns_provider: DNSProvider | None = None
    url: str | None = None
    username: str = ""
    password: str | None = None
    clear_password: bool = False
    timeout_seconds: float = 5.0


class SubscriptionCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    url: str = Field(..., min_length=1)
    enabled: bool = True
    user_agent: str = "clash-verge"
    use_proxy: bool = False
    exclude_regex: str | None = None
    include_regex: str = ""
    name_prefix: str = ""
    tier: Literal["standard", "premium", "bulk"] = "bulk"
    tags: list[str] = Field(default_factory=list)
    refresh_interval_hours: int = Field(default=12, ge=0, le=720)
    auto_publish: bool = False
    sync_now: bool = False


class SubscriptionUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    url: str | None = None
    enabled: bool | None = None
    user_agent: str | None = None
    use_proxy: bool | None = None
    exclude_regex: str | None = None
    include_regex: str | None = None
    name_prefix: str | None = None
    tier: Literal["standard", "premium", "bulk"] | None = None
    tags: list[str] | None = None
    refresh_interval_hours: int | None = Field(default=None, ge=0, le=720)
    auto_publish: bool | None = None
    sync_now: bool = False
