"""Phase 2A Remote Access comprehensive test suite.

Covers:
1. Three DNS provider adapters (Cloudflare Bearer, AliDNS OpenAPI 2015-01-09 HMAC-SHA1,
   TencentCloud DNSPod 2021-03-23 TC3-HMAC-SHA256) strictly offline via httpx.MockTransport:
   - Exact cryptographic signature structure & verification
   - Longest-suffix authoritative zone discovery (multi-level subdomains, apex `@`, unmanaged root
     rejection, unowned NS delegation rejection)
   - Strict record ownership & conflict protection (`DNS_RECORD_TAKEOVER_REQUIRED`, explicit
     `allow_takeover=True`, Cloudflare `proxied=True` hard stop, CNAME hard stop, multiple records
     hard stop, non-default line conflict, external concurrent modification detection)
   - `present_txt` + `cleanup_owned_txt` exact owned record_id + value match (never deletes sibling
     TXT records or non-challenge records; A/AAAA upsert never touches TXT records)
   - Per-target concurrency serialization lock & redirect blocking
2. Write-only DNS credentials storage (`SECRETS_DIR/remote-access/dns_credentials.json`, 0600),
   explicit DELETE clearing, Fail-Closed admin auth lock, CSRF protection, and full-chain
   zero-leak scan using synthetic secret `SYNTH_DNS_SECRET_8a7b6c5d`.
3. Anti-pollution Mode B DDNS manager & management APIs:
   - 3-source agreed `unverified_upstream` -> ZERO writes, `paused_unverified_wan`
   - Known enabled proxy node IP cross-exclusion -> ZERO writes, `DDNS_PROXY_IP_DETECTED`
   - CGNAT `100.64.x.x` / RFC1918 / doc net / IPv6 temporary privacy address -> ZERO writes
   - 2-round debounce (>=60s) + cooldown (300s) + ownership adoption
   - `429` + `Retry-After` exponential backoff (60s -> 3600s) preserving old records
   - Independent IPv4/IPv6 switches (IPv6 off by default) & freeze-on-disable (zero deletes)
   - Read-only `POST /api/remote-access/managed/verify-provider`
   - `NativeAgentDriver.probe_wan()` UDS-only enforcement & zero-overhead background scheduler gate
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import stat
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import BACKEND_ROOT, Settings
from app.ddns_manager import (
    DDNSManager,
    ProxyNodeListUnavailableError,
    collect_known_proxy_node_ips,
    is_strict_public_ip,
)
from app.dns_providers import (
    AliDNSAdapter,
    CloudflareDNSAdapter,
    DNSProviderError,
    TencentCloudDNSAdapter,
    create_dns_provider_adapter,
    preview_dns_provider_for_fqdn,
    sign_alidns_rpc_v1,
    sign_tencentcloud_tc3,
)
from app.gateway_driver import NativeAgentDriver
from app.main import create_app
from app.remote_access import (
    RemoteAccessConfigV1,
    RemoteAccessDraftUpdateRequest,
    RemoteAccessEndpoint,
    RemoteAccessGrant,
)
from conftest import (
    SYNTHETIC_CLIENT_OVERLAY,
    SYNTHETIC_HOME_WG,
    SYNTHETIC_NODES,
    SYNTHETIC_POLICY_YAML,
    SYNTHETIC_SINGBOX_OVERLAY,
)

ADMIN_SECRET = "synth-admin-token-phase2a-xyz"
CTL_SECRET = "synth-gateway-ctl-token-phase2a-xyz"
SYNTH_DNS_SECRET = "SYNTH_DNS_SECRET_8a7b6c5d"
PUBLIC_V4_A = "93.184.216.34"
PUBLIC_V4_B = "93.184.216.35"
PUBLIC_V6_A = "2606:2800:220:1:248:1893:25c8:1946"


# ---------------- In-Memory Mock Transports for 3 DNS Providers ----------------


class _CloudflareMockBackend:
    """Offline stateful Cloudflare API v4 simulator validating pinned URL & Bearer token."""

    def __init__(
        self,
        expected_token: str,
        zones: list[dict[str, Any]],
        records: dict[str, list[dict[str, Any]]] | None = None,
    ) -> None:
        self.expected_token = expected_token
        self.zones = [dict(z) for z in zones]
        self.records: dict[str, list[dict[str, Any]]] = {
            zid: [dict(r) for r in recs] for zid, recs in (records or {}).items()
        }
        self.requests: list[dict[str, Any]] = []
        self.write_count = 0
        self.delete_count = 0
        self.next_id = 100
        self.force_429_remaining = 0
        self.force_429_retry_after: str | None = None
        self.force_redirect = False
        self.write_delay_sec = 0.0
        self.active_writes = 0
        self.max_concurrent_writes = 0
        self._guard = threading.Lock()

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        assert request.url.scheme == "https"
        assert request.url.host == "api.cloudflare.com"
        assert request.url.path.startswith("/client/v4/")
        self.requests.append(
            {
                "method": request.method,
                "path": request.url.path,
                "query": dict(request.url.params),
            }
        )
        if self.force_redirect:
            return httpx.Response(302, headers={"Location": "https://evil.example/steal"})
        if request.headers.get("Authorization") != f"Bearer {self.expected_token}":
            return httpx.Response(401, json={"success": False, "errors": [{"code": 9109, "message": "Invalid token"}]})
        if self.force_429_remaining > 0 and request.method in {"POST", "PATCH", "DELETE"}:
            self.force_429_remaining -= 1
            hdrs = {"Retry-After": self.force_429_retry_after} if self.force_429_retry_after else {}
            return httpx.Response(429, headers=hdrs, json={"success": False, "errors": [{"code": 971}]})

        path = request.url.path[len("/client/v4") :]
        if request.method == "GET" and path == "/zones":
            return httpx.Response(
                200,
                json={"success": True, "result": self.zones, "result_info": {"page": 1, "total_pages": 1}},
            )

        parts = [p for p in path.split("/") if p]
        if len(parts) >= 3 and parts[0] == "zones" and parts[2] == "dns_records":
            zone_id = parts[1]
            zone_recs = self.records.setdefault(zone_id, [])

            if len(parts) == 3 and request.method == "GET":
                q_name = request.url.params.get("name")
                q_type = request.url.params.get("type")
                matched = []
                for r in zone_recs:
                    if q_name and r["name"].lower() != q_name.lower():
                        continue
                    if q_type and r["type"].upper() != q_type.upper():
                        continue
                    matched.append(dict(r))
                return httpx.Response(
                    200,
                    json={"success": True, "result": matched, "result_info": {"page": 1, "total_pages": 1}},
                )

            if len(parts) == 4 and request.method == "GET":
                rid = parts[3]
                found = next((r for r in zone_recs if r["id"] == rid), None)
                if not found:
                    return httpx.Response(404, json={"success": False, "errors": [{"code": 81044}]})
                return httpx.Response(200, json={"success": True, "result": dict(found)})

            if len(parts) == 3 and request.method == "POST":
                body = json.loads(request.content.decode("utf-8"))
                with self._guard:
                    self.active_writes += 1
                    self.max_concurrent_writes = max(self.max_concurrent_writes, self.active_writes)
                try:
                    if self.write_delay_sec > 0:
                        time.sleep(self.write_delay_sec)
                    with self._guard:
                        self.next_id += 1
                        self.write_count += 1
                        rec = {
                            "id": f"cf-rec-{self.next_id}",
                            "type": body["type"],
                            "name": body["name"],
                            "content": body["content"],
                            "ttl": body.get("ttl", 300),
                            "proxied": bool(body.get("proxied", False)),
                        }
                        zone_recs.append(rec)
                finally:
                    with self._guard:
                        self.active_writes -= 1
                return httpx.Response(200, json={"success": True, "result": dict(rec)})

            if len(parts) == 4 and request.method == "PATCH":
                rid = parts[3]
                body = json.loads(request.content.decode("utf-8"))
                with self._guard:
                    self.active_writes += 1
                    self.max_concurrent_writes = max(self.max_concurrent_writes, self.active_writes)
                try:
                    if self.write_delay_sec > 0:
                        time.sleep(self.write_delay_sec)
                    with self._guard:
                        found = next((r for r in zone_recs if r["id"] == rid), None)
                        if not found:
                            return httpx.Response(404, json={"success": False, "errors": [{"code": 81044}]})
                        self.write_count += 1
                        found["type"] = body["type"]
                        found["name"] = body["name"]
                        found["content"] = body["content"]
                        found["ttl"] = body.get("ttl", found["ttl"])
                        found["proxied"] = bool(body.get("proxied", False))
                        updated = dict(found)
                finally:
                    with self._guard:
                        self.active_writes -= 1
                return httpx.Response(200, json={"success": True, "result": updated})

            if len(parts) == 4 and request.method == "DELETE":
                rid = parts[3]
                with self._guard:
                    before = len(zone_recs)
                    self.records[zone_id] = [r for r in zone_recs if r["id"] != rid]
                    if len(self.records[zone_id]) == before:
                        return httpx.Response(404, json={"success": False, "errors": [{"code": 81044}]})
                    self.delete_count += 1
                return httpx.Response(200, json={"success": True, "result": {"id": rid}})

        return httpx.Response(404, json={"success": False, "errors": [{"code": 7003}]})


class _AliDNSMockBackend:
    """Offline stateful AliDNS 2015-01-09 simulator verifying canonical HMAC-SHA1 signatures."""

    def __init__(
        self,
        access_key_id: str,
        access_key_secret: str,
        domains: list[dict[str, Any]],
        records: dict[str, list[dict[str, Any]]] | None = None,
    ) -> None:
        self.access_key_id = access_key_id
        self.access_key_secret = access_key_secret
        self.domains = [dict(d) for d in domains]
        self.records: dict[str, list[dict[str, Any]]] = {
            dom: [dict(r) for r in recs] for dom, recs in (records or {}).items()
        }
        self.verified_signatures: list[dict[str, str]] = []
        self.next_id = 500
        self.write_count = 0

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        assert request.url.scheme == "https"
        assert request.url.host == "alidns.aliyuncs.com"
        assert request.method == "POST"
        parsed = dict(urllib.parse.parse_qsl(request.content.decode("utf-8"), keep_blank_values=True))

        # Verify mandatory OpenAPI 2015-01-09 parameters and exact HMAC-SHA1 signature
        assert parsed.get("Version") == "2015-01-09"
        assert parsed.get("SignatureMethod") == "HMAC-SHA1"
        assert parsed.get("SignatureVersion") == "1.0"
        assert parsed.get("Format") == "JSON"
        assert parsed.get("Timestamp") and parsed.get("SignatureNonce")
        if parsed.get("AccessKeyId") != self.access_key_id:
            return httpx.Response(400, json={"Code": "InvalidAccessKeyId.NotFound", "Message": "Bad key"})

        supplied_sig = parsed.get("Signature", "")
        expected_sig = sign_alidns_rpc_v1(parsed, self.access_key_secret, http_method="POST")
        if not hmac.compare_digest(supplied_sig, expected_sig):
            return httpx.Response(400, json={"Code": "SignatureDoesNotMatch", "Message": "Bad signature"})
        self.verified_signatures.append({"action": parsed["Action"], "signature": supplied_sig})

        action = parsed["Action"]
        if action == "DescribeDomains":
            return httpx.Response(
                200,
                json={"TotalCount": len(self.domains), "Domains": {"Domain": self.domains}},
            )
        if action == "DescribeDomainRecords":
            dom = parsed["DomainName"]
            rr_kw = parsed.get("RRKeyWord", "")
            type_filter = parsed.get("Type", "")
            recs = []
            for r in self.records.get(dom, []):
                # Emulate AliDNS substring RRKeyWord behavior to verify client exact filtering!
                if rr_kw and rr_kw not in r["RR"]:
                    continue
                if type_filter and r["Type"].upper() != type_filter.upper():
                    continue
                recs.append(dict(r))
            return httpx.Response(200, json={"TotalCount": len(recs), "DomainRecords": {"Record": recs}})
        if action == "DescribeDomainRecordInfo":
            rid = parsed["RecordId"]
            for dom, rlist in self.records.items():
                for r in rlist:
                    if str(r["RecordId"]) == str(rid):
                        out = dict(r)
                        out["DomainName"] = dom
                        return httpx.Response(200, json=out)
            return httpx.Response(404, json={"Code": "DomainRecordNotFound", "Message": "Not found"})
        if action == "AddDomainRecord":
            dom = parsed["DomainName"]
            self.next_id += 1
            self.write_count += 1
            rid = str(self.next_id)
            rec = {
                "RecordId": rid,
                "RR": parsed["RR"],
                "Type": parsed["Type"],
                "Value": parsed["Value"],
                "TTL": int(parsed.get("TTL", 600)),
                "Line": parsed.get("Line", "default"),
                "Status": "ENABLE",
            }
            self.records.setdefault(dom, []).append(rec)
            return httpx.Response(200, json={"RecordId": rid})
        if action == "UpdateDomainRecord":
            rid = parsed["RecordId"]
            for rlist in self.records.values():
                for r in rlist:
                    if str(r["RecordId"]) == str(rid):
                        self.write_count += 1
                        r["RR"] = parsed["RR"]
                        r["Type"] = parsed["Type"]
                        r["Value"] = parsed["Value"]
                        r["TTL"] = int(parsed.get("TTL", r["TTL"]))
                        r["Line"] = parsed.get("Line", r["Line"])
                        return httpx.Response(200, json={"RecordId": rid})
            return httpx.Response(404, json={"Code": "DomainRecordNotFound"})
        if action == "DeleteDomainRecord":
            rid = parsed["RecordId"]
            for dom, rlist in self.records.items():
                before = len(rlist)
                self.records[dom] = [r for r in rlist if str(r["RecordId"]) != str(rid)]
                if len(self.records[dom]) < before:
                    return httpx.Response(200, json={"RecordId": rid})
            return httpx.Response(404, json={"Code": "DomainRecordNotFound"})

        return httpx.Response(400, json={"Code": "InvalidAction"})


class _TencentCloudMockBackend:
    """Offline stateful TencentCloud DNSPod 2021-03-23 simulator verifying TC3-HMAC-SHA256 signatures."""

    def __init__(
        self,
        secret_id: str,
        secret_key: str,
        domains: list[dict[str, Any]],
        records: dict[str, list[dict[str, Any]]] | None = None,
    ) -> None:
        self.secret_id = secret_id
        self.secret_key = secret_key
        self.domains = [dict(d) for d in domains]
        self.records: dict[str, list[dict[str, Any]]] = {
            dom: [dict(r) for r in recs] for dom, recs in (records or {}).items()
        }
        self.verified_auth_headers: list[str] = []
        self.next_id = 9000
        self.write_count = 0

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        assert request.url.scheme == "https"
        assert request.url.host == "dnspod.tencentcloudapi.com"
        assert request.method == "POST"
        assert request.headers.get("X-TC-Version") == "2021-03-23"
        action = request.headers.get("X-TC-Action", "")
        ts = int(request.headers.get("X-TC-Timestamp", "0"))
        ctype = request.headers.get("Content-Type", "")
        supplied_auth = request.headers.get("Authorization", "")

        expected_auth = sign_tencentcloud_tc3(
            secret_id=self.secret_id,
            secret_key=self.secret_key,
            action=action,
            payload_bytes=request.content,
            timestamp=ts,
            content_type=ctype,
        )
        if not hmac.compare_digest(supplied_auth, expected_auth):
            return httpx.Response(
                200,
                json={"Response": {"Error": {"Code": "AuthFailure.SignatureFailure", "Message": "Bad TC3 sig"}}},
            )
        self.verified_auth_headers.append(supplied_auth)
        body = json.loads(request.content.decode("utf-8"))

        if action == "DescribeDomainList":
            return httpx.Response(
                200,
                json={
                    "Response": {
                        "DomainList": self.domains,
                        "DomainCountInfo": {"AllTotal": len(self.domains)},
                    }
                },
            )
        if action == "DescribeRecordList":
            dom = body["Domain"]
            sub = body.get("Subdomain")
            rtype = body.get("RecordType")
            matched = []
            for r in self.records.get(dom, []):
                if sub is not None and r["Name"].lower() != str(sub).lower():
                    continue
                if rtype is not None and r["Type"].upper() != str(rtype).upper():
                    continue
                matched.append(dict(r))
            if not matched:
                return httpx.Response(
                    200,
                    json={"Response": {"Error": {"Code": "ResourceNotFound.NoDataOfRecord", "Message": "No records"}}},
                )
            return httpx.Response(
                200,
                json={"Response": {"RecordList": matched, "RecordCountInfo": {"TotalCount": len(matched)}}},
            )
        if action == "DescribeRecord":
            dom = body["Domain"]
            rid = int(body["RecordId"])
            found = next((r for r in self.records.get(dom, []) if int(r["RecordId"]) == rid), None)
            if not found:
                return httpx.Response(
                    200,
                    json={"Response": {"Error": {"Code": "ResourceNotFound.NoDataOfRecord", "Message": "No record"}}},
                )
            return httpx.Response(
                200,
                json={
                    "Response": {
                        "RecordInfo": {
                            "Id": found["RecordId"],
                            "SubDomain": found["Name"],
                            "RecordType": found["Type"],
                            "Value": found["Value"],
                            "TTL": found["TTL"],
                            "RecordLine": found["Line"],
                        }
                    }
                },
            )
        if action == "CreateRecord":
            dom = body["Domain"]
            self.next_id += 1
            self.write_count += 1
            rec = {
                "RecordId": self.next_id,
                "Name": body["SubDomain"],
                "Type": body["RecordType"],
                "Value": body["Value"],
                "TTL": int(body.get("TTL", 600)),
                "Line": body.get("RecordLine", "默认"),
                "Status": "ENABLE",
            }
            self.records.setdefault(dom, []).append(rec)
            return httpx.Response(200, json={"Response": {"RecordId": self.next_id}})
        if action == "ModifyRecord":
            dom = body["Domain"]
            rid = int(body["RecordId"])
            for r in self.records.get(dom, []):
                if int(r["RecordId"]) == rid:
                    self.write_count += 1
                    r["Name"] = body["SubDomain"]
                    r["Type"] = body["RecordType"]
                    r["Value"] = body["Value"]
                    r["TTL"] = int(body.get("TTL", r["TTL"]))
                    r["Line"] = body.get("RecordLine", r["Line"])
                    return httpx.Response(200, json={"Response": {"RecordId": rid}})
            return httpx.Response(
                200,
                json={"Response": {"Error": {"Code": "ResourceNotFound.NoDataOfRecord"}}},
            )
        if action == "DeleteRecord":
            dom = body["Domain"]
            rid = int(body["RecordId"])
            before = len(self.records.get(dom, []))
            self.records[dom] = [r for r in self.records.get(dom, []) if int(r["RecordId"]) != rid]
            if len(self.records[dom]) == before:
                return httpx.Response(
                    200,
                    json={"Response": {"Error": {"Code": "ResourceNotFound.NoDataOfRecord"}}},
                )
            return httpx.Response(200, json={"Response": {"RequestId": "req-del-ok"}})

        return httpx.Response(400, json={"Response": {"Error": {"Code": "InvalidAction"}}})


# ---------------- Test App Builder ----------------


class _MockWANProbeDriver:
    """In-memory mock gateway driver returning configurable structured /v1/remote-access/wan-probe payloads."""

    driver_name = "native_agent"
    deployment_mode = "pbr_router"
    control_socket = "/run/policygate/test-gateway-ctl.sock"
    control_url = ""
    is_uds_transport = True

    def __init__(self, initial_probe: dict[str, Any] | None = None) -> None:
        self.probe_response: dict[str, Any] = initial_probe or {
            "ok": True,
            "probed_at": datetime.now(timezone.utc).isoformat(),
            "ipv4": {
                "family": "ipv4",
                "candidate_ip": PUBLIC_V4_A,
                "sources_succeeded": 3,
                "sources_agreed": 3,
                "sources_total": 3,
                "direct_interface_match": True,
                "matched_interface": "eth0",
                "explicit_direct_route_verified": True,
                "evidence_level": "verified_direct",
                "reason": "local_direct_wan_interface_verified",
            },
            "ipv6": {
                "family": "ipv6",
                "candidate_ip": "",
                "sources_succeeded": 0,
                "sources_agreed": 0,
                "sources_total": 3,
                "direct_interface_match": False,
                "matched_interface": "",
                "explicit_direct_route_verified": False,
                "evidence_level": "unavailable",
                "reason": "no_echo_sources_succeeded",
            },
        }
        self.probe_calls = 0
        self.received_payloads: list[Any] = []

    def probe_wan(self) -> dict[str, Any]:
        self.probe_calls += 1
        return dict(self.probe_response)

    def get_remote_access_status(self) -> dict[str, Any]:
        return {
            "ok": True,
            "managed_remote_access_supported": True,
            "ready": True,
            "singbox_running": True,
            "apply_in_progress": False,
            "generation": "",
            "active_sha256": "",
            "listeners": [],
        }


def _build_phase2a_env(
    root: Path,
    *,
    admin_token: str = ADMIN_SECRET,
    extra_nodes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    data_dir = root / "data"
    secrets_dir = root / "secrets"
    data_dir.mkdir(parents=True, exist_ok=True)
    secrets_dir.mkdir(parents=True, exist_ok=True)

    nodes = list(SYNTHETIC_NODES) + list(extra_nodes or [])
    (data_dir / "policy.yaml").write_text(SYNTHETIC_POLICY_YAML, encoding="utf-8")
    (secrets_dir / "nodes.json").write_text(json.dumps({"nodes": nodes}), encoding="utf-8")
    (secrets_dir / "singbox-overlay.json").write_text(json.dumps(SYNTHETIC_SINGBOX_OVERLAY), encoding="utf-8")
    (secrets_dir / "client-overlay.json").write_text(json.dumps(SYNTHETIC_CLIENT_OVERLAY), encoding="utf-8")
    (secrets_dir / "home-wg.json").write_text(json.dumps(SYNTHETIC_HOME_WG), encoding="utf-8")
    (secrets_dir / "tokens.json").write_text(
        json.dumps({"tokens": [{"id": "default", "name": "default", "token": "gen-sub-tok-2a", "enabled": True}]}),
        encoding="utf-8",
    )

    settings = Settings(
        data_dir=data_dir,
        secrets_dir=secrets_dir,
        engine_dir=BACKEND_ROOT / "engine",
        frontend_dist_dir=root / "frontend_dist",
        node_bin="node",
        singbox_bin="",
        mihomo_bin="",
        router_ssh="",
        legacy_sub_prefix="",
        sub_base_url="",
        admin_auth_token=admin_token,
        auto_warmup_rulesets=False,
        ruleset_auto_refresh=False,
        vps_auto_refresh=False,
        sub_auto_refresh=False,
        ddns_auto_sync=False,
        traffic_collector_enabled=False,
        gateway_driver="native_agent",
        gateway_ctl_socket="/run/policygate/test-gateway-ctl.sock",
        gateway_ctl_token=CTL_SECRET,
        gateway_api_url="http://127.0.0.1:9095",
    )
    app = create_app(settings)
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {admin_token}"} if admin_token else {}
    return {
        "app": app,
        "client": client,
        "settings": settings,
        "data_dir": data_dir,
        "secrets_dir": secrets_dir,
        "headers": headers,
    }


# ---------------- 1. DNS Provider Adapter Tests (Cloudflare / AliDNS / TencentCloud) ----------------


def test_cloudflare_adapter_zone_discovery_conflicts_and_txt_safety():
    backend = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[
            {"id": "z-root", "name": "example.co.uk", "status": "active"},
            {"id": "z-sub", "name": "sub.example.co.uk", "status": "active"},
            {"id": "z-del", "name": "delegated-parent.test", "status": "active"},
        ],
        records={
            "z-sub": [
                # Existing TXT at same FQDN MUST NEVER be touched by A/AAAA upsert!
                {"id": "cf-txt-keep", "type": "TXT", "name": "home.sub.example.co.uk", "content": "v=spf1 -all", "ttl": 300, "proxied": False},
            ],
            "z-del": [
                {"id": "cf-ns-1", "type": "NS", "name": "child.delegated-parent.test", "content": "ns1.other.test", "ttl": 300, "proxied": False},
            ],
        },
    )
    adapter = CloudflareDNSAdapter(SYNTH_DNS_SECRET, transport=backend.transport())

    # 1. Longest suffix zone discovery (NEVER naively splits last 2 labels!)
    zone = adapter.verify_and_discover_zone("home.sub.example.co.uk")
    assert zone.zone_id == "z-sub"
    assert zone.zone_name == "sub.example.co.uk"
    assert zone.rr_name == "home"

    # Apex domain support
    apex = adapter.verify_and_discover_zone("example.co.uk")
    assert apex.zone_id == "z-root" and apex.rr_name == "@"

    # Unmanaged root rejected
    with pytest.raises(DNSProviderError) as exc_unmanaged:
        adapter.verify_and_discover_zone("home.unmanaged.org")
    assert exc_unmanaged.value.code == "DNS_ZONE_NOT_FOUND"

    # Unowned NS delegation rejected
    with pytest.raises(DNSProviderError) as exc_deleg:
        adapter.verify_and_discover_zone("vpn.child.delegated-parent.test")
    assert exc_deleg.value.code == "DNS_ZONE_DELEGATED_UNOWNED"

    # Redirects strictly blocked
    backend.force_redirect = True
    with pytest.raises(DNSProviderError) as exc_redir:
        adapter.verify_and_discover_zone("home.sub.example.co.uk")
    assert exc_redir.value.code == "DNS_PROVIDER_ERROR"
    backend.force_redirect = False

    # 2. Create A record (forces proxied=False) & preserves coexisting TXT
    res = adapter.upsert_address(zone, "home.sub.example.co.uk", "A", PUBLIC_V4_A, ttl=300)
    assert res.action == "created"
    assert res.record.proxied is False
    assert res.record.value == PUBLIC_V4_A
    owned_id = res.record.record_id
    assert any(r["id"] == "cf-txt-keep" for r in backend.records["z-sub"])

    # 3. Existing unowned record -> stops write with DNS_RECORD_TAKEOVER_REQUIRED
    writes_before = backend.write_count
    with pytest.raises(DNSProviderError) as exc_takeover:
        adapter.upsert_address(
            zone, "home.sub.example.co.uk", "A", PUBLIC_V4_B, owned_record_id="", allow_takeover=False
        )
    assert exc_takeover.value.code == "DNS_RECORD_TAKEOVER_REQUIRED"
    assert exc_takeover.value.conflicts and exc_takeover.value.conflicts[0]["record_id"] == owned_id
    assert backend.write_count == writes_before

    # Explicit allow_takeover=True succeeds
    res2 = adapter.upsert_address(
        zone, "home.sub.example.co.uk", "A", PUBLIC_V4_B, owned_record_id="", allow_takeover=True
    )
    assert res2.action == "updated" and res2.record.record_id == owned_id and res2.record.value == PUBLIC_V4_B

    # 4. External concurrent modification check (read-before-write)
    with pytest.raises(DNSProviderError) as exc_ext:
        adapter.upsert_address(
            zone,
            "home.sub.example.co.uk",
            "A",
            PUBLIC_V4_A,
            owned_record_id=owned_id,
            expected_previous_value="1.1.1.1",  # actual in DNS is PUBLIC_V4_B!
            allow_takeover=False,
        )
    assert exc_ext.value.code == "DNS_RECORD_MODIFIED_EXTERNALLY"

    # 5. Cloudflare proxied=True -> hard stop EVEN with allow_takeover=True!
    for r in backend.records["z-sub"]:
        if r["id"] == owned_id:
            r["proxied"] = True
    with pytest.raises(DNSProviderError) as exc_proxied:
        adapter.upsert_address(
            zone, "home.sub.example.co.uk", "A", PUBLIC_V4_A, owned_record_id=owned_id, allow_takeover=True
        )
    assert exc_proxied.value.code == "DNS_RECORD_CONFLICT_PROXIED"
    # Restore proxied=False
    for r in backend.records["z-sub"]:
        if r["id"] == owned_id:
            r["proxied"] = False

    # 6. Multiple A records -> hard stop
    backend.records["z-sub"].append(
        {"id": "cf-dup", "type": "A", "name": "home.sub.example.co.uk", "content": "8.8.8.8", "ttl": 300, "proxied": False}
    )
    with pytest.raises(DNSProviderError) as exc_multi:
        adapter.upsert_address(
            zone, "home.sub.example.co.uk", "A", PUBLIC_V4_A, owned_record_id=owned_id, allow_takeover=True
        )
    assert exc_multi.value.code == "DNS_RECORD_CONFLICT_MULTIPLE"
    backend.records["z-sub"] = [r for r in backend.records["z-sub"] if r["id"] != "cf-dup"]

    # 7. CNAME conflict -> hard stop
    backend.records["z-sub"].append(
        {"id": "cf-cname", "type": "CNAME", "name": "home.sub.example.co.uk", "content": "target.example.com", "ttl": 300, "proxied": False}
    )
    with pytest.raises(DNSProviderError) as exc_cname:
        adapter.upsert_address(
            zone, "home.sub.example.co.uk", "A", PUBLIC_V4_A, owned_record_id=owned_id, allow_takeover=True
        )
    assert exc_cname.value.code == "DNS_RECORD_CONFLICT_CNAME"
    backend.records["z-sub"] = [r for r in backend.records["z-sub"] if r["id"] != "cf-cname"]

    # 8. present_txt + cleanup_owned_txt NEVER deletes other clients' TXT records or non-matching TXT
    other_txt = adapter.present_txt(zone, "home.sub.example.co.uk", "other-client-token-111", ttl=120)
    our_txt = adapter.present_txt(zone, "home.sub.example.co.uk", "our-acme-token-222", ttl=120)
    assert our_txt.name == "_acme-challenge.home.sub.example.co.uk"
    assert other_txt.record_id != our_txt.record_id

    # Value mismatch refused
    with pytest.raises(DNSProviderError) as exc_txt_mismatch:
        adapter.cleanup_owned_txt(zone, "home.sub.example.co.uk", our_txt.record_id, "wrong-token")
    assert exc_txt_mismatch.value.code == "DNS_TXT_CLEANUP_MISMATCH"

    # Non-_acme-challenge TXT refused
    with pytest.raises(DNSProviderError) as exc_non_acme:
        adapter.cleanup_owned_txt(zone, "home.sub.example.co.uk", "cf-txt-keep", "v=spf1 -all")
    assert exc_non_acme.value.code == "DNS_TXT_CLEANUP_MISMATCH"

    # Exact cleanup removes ONLY our_txt, leaving other_txt and cf-txt-keep intact!
    assert adapter.cleanup_owned_txt(zone, "home.sub.example.co.uk", our_txt.record_id, "our-acme-token-222") is True
    remaining_ids = {r["id"] for r in backend.records["z-sub"]}
    assert our_txt.record_id not in remaining_ids
    assert other_txt.record_id in remaining_ids
    assert "cf-txt-keep" in remaining_ids


def test_alidns_adapter_hmac_sha1_signature_rr_line_and_txt():
    ak_id = "LTAI5tSynthAliKeyId"
    ak_sec = "SynthAliSecretValue_99887766"
    backend = _AliDNSMockBackend(
        access_key_id=ak_id,
        access_key_secret=ak_sec,
        domains=[
            {"DomainId": "ali-d1", "DomainName": "example.net"},
            {"DomainId": "ali-d2", "DomainName": "corp.example.net"},
        ],
        records={
            "corp.example.net": [
                # Substring trap: RR="home2" must NOT confuse lookup for RR="home"
                {"RecordId": "10", "RR": "home2", "Type": "A", "Value": "1.1.1.1", "TTL": 600, "Line": "default", "Status": "ENABLE"},
                # Non-default line trap on telecom.corp.example.net
                {"RecordId": "11", "RR": "split", "Type": "A", "Value": "8.8.8.8", "TTL": 600, "Line": "telecom", "Status": "ENABLE"},
            ],
        },
    )
    fixed_now = datetime(2026, 12, 14, 12, 30, 0, tzinfo=timezone.utc)
    adapter = AliDNSAdapter(ak_id, ak_sec, transport=backend.transport(), clock=lambda: fixed_now)

    # Independent verification of canonical AliDNS HMAC-SHA1 algorithm
    sample_params = {"Action": "DescribeDomains", "AccessKeyId": ak_id, "Format": "JSON", "Timestamp": "2026-12-14T12:30:00Z"}
    manual_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in sorted(sample_params.items())
    )
    manual_s2s = f"POST&%2F&{urllib.parse.quote(manual_query, safe='-_.~')}"
    manual_sig = base64.b64encode(hmac.new((ak_sec + "&").encode(), manual_s2s.encode(), hashlib.sha1).digest()).decode()
    assert sign_alidns_rpc_v1(sample_params, ak_sec, http_method="POST") == manual_sig

    # Longest suffix + multi-level RR
    zone = adapter.verify_and_discover_zone("a.home.corp.example.net")
    assert zone.zone_name == "corp.example.net" and zone.rr_name == "a.home"
    assert len(backend.verified_signatures) >= 2

    # Substring RRKeyWord ("home" in "home2") MUST NOT produce false conflict on home.corp.example.net
    home_zone = adapter.verify_and_discover_zone("home.corp.example.net")
    created = adapter.upsert_address(home_zone, "home.corp.example.net", "A", PUBLIC_V4_A, ttl=600)
    assert created.action == "created" and created.record.rr_name == "home"

    # Non-default line ("telecom") triggers DNS_RECORD_CONFLICT_LINE
    split_zone = adapter.verify_and_discover_zone("split.corp.example.net")
    with pytest.raises(DNSProviderError) as exc_line:
        adapter.upsert_address(split_zone, "split.corp.example.net", "A", PUBLIC_V4_A, allow_takeover=True)
    assert exc_line.value.code == "DNS_RECORD_CONFLICT_LINE"

    # Apex @ domain creation
    apex_zone = adapter.verify_and_discover_zone("example.net")
    assert apex_zone.rr_name == "@"
    apex_res = adapter.upsert_address(apex_zone, "example.net", "A", PUBLIC_V4_A, ttl=600)
    assert apex_res.record.rr_name == "@"

    # TXT present + exact owned cleanup preserving sibling TXT
    t_other = adapter.present_txt(home_zone, "home.corp.example.net", "other-ali-val", ttl=600)
    t_ours = adapter.present_txt(home_zone, "home.corp.example.net", "our-ali-val", ttl=600)
    assert adapter.cleanup_owned_txt(home_zone, "home.corp.example.net", t_ours.record_id, "our-ali-val") is True
    remaining = {r["RecordId"] for r in backend.records["corp.example.net"]}
    assert t_ours.record_id not in remaining and t_other.record_id in remaining


def test_tencentcloud_adapter_tc3_signature_no_data_line_and_txt():
    sid = "AKIDSynthTencentSecretId"
    skey = "SynthTencentSecretKey_776655"
    backend = _TencentCloudMockBackend(
        secret_id=sid,
        secret_key=skey,
        domains=[{"DomainId": 42, "Name": "example.org", "Status": "ENABLE"}],
        records={
            "example.org": [
                {"RecordId": 7001, "Name": "unicom", "Type": "A", "Value": "8.8.4.4", "TTL": 600, "Line": "联通", "Status": "ENABLE"},
            ],
        },
    )
    fixed_now = datetime(2026, 12, 14, 15, 0, 0, tzinfo=timezone.utc)
    adapter = TencentCloudDNSAdapter(sid, skey, transport=backend.transport(), clock=lambda: fixed_now)

    # Legacy DNSPod id,token format strictly rejected
    with pytest.raises(DNSProviderError) as exc_legacy:
        TencentCloudDNSAdapter("12345,legacytoken", skey)
    assert exc_legacy.value.code == "DNS_CREDENTIALS_INVALID"

    # Independent verification of TC3-HMAC-SHA256 Authorization header structure
    auth_hdr = sign_tencentcloud_tc3(
        secret_id=sid,
        secret_key=skey,
        action="DescribeDomainList",
        payload_bytes=b'{"Offset":0,"Limit":100}',
        timestamp=int(fixed_now.timestamp()),
    )
    assert auth_hdr.startswith(f"TC3-HMAC-SHA256 Credential={sid}/2026-12-14/dnspod/tc3_request, ")
    assert "SignedHeaders=content-type;host;x-tc-action, Signature=" in auth_hdr

    # Zone discovery & ResourceNotFound.NoDataOfRecord handled as empty list
    zone = adapter.verify_and_discover_zone("gw.home.example.org")
    assert zone.zone_id == "42" and zone.zone_name == "example.org" and zone.rr_name == "gw.home"
    assert adapter.list_records(zone, "gw.home.example.org") == []
    assert len(backend.verified_auth_headers) >= 2

    # Create & Modify with RecordId + RecordLine
    created = adapter.upsert_address(zone, "gw.home.example.org", "A", PUBLIC_V4_A, ttl=600)
    assert created.action == "created" and created.record.line == "默认"
    updated = adapter.upsert_address(
        zone,
        "gw.home.example.org",
        "A",
        PUBLIC_V4_B,
        owned_record_id=created.record.record_id,
        expected_previous_value=PUBLIC_V4_A,
        ttl=600,
    )
    assert updated.action == "updated" and updated.record.value == PUBLIC_V4_B

    # Non-default RecordLine ("联通") rejected
    unicom_zone = adapter.verify_and_discover_zone("unicom.example.org")
    with pytest.raises(DNSProviderError) as exc_line:
        adapter.upsert_address(unicom_zone, "unicom.example.org", "A", PUBLIC_V4_A, allow_takeover=True)
    assert exc_line.value.code == "DNS_RECORD_CONFLICT_LINE"

    # TXT present + exact owned cleanup
    t_other = adapter.present_txt(zone, "gw.home.example.org", "other-tc-val", ttl=600)
    t_ours = adapter.present_txt(zone, "gw.home.example.org", "our-tc-val", ttl=600)
    assert adapter.cleanup_owned_txt(zone, "gw.home.example.org", t_ours.record_id, "our-tc-val") is True
    remaining = {str(r["RecordId"]) for r in backend.records["example.org"]}
    assert t_ours.record_id not in remaining and t_other.record_id in remaining


def test_per_target_dns_lock_serializes_concurrent_upserts():
    backend = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    backend.write_delay_sec = 0.05
    adapter = CloudflareDNSAdapter(SYNTH_DNS_SECRET, transport=backend.transport())
    zone = adapter.verify_and_discover_zone("home.example.com")

    errors: list[Exception] = []

    def _worker(ip: str) -> None:
        try:
            adapter.upsert_address(zone, "home.example.com", "A", ip, allow_takeover=True)
        except Exception as exc:
            errors.append(exc)

    t1 = threading.Thread(target=_worker, args=(PUBLIC_V4_A,))
    t2 = threading.Thread(target=_worker, args=(PUBLIC_V4_B,))
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert not errors
    assert backend.max_concurrent_writes == 1
    assert len([r for r in backend.records["z1"] if r["type"] == "A"]) == 1


# ---------------- 2. Write-Only DNS Credentials, Fail-Closed & Zero-Leak Scan ----------------


def test_dns_credentials_write_only_fail_closed_and_zero_secret_leak(tmp_path: Path, caplog: pytest.LogCaptureFixture):
    work = tmp_path / "cred_leak_env"
    env = _build_phase2a_env(work)
    client: TestClient = env["client"]
    headers = env["headers"]
    secrets_dir: Path = env["secrets_dir"]
    data_dir: Path = env["data_dir"]

    # 0. Without ADMIN_TOKEN configured -> 403 RA_ADMIN_AUTH_REQUIRED
    no_auth = _build_phase2a_env(tmp_path / "no_admin", admin_token="")
    r_no_auth = no_auth["client"].put(
        "/api/remote-access/managed/credentials",
        json={"provider": "cloudflare", "api_token": SYNTH_DNS_SECRET},
    )
    assert r_no_auth.status_code == 403
    assert r_no_auth.json()["detail"]["code"] == "RA_ADMIN_AUTH_REQUIRED"

    # 1. Cross-origin CSRF blocked -> 403 RA_CSRF_REJECTED
    r_csrf = client.put(
        "/api/remote-access/managed/credentials",
        headers={**headers, "Origin": "https://attacker.example"},
        json={"provider": "cloudflare", "api_token": SYNTH_DNS_SECRET},
    )
    assert r_csrf.status_code == 403

    # 2. Malformed 422 payload containing unsaved SYNTH_DNS_SECRET MUST NOT echo secret!
    r_422_unsaved = client.put(
        "/api/remote-access/managed/credentials",
        headers=headers,
        json={"provider": "cloudflare", "api_token": SYNTH_DNS_SECRET, "unexpected_extra": "boom"},
    )
    assert r_422_unsaved.status_code == 422
    assert SYNTH_DNS_SECRET not in r_422_unsaved.text

    # 3. Store Cloudflare credentials -> 200 write-only summary with 8-char fingerprint, file 0600
    r_put = client.put(
        "/api/remote-access/managed/credentials",
        headers=headers,
        json={"provider": "cloudflare", "api_token": SYNTH_DNS_SECRET},
    )
    assert r_put.status_code == 200
    assert SYNTH_DNS_SECRET not in r_put.text
    summary = r_put.json()["dns_credentials_summary"]
    assert summary["configured"] is True
    assert summary["provider"] == "cloudflare"
    assert summary["fields_present"] == ["api_token"]
    assert isinstance(summary["fingerprint_short"], str) and len(summary["fingerprint_short"]) == 8

    cred_file = secrets_dir / "remote-access" / "dns_credentials.json"
    assert cred_file.is_file()
    assert stat.S_IMODE(cred_file.stat().st_mode) == 0o600

    # 4. Empty input on PUT MUST NOT clear stored credentials (returns 422)
    r_empty = client.put(
        "/api/remote-access/managed/credentials",
        headers=headers,
        json={"provider": "cloudflare", "api_token": ""},
    )
    assert r_empty.status_code == 422
    assert cred_file.is_file()

    # 5. GET /api/remote-access exposes sanitized summary & ddns_status, NEVER raw secret
    r_get = client.get("/api/remote-access", headers=headers)
    assert r_get.status_code == 200
    assert SYNTH_DNS_SECRET not in r_get.text
    state_json = r_get.json()
    assert state_json["dns_credentials_summary"]["configured"] is True
    assert state_json["dns_credentials_summary"]["fingerprint_short"] == summary["fingerprint_short"]
    assert "ddns_status" in state_json

    # 6. Dynamic SecretRedactingLogFilter scrubs SYNTH_DNS_SECRET from logs
    panel_logger = logging.getLogger("policy-panel.ddns")
    with caplog.at_level(logging.INFO, logger="policy-panel.ddns"):
        panel_logger.warning("Simulated provider failure api_token=%s raw=%s", SYNTH_DNS_SECRET, f"Bearer {SYNTH_DNS_SECRET}")
    for rec in caplog.records:
        assert SYNTH_DNS_SECRET not in rec.getMessage()

    # 7. Read-only verify-provider (even on 401 auth failure) NEVER leaks secret and does ZERO writes
    cf_bad = _CloudflareMockBackend(expected_token="different-token", zones=[])
    env["app"].state.ddns_manager._adapter_factory = lambda prov, creds: create_dns_provider_adapter(
        prov, creds, transport=cf_bad.transport()
    )
    r_vp = client.post(
        "/api/remote-access/managed/verify-provider",
        headers=headers,
        json={"fqdn": "home.example.com"},
    )
    assert r_vp.status_code == 200
    assert r_vp.json()["ok"] is False and r_vp.json()["error_code"] == "DNS_AUTH_FAILED"
    assert r_vp.json()["read_only"] is True
    assert SYNTH_DNS_SECRET not in r_vp.text
    assert cf_bad.write_count == 0

    # 8. Full filesystem zero-leak scan across /data/, draft.json, active.json, ddns_state.json
    for file_path in list(data_dir.rglob("*")) + [
        secrets_dir / "remote-access" / "draft.json",
        secrets_dir / "remote-access" / "active.json",
        secrets_dir / "remote-access" / "ddns_state.json",
    ]:
        if file_path.is_file():
            raw = file_path.read_bytes()
            assert SYNTH_DNS_SECRET.encode("utf-8") not in raw, f"Secret leaked into {file_path}!"

    # 9. Fail-Closed admin auth lock when ADMIN_TOKEN is removed while dns_credentials.json exists
    locked_env = _build_phase2a_env(work, admin_token="")
    r_locked = locked_env["client"].get("/api/remote-access")
    assert r_locked.status_code == 403
    assert r_locked.json()["code"] == "RA_ADMIN_AUTH_MISSING"

    # 10. Explicit DELETE clears credentials
    r_del = client.delete("/api/remote-access/managed/credentials", headers=headers)
    assert r_del.status_code == 200
    assert r_del.json()["cleared"] is True
    assert r_del.json()["dns_credentials_summary"]["configured"] is False
    assert not cred_file.exists()


# ---------------- 3. Anti-Pollution DDNS Adversarial Scenarios & Management APIs ----------------


def _setup_managed_draft_and_creds(
    env: dict[str, Any],
    *,
    fqdn: str = "home.example.com",
    families: list[str] | None = None,
    ddns_enabled: bool = True,
) -> None:
    client: TestClient = env["client"]
    headers = env["headers"]

    r_cred = client.put(
        "/api/remote-access/managed/credentials",
        headers=headers,
        json={"provider": "cloudflare", "api_token": SYNTH_DNS_SECRET},
    )
    assert r_cred.status_code == 200

    fams = families if families is not None else ["ipv4"]
    r_get = client.get("/api/remote-access", headers=headers)
    rev = r_get.json()["draft"]["revision"]
    r_put = client.put(
        "/api/remote-access",
        headers={**headers, "If-Match": f'"{rev}"'},
        json={
            "enabled": False,
            "mode": "managed",
            "fqdn": fqdn,
            "families": fams,
            "ddns_enabled": ddns_enabled,
            "ddns_ttl": 300,
            "cert_source": {"provider": "cloudflare"},
            "endpoints": [],
            "grants": [],
        },
    )
    assert r_put.status_code == 200, r_put.text


def test_ddns_anti_pollution_unverified_upstream_proxy_ip_cgnat_and_ipv6_temp(tmp_path: Path):
    # Include a literal public IP in enabled upstream proxy nodes to test cross-exclusion
    proxy_exit_ip = "1.1.1.1"
    env = _build_phase2a_env(
        tmp_path / "anti_pollution",
        extra_nodes=[
            {
                "id": "node-proxy-ip-trap",
                "enabled": True,
                "note": "proxy exit IP trap",
                "outbound": {
                    "tag": "Proxy-Trap",
                    "type": "trojan",
                    "server": proxy_exit_ip,
                    "server_port": 443,
                    "password": "synth-proxy-pass-trap",
                    "tls": {"enabled": True, "server_name": "proxy.example.test"},
                },
            }
        ],
    )
    _setup_managed_draft_and_creds(env, families=["ipv4", "ipv6"])

    cf = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    mock_driver = _MockWANProbeDriver()
    env["app"].state.gateway_driver = mock_driver
    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._adapter_factory = lambda prov, creds: create_dns_provider_adapter(prov, creds, transport=cf.transport())
    cfg = env["app"].state.store.remote_access.load_draft()
    t0 = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)

    # Verify collect_known_proxy_node_ips collects both SYNTHETIC_NODES literal IPs and our extra node
    known_proxies = collect_known_proxy_node_ips(env["app"].state.store)
    assert proxy_exit_ip in known_proxies
    assert "198.51.100.11" in known_proxies

    # Scenario A: 3 echo sources agree, BUT evidence_level == "unverified_upstream" (behind main router proxy/NAT)
    mock_driver.probe_response = {
        "ok": True,
        "ipv4": {
            "candidate_ip": PUBLIC_V4_A,
            "sources_succeeded": 3,
            "sources_agreed": 3,
            "sources_total": 3,
            "direct_interface_match": False,
            "explicit_direct_route_verified": False,
            "evidence_level": "unverified_upstream",
        },
        "ipv6": {
            "candidate_ip": PUBLIC_V6_A,
            "sources_succeeded": 3,
            "sources_agreed": 3,
            "sources_total": 3,
            "direct_interface_match": False,
            "temporary_or_deprecated_only": True,
            "evidence_level": "unverified_upstream",
        },
    }
    res_a = mgr.sync_once(cfg, now=t0)
    assert res_a["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert res_a["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_WAN_UNVERIFIED_UPSTREAM"
    assert res_a["ddns_status"]["families"]["ipv6"]["status"] == "paused_unverified_wan"
    assert res_a["ddns_status"]["families"]["ipv6"]["last_error_code"] == "DDNS_IPV6_UNVERIFIED_INTERFACE"
    assert cf.write_count == 0

    # Even after 2nd round >60s later, STILL ZERO writes!
    mgr.sync_once(cfg, now=t0 + timedelta(seconds=120))
    assert cf.write_count == 0

    # Scenario B: Candidate IP matches known enabled proxy node server IP -> DDNS_PROXY_IP_DETECTED, ZERO writes!
    mock_driver.probe_response = {
        "ok": True,
        "ipv4": {
            "candidate_ip": proxy_exit_ip,
            "sources_succeeded": 3,
            "sources_agreed": 3,
            "sources_total": 3,
            "direct_interface_match": False,
            "explicit_direct_route_verified": True,
            "evidence_level": "verified_direct",
        },
        "ipv6": {"candidate_ip": "", "sources_succeeded": 0, "sources_agreed": 0, "sources_total": 3, "evidence_level": "unavailable"},
    }
    res_b = mgr.sync_once(cfg, now=t0 + timedelta(seconds=200))
    assert res_b["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert res_b["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_PROXY_IP_DETECTED"
    assert cf.write_count == 0

    # Scenario C: Defense-in-depth rejection of CGNAT / RFC1918 / Doc net / IPv6 temporary even if probe lied "verified_direct"
    for bad_v4 in ("100.64.5.10", "192.168.1.50", "10.0.0.5", "203.0.113.10"):
        assert is_strict_public_ip(bad_v4, "ipv4") == (False, "")
        mock_driver.probe_response = {
            "ok": True,
            "ipv4": {
                "candidate_ip": bad_v4,
                "sources_succeeded": 3,
                "sources_agreed": 3,
                "sources_total": 3,
                "direct_interface_match": True,
                "evidence_level": "verified_direct",
            },
            "ipv6": {
                "candidate_ip": PUBLIC_V6_A,
                "sources_succeeded": 3,
                "sources_agreed": 3,
                "sources_total": 3,
                "direct_interface_match": False,
                "temporary_or_deprecated_only": True,
                "evidence_level": "verified_direct",  # lied! direct_interface_match is False!
            },
        }
        res_c = mgr.sync_once(cfg, now=t0 + timedelta(seconds=300))
        assert res_c["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
        assert res_c["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_NON_PUBLIC_IP_REJECTED"
        assert res_c["ddns_status"]["families"]["ipv6"]["status"] == "paused_unverified_wan"
        assert res_c["ddns_status"]["families"]["ipv6"]["last_error_code"] == "DDNS_IPV6_UNVERIFIED_INTERFACE"
        assert cf.write_count == 0


def test_ddns_debounce_cooldown_takeover_backoff_and_family_isolation(tmp_path: Path):
    env = _build_phase2a_env(tmp_path / "ddns_lifecycle")
    # Pre-seed an UNOWNED existing A record on Cloudflare to test verify-provider + takeover protection
    cf = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
        records={
            "z1": [
                {"id": "cf-existing-manual", "type": "A", "name": "home.example.com", "content": "8.8.8.8", "ttl": 300, "proxied": False},
            ]
        },
    )
    mock_driver = _MockWANProbeDriver()
    env["app"].state.gateway_driver = mock_driver
    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._adapter_factory = lambda prov, creds: create_dns_provider_adapter(prov, creds, transport=cf.transport())

    # IPv6 off by default (families=["ipv4"])
    _setup_managed_draft_and_creds(env, fqdn="home.example.com", families=["ipv4"])
    client: TestClient = env["client"]
    headers = env["headers"]

    # 1. Read-only verify-provider detects zone + unowned takeover conflict with ZERO writes
    r_vp = client.post("/api/remote-access/managed/verify-provider", headers=headers, json={})
    assert r_vp.status_code == 200
    vp = r_vp.json()
    assert vp["ok"] is True and vp["read_only"] is True
    assert vp["zone"]["zone_id"] == "z1"
    assert vp["families_preview"]["ipv4"]["takeover_required"] is True
    assert vp["families_preview"]["ipv4"]["conflict_code"] == "DNS_RECORD_TAKEOVER_REQUIRED"
    assert cf.write_count == 0

    cfg = env["app"].state.store.remote_access.load_draft()
    t0 = datetime(2026, 12, 14, 14, 0, 0, tzinfo=timezone.utc)

    # 2. Debounce Round 1 (t=0): verified_direct -> idle, consecutive_hits=1, ZERO writes!
    r1 = mgr.sync_once(cfg, now=t0)
    v4_1 = r1["ddns_status"]["families"]["ipv4"]
    assert v4_1["status"] == "idle"
    assert v4_1["pending_candidate_ip"] == PUBLIC_V4_A
    assert v4_1["consecutive_hits"] == 1
    assert r1["ddns_status"]["families"]["ipv6"]["status"] == "disabled"
    assert cf.write_count == 0

    # 3. Debounce Round 2 too early (t=+25s < 60s): STILL ZERO writes!
    r2 = mgr.sync_once(cfg, now=t0 + timedelta(seconds=25))
    assert r2["ddns_status"]["families"]["ipv4"]["status"] == "idle"
    assert r2["ddns_status"]["families"]["ipv4"]["consecutive_hits"] == 2
    assert cf.write_count == 0

    # 4. Round 3 (t=+65s >= 60s): debounce satisfied -> attempts upsert -> hits unowned conflict!
    r3 = mgr.sync_once(cfg, allow_takeover=False, now=t0 + timedelta(seconds=65))
    v4_3 = r3["ddns_status"]["families"]["ipv4"]
    assert v4_3["status"] == "paused_conflict"
    assert v4_3["last_error_code"] == "DNS_RECORD_TAKEOVER_REQUIRED"
    assert v4_3["conflicts"][0]["record_id"] == "cf-existing-manual"
    assert cf.write_count == 0

    # 5. Explicit takeover via HTTP POST /api/remote-access/managed/ddns/sync (allow_takeover=True)
    mgr._clock = lambda: t0 + timedelta(seconds=70)
    r_sync_takeover = client.post(
        "/api/remote-access/managed/ddns/sync",
        headers=headers,
        json={"allow_takeover": True},
    )
    assert r_sync_takeover.status_code == 200
    v4_taken = r_sync_takeover.json()["ddns_status"]["families"]["ipv4"]
    assert v4_taken["status"] == "synced"
    assert v4_taken["current_ip"] == PUBLIC_V4_A
    assert v4_taken["owned_record_id"] == "cf-existing-manual"
    assert v4_taken["zone_id"] == "z1"
    assert cf.write_count == 1

    # 6. Cooldown protection: IP changes to PUBLIC_V4_B at t=+100s (<300s cooldown from t=+70s)
    mock_driver.probe_response["ipv4"]["candidate_ip"] = PUBLIC_V4_B
    mgr.sync_once(cfg, now=t0 + timedelta(seconds=100))  # debounce hit 1
    r_cool = mgr.sync_once(cfg, now=t0 + timedelta(seconds=170))  # debounce >=60s, but only 100s since last update (<300s)
    assert r_cool["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_COOLDOWN_ACTIVE"
    assert r_cool["ddns_status"]["families"]["ipv4"]["current_ip"] == PUBLIC_V4_A
    assert cf.write_count == 1

    # 7. Rate limit 429 + Retry-After: 180 after cooldown expires (t=+400s) -> exponential backoff, old IP preserved!
    cf.force_429_remaining = 1
    cf.force_429_retry_after = "180"
    r_429 = mgr.sync_once(cfg, now=t0 + timedelta(seconds=400))
    v4_429 = r_429["ddns_status"]["families"]["ipv4"]
    assert v4_429["status"] == "backoff"
    assert v4_429["last_error_code"] == "DNS_RATE_LIMITED"
    assert v4_429["current_ip"] == PUBLIC_V4_A  # old value untouched!
    assert v4_429["next_retry_at"] == (t0 + timedelta(seconds=580)).isoformat()
    assert cf.write_count == 1

    # During backoff window (t=+450s < +580s), ZERO probe/DNS calls made!
    probes_before = mock_driver.probe_calls
    r_in_backoff = mgr.sync_once(cfg, now=t0 + timedelta(seconds=450))
    assert r_in_backoff["ddns_status"]["families"]["ipv4"]["status"] == "backoff"
    assert mock_driver.probe_calls == probes_before
    assert cf.write_count == 1

    # After backoff window (t=+600s >= +580s), retries cleanly and updates to PUBLIC_V4_B!
    r_after = mgr.sync_once(cfg, now=t0 + timedelta(seconds=600))
    v4_after = r_after["ddns_status"]["families"]["ipv4"]
    assert v4_after["status"] == "synced"
    assert v4_after["current_ip"] == PUBLIC_V4_B
    assert v4_after["next_retry_at"] is None
    assert v4_after["consecutive_errors"] == 0
    assert cf.write_count == 2

    # 8. Disabling DDNS freezes existing DNS records (ZERO deletes!)
    disabled_cfg = cfg.model_copy(update={"ddns_enabled": False})
    r_dis = mgr.sync_once(disabled_cfg, now=t0 + timedelta(seconds=700))
    assert r_dis["ddns_status"]["families"]["ipv4"]["status"] == "disabled"
    assert r_dis["ddns_status"]["families"]["ipv4"]["current_ip"] == PUBLIC_V4_B
    assert cf.delete_count == 0


def test_ddns_background_scheduler_gate_and_driver_probe_wan_uds_only(tmp_path: Path):
    env = _build_phase2a_env(tmp_path / "bg_gate")
    mgr: DDNSManager = env["app"].state.ddns_manager
    ra_store = env["app"].state.store.remote_access

    # Inactive by default -> zero network calls, zero background execution
    assert mgr.should_run_background_sync() is False
    assert mgr.sync_background_tick() is None

    # Even with credentials stored, if active is NOT enabled + managed -> still False!
    ra_store.save_dns_credentials("cloudflare", {"api_token": SYNTH_DNS_SECRET})
    assert mgr.should_run_background_sync() is False

    # Activate Mode B managed config -> now True
    active_cfg = RemoteAccessConfigV1(
        enabled=True,
        mode="managed",
        fqdn="home.example.com",
        families=["ipv4"],
        ddns_enabled=True,
        endpoints=[
            RemoteAccessEndpoint(
                id="main",
                protocol="trojan",
                bind_address="192.168.10.2",
                listen_port=24443,
                family="ipv4",
                lan_cidrs=["192.168.10.0/24"],
            )
        ],
        grants=[
            RemoteAccessGrant(
                id="grant-1",
                device_id="mbp",
                targets=["clash"],
                endpoint_id="main",
                opaque_user_id="ra-u-1",
                credential_ref="cred-1",
            )
        ],
    )
    ra_store.activate_generation(active_cfg, generation="gen-20261214010101-aabbccdd", active_sha256="0" * 64)
    assert mgr.should_run_background_sync() is True

    # NativeAgentDriver.probe_wan() MUST refuse non-UDS HTTP transport and client_only mode
    http_driver = NativeAgentDriver(
        base_url="http://127.0.0.1:9095",
        control_socket="",
        control_url="http://127.0.0.1:19090",
        control_token=CTL_SECRET,
    )
    res_http = http_driver.probe_wan()
    assert res_http["ok"] is False and res_http["error_code"] == "RA_UDS_TRANSPORT_REQUIRED"

    uds_driver = NativeAgentDriver(
        base_url="http://127.0.0.1:9095",
        control_socket="/run/policygate/test-gateway-ctl.sock",
        control_url="",
        control_token=CTL_SECRET,
    )
    uds_driver._request_control = lambda method, path, **kw: (  # type: ignore[method-assign]
        200,
        {"ok": True, "ipv4": {"candidate_ip": PUBLIC_V4_A, "evidence_level": "verified_direct"}},
        None,
    )
    res_uds = uds_driver.probe_wan()
    assert res_uds["ok"] is True and res_uds["ipv4"]["candidate_ip"] == PUBLIC_V4_A


def test_ddns_ipv6_independent_sync_and_exponential_backoff_escalation(tmp_path: Path):
    env = _build_phase2a_env(tmp_path / "v6_and_backoff")
    cf = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    mock_driver = _MockWANProbeDriver(
        initial_probe={
            "ok": True,
            "ipv4": {
                "candidate_ip": PUBLIC_V4_A,
                "sources_succeeded": 3,
                "sources_agreed": 3,
                "sources_total": 3,
                "direct_interface_match": False,
                "explicit_direct_route_verified": False,
                "evidence_level": "unverified_upstream",
            },
            "ipv6": {
                "candidate_ip": PUBLIC_V6_A,
                "sources_succeeded": 3,
                "sources_agreed": 3,
                "sources_total": 3,
                "direct_interface_match": True,
                "matched_interface": "eth0",
                "temporary_or_deprecated_only": False,
                "explicit_direct_route_verified": True,
                "evidence_level": "verified_direct",
            },
        }
    )
    env["app"].state.gateway_driver = mock_driver
    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._adapter_factory = lambda prov, creds: create_dns_provider_adapter(prov, creds, transport=cf.transport())
    _setup_managed_draft_and_creds(env, fqdn="dual.example.com", families=["ipv4", "ipv6"])
    cfg = env["app"].state.store.remote_access.load_draft()

    t0 = datetime(2026, 12, 14, 16, 0, 0, tzinfo=timezone.utc)
    # Round 1: IPv4 paused_unverified_wan, IPv6 debouncing
    r1 = mgr.sync_once(cfg, now=t0)
    assert r1["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert r1["ddns_status"]["families"]["ipv6"]["status"] == "idle"
    assert cf.write_count == 0

    # Round 2 (+65s): IPv6 independently syncs AAAA while IPv4 stays paused_unverified_wan!
    r2 = mgr.sync_once(cfg, now=t0 + timedelta(seconds=65))
    assert r2["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert r2["ddns_status"]["families"]["ipv6"]["status"] == "synced"
    assert r2["ddns_status"]["families"]["ipv6"]["current_ip"] == PUBLIC_V6_A
    assert cf.write_count == 1
    assert any(r["type"] == "AAAA" and r["content"] == PUBLIC_V6_A for r in cf.records["z1"])
    assert not any(r["type"] == "A" for r in cf.records["z1"])

    # Repeated 429 without Retry-After escalates exponentially: 60s -> 120s -> 240s ... capped at 3600s
    mock_driver.probe_response["ipv4"] = {
        "candidate_ip": PUBLIC_V4_A,
        "sources_succeeded": 3,
        "sources_agreed": 3,
        "sources_total": 3,
        "direct_interface_match": True,
        "explicit_direct_route_verified": True,
        "evidence_level": "verified_direct",
    }
    t_base = t0 + timedelta(seconds=200)
    mgr.sync_once(cfg, now=t_base)  # debounce hit 1 for ipv4

    cf.force_429_remaining = 3
    cf.force_429_retry_after = None
    expected_delays = [60, 120, 240]
    cur_t = t_base + timedelta(seconds=70)
    for idx, exp_delay in enumerate(expected_delays, start=1):
        res = mgr.sync_once(cfg, now=cur_t)
        v4 = res["ddns_status"]["families"]["ipv4"]
        assert v4["status"] == "backoff"
        assert v4["consecutive_errors"] == idx
        assert v4["next_retry_at"] == (cur_t + timedelta(seconds=exp_delay)).isoformat()
        cur_t = cur_t + timedelta(seconds=exp_delay + 5)


def test_alidns_and_tencentcloud_credentials_rotation_and_manifest_zero_leak(tmp_path: Path):
    env = _build_phase2a_env(tmp_path / "multi_cred_leak")
    client: TestClient = env["client"]
    headers = env["headers"]
    data_dir: Path = env["data_dir"]
    secrets_dir: Path = env["secrets_dir"]

    # 1. Wrong-provider fields rejected (422) without leaking secret
    ali_id = "LTAI5tSynthAliId_001"
    ali_sec = "SYNTH_DNS_SECRET_8a7b6c5d_ALI"
    r_bad = client.put(
        "/api/remote-access/managed/credentials",
        headers=headers,
        json={"provider": "alidns", "access_key_id": ali_id, "access_key_secret": ali_sec, "api_token": SYNTH_DNS_SECRET},
    )
    assert r_bad.status_code == 422
    assert ali_sec not in r_bad.text and SYNTH_DNS_SECRET not in r_bad.text

    # 2. Save AliDNS credentials
    r_ali = client.put(
        "/api/remote-access/managed/credentials",
        headers=headers,
        json={"provider": "alidns", "access_key_id": ali_id, "access_key_secret": ali_sec},
    )
    assert r_ali.status_code == 200
    assert ali_id not in r_ali.text and ali_sec not in r_ali.text
    fp_ali = r_ali.json()["dns_credentials_summary"]["fingerprint_short"]
    assert r_ali.json()["dns_credentials_summary"]["fields_present"] == ["access_key_id", "access_key_secret"]

    # 3. Rotate to TencentCloud DNSPod credentials -> fingerprint changes, legacy comma rejected
    tc_id = "AKIDSynthTencent_002"
    tc_key = "SYNTH_DNS_SECRET_8a7b6c5d_TC"
    r_legacy = client.put(
        "/api/remote-access/managed/credentials",
        headers=headers,
        json={"provider": "tencentcloud", "secret_id": "12345,legacy", "secret_key": tc_key},
    )
    assert r_legacy.status_code == 422
    assert tc_key not in r_legacy.text

    r_tc = client.put(
        "/api/remote-access/managed/credentials",
        headers=headers,
        json={"provider": "tencentcloud", "secret_id": tc_id, "secret_key": tc_key},
    )
    assert r_tc.status_code == 200
    assert tc_id not in r_tc.text and tc_key not in r_tc.text
    fp_tc = r_tc.json()["dns_credentials_summary"]["fingerprint_short"]
    assert fp_tc != fp_ali and len(fp_tc) == 8

    # 4. Publish live snapshot & verify manifest.json, policy.yaml, /data/.git have ZERO DNS secret hits
    store = env["app"].state.store
    store.publish_live_atomic(
        store.read_draft_yaml(),
        {"version": 1, "rules": []},
        {"singbox": "{}", "clash": "proxies: []\n", "surge": "[General]\n"},
        "Phase 2A zero-leak manifest check",
    )
    assert (data_dir / "live" / "manifest.json").is_file()
    for p in list(data_dir.rglob("*")) + [
        secrets_dir / "remote-access" / "draft.json",
        secrets_dir / "remote-access" / "active.json",
    ]:
        if p.is_file():
            raw = p.read_bytes()
            for marker in (SYNTH_DNS_SECRET, ali_id, ali_sec, tc_id, tc_key):
                assert marker.encode("utf-8") not in raw, f"DNS credential marker leaked in {p}!"

    # 5. Emergency disable blocks /managed/ddns/sync with 409 RA_EMERGENCY_DISABLED_LOCKED
    store.remote_access.emergency_disable()
    r_em = client.post("/api/remote-access/managed/ddns/sync", headers=headers, json={})
    assert r_em.status_code == 409
    assert r_em.json()["detail"]["code"] == "RA_EMERGENCY_DISABLED_LOCKED"


# ---------------- 4. Astra R1-Review P1-1..P1-11 Targeted Regression Tests ----------------


def test_p1_1_prewrite_reverify_creds_emergency_config_and_lifespan_shutdown_wait(tmp_path: Path):
    """P1-1: Re-verify creds fingerprint/emergency_disabled/config/shutdown right before DNS write,
    and ensure lifespan shutdown waits gracefully for in-flight DDNS threads without writing DNS."""
    t0 = datetime(2026, 12, 14, 18, 0, 0, tzinfo=timezone.utc)

    # Case A: Credentials rotated mid-flight during probe_wan() -> DNS write MUST abort!
    env_a = _build_phase2a_env(tmp_path / "p1_1_creds")
    _setup_managed_draft_and_creds(env_a, fqdn="home.example.com", families=["ipv4"])
    cf_a = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z1", "name": "example.com", "status": "active"}])
    drv_a = _MockWANProbeDriver()
    env_a["app"].state.gateway_driver = drv_a
    mgr_a: DDNSManager = env_a["app"].state.ddns_manager
    mgr_a._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=cf_a.transport())
    cfg_a = env_a["app"].state.store.remote_access.load_draft()
    mgr_a.sync_once(cfg_a, now=t0)  # debounce hit 1

    orig_probe_a = drv_a.probe_wan

    def _rotate_during_probe():
        res = orig_probe_a()
        env_a["app"].state.store.remote_access.save_dns_credentials("cloudflare", {"api_token": "SYNTH_ROTATED_TOKEN_NEW"})
        return res

    drv_a.probe_wan = _rotate_during_probe  # type: ignore[method-assign]
    r_rot = mgr_a.sync_once(cfg_a, now=t0 + timedelta(seconds=70), config_source="draft")
    assert r_rot["ok"] is False and r_rot["error_code"] == "DDNS_CREDENTIALS_CHANGED"
    assert cf_a.write_count == 0

    # Case B: Emergency disable triggered mid-flight during probe_wan() -> DNS write MUST abort!
    env_b = _build_phase2a_env(tmp_path / "p1_1_em")
    _setup_managed_draft_and_creds(env_b, fqdn="home.example.com", families=["ipv4"])
    cf_b = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z1", "name": "example.com", "status": "active"}])
    drv_b = _MockWANProbeDriver()
    env_b["app"].state.gateway_driver = drv_b
    mgr_b: DDNSManager = env_b["app"].state.ddns_manager
    mgr_b._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=cf_b.transport())
    cfg_b = env_b["app"].state.store.remote_access.load_draft()
    mgr_b.sync_once(cfg_b, now=t0)

    orig_probe_b = drv_b.probe_wan

    def _emergency_during_probe():
        res = orig_probe_b()
        env_b["app"].state.store.remote_access.emergency_disable()
        return res

    drv_b.probe_wan = _emergency_during_probe  # type: ignore[method-assign]
    r_em = mgr_b.sync_once(cfg_b, now=t0 + timedelta(seconds=70), config_source="draft")
    assert r_em["ok"] is False and r_em["error_code"] == "RA_EMERGENCY_DISABLED_LOCKED"
    assert cf_b.write_count == 0

    # Case C: DDNS disabled in draft mid-flight during probe_wan() -> DNS write MUST abort!
    env_c = _build_phase2a_env(tmp_path / "p1_1_cfg")
    _setup_managed_draft_and_creds(env_c, fqdn="home.example.com", families=["ipv4"])
    cf_c = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z1", "name": "example.com", "status": "active"}])
    drv_c = _MockWANProbeDriver()
    env_c["app"].state.gateway_driver = drv_c
    mgr_c: DDNSManager = env_c["app"].state.ddns_manager
    mgr_c._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=cf_c.transport())
    cfg_c = env_c["app"].state.store.remote_access.load_draft()
    mgr_c.sync_once(cfg_c, now=t0)

    orig_probe_c = drv_c.probe_wan

    def _disable_ddns_during_probe():
        res = orig_probe_c()
        cur = env_c["app"].state.store.remote_access.load_draft()
        env_c["app"].state.store.remote_access.save_draft(
            cur.model_copy(update={"ddns_enabled": False}),
            expected_revision=cur.revision,
        )
        return res

    drv_c.probe_wan = _disable_ddns_during_probe  # type: ignore[method-assign]
    r_cfg = mgr_c.sync_once(cfg_c, now=t0 + timedelta(seconds=70), config_source="draft")
    assert r_cfg["ok"] is False and r_cfg["error_code"] == "DDNS_CONFIG_CHANGED"
    assert cf_c.write_count == 0

    # Case D: Lifespan shutdown signals shutdown_event & waits for in-flight DDNS thread to exit with ZERO DNS writes!
    env_d = _build_phase2a_env(tmp_path / "p1_1_shutdown")
    _setup_managed_draft_and_creds(env_d, fqdn="home.example.com", families=["ipv4"])
    cf_d = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z1", "name": "example.com", "status": "active"}])
    drv_d = _MockWANProbeDriver()
    env_d["app"].state.gateway_driver = drv_d
    mgr_d: DDNSManager = env_d["app"].state.ddns_manager
    mgr_d._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=cf_d.transport())
    cfg_d = env_d["app"].state.store.remote_access.load_draft()
    mgr_d.sync_once(cfg_d, now=t0)

    entered_probe = threading.Event()
    release_probe = threading.Event()
    worker_finished = threading.Event()
    worker_result: dict[str, Any] = {}
    orig_probe_d = drv_d.probe_wan

    def _blocking_probe():
        entered_probe.set()
        release_probe.wait(timeout=5.0)
        return orig_probe_d()

    drv_d.probe_wan = _blocking_probe  # type: ignore[method-assign]

    def _run_inflight():
        worker_result["res"] = mgr_d.sync_once(cfg_d, now=t0 + timedelta(seconds=70), config_source="draft")
        worker_finished.set()

    with TestClient(env_d["app"]):
        th = threading.Thread(target=_run_inflight)
        th.start()
        assert entered_probe.wait(timeout=2.0)
        # Release probe shortly after lifespan shutdown starts so wait_idle() MUST wait for thread exit
        timer = threading.Timer(0.15, release_probe.set)
        timer.start()
    # By the time `with TestClient(app)` exits lifespan teardown, the worker thread MUST already be done!
    assert worker_finished.is_set(), "lifespan teardown returned before in-flight DDNS thread exited!"
    th.join(timeout=2.0)
    assert mgr_d.is_shutting_down() is True
    assert worker_result["res"]["error_code"] == "DDNS_ABORTED_SHUTDOWN"
    assert cf_d.write_count == 0


def test_p1_2_strict_provider_fqdn_zone_id_ownership_triple(tmp_path: Path):
    """P1-2: Missing creds must NOT clear state.provider while keeping owned_record_id, and
    any (provider, fqdn, zone_id) mismatch must immediately drop old ownership."""
    env = _build_phase2a_env(tmp_path / "p1_2_triple")
    _setup_managed_draft_and_creds(env, fqdn="home.example.com", families=["ipv4"])
    cf = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z-cf-1", "name": "example.com", "status": "active"}])
    drv = _MockWANProbeDriver()
    env["app"].state.gateway_driver = drv
    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=cf.transport())
    cfg = env["app"].state.store.remote_access.load_draft()
    t0 = datetime(2026, 12, 14, 18, 10, 0, tzinfo=timezone.utc)

    # 1. Sync on Cloudflare -> owns cf-rec-101 bound to ("cloudflare", "home.example.com", "z-cf-1")
    mgr.sync_once(cfg, now=t0)
    r_ok = mgr.sync_once(cfg, now=t0 + timedelta(seconds=65))
    v4 = r_ok["ddns_status"]["families"]["ipv4"]
    assert v4["status"] == "synced"
    assert v4["owned_record_id"] == "cf-rec-101"
    assert v4["owned_provider"] == "cloudflare"
    assert v4["owned_fqdn"] == "home.example.com"
    assert v4["zone_id"] == "z-cf-1"

    # 2. Delete credentials and run a sync round -> MUST NOT blank provider / owned_provider!
    env["app"].state.store.remote_access.delete_dns_credentials()
    r_miss = mgr.sync_once(cfg, now=t0 + timedelta(seconds=100))
    assert r_miss["error_code"] == "DNS_CREDENTIALS_MISSING"
    st_after_miss = env["app"].state.store.remote_access.load_ddns_state()
    assert st_after_miss["provider"] == "cloudflare"
    assert st_after_miss["families"]["ipv4"]["owned_provider"] == "cloudflare"

    # 3. Switch credentials to AliDNS which happens to have a pre-existing record with the SAME record_id string!
    ak_id, ak_sec = "LTAI5tSynthP12", "SynthAliP12Secret_1234"
    env["app"].state.store.remote_access.save_dns_credentials("alidns", {"access_key_id": ak_id, "access_key_secret": ak_sec})
    ali = _AliDNSMockBackend(
        access_key_id=ak_id,
        access_key_secret=ak_sec,
        domains=[{"DomainId": "ali-z1", "DomainName": "example.com"}],
        records={
            "example.com": [
                {"RecordId": "cf-rec-101", "RR": "home", "Type": "A", "Value": "8.8.8.8", "TTL": 600, "Line": "default", "Status": "ENABLE"}
            ]
        },
    )
    mgr._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=ali.transport())
    cfg_600 = cfg.model_copy(update={"ddns_ttl": 600})
    env["app"].state.store.remote_access.save_draft(cfg_600, expected_revision=cfg.revision)
    cfg_600 = env["app"].state.store.remote_access.load_draft()

    mgr.sync_once(cfg_600, now=t0 + timedelta(seconds=500))  # debounce hit 1 (ownership wiped on provider mismatch!)
    r_ali = mgr.sync_once(cfg_600, now=t0 + timedelta(seconds=570))
    # Even though RecordId string collided, provider mismatch wiped ownership -> DNS_RECORD_TAKEOVER_REQUIRED!
    assert r_ali["ddns_status"]["families"]["ipv4"]["status"] == "paused_conflict"
    assert r_ali["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DNS_RECORD_TAKEOVER_REQUIRED"
    assert ali.write_count == 0

    # 4. Zone ID change on SAME provider & FQDN -> old ownership MUST be dropped before upsert!
    r_adopt = mgr.sync_once(cfg_600, allow_takeover=True, now=t0 + timedelta(seconds=580))
    assert r_adopt["ddns_status"]["families"]["ipv4"]["status"] == "synced"
    assert r_adopt["ddns_status"]["families"]["ipv4"]["zone_id"] == "ali-z1"

    # Now zone_id changes to "ali-z2" with an unowned record inside ali-z2
    ali.domains = [{"DomainId": "ali-z2", "DomainName": "example.com"}]
    drv.probe_response["ipv4"]["candidate_ip"] = PUBLIC_V4_B
    mgr.sync_once(cfg_600, now=t0 + timedelta(seconds=900))  # debounce hit 1 for new IP
    # First round observing new zone_id "ali-z2" resets ownership & debounce (NEVER writes on first round in new zone!)
    r_zchange_reset = mgr.sync_once(cfg_600, now=t0 + timedelta(seconds=970))
    v4_reset = r_zchange_reset["ddns_status"]["families"]["ipv4"]
    assert v4_reset["status"] == "idle"
    assert v4_reset["owned_record_id"] == ""
    assert v4_reset["zone_id"] == "ali-z2"
    assert v4_reset["consecutive_hits"] == 1
    assert ali.write_count == 1  # unchanged from earlier adopt

    # Confirming round (+70s) in "ali-z2" hits DNS_RECORD_TAKEOVER_REQUIRED because ownership was cleared!
    r_zchange = mgr.sync_once(cfg_600, now=t0 + timedelta(seconds=1040))
    assert r_zchange["ddns_status"]["families"]["ipv4"]["status"] == "paused_conflict"
    assert r_zchange["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DNS_RECORD_TAKEOVER_REQUIRED"
    assert ali.write_count == 1


def test_p1_3_periodic_remote_verify_detects_external_delete_and_edit(tmp_path: Path):
    """P1-3: Periodic remote read-back (last_remote_verified_at) and explicit manual sync detect
    external DNS edits/deletions even when local WAN IP has NOT changed."""
    env = _build_phase2a_env(tmp_path / "p1_3_verify")
    _setup_managed_draft_and_creds(env, fqdn="home.example.com", families=["ipv4"])
    cf = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z1", "name": "example.com", "status": "active"}])
    drv = _MockWANProbeDriver()
    env["app"].state.gateway_driver = drv
    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=cf.transport())
    cfg = env["app"].state.store.remote_access.load_draft()
    t0 = datetime(2026, 12, 14, 19, 0, 0, tzinfo=timezone.utc)

    # Initial sync
    mgr.sync_once(cfg, now=t0)
    r_sync = mgr.sync_once(cfg, now=t0 + timedelta(seconds=65))
    assert r_sync["ddns_status"]["families"]["ipv4"]["status"] == "synced"
    assert r_sync["ddns_status"]["families"]["ipv4"]["last_remote_verified_at"] is not None
    req_count_after_sync = len(cf.requests)

    # Within 30 min (+600s), unchanged IP stays fast-path with ZERO remote DNS requests
    r_fast = mgr.sync_once(cfg, now=t0 + timedelta(seconds=665))
    assert r_fast["ddns_status"]["families"]["ipv4"]["status"] == "synced"
    assert len(cf.requests) == req_count_after_sync

    # Externally modify remote A record to 8.8.8.8; after 30 min (+1900s), periodic read-back catches it!
    cf.records["z1"][0]["content"] = "8.8.8.8"
    r_drift = mgr.sync_once(cfg, now=t0 + timedelta(seconds=1965))
    v4_drift = r_drift["ddns_status"]["families"]["ipv4"]
    assert v4_drift["status"] == "paused_conflict"
    assert v4_drift["last_error_code"] == "DNS_RECORD_MODIFIED_EXTERNALLY"

    # A subsequent periodic tick while still drifted keeps paused_conflict intact (does not clear conflict!)
    r_still_conflict = mgr.sync_once(cfg, now=t0 + timedelta(seconds=1990))
    assert r_still_conflict["ddns_status"]["families"]["ipv4"]["status"] == "paused_conflict"
    assert r_still_conflict["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DNS_RECORD_MODIFIED_EXTERNALLY"

    # Explicit manual sync with allow_takeover=True overwrites external edit back to PUBLIC_V4_A and resumes synced!
    mgr._clock = lambda: t0 + timedelta(seconds=2000)
    r_manual_ok = env["client"].post("/api/remote-access/managed/ddns/sync", headers=env["headers"], json={"allow_takeover": True})
    assert r_manual_ok.status_code == 200
    assert r_manual_ok.json()["ddns_status"]["families"]["ipv4"]["status"] == "synced"
    assert cf.records["z1"][0]["content"] == PUBLIC_V4_A

    # Externally DELETE the record remotely; manual sync 10s later immediately catches deletion!
    cf.records["z1"].clear()
    mgr._clock = lambda: t0 + timedelta(seconds=2010)
    r_manual_del = env["client"].post("/api/remote-access/managed/ddns/sync", headers=env["headers"], json={})
    assert r_manual_del.status_code == 200
    v4_del = r_manual_del.json()["ddns_status"]["families"]["ipv4"]
    assert v4_del["status"] != "synced"
    assert v4_del["owned_record_id"] == ""
    assert v4_del["last_error_code"] == "DNS_RECORD_MODIFIED_EXTERNALLY"


def test_p1_4_proxy_node_list_read_error_fails_closed(tmp_path: Path):
    """P1-4: Corrupt/unreadable proxy nodes or subscription cache MUST Fail-Closed (DDNS_PROXY_LIST_UNAVAILABLE),
    NEVER degrading to an empty proxy exclusion set."""
    env = _build_phase2a_env(tmp_path / "p1_4_failclosed")
    _setup_managed_draft_and_creds(env, fqdn="home.example.com", families=["ipv4"])
    cf = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z1", "name": "example.com", "status": "active"}])
    drv = _MockWANProbeDriver()
    env["app"].state.gateway_driver = drv
    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=cf.transport())
    cfg = env["app"].state.store.remote_access.load_draft()
    t0 = datetime(2026, 12, 14, 19, 30, 0, tzinfo=timezone.utc)

    # First prime debounce hit 1 with clean nodes.json
    mgr.sync_once(cfg, now=t0)
    assert env["app"].state.store.remote_access.load_ddns_state()["families"]["ipv4"]["consecutive_hits"] == 1

    # 1. Corrupt nodes.json -> collect_known_proxy_node_ips raises, sync_once fails closed & clears debounce!
    nodes_file = env["secrets_dir"] / "nodes.json"
    orig_nodes = nodes_file.read_text(encoding="utf-8")
    nodes_file.write_text("{corrupt-json", encoding="utf-8")
    with pytest.raises(ProxyNodeListUnavailableError):
        collect_known_proxy_node_ips(env["app"].state.store)

    r_corrupt = mgr.sync_once(cfg, now=t0 + timedelta(seconds=70))
    assert r_corrupt["ok"] is False and r_corrupt["error_code"] == "DDNS_PROXY_LIST_UNAVAILABLE"
    v4 = r_corrupt["ddns_status"]["families"]["ipv4"]
    assert v4["status"] == "paused_unverified_wan"
    assert v4["last_error_code"] == "DDNS_PROXY_LIST_UNAVAILABLE"
    assert v4["pending_candidate_ip"] == "" and v4["consecutive_hits"] == 0
    assert cf.write_count == 0

    # 2. Restore nodes.json, corrupt an enabled external subscription cache file -> ALSO fails closed!
    nodes_file.write_text(orig_nodes, encoding="utf-8")
    (env["secrets_dir"] / "subscriptions.json").write_text(
        json.dumps({"subscriptions": [{"id": "sub1", "name": "S1", "enabled": True}]}),
        encoding="utf-8",
    )
    cache_dir = env["secrets_dir"] / "subscriptions_cache"
    cache_dir.mkdir(exist_ok=True)
    (cache_dir / "sub1.json").write_text("{bad-sub-cache", encoding="utf-8")
    with pytest.raises(ProxyNodeListUnavailableError):
        collect_known_proxy_node_ips(env["app"].state.store)
    r_sub_corrupt = mgr.sync_once(cfg, now=t0 + timedelta(seconds=140))
    assert r_sub_corrupt["ok"] is False and r_sub_corrupt["error_code"] == "DDNS_PROXY_LIST_UNAVAILABLE"
    assert cf.write_count == 0


def test_p1_5_shared_provider_429_backoff_across_families_and_post_response_clock(tmp_path: Path):
    """P1-5: IPv4 429 immediately aborts IPv6 write via shared provider_next_retry_at, and backoff/cooldown
    timestamps are computed from the post-response clock (NOT stale pre-request time)."""
    env = _build_phase2a_env(tmp_path / "p1_5_shared_429")
    _setup_managed_draft_and_creds(env, fqdn="dual.example.com", families=["ipv4", "ipv6"])

    current_time = [datetime(2026, 12, 14, 20, 0, 0, tzinfo=timezone.utc)]

    def _clock() -> datetime:
        return current_time[0]

    cf = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z1", "name": "example.com", "status": "active"}])
    orig_handle = cf._handle
    slow_advance_sec = [0]

    def _advancing_handle(req: httpx.Request) -> httpx.Response:
        if req.method in {"POST", "PATCH"} and slow_advance_sec[0] > 0:
            # Simulate a slow provider request advancing wall clock BEFORE response returns!
            current_time[0] = current_time[0] + timedelta(seconds=slow_advance_sec[0])
        return orig_handle(req)

    cf_transport = httpx.MockTransport(_advancing_handle)
    drv = _MockWANProbeDriver(
        initial_probe={
            "ok": True,
            "ipv4": {
                "candidate_ip": PUBLIC_V4_A,
                "sources_succeeded": 3,
                "sources_agreed": 3,
                "sources_total": 3,
                "direct_interface_match": True,
                "explicit_direct_route_verified": True,
                "evidence_level": "verified_direct",
            },
            "ipv6": {
                "candidate_ip": PUBLIC_V6_A,
                "sources_succeeded": 3,
                "sources_agreed": 3,
                "sources_total": 3,
                "direct_interface_match": True,
                "matched_interface": "eth0",
                "temporary_or_deprecated_only": False,
                "explicit_direct_route_verified": True,
                "evidence_level": "verified_direct",
            },
        }
    )
    env["app"].state.gateway_driver = drv
    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._clock = _clock
    mgr._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=cf_transport, clock=_clock)
    cfg = env["app"].state.store.remote_access.load_draft()

    # Debounce round 1 at T=0
    mgr.sync_once(cfg)

    # Round 2 at T+70s: IPv4 POST takes 90s and returns 429 + Retry-After: 120 -> post-response time is T+160s!
    current_time[0] = datetime(2026, 12, 14, 20, 1, 10, tzinfo=timezone.utc)
    cf.force_429_remaining = 1
    cf.force_429_retry_after = "120"
    slow_advance_sec[0] = 90
    r_429 = mgr.sync_once(cfg)

    expected_retry_until = (datetime(2026, 12, 14, 20, 1, 10, tzinfo=timezone.utc) + timedelta(seconds=90 + 120)).isoformat()
    ddns_st = r_429["ddns_status"]
    assert ddns_st["provider_next_retry_at"] == expected_retry_until
    # BOTH IPv4 and IPv6 entered shared backoff, and ZERO AAAA POSTs were attempted after IPv4 429!
    assert ddns_st["families"]["ipv4"]["status"] == "backoff"
    assert ddns_st["families"]["ipv4"]["next_retry_at"] == expected_retry_until
    assert ddns_st["families"]["ipv6"]["status"] == "backoff"
    assert ddns_st["families"]["ipv6"]["next_retry_at"] == expected_retry_until
    post_reqs = [r for r in cf.requests if r["method"] == "POST"]
    assert len(post_reqs) == 1, f"Expected IPv6 write to be aborted after IPv4 429, saw POSTs: {post_reqs}"

    # Calling again BEFORE post-response backoff expiry (T+200s < T+280s) makes ZERO probe/DNS calls!
    probes_before = drv.probe_calls
    current_time[0] = datetime(2026, 12, 14, 20, 3, 20, tzinfo=timezone.utc)
    r_still_wait = mgr.sync_once(cfg)
    assert drv.probe_calls == probes_before
    assert r_still_wait["ddns_status"]["families"]["ipv4"]["status"] == "backoff"
    assert r_still_wait["ddns_status"]["families"]["ipv6"]["status"] == "backoff"

    # After backoff expires (T+300s), slow successful write (+80s) anchors last_updated_at to post-write time!
    current_time[0] = datetime(2026, 12, 14, 20, 5, 0, tzinfo=timezone.utc)
    slow_advance_sec[0] = 80
    r_ok = mgr.sync_once(cfg)
    assert r_ok["ddns_status"]["families"]["ipv4"]["status"] == "synced"
    assert r_ok["ddns_status"]["families"]["ipv6"]["status"] == "synced"
    # IPv4 write completed at 20:05:00 + 80s = 20:06:20; IPv6 write completed at 20:06:20 + 80s = 20:07:40!
    assert r_ok["ddns_status"]["families"]["ipv4"]["last_updated_at"] == "2026-12-14T20:06:20+00:00"
    assert r_ok["ddns_status"]["families"]["ipv6"]["last_updated_at"] == "2026-12-14T20:07:40+00:00"
    assert r_ok["ddns_status"]["provider_next_retry_at"] is None


def test_p1_6_cloudflare_cross_family_proxied_blocks_create_and_preview():
    """P1-6: If an FQDN has a proxied=True A record (and NO AAAA), creating/previewing AAAA MUST stop
    with DNS_RECORD_CONFLICT_PROXIED (and vice versa for proxied AAAA blocking A)."""
    # Case 1: proxied A blocks creating AAAA (even with allow_takeover=True!)
    cf_v4_proxied = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
        records={
            "z1": [
                {"id": "cf-a-prox", "type": "A", "name": "home.example.com", "content": PUBLIC_V4_A, "ttl": 600, "proxied": True},
            ]
        },
    )
    adapter1 = CloudflareDNSAdapter(SYNTH_DNS_SECRET, transport=cf_v4_proxied.transport())
    zone1 = adapter1.verify_and_discover_zone("home.example.com")

    with pytest.raises(DNSProviderError) as exc_aaaa:
        adapter1.upsert_address(zone1, "home.example.com", "AAAA", PUBLIC_V6_A, allow_takeover=True)
    assert exc_aaaa.value.code == "DNS_RECORD_CONFLICT_PROXIED"
    assert cf_v4_proxied.write_count == 0

    preview1 = preview_dns_provider_for_fqdn(adapter1, "home.example.com", families=("ipv4", "ipv6"))
    assert preview1["has_proxied_conflict"] is True
    assert preview1["families_preview"]["ipv4"]["conflict_code"] == "DNS_RECORD_CONFLICT_PROXIED"
    assert preview1["families_preview"]["ipv6"]["conflict_code"] == "DNS_RECORD_CONFLICT_PROXIED"

    # Case 2: proxied AAAA blocks creating A!
    cf_v6_proxied = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
        records={
            "z1": [
                {"id": "cf-aaaa-prox", "type": "AAAA", "name": "home.example.com", "content": PUBLIC_V6_A, "ttl": 600, "proxied": True},
            ]
        },
    )
    adapter2 = CloudflareDNSAdapter(SYNTH_DNS_SECRET, transport=cf_v6_proxied.transport())
    zone2 = adapter2.verify_and_discover_zone("home.example.com")
    with pytest.raises(DNSProviderError) as exc_a:
        adapter2.upsert_address(zone2, "home.example.com", "A", PUBLIC_V4_A, allow_takeover=True)
    assert exc_a.value.code == "DNS_RECORD_CONFLICT_PROXIED"
    assert cf_v6_proxied.write_count == 0


def test_p1_7_cleanup_owned_txt_requires_exact_fqdn_record_id_and_expected_value():
    """P1-7: cleanup_owned_txt MUST require non-empty fqdn, record_id, and expected_value,
    and MUST refuse deleting a TXT record belonging to a different host."""
    cf = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    adapter = CloudflareDNSAdapter(SYNTH_DNS_SECRET, transport=cf.transport())
    zone = adapter.verify_and_discover_zone("home.example.com")

    txt_home = adapter.present_txt(zone, "home.example.com", "home-challenge-token")
    txt_other = adapter.present_txt(zone, "other.example.com", "other-challenge-token")

    # Missing fqdn, record_id, or expected_value -> ALL refused!
    with pytest.raises(DNSProviderError) as e1:
        adapter.cleanup_owned_txt(zone, "", txt_home.record_id, "home-challenge-token")
    assert e1.value.code == "DNS_TXT_CLEANUP_MISMATCH"

    with pytest.raises(DNSProviderError) as e2:
        adapter.cleanup_owned_txt(zone, "home.example.com", "", "home-challenge-token")
    assert e2.value.code == "DNS_TXT_CLEANUP_MISMATCH"

    with pytest.raises(DNSProviderError) as e3:
        adapter.cleanup_owned_txt(zone, "home.example.com", txt_home.record_id, "")
    assert e3.value.code == "DNS_TXT_CLEANUP_MISMATCH"

    with pytest.raises(DNSProviderError) as e4:
        adapter.cleanup_owned_txt(zone, "home.example.com", txt_home.record_id, None)  # type: ignore[arg-type]
    assert e4.value.code == "DNS_TXT_CLEANUP_MISMATCH"

    # Cross-host TXT deletion attempt (passing other.example.com's record_id while cleaning home.example.com) -> REFUSED!
    with pytest.raises(DNSProviderError) as e5:
        adapter.cleanup_owned_txt(zone, "home.example.com", txt_other.record_id, "other-challenge-token")
    assert e5.value.code == "DNS_TXT_CLEANUP_MISMATCH"
    assert cf.delete_count == 0

    # Exact match succeeds and preserves other.example.com's TXT!
    assert adapter.cleanup_owned_txt(zone, "home.example.com", txt_home.record_id, "home-challenge-token") is True
    remaining_ids = {r["id"] for r in cf.records["z1"]}
    assert txt_home.record_id not in remaining_ids and txt_other.record_id in remaining_ids


def test_p1_8_pagination_truncation_fails_closed_all_three_providers():
    """P1-8: All 3 adapters MUST raise DNS_PAGINATION_TRUNCATED when max_pages is hit with unread pages."""
    # 1. Cloudflare pagination truncation on zones & records
    def _cf_trunc_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/zones"):
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "result": [{"id": "z1", "name": "example.com", "status": "active"}],
                    "result_info": {"page": int(req.url.params.get("page", "1")), "total_pages": 5},
                },
            )
        return httpx.Response(
            200,
            json={
                "success": True,
                "result": [{"id": "r1", "type": "TXT", "name": "home.example.com", "content": "x", "ttl": 600}],
                "result_info": {"page": int(req.url.params.get("page", "1")), "total_pages": 4},
            },
        )

    cf_adapter = CloudflareDNSAdapter(SYNTH_DNS_SECRET, transport=httpx.MockTransport(_cf_trunc_handler), max_pages=2)
    with pytest.raises(DNSProviderError) as exc_cf_z:
        cf_adapter.verify_and_discover_zone("home.example.com")
    assert exc_cf_z.value.code == "DNS_PAGINATION_TRUNCATED"

    from app.dns_providers import DNSZone

    z_cf = DNSZone(provider="cloudflare", zone_id="z1", zone_name="example.com", rr_name="home", fqdn="home.example.com")
    with pytest.raises(DNSProviderError) as exc_cf_r:
        cf_adapter.upsert_address(z_cf, "home.example.com", "A", PUBLIC_V4_A)
    assert exc_cf_r.value.code == "DNS_PAGINATION_TRUNCATED"

    # 2. AliDNS pagination truncation
    def _ali_trunc_handler(req: httpx.Request) -> httpx.Response:
        parsed = dict(urllib.parse.parse_qsl(req.content.decode("utf-8")))
        if parsed["Action"] == "DescribeDomains":
            return httpx.Response(
                200,
                json={"TotalCount": 500, "Domains": {"Domain": [{"DomainId": "d1", "DomainName": "example.com"}]}},
            )
        return httpx.Response(
            200,
            json={
                "TotalCount": 500,
                "DomainRecords": {
                    "Record": [{"RecordId": "1", "RR": "home", "Type": "TXT", "Value": "x", "TTL": 600, "Line": "default"}]
                },
            },
        )

    ali_adapter = AliDNSAdapter("LTAI5tSynthTrunc", "SynthSecretTrunc", transport=httpx.MockTransport(_ali_trunc_handler), max_pages=2)
    with pytest.raises(DNSProviderError) as exc_ali_z:
        ali_adapter.verify_and_discover_zone("home.example.com")
    assert exc_ali_z.value.code == "DNS_PAGINATION_TRUNCATED"

    z_ali = DNSZone(provider="alidns", zone_id="d1", zone_name="example.com", rr_name="home", fqdn="home.example.com")
    with pytest.raises(DNSProviderError) as exc_ali_r:
        ali_adapter.list_records(z_ali, "home.example.com")
    assert exc_ali_r.value.code == "DNS_PAGINATION_TRUNCATED"

    # 3. TencentCloud DNSPod pagination truncation
    def _tc_trunc_handler(req: httpx.Request) -> httpx.Response:
        action = req.headers.get("X-TC-Action")
        if action == "DescribeDomainList":
            return httpx.Response(
                200,
                json={
                    "Response": {
                        "DomainList": [{"DomainId": 1, "Name": "example.com", "Status": "ENABLE"}],
                        "DomainCountInfo": {"AllTotal": 500},
                    }
                },
            )
        return httpx.Response(
            200,
            json={
                "Response": {
                    "RecordList": [{"RecordId": 10, "Name": "home", "Type": "TXT", "Value": "x", "TTL": 600, "Line": "默认"}],
                    "RecordCountInfo": {"TotalCount": 500},
                }
            },
        )

    tc_adapter = TencentCloudDNSAdapter("AKIDSynthTrunc", "SynthSecretTrunc", transport=httpx.MockTransport(_tc_trunc_handler), max_pages=2)
    with pytest.raises(DNSProviderError) as exc_tc_z:
        tc_adapter.verify_and_discover_zone("home.example.com")
    assert exc_tc_z.value.code == "DNS_PAGINATION_TRUNCATED"

    z_tc = DNSZone(provider="tencentcloud", zone_id="1", zone_name="example.com", rr_name="home", fqdn="home.example.com")
    with pytest.raises(DNSProviderError) as exc_tc_r:
        tc_adapter.list_records(z_tc, "home.example.com")
    assert exc_tc_r.value.code == "DNS_PAGINATION_TRUNCATED"


def test_p1_9_default_ttl_600_and_free_tier_ttl_floor():
    """P1-9: Default ddns_ttl & present_txt TTL is 600s; AliDNS & TencentCloud enforce >=600s by default
    with explicit paid-plan allow_low_ttl override."""
    assert RemoteAccessConfigV1().ddns_ttl == 600
    assert RemoteAccessDraftUpdateRequest().ddns_ttl == 600

    # AliDNS default TTL=600 works out of the box; ttl=300 rejected unless allow_low_ttl=True
    ak_id, ak_sec = "LTAI5tSynthTTL", "SynthAliTTLSecret_999"
    ali_be = _AliDNSMockBackend(ak_id, ak_sec, domains=[{"DomainId": "d1", "DomainName": "example.net"}])
    ali_default = AliDNSAdapter(ak_id, ak_sec, transport=ali_be.transport())
    z_ali = ali_default.verify_and_discover_zone("home.example.net")

    rec_a = ali_default.upsert_address(z_ali, "home.example.net", "A", PUBLIC_V4_A)
    assert rec_a.record.ttl == 600
    rec_txt = ali_default.present_txt(z_ali, "home.example.net", "tok-600")
    assert rec_txt.ttl == 600

    with pytest.raises(DNSProviderError) as exc_ali_low:
        ali_default.upsert_address(z_ali, "home.example.net", "A", PUBLIC_V4_B, owned_record_id=rec_a.record.record_id, ttl=300)
    assert exc_ali_low.value.code == "DNS_TTL_TOO_LOW"

    ali_paid = AliDNSAdapter(ak_id, ak_sec, transport=ali_be.transport(), allow_low_ttl=True)
    rec_paid = ali_paid.upsert_address(z_ali, "home.example.net", "A", PUBLIC_V4_B, owned_record_id=rec_a.record.record_id, ttl=120)
    assert rec_paid.record.ttl == 120

    # TencentCloud default TTL=600 works out of the box; ttl=300 rejected unless allow_low_ttl=True
    tc_id, tc_key = "AKIDSynthTTL", "SynthTencentTTLKey_999"
    tc_be = _TencentCloudMockBackend(tc_id, tc_key, domains=[{"DomainId": 9, "Name": "example.org", "Status": "ENABLE"}])
    tc_default = TencentCloudDNSAdapter(tc_id, tc_key, transport=tc_be.transport())
    z_tc = tc_default.verify_and_discover_zone("home.example.org")

    tc_txt = tc_default.present_txt(z_tc, "home.example.org", "tc-tok-600")
    assert tc_txt.ttl == 600
    with pytest.raises(DNSProviderError) as exc_tc_low:
        tc_default.present_txt(z_tc, "home.example.org", "tc-tok-120", ttl=120)
    assert exc_tc_low.value.code == "DNS_TTL_TOO_LOW"

    tc_paid = TencentCloudDNSAdapter(tc_id, tc_key, transport=tc_be.transport(), allow_low_ttl=True)
    tc_txt_low = tc_paid.present_txt(z_tc, "home.example.org", "tc-tok-120", ttl=120)
    assert tc_txt_low.ttl == 120


def test_p1_11_sync_locks_and_gateway_uds_never_block_event_loop(tmp_path: Path):
    """P1-11: Holding ra_store.lock or running a slow gateway UDS probe MUST NEVER stall the FastAPI
    asyncio event loop (concurrent /health stays <150ms while /managed/verify-provider, /managed/ddns/sync,
    and /api/remote-access?probe_gateway=true execute off-loop)."""
    env = _build_phase2a_env(tmp_path / "p1_11_event_loop")
    _setup_managed_draft_and_creds(env, fqdn="home.example.com", families=["ipv4"])
    app = env["app"]
    headers = env["headers"]
    ra_store = app.state.store.remote_access

    cf = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z1", "name": "example.com", "status": "active"}])
    app.state.ddns_manager._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=cf.transport())

    # 1. Verify build_sanitized_state(probe_gateway=True) does NOT hold ra_store.lock during gateway UDS call!
    lock_free_during_uds = {"ok": False}

    class _SlowUDSDriver(_MockWANProbeDriver):
        def get_remote_access_status(self) -> dict[str, Any]:
            # Try acquiring ra_store.lock from another thread while UDS probe is running
            acquired = [False]

            def _try_lock():
                if ra_store.lock.acquire(blocking=False):
                    acquired[0] = True
                    ra_store.lock.release()

            t = threading.Thread(target=_try_lock)
            t.start()
            t.join(timeout=1.0)
            lock_free_during_uds["ok"] = acquired[0]
            time.sleep(0.25)
            return super().get_remote_access_status()

        def probe_wan(self) -> dict[str, Any]:
            time.sleep(0.25)
            return super().probe_wan()

    app.state.gateway_driver = _SlowUDSDriver()

    # 1. Verify build_sanitized_state(probe_gateway=True) does NOT hold ra_store.lock during gateway UDS call!
    r_uncontended = env["client"].get("/api/remote-access?probe_gateway=true", headers=headers)
    assert r_uncontended.status_code == 200
    assert lock_free_during_uds["ok"] is True, "build_sanitized_state MUST NOT hold ra_store.lock during gateway UDS call!"

    # 2. Run concurrent async requests on a single event loop while ra_store.lock is contended for 0.3s
    async def _exercise_event_loop() -> tuple[float, int, int, int]:
        lock_acquired = threading.Event()

        def _hold_store_lock() -> None:
            with ra_store.lock:
                lock_acquired.set()
                time.sleep(0.30)

        holder = threading.Thread(target=_hold_store_lock)
        holder.start()
        assert lock_acquired.wait(timeout=1.0)

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            t_verify = asyncio.create_task(
                ac.post("/api/remote-access/managed/verify-provider", headers=headers, json={})
            )
            t_sync = asyncio.create_task(
                ac.post("/api/remote-access/managed/ddns/sync", headers=headers, json={})
            )
            t_state = asyncio.create_task(
                ac.get("/api/remote-access?probe_gateway=true", headers=headers)
            )
            await asyncio.sleep(0.03)  # let tasks enter their offloaded threads

            t_start = time.monotonic()
            r_health = await ac.get("/health")
            health_elapsed = time.monotonic() - t_start
            assert r_health.status_code == 200

            r_vp, r_sy, r_st = await asyncio.gather(t_verify, t_sync, t_state)
        holder.join(timeout=2.0)
        return health_elapsed, r_vp.status_code, r_sy.status_code, r_st.status_code

    health_elapsed, vp_code, sy_code, st_code = asyncio.run(_exercise_event_loop())
    assert vp_code == 200 and sy_code == 200 and st_code == 200
    assert health_elapsed < 0.15, f"/health stalled for {health_elapsed:.3f}s — asyncio event loop was blocked!"


# ---------------- Astra R2 Final 6 Python P1 Regression Tests ----------------


def test_r2_1_pre_write_guard_after_list_records_and_lifespan_waits_past_poll(tmp_path: Path, caplog):
    """R2-1: upsert_address invokes pre_write_guard AFTER list_records & immediately BEFORE HTTP create/update,
    and main.py lifespan loops wait_idle until slow in-flight DDNS sync threads genuinely exit."""
    env = _build_phase2a_env(tmp_path / "r2_1_guard")
    _setup_managed_draft_and_creds(env, fqdn="home.example.com", families=["ipv4"])
    app = env["app"]
    ra_store = app.state.store.remote_access
    mgr: DDNSManager = app.state.ddns_manager
    drv = _MockWANProbeDriver()
    app.state.gateway_driver = drv
    t0 = datetime(2026, 12, 14, 21, 0, 0, tzinfo=timezone.utc)

    # 1. Create path: mutate credentials DURING list_records -> pre_write_guard aborts BEFORE HTTP POST!
    cf = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z1", "name": "example.com", "status": "active"}])
    orig_handle = cf._handle
    mutate_on_list = [False]

    def _racy_list_handle(req: httpx.Request) -> httpx.Response:
        resp = orig_handle(req)
        if (
            mutate_on_list[0]
            and req.method == "GET"
            and "/dns_records" in req.url.path
            and req.url.params.get("name") == "home.example.com"
        ):
            mutate_on_list[0] = False
            # Rotate credentials AFTER final upsert list_records (NOT NS discovery) and BEFORE HTTP POST!
            ra_store.save_dns_credentials("cloudflare", {"api_token": SYNTH_DNS_SECRET + "_ROTATED_DURING_LIST"})
        return resp

    mgr._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=httpx.MockTransport(_racy_list_handle))
    cfg = ra_store.load_draft()
    mgr.sync_once(cfg, now=t0)  # debounce hit 1
    mutate_on_list[0] = True
    r_create_abort = mgr.sync_once(cfg, now=t0 + timedelta(seconds=65))
    assert mutate_on_list[0] is False, "Hook must have matched final list_records(name=home.example.com)!"
    assert r_create_abort["ok"] is False
    assert r_create_abort["error_code"] == "DDNS_CREDENTIALS_CHANGED"
    assert cf.write_count == 0, "HTTP POST must NEVER fire when credentials changed during list_records!"

    # 2. Update path: complete initial create cleanly, then trigger emergency_disable DURING list_records on IP change!
    cf2 = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET + "_ROTATED_DURING_LIST",
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    orig_handle2 = cf2._handle
    emergency_on_list = [False]

    def _racy_update_handle(req: httpx.Request) -> httpx.Response:
        resp = orig_handle2(req)
        if (
            emergency_on_list[0]
            and req.method == "GET"
            and "/dns_records" in req.url.path
            and req.url.params.get("name") == "home.example.com"
        ):
            emergency_on_list[0] = False
            ra_store.emergency_disable()
        return resp

    mgr._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=httpx.MockTransport(_racy_update_handle))
    mgr.sync_once(cfg, now=t0 + timedelta(seconds=100))  # debounce hit 1 (post-abort)
    r_created = mgr.sync_once(cfg, now=t0 + timedelta(seconds=165))
    assert r_created["ddns_status"]["families"]["ipv4"]["status"] == "synced"
    assert cf2.write_count == 1

    # Change IP -> debounce -> on round 2, emergency_disable fires during final list_records -> HTTP PATCH aborted!
    drv.probe_response["ipv4"]["candidate_ip"] = PUBLIC_V4_B
    mgr.sync_once(cfg, now=t0 + timedelta(seconds=500))  # hit 1
    emergency_on_list[0] = True
    r_upd_abort = mgr.sync_once(cfg, now=t0 + timedelta(seconds=570))
    assert emergency_on_list[0] is False, "Hook must have matched final list_records(name=home.example.com)!"
    assert r_upd_abort["ok"] is False
    assert r_upd_abort["error_code"] == "RA_EMERGENCY_DISABLED_LOCKED"
    assert cf2.write_count == 1, "HTTP PATCH must NEVER fire when emergency_disable fired during list_records!"

    # 3. Lifespan shutdown loops wait_idle past poll interval until slow in-flight thread genuinely exits!
    env2 = _build_phase2a_env(tmp_path / "r2_1_lifespan_loop")
    app2 = env2["app"]
    mgr2: DDNSManager = app2.state.ddns_manager
    mgr2.shutdown_wait_poll_sec = 0.05  # fast poll so test exercises multiple wait_idle timeout loops
    _setup_managed_draft_and_creds(env2, fqdn="home.example.com", families=["ipv4"])
    cfg2 = app2.state.store.remote_access.load_draft()

    entered_probe = threading.Event()
    thread_exited = threading.Event()
    cf3 = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z1", "name": "example.com", "status": "active"}])

    class _SlowProbeDriver(_MockWANProbeDriver):
        def probe_wan(self) -> dict[str, Any]:
            entered_probe.set()
            # Hold thread alive for >3x poll_sec (0.22s > 0.05s) so wait_idle returns False multiple times!
            time.sleep(0.22)
            return super().probe_wan()

    app2.state.gateway_driver = _SlowProbeDriver()
    mgr2._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=cf3.transport())
    # Prime debounce hit 1 before entering lifespan
    mgr2.sync_once(cfg2, now=t0)
    entered_probe.clear()

    def _run_slow_sync() -> None:
        try:
            mgr2.sync_once(cfg2, now=t0 + timedelta(seconds=70))
        finally:
            thread_exited.set()

    with caplog.at_level(logging.WARNING, logger="policy-panel"):
        with TestClient(app2):
            worker = threading.Thread(target=_run_slow_sync)
            worker.start()
            assert entered_probe.wait(timeout=2.0)
            # Exiting TestClient runs lifespan teardown while worker is still sleeping in probe_wan!
        # By the time TestClient.__exit__ finishes, worker MUST already have exited (wait_idle loop waited!)
        assert thread_exited.is_set(), "lifespan teardown returned BEFORE in-flight DDNS sync thread finished!"
        worker.join(timeout=2.0)

    assert mgr2.is_shutting_down() is True
    assert cf3.write_count == 0
    assert any("Shutdown waiting for in-flight DDNS sync thread" in rec.getMessage() for rec in caplog.records)


def test_r2_2_target_change_resets_family_state_and_cross_provider_backoff_without_owned_id(tmp_path: Path):
    """R2-2: Changing target fqdn, provider, or zone_id resets pending_candidate_ip, consecutive_hits,
    first_seen_at, owned_record_id, and family next_retry_at EVEN WHEN owned_record_id is empty,
    and provider_next_retry_at is retained ONLY for the exact same provider."""
    env = _build_phase2a_env(tmp_path / "r2_2_target_reset")
    _setup_managed_draft_and_creds(env, fqdn="old.example.com", families=["ipv4"])
    app = env["app"]
    ra_store = app.state.store.remote_access
    mgr: DDNSManager = app.state.ddns_manager
    drv = _MockWANProbeDriver()
    app.state.gateway_driver = drv

    cf = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z1", "name": "example.com", "status": "active"}])
    mgr._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=cf.transport())
    t0 = datetime(2026, 12, 14, 21, 15, 0, tzinfo=timezone.utc)

    # Case A: FQDN switch while owned_record_id == "" (only debounce hit 1 completed on old.example.com!)
    cfg_old = ra_store.load_draft()
    r1 = mgr.sync_once(cfg_old, now=t0)
    assert r1["ddns_status"]["families"]["ipv4"]["owned_record_id"] == ""
    assert r1["ddns_status"]["families"]["ipv4"]["consecutive_hits"] == 1
    assert cf.write_count == 0

    # Switch fqdn to new.example.com after 70s -> MUST NOT write on round 1 using old.example.com's stale candidate!
    cfg_new = cfg_old.model_copy(update={"fqdn": "new.example.com"})
    ra_store.save_draft(cfg_new, expected_revision=cfg_old.revision)
    cfg_new = ra_store.load_draft()
    r_switch_fqdn = mgr.sync_once(cfg_new, now=t0 + timedelta(seconds=70))
    v4_sw = r_switch_fqdn["ddns_status"]["families"]["ipv4"]
    assert v4_sw["status"] == "idle"
    assert v4_sw["consecutive_hits"] == 1
    assert v4_sw["first_seen_at"] == (t0 + timedelta(seconds=70)).isoformat()
    assert cf.write_count == 0, "Switching FQDN MUST reset debounce and never write on round 1!"

    # Case B: Cloudflare hits 429 with Retry-After=86400 (24h!) while owned_record_id == ""
    cf.force_429_remaining = 1
    cf.force_429_retry_after = "86400"
    r_429 = mgr.sync_once(cfg_new, now=t0 + timedelta(seconds=140))
    assert r_429["ddns_status"]["families"]["ipv4"]["status"] == "backoff"
    assert r_429["ddns_status"]["families"]["ipv4"]["owned_record_id"] == ""
    assert r_429["ddns_status"]["provider_next_retry_at"] is not None
    assert r_429["ddns_status"]["families"]["ipv4"]["next_retry_at"] is not None

    # Same provider 10s later -> still in backoff!
    r_same_prov = mgr.sync_once(cfg_new, now=t0 + timedelta(seconds=150))
    assert r_same_prov["ddns_status"]["families"]["ipv4"]["status"] == "backoff"

    # Switch provider to AliDNS 20s later (well inside Cloudflare's 24h backoff!) -> MUST clear both backoffs!
    ak_id, ak_sec = "LTAI5tSynthR22", "SynthAliR22Secret_1234"
    ra_store.save_dns_credentials("alidns", {"access_key_id": ak_id, "access_key_secret": ak_sec})
    ali = _AliDNSMockBackend(
        access_key_id=ak_id,
        access_key_secret=ak_sec,
        domains=[{"DomainId": "ali-r2-z1", "DomainName": "example.com"}],
    )
    mgr._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=ali.transport())
    cfg_ali = cfg_new.model_copy(update={"ddns_ttl": 600})
    ra_store.save_draft(cfg_ali, expected_revision=cfg_new.revision)
    cfg_ali = ra_store.load_draft()

    r_ali_1 = mgr.sync_once(cfg_ali, now=t0 + timedelta(seconds=160))
    assert r_ali_1["ddns_status"]["provider_next_retry_at"] is None
    assert r_ali_1["ddns_status"]["families"]["ipv4"]["next_retry_at"] is None
    assert r_ali_1["ddns_status"]["families"]["ipv4"]["status"] == "idle"
    assert r_ali_1["ddns_status"]["families"]["ipv4"]["consecutive_hits"] == 1
    assert ali.write_count == 0

    r_ali_2 = mgr.sync_once(cfg_ali, now=t0 + timedelta(seconds=230))
    assert r_ali_2["ddns_status"]["families"]["ipv4"]["status"] == "synced"
    assert ali.write_count == 1


def test_r2_3_cooldown_applies_to_allow_takeover_and_skip_debounce(tmp_path: Path):
    """R2-3: 300s write cooldown MUST apply equally to manual allow_takeover / skip-debounce flows,
    preventing two writes within 10s after an external remote DNS edit."""
    env = _build_phase2a_env(tmp_path / "r2_3_cooldown_takeover")
    _setup_managed_draft_and_creds(env, fqdn="home.example.com", families=["ipv4"])
    cf = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z1", "name": "example.com", "status": "active"}])
    drv = _MockWANProbeDriver()
    env["app"].state.gateway_driver = drv
    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=cf.transport())
    cfg = env["app"].state.store.remote_access.load_draft()
    t0 = datetime(2026, 12, 14, 21, 30, 0, tzinfo=timezone.utc)

    # Initial sync writes at t0+65s
    mgr.sync_once(cfg, now=t0)
    r_sync = mgr.sync_once(cfg, now=t0 + timedelta(seconds=65))
    assert r_sync["ddns_status"]["families"]["ipv4"]["status"] == "synced"
    assert cf.write_count == 1

    # 10s later (t0+75s < 300s cooldown), remote record is modified externally to 8.8.8.8;
    # manual sync with allow_takeover=True MUST be blocked by 300s cooldown (NO 2nd write within 10s!)
    cf.records["z1"][0]["content"] = "8.8.8.8"
    mgr._clock = lambda: t0 + timedelta(seconds=75)
    r_blocked = env["client"].post(
        "/api/remote-access/managed/ddns/sync",
        headers=env["headers"],
        json={"allow_takeover": True},
    )
    assert r_blocked.status_code == 200
    v4_blk = r_blocked.json()["ddns_status"]["families"]["ipv4"]
    assert v4_blk["status"] == "paused_conflict"
    assert v4_blk["last_error_code"] == "DDNS_COOLDOWN_ACTIVE"
    assert cf.write_count == 1, "allow_takeover MUST obey 300s write cooldown!"
    assert cf.records["z1"][0]["content"] == "8.8.8.8"

    # After 300s cooldown expires (t0+370s), manual sync with allow_takeover=True succeeds!
    mgr._clock = lambda: t0 + timedelta(seconds=370)
    r_ok = env["client"].post(
        "/api/remote-access/managed/ddns/sync",
        headers=env["headers"],
        json={"allow_takeover": True},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["ddns_status"]["families"]["ipv4"]["status"] == "synced"
    assert cf.write_count == 2
    assert cf.records["z1"][0]["content"] == PUBLIC_V4_A


def test_r2_4_subscription_cache_strict_outbounds_schema_and_prewrite_proxy_ip_recheck(tmp_path: Path):
    """R2-4: Malformed subscription cache `outbounds` (string / non-list / non-dict items) fails closed with
    DDNS_PROXY_LIST_UNAVAILABLE, AND a proxy node enabled mid-flight (during list_records) is caught by
    pre_write_guard right before HTTP write."""
    env = _build_phase2a_env(tmp_path / "r2_4_proxy_schema")
    _setup_managed_draft_and_creds(env, fqdn="home.example.com", families=["ipv4"])
    app = env["app"]
    store = app.state.store
    mgr: DDNSManager = app.state.ddns_manager
    drv = _MockWANProbeDriver()
    app.state.gateway_driver = drv
    cf = _CloudflareMockBackend(expected_token=SYNTH_DNS_SECRET, zones=[{"id": "z1", "name": "example.com", "status": "active"}])
    mgr._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=cf.transport())
    cfg = store.remote_access.load_draft()
    t0 = datetime(2026, 12, 14, 21, 45, 0, tzinfo=timezone.utc)

    # 1. Subscription cache with string `outbounds` -> MUST raise ProxyNodeListUnavailableError (NOT silently empty!)
    (env["secrets_dir"] / "subscriptions.json").write_text(
        json.dumps({"subscriptions": [{"id": "sub_str", "name": "BadSchema", "enabled": True}]}),
        encoding="utf-8",
    )
    cache_dir = env["secrets_dir"] / "subscriptions_cache"
    cache_dir.mkdir(exist_ok=True)
    cache_file = cache_dir / "sub_str.json"

    for bad_payload in (
        {"outbounds": "not-a-list"},
        {"outbounds": ["not-a-dict"]},
        {"wrong_key": []},
        ["not-a-dict"],
    ):
        cache_file.write_text(json.dumps(bad_payload), encoding="utf-8")
        with pytest.raises(ProxyNodeListUnavailableError):
            collect_known_proxy_node_ips(store)

    r_bad = mgr.sync_once(cfg, now=t0)
    assert r_bad["ok"] is False
    assert r_bad["error_code"] == "DDNS_PROXY_LIST_UNAVAILABLE"
    assert cf.write_count == 0

    # Clean up bad subscription cache
    (env["secrets_dir"] / "subscriptions.json").unlink()
    cache_file.unlink()

    # 2. Mid-flight race: candidate PUBLIC_V4_A is NOT a proxy IP at probe time, but an enabled proxy node
    #    with server=PUBLIC_V4_A is added DURING list_records -> pre_write_guard catches it before HTTP POST!
    orig_handle = cf._handle
    inject_proxy_on_list = [False]

    def _midflight_proxy_handle(req: httpx.Request) -> httpx.Response:
        resp = orig_handle(req)
        if (
            inject_proxy_on_list[0]
            and req.method == "GET"
            and "/dns_records" in req.url.path
            and req.url.params.get("name") == "home.example.com"
        ):
            inject_proxy_on_list[0] = False
            nodes = store.load_nodes()
            nodes.append(
                {
                    "id": "midflight-proxy",
                    "enabled": True,
                    "note": "enabled mid-flight",
                    "outbound": {
                        "tag": "MidFlight-Proxy",
                        "type": "trojan",
                        "server": PUBLIC_V4_A,
                        "server_port": 443,
                        "password": "synth-midflight-pass",
                    },
                }
            )
            store.save_nodes(nodes)
        return resp

    mgr._adapter_factory = lambda p, c: create_dns_provider_adapter(p, c, transport=httpx.MockTransport(_midflight_proxy_handle))
    mgr.sync_once(cfg, now=t0 + timedelta(seconds=10))  # debounce hit 1
    inject_proxy_on_list[0] = True
    r_mid = mgr.sync_once(cfg, now=t0 + timedelta(seconds=80))
    assert inject_proxy_on_list[0] is False, "Hook must have matched final list_records(name=home.example.com)!"
    v4_mid = r_mid["ddns_status"]["families"]["ipv4"]
    assert r_mid["ok"] is False
    assert v4_mid["status"] == "paused_unverified_wan"
    assert v4_mid["last_error_code"] == "DDNS_PROXY_IP_DETECTED"
    assert v4_mid["consecutive_hits"] == 0
    assert cf.write_count == 0, "pre_write_guard MUST block DNS write when matching proxy node was enabled mid-flight!"


def test_r2_5_cleanup_owned_txt_rejects_mismatched_remote_record_id():
    """R2-5: cleanup_owned_txt MUST verify returned remote record_id == requested record_id before deleting."""
    delete_called = [0]

    def _mismatched_id_handler(req: httpx.Request) -> httpx.Response:
        if req.method == "GET" and req.url.path.endswith("/dns_records/cf-txt-100"):
            # Provider returns a record with matching name/type/value, EXCEPT a DIFFERENT record id!
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "result": {
                        "id": "cf-txt-999-different",
                        "type": "TXT",
                        "name": "_acme-challenge.home.example.com",
                        "content": "expected-challenge-val",
                        "ttl": 600,
                    },
                },
            )
        if req.method == "DELETE":
            delete_called[0] += 1
            return httpx.Response(200, json={"success": True, "result": {"id": "cf-txt-100"}})
        raise AssertionError(f"Unexpected request: {req.method} {req.url}")

    from app.dns_providers import DNSZone

    adapter = CloudflareDNSAdapter(SYNTH_DNS_SECRET, transport=httpx.MockTransport(_mismatched_id_handler))
    zone = DNSZone(provider="cloudflare", zone_id="z1", zone_name="example.com", rr_name="home", fqdn="home.example.com")

    with pytest.raises(DNSProviderError) as exc:
        adapter.cleanup_owned_txt(zone, "home.example.com", "cf-txt-100", "expected-challenge-val")
    assert exc.value.code == "DNS_TXT_CLEANUP_MISMATCH"
    assert delete_called[0] == 0, "DELETE must NEVER be called when remote returned record_id differs!"


def test_r2_6_dnspod_pagination_nodata_before_expected_total_raises_truncated():
    """R2-6: DNSPod pagination preserves TotalCount from page 1; if page 2 returns NoDataOfRecord
    while fetched_raw < expected_total, MUST raise DNS_PAGINATION_TRUNCATED (never proceed to create)."""
    writes_attempted = [0]

    def _dnspod_short_page2_handler(req: httpx.Request) -> httpx.Response:
        action = req.headers.get("X-TC-Action")
        body = json.loads(req.content.decode("utf-8"))
        if action == "DescribeRecordList":
            offset = int(body.get("Offset", 0))
            if offset == 0:
                # Page 1 declares TotalCount=101 and returns 100 TXT records
                recs = [
                    {
                        "RecordId": 1000 + i,
                        "Name": "home" if body.get("Subdomain") else f"sub{i}",
                        "Type": body.get("RecordType") or "TXT",
                        "Value": f"val-{i}",
                        "TTL": 600,
                        "Line": "默认",
                    }
                    for i in range(100)
                ]
                return httpx.Response(
                    200,
                    json={
                        "Response": {
                            "RecordList": recs,
                            "RecordCountInfo": {"TotalCount": 101},
                        }
                    },
                )
            # Page 2 returns ResourceNotFound.NoDataOfRecord even though only 100/101 records were returned!
            return httpx.Response(
                200,
                json={
                    "Response": {
                        "Error": {
                            "Code": "ResourceNotFound.NoDataOfRecord",
                            "Message": "No data of record",
                        }
                    }
                },
            )
        if action in {"CreateRecord", "ModifyRecord"}:
            writes_attempted[0] += 1
            return httpx.Response(200, json={"Response": {"RecordId": 9999}})
        raise AssertionError(f"Unexpected action: {action}")

    from app.dns_providers import DNSZone

    adapter = TencentCloudDNSAdapter(
        "AKIDSynthR26",
        "SynthSecretR26",
        transport=httpx.MockTransport(_dnspod_short_page2_handler),
    )
    zone = DNSZone(provider="tencentcloud", zone_id="1", zone_name="example.com", rr_name="home", fqdn="home.example.com")

    with pytest.raises(DNSProviderError) as exc_list:
        adapter.list_records(zone, "home.example.com")
    assert exc_list.value.code == "DNS_PAGINATION_TRUNCATED"

    with pytest.raises(DNSProviderError) as exc_ns:
        adapter._list_zone_ns_records(zone)
    assert exc_ns.value.code == "DNS_PAGINATION_TRUNCATED"

    with pytest.raises(DNSProviderError) as exc_upsert:
        adapter.upsert_address(zone, "home.example.com", "A", PUBLIC_V4_A)
    assert exc_upsert.value.code == "DNS_PAGINATION_TRUNCATED"
    assert writes_attempted[0] == 0, "upsert_address MUST NOT create a record when DNSPod page 2 truncated!"


@pytest.mark.parametrize(
    ("mutation", "expected_code"),
    [
        ("emergency_disable", "RA_EMERGENCY_DISABLED_LOCKED"),
        ("delete_creds", "DNS_CREDENTIALS_MISSING"),
        ("rotate_creds", "DDNS_CREDENTIALS_CHANGED"),
        ("disable_active", "DDNS_CONFIG_CHANGED"),
    ],
)
def test_r3_pre_write_guard_final_lock_check_after_get_enabled_outbounds(
    tmp_path: Path,
    mutation: str,
    expected_code: str,
):
    """R3-1: Dual-thread regression proving that while thread 1 is blocked inside the final
    pre_write_guard's get_enabled_outbounds() (AFTER final list_records(name=fqdn) completed),
    if thread 2 completes emergency_disable, credential deletion, credential rotation, or active config disable,
    the final ra_store.lock check catches it and issues ZERO DNS create/update HTTP calls."""
    env = _build_phase2a_env(tmp_path / f"r3_1_{mutation}")
    _setup_managed_draft_and_creds(env, fqdn="home.example.com", families=["ipv4"])
    app = env["app"]
    store = app.state.store
    ra_store = store.remote_access
    mgr: DDNSManager = app.state.ddns_manager
    drv = _MockWANProbeDriver()
    app.state.gateway_driver = drv

    # Persist valid active enabled Mode B config so live active checks are exercised end-to-end
    active_cfg = RemoteAccessConfigV1(
        enabled=True,
        mode="managed",
        fqdn="home.example.com",
        families=["ipv4"],
        ddns_enabled=True,
        ddns_ttl=600,
        endpoints=[
            RemoteAccessEndpoint(
                id="main",
                protocol="trojan",
                bind_address="192.168.10.2",
                listen_port=24443,
                family="ipv4",
                lan_cidrs=["192.168.10.0/24"],
            )
        ],
        grants=[
            RemoteAccessGrant(
                id="grant-1",
                device_id="mbp",
                targets=["clash"],
                endpoint_id="main",
                opaque_user_id="ra-u-1",
                credential_ref="cred-1",
            )
        ],
    )
    ra_store.activate_generation(active_cfg, generation="gen-20261214220000-r3test01", active_sha256="0" * 64)
    assert ra_store.load_active().enabled is True

    cf = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    orig_handle = cf._handle
    final_list_seen = [False]

    def _track_final_list_handle(req: httpx.Request) -> httpx.Response:
        resp = orig_handle(req)
        if (
            req.method == "GET"
            and "/dns_records" in req.url.path
            and req.url.params.get("name") == "home.example.com"
        ):
            final_list_seen[0] = True
        return resp

    mgr._adapter_factory = lambda p, c: create_dns_provider_adapter(
        p, c, transport=httpx.MockTransport(_track_final_list_handle)
    )

    t0 = datetime(2026, 12, 14, 22, 0, 0, tzinfo=timezone.utc)
    # Debounce round 1 cleanly
    mgr.sync_once(active_cfg, now=t0, config_source="active")
    assert final_list_seen[0] is False

    # Wrap store.get_enabled_outbounds so ONLY the post-list_records final pre_write_guard call blocks
    # while a second thread executes emergency_disable / delete_dns_credentials / save_dns_credentials / active disable!
    orig_get_enabled = store.get_enabled_outbounds
    in_final_outbounds = threading.Event()
    release_outbounds = threading.Event()
    blocked_once = [False]

    def _blocking_get_enabled_outbounds():
        if final_list_seen[0] and not blocked_once[0]:
            blocked_once[0] = True
            in_final_outbounds.set()
            assert release_outbounds.wait(timeout=5.0), "Mutator thread did not release final outbounds barrier!"
        return orig_get_enabled()

    store.get_enabled_outbounds = _blocking_get_enabled_outbounds  # type: ignore[method-assign]

    sync_result: dict[str, Any] = {}
    sync_exc: list[BaseException] = []

    def _ddns_worker() -> None:
        try:
            sync_result.update(
                mgr.sync_once(active_cfg, now=t0 + timedelta(seconds=65), config_source="active")
            )
        except BaseException as exc:
            sync_exc.append(exc)

    def _mutator_worker() -> None:
        assert in_final_outbounds.wait(timeout=5.0), "DDNS worker never reached final get_enabled_outbounds()!"
        try:
            if mutation == "emergency_disable":
                ra_store.emergency_disable()
            elif mutation == "delete_creds":
                ra_store.delete_dns_credentials()
            elif mutation == "rotate_creds":
                ra_store.save_dns_credentials("cloudflare", {"api_token": SYNTH_DNS_SECRET + "_R3_ROTATED"})
            elif mutation == "disable_active":
                ra_store.activate_generation(
                    active_cfg.model_copy(update={"ddns_enabled": False}),
                    generation="gen-20261214220105-r3dis001",
                    active_sha256="1" * 64,
                )
        finally:
            release_outbounds.set()

    t_sync = threading.Thread(target=_ddns_worker)
    t_mut = threading.Thread(target=_mutator_worker)
    t_sync.start()
    t_mut.start()
    t_sync.join(timeout=10.0)
    t_mut.join(timeout=10.0)

    assert not sync_exc, f"Unexpected exception in DDNS worker: {sync_exc}"
    assert final_list_seen[0] is True, "Final list_records(name=home.example.com) must have executed!"
    assert blocked_once[0] is True, "Final get_enabled_outbounds() inside pre_write_guard must have executed!"
    assert sync_result["ok"] is False
    assert sync_result["error_code"] == expected_code
    assert cf.write_count == 0, f"HTTP POST/PATCH must NEVER execute after concurrent {mutation} during get_enabled_outbounds!"


def test_ddns_nat_consensus_public_ipv4_syncs_while_keeping_all_safety_gates(tmp_path: Path):
    """NAT-behind IPv4 (`consensus_public` with >=2 agreed China sources, no GATEWAY_WAN_PROBE_DIRECT_VERIFIED)
    passes 2-round debounce and syncs DNS normally, while ALL anti-pollution gates remain strict:
    - <2 sources / source disagreement / local CGNAT / RFC1918 / CGNAT candidate / proxy node IP -> 0 writes
    - IPv6 still strictly requires `verified_direct` + `direct_interface_match=True` + non-temporary interface."""
    proxy_exit_ip = "1.1.1.1"
    env = _build_phase2a_env(
        tmp_path / "nat_consensus_public",
        extra_nodes=[
            {
                "id": "node-proxy-nat-trap",
                "enabled": True,
                "note": "proxy exit IP trap",
                "outbound": {
                    "tag": "Proxy-NAT-Trap",
                    "type": "trojan",
                    "server": proxy_exit_ip,
                    "server_port": 443,
                    "password": "synth-proxy-nat-pass",
                    "tls": {"enabled": True, "server_name": "proxy.example.test"},
                },
            }
        ],
    )
    _setup_managed_draft_and_creds(env, fqdn="nat-home.example.com", families=["ipv4", "ipv6"])

    cf = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    mock_driver = _MockWANProbeDriver(
        initial_probe={
            "ok": True,
            "ipv4": {
                "candidate_ip": PUBLIC_V4_A,
                "sources_succeeded": 2,
                "sources_agreed": 2,
                "sources_total": 3,
                "direct_interface_match": False,
                "explicit_direct_route_verified": False,
                "local_cgnat_detected": False,
                "evidence_level": "consensus_public",
                "reason": "consistent_multi_source_public_ipv4",
            },
            "ipv6": {
                "candidate_ip": PUBLIC_V6_A,
                "sources_succeeded": 3,
                "sources_agreed": 3,
                "sources_total": 3,
                "direct_interface_match": False,
                "temporary_or_deprecated_only": False,
                "explicit_direct_route_verified": False,
                "evidence_level": "consensus_public",  # IPv6 MUST NOT accept consensus_public!
                "reason": "ipv6_not_assigned_to_local_service_interface",
            },
        }
    )
    env["app"].state.gateway_driver = mock_driver
    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._adapter_factory = lambda prov, creds: create_dns_provider_adapter(prov, creds, transport=cf.transport())
    cfg = env["app"].state.store.remote_access.load_draft()
    t0 = datetime(2026, 12, 15, 1, 0, 0, tzinfo=timezone.utc)

    # 1. Round 1 debounce for NAT-behind IPv4 `consensus_public` (2/3 sources): enters idle with 1 hit, 0 writes.
    #    Meanwhile IPv6 `consensus_public` without direct interface match MUST stay paused_unverified_wan!
    r1 = mgr.sync_once(cfg, now=t0)
    assert r1["ddns_status"]["families"]["ipv4"]["status"] == "idle"
    assert r1["ddns_status"]["families"]["ipv4"]["evidence_level"] == "consensus_public"
    assert r1["ddns_status"]["families"]["ipv4"]["consecutive_hits"] == 1
    assert r1["ddns_status"]["families"]["ipv6"]["status"] == "paused_unverified_wan"
    assert r1["ddns_status"]["families"]["ipv6"]["last_error_code"] == "DDNS_IPV6_UNVERIFIED_INTERFACE"
    assert cf.write_count == 0

    # 2. Round 2 (>=60s later): NAT-behind IPv4 `consensus_public` writes A record cleanly!
    #    IPv6 still paused_unverified_wan with ZERO AAAA records written.
    r2 = mgr.sync_once(cfg, now=t0 + timedelta(seconds=65))
    v4_synced = r2["ddns_status"]["families"]["ipv4"]
    assert v4_synced["status"] == "synced"
    assert v4_synced["current_ip"] == PUBLIC_V4_A
    assert v4_synced["evidence_level"] == "consensus_public"
    assert v4_synced["direct_interface_match"] is False
    assert r2["ddns_status"]["families"]["ipv6"]["status"] == "paused_unverified_wan"
    assert cf.write_count == 1
    assert any(r["type"] == "A" and r["content"] == PUBLIC_V4_A for r in cf.records["z1"])
    assert not any(r["type"] == "AAAA" for r in cf.records["z1"])

    # 3. Cooldown (300s) is STILL enforced for `consensus_public` IP changes!
    mock_driver.probe_response["ipv4"]["candidate_ip"] = PUBLIC_V4_B
    mgr.sync_once(cfg, now=t0 + timedelta(seconds=100))  # debounce hit 1
    r_cool = mgr.sync_once(cfg, now=t0 + timedelta(seconds=170))  # <300s cooldown since t0+65s
    assert r_cool["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_COOLDOWN_ACTIVE"
    assert r_cool["ddns_status"]["families"]["ipv4"]["current_ip"] == PUBLIC_V4_A
    assert cf.write_count == 1

    # 4. Anti-pollution guards remain Fail-Closed even with `evidence_level == "consensus_public"`:
    # 4a. Proxy node IP -> DDNS_PROXY_IP_DETECTED
    mock_driver.probe_response["ipv4"] = {
        "candidate_ip": proxy_exit_ip,
        "sources_succeeded": 3,
        "sources_agreed": 3,
        "sources_total": 3,
        "direct_interface_match": False,
        "local_cgnat_detected": False,
        "evidence_level": "consensus_public",
    }
    r_proxy = mgr.sync_once(cfg, now=t0 + timedelta(seconds=500))
    assert r_proxy["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert r_proxy["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_PROXY_IP_DETECTED"
    assert cf.write_count == 1

    # 4b. Private / CGNAT candidate IP -> DDNS_NON_PUBLIC_IP_REJECTED
    for bad_ip in ("100.64.20.30", "192.168.10.20", "10.0.0.8"):
        mock_driver.probe_response["ipv4"] = {
            "candidate_ip": bad_ip,
            "sources_succeeded": 3,
            "sources_agreed": 3,
            "sources_total": 3,
            "direct_interface_match": False,
            "local_cgnat_detected": False,
            "evidence_level": "consensus_public",
        }
        r_bad = mgr.sync_once(cfg, now=t0 + timedelta(seconds=520))
        assert r_bad["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
        assert r_bad["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_NON_PUBLIC_IP_REJECTED"
        assert cf.write_count == 1

    # 4c. Single source (<2) -> DDNS_WAN_UNAVAILABLE
    mock_driver.probe_response["ipv4"] = {
        "candidate_ip": PUBLIC_V4_B,
        "sources_succeeded": 1,
        "sources_agreed": 1,
        "sources_total": 3,
        "direct_interface_match": False,
        "local_cgnat_detected": False,
        "evidence_level": "consensus_public",
    }
    r_one = mgr.sync_once(cfg, now=t0 + timedelta(seconds=540))
    assert r_one["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert r_one["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_WAN_UNAVAILABLE"
    assert cf.write_count == 1

    # 4d. Source disagreement (2 of 3 agreed, 3 succeeded) -> DDNS_WAN_INCONSISTENT
    mock_driver.probe_response["ipv4"] = {
        "candidate_ip": PUBLIC_V4_B,
        "sources_succeeded": 3,
        "sources_agreed": 2,
        "sources_total": 3,
        "direct_interface_match": False,
        "local_cgnat_detected": False,
        "evidence_level": "consensus_public",
    }
    r_disagree = mgr.sync_once(cfg, now=t0 + timedelta(seconds=560))
    assert r_disagree["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert r_disagree["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_WAN_INCONSISTENT"
    assert cf.write_count == 1

    # 4e. Local CGNAT detected -> DDNS_WAN_CGNAT_OR_PRIVATE
    mock_driver.probe_response["ipv4"] = {
        "candidate_ip": PUBLIC_V4_B,
        "sources_succeeded": 3,
        "sources_agreed": 3,
        "sources_total": 3,
        "direct_interface_match": False,
        "local_cgnat_detected": True,
        "evidence_level": "consensus_public",
    }
    r_cgnat = mgr.sync_once(cfg, now=t0 + timedelta(seconds=580))
    assert r_cgnat["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert r_cgnat["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_WAN_CGNAT_OR_PRIVATE"
    assert cf.write_count == 1

    # 5. Stable IPv6 with direct_interface_match=True + verified_direct syncs AAAA cleanly
    mock_driver.probe_response["ipv6"] = {
        "candidate_ip": PUBLIC_V6_A,
        "sources_succeeded": 3,
        "sources_agreed": 3,
        "sources_total": 3,
        "direct_interface_match": True,
        "matched_interface": "eth0",
        "temporary_or_deprecated_only": False,
        "explicit_direct_route_verified": True,
        "evidence_level": "verified_direct",
        "reason": "local_stable_ipv6_interface_verified",
    }
    mgr.sync_once(cfg, now=t0 + timedelta(seconds=600))
    r_v6 = mgr.sync_once(cfg, now=t0 + timedelta(seconds=670))
    assert r_v6["ddns_status"]["families"]["ipv6"]["status"] == "synced"
    assert r_v6["ddns_status"]["families"]["ipv6"]["current_ip"] == PUBLIC_V6_A
    assert cf.write_count == 2
    assert any(r["type"] == "AAAA" and r["content"] == PUBLIC_V6_A for r in cf.records["z1"])

