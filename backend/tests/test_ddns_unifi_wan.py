"""Offline tests for Item 442: optional Mode B DDNS UniFi local API WAN IP source.

All HTTP interactions use httpx.MockTransport and synthetic non-reserved public test IPs
(e.g. 203.0.114.10, 198.51.101.20, 2606:2800:220:1::10). Zero real credentials or hosts.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import BACKEND_ROOT, Settings
from app.ddns_manager import DDNSManager
from app.device_registry import (
    _parse_unifi_bool,
    _sanitize_unifi_text,
    classify_wan_ipv4,
    fetch_unifi_wan_interfaces,
    save_unifi_env,
)
from app.dns_providers import create_dns_provider_adapter
from app.main import create_app
from app.remote_access import RemoteAccessConfigV1, RemoteAccessEndpoint
from conftest import (
    SYNTHETIC_CLIENT_OVERLAY,
    SYNTHETIC_HOME_WG,
    SYNTHETIC_NODES,
    SYNTHETIC_POLICY_YAML,
    SYNTHETIC_SINGBOX_OVERLAY,
)
from test_remote_access_phase2a import _CloudflareMockBackend, _MockWANProbeDriver

ADMIN_SECRET = "synth-admin-token-unifi-wan-001"
CTL_SECRET = "synth-gateway-ctl-token-unifi-wan-001"
SYNTH_DNS_SECRET = "SYNTH_DNS_SECRET_unifi_wan_1a2b3c4d"
SYNTH_UNIFI_API_KEY = "SYNTH_UNIFI_API_KEY_9f8e7d6c5b4a"

PUBLIC_V4_WAN1 = "203.0.114.10"
PUBLIC_V4_WAN2 = "198.51.101.20"
PROXY_EXIT_V4 = "198.51.101.99"
PUBLIC_V6_WAN1 = "2606:2800:220:1::10"


def _build_env(
    root: Path,
    *,
    admin_token: str = ADMIN_SECRET,
    extra_nodes: list[dict[str, Any]] | None = None,
    configure_unifi: bool = False,
) -> dict[str, Any]:
    data_dir = root / "data"
    secrets_dir = root / "secrets"
    data_dir.mkdir(parents=True, exist_ok=True)
    secrets_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "policy.yaml").write_text(SYNTHETIC_POLICY_YAML, encoding="utf-8")

    nodes_doc = {
        "nodes": list(SYNTHETIC_NODES) + list(extra_nodes or []),
    }
    (secrets_dir / "nodes.json").write_text(json.dumps(nodes_doc), encoding="utf-8")
    (secrets_dir / "singbox-overlay.json").write_text(json.dumps(SYNTHETIC_SINGBOX_OVERLAY), encoding="utf-8")
    (secrets_dir / "client-overlay.json").write_text(json.dumps(SYNTHETIC_CLIENT_OVERLAY), encoding="utf-8")
    (secrets_dir / "home-wg.json").write_text(json.dumps(SYNTHETIC_HOME_WG), encoding="utf-8")

    if configure_unifi:
        save_unifi_env(
            secrets_dir / "unifi.env",
            url="https://192.0.2.1",
            api_key=SYNTH_UNIFI_API_KEY,
            site="default",
            verify_ssl=False,
        )

    sock_path = str(root / "gateway-ctl.sock")
    cfg = Settings(
        data_dir=data_dir,
        secrets_dir=secrets_dir,
        frontend_dist_dir=root / "no-dist",
        engine_dir=BACKEND_ROOT / "engine",
        router_ssh="",
        mihomo_bin="",
        singbox_bin="",
        node_bin="",
        legacy_sub_prefix="",
        admin_auth_token=admin_token,
        sub_base_url="https://panel.example.test",
        auto_warmup_rulesets=False,
        ruleset_auto_refresh=False,
        vps_auto_refresh=False,
        sub_auto_refresh=False,
        ddns_auto_sync=False,
        acme_auto_renew=False,
        traffic_collector_enabled=False,
        gateway_driver="native_agent",
        gateway_ctl_socket=sock_path,
        gateway_ctl_token=CTL_SECRET,
    )
    app = create_app(cfg)
    client = TestClient(app)
    headers = {
        "Authorization": f"Bearer {admin_token}",
        "X-PolicyGate-CSRF": "1",
    } if admin_token else {}
    return {
        "root": root,
        "data_dir": data_dir,
        "secrets_dir": secrets_dir,
        "settings": cfg,
        "app": app,
        "client": client,
        "headers": headers,
    }


def _sample_unifi_device_payload() -> dict[str, Any]:
    return {
        "meta": {"rc": "ok"},
        "data": [
            {
                "type": "uap",
                "name": "Lab-AP-1",
                "model": "U6-Lite",
            },
            {
                "type": "udm",
                "name": "Lab-Gateway",
                "model": "UCG-Fiber",
                "wan10": {
                    "ifname": "eth9",
                    "port_idx": 10,
                    "up": True,
                    "enable": False,
                    "ip": "203.0.113.5",
                },
                "wan3": {
                    "ifname": "eth2",
                    "port_idx": 3,
                    "up": True,
                    "enable": True,
                    "ip": "192.168.10.2",
                },
                "wan1": {
                    "ifname": "eth4",
                    "port_idx": 5,
                    "up": True,
                    "enable": True,
                    "ip": f"{PUBLIC_V4_WAN1}/24",
                    "ipv6": [
                        "fe80::1/64",
                        "fc00::1234/64",
                        "::1",
                        "2001:db8::99",
                        f"{PUBLIC_V6_WAN1}/64",
                    ],
                },
                "wan2": {
                    "ifname": "eth3",
                    "port_idx": 4,
                    "up": True,
                    "enable": True,
                    "ip": "100.64.20.5",
                    "ip6": "fe80::2",
                },
                "wan4": {
                    "ifname": "eth1",
                    "port_idx": 2,
                    "up": False,
                    "enable": True,
                    "ip": PUBLIC_V4_WAN2,
                },
                "wan0": {
                    "ifname": "eth0",
                    "up": True,
                    "ip": PUBLIC_V4_WAN1,
                },
            },
        ],
    }


def _sample_unifi_health_payload() -> dict[str, Any]:
    return {
        "meta": {"rc": "ok"},
        "data": [
            {"subsystem": "lan", "status": "ok"},
            {
                "subsystem": "wan",
                "status": "ok",
                "wan_ip": PUBLIC_V4_WAN1,
                "isp_name": "Synth Broadband Alpha",
            },
        ],
    }


# ---------------- 1. UniFi WAN Fetcher & Classification Tests ----------------


def test_fetch_unifi_wan_interfaces_unconfigured_and_wan1_to_wan4_parsing(tmp_path: Path):
    env_path = tmp_path / "unifi.env"
    # Missing unifi.env -> configured: False, wans: []
    assert fetch_unifi_wan_interfaces(env_path) == {"configured": False, "wans": []}

    save_unifi_env(
        env_path,
        url="https://192.0.2.1",
        api_key=SYNTH_UNIFI_API_KEY,
        site="default",
        verify_ssl=False,
    )

    seen_requests: list[tuple[str, str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("X-API-KEY") == SYNTH_UNIFI_API_KEY
        assert request.headers.get("Accept") == "application/json"
        seen_requests.append((request.method, request.url.path))
        if request.url.path == "/proxy/network/api/s/default/stat/device":
            return httpx.Response(200, json=_sample_unifi_device_payload())
        if request.url.path == "/proxy/network/api/s/default/stat/health":
            return httpx.Response(200, json=_sample_unifi_health_payload())
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_handler)) as mock_client:
        res = fetch_unifi_wan_interfaces(env_path, client=mock_client)

    assert res["configured"] is True
    assert res["device_name"] == "Lab-Gateway"
    assert res["fetched_at"]
    assert ("GET", "/proxy/network/api/s/default/stat/device") in seen_requests
    assert ("GET", "/proxy/network/api/s/default/stat/health") in seen_requests

    wans = res["wans"]
    # Strictly sorted numerically (wan1..wan4, wan10) and excludes wan0
    assert [w["wan_key"] for w in wans] == ["wan1", "wan2", "wan3", "wan4", "wan10"]

    w1, w2, w3, w4, w10 = wans
    assert w1["ifname"] == "eth4"
    assert w1["port_idx"] == 5
    assert w1["up"] is True
    assert w1["enable"] is True
    assert w1["ipv4"] == PUBLIC_V4_WAN1
    assert w1["ipv4_category"] == "public"
    assert w1["is_public_ipv4"] is True
    assert w1["ipv6"] == [PUBLIC_V6_WAN1]
    assert w1["is_public_ipv6"] is True
    assert w1["device_name"] == "Lab-Gateway"
    assert w1["isp_name"] == "Synth Broadband Alpha"

    assert w2["ipv4"] == "100.64.20.5"
    assert w2["ipv4_category"] == "cgnat"
    assert w2["is_public_ipv4"] is False
    assert w2["ipv6"] == []
    assert w2["is_public_ipv6"] is False

    assert w3["ipv4"] == "192.168.10.2"
    assert w3["ipv4_category"] == "private"
    assert w3["is_public_ipv4"] is False

    assert w4["up"] is False
    assert w4["ipv4"] == PUBLIC_V4_WAN2
    assert w4["is_public_ipv4"] is True

    assert w10["enable"] is False
    assert w10["ipv4"] == "203.0.113.5"
    assert w10["ipv4_category"] == "reserved"
    assert w10["is_public_ipv4"] is False

    # Ensure UNIFI_API_KEY never leaks in result
    assert SYNTH_UNIFI_API_KEY not in json.dumps(res)


def test_fetch_unifi_wan_interfaces_health_failure_nonfatal_and_error_redacts_key(tmp_path: Path):
    env_path = tmp_path / "unifi.env"
    save_unifi_env(
        env_path,
        url="https://192.0.2.1",
        api_key=SYNTH_UNIFI_API_KEY,
        site="default",
        verify_ssl=False,
    )

    # stat/health returning 500 must NOT break stat/device parsing
    def _health_fail_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/stat/device"):
            return httpx.Response(200, json=_sample_unifi_device_payload())
        return httpx.Response(500, text="health unavailable")

    with httpx.Client(transport=httpx.MockTransport(_health_fail_handler)) as c1:
        res = fetch_unifi_wan_interfaces(env_path, client=c1)
    assert res["configured"] is True
    assert len(res["wans"]) == 5
    assert res["wans"][0]["isp_name"] == ""

    # Redirect must NOT be followed and exception echoing API key must be scrubbed
    def _redirect_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.example.test"})

    with httpx.Client(transport=httpx.MockTransport(_redirect_handler)) as c2:
        with pytest.raises(RuntimeError) as exc_info:
            fetch_unifi_wan_interfaces(env_path, client=c2)
    assert "302" in str(exc_info.value)
    assert SYNTH_UNIFI_API_KEY not in str(exc_info.value)

    def _leak_exc_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"boom with key={SYNTH_UNIFI_API_KEY}")

    with httpx.Client(transport=httpx.MockTransport(_leak_exc_handler)) as c3:
        with pytest.raises(RuntimeError) as exc_info2:
            fetch_unifi_wan_interfaces(env_path, client=c3)
    assert SYNTH_UNIFI_API_KEY not in str(exc_info2.value)
    assert "***" in str(exc_info2.value)

    # Spot-check classify_wan_ipv4 edge categories
    assert classify_wan_ipv4("") == ("", "none")
    assert classify_wan_ipv4("not-an-ip") == ("", "none")
    assert classify_wan_ipv4("10.0.0.1") == ("10.0.0.1", "private")
    assert classify_wan_ipv4("172.16.0.1") == ("172.16.0.1", "private")
    assert classify_wan_ipv4("100.127.255.254") == ("100.127.255.254", "cgnat")
    assert classify_wan_ipv4("127.0.0.1") == ("127.0.0.1", "reserved")
    assert classify_wan_ipv4(PUBLIC_V4_WAN1) == (PUBLIC_V4_WAN1, "public")


# ---------------- 2. Config Schema Validation & Backward Compatibility ----------------


def test_remote_access_config_ddns_ip_source_schema_and_validation():
    # Backward compatibility: default fields match public_probe
    default_cfg = RemoteAccessConfigV1()
    assert default_cfg.ddns_ip_source == "public_probe"
    assert default_cfg.ddns_unifi_wan == ""

    # Lowercase normalization
    cfg_norm = RemoteAccessConfigV1(
        enabled=False,
        mode="managed",
        fqdn="home.example.com",
        ddns_ip_source="unifi_wan",
        ddns_unifi_wan="  WAN2  ",
    )
    assert cfg_norm.ddns_unifi_wan == "wan2"

    # Reject invalid WAN keys unconditionally
    for bad_wan in ("wan0", "wan100", "eth4", "wan-1", "../wan1", "wan1\n"):
        with pytest.raises(ValidationError):
            RemoteAccessConfigV1(ddns_unifi_wan=bad_wan)

    # Reject enabled Mode B + ddns_enabled + unifi_wan with empty ddns_unifi_wan
    ep = RemoteAccessEndpoint(
        id="home-trojan",
        protocol="trojan",
        bind_address="192.0.2.10",
        listen_port=8443,
        public_port=8443,
        family="ipv4",
        scope="lan_only",
        lan_cidrs=["192.0.2.0/24"],
    )
    with pytest.raises(ValidationError):
        RemoteAccessConfigV1(
            enabled=True,
            mode="managed",
            fqdn="home.example.com",
            families=["ipv4"],
            ddns_enabled=True,
            ddns_ip_source="unifi_wan",
            ddns_unifi_wan="",
            endpoints=[ep],
        )

    # Valid when ddns_unifi_wan is specified
    valid_cfg = RemoteAccessConfigV1(
        enabled=True,
        mode="managed",
        fqdn="home.example.com",
        families=["ipv4"],
        ddns_enabled=True,
        ddns_ip_source="unifi_wan",
        ddns_unifi_wan="wan1",
        endpoints=[ep],
    )
    assert valid_cfg.ddns_ip_source == "unifi_wan"
    assert valid_cfg.ddns_unifi_wan == "wan1"


# ---------------- 3. DDNSManager UniFi WAN Safety, Debounce, Cooldown & Source Switching ----------------


def _setup_managed_draft(
    env: dict[str, Any],
    *,
    fqdn: str = "home.example.com",
    families: list[str] | None = None,
    ddns_enabled: bool = True,
    ddns_ip_source: str = "unifi_wan",
    ddns_unifi_wan: str = "wan1",
) -> RemoteAccessConfigV1:
    client: TestClient = env["client"]
    headers = env["headers"]
    r_cred = client.put(
        "/api/remote-access/managed/credentials",
        headers=headers,
        json={"provider": "cloudflare", "api_token": SYNTH_DNS_SECRET},
    )
    assert r_cred.status_code == 200

    rev = client.get("/api/remote-access", headers=headers).json()["draft"]["revision"]
    r_put = client.put(
        "/api/remote-access",
        headers={**headers, "If-Match": f'"{rev}"'},
        json={
            "enabled": False,
            "mode": "managed",
            "fqdn": fqdn,
            "families": families or ["ipv4"],
            "ddns_enabled": ddns_enabled,
            "ddns_ttl": 600,
            "ddns_ip_source": ddns_ip_source,
            "ddns_unifi_wan": ddns_unifi_wan,
            "cert_source": {"provider": "cloudflare"},
            "endpoints": [],
            "grants": [],
        },
    )
    assert r_put.status_code == 200, r_put.text
    return env["app"].state.store.remote_access.load_draft()


def test_ddns_unifi_wan_safety_gates_cgnat_private_down_proxy_ip_and_debounce(tmp_path: Path):
    env = _build_env(
        tmp_path / "ddns_unifi_gates",
        configure_unifi=True,
        extra_nodes=[
            {
                "id": "node-proxy-trap",
                "enabled": True,
                "note": "synthetic proxy exit trap",
                "outbound": {
                    "tag": "Proxy-Trap",
                    "type": "trojan",
                    "server": PROXY_EXIT_V4,
                    "server_port": 443,
                    "password": "synth-proxy-pass-trap",
                    "tls": {"enabled": True, "server_name": "proxy.example.test"},
                },
            }
        ],
    )
    cfg = _setup_managed_draft(env, families=["ipv4", "ipv6"], ddns_ip_source="unifi_wan", ddns_unifi_wan="wan1")

    cf = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    mock_driver = _MockWANProbeDriver()
    env["app"].state.gateway_driver = mock_driver

    current_unifi_resp: dict[str, Any] = {"configured": False, "wans": []}
    raise_unifi_err: Exception | None = None

    def _fetcher(_path: Path) -> dict[str, Any]:
        if raise_unifi_err is not None:
            raise raise_unifi_err
        return current_unifi_resp

    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._adapter_factory = lambda prov, creds: create_dns_provider_adapter(prov, creds, transport=cf.transport())
    mgr._unifi_wan_fetcher = _fetcher

    t0 = datetime(2026, 12, 15, 1, 0, 0, tzinfo=timezone.utc)

    # 1. Unconfigured unifi.env -> paused_unverified_wan, DDNS_UNIFI_UNCONFIGURED, ZERO writes
    res_unconf = mgr.sync_once(cfg, now=t0)
    assert res_unconf["ok"] is False
    assert res_unconf["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert res_unconf["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_UNIFI_UNCONFIGURED"
    assert cf.write_count == 0
    assert cf.delete_count == 0
    assert mock_driver.probe_calls == 0

    # 2. API exception -> backoff + DDNS_UNIFI_API_ERROR + API key scrubbed
    raise_unifi_err = RuntimeError(f"UniFi timeout key={SYNTH_UNIFI_API_KEY}")
    res_api_err = mgr.sync_once(cfg, now=t0 + timedelta(seconds=10))
    v4_err = res_api_err["ddns_status"]["families"]["ipv4"]
    assert v4_err["status"] == "backoff"
    assert v4_err["last_error_code"] == "DDNS_UNIFI_API_ERROR"
    assert v4_err["next_retry_at"] is not None
    assert SYNTH_UNIFI_API_KEY not in v4_err["last_error_message"]
    assert cf.write_count == 0
    raise_unifi_err = None

    # 3. Missing wan9 -> DDNS_UNIFI_WAN_NOT_FOUND (after backoff expires at +120s)
    current_unifi_resp = {
        "configured": True,
        "device_name": "Lab-Gateway",
        "wans": [
            {
                "wan_key": "wan1",
                "ifname": "eth4",
                "port_idx": 5,
                "up": True,
                "enable": True,
                "ipv4": PUBLIC_V4_WAN1,
                "ipv4_category": "public",
                "is_public_ipv4": True,
                "ipv6": [PUBLIC_V6_WAN1],
                "is_public_ipv6": True,
                "device_name": "Lab-Gateway",
            }
        ],
        "fetched_at": t0.isoformat(),
    }
    res_nf = mgr.sync_once(cfg.model_copy(update={"ddns_unifi_wan": "wan9"}), now=t0 + timedelta(seconds=120))
    assert res_nf["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert res_nf["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_UNIFI_WAN_NOT_FOUND"
    assert cf.write_count == 0

    # 4. Down WAN (up=False) and disabled WAN (enable=False) -> DDNS_UNIFI_WAN_DOWN
    current_unifi_resp["wans"].append(
        {
            "wan_key": "wan4",
            "ifname": "eth1",
            "port_idx": 2,
            "up": False,
            "enable": True,
            "ipv4": PUBLIC_V4_WAN2,
            "ipv4_category": "public",
            "is_public_ipv4": True,
            "ipv6": [],
            "is_public_ipv6": False,
            "device_name": "Lab-Gateway",
        }
    )
    res_down = mgr.sync_once(cfg.model_copy(update={"ddns_unifi_wan": "wan4"}), now=t0 + timedelta(seconds=130))
    assert res_down["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert res_down["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_UNIFI_WAN_DOWN"
    assert cf.write_count == 0

    # 5. CGNAT / private / empty WAN -> DDNS_UNIFI_WAN_NOT_PUBLIC (even if fetcher lies is_public_ipv4=True!)
    for bad_ip, cat in (("100.64.20.5", "cgnat"), ("192.168.10.2", "private"), ("", "none")):
        current_unifi_resp = {
            "configured": True,
            "device_name": "Lab-Gateway",
            "wans": [
                {
                    "wan_key": "wan2",
                    "ifname": "eth3",
                    "port_idx": 4,
                    "up": True,
                    "enable": True,
                    "ipv4": bad_ip,
                    "ipv4_category": cat,
                    "is_public_ipv4": True,  # malicious/buggy claim!
                    "ipv6": [],
                    "is_public_ipv6": False,
                    "device_name": "Lab-Gateway",
                }
            ],
            "fetched_at": t0.isoformat(),
        }
        res_np = mgr.sync_once(cfg.model_copy(update={"ddns_unifi_wan": "wan2"}), now=t0 + timedelta(seconds=150))
        assert res_np["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
        assert res_np["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_UNIFI_WAN_NOT_PUBLIC"
        assert res_np["ddns_status"]["families"]["ipv6"]["last_error_code"] == "DDNS_UNIFI_WAN_NOT_PUBLIC"
        assert cf.write_count == 0

    # 6. Proxy node IP exclusion STILL enforced on UniFi WAN!
    current_unifi_resp = {
        "configured": True,
        "device_name": "Lab-Gateway",
        "wans": [
            {
                "wan_key": "wan1",
                "ifname": "eth4",
                "port_idx": 5,
                "up": True,
                "enable": True,
                "ipv4": PROXY_EXIT_V4,
                "ipv4_category": "public",
                "is_public_ipv4": True,
                "ipv6": [],
                "is_public_ipv6": False,
                "device_name": "Lab-Gateway",
            }
        ],
        "fetched_at": t0.isoformat(),
    }
    res_proxy = mgr.sync_once(cfg, now=t0 + timedelta(seconds=200))
    assert res_proxy["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert res_proxy["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_PROXY_IP_DETECTED"
    assert cf.write_count == 0

    # 7. Valid public IPv4 + IPv6 on wan1 -> 2-round debounce (>=60s) -> syncs with evidence_level=unifi_gateway_api
    current_unifi_resp = {
        "configured": True,
        "device_name": "Lab-Gateway",
        "wans": [
            {
                "wan_key": "wan1",
                "ifname": "eth4",
                "port_idx": 5,
                "up": True,
                "enable": True,
                "ipv4": PUBLIC_V4_WAN1,
                "ipv4_category": "public",
                "is_public_ipv4": True,
                "ipv6": [PUBLIC_V6_WAN1],
                "is_public_ipv6": True,
                "device_name": "Lab-Gateway",
            }
        ],
        "fetched_at": t0.isoformat(),
    }
    r1 = mgr.sync_once(cfg, now=t0 + timedelta(seconds=300), config_source="draft")
    assert r1["wrote_any"] is False
    assert r1["wan_probe"]["ipv4"]["evidence_level"] == "unifi_gateway_api"
    assert r1["wan_probe"]["ipv4"]["reason"] == "unifi_wan1"
    assert r1["wan_probe"]["ipv6"]["evidence_level"] == "unifi_gateway_api"
    assert r1["wan_probe"]["ipv6"]["reason"] == "unifi_wan1"
    assert r1["ddns_status"]["families"]["ipv4"]["consecutive_hits"] == 1
    assert r1["ddns_status"]["families"]["ipv4"]["status"] == "idle"
    assert cf.write_count == 0

    # Within 60s (<60s) -> still waiting debounce
    r2 = mgr.sync_once(cfg, now=t0 + timedelta(seconds=330), config_source="draft")
    assert r2["wrote_any"] is False
    assert cf.write_count == 0

    # At >=60s -> writes BOTH A and AAAA!
    r3 = mgr.sync_once(cfg, now=t0 + timedelta(seconds=365), config_source="draft")
    assert r3["ok"] is True
    assert r3["wrote_any"] is True
    assert r3["synced_any"] is True
    assert cf.write_count == 2
    assert r3["ddns_status"]["families"]["ipv4"]["status"] == "synced"
    assert r3["ddns_status"]["families"]["ipv4"]["current_ip"] == PUBLIC_V4_WAN1
    assert r3["ddns_status"]["families"]["ipv4"]["evidence_level"] == "unifi_gateway_api"
    assert r3["ddns_status"]["families"]["ipv6"]["status"] == "synced"
    assert r3["ddns_status"]["families"]["ipv6"]["current_ip"] == PUBLIC_V6_WAN1
    assert r3["ddns_status"]["families"]["ipv6"]["evidence_level"] == "unifi_gateway_api"
    assert mock_driver.probe_calls == 0

    # 8. Post-write 300s cooldown enforced when IP changes soon after write
    current_unifi_resp["wans"][0]["ipv4"] = PUBLIC_V4_WAN2
    mgr.sync_once(cfg, now=t0 + timedelta(seconds=400), config_source="draft")
    r_cool = mgr.sync_once(cfg, now=t0 + timedelta(seconds=470), config_source="draft")
    assert r_cool["wrote_any"] is False
    assert r_cool["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_COOLDOWN_ACTIVE"
    assert cf.write_count == 2

    # 9. Corrupted nodes.json -> Fail-Closed DDNS_PROXY_LIST_UNAVAILABLE even in unifi_wan mode
    (env["secrets_dir"] / "nodes.json").write_text("{corrupt json", encoding="utf-8")
    r_failclosed = mgr.sync_once(cfg, now=t0 + timedelta(seconds=800), config_source="draft")
    assert r_failclosed["error_code"] == "DDNS_PROXY_LIST_UNAVAILABLE"
    assert r_failclosed["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert cf.write_count == 2


def test_ddns_unifi_wan_conflict_takeover_and_prewrite_config_change_abort(tmp_path: Path):
    env = _build_env(tmp_path / "ddns_unifi_takeover", configure_unifi=True)
    cfg = _setup_managed_draft(env, families=["ipv4"], ddns_ip_source="unifi_wan", ddns_unifi_wan="wan1")

    # Pre-existing unowned A record on Cloudflare
    cf = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
        records={
            "z1": [
                {
                    "id": "ext-rec-99",
                    "type": "A",
                    "name": "home.example.com",
                    "content": PUBLIC_V4_WAN2,
                    "ttl": 600,
                    "proxied": False,
                }
            ]
        },
    )
    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._adapter_factory = lambda prov, creds: create_dns_provider_adapter(prov, creds, transport=cf.transport())
    mgr._unifi_wan_fetcher = lambda _p: {
        "configured": True,
        "device_name": "Lab-Gateway",
        "wans": [
            {
                "wan_key": "wan1",
                "ifname": "eth4",
                "port_idx": 5,
                "up": True,
                "enable": True,
                "ipv4": PUBLIC_V4_WAN1,
                "ipv4_category": "public",
                "is_public_ipv4": True,
                "ipv6": [],
                "is_public_ipv6": False,
                "device_name": "Lab-Gateway",
            }
        ],
        "fetched_at": datetime(2026, 12, 15, 4, 0, 0, tzinfo=timezone.utc).isoformat(),
    }

    t0 = datetime(2026, 12, 15, 4, 0, 0, tzinfo=timezone.utc)
    # 2 rounds debounce -> hits unowned record -> pauses with DNS_RECORD_TAKEOVER_REQUIRED
    mgr.sync_once(cfg, now=t0, config_source="draft")
    r_conflict = mgr.sync_once(cfg, now=t0 + timedelta(seconds=70), config_source="draft")
    assert r_conflict["wrote_any"] is False
    assert r_conflict["ddns_status"]["families"]["ipv4"]["status"] == "paused_conflict"
    assert r_conflict["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DNS_RECORD_TAKEOVER_REQUIRED"
    assert cf.write_count == 0

    # Mid-flight config switch to wan2 BEFORE write -> pre-write guard aborts with DDNS_CONFIG_CHANGED!
    _setup_managed_draft(env, families=["ipv4"], ddns_ip_source="unifi_wan", ddns_unifi_wan="wan2")
    r_aborted = mgr.sync_once(cfg, allow_takeover=True, now=t0 + timedelta(seconds=140), config_source="draft")
    assert r_aborted["wrote_any"] is False
    assert r_aborted["error_code"] == "DDNS_CONFIG_CHANGED"
    assert cf.write_count == 0

    # Restore draft to wan1 and retry with explicit allow_takeover=True -> succeeds!
    cfg_restored = _setup_managed_draft(env, families=["ipv4"], ddns_ip_source="unifi_wan", ddns_unifi_wan="wan1")
    mgr.sync_once(cfg_restored, allow_takeover=True, now=t0 + timedelta(seconds=200), config_source="draft")
    r_took = mgr.sync_once(cfg_restored, allow_takeover=True, now=t0 + timedelta(seconds=270), config_source="draft")
    assert r_took["wrote_any"] is True
    assert r_took["ddns_status"]["families"]["ipv4"]["status"] == "synced"
    assert r_took["ddns_status"]["families"]["ipv4"]["owned_record_id"] == "ext-rec-99"
    assert r_took["ddns_status"]["families"]["ipv4"]["current_ip"] == PUBLIC_V4_WAN1
    assert cf.write_count == 1


def test_ddns_switching_source_and_wan_preserves_ownership_and_resets_debounce(tmp_path: Path):
    env = _build_env(tmp_path / "ddns_switch_source", configure_unifi=True)
    cfg_pub = _setup_managed_draft(env, families=["ipv4"], ddns_ip_source="public_probe", ddns_unifi_wan="")

    cf = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    mock_driver = _MockWANProbeDriver()
    env["app"].state.gateway_driver = mock_driver

    unifi_ip = PUBLIC_V4_WAN2
    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._adapter_factory = lambda prov, creds: create_dns_provider_adapter(prov, creds, transport=cf.transport())
    mgr._unifi_wan_fetcher = lambda _p: {
        "configured": True,
        "device_name": "Lab-Gateway",
        "wans": [
            {
                "wan_key": "wan1",
                "ifname": "eth4",
                "port_idx": 5,
                "up": True,
                "enable": True,
                "ipv4": PUBLIC_V4_WAN1,
                "ipv4_category": "public",
                "is_public_ipv4": True,
                "ipv6": [],
                "is_public_ipv6": False,
                "device_name": "Lab-Gateway",
            },
            {
                "wan_key": "wan2",
                "ifname": "eth3",
                "port_idx": 4,
                "up": True,
                "enable": True,
                "ipv4": unifi_ip,
                "ipv4_category": "public",
                "is_public_ipv4": True,
                "ipv6": [],
                "is_public_ipv6": False,
                "device_name": "Lab-Gateway",
            },
        ],
        "fetched_at": datetime(2026, 12, 15, 2, 0, 0, tzinfo=timezone.utc).isoformat(),
    }

    t0 = datetime(2026, 12, 15, 2, 0, 0, tzinfo=timezone.utc)

    # First verify public_probe NEVER accepts a spoofed unifi_gateway_api evidence_level
    mock_driver.probe_response = {
        "ok": True,
        "ipv4": {
            "candidate_ip": PUBLIC_V4_WAN1,
            "sources_succeeded": 1,
            "sources_agreed": 1,
            "sources_total": 3,
            "evidence_level": "unifi_gateway_api",
        },
        "ipv6": {"candidate_ip": "", "evidence_level": "unavailable"},
    }
    r_spoof = mgr.sync_once(cfg_pub, now=t0, config_source="draft")
    assert r_spoof["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"
    assert cf.write_count == 0

    # Establish synced ownership on public_probe with PUBLIC_V4_WAN1
    mock_driver.probe_response = {
        "ok": True,
        "ipv4": {
            "candidate_ip": PUBLIC_V4_WAN1,
            "sources_succeeded": 3,
            "sources_agreed": 3,
            "sources_total": 3,
            "local_cgnat_detected": False,
            "evidence_level": "consensus_public",
        },
        "ipv6": {"candidate_ip": "", "evidence_level": "unavailable"},
    }
    mgr.sync_once(cfg_pub, now=t0 + timedelta(seconds=10), config_source="draft")
    r_pub_synced = mgr.sync_once(cfg_pub, now=t0 + timedelta(seconds=80), config_source="draft")
    assert r_pub_synced["wrote_any"] is True
    owned_id = r_pub_synced["ddns_status"]["families"]["ipv4"]["owned_record_id"]
    assert owned_id
    assert cf.write_count == 1

    # Start 1st debounce hit for PUBLIC_V4_WAN2 on public_probe after cooldown
    mock_driver.probe_response["ipv4"]["candidate_ip"] = PUBLIC_V4_WAN2
    r_hit1_pub = mgr.sync_once(cfg_pub, now=t0 + timedelta(seconds=500), config_source="draft")
    assert r_hit1_pub["ddns_status"]["families"]["ipv4"]["pending_candidate_ip"] == PUBLIC_V4_WAN2
    assert r_hit1_pub["ddns_status"]["families"]["ipv4"]["consecutive_hits"] == 1
    assert cf.write_count == 1

    # Switch draft to unifi_wan (wan2) returning the SAME IP PUBLIC_V4_WAN2 90s later:
    # MUST reset debounce (no immediate write on first hit!) while preserving owned_record_id!
    cfg_wan2 = _setup_managed_draft(env, families=["ipv4"], ddns_ip_source="unifi_wan", ddns_unifi_wan="wan2")
    r_switch_1 = mgr.sync_once(cfg_wan2, now=t0 + timedelta(seconds=590), config_source="draft")
    v4_sw1 = r_switch_1["ddns_status"]["families"]["ipv4"]
    assert r_switch_1["wrote_any"] is False
    assert v4_sw1["owned_record_id"] == owned_id
    assert v4_sw1["consecutive_hits"] == 1
    assert v4_sw1["pending_candidate_ip"] == PUBLIC_V4_WAN2
    assert cf.write_count == 1

    # 2nd confirming hit on wan2 >=60s later -> smoothly updates the SAME owned_record_id!
    r_switch_2 = mgr.sync_once(cfg_wan2, now=t0 + timedelta(seconds=660), config_source="draft")
    v4_sw2 = r_switch_2["ddns_status"]["families"]["ipv4"]
    assert r_switch_2["wrote_any"] is True
    assert v4_sw2["owned_record_id"] == owned_id
    assert v4_sw2["current_ip"] == PUBLIC_V4_WAN2
    assert v4_sw2["evidence_level"] == "unifi_gateway_api"
    assert cf.write_count == 2

    # Switch wan2 -> wan1 after cooldown with a pending hit on wan2 -> resets debounce, keeps owned_record_id!
    unifi_ip = PUBLIC_V4_WAN1
    mgr.sync_once(cfg_wan2, now=t0 + timedelta(seconds=1100), config_source="draft")
    cfg_wan1 = _setup_managed_draft(env, families=["ipv4"], ddns_ip_source="unifi_wan", ddns_unifi_wan="wan1")
    r_w1_hit1 = mgr.sync_once(cfg_wan1, now=t0 + timedelta(seconds=1170), config_source="draft")
    assert r_w1_hit1["wrote_any"] is False
    assert r_w1_hit1["ddns_status"]["families"]["ipv4"]["owned_record_id"] == owned_id
    assert r_w1_hit1["ddns_status"]["families"]["ipv4"]["consecutive_hits"] == 1


# ---------------- 4. API Endpoints: capabilities, /managed/unifi-wans, /check, Auth/Lock/CSRF & Zero-Leak ----------------


def test_api_unifi_wans_auth_lock_csrf_check_and_zero_leak(tmp_path: Path, caplog):
    # A. Unconfigured admin token -> /managed/unifi-wans MUST return 403 RA_ADMIN_AUTH_REQUIRED
    env_no_auth = _build_env(tmp_path / "no_auth", admin_token="", configure_unifi=True)
    r_no_auth = env_no_auth["client"].get("/api/remote-access/managed/unifi-wans")
    assert r_no_auth.status_code == 403
    assert r_no_auth.json()["detail"]["code"] == "RA_ADMIN_AUTH_REQUIRED"

    # Fail-Closed lock when remote access ever enabled without ADMIN_TOKEN -> 403 RA_ADMIN_AUTH_MISSING
    env_no_auth["app"].state.store.remote_access.mark_ever_enabled()
    r_locked = env_no_auth["client"].get("/api/remote-access/managed/unifi-wans")
    assert r_locked.status_code == 403
    assert r_locked.json()["code"] == "RA_ADMIN_AUTH_MISSING"

    # B. Authenticated environment without unifi.env -> capabilities.unifi_configured is False
    env = _build_env(tmp_path / "full_api", admin_token=ADMIN_SECRET, configure_unifi=False)
    client: TestClient = env["client"]
    headers = env["headers"]

    # Missing auth -> 401
    assert client.get("/api/remote-access/managed/unifi-wans").status_code == 401

    r_state_no_unifi = client.get("/api/remote-access", headers=headers)
    assert r_state_no_unifi.status_code == 200
    assert r_state_no_unifi.json()["capabilities"]["unifi_configured"] is False

    r_wans_unconf = client.get("/api/remote-access/managed/unifi-wans", headers=headers)
    assert r_wans_unconf.status_code == 200
    assert r_wans_unconf.headers.get("Cache-Control") == "no-store"
    assert r_wans_unconf.json()["configured"] is False
    assert r_wans_unconf.json()["wans"] == []

    # Save Mode B draft selecting unifi_wan while UniFi unconfigured -> POST /check reports DDNS_UNIFI_UNCONFIGURED
    _setup_managed_draft(env, ddns_ip_source="unifi_wan", ddns_unifi_wan="wan1")
    cf = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    env["app"].state.ddns_manager._adapter_factory = lambda prov, creds: create_dns_provider_adapter(
        prov, creds, transport=cf.transport()
    )
    r_chk_unconf = client.post("/api/remote-access/check", headers=headers, json={})
    assert r_chk_unconf.status_code == 200
    chk_unconf = r_chk_unconf.json()
    assert any(e["code"] == "DDNS_UNIFI_UNCONFIGURED" for e in chk_unconf["config_errors"])
    assert chk_unconf["unifi_wan_check"]["ok"] is False
    assert chk_unconf["unifi_wan_check"]["error_code"] == "DDNS_UNIFI_UNCONFIGURED"

    # C. Configure unifi.env -> capabilities.unifi_configured flips to True & zero key exposure
    save_unifi_env(
        env["secrets_dir"] / "unifi.env",
        url="https://192.0.2.1",
        api_key=SYNTH_UNIFI_API_KEY,
        site="default",
        verify_ssl=False,
    )
    r_state_unifi = client.get("/api/remote-access", headers=headers)
    assert r_state_unifi.status_code == 200
    assert r_state_unifi.json()["capabilities"]["unifi_configured"] is True
    assert SYNTH_UNIFI_API_KEY not in r_state_unifi.text

    # Inject mock fetcher returning wan1 (public), wan2 (CGNAT), wan4 (down)
    mock_wans_payload = {
        "configured": True,
        "device_name": "Lab-Gateway",
        "wans": [
            {
                "wan_key": "wan1",
                "ifname": "eth4",
                "port_idx": 5,
                "up": True,
                "enable": True,
                "ipv4": PUBLIC_V4_WAN1,
                "ipv4_category": "public",
                "is_public_ipv4": True,
                "ipv6": [PUBLIC_V6_WAN1],
                "is_public_ipv6": True,
                "device_name": "Lab-Gateway",
                "isp_name": "Synth Broadband Alpha",
            },
            {
                "wan_key": "wan2",
                "ifname": "eth3",
                "port_idx": 4,
                "up": True,
                "enable": True,
                "ipv4": "100.64.20.5",
                "ipv4_category": "cgnat",
                "is_public_ipv4": False,
                "ipv6": [],
                "is_public_ipv6": False,
                "device_name": "Lab-Gateway",
                "isp_name": "",
            },
            {
                "wan_key": "wan4",
                "ifname": "eth1",
                "port_idx": 2,
                "up": False,
                "enable": True,
                "ipv4": PUBLIC_V4_WAN2,
                "ipv4_category": "public",
                "is_public_ipv4": True,
                "ipv6": [],
                "is_public_ipv6": False,
                "device_name": "Lab-Gateway",
                "isp_name": "",
            },
        ],
        "fetched_at": datetime(2026, 12, 15, 3, 0, 0, tzinfo=timezone.utc).isoformat(),
    }
    env["app"].state.ddns_manager._unifi_wan_fetcher = lambda _p: mock_wans_payload

    r_wans = client.get("/api/remote-access/managed/unifi-wans", headers=headers)
    assert r_wans.status_code == 200
    assert r_wans.headers.get("Cache-Control") == "no-store"
    wans_json = r_wans.json()
    assert wans_json["ok"] is True
    assert wans_json["configured"] is True
    assert [w["wan_key"] for w in wans_json["wans"]] == ["wan1", "wan2", "wan4"]
    assert SYNTH_UNIFI_API_KEY not in r_wans.text

    # POST /check with online public wan1 -> unifi_wan_check.ok is True
    r_chk_ok = client.post("/api/remote-access/check", headers=headers, json={})
    assert r_chk_ok.status_code == 200
    assert r_chk_ok.json()["unifi_wan_check"]["ok"] is True
    assert not any(e["code"].startswith("DDNS_UNIFI_") for e in r_chk_ok.json()["config_errors"])

    # POST /check with CGNAT wan2 -> DDNS_UNIFI_WAN_NOT_PUBLIC
    _setup_managed_draft(env, ddns_ip_source="unifi_wan", ddns_unifi_wan="wan2")
    r_chk_cgnat = client.post("/api/remote-access/check", headers=headers, json={})
    assert any(e["code"] == "DDNS_UNIFI_WAN_NOT_PUBLIC" for e in r_chk_cgnat.json()["config_errors"])

    # POST /check with offline wan4 -> DDNS_UNIFI_WAN_DOWN
    _setup_managed_draft(env, ddns_ip_source="unifi_wan", ddns_unifi_wan="wan4")
    r_chk_down = client.post("/api/remote-access/check", headers=headers, json={})
    assert any(e["code"] == "DDNS_UNIFI_WAN_DOWN" for e in r_chk_down.json()["config_errors"])

    # CSRF check on PUT /api/remote-access via cookie session without X-PolicyGate-CSRF
    r_login = client.post("/api/auth/login", json={"token": ADMIN_SECRET})
    assert r_login.status_code == 200
    rev = client.get("/api/remote-access", headers=headers).json()["draft"]["revision"]
    r_csrf = client.put(
        "/api/remote-access",
        headers={"If-Match": f'"{rev}"'},
        json={
            "enabled": False,
            "mode": "managed",
            "fqdn": "home.example.com",
            "families": ["ipv4"],
            "ddns_enabled": True,
            "ddns_ttl": 600,
            "ddns_ip_source": "unifi_wan",
            "ddns_unifi_wan": "wan1",
            "cert_source": {"provider": "cloudflare"},
            "endpoints": [],
            "grants": [],
        },
    )
    assert r_csrf.status_code == 403
    assert r_csrf.json()["code"] == "RA_CSRF_REJECTED"

    # D. Full-chain UNIFI_API_KEY zero-leak scan on API error, DDNS sync, disk files, and logs
    def _exploding_fetcher(_p: Path) -> dict[str, Any]:
        raise RuntimeError(f"UniFi HTTP 500 Authorization X-API-KEY={SYNTH_UNIFI_API_KEY}")

    env["app"].state.ddns_manager._unifi_wan_fetcher = _exploding_fetcher
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        r_err_wans = client.get("/api/remote-access/managed/unifi-wans", headers=headers)
        r_err_chk = client.post("/api/remote-access/check", headers=headers, json={})
        r_err_sync = client.post("/api/remote-access/managed/ddns/sync", headers=headers, json={})

    assert r_err_wans.status_code == 200
    assert r_err_wans.json()["ok"] is False
    assert r_err_wans.json()["error_code"] == "DDNS_UNIFI_API_ERROR"
    assert SYNTH_UNIFI_API_KEY not in r_err_wans.text
    assert SYNTH_UNIFI_API_KEY not in r_err_chk.text
    assert SYNTH_UNIFI_API_KEY not in r_err_sync.text

    # Check all remote-access persisted files on disk contain ZERO UNIFI_API_KEY
    ra_dir = env["secrets_dir"] / "remote-access"
    for fpath in ra_dir.rglob("*"):
        if fpath.is_file():
            content = fpath.read_text(encoding="utf-8", errors="ignore")
            assert SYNTH_UNIFI_API_KEY not in content, f"Leaked UNIFI_API_KEY in {fpath}"

    # Check captured logs contain ZERO UNIFI_API_KEY
    for record in caplog.records:
        assert SYNTH_UNIFI_API_KEY not in record.getMessage()


# ---------------- 5. R1-Review P1 Regression Tests ----------------


def test_p1_1_strict_unifi_bool_parsing_and_success_text_redaction(tmp_path: Path):
    # Direct unit checks for _parse_unifi_bool
    for falsy in (False, 0, -1, 2, "false", "False", "FALSE", "0", "no", "NO", "off", "down", "disabled", "up", "enabled", "", "   "):
        assert _parse_unifi_bool(falsy, default=True) is False, f"expected {falsy!r} -> False"
        assert _parse_unifi_bool(falsy, default=False) is False
    for truthy in (True, 1, "true", "True", "1", "yes", "on"):
        assert _parse_unifi_bool(truthy, default=False) is True, f"expected {truthy!r} -> True"
    assert _parse_unifi_bool(None, default=True) is True
    assert _parse_unifi_bool(None, default=False) is False

    # UniFi response with string "false"/"0"/"no"/"" flags and echoed API key + control chars in text fields
    env_path = tmp_path / "unifi_p1_1.env"
    save_unifi_env(
        env_path,
        url="https://192.0.2.1",
        api_key=SYNTH_UNIFI_API_KEY,
        site="default",
        verify_ssl=False,
    )

    device_payload = {
        "meta": {"rc": "ok"},
        "data": [
            {
                "type": "udm",
                "name": f"Lab-GW\r\n{SYNTH_UNIFI_API_KEY}\x00\x1b[31m",
                "wan1": {
                    "ifname": f"eth4\n{SYNTH_UNIFI_API_KEY}",
                    "port_idx": 5,
                    "up": "false",
                    "enable": "true",
                    "ip": PUBLIC_V4_WAN1,
                },
                "wan2": {
                    "ifname": "eth3\x07",
                    "port_idx": 4,
                    "up": "true",
                    "enable": "false",
                    "ip": PUBLIC_V4_WAN2,
                    "isp_name": f"ISP-{SYNTH_UNIFI_API_KEY}\r\nCarrier",
                },
                "wan3": {
                    "ifname": "eth2",
                    "up": "0",
                    "enable": "no",
                    "ip": PUBLIC_V4_WAN1,
                },
                "wan4": {
                    "ifname": "eth1",
                    "up": "",
                    "enable": "",
                    "ip": PUBLIC_V4_WAN1,
                },
            }
        ],
    }
    health_payload = {
        "meta": {"rc": "ok"},
        "data": [
            {
                "subsystem": "wan",
                "wan_ip": PUBLIC_V4_WAN1,
                "isp_name": f"HealthISP\t{SYNTH_UNIFI_API_KEY}\x00",
            }
        ],
    }

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/stat/device"):
            return httpx.Response(200, json=device_payload)
        return httpx.Response(200, json=health_payload)

    with httpx.Client(transport=httpx.MockTransport(_handler)) as mock_client:
        res = fetch_unifi_wan_interfaces(env_path, client=mock_client)

    by_key = {w["wan_key"]: w for w in res["wans"]}
    assert by_key["wan1"]["up"] is False
    assert by_key["wan1"]["enable"] is True
    assert by_key["wan2"]["up"] is True
    assert by_key["wan2"]["enable"] is False
    assert by_key["wan3"]["up"] is False
    assert by_key["wan3"]["enable"] is False
    assert by_key["wan4"]["up"] is False
    assert by_key["wan4"]["enable"] is False

    # Zero API key and zero ASCII control chars in all returned text fields
    dumped = json.dumps(res)
    assert SYNTH_UNIFI_API_KEY not in dumped
    for text_val in (
        res["device_name"],
        by_key["wan1"]["ifname"],
        by_key["wan1"]["isp_name"],
        by_key["wan2"]["ifname"],
        by_key["wan2"]["isp_name"],
    ):
        assert SYNTH_UNIFI_API_KEY not in text_val
        assert all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in text_val)

    # DDNSManager also rejects string "false" up/enable directly from custom fetcher
    env = _build_env(tmp_path / "p1_1_ddns", configure_unifi=True)
    cfg = _setup_managed_draft(env, families=["ipv4"], ddns_ip_source="unifi_wan", ddns_unifi_wan="wan1")
    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._unifi_wan_fetcher = lambda _p: {
        "configured": True,
        "device_name": "Lab-GW",
        "wans": [
            {
                "wan_key": "wan1",
                "ifname": "eth4",
                "port_idx": 5,
                "up": "false",
                "enable": "true",
                "ipv4": PUBLIC_V4_WAN1,
                "ipv4_category": "public",
                "is_public_ipv4": True,
                "ipv6": [],
                "is_public_ipv6": False,
                "device_name": "Lab-GW",
            }
        ],
    }
    res_down = mgr.sync_once(cfg, now=datetime(2026, 12, 15, 5, 0, 0, tzinfo=timezone.utc), config_source="draft")
    assert res_down["ddns_status"]["families"]["ipv4"]["last_error_code"] == "DDNS_UNIFI_WAN_DOWN"


def test_p1_2_source_switch_blocks_fast_path_clears_conflicts_and_forces_two_round_debounce(tmp_path: Path):
    env = _build_env(tmp_path / "p1_2_reverify", configure_unifi=True)
    cfg_pub = _setup_managed_draft(env, families=["ipv4"], ddns_ip_source="public_probe", ddns_unifi_wan="")

    cf = _CloudflareMockBackend(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    mock_driver = _MockWANProbeDriver()
    env["app"].state.gateway_driver = mock_driver
    mgr: DDNSManager = env["app"].state.ddns_manager
    mgr._adapter_factory = lambda prov, creds: create_dns_provider_adapter(prov, creds, transport=cf.transport())
    mgr._unifi_wan_fetcher = lambda _p: {
        "configured": True,
        "device_name": "Lab-GW",
        "wans": [
            {
                "wan_key": "wan1",
                "ifname": "eth4",
                "port_idx": 5,
                "up": True,
                "enable": True,
                "ipv4": PUBLIC_V4_WAN1,
                "ipv4_category": "public",
                "is_public_ipv4": True,
                "ipv6": [],
                "is_public_ipv6": False,
                "device_name": "Lab-GW",
            },
            {
                "wan_key": "wan2",
                "ifname": "eth3",
                "port_idx": 4,
                "up": True,
                "enable": True,
                "ipv4": PUBLIC_V4_WAN1,  # Deliberately identical IP to test fast-path block!
                "ipv4_category": "public",
                "is_public_ipv4": True,
                "ipv6": [],
                "is_public_ipv6": False,
                "device_name": "Lab-GW",
            },
        ],
        "fetched_at": datetime(2026, 12, 15, 6, 0, 0, tzinfo=timezone.utc).isoformat(),
    }

    t0 = datetime(2026, 12, 15, 6, 0, 0, tzinfo=timezone.utc)
    # 1. Sync on public_probe with PUBLIC_V4_WAN1
    mock_driver.probe_response = {
        "ok": True,
        "ipv4": {
            "candidate_ip": PUBLIC_V4_WAN1,
            "sources_succeeded": 3,
            "sources_agreed": 3,
            "sources_total": 3,
            "local_cgnat_detected": False,
            "evidence_level": "consensus_public",
        },
        "ipv6": {"candidate_ip": "", "evidence_level": "unavailable"},
    }
    mgr.sync_once(cfg_pub, now=t0, config_source="draft")
    r_synced = mgr.sync_once(cfg_pub, now=t0 + timedelta(seconds=70), config_source="draft")
    assert r_synced["wrote_any"] is True
    owned_id = r_synced["ddns_status"]["families"]["ipv4"]["owned_record_id"]
    assert cf.write_count == 1

    # 2. Switch to unifi_wan/wan1 returning the EXACT SAME IP PUBLIC_V4_WAN1:
    #    MUST NOT take fast path on round 1 -> must require 2-round debounce!
    cfg_w1 = _setup_managed_draft(env, families=["ipv4"], ddns_ip_source="unifi_wan", ddns_unifi_wan="wan1")
    r_w1_r1 = mgr.sync_once(cfg_w1, now=t0 + timedelta(seconds=450), config_source="draft")
    v4_r1 = r_w1_r1["ddns_status"]["families"]["ipv4"]
    assert r_w1_r1["synced_any"] is False
    assert r_w1_r1["wrote_any"] is False
    assert v4_r1["status"] == "idle"
    assert v4_r1["consecutive_hits"] == 1
    assert v4_r1["source_reverify_required"] is True
    assert v4_r1["owned_record_id"] == owned_id

    # Round 2 (>=60s) completes debounce and clears source_reverify_required (unchanged remote -> 0 extra writes)
    r_w1_r2 = mgr.sync_once(cfg_w1, now=t0 + timedelta(seconds=520), config_source="draft")
    v4_r2 = r_w1_r2["ddns_status"]["families"]["ipv4"]
    assert r_w1_r2["synced_any"] is True
    assert v4_r2["status"] == "synced"
    assert v4_r2["source_reverify_required"] is False
    assert v4_r2["owned_record_id"] == owned_id
    assert cf.write_count == 1

    # 3. External modification puts wan1 into paused_conflict with conflicts populated
    cf.records["z1"][0]["content"] = PUBLIC_V4_WAN2
    r_conflict = mgr.sync_once(cfg_w1, now=t0 + timedelta(seconds=600), verify_remote=True, config_source="draft")
    assert r_conflict["ddns_status"]["families"]["ipv4"]["status"] == "paused_conflict"
    assert len(r_conflict["ddns_status"]["families"]["ipv4"]["conflicts"]) == 1

    # 4. Switch wan1 -> wan2 (same IP) and call with allow_takeover=True & verify_remote=True immediately:
    #    MUST clear stale conflicts AND block skip_debounce_for_takeover on round 1!
    cfg_w2 = _setup_managed_draft(env, families=["ipv4"], ddns_ip_source="unifi_wan", ddns_unifi_wan="wan2")
    r_w2_r1 = mgr.sync_once(
        cfg_w2,
        allow_takeover=True,
        verify_remote=True,
        now=t0 + timedelta(seconds=650),
        config_source="draft",
    )
    v4_w2_r1 = r_w2_r1["ddns_status"]["families"]["ipv4"]
    assert r_w2_r1["wrote_any"] is False
    assert cf.write_count == 1
    assert v4_w2_r1["status"] == "idle"
    assert v4_w2_r1["conflicts"] == []
    assert v4_w2_r1["consecutive_hits"] == 1
    assert v4_w2_r1["source_reverify_required"] is True

    # Round 2 (>=60s) on wan2 completes 2-round debounce, writes takeover smoothly, clears flag!
    r_w2_r2 = mgr.sync_once(
        cfg_w2,
        allow_takeover=True,
        verify_remote=True,
        now=t0 + timedelta(seconds=720),
        config_source="draft",
    )
    v4_w2_r2 = r_w2_r2["ddns_status"]["families"]["ipv4"]
    assert r_w2_r2["wrote_any"] is True
    assert cf.write_count == 2
    assert v4_w2_r2["status"] == "synced"
    assert v4_w2_r2["source_reverify_required"] is False
    assert v4_w2_r2["owned_record_id"] == owned_id


def test_r2_strict_bool_allowlist_and_post_strip_secret_redaction(tmp_path: Path):
    # 1. Strict allowlist semantics for _parse_unifi_bool (Fail-Closed on unexpected ints/strings/types)
    assert _parse_unifi_bool(None, default=True) is True
    assert _parse_unifi_bool(None, default=False) is False
    assert _parse_unifi_bool(True, default=False) is True
    assert _parse_unifi_bool(False, default=True) is False
    assert _parse_unifi_bool(1, default=False) is True
    for bad_int in (0, -1, 2, 100):
        assert _parse_unifi_bool(bad_int, default=True) is False, f"int {bad_int!r} must be False"
    for allowed_str in ("true", "True", " TRUE ", "1", " 1 ", "yes", "YES", "on", "On"):
        assert _parse_unifi_bool(allowed_str, default=False) is True, f"str {allowed_str!r} must be True"
    for rejected_str in ("false", "0", "no", "off", "", "   ", "up", "enabled", "2", "-1", "y", "t"):
        assert _parse_unifi_bool(rejected_str, default=True) is False, f"str {rejected_str!r} must be False"
    for non_primitive in (0.5, 1.0, 0.0, {}, {"up": True}, [], [1], ("true",), object()):
        assert _parse_unifi_bool(non_primitive, default=True) is False, f"type {type(non_primitive).__name__} must Fail-Closed"

    # 2. _sanitize_unifi_text redacts BEFORE and AFTER control-char/NUL stripping
    split_nul = f"GW-{SYNTH_UNIFI_API_KEY[:8]}\x00{SYNTH_UNIFI_API_KEY[8:]}"
    sanitized_nul = _sanitize_unifi_text(split_nul, SYNTH_UNIFI_API_KEY)
    assert SYNTH_UNIFI_API_KEY not in sanitized_nul
    assert sanitized_nul == "GW-***"

    split_multi_ctrl = f"eth4-{SYNTH_UNIFI_API_KEY[:5]}\x00{SYNTH_UNIFI_API_KEY[5:12]}\x07\x1b{SYNTH_UNIFI_API_KEY[12:]}"
    sanitized_multi = _sanitize_unifi_text(split_multi_ctrl, SYNTH_UNIFI_API_KEY)
    assert SYNTH_UNIFI_API_KEY not in sanitized_multi
    assert sanitized_multi == "eth4-***"

    special_key = "SYNTH+KEY/9f=8e"
    from urllib.parse import quote
    encoded_special = quote(special_key, safe="")
    split_encoded = f"isp-{encoded_special[:7]}\x00{encoded_special[7:]}-end"
    sanitized_encoded = _sanitize_unifi_text(split_encoded, special_key)
    assert special_key not in sanitized_encoded
    assert encoded_special not in sanitized_encoded
    assert sanitized_encoded == "isp-***-end"

    # 3. End-to-end fetch_unifi_wan_interfaces with NUL-split API key & non-allowlisted bool types
    env_path = tmp_path / "unifi_r2.env"
    save_unifi_env(
        env_path,
        url="https://192.0.2.1",
        api_key=SYNTH_UNIFI_API_KEY,
        site="default",
        verify_ssl=False,
    )
    device_payload = {
        "meta": {"rc": "ok"},
        "data": [
            {
                "type": "udm",
                "name": f"Lab-{SYNTH_UNIFI_API_KEY[:10]}\x00{SYNTH_UNIFI_API_KEY[10:]}",
                "wan1": {
                    "ifname": f"eth4-{SYNTH_UNIFI_API_KEY[:6]}\x00{SYNTH_UNIFI_API_KEY[6:]}",
                    "port_idx": 5,
                    "up": 2,          # non-1 int -> False
                    "enable": 0.5,    # float -> False
                    "ip": PUBLIC_V4_WAN1,
                },
                "wan2": {
                    "ifname": "eth3",
                    "port_idx": 4,
                    "up": {},         # dict -> False
                    "enable": "up",   # non-allowlisted str -> False
                    "ip": PUBLIC_V4_WAN2,
                },
                "wan3": {
                    "ifname": "eth2",
                    "port_idx": 3,
                    "up": 1,          # allowlisted int 1 -> True
                    "enable": "on",   # allowlisted str "on" -> True
                    "ip": PUBLIC_V4_WAN1,
                },
            }
        ],
    }
    health_payload = {
        "meta": {"rc": "ok"},
        "data": [
            {
                "subsystem": "wan",
                "wan_ip": PUBLIC_V4_WAN1,
                "isp_name": f"ISP-{SYNTH_UNIFI_API_KEY[:4]}\x00{SYNTH_UNIFI_API_KEY[4:]}",
            }
        ],
    }

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/stat/device"):
            return httpx.Response(200, json=device_payload)
        return httpx.Response(200, json=health_payload)

    with httpx.Client(transport=httpx.MockTransport(_handler)) as mock_client:
        res = fetch_unifi_wan_interfaces(env_path, client=mock_client)

    by_key = {w["wan_key"]: w for w in res["wans"]}
    assert by_key["wan1"]["up"] is False
    assert by_key["wan1"]["enable"] is False
    assert by_key["wan2"]["up"] is False
    assert by_key["wan2"]["enable"] is False
    assert by_key["wan3"]["up"] is True
    assert by_key["wan3"]["enable"] is True

    dumped = json.dumps(res)
    assert SYNTH_UNIFI_API_KEY not in dumped
    assert res["device_name"] == "Lab-***"
    assert by_key["wan1"]["ifname"] == "eth4-***"
    assert by_key["wan1"]["isp_name"] == "ISP-***"
