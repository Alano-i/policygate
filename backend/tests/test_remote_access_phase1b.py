"""Phase 1B-Core Remote Access comprehensive test suite.

Covers:
1. Three-protocol (Trojan / VMess / Hysteria2) sing-box server inbound rendering across 1.12.25 & 1.14.9,
   zero legacy sniff fields, zero-user listener suppression, and strong with_quic build-tag gating.
2. Dual-layer ACL enforcement (fixed post-adapter rule order, normal-only sniff scoping, protected-address reject,
   domain_regex reject, lan_only vs lan_direct_exit strict expanded public unicast prefixes, catch-all reject)
   plus policygate-dataplane.sh IPv6 TUN fix and optional inet policygate_ra_acl packet filter.
3. Clash (Mihomo) & Surge bidirectional linking: all 3 protocols, 🏠 Home creation/safe merge/fallback+DIRECT
   conflict warning (without silently overwriting 💼 Office/🔧 测服 or falling back to DIRECT), IPv6 IP-CIDR6,
   home-wg coexistence, zero cross-device secret leak, and 100% byte-identical disabled baseline.
4. Panel POST /api/remote-access/check (gateway preflight + conflicts + port-forwarding guide),
   SSRF-locked POST /api/remote-access/probe (4-tier honest status), cached diagnostics attachment,
   and legacy vmess-in read-only sanitized inventory + takeover anti-resurrection.
"""
from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import yaml
from fastapi.testclient import TestClient

from app.compiler import compile_policy
from app.config import BACKEND_ROOT, DEFAULT_DELAY_TEST_URL, Settings
from app.gateway_driver import NativeAgentDriver
from app.main import create_app
from app.remote_access import (
    RemoteAccessCertSource,
    RemoteAccessConfigV1,
    RemoteAccessEndpoint,
    RemoteAccessGrant,
    RemoteAccessLegacyTakeover,
    classify_dns_answers_ssrf_safe,
    inspect_legacy_vmess_inbound,
)
from app.renderer import Renderer
from conftest import (
    SYNTHETIC_CLIENT_OVERLAY,
    SYNTHETIC_HOME_WG,
    SYNTHETIC_NODES,
    SYNTHETIC_POLICY_YAML,
    SYNTHETIC_SINGBOX_OVERLAY,
)

ADMIN_SECRET = "synth-admin-token-phase1b-xyz"
CTL_SECRET = "synth-gateway-ctl-token-phase1b-xyz"
DATAPLANE_SCRIPT = str(BACKEND_ROOT.parent / "gateway" / "scripts" / "policygate-dataplane.sh")


def _parse_sse(text: str) -> list[tuple[str, dict[str, Any]]]:
    events: list[tuple[str, dict[str, Any]]] = []
    cur_event = ""
    cur_data: list[str] = []
    for line in text.splitlines():
        if line.startswith("event: "):
            cur_event = line[7:].strip()
        elif line.startswith("data: "):
            cur_data.append(line[6:])
        elif line == "" and cur_event:
            events.append((cur_event, json.loads("\n".join(cur_data))))
            cur_event = ""
            cur_data = []
    return events


def _build_env(
    root: Path,
    *,
    singbox_overlay: dict[str, Any] | None = None,
    client_overlay: dict[str, Any] | None = None,
    overlay_filename: str = "singbox-overlay.json",
    gateway_ctl_socket: str = "/run/policygate/test-gateway-ctl.sock",
    gateway_ctl_token: str = CTL_SECRET,
) -> dict[str, Any]:
    data_dir = root / "data"
    secrets_dir = root / "secrets"
    data_dir.mkdir(parents=True, exist_ok=True)
    secrets_dir.mkdir(parents=True, exist_ok=True)

    (data_dir / "policy.yaml").write_text(SYNTHETIC_POLICY_YAML, encoding="utf-8")
    (secrets_dir / "nodes.json").write_text(json.dumps({"nodes": SYNTHETIC_NODES}), encoding="utf-8")
    (secrets_dir / overlay_filename).write_text(
        json.dumps(singbox_overlay if singbox_overlay is not None else SYNTHETIC_SINGBOX_OVERLAY),
        encoding="utf-8",
    )
    (secrets_dir / "client-overlay.json").write_text(
        json.dumps(client_overlay if client_overlay is not None else SYNTHETIC_CLIENT_OVERLAY),
        encoding="utf-8",
    )
    (secrets_dir / "home-wg.json").write_text(json.dumps(SYNTHETIC_HOME_WG), encoding="utf-8")
    (secrets_dir / "tokens.json").write_text(
        json.dumps({"tokens": [{"id": "default", "name": "default", "token": "gen-sub-tok-1b", "enabled": True}]}),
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
        admin_auth_token=ADMIN_SECRET,
        ruleset_auto_refresh=False,
        vps_auto_refresh=False,
        sub_auto_refresh=False,
        traffic_collector_enabled=False,
        gateway_driver="native_agent",
        gateway_ctl_socket=gateway_ctl_socket,
        gateway_ctl_token=gateway_ctl_token,
        gateway_api_url="http://127.0.0.1:9095",
    )
    app = create_app(settings)
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {ADMIN_SECRET}"}
    return {
        "app": app,
        "client": client,
        "settings": settings,
        "data_dir": data_dir,
        "secrets_dir": secrets_dir,
        "headers": headers,
    }


def _compiled_rules_and_proxies() -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    policy = yaml.safe_load(SYNTHETIC_POLICY_YAML)
    compiled = compile_policy(policy)
    assert compiled.ok
    proxies = [n["outbound"] for n in SYNTHETIC_NODES if n["enabled"]]
    return compiled.rules_json, proxies, policy["devices"]


class _MockGateway1B:
    """In-memory mock of Phase 1B gateway-ctl UDS endpoints."""

    def __init__(self, *, tags: list[str] | None = None) -> None:
        self.tags = list(tags) if tags is not None else ["with_quic", "with_utls", "with_clash_api"]
        self.active_sha256 = ""
        self.generation = ""
        self.applied_at = ""
        self.last_singbox_json = ""
        self.preflight_calls: list[dict[str, Any]] = []
        self.validate_calls: list[dict[str, Any]] = []
        self.apply_calls: list[dict[str, Any]] = []
        self.probe_calls: list[str] = []
        self.probe_leaf_sha = "a" * 64

    def get_remote_access_status(self) -> dict[str, Any]:
        return {
            "ok": True,
            "contract_version": "phase1b",
            "managed_remote_access_supported": True,
            "ready": True,
            "singbox_running": True,
            "apply_in_progress": False,
            "generation": self.generation,
            "active_sha256": self.active_sha256,
            "applied_at": self.applied_at,
            "singbox_tags": list(self.tags),
            "installed_chain_path": "/secrets/tls/active/chain.pem",
            "installed_key_path": "/secrets/tls/active/key.pem",
            "error_code": "",
        }

    def get_gateway_info(self) -> dict[str, Any]:
        return {
            "ok": True,
            "singbox": {"version": "1.14.9", "tags": list(self.tags)},
            "network_mode": "pbr_return",
            "proxy_engine": "tproxy",
        }

    def validate_remote_config(self, singbox_json: str, **kwargs: Any) -> tuple[str, str]:
        self.validate_calls.append({"config_json": singbox_json, **kwargs})
        return "ok", "原生网关 sing-box 1.14.9 校验通过"

    def apply_config_detailed(self, singbox_json: str, **kwargs: Any) -> dict[str, Any]:
        import hashlib

        self.apply_calls.append({"config_json": singbox_json, **kwargs})
        self.last_singbox_json = singbox_json
        self.active_sha256 = hashlib.sha256(singbox_json.encode("utf-8")).hexdigest()
        self.generation = str(kwargs.get("generation") or "")
        self.applied_at = datetime.now(timezone.utc).isoformat()
        return {
            "ok": True,
            "applied": True,
            "rolled_back": False,
            "status_code": 200,
            "active_sha256": self.active_sha256,
            "generation": self.generation,
            "applied_at": self.applied_at,
            "pid": 2026,
            "error_code": "",
            "detail": "ok",
            "transport_uncertain": False,
        }

    def preflight_remote_access(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.preflight_calls.append(payload)
        has_hy2 = any(ep.get("protocol") == "hysteria2" for ep in payload.get("endpoints") or [])
        quic_ok = "with_quic" in self.tags
        if has_hy2 and not quic_ok:
            return {
                "ok": False,
                "error_code": "RA_QUIC_TAG_MISSING",
                "quic_supported": False,
                "quic_required": True,
                "cert": {"valid": True, "leaf_sha256": self.probe_leaf_sha, "status": "ok", "days_remaining": 60},
                "ports": [],
            }
        return {
            "ok": True,
            "error_code": "",
            "singbox_version": "1.14.9",
            "singbox_tags": list(self.tags),
            "quic_supported": quic_ok,
            "quic_required": has_hy2,
            "cert": {
                "valid": True,
                "leaf_sha256": self.probe_leaf_sha,
                "subject_cn": payload.get("fqdn"),
                "san_dns": [payload.get("fqdn")],
                "days_remaining": 62,
                "status": "ok",
            },
            "installed_chain_path": "/secrets/tls/active/chain.pem",
            "installed_key_path": "/secrets/tls/active/key.pem",
            "cert_generation": "cert-20261214120000-aabbccdd",
            "ports": [
                {"endpoint_id": ep["id"], "available": True, "owned_by_ra": False}
                for ep in payload.get("endpoints") or []
            ],
        }

    def probe_remote_access_endpoint(self, endpoint_id: str) -> dict[str, Any]:
        self.probe_calls.append(endpoint_id)
        return {
            "ok": True,
            "endpoint_id": endpoint_id,
            "tag": f"ra-{endpoint_id}",
            "protocol": "trojan",
            "listen": "192.0.2.10",
            "listen_port": 24443,
            "fqdn": "home.example.test",
            "handshake_ok": True,
            "leaf_sha256": self.probe_leaf_sha,
            "disk_leaf_sha256": self.probe_leaf_sha,
            "matches_disk": True,
            "tls_version": "TLS1.3",
            "latency_ms": 4,
            "error_code": "",
        }


def _bind_gw(gw: _MockGateway1B) -> list[Any]:
    patches = [
        patch.object(NativeAgentDriver, "get_remote_access_status", side_effect=gw.get_remote_access_status),
        patch.object(NativeAgentDriver, "get_gateway_info", side_effect=gw.get_gateway_info),
        patch.object(NativeAgentDriver, "validate_remote_config", side_effect=gw.validate_remote_config),
        patch.object(NativeAgentDriver, "apply_config_detailed", side_effect=gw.apply_config_detailed),
        patch.object(NativeAgentDriver, "preflight_remote_access", side_effect=gw.preflight_remote_access),
        patch.object(NativeAgentDriver, "probe_remote_access_endpoint", side_effect=gw.probe_remote_access_endpoint),
    ]
    for p in patches:
        p.start()
    return patches


# ---------------- 1. Three-Protocol Server Inbounds + Dual-Layer ACL (1.12.25 & 1.14.9) ----------------


@pytest.mark.parametrize("compat_ver", ["1.12.25", "1.14.9"])
def test_three_protocols_and_dual_layer_acl_across_112_and_114(tmp_path: Path, compat_ver: str):
    env = _build_env(tmp_path / f"sb_{compat_ver}")
    store = env["app"].state.store
    renderer = Renderer(BACKEND_ROOT / "engine")
    rules_json, proxies, devices = _compiled_rules_and_proxies()

    # Overlay with legacy sniff=true on tproxy-in so 1.14 adapter auto-generates a sniff route rule
    legacy_sniff_overlay = {
        "inbounds": [
            {"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895, "sniff": True, "sniff_timeout": "300ms"},
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
        ],
        "route_prepend_rules": [{"action": "sniff"}],
        "experimental": {"clash_api": {"external_controller": "127.0.0.1:9095"}},
    }

    cfg = RemoteAccessConfigV1(
        enabled=True,
        mode="external",
        fqdn="home.example.test",
        families=["ipv4", "ipv6"],
        cert_source=RemoteAccessCertSource(
            external_chain_relpath="home/chain.pem",
            external_key_relpath="home/key.pem",
        ),
        endpoints=[
            RemoteAccessEndpoint(
                id="t",
                protocol="trojan",
                bind_address="192.0.2.10",
                listen_port=24443,
                public_port=34443,
                family="ipv4",
                scope="lan_only",
                lan_cidrs=["198.51.100.0/25", "2001:db8:abcd::/48"],
                allowed_ports=[443, 8443],
            ),
            RemoteAccessEndpoint(
                id="v",
                protocol="vmess",
                bind_address="192.0.2.10",
                listen_port=24444,
                public_port=34444,
                family="ipv4",
                scope="lan_only",
                lan_cidrs=["198.51.100.0/25"],
            ),
            RemoteAccessEndpoint(
                id="h",
                protocol="hysteria2",
                bind_address="192.0.2.10",
                listen_port=24445,
                public_port=34445,
                family="ipv4",
                scope="lan_direct_exit",
                lan_cidrs=["198.51.100.0/25"],
            ),
            # Zero-user endpoint: MUST NOT emit inbound listener!
            RemoteAccessEndpoint(
                id="empty",
                protocol="trojan",
                bind_address="192.0.2.10",
                listen_port=24446,
                public_port=34446,
                family="ipv4",
                scope="lan_only",
                lan_cidrs=["198.51.100.0/25"],
            ),
        ],
        grants=[
            RemoteAccessGrant(id="g-t", device_id="mbp", targets=["clash", "surge"], endpoint_id="t", opaque_user_id="ra-u-t", enabled=True),
            RemoteAccessGrant(id="g-v", device_id="mbp", targets=["clash", "surge"], endpoint_id="v", opaque_user_id="ra-u-v", enabled=True),
            RemoteAccessGrant(id="g-h", device_id="phone", targets=["clash"], endpoint_id="h", opaque_user_id="ra-u-h", enabled=True),
            RemoteAccessGrant(id="g-empty-dis", device_id="laptop", targets=["clash"], endpoint_id="empty", opaque_user_id="ra-u-dis", enabled=False),
        ],
    )
    saved = store.remote_access.save_draft(cfg, expected_revision=0)
    mats = store.remote_access.build_render_materials(
        saved,
        cert_chain_path="/secrets/tls/active/chain.pem",
        cert_key_path="/secrets/tls/active/key.pem",
        protected_cidrs=["198.51.100.1/32"],
    )
    assert mats is not None

    compat_obj = {"semver": compat_ver, "tags": ["with_quic", "with_utls"], "tags_known": True}
    rendered, meta = renderer.render_all_with_meta(
        rules_json,
        proxies,
        legacy_sniff_overlay,
        {},
        SYNTHETIC_HOME_WG,
        devices,
        singbox_compat=compat_obj,
        remote_access_materials=mats,
    )
    assert not any(d.get("action") == "block_with_warning" for d in meta.get("degradations") or [])

    sb = json.loads(rendered["singbox"])
    inbounds_by_tag = {ib["tag"]: ib for ib in sb["inbounds"]}

    # Zero-user endpoint MUST NOT exist
    assert "ra-empty" not in inbounds_by_tag
    assert {"ra-t", "ra-v", "ra-h"}.issubset(inbounds_by_tag.keys())

    # Forbidden legacy/unsafe fields NEVER emitted on any managed inbound
    forbidden_fields = {
        "sniff", "sniff_override_destination", "sniff_timeout", "domain_strategy",
        "udp_disable_domain_unmapping", "fallback", "fallback_for_alpn", "masquerade", "obfs",
        "up_mbps", "down_mbps",
    }
    for tag in ("ra-t", "ra-v", "ra-h"):
        ib = inbounds_by_tag[tag]
        assert not (set(ib.keys()) & forbidden_fields), f"Forbidden field found in {tag}: {ib}"
        assert ib["tls"] == {
            "enabled": True,
            "certificate_path": "/secrets/tls/active/chain.pem",
            "key_path": "/secrets/tls/active/key.pem",
        }

    # Exact protocol user shapes
    assert inbounds_by_tag["ra-t"]["type"] == "trojan"
    assert len(inbounds_by_tag["ra-t"]["users"]) == 1
    assert set(inbounds_by_tag["ra-t"]["users"][0].keys()) == {"name", "password"}

    assert inbounds_by_tag["ra-v"]["type"] == "vmess"
    assert inbounds_by_tag["ra-v"]["users"][0]["alterId"] == 0
    assert set(inbounds_by_tag["ra-v"]["users"][0].keys()) == {"name", "uuid", "alterId"}

    assert inbounds_by_tag["ra-h"]["type"] == "hysteria2"
    assert set(inbounds_by_tag["ra-h"]["users"][0].keys()) == {"name", "password"}

    # Outbounds: ra-lan (0x4200=16896) and ra-exit (0x8200=33280)
    obs = {ob["tag"]: ob for ob in sb["outbounds"]}
    assert obs["ra-lan"] == {"type": "direct", "tag": "ra-lan", "routing_mark": 16896}
    assert obs["ra-exit"] == {"type": "direct", "tag": "ra-exit", "routing_mark": 33280}

    # ACL rule order fixed at VERY FRONT (after applySingBoxCompatAdapters!)
    rules = sb["route"]["rules"]
    assert rules[0]["action"] == "reject"
    assert set(rules[0]["inbound"]) == {"ra-t", "ra-v", "ra-h"}
    for must_block in ("192.0.2.10/32", "198.51.100.1/32", "127.0.0.0/8", "169.254.169.254/32", "fe80::/10", "224.0.0.0/4"):
        assert must_block in rules[0]["ip_cidr"]

    assert rules[1] == {"inbound": ["ra-t", "ra-v", "ra-h"], "domain_regex": [".+"], "action": "reject"}

    # Find per-endpoint LAN rules (IPv4 + IPv6 for ra-t with port whitelist)
    ra_t_v4 = next(r for r in rules if r.get("inbound") == ["ra-t"] and r.get("ip_version") == 4 and r.get("outbound") == "ra-lan")
    assert ra_t_v4["auth_user"] == ["ra-u-t"]
    assert ra_t_v4["port"] == [443, 8443]
    assert ra_t_v4["ip_cidr"] == ["198.51.100.0/25"]

    ra_t_v6 = next(r for r in rules if r.get("inbound") == ["ra-t"] and r.get("ip_version") == 6 and r.get("outbound") == "ra-lan")
    assert ra_t_v6["ip_cidr"] == ["2001:db8:abcd::/48"]

    # lan_direct_exit on ra-h: ip_is_private reject BEFORE ra-exit public unicast allow
    priv_rej_idx = next(i for i, r in enumerate(rules) if r.get("inbound") == ["ra-h"] and r.get("ip_is_private") is True and r.get("action") == "reject")
    exit_idx = next(i for i, r in enumerate(rules) if r.get("inbound") == ["ra-h"] and r.get("outbound") == "ra-exit")
    assert priv_rej_idx < exit_idx
    exit_cidrs = rules[exit_idx]["ip_cidr"]
    assert "0.0.0.0/0" not in exit_cidrs
    assert len(exit_cidrs) > 20
    # Verify NO RFC1918 / CGNAT / loopback / link-local / metadata / doc / multicast IP overlaps exit_cidrs!
    must_exclude = [
        ipaddress.ip_address("10.0.0.1"),
        ipaddress.ip_address("100.64.0.1"),
        ipaddress.ip_address("127.0.0.1"),
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("172.16.0.1"),
        ipaddress.ip_address("192.168.1.1"),
        ipaddress.ip_address("198.18.0.1"),
        ipaddress.ip_address("198.51.100.5"),
        ipaddress.ip_address("224.0.0.1"),
    ]
    exit_nets = [ipaddress.ip_network(c) for c in exit_cidrs]
    for bad_ip in must_exclude:
        assert not any(bad_ip in net for net in exit_nets), f"Non-public IP {bad_ip} leaked into ra-exit CIDRs!"
    assert any(ipaddress.ip_address("1.1.1.1") in net for net in exit_nets)
    assert any(ipaddress.ip_address("8.8.8.8") in net for net in exit_nets)

    # Catch-all reject right after ra-exit rule
    catch_all_idx = exit_idx + 1
    assert rules[catch_all_idx] == {"inbound": ["ra-t", "ra-v", "ra-h"], "action": "reject"}

    # Every sniff rule after ACL MUST be scoped strictly to non-ra-* normal inbounds!
    for rule in rules[catch_all_idx + 1 :]:
        if rule.get("action") == "sniff":
            assert rule.get("inbound")
            inb_list = rule["inbound"] if isinstance(rule["inbound"], list) else [rule["inbound"]]
            assert all(not str(t).startswith("ra-") for t in inb_list)


def test_lan_only_omits_ra_exit_and_hysteria2_with_quic_gate_blocks(tmp_path: Path):
    env = _build_env(tmp_path / "quic_gate")
    client, headers = env["client"], env["headers"]
    gw = _MockGateway1B(tags=["with_utls", "with_clash_api"])  # NO with_quic!
    patches = _bind_gw(gw)
    try:
        payload = {
            "expected_revision": 0,
            "enabled": True,
            "mode": "external",
            "fqdn": "home.example.test",
            "families": ["ipv4"],
            "cert_source": {"external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem"},
            "endpoints": [
                {
                    "id": "hy",
                    "protocol": "hysteria2",
                    "bind_address": "192.0.2.10",
                    "listen_port": 24445,
                    "family": "ipv4",
                    "scope": "lan_only",
                    "lan_cidrs": ["198.51.100.0/25"],
                }
            ],
            "grants": [
                {"id": "g-hy", "device_id": "mbp", "targets": ["clash"], "endpoint_id": "hy", "enabled": True}
            ],
        }
        assert client.put("/api/remote-access", json=payload, headers=headers).status_code == 200

        # Preview MUST block with RA_QUIC_TAG_MISSING
        r_prev = client.post("/api/publish/preview", json={"check_remote": False, "check_router": True}, headers=headers)
        assert r_prev.status_code == 200
        res = next(d for ev, d in _parse_sse(r_prev.text) if ev == "result")
        assert res["passed"] is False
        assert res["error_code"] == "RA_QUIC_TAG_MISSING"

        # Now add with_quic tag -> preview passes AND lan_only omits ra-exit!
        gw.tags.append("with_quic")
        r_prev2 = client.post("/api/publish/preview", json={"check_remote": False, "check_router": True}, headers=headers)
        res2 = next(d for ev, d in _parse_sse(r_prev2.text) if ev == "result")
        assert res2["passed"] is True

        # Apply and inspect singbox: no ra-exit outbound
        r_app = client.post(
            "/api/publish/apply",
            json={"message": "Enable hy2 lan_only", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_app = next(d for ev, d in _parse_sse(r_app.text) if ev == "result")
        assert res_app["passed"] is True and res_app["applied"] is True
        sb = json.loads(gw.last_singbox_json)
        assert not any(ob.get("tag") == "ra-exit" for ob in sb["outbounds"])
    finally:
        for p in patches:
            p.stop()


# ---------------- 2. Dataplane Script TUN IPv6 Fix & Optional policygate_ra_acl ----------------


def test_dataplane_tun_ipv6_fix_and_optional_ra_acl_nftables(tmp_path: Path):
    nft_capture = tmp_path / "nft_stdin.txt"
    trace = tmp_path / "trace.txt"
    ip_stub = tmp_path / "ip"
    ip_stub.write_text(
        '#!/bin/sh\n'
        'echo "ip $*" >> "$TRACE"\n'
        'case "$*" in\n'
        '  *"rule del"*) exit 1 ;;\n'
        'esac\n'
        'if [ "$1" = "link" ] && [ "$2" = "show" ]; then exit 0; fi\n'
        'exit 0\n',
        encoding="utf-8",
    )
    ip_stub.chmod(0o700)

    nft_stub = tmp_path / "nft"
    nft_stub.write_text(
        '#!/bin/sh\n'
        'echo "nft $*" >> "$TRACE"\n'
        'if [ "$1" = "-f" ] && [ "$2" = "-" ]; then cat >> "$NFT_CAPTURE"; fi\n'
        'exit 0\n',
        encoding="utf-8",
    )
    nft_stub.chmod(0o700)

    shell_bin = shutil.which("dash") or "sh"

    def _run(action: str, **extra_env: str) -> subprocess.CompletedProcess[str]:
        nft_capture.write_text("", encoding="utf-8")
        trace.write_text("", encoding="utf-8")
        env = {
            **os.environ,
            "PATH": f"{tmp_path}:/usr/bin:/bin",
            "TRACE": str(trace),
            "NFT_CAPTURE": str(nft_capture),
            **extra_env,
        }
        return subprocess.run([shell_bin, DATAPLANE_SCRIPT, action], env=env, capture_output=True, text=True, timeout=5)

    # 1. TUN apply fixes IPv6 leak with `meta nfproto ipv4` and does NOT load policygate_ra_acl by default
    r_tun = _run("apply", GATEWAY_NETWORK_MODE="side_router", GATEWAY_PROXY_ENGINE="tun", GATEWAY_LAN_IFACE="eth0")
    assert r_tun.returncode == 0, r_tun.stderr
    tun_nft = nft_capture.read_text(encoding="utf-8")
    assert "meta nfproto ipv4 meta mark set meta mark | 0x0002 counter" in tun_nft
    assert "policygate_ra_acl" not in tun_nft

    # 2. Optional RA ACL apply generates atomic inet policygate_ra_acl output filter chain
    r_acl = _run(
        "ra-acl-apply",
        GATEWAY_NETWORK_MODE="none",
        GATEWAY_LAN_IP="192.0.2.10",
        GATEWAY_PBR_GW="192.0.2.1",
        GATEWAY_RA_LAN_CIDRS_V4="198.51.100.0/25",
        GATEWAY_RA_LAN_CIDRS_V6="2001:db8:abcd::/48",
        GATEWAY_RA_LAN_PORTS="443,8443",
        GATEWAY_RA_EXIT_ENABLED="1",
        GATEWAY_RA_EXIT_CIDRS_V4="1.0.0.0/8,8.0.0.0/8",
    )
    assert r_acl.returncode == 0, r_acl.stderr
    acl_nft = nft_capture.read_text(encoding="utf-8")
    assert "table inet policygate_ra_acl" in acl_nft
    assert "type filter hook output priority 5; policy accept;" in acl_nft
    assert "meta mark & 0xc000 == 0 return" in acl_nft
    assert "fib daddr type { local, broadcast, anycast, multicast } counter drop" in acl_nft
    assert "169.254.169.254/32" in acl_nft and "192.0.2.10/32" in acl_nft and "192.0.2.1/32" in acl_nft
    assert "meta mark & 0x4200 == 0x4200 meta l4proto { tcp, udp } ip daddr { 198.51.100.0/25 } th dport { 443, 8443 } counter accept" in acl_nft
    assert "meta mark & 0x4200 == 0x4200 meta l4proto { tcp, udp } ip6 daddr { 2001:db8:abcd::/48 } th dport { 443, 8443 } counter accept" in acl_nft
    assert "meta mark & 0x8200 == 0x8200 ip daddr { 10.0.0.0/8" in acl_nft
    assert "meta mark & 0x8200 == 0x8200 meta l4proto { tcp, udp } ip daddr { 1.0.0.0/8, 8.0.0.0/8 } counter accept" in acl_nft
    assert "meta mark & 0xc000 != 0 counter drop" in acl_nft

    # 3. Reject 0.0.0.0/0 and shell injection in RA ACL CIDRs
    r_bad = _run("ra-acl-apply", GATEWAY_NETWORK_MODE="none", GATEWAY_RA_LAN_CIDRS_V4="0.0.0.0/0")
    assert r_bad.returncode != 0
    r_inj = _run("ra-acl-apply", GATEWAY_NETWORK_MODE="none", GATEWAY_RA_LAN_CIDRS_V4="198.51.100.0/25; drop")
    assert r_inj.returncode != 0

    # 4. ra-acl-clear removes ONLY our own table
    r_clr = _run("ra-acl-clear", GATEWAY_NETWORK_MODE="none")
    assert r_clr.returncode == 0
    assert "nft delete table inet policygate_ra_acl" in trace.read_text(encoding="utf-8")


# ---------------- 3. Clash & Surge Bidirectional, 🏠 Home Merge/Conflict, IPv6, Zero Leak & Disabled Regression ----------------


def test_clash_surge_bidirectional_home_merge_conflict_ipv6_isolation_and_disabled_baseline(tmp_path: Path):
    rules_json, proxies, devices = _compiled_rules_and_proxies()
    renderer = Renderer(BACKEND_ROOT / "engine")

    # 0. Disabled state MUST be 100% byte-identical to baseline (no remote_access passed)
    base_rendered = renderer.render_all(
        rules_json, proxies, SYNTHETIC_SINGBOX_OVERLAY, SYNTHETIC_CLIENT_OVERLAY, SYNTHETIC_HOME_WG, devices,
    )
    env_off = _build_env(tmp_path / "off")
    off_mats = env_off["app"].state.store.remote_access.build_render_materials(RemoteAccessConfigV1(enabled=False))
    assert off_mats is None
    off_rendered = renderer.render_all(
        rules_json, proxies, SYNTHETIC_SINGBOX_OVERLAY, SYNTHETIC_CLIENT_OVERLAY, SYNTHETIC_HOME_WG, devices,
        remote_access_materials=off_mats,
    )
    assert off_rendered == base_rendered

    # 1. Test missing 🏠 Home, safe select 🏠 Home merge (with 🏠 WG + 💼 Office), and fallback+DIRECT conflict!
    mbp_t_secret = "SYNTH_MBP_TROJAN_SECRET_AAAA1111"
    mbp_v_uuid = "11112222-3333-4444-8555-666677778888"
    phone_h_secret = "SYNTH_PHONE_HY2_SECRET_BBBB2222"

    env = _build_env(tmp_path / "client_bidir")
    store = env["app"].state.store
    cfg = RemoteAccessConfigV1(
        enabled=True,
        mode="external",
        fqdn="home.example.test",
        families=["ipv4", "ipv6"],
        cert_source=RemoteAccessCertSource(
            external_chain_relpath="home/chain.pem",
            external_key_relpath="home/key.pem",
        ),
        endpoints=[
            RemoteAccessEndpoint(
                id="t", protocol="trojan", bind_address="192.0.2.10", listen_port=24443, public_port=34443,
                family="ipv4", scope="lan_only", lan_cidrs=["198.51.100.0/25", "2001:db8:abcd::/48"],
            ),
            RemoteAccessEndpoint(
                id="v", protocol="vmess", bind_address="192.0.2.10", listen_port=24444, public_port=34444,
                family="ipv4", scope="lan_only", lan_cidrs=["198.51.100.0/25"],
            ),
            RemoteAccessEndpoint(
                id="h", protocol="hysteria2", bind_address="192.0.2.10", listen_port=24445, public_port=34445,
                family="ipv4", scope="lan_direct_exit", lan_cidrs=["198.51.100.0/25"],
            ),
        ],
        grants=[
            RemoteAccessGrant(id="g-mbp-t", device_id="mbp", targets=["clash", "surge"], endpoint_id="t", enabled=True),
            RemoteAccessGrant(id="g-mbp-v", device_id="mbp", targets=["clash", "surge"], endpoint_id="v", enabled=True),
            RemoteAccessGrant(id="g-phone-h", device_id="phone", targets=["clash"], endpoint_id="h", enabled=True),
        ],
    )
    saved = store.remote_access.save_draft(cfg, expected_revision=0)
    by_gid = {g.id: g for g in saved.grants}
    store.remote_access.set_grant_credential(by_gid["g-mbp-t"].credential_ref, mbp_t_secret, protocol="trojan")
    store.remote_access.set_grant_credential(by_gid["g-mbp-v"].credential_ref, mbp_v_uuid, protocol="vmess")
    store.remote_access.set_grant_credential(by_gid["g-phone-h"].credential_ref, phone_h_secret, protocol="hysteria2")
    mats = store.remote_access.build_render_materials(saved)
    assert mats is not None

    # Case A: Missing 🏠 Home -> auto-creates select 🏠 Home with managed proxies + 🏠 WG
    empty_client_ov = {"groups": [], "rules_prepend": [], "nodes": {"clash": [], "surge": []}}
    r_a, meta_a = renderer.render_all_with_meta(
        rules_json, proxies, SYNTHETIC_SINGBOX_OVERLAY, empty_client_ov, SYNTHETIC_HOME_WG, devices,
        remote_access_materials=mats,
    )
    assert not meta_a.get("remote_access_conflicts")

    # Verify ZERO secrets in base clash/surge & ZERO cross-device leak!
    for sec in (mbp_t_secret, mbp_v_uuid, phone_h_secret):
        assert sec not in r_a["clash"]
        assert sec not in r_a["surge"]
    assert phone_h_secret not in r_a["device:mbp:clash"]
    assert phone_h_secret not in r_a["device:mbp:surge"]
    assert mbp_t_secret not in r_a["device:phone:clash"]
    assert mbp_v_uuid not in r_a["device:phone:clash"]

    # Inspect mbp Clash YAML
    mbp_clash = yaml.safe_load(r_a["device:mbp:clash"])
    p_by_name = {p["name"]: p for p in mbp_clash["proxies"]}
    assert p_by_name["Home-t"] == {
        "name": "Home-t", "type": "trojan", "server": "home.example.test", "port": 34443,
        "password": mbp_t_secret, "sni": "home.example.test", "skip-cert-verify": False, "udp": True,
    }
    assert p_by_name["Home-v"] == {
        "name": "Home-v", "type": "vmess", "server": "home.example.test", "port": 34444,
        "uuid": mbp_v_uuid, "alterId": 0, "cipher": "auto", "tls": True,
        "servername": "home.example.test", "skip-cert-verify": False, "udp": True,
    }
    g_by_name = {g["name"]: g for g in mbp_clash["proxy-groups"]}
    assert g_by_name["🏠 Home"]["type"] == "select"
    assert g_by_name["🏠 Home"]["proxies"] == ["Home-t", "Home-v", "🏠 WG"]
    assert mbp_clash["rules"][0] == "DOMAIN,home.example.test,DIRECT"
    assert "IP-CIDR,198.51.100.0/25,🏠 Home,no-resolve" in mbp_clash["rules"]
    assert "IP-CIDR6,2001:db8:abcd::/48,🏠 Home,no-resolve" in mbp_clash["rules"]

    # Inspect mbp Surge INI
    mbp_surge = r_a["device:mbp:surge"]
    assert f"Home-t = trojan, home.example.test, 34443, password={mbp_t_secret}, sni=home.example.test, skip-cert-verify=false" in mbp_surge
    assert f"Home-v = vmess, home.example.test, 34444, username={mbp_v_uuid}, vmess-aead=true, tls=true, sni=home.example.test, skip-cert-verify=false" in mbp_surge
    assert "🏠 Home = select, Home-t, Home-v, 🏠 WG" in mbp_surge
    assert "DOMAIN,home.example.test,DIRECT" in mbp_surge
    assert "IP-CIDR,198.51.100.0/25,🏠 Home,no-resolve" in mbp_surge
    assert "IP-CIDR6,2001:db8:abcd::/48,🏠 Home,no-resolve" in mbp_surge

    # Inspect phone Clash (Hysteria2 + lan_direct_exit MUST NOT alter MATCH!)
    phone_clash = yaml.safe_load(r_a["device:phone:clash"])
    phone_p = {p["name"]: p for p in phone_clash["proxies"]}
    assert phone_p["Home-h"] == {
        "name": "Home-h", "type": "hysteria2", "server": "home.example.test", "port": 34445,
        "password": phone_h_secret, "sni": "home.example.test", "skip-cert-verify": False, "udp": True,
    }
    assert phone_clash["rules"][-1] == "MATCH,🐠 漏网之鱼"

    # Case B: Existing select 🏠 Home + user's 💼 Office -> clean deduplicated merge, 💼 Office untouched
    select_ov = {
        "groups": [
            {"id": "🏠 Home", "type": "select", "children": ["🏠 WG"]},
            {"id": "💼 Office", "type": "select", "children": ["DIRECT"]},
        ],
        "rules_prepend": [{"type": "domain-suffix", "value": "office.example.test", "outbound": "💼 Office"}],
        "nodes": {"clash": [], "surge": []},
    }
    r_b, meta_b = renderer.render_all_with_meta(
        rules_json, proxies, SYNTHETIC_SINGBOX_OVERLAY, select_ov, SYNTHETIC_HOME_WG, devices,
        remote_access_materials=mats,
    )
    assert not meta_b.get("remote_access_conflicts")
    mbp_b = yaml.safe_load(r_b["device:mbp:clash"])
    gb = {g["name"]: g for g in mbp_b["proxy-groups"]}
    assert gb["🏠 Home"] == {"name": "🏠 Home", "type": "select", "proxies": ["Home-t", "Home-v", "🏠 WG"]}
    assert gb["💼 Office"] == {"name": "💼 Office", "type": "select", "proxies": ["DIRECT"]}

    # Case C: Existing fallback 🏠 Home with DIRECT + 💼 Office / 🔧 测服 -> structured conflict, NO silent overwrite, NO DIRECT fallback!
    conflict_ov = {
        "groups": [
            {"id": "🏠 Home", "type": "fallback", "children": ["🏠 WG", "DIRECT"], "interval": "60s"},
            {"id": "💼 Office", "type": "select", "children": ["DIRECT"]},
            {"id": "🔧 测服", "type": "select", "children": ["DIRECT"]},
        ],
        "rules_prepend": [
            {"type": "ip-cidr", "cidr": "198.51.100.0/25", "outbound": "🏠 Home", "no_resolve": True},
        ],
        "nodes": {"clash": [], "surge": []},
    }
    r_c, meta_c = renderer.render_all_with_meta(
        rules_json, proxies, SYNTHETIC_SINGBOX_OVERLAY, conflict_ov, SYNTHETIC_HOME_WG, devices,
        remote_access_materials=mats,
    )
    conflicts = meta_c.get("remote_access_conflicts") or []
    assert any(c.get("code") == "RA_CLIENT_HOME_GROUP_CONFLICT" and c.get("has_direct") is True for c in conflicts)

    mbp_c = yaml.safe_load(r_c["device:mbp:clash"])
    gc = {g["name"]: g for g in mbp_c["proxy-groups"]}
    # Original user groups preserved untouched!
    assert gc["🏠 Home"]["type"] == "fallback"
    assert "Home-t" not in gc["🏠 Home"]["proxies"]
    assert gc["💼 Office"]["proxies"] == ["DIRECT"]
    assert gc["🔧 测服"]["proxies"] == ["DIRECT"]
    # Dedicated safe select group created without DIRECT and receives LAN rules FIRST!
    assert gc["🏠 Home (Remote)"]["type"] == "select"
    assert gc["🏠 Home (Remote)"]["proxies"] == ["Home-t", "Home-v", "🏠 WG"]
    assert "DIRECT" not in gc["🏠 Home (Remote)"]["proxies"]
    assert mbp_c["rules"][0] == "DOMAIN,home.example.test,DIRECT"
    assert mbp_c["rules"][1] == "IP-CIDR,198.51.100.0/25,🏠 Home (Remote),no-resolve"
    assert mbp_c["rules"][2] == "IP-CIDR6,2001:db8:abcd::/48,🏠 Home (Remote),no-resolve"


# ---------------- 4. Panel Check, SSRF-Locked Probe, Port-Forward Guide & Cached Diagnostics ----------------


def test_panel_check_ssrf_locked_probe_and_cached_diagnostics(tmp_path: Path):
    env = _build_env(tmp_path / "api_checks")
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _MockGateway1B()
    patches = _bind_gw(gw)

    try:
        draft_payload = {
            "expected_revision": 0,
            "enabled": True,
            "mode": "external",
            "fqdn": "home.example.test",
            "families": ["ipv4", "ipv6"],
            "cert_source": {"external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem"},
            "endpoints": [
                {
                    "id": "main",
                    "protocol": "trojan",
                    "bind_address": "192.0.2.10",
                    "listen_port": 24443,
                    "public_port": 34443,
                    "family": "ipv4",
                    "scope": "lan_only",
                    "lan_cidrs": ["198.51.100.0/25"],
                },
                {
                    "id": "v6",
                    "protocol": "hysteria2",
                    "bind_address": "2001:db8::10",
                    "listen_port": 24445,
                    "public_port": 24445,
                    "family": "ipv6",
                    "scope": "lan_only",
                    "lan_cidrs": ["2001:db8:abcd::/48"],
                },
            ],
            "grants": [
                {"id": "grant-mbp", "device_id": "mbp", "targets": ["clash", "surge"], "endpoint_id": "main", "enabled": True},
                {"id": "grant-mbp-v6", "device_id": "mbp", "targets": ["clash"], "endpoint_id": "v6", "enabled": True},
            ],
        }
        assert client.put("/api/remote-access", json=draft_payload, headers=headers).status_code == 200

        # 1. POST /api/remote-access/check -> preflight + client conflicts + copyable port-forwarding guide
        r_chk = client.post("/api/remote-access/check", json={"use_active": False, "install_cert": True}, headers=headers)
        assert r_chk.status_code == 200
        chk = r_chk.json()
        assert chk["ok"] is True
        assert chk["gateway_preflight"]["ok"] is True
        assert chk["gateway_preflight"]["cert"]["leaf_sha256"] == gw.probe_leaf_sha
        # SYNTHETIC_CLIENT_OVERLAY has fallback 🏠 Home + DIRECT -> check surfaces structured conflict!
        assert any(c["code"] == "RA_CLIENT_HOME_GROUP_CONFLICT" for c in chk["client_overlay_conflicts"])
        guide = chk["port_forwarding_guide"]
        assert "TCP 34443 → 192.0.2.10:24443" in guide["copyable_text"]
        assert "IPv6 允许入站 UDP → [2001:db8::10]:24445" in guide["copyable_text"]
        assert 8080 in guide["forbidden_management_ports"] and 9095 in guide["forbidden_management_ports"]

        # 2. SSRF-locked POST /api/remote-access/probe:
        # 2a. Arbitrary host/URL rejected with 422
        r_ssrf = client.post(
            "/api/remote-access/probe",
            json={"endpoint_id": "main", "host": "169.254.169.254", "url": "http://127.0.0.1:8080"},
            headers=headers,
        )
        assert r_ssrf.status_code == 422

        # 2b. Unpublished endpoint rejected with 404 before apply
        r_unpub = client.post("/api/remote-access/probe", json={"endpoint_id": "main"}, headers=headers)
        assert r_unpub.status_code == 404

        # Publish & issue a device token
        r_pub = client.post(
            "/api/publish/apply",
            json={"message": "Publish 1B", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_pub = next(d for ev, d in _parse_sse(r_pub.text) if ev == "result")
        assert res_pub["passed"] is True and res_pub["applied"] is True
        store.remote_access.issue_device_token("grant-mbp", "clash")

        # 2c. Probe published endpoint -> 4-tier honest result (public_transport MUST be unverified_externally!)
        with patch("app.routers.remote_access._resolve_fqdn_records_sync", return_value=(["1.1.1.1"], [], None)):
            r_probe = client.post("/api/remote-access/probe", json={"endpoint_id": "main"}, headers=headers)
        assert r_probe.status_code == 200
        pr = r_probe.json()
        assert pr["ok"] is True
        tiers = pr["tiers"]
        assert tiers["local_config"]["status"] == "ok"
        assert tiers["local_config"]["handshake_ok"] is True
        assert tiers["local_config"]["matches_disk"] is True
        assert tiers["dns_and_wan"]["status"] == "ok"
        assert tiers["dns_and_wan"]["resolved_ipv4"] == ["1.1.1.1"]
        assert tiers["public_transport"]["status"] == "unverified_externally"
        assert tiers["public_transport"]["verified_externally"] is False
        assert tiers["device_auth"]["status"] == "ok"
        assert tiers["device_auth"]["active_token_count"] == 1

        # Verify SSRF DNS classification catches IPv4-mapped IPv6 private & CGNAT addresses
        dns_bad = classify_dns_answers_ssrf_safe(
            "home.example.test",
            ["100.64.0.1"],
            ["::ffff:127.0.0.1"],
            configured_families=["ipv4"],
            endpoint_family="ipv4",
        )
        assert dns_bad["has_private_or_special"] is True
        assert dns_bad["family_consistent"] is False

        # 3. POST /api/diagnostics/run attaches cached remote_access summary with ZERO outbound public calls
        with patch("app.diagnostics._check_agh", return_value={"id": "agh", "title": "AGH", "status": "skipped", "latency_ms": 0, "summary": "skip", "details": {}}), \
             patch("app.diagnostics._check_dns_realip", return_value={"id": "dns_realip", "title": "DNS", "status": "skipped", "latency_ms": 0, "summary": "skip", "details": {}}), \
             patch("app.diagnostics._check_gateway_proxy", return_value={"id": "gateway_proxy", "title": "GW", "status": "skipped", "latency_ms": 0, "summary": "skip", "details": {}}), \
             patch("app.diagnostics._check_pbr_return", return_value={"id": "pbr_return", "title": "PBR", "status": "skipped", "latency_ms": 0, "summary": "skip", "details": {}}), \
             patch("app.diagnostics._check_conn_agents", return_value={"id": "conn_agents", "title": "CA", "status": "skipped", "latency_ms": 0, "summary": "skip", "details": {}}):
            r_diag = client.post("/api/diagnostics/run", headers=headers)
        assert r_diag.status_code == 200
        diag = r_diag.json()
        assert diag["remote_access"]["enabled"] is True
        assert diag["remote_access"]["public_network_triggered"] is False
        assert diag["remote_access"]["cached_probe"]["source"] == "probe"
        assert diag["remote_access"]["cached_probe"]["leaf_sha256"] == gw.probe_leaf_sha
    finally:
        for p in patches:
            p.stop()


# ---------------- 5. Legacy vmess-in Sanitized Inventory & Smooth Takeover Anti-Resurrection ----------------


def test_legacy_vmess_inventory_sanitized_and_takeover_prevents_resurrection(tmp_path: Path):
    legacy_uuid = "99998888-7777-4666-8555-444433332222"
    momo_overlay = {
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
            {
                "type": "vmess",
                "tag": "vmess-in",
                "listen": "192.0.2.10",
                "listen_port": 24444,
                "sniff": True,
                "users": [{"name": "legacy-user", "uuid": legacy_uuid, "alterId": 0}],
                "tls": {
                    "enabled": True,
                    "certificate_path": "/etc/momo/cert.pem",
                    "key_path": "/etc/momo/key.pem",
                },
            },
        ],
        "experimental": {"clash_api": {"external_controller": "127.0.0.1:9095"}},
    }
    env = _build_env(
        tmp_path / "legacy_takeover",
        singbox_overlay=momo_overlay,
        overlay_filename="singbox-momo-overlay.json",
    )
    client, headers = env["client"], env["headers"]
    gw = _MockGateway1B()
    patches = _bind_gw(gw)
    try:
        # 1. GET /api/remote-access/legacy-import returns sanitized summary (NEVER leaks legacy_uuid!)
        r_inv = client.get("/api/remote-access/legacy-import", headers=headers)
        assert r_inv.status_code == 200
        assert legacy_uuid not in r_inv.text
        inv = r_inv.json()
        assert inv["found"] is True
        assert inv["overlay_file"] == "singbox-momo-overlay.json"
        assert len(inv["inbounds"]) == 1
        item = inv["inbounds"][0]
        assert item["tag"] == "vmess-in"
        assert item["listen_port"] == 24444
        assert item["user_count"] == 1
        assert item["tls_enabled"] is True
        assert item["has_legacy_sniff"] is True
        assert item["has_nonzero_alter_id"] is False
        assert item["strategy"] == "isomorphic_takeover"
        src_fp = item["source_fingerprint"]
        assert len(src_fp) == 64

        # Check parallel_migration recommendation on plaintext / non-zero alterId / WS inbound
        unsafe_inv = inspect_legacy_vmess_inbound(
            {
                "inbounds": [
                    {
                        "type": "vmess",
                        "tag": "vmess-in",
                        "listen": "192.0.2.10",
                        "listen_port": 24444,
                        "users": [{"name": "u", "uuid": legacy_uuid, "alterId": 64}],
                        "transport": {"type": "ws", "path": "/ws"},
                    }
                ]
            }
        )
        assert legacy_uuid not in json.dumps(unsafe_inv)
        assert unsafe_inv["inbounds"][0]["strategy"] == "parallel_migration"
        assert unsafe_inv["inbounds"][0]["has_nonzero_alter_id"] is True

        # 2. Takeover reusing port 24444: replaces vmess-in ONCE with ra-vmess (no duplicate, no port collision!)
        takeover_payload = {
            "expected_revision": 0,
            "enabled": True,
            "mode": "external",
            "fqdn": "home.example.test",
            "families": ["ipv4"],
            "cert_source": {"external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem"},
            "endpoints": [
                {
                    "id": "vmess",
                    "protocol": "vmess",
                    "bind_address": "192.0.2.10",
                    "listen_port": 24444,
                    "public_port": 24444,
                    "family": "ipv4",
                    "scope": "lan_only",
                    "lan_cidrs": ["198.51.100.0/25"],
                }
            ],
            "grants": [
                {"id": "g-v", "device_id": "mbp", "targets": ["clash"], "endpoint_id": "vmess", "enabled": True}
            ],
            "legacy_takeover": {
                "taken_over": True,
                "source_tag": "vmess-in",
                "source_fingerprint": src_fp,
                "strategy": "isomorphic_takeover",
                "suppress_legacy_inbound": True,
            },
        }
        r_put = client.put("/api/remote-access", json=takeover_payload, headers=headers)
        assert r_put.status_code == 200
        rev1 = r_put.json()["draft"]["revision"]

        r_apply1 = client.post(
            "/api/publish/apply",
            json={"message": "Takeover vmess-in", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res1 = next(d for ev, d in _parse_sse(r_apply1.text) if ev == "result")
        assert res1["passed"] is True and res1["applied"] is True
        sb1 = json.loads(gw.last_singbox_json)
        tags1 = [ib["tag"] for ib in sb1["inbounds"]]
        assert "vmess-in" not in tags1
        assert tags1.count("ra-vmess") == 1
        assert legacy_uuid not in gw.last_singbox_json

        # 3. Disable remote access (even omitting legacy_takeover) -> suppression MUST persist so vmess-in NEVER resurrects!
        disable_payload = {
            "expected_revision": rev1,
            "enabled": False,
            "mode": "external",
            "fqdn": "home.example.test",
            "families": ["ipv4"],
            "cert_source": {"external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem"},
            "endpoints": [],
            "grants": [],
        }
        r_dis = client.put("/api/remote-access", json=disable_payload, headers=headers)
        assert r_dis.status_code == 200
        assert r_dis.json()["draft"]["legacy_takeover"]["taken_over"] is True
        assert r_dis.json()["draft"]["legacy_takeover"]["source_tag"] == "vmess-in"

        r_apply2 = client.post(
            "/api/publish/apply",
            json={"message": "Disable RA after takeover", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res2 = next(d for ev, d in _parse_sse(r_apply2.text) if ev == "result")
        assert res2["passed"] is True and res2["applied"] is True
        sb2 = json.loads(gw.last_singbox_json)
        tags2 = [ib["tag"] for ib in sb2["inbounds"]]
        assert "vmess-in" not in tags2
        assert "ra-vmess" not in tags2
        assert "mixed-in" in tags2
        assert legacy_uuid not in gw.last_singbox_json
    finally:
        for p in patches:
            p.stop()


# ---------------- 6. R1-Review P1 #1, #5, #6, #7, #8, #9 Targeted Regression Tests ----------------


def test_p1_1_and_p1_5_draft_check_stage_only_apply_binds_cert_and_forwards_legacy_takeover(tmp_path: Path):
    """P1 #1 + #5: draft check defaults install_cert=False, forwards verified legacy_takeover,
    preview stages cert & passes cert_binding to validate (never apply), apply binds exact staged cert_binding."""
    legacy_uuid = "11223344-5566-4777-8888-99aabbccddee"
    momo_overlay = {
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
            {
                "type": "vmess",
                "tag": "vmess-in",
                "listen": "192.0.2.10",
                "listen_port": 24444,
                "users": [{"name": "legacy-user", "uuid": legacy_uuid, "alterId": 0}],
                "tls": {"enabled": True, "certificate_path": "/etc/momo/c.pem", "key_path": "/etc/momo/k.pem"},
            },
        ],
        "experimental": {"clash_api": {"external_controller": "127.0.0.1:9095"}},
    }
    env = _build_env(tmp_path / "p1_1_5", singbox_overlay=momo_overlay, overlay_filename="singbox-momo-overlay.json")
    client, headers = env["client"], env["headers"]
    gw = _MockGateway1B()
    patches = _bind_gw(gw)
    try:
        src_fp = client.get("/api/remote-access/legacy-import", headers=headers).json()["inbounds"][0]["source_fingerprint"]
        payload = {
            "expected_revision": 0,
            "enabled": True,
            "mode": "external",
            "fqdn": "draft-b.example.test",
            "families": ["ipv4"],
            "cert_source": {"external_chain_relpath": "b/chain.pem", "external_key_relpath": "b/key.pem"},
            "endpoints": [
                {
                    "id": "vmess",
                    "protocol": "vmess",
                    "bind_address": "192.0.2.10",
                    "listen_port": 24444,
                    "public_port": 24444,
                    "family": "ipv4",
                    "scope": "lan_only",
                    "lan_cidrs": ["198.51.100.0/25"],
                }
            ],
            "grants": [{"id": "g-v", "device_id": "mbp", "targets": ["clash"], "endpoint_id": "vmess", "enabled": True}],
            "legacy_takeover": {
                "taken_over": True,
                "source_tag": "vmess-in",
                "source_fingerprint": src_fp,
                "strategy": "isomorphic_takeover",
                "suppress_legacy_inbound": True,
            },
        }
        assert client.put("/api/remote-access", json=payload, headers=headers).status_code == 200

        # 1. Default POST /api/remote-access/check sends install_cert=False AND verified legacy_takeover metadata
        r_chk = client.post("/api/remote-access/check", json={}, headers=headers)
        assert r_chk.status_code == 200 and r_chk.json()["ok"] is True
        assert len(gw.preflight_calls) == 1
        pf_chk = gw.preflight_calls[0]
        assert pf_chk["install_cert"] is False
        assert pf_chk["legacy_takeover"] == {
            "taken_over": True,
            "source_tag": "vmess-in",
            "source_protocol": "vmess",
            "source_bind_address": "192.0.2.10",
            "source_listen_port": 24444,
            "suppress_legacy_inbound": True,
        }

        # 2. Preview stages candidate cert and passes cert_binding to validate_remote_config (NEVER calls apply!)
        r_prev = client.post("/api/publish/preview", json={"check_remote": False, "check_router": True}, headers=headers)
        res_prev = next(d for ev, d in _parse_sse(r_prev.text) if ev == "result")
        assert res_prev["passed"] is True and res_prev["applied"] is False
        assert len(gw.apply_calls) == 0
        assert gw.preflight_calls[-1]["install_cert"] is True
        assert gw.preflight_calls[-1]["legacy_takeover"]["source_tag"] == "vmess-in"
        assert gw.validate_calls[-1]["cert_binding"] == {
            "mode": "external",
            "generation": "cert-20261214120000-aabbccdd",
            "fqdn": "draft-b.example.test",
            "external_chain_relpath": "b/chain.pem",
            "external_key_relpath": "b/key.pem",
        }

        # 3. Apply passes exact draft-bound cert_binding into apply_config_detailed
        r_app = client.post(
            "/api/publish/apply",
            json={"message": "Bind cert", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_app = next(d for ev, d in _parse_sse(r_app.text) if ev == "result")
        assert res_app["passed"] is True and res_app["applied"] is True
        assert gw.apply_calls[-1]["cert_binding"] == {
            "mode": "external",
            "generation": "cert-20261214120000-aabbccdd",
            "fqdn": "draft-b.example.test",
            "external_chain_relpath": "b/chain.pem",
            "external_key_relpath": "b/key.pem",
        }
    finally:
        for p in patches:
            p.stop()


def test_p1_6_legacy_takeover_verifies_type_and_fingerprint_refuses_blind_delete(tmp_path: Path):
    """P1 #6: legacy_takeover MUST match BOTH type=vmess AND source_fingerprint; reusing vmess-in tag for a new
    mixed inbound or modified vmess inbound MUST NOT silently delete it and MUST report RA_LEGACY_TAKEOVER_MISMATCH."""
    legacy_uuid = "22334455-6677-4888-9999-aabbccddeeff"
    orig_overlay = {
        "inbounds": [
            {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
            {
                "type": "vmess",
                "tag": "vmess-in",
                "listen": "192.0.2.10",
                "listen_port": 24444,
                "users": [{"name": "old-u", "uuid": legacy_uuid, "alterId": 0}],
                "tls": {"enabled": True, "certificate_path": "/etc/momo/c.pem", "key_path": "/etc/momo/k.pem"},
            },
        ],
        "experimental": {"clash_api": {"external_controller": "127.0.0.1:9095"}},
    }
    env = _build_env(tmp_path / "p1_6", singbox_overlay=orig_overlay, overlay_filename="singbox-momo-overlay.json")
    client, headers = env["client"], env["headers"]
    store = env["app"].state.store
    gw = _MockGateway1B()
    patches = _bind_gw(gw)
    try:
        src_fp = client.get("/api/remote-access/legacy-import", headers=headers).json()["inbounds"][0]["source_fingerprint"]
        takeover_payload = {
            "expected_revision": 0,
            "enabled": True,
            "mode": "external",
            "fqdn": "home.example.test",
            "families": ["ipv4"],
            "cert_source": {"external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem"},
            "endpoints": [
                {
                    "id": "vmess",
                    "protocol": "vmess",
                    "bind_address": "192.0.2.10",
                    "listen_port": 24444,
                    "family": "ipv4",
                    "scope": "lan_only",
                    "lan_cidrs": ["198.51.100.0/25"],
                }
            ],
            "grants": [{"id": "g-v", "device_id": "mbp", "targets": ["clash"], "endpoint_id": "vmess", "enabled": True}],
            "legacy_takeover": {
                "taken_over": True,
                "source_tag": "vmess-in",
                "source_fingerprint": src_fp,
                "strategy": "isomorphic_takeover",
                "suppress_legacy_inbound": True,
            },
        }
        assert client.put("/api/remote-access", json=takeover_payload, headers=headers).status_code == 200

        # Replace vmess-in in overlay with a BRAND-NEW mixed inbound reusing tag "vmess-in"!
        reused_mixed_overlay = {
            "inbounds": [
                {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
                {"type": "mixed", "tag": "vmess-in", "listen": "127.0.0.1", "listen_port": 17891},
            ],
            "experimental": {"clash_api": {"external_controller": "127.0.0.1:9095"}},
        }
        (env["secrets_dir"] / "singbox-momo-overlay.json").write_text(json.dumps(reused_mixed_overlay), encoding="utf-8")

        # 1. /api/remote-access/check reports RA_LEGACY_TAKEOVER_MISMATCH
        r_chk = client.post("/api/remote-access/check", json={}, headers=headers)
        assert r_chk.status_code == 200
        assert r_chk.json()["ok"] is False
        assert r_chk.json()["error_code"] == "RA_LEGACY_TAKEOVER_MISMATCH"

        # 2. /api/publish/preview refuses to silently delete the new mixed inbound
        r_prev = client.post("/api/publish/preview", json={"check_remote": False, "check_router": True}, headers=headers)
        res_prev = next(d for ev, d in _parse_sse(r_prev.text) if ev == "result")
        assert res_prev["passed"] is False and res_prev["error_code"] == "RA_LEGACY_TAKEOVER_MISMATCH"

        # 3. Direct JS Renderer ALSO refuses to silently delete the reused mixed inbound OR modified vmess inbound
        rules_json, proxies, devices = _compiled_rules_and_proxies()
        renderer = Renderer(BACKEND_ROOT / "engine")
        mats = store.remote_access.build_render_materials(store.remote_access.load_draft())
        with pytest.raises(RuntimeError, match="类型不匹配"):
            renderer.render_all_with_meta(
                rules_json, proxies, reused_mixed_overlay, {}, SYNTHETIC_HOME_WG, devices, remote_access_materials=mats
            )

        modified_vmess_overlay = {
            "inbounds": [
                {
                    "type": "vmess",
                    "tag": "vmess-in",
                    "listen": "192.0.2.10",
                    "listen_port": 24499,  # changed port -> fingerprint mismatch!
                    "users": [{"name": "new-u", "uuid": legacy_uuid, "alterId": 0}],
                }
            ],
        }
        with pytest.raises(RuntimeError, match="指纹不匹配"):
            renderer.render_all_with_meta(
                rules_json, proxies, modified_vmess_overlay, {}, SYNTHETIC_HOME_WG, devices, remote_access_materials=mats
            )
    finally:
        for p in patches:
            p.stop()


def test_p1_7_protocol_switch_trojan_to_vmess_reprovisions_valid_uuid_preserving_old_cred(tmp_path: Path):
    """P1 #7: Switching endpoint protocol (Trojan <-> VMess) forces credential compatibility check,
    provisions a fresh credential_ref with valid UUIDv4 / random password, preserves old credential_ref
    for rollback, and fails closed in both Python and JS on any non-UUID VMess credential."""
    from app.remote_access import RemoteAccessError, is_valid_uuid_str

    env = _build_env(tmp_path / "p1_7")
    client, headers = env["client"], env["headers"]
    store = env["app"].state.store
    gw = _MockGateway1B()
    patches = _bind_gw(gw)
    try:
        # 1. Create Trojan endpoint + grant -> Trojan password credential provisioned
        trojan_payload = {
            "expected_revision": 0,
            "enabled": True,
            "mode": "external",
            "fqdn": "home.example.test",
            "families": ["ipv4"],
            "cert_source": {"external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem"},
            "endpoints": [
                {
                    "id": "main",
                    "protocol": "trojan",
                    "bind_address": "192.0.2.10",
                    "listen_port": 24443,
                    "public_port": 34443,
                    "family": "ipv4",
                    "scope": "lan_only",
                    "lan_cidrs": ["198.51.100.0/25"],
                }
            ],
            "grants": [
                {"id": "g-mbp", "device_id": "mbp", "targets": ["clash", "surge"], "endpoint_id": "main", "enabled": True}
            ],
        }
        r1 = client.put("/api/remote-access", json=trojan_payload, headers=headers)
        assert r1.status_code == 200
        d1 = store.remote_access.load_draft()
        old_cred_ref = d1.grants[0].credential_ref
        old_secret = store.remote_access.get_credential_secret(old_cred_ref)
        assert old_secret and not is_valid_uuid_str(old_secret)

        # 2. Switch endpoint protocol Trojan -> VMess keeping same grant id
        vmess_payload = json.loads(json.dumps(trojan_payload))
        vmess_payload["expected_revision"] = d1.revision
        vmess_payload["endpoints"][0]["protocol"] = "vmess"
        r2 = client.put("/api/remote-access", json=vmess_payload, headers=headers)
        assert r2.status_code == 200
        d2 = store.remote_access.load_draft()
        new_cred_ref = d2.grants[0].credential_ref
        new_secret = store.remote_access.get_credential_secret(new_cred_ref)
        assert new_cred_ref != old_cred_ref
        assert is_valid_uuid_str(new_secret)
        # Old Trojan credential MUST still exist intact on disk for rollback!
        assert store.remote_access.get_credential_secret(old_cred_ref) == old_secret

        # Publish VMess and verify valid UUID in sing-box, Clash, and Surge
        r_app = client.post(
            "/api/publish/apply",
            json={"message": "Switch to VMess", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_app = next(d for ev, d in _parse_sse(r_app.text) if ev == "result")
        assert res_app["passed"] is True and res_app["applied"] is True
        sb = json.loads(gw.last_singbox_json)
        ra_ib = next(ib for ib in sb["inbounds"] if ib["tag"] == "ra-main")
        assert ra_ib["type"] == "vmess" and is_valid_uuid_str(ra_ib["users"][0]["uuid"])

        # 3. Switch back VMess -> Trojan: allocates another new credential_ref with random password (not UUID)
        back_payload = json.loads(json.dumps(trojan_payload))
        back_payload["expected_revision"] = d2.revision
        r3 = client.put("/api/remote-access", json=back_payload, headers=headers)
        assert r3.status_code == 200
        d3 = store.remote_access.load_draft()
        third_cred_ref = d3.grants[0].credential_ref
        third_secret = store.remote_access.get_credential_secret(third_cred_ref)
        assert third_cred_ref not in {old_cred_ref, new_cred_ref}
        assert third_secret and not is_valid_uuid_str(third_secret)
        assert store.remote_access.get_credential_secret(new_cred_ref) == new_secret

        # 4. Fail-closed check: tampered non-UUID secret on VMess rejected by BOTH build_render_materials AND generator.js
        tampered_cfg = d2.model_copy(deep=True)
        tampered_cfg.grants[0].credential_ref = old_cred_ref  # Trojan password bound to VMess endpoint!
        with pytest.raises(RemoteAccessError) as exc_info:
            store.remote_access.build_render_materials(tampered_cfg)
        assert exc_info.value.code == "RA_CREDENTIAL_PROTOCOL_MISMATCH"

        rules_json, proxies, devices = _compiled_rules_and_proxies()
        renderer = Renderer(BACKEND_ROOT / "engine")
        bad_js_mats = {
            "server": {
                "enabled": True,
                "fqdn": "home.example.test",
                "cert_chain_path": "/secrets/tls/active/chain.pem",
                "cert_key_path": "/secrets/tls/active/key.pem",
                "protected_cidrs": [],
                "endpoints": [
                    {
                        "id": "main",
                        "tag": "ra-main",
                        "protocol": "vmess",
                        "bind_address": "192.0.2.10",
                        "listen_port": 24443,
                        "family": "ipv4",
                        "scope": "lan_only",
                        "lan_cidrs": ["198.51.100.0/25"],
                        "allowed_ports": [],
                        "users": [{"name": "ra-u-x", "secret": "NOT-A-VALID-UUID-PASSWORD"}],
                    }
                ],
            },
            "devices": {},
        }
        with pytest.raises(RuntimeError, match="UUID"):
            renderer.render_all_with_meta(
                rules_json, proxies, SYNTHETIC_SINGBOX_OVERLAY, {}, SYNTHETIC_HOME_WG, devices, remote_access_materials=bad_js_mats
            )
    finally:
        for p in patches:
            p.stop()


def test_p1_8_clash_and_surge_same_name_overlay_proxy_auto_renames_and_publishes(tmp_path: Path):
    """P1 #8: Existing overlay Clash/Surge node named Home-main with SAME server/port/type but DIFFERENT password
    MUST preserve user node, auto-allocate unique managed name 'Home-main (Managed)', and pass full publish."""
    user_manual_pass = "USER_EXISTING_MANUAL_PASSWORD_999"
    clashing_client_ov = {
        "groups": [{"id": "🏠 Home", "type": "select", "children": ["Home-main", "🏠 WG"]}],
        "rules_prepend": [],
        "nodes": {
            "clash": [
                {
                    "name": "Home-main",
                    "type": "trojan",
                    "server": "home.example.test",
                    "port": 34443,
                    "password": user_manual_pass,
                    "sni": "home.example.test",
                    "skip-cert-verify": False,
                    "udp": True,
                }
            ],
            "surge": [
                {
                    "name": "Home-main",
                    "line": f"Home-main = trojan, home.example.test, 34443, password={user_manual_pass}, sni=home.example.test, skip-cert-verify=false",
                }
            ],
        },
    }
    env = _build_env(tmp_path / "p1_8", client_overlay=clashing_client_ov)
    client, headers = env["client"], env["headers"]
    store = env["app"].state.store
    gw = _MockGateway1B()
    patches = _bind_gw(gw)
    try:
        payload = {
            "expected_revision": 0,
            "enabled": True,
            "mode": "external",
            "fqdn": "home.example.test",
            "families": ["ipv4"],
            "cert_source": {"external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem"},
            "endpoints": [
                {
                    "id": "main",
                    "protocol": "trojan",
                    "bind_address": "192.0.2.10",
                    "listen_port": 24443,
                    "public_port": 34443,
                    "family": "ipv4",
                    "scope": "lan_only",
                    "lan_cidrs": ["198.51.100.0/25"],
                }
            ],
            "grants": [
                {"id": "g-mbp", "device_id": "mbp", "targets": ["clash", "surge"], "endpoint_id": "main", "enabled": True}
            ],
        }
        assert client.put("/api/remote-access", json=payload, headers=headers).status_code == 200

        # Publish MUST succeed (NEVER blocked by reverse integrity check!)
        r_app = client.post(
            "/api/publish/apply",
            json={"message": "Publish with same-name overlay proxy", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_app = next(d for ev, d in _parse_sse(r_app.text) if ev == "result")
        assert res_app["passed"] is True and res_app["applied"] is True, res_app["errors"]
        conflicts = res_app.get("remote_access_conflicts") or []
        assert any(
            c.get("code") == "RA_CLIENT_PROXY_NAME_CONFLICT" and c.get("resolved_name") == "Home-main (Managed)"
            for c in conflicts
        )

        # Inspect published device Clash & Surge artifacts from active generation
        active_gen = store.remote_access.load_active_record()["active_generation"]
        mbp_clash_raw = store.remote_access.read_generation_artifact(active_gen, "clash", "mbp")
        mbp_surge_raw = store.remote_access.read_generation_artifact(active_gen, "surge", "mbp")
        assert mbp_clash_raw and mbp_surge_raw

        mbp_clash = yaml.safe_load(mbp_clash_raw)
        by_name = {p["name"]: p for p in mbp_clash["proxies"]}
        assert by_name["Home-main"]["password"] == user_manual_pass
        assert "Home-main (Managed)" in by_name
        assert by_name["Home-main (Managed)"]["password"] != user_manual_pass
        home_g = next(g for g in mbp_clash["proxy-groups"] if g["name"] == "🏠 Home")
        assert "Home-main (Managed)" in home_g["proxies"]
        assert "Home-main" in home_g["proxies"]

        assert f"Home-main = trojan, home.example.test, 34443, password={user_manual_pass}" in mbp_surge_raw
        assert "Home-main (Managed) = trojan, home.example.test, 34443," in mbp_surge_raw
    finally:
        for p in patches:
            p.stop()


def test_p1_9_disabled_state_preserves_ef7b20e_output_except_probe_urls(tmp_path: Path):
    """Preserve every unrelated byte, including IPv6 CIDRs and duplicate rules, with remote access off."""
    head_gen_src = subprocess.check_output(
        ["git", "-C", str(BACKEND_ROOT.parent), "show", "ef7b20e:backend/engine/generator.js"],
        text=True,
    )
    head_bridge_src = subprocess.check_output(
        ["git", "-C", str(BACKEND_ROOT.parent), "show", "ef7b20e:backend/engine/render_bridge.js"],
        text=True,
    )
    head_engine_dir = tmp_path / "head_engine"
    head_engine_dir.mkdir(parents=True, exist_ok=True)
    (head_engine_dir / "generator.js").write_text(head_gen_src, encoding="utf-8")
    (head_engine_dir / "render_bridge.js").write_text(head_bridge_src, encoding="utf-8")

    tricky_client_overlay = {
        "groups": [
            {"id": "🏠 Home", "type": "fallback", "children": ["🏠 WG", "DIRECT"], "interval": "60s"},
            {"id": "💼 Office", "type": "select", "children": ["DIRECT"]},
        ],
        "rules_prepend": [
            {"type": "domain", "value": "dup.example.test", "outbound": "DIRECT"},
            {"type": "domain", "value": "dup.example.test", "outbound": "DIRECT"},
            {"type": "ip-cidr", "cidr": "2001:db8:cafe::/48", "outbound": "🏠 Home", "no_resolve": True},
        ],
        "nodes": {"clash": [], "surge": []},
        "surge": {
            "extra_rules_prepend": [
                "DOMAIN,surge-dup.example.test,DIRECT",
                "DOMAIN,surge-dup.example.test,DIRECT",
            ]
        },
    }

    rules_json, proxies, devices = _compiled_rules_and_proxies()
    head_renderer = Renderer(head_engine_dir)
    cur_renderer = Renderer(BACKEND_ROOT / "engine")

    head_out = head_renderer.render_all(
        rules_json, proxies, SYNTHETIC_SINGBOX_OVERLAY, tricky_client_overlay, SYNTHETIC_HOME_WG, devices,
    )
    cur_out = cur_renderer.render_all(
        rules_json, proxies, SYNTHETIC_SINGBOX_OVERLAY, tricky_client_overlay, SYNTHETIC_HOME_WG, devices,
        remote_access_materials=None,
    )
    assert set(cur_out.keys()) == set(head_out.keys())
    for k in sorted(head_out.keys()):
        expected = head_out[k].replace("http://www.gstatic.com/generate_204", DEFAULT_DELAY_TEST_URL)
        if k == "singbox":
            # The two built-in urltests used to rely on the core's implicit default.
            for interval in ("10m", "5m"):
                line = f'      "interval": "{interval}",'
                assert expected.count(line) == 1
                expected = expected.replace(line, f'      "url": "{DEFAULT_DELAY_TEST_URL}",\n{line}')
        assert cur_out[k] == expected, f"Disabled-state output diverged from ef7b20e on target {k!r}"


# ---------------- 7. R2-Review Final 4 P1 Regression Tests ----------------


def test_r2_p1_2_mode_a_requires_cert_source_and_cert_binding(tmp_path: Path):
    """R2 P1 #2: Mode A enabled MUST require non-empty cert_source paths (PUT switching to domain B omitting
    cert_source MUST fail 422), and publish MUST fail closed when cert_source or staged cert_binding is missing."""
    env = _build_env(tmp_path / "r2_p1_2")
    client, headers = env["client"], env["headers"]
    store = env["app"].state.store
    gw = _MockGateway1B()
    patches = _bind_gw(gw)
    try:
        # 1. Publish Domain A with complete cert_source
        payload_a = {
            "expected_revision": 0,
            "enabled": True,
            "mode": "external",
            "fqdn": "domain-a.example.test",
            "families": ["ipv4"],
            "cert_source": {"external_chain_relpath": "a/chain.pem", "external_key_relpath": "a/key.pem"},
            "endpoints": [
                {
                    "id": "main",
                    "protocol": "trojan",
                    "bind_address": "192.0.2.10",
                    "listen_port": 24443,
                    "family": "ipv4",
                    "scope": "lan_only",
                    "lan_cidrs": ["198.51.100.0/25"],
                }
            ],
            "grants": [
                {"id": "g-mbp", "device_id": "mbp", "targets": ["clash"], "endpoint_id": "main", "enabled": True}
            ],
        }
        r_a = client.put("/api/remote-access", json=payload_a, headers=headers)
        assert r_a.status_code == 200
        rev_a = r_a.json()["draft"]["revision"]

        # 2. Switch to Domain B while OMITTING cert_source -> MUST be rejected with 422!
        payload_b_no_cert = {
            "expected_revision": rev_a,
            "enabled": True,
            "mode": "external",
            "fqdn": "domain-b.example.test",
            "families": ["ipv4"],
            "endpoints": payload_a["endpoints"],
            "grants": payload_a["grants"],
        }
        r_b_missing = client.put("/api/remote-access", json=payload_b_no_cert, headers=headers)
        assert r_b_missing.status_code == 422

        # Also reject empty relpaths explicitly
        payload_b_empty = {**payload_b_no_cert, "cert_source": {"external_chain_relpath": "", "external_key_relpath": ""}}
        r_b_empty = client.put("/api/remote-access", json=payload_b_empty, headers=headers)
        assert r_b_empty.status_code == 422

        # 3. If gateway preflight returns empty cert_generation while active managed TLS listeners are rendered ->
        # publish MUST fail closed with RA_CERT_BINDING_REQUIRED and NEVER call apply_config_detailed!
        def _preflight_no_gen(_payload: dict[str, Any]) -> dict[str, Any]:
            return {
                "ok": True,
                "singbox_version": "1.14.9",
                "singbox_tags": ["with_quic", "with_utls"],
                "quic_supported": True,
                "cert": {"valid": True, "leaf_sha256": gw.probe_leaf_sha, "status": "ok", "days_remaining": 60},
                "installed_chain_path": "/secrets/tls/active/chain.pem",
                "installed_key_path": "/secrets/tls/active/key.pem",
                "cert_generation": "",  # missing staged cert gen!
                "ports": [],
            }

        with patch.object(NativeAgentDriver, "preflight_remote_access", side_effect=_preflight_no_gen):
            r_app = client.post(
                "/api/publish/apply",
                json={"message": "Missing cert binding", "check_remote": False, "check_router": True, "reload_gateway": True},
                headers=headers,
            )
        res_app = next(d for ev, d in _parse_sse(r_app.text) if ev == "result")
        assert res_app["passed"] is False
        assert res_app["applied"] is False
        assert res_app["error_code"] == "RA_CERT_BINDING_REQUIRED"
        assert len(gw.apply_calls) == 0
    finally:
        for p in patches:
            p.stop()


def test_r2_p1_4_same_port_managed_endpoint_rename_preflight_and_publish(tmp_path: Path):
    """R2 P1 #4: Renaming an active managed endpoint (ra-main -> ra-renamed) on the exact same
    (protocol, bind_address, listen_port) passes complete-candidate preflight and publishes cleanly."""
    env = _build_env(tmp_path / "r2_p1_4")
    client, headers = env["client"], env["headers"]
    gw = _MockGateway1B()
    patches = _bind_gw(gw)
    try:
        # 1. Publish initial endpoint id="main" on 192.0.2.10:24443
        p1 = {
            "expected_revision": 0,
            "enabled": True,
            "mode": "external",
            "fqdn": "home.example.test",
            "families": ["ipv4"],
            "cert_source": {"external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem"},
            "endpoints": [
                {
                    "id": "main",
                    "protocol": "trojan",
                    "bind_address": "192.0.2.10",
                    "listen_port": 24443,
                    "family": "ipv4",
                    "scope": "lan_only",
                    "lan_cidrs": ["198.51.100.0/25"],
                }
            ],
            "grants": [
                {"id": "g-mbp", "device_id": "mbp", "targets": ["clash"], "endpoint_id": "main", "enabled": True}
            ],
        }
        r1 = client.put("/api/remote-access", json=p1, headers=headers)
        assert r1.status_code == 200
        rev1 = r1.json()["draft"]["revision"]

        r_app1 = client.post(
            "/api/publish/apply",
            json={"message": "Initial ra-main", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_app1.text) if ev == "result")["applied"] is True
        sb1 = json.loads(gw.last_singbox_json)
        assert any(ib["tag"] == "ra-main" for ib in sb1["inbounds"])

        # 2. Rename endpoint id "main" -> "renamed" on the EXACT same (trojan, 192.0.2.10, 24443)
        p2 = {
            **p1,
            "expected_revision": rev1,
            "endpoints": [{**p1["endpoints"][0], "id": "renamed"}],
            "grants": [{**p1["grants"][0], "endpoint_id": "renamed"}],
        }
        r2 = client.put("/api/remote-access", json=p2, headers=headers)
        assert r2.status_code == 200

        # Preflight receives the complete candidate endpoint list (containing only "renamed", not "main")
        r_chk = client.post("/api/remote-access/check", json={}, headers=headers)
        assert r_chk.status_code == 200 and r_chk.json()["ok"] is True
        assert [ep["id"] for ep in gw.preflight_calls[-1]["endpoints"]] == ["renamed"]

        r_app2 = client.post(
            "/api/publish/apply",
            json={"message": "Rename ra-main to ra-renamed", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res2 = next(d for ev, d in _parse_sse(r_app2.text) if ev == "result")
        assert res2["passed"] is True and res2["applied"] is True
        sb2 = json.loads(gw.last_singbox_json)
        tags2 = [ib["tag"] for ib in sb2["inbounds"]]
        assert "ra-renamed" in tags2 and "ra-main" not in tags2
    finally:
        for p in patches:
            p.stop()


# ---------------- 8. R3-Review Final 3 P1 Regression Tests ----------------


def test_r3_p1_1_reapply_with_real_go_uds_sends_active_cert_binding_ignoring_draft(tmp_path: Path):
    """R3 P1 #1: After publishing Mode A TLS ra-main against a REAL Go gateway-ctl UDS server,
    POST /api/publish/reapply MUST return 200 and pass the same-generation ACTIVE cert_binding to BOTH
    /v1/validate and /v1/apply, completely ignoring subsequent draft edits to another domain/cert_source."""
    go_bin = shutil.which("go")
    if not go_bin:
        pytest.skip("go binary not available for real Go UDS fixture")

    harness_dir = tmp_path / "go_uds_harness"
    harness_dir.mkdir(parents=True, exist_ok=True)
    gateway_dir = BACKEND_ROOT.parent / "gateway"
    go_env = {**os.environ, "PG_TEST_UDS_HARNESS_DIR": str(harness_dir)}
    proc = subprocess.Popen(
        [go_bin, "test", "-count=1", "-run", "^TestHelperRunRealUDSGatewayForPython$", "./cmd/gateway-ctl"],
        cwd=str(gateway_dir),
        env=go_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        ready_path = harness_dir / "ready.json"
        deadline = time.monotonic() + 30.0
        while not ready_path.exists():
            if proc.poll() is not None:
                out = proc.stdout.read() if proc.stdout else ""
                pytest.fail(f"Real Go UDS gateway harness exited early ({proc.returncode}): {out}")
            if time.monotonic() > deadline:
                pytest.fail("Timed out waiting for real Go UDS gateway harness ready.json")
            time.sleep(0.05)

        meta = json.loads(ready_path.read_text(encoding="utf-8"))
        uds_sock = str(meta["socket_path"])
        uds_token = str(meta["token"])
        bind_ip = str(meta["bind_ip"])
        listen_port = int(meta["listen_port"])
        domain_a_sha = str(meta["domain_a_leaf_sha256"])
        req_log_path = Path(meta["requests_log_path"])

        env = _build_env(
            tmp_path / "r3_p1_1_panel",
            gateway_ctl_socket=uds_sock,
            gateway_ctl_token=uds_token,
        )
        client, headers = env["client"], env["headers"]
        driver = env["app"].state.gateway_driver

        # 1. Configure & publish Domain A against the REAL Go gateway-ctl UDS server (ZERO mocks!)
        payload_a = {
            "expected_revision": 0,
            "enabled": True,
            "mode": "external",
            "fqdn": "domain-a.example.test",
            "families": ["ipv4"],
            "cert_source": {"external_chain_relpath": "a/chain.pem", "external_key_relpath": "a/key.pem"},
            "endpoints": [
                {
                    "id": "main",
                    "protocol": "trojan",
                    "bind_address": bind_ip,
                    "listen_port": listen_port,
                    "family": "ipv4",
                    "scope": "lan_only",
                    "lan_cidrs": ["198.51.100.0/25"],
                }
            ],
            "grants": [
                {"id": "g-mbp", "device_id": "mbp", "targets": ["clash"], "endpoint_id": "main", "enabled": True}
            ],
        }
        r_put_a = client.put("/api/remote-access", json=payload_a, headers=headers)
        assert r_put_a.status_code == 200, r_put_a.text
        rev_a = r_put_a.json()["draft"]["revision"]

        r_app_a = client.post(
            "/api/publish/apply",
            json={"message": "Publish Domain A", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_app_a = next(d for ev, d in _parse_sse(r_app_a.text) if ev == "result")
        assert res_app_a["passed"] is True and res_app_a["applied"] is True, res_app_a
        live_sha = str(res_app_a["commit_sha"])

        gw_st_before = driver.get_remote_access_status()
        assert gw_st_before["ok"] is True
        assert gw_st_before["contract_version"] == "phase1b"
        assert gw_st_before["cert_status"]["fqdn"] == "domain-a.example.test"
        assert gw_st_before["cert_status"]["leaf_sha256"] == domain_a_sha

        # 2. Mutate DRAFT to Domain B (different FQDN & cert_source) WITHOUT publishing!
        payload_b_draft = {
            **payload_a,
            "expected_revision": rev_a,
            "fqdn": "domain-b.example.test",
            "cert_source": {"external_chain_relpath": "b/chain.pem", "external_key_relpath": "b/key.pem"},
        }
        r_put_b = client.put("/api/remote-access", json=payload_b_draft, headers=headers)
        assert r_put_b.status_code == 200, r_put_b.text

        prior_req_count = len(req_log_path.read_text(encoding="utf-8").splitlines()) if req_log_path.exists() else 0

        # 3. Call POST /api/publish/reapply -> MUST succeed 200 and use ACTIVE Domain A cert_binding, NEVER draft Domain B!
        r_reapply = client.post(f"/api/publish/reapply?sha={live_sha}", headers=headers)
        assert r_reapply.status_code == 200, r_reapply.text
        reapply_body = r_reapply.json()
        assert reapply_body["ok"] is True, reapply_body

        # 4. Inspect real requests captured by Go gateway-ctl UDS server during reapply
        all_reqs = [json.loads(line) for line in req_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        reapply_reqs = all_reqs[prior_req_count:]
        pf_reqs = [r for r in reapply_reqs if r["path"] == "/v1/remote-access/preflight"]
        val_reqs = [r for r in reapply_reqs if r["path"] == "/v1/validate"]
        app_reqs = [r for r in reapply_reqs if r["path"] == "/v1/apply"]

        assert len(pf_reqs) == 1, reapply_reqs
        assert pf_reqs[0]["body"]["fqdn"] == "domain-a.example.test"
        assert pf_reqs[0]["body"]["external_chain_relpath"] == "a/chain.pem"
        assert pf_reqs[0]["body"]["external_key_relpath"] == "a/key.pem"
        assert pf_reqs[0]["body"]["install_cert"] is True

        assert len(val_reqs) == 1 and len(app_reqs) == 1, reapply_reqs
        val_binding = val_reqs[0]["body"].get("cert_binding")
        app_binding = app_reqs[0]["body"].get("cert_binding")
        assert isinstance(val_binding, dict) and val_binding.get("generation"), val_reqs[0]
        assert val_binding == app_binding
        assert val_binding["mode"] == "external"
        assert val_binding["fqdn"] == "domain-a.example.test"
        assert val_binding["external_chain_relpath"] == "a/chain.pem"
        assert val_binding["external_key_relpath"] == "a/key.pem"

        # 5. Gateway active certificate MUST still be Domain A (zero draft pollution!)
        gw_st_after = driver.get_remote_access_status()
        assert gw_st_after["ok"] is True
        assert gw_st_after["cert_status"]["fqdn"] == "domain-a.example.test"
        assert gw_st_after["cert_status"]["leaf_sha256"] == domain_a_sha
    finally:
        (harness_dir / "stop").write_text("stop\n", encoding="utf-8")
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def test_r3_p1_3_legacy_draft_missing_cert_source_readable_fixable_disableable_and_blocked_from_publish(tmp_path: Path):
    """R3 P1 #3: An existing on-disk legacy schema v1 draft with enabled=true, mode=external and empty cert_source
    MUST remain readable via GET /api/remote-access (200 + needs_cert_source=true), allow PUT with valid revision to
    either fill complete cert_source (200) or disable (200), reject enabled PUT without cert_source (422),
    and keep publish strictly blocked with RA_CERT_MISSING."""
    env = _build_env(tmp_path / "r3_p1_3")
    client, headers = env["client"], env["headers"]
    store = env["app"].state.store
    gw = _MockGateway1B()
    patches = _bind_gw(gw)
    try:
        legacy_draft = {
            "schema_version": 1,
            "revision": 3,
            "enabled": True,
            "mode": "external",
            "fqdn": "legacy.example.test",
            "families": ["ipv4"],
            "cert_source": {"external_chain_relpath": "", "external_key_relpath": ""},
            "endpoints": [
                {
                    "id": "main",
                    "protocol": "trojan",
                    "bind_address": "192.0.2.10",
                    "listen_port": 24443,
                    "public_port": 24443,
                    "family": "ipv4",
                    "scope": "lan_only",
                    "lan_cidrs": ["198.51.100.0/25"],
                    "allowed_ports": [],
                }
            ],
            "grants": [
                {
                    "id": "g-legacy",
                    "device_id": "mbp",
                    "targets": ["clash"],
                    "endpoint_id": "main",
                    "opaque_user_id": "ra-u-legacy01",
                    "credential_ref": "cred-legacy01",
                    "enabled": True,
                    "expires_at": None,
                }
            ],
            "legacy_takeover": {
                "taken_over": False,
                "source_tag": "vmess-in",
                "source_fingerprint": "",
                "strategy": "",
                "taken_over_at": None,
                "suppress_legacy_inbound": True,
            },
        }
        store.remote_access.ensure_layout()
        store.remote_access.draft_path.write_text(json.dumps(legacy_draft, indent=2), encoding="utf-8")

        # 1. GET /api/remote-access returns 200 and flags needs_cert_source + RA_CERT_MISSING warning
        r_get = client.get("/api/remote-access", headers=headers)
        assert r_get.status_code == 200, r_get.text
        st = r_get.json()
        assert st["draft"]["revision"] == 3
        assert st["draft"]["enabled"] is True
        assert st["draft"]["needs_cert_source"] is True
        assert st["needs_cert_source"] is True
        assert any(w.get("code") == "RA_CERT_MISSING" for w in st.get("warnings") or [])

        # 2. POST /api/remote-access/check surfaces RA_CERT_MISSING cleanly (without calling gateway preflight with empty paths)
        r_chk = client.post("/api/remote-access/check", json={}, headers=headers)
        assert r_chk.status_code == 200, r_chk.text
        chk = r_chk.json()
        assert chk["ok"] is False
        assert chk["error_code"] == "RA_CERT_MISSING"
        assert len(gw.preflight_calls) == 0

        # 3. Publishing directly WITHOUT filling cert_source MUST still be strictly blocked (preview & apply!)
        r_prev = client.post(
            "/api/publish/preview",
            json={"check_remote": False, "check_router": True},
            headers=headers,
        )
        res_prev = next(d for ev, d in _parse_sse(r_prev.text) if ev == "result")
        assert res_prev["passed"] is False and res_prev["error_code"] == "RA_CERT_MISSING"

        r_app = client.post(
            "/api/publish/apply",
            json={"message": "Should fail missing cert_source", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_app = next(d for ev, d in _parse_sse(r_app.text) if ev == "result")
        assert res_app["passed"] is False and res_app["applied"] is False
        assert res_app["error_code"] == "RA_CERT_MISSING"
        assert len(gw.apply_calls) == 0

        # 4. PUT enabled=true still omitting cert_source MUST be rejected 422
        r_put_bad = client.put(
            "/api/remote-access",
            json={
                "expected_revision": 3,
                "enabled": True,
                "mode": "external",
                "fqdn": "legacy.example.test",
                "families": ["ipv4"],
                "endpoints": legacy_draft["endpoints"],
                "grants": [{"id": "g-legacy", "device_id": "mbp", "targets": ["clash"], "endpoint_id": "main", "enabled": True}],
            },
            headers=headers,
        )
        assert r_put_bad.status_code == 422
        assert r_put_bad.json()["detail"]["code"] == "RA_CERT_MISSING"

        # 5. PUT with correct revision filling complete cert_source paths succeeds 200!
        r_put_fix = client.put(
            "/api/remote-access",
            json={
                "expected_revision": 3,
                "enabled": True,
                "mode": "external",
                "fqdn": "legacy.example.test",
                "families": ["ipv4"],
                "cert_source": {"external_chain_relpath": "legacy/chain.pem", "external_key_relpath": "legacy/key.pem"},
                "endpoints": legacy_draft["endpoints"],
                "grants": [{"id": "g-legacy", "device_id": "mbp", "targets": ["clash"], "endpoint_id": "main", "enabled": True}],
            },
            headers=headers,
        )
        assert r_put_fix.status_code == 200, r_put_fix.text
        fixed_st = r_put_fix.json()
        assert fixed_st["draft"]["revision"] == 4
        assert fixed_st["draft"]["needs_cert_source"] is False
        assert fixed_st["needs_cert_source"] is False
        assert fixed_st["draft"]["cert_source"]["external_chain_relpath"] == "legacy/chain.pem"
        assert fixed_st["draft"]["cert_source"]["external_key_relpath"] == "legacy/key.pem"

        # 6. Re-seed legacy draft (revision 5, missing cert_source) and verify PUT disabling (enabled=false) succeeds 200!
        legacy_draft_rev5 = {**legacy_draft, "revision": 5}
        store.remote_access.draft_path.write_text(json.dumps(legacy_draft_rev5, indent=2), encoding="utf-8")
        assert client.get("/api/remote-access", headers=headers).json()["needs_cert_source"] is True

        r_put_dis = client.put(
            "/api/remote-access",
            json={
                "expected_revision": 5,
                "enabled": False,
                "mode": "external",
                "fqdn": "",
                "families": ["ipv4"],
                "cert_source": {"external_chain_relpath": "", "external_key_relpath": ""},
                "endpoints": [],
                "grants": [],
            },
            headers=headers,
        )
        assert r_put_dis.status_code == 200, r_put_dis.text
        dis_st = r_put_dis.json()
        assert dis_st["draft"]["revision"] == 6
        assert dis_st["draft"]["enabled"] is False
        assert dis_st["needs_cert_source"] is False
    finally:
        for p in patches:
            p.stop()
