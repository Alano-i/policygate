"""Comprehensive unit & integration tests for Phase 2:
- Version-gated DNS 1.14+ enhancements (`dns_optimistic`, `dns_timeout`, `dns_evaluate`)
- LAN device routing (`client_routes`: `source_ip_cidr`, `source_mac_address`, `source_hostname`)
- Non-destructive downgrade, strict blocking, topology warnings, and Clash/Surge isolation.
"""
from __future__ import annotations

import asyncio
import copy
import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.compiler import analyze_conflicts, compile_policy
from app.config import BACKEND_ROOT, Settings
from app.main import create_app
from app.renderer import Renderer
from app.validator import _validate_surge, run_validation_pipeline


def _base_policy() -> dict[str, Any]:
    return {
        "version": 1,
        "settings": {"gh_proxy": ""},
        "regions": {
            "probe_interval": "60s",
            "list": [
                {"name": "🇭🇰 香港", "filter": "(?i)HK|香港"},
                {"name": "🇯🇵 日本", "filter": "(?i)JP|日本"},
            ],
            "auto_interval": "10m",
            "auto_tolerance": 100,
        },
        "scenes": [
            {"name": "🚀 默认代理", "options": ["🇭🇰 香港", "🇯🇵 日本", "🐸 手动选择"]},
            {"name": "📺 流媒体", "options": ["🇯🇵 日本", "🇭🇰 香港", "🚀 默认代理"]},
            {"name": "🐠 漏网之鱼", "options": ["🚀 默认代理", "DIRECT"]},
        ],
        "routes": [
            {"geosite": "youtube", "to": "📺 流媒体"},
            {"geosite": "cn", "to": "DIRECT"},
        ],
        "final": "🐠 漏网之鱼",
        "dns": {
            "servers": {
                "local": {"type": "udp", "server": "223.5.5.5"},
                "public": {"type": "https", "server": "dns.alidns.com", "domain_resolver": "local"},
                "foreign": {"type": "https", "server": "8.8.8.8", "detour": "🚀 默认代理"},
            },
            "rules": [
                {"clash_mode": "direct", "server": "local"},
                {"rule_set": ["geosite-cn"], "server": "local"},
            ],
            "final": "foreign",
            "strategy": "ipv4_only",
            "independent_cache": False,
            "cache_capacity": 10240,
        },
        "devices": {},
    }


def _sample_proxies() -> list[dict[str, Any]]:
    return [
        {
            "tag": "🇭🇰 HK-01",
            "type": "trojan",
            "server": "203.0.113.10",
            "server_port": 443,
            "password": "p",
            "tls": {"enabled": True, "server_name": "hk.example.test"},
        },
        {
            "tag": "🇯🇵 JP-01",
            "type": "trojan",
            "server": "203.0.113.11",
            "server_port": 443,
            "password": "p",
            "tls": {"enabled": True, "server_name": "jp.example.test"},
        },
    ]


def _make_app(tmp_path: Path, **overrides: Any) -> tuple[Any, TestClient, Path, Path]:
    data_dir = tmp_path / "data"
    secrets_dir = tmp_path / "secrets"
    base = dict(
        data_dir=data_dir,
        secrets_dir=secrets_dir,
        frontend_dist_dir=tmp_path / "nonexistent_dist",
        engine_dir=BACKEND_ROOT / "engine",
        router_ssh="",
        mihomo_bin="mihomo",
        singbox_bin="sing-box",
        node_bin="node",
        legacy_sub_prefix="",
        admin_auth_token="",
        sub_base_url="",
        momo_api_url="",
        gateway_api_url="",
        gateway_driver="",
        gateway_ctl_socket="",
        gateway_ctl_url="",
        gateway_ctl_token="",
        gateway_ctl_token_file=str(tmp_path / "no-token-file"),
        auto_warmup_rulesets=False,
        ruleset_auto_refresh=False,
        vps_auto_refresh=False,
        sub_auto_refresh=False,
        traffic_collector_enabled=False,
    )
    base.update(overrides)
    cfg = Settings(**base)
    app = create_app(cfg)
    client = TestClient(app)
    return app, client, data_dir, secrets_dir


def test_dns_optimistic_precedence_conflict_and_downgrade():
    renderer = Renderer(engine_dir=BACKEND_ROOT / "engine")
    proxies = _sample_proxies()

    # 1. Default OFF even on 1.14 when omitted in policy.yaml and Tier B toggle is OFF
    base_compiled = compile_policy(_base_policy())
    assert base_compiled.ok
    res_def, meta_def = renderer.render_all_with_meta(
        base_compiled.rules_json,
        proxies,
        {},
        {},
        None,
        {},
        singbox_compat={"semver": "1.14.9", "major": 1, "minor": 14, "features": {"dns_optimistic": False}},
    )
    sb_def = json.loads(res_def["singbox"])
    assert "optimistic" not in sb_def["dns"]
    assert meta_def["degradations"] == []

    # 2. Tier B toggle ON activates dns.optimistic = true when policy.yaml omits it
    res_tb, meta_tb = renderer.render_all_with_meta(
        base_compiled.rules_json,
        proxies,
        {},
        {},
        None,
        {},
        singbox_compat={"semver": "1.14.9", "major": 1, "minor": 14, "features": {"dns_optimistic": True}},
    )
    sb_tb = json.loads(res_tb["singbox"])
    assert sb_tb["dns"]["optimistic"] is True
    assert meta_tb["degradations"] == []

    # 3. Explicit policy.yaml optimistic: false overrides System Settings Tier B toggle
    p_false = _base_policy()
    p_false["dns"]["optimistic"] = False
    c_false = compile_policy(p_false)
    assert c_false.ok
    res_false, meta_false = renderer.render_all_with_meta(
        c_false.rules_json,
        proxies,
        {},
        {},
        None,
        {},
        singbox_compat={"semver": "1.14.9", "major": 1, "minor": 14, "features": {"dns_optimistic": True}},
    )
    sb_false = json.loads(res_false["singbox"])
    assert "optimistic" not in sb_false["dns"]
    assert meta_false["degradations"] == []

    # 4. Explicit policy.yaml object {enabled: true, timeout: "3d"} emitted on 1.14 even with Tier B toggle OFF
    p_obj = _base_policy()
    p_obj["dns"]["optimistic"] = {"enabled": True, "timeout": "3d"}
    c_obj = compile_policy(p_obj)
    assert c_obj.ok
    res_114, meta_114 = renderer.render_all_with_meta(
        c_obj.rules_json,
        proxies,
        {},
        {},
        None,
        {},
        singbox_compat={"semver": "1.14.9", "major": 1, "minor": 14, "features": {"dns_optimistic": False}},
    )
    sb_114 = json.loads(res_114["singbox"])
    assert sb_114["dns"]["optimistic"] == {"enabled": True, "timeout": "3d"}
    assert meta_114["degradations"] == []

    # 5. Downgrade to 1.12 strips optimistic safely with structured degradation, leaving source untouched
    res_112, meta_112 = renderer.render_all_with_meta(
        c_obj.rules_json,
        proxies,
        {},
        {},
        None,
        {},
        singbox_compat="1.12.25",
    )
    sb_112 = json.loads(res_112["singbox"])
    assert "optimistic" not in sb_112["dns"]
    assert p_obj["dns"]["optimistic"] == {"enabled": True, "timeout": "3d"}
    assert any(
        d["capability_id"] == "dns_optimistic" and d["action"] == "omit_safely"
        for d in meta_112["degradations"]
    )

    # 6. Conflict with disable_cache or disable_expire omitted safely on 1.14 with warning + degradation
    p_conf = _base_policy()
    p_conf["dns"]["optimistic"] = True
    p_conf["dns"]["disable_cache"] = True
    c_conf = compile_policy(p_conf)
    assert c_conf.ok
    assert any("disable_cache" in w for w in c_conf.warnings)
    res_conf, meta_conf = renderer.render_all_with_meta(
        c_conf.rules_json,
        proxies,
        {},
        {},
        None,
        {},
        singbox_compat="1.14.9",
    )
    sb_conf = json.loads(res_conf["singbox"])
    assert "optimistic" not in sb_conf["dns"]
    assert sb_conf["dns"]["disable_cache"] is True
    assert any(
        d["capability_id"] == "dns_optimistic" and d["action"] == "omit_safely"
        for d in meta_conf["degradations"]
    )


def test_dns_timeout_and_rule_level_fields_validation_and_downgrade():
    renderer = Renderer(engine_dir=BACKEND_ROOT / "engine")
    proxies = _sample_proxies()

    # Invalid durations rejected cleanly by compiler
    p_bad = _base_policy()
    p_bad["dns"]["timeout"] = "0s"
    assert not compile_policy(p_bad).ok
    p_bad["dns"]["timeout"] = "invalid"
    assert not compile_policy(p_bad).ok

    p = _base_policy()
    p["dns"]["timeout"] = "5s"
    p["dns"]["rules"][1]["timeout"] = "1500ms"
    p["dns"]["rules"][1]["disable_optimistic_cache"] = True
    compiled = compile_policy(p)
    assert compiled.ok

    # 1.14 emits global & rule-level fields cleanly
    res_114, meta_114 = renderer.render_all_with_meta(
        compiled.rules_json, proxies, {}, {}, None, {}, singbox_compat="1.14.9"
    )
    sb_114 = json.loads(res_114["singbox"])
    assert sb_114["dns"]["timeout"] == "5s"
    assert sb_114["dns"]["rules"][1]["timeout"] == "1500ms"
    assert sb_114["dns"]["rules"][1]["disable_optimistic_cache"] is True
    assert meta_114["degradations"] == []

    # 1.12 strips global & rule-level fields with structured degradations
    res_112, meta_112 = renderer.render_all_with_meta(
        compiled.rules_json, proxies, {}, {}, None, {}, singbox_compat="1.12.25"
    )
    sb_112 = json.loads(res_112["singbox"])
    assert "timeout" not in sb_112["dns"]
    assert "timeout" not in sb_112["dns"]["rules"][1]
    assert "disable_optimistic_cache" not in sb_112["dns"]["rules"][1]
    deg_ids = {(d["capability_id"], d["action"], d["target"]) for d in meta_112["degradations"]}
    assert ("dns_timeout", "omit_safely", "dns.timeout") in deg_ids
    assert ("dns_timeout", "omit_safely", "dns.rules[].timeout") in deg_ids
    assert ("dns_optimistic", "omit_safely", "dns.rules[].disable_optimistic_cache") in deg_ids


def test_dns_evaluate_realip_pipeline_114_vs_113_and_112():
    renderer = Renderer(engine_dir=BACKEND_ROOT / "engine")
    proxies = _sample_proxies()

    # Base policy has NO geoip: cn route, so generator MUST auto-inject geoip-cn rule_set on 1.14
    p = _base_policy()
    p["dns"]["evaluate_cn_fallback"] = {
        "enabled": True,
        "server": "local",
        "speculative": True,
        "race": True,
    }
    compiled = compile_policy(p)
    assert compiled.ok

    # 1.14 emits evaluate + match_response + respond AND injects geoip-cn rule_set
    res_114, meta_114 = renderer.render_all_with_meta(
        compiled.rules_json, proxies, {}, {}, None, {}, singbox_compat="1.14.9"
    )
    sb_114 = json.loads(res_114["singbox"])
    assert meta_114["degradations"] == []
    assert any(rs["tag"] == "geoip-cn" for rs in sb_114["route"]["rule_set"])
    assert {
        "action": "evaluate",
        "server": "local",
        "tag": "pg_cn_resp",
    } in sb_114["dns"]["rules"]
    assert {
        "match_response": "pg_cn_resp",
        "rule_set": ["geoip-cn"],
        "action": "respond",
        "race": True,
    } in sb_114["dns"]["rules"]

    # Both 1.13 and 1.12 MUST fallback cleanly (evaluate was introduced in 1.14.0!)
    for old_ver in ("1.13.5", "1.12.25"):
        res_old, meta_old = renderer.render_all_with_meta(
            compiled.rules_json, proxies, {}, {}, None, {}, singbox_compat=old_ver
        )
        sb_old = json.loads(res_old["singbox"])
        assert not any(
            r.get("action") in ("evaluate", "respond") or "match_response" in r
            for r in sb_old["dns"]["rules"]
        )
        assert any(
            d["capability_id"] == "dns_evaluate" and d["action"] == "fallback"
            for d in meta_old["degradations"]
        )


def test_client_routes_validation_ordering_downgrade_and_isolation():
    renderer = Renderer(engine_dir=BACKEND_ROOT / "engine")
    proxies = _sample_proxies()

    # Baseline render WITHOUT client_routes or DNS 1.14 fields for byte-exact Clash/Surge comparison
    p_clean = _base_policy()
    c_clean = compile_policy(p_clean)
    assert c_clean.ok
    res_clean = renderer.render_all(c_clean.rules_json, proxies, {}, {}, None, {}, singbox_compat="1.14.9")

    # Compiler rejects invalid MAC, invalid IP, unknown target, empty match
    p_err = _base_policy()
    p_err["client_routes"] = [
        {"tag": "bad-mac", "match": {"source_mac_address": ["not-a-mac"]}, "to": "DIRECT"},
        {"tag": "bad-ip", "match": {"source_ip_cidr": ["999.999.1.1"]}, "to": "DIRECT"},
        {"tag": "bad-to", "match": {"source_ip_cidr": ["198.51.100.10"]}, "to": "不存在的场景"},
        {"tag": "empty-match", "match": {}, "to": "DIRECT"},
    ]
    c_err = compile_policy(p_err)
    assert not c_err.ok
    assert len(c_err.errors) >= 4

    # Full valid policy with all Phase 2 features combined
    p_full = _base_policy()
    p_full["dns"]["optimistic"] = {"enabled": True, "timeout": "3d"}
    p_full["dns"]["timeout"] = "5s"
    p_full["dns"]["evaluate_cn_fallback"] = {"enabled": True, "server": "local", "speculative": True, "race": True}
    p_full["client_routes"] = [
        {
            "tag": "dev-ip-only",
            "match": {"source_ip_cidr": ["198.51.100.50"]},  # bare IP normalized to /32
            "to": "📺 流媒体",
            "why": "客厅媒体设备走流媒体",
        },
        {
            "tag": "dev-ip-and-mac",
            "match": {
                "source_ip_cidr": ["198.51.100.51/32"],
                "source_mac_address": ["AA:BB:CC:DD:EE:01"],  # uppercase normalized to lowercase
            },
            "to": "direct",
        },
        {
            "tag": "dev-mac-only-soft",
            "match": {"source_mac_address": ["aa:bb:cc:dd:ee:02"]},
            "to": "reject",
            "strict": False,
        },
        {
            "tag": "dev-disabled",
            "enabled": False,
            "match": {"source_ip_cidr": ["198.51.100.99/32"]},
            "to": "REJECT",
        },
    ]

    compiled = compile_policy(p_full)
    assert compiled.ok, compiled.errors
    assert compiled.stats["client_routes"] == 4
    # Zero missing_surge_source or domain conflicts!
    conflicts = analyze_conflicts(p_full)
    assert not any(c["code"] == "missing_surge_source" for c in conflicts)

    overlay = {
        "route_prepend_rules": [
            {"protocol": "dns", "action": "hijack-dns"},
            {"action": "sniff"},
        ]
    }

    # --- Render for 1.14.9 ---
    res_114, meta_114 = renderer.render_all_with_meta(
        compiled.rules_json, proxies, overlay, {}, None, {}, singbox_compat="1.14.9"
    )
    assert meta_114["degradations"] == []
    sb_114 = json.loads(res_114["singbox"])
    assert sb_114["route"]["find_neighbor"] is True

    rules_114 = sb_114["route"]["rules"]
    idx_private = next(i for i, r in enumerate(rules_114) if r.get("ip_is_private") is True)
    idx_ip_only = next(
        i for i, r in enumerate(rules_114) if r.get("source_ip_cidr") == ["198.51.100.50/32"]
    )
    idx_ip_mac = next(
        i
        for i, r in enumerate(rules_114)
        if r.get("source_mac_address") == ["aa:bb:cc:dd:ee:01"]
    )
    idx_mac_reject = next(
        i
        for i, r in enumerate(rules_114)
        if r.get("source_mac_address") == ["aa:bb:cc:dd:ee:02"]
    )
    idx_geosite = next(i for i, r in enumerate(rules_114) if r.get("rule_set") == "geosite-youtube")

    # Priority order: hijack-dns/sniff -> ip_is_private -> client_routes -> geosite rules
    assert idx_private < idx_ip_only < idx_ip_mac < idx_mac_reject < idx_geosite
    assert rules_114[idx_ip_only]["outbound"] == "📺 流媒体"
    assert rules_114[idx_ip_mac]["outbound"] == "🎯 全球直连"
    assert rules_114[idx_mac_reject] == {"source_mac_address": ["aa:bb:cc:dd:ee:02"], "action": "reject"}
    assert not any(r.get("source_ip_cidr") == ["198.51.100.99/32"] for r in rules_114)

    # --- Render for 1.12.25 ---
    res_112, meta_112 = renderer.render_all_with_meta(
        compiled.rules_json, proxies, overlay, {}, None, {}, singbox_compat="1.12.25"
    )
    sb_112 = json.loads(res_112["singbox"])
    assert "find_neighbor" not in sb_112["route"]
    rules_112 = sb_112["route"]["rules"]
    # Pure IP rule works without degradation; IP+MAC falls back to IP; MAC-only soft skipped
    assert any(r.get("source_ip_cidr") == ["198.51.100.50/32"] for r in rules_112)
    assert any(
        r.get("source_ip_cidr") == ["198.51.100.51/32"] and "source_mac_address" not in r
        for r in rules_112
    )
    assert not any("source_mac_address" in r for r in rules_112)

    deg_targets = {(d["capability_id"], d["action"], d["target"]) for d in meta_112["degradations"]}
    assert ("source_mac_rule", "fallback", "client_routes.dev-ip-and-mac") in deg_targets
    assert ("source_mac_rule", "fallback", "client_routes.dev-mac-only-soft") in deg_targets
    # Pure IP rule produced NO degradation
    assert not any(d["target"] == "client_routes.dev-ip-only" for d in meta_112["degradations"])

    # --- Multi-client isolation: Clash & Surge are 100% byte-identical and valid ---
    assert res_114["clash"] == res_clean["clash"]
    assert res_112["clash"] == res_clean["clash"]
    assert res_114["surge"] == res_clean["surge"]
    assert res_112["surge"] == res_clean["surge"]
    sg_status, sg_detail, _sg_warns = _validate_surge(res_114["surge"], None)
    assert sg_status == "ok", sg_detail


def test_strict_mac_rule_blocks_on_downgrade_and_pbr_topology_warning(tmp_path: Path):
    app, client, _data_dir, _sec = _make_app(tmp_path / "strict_and_topo")
    app.state.store.save_nodes([
        {
            "id": "n1",
            "enabled": True,
            "note": "",
            "tier": "standard",
            "tags": [],
            "outbound": _sample_proxies()[0],
        }
    ])

    policy = _base_policy()
    policy["client_routes"] = [
        {
            "tag": "strict-mac-iso",
            "match": {"source_mac_address": ["aa:bb:cc:dd:ee:99"]},
            "to": "REJECT",
            "strict": True,
            "why": "严格隔离设备",
        }
    ]
    r_save = client.put("/api/policy", json={"policy": policy})
    assert r_save.status_code == 200
    assert r_save.json()["compile"]["ok"] is True
    assert r_save.json()["policy"]["client_routes"][0]["tag"] == "strict-mac-iso"

    # 1. Target kernel 1.12 (client_only default 1.12 baseline) -> strict MAC rule MUST block publish!
    client.put("/api/settings", json={"deployment_mode": "client_only", "target_singbox_version": "1.12"})

    async def _preview():
        events = []
        async for ev, payload in run_validation_pipeline(
            app.state.store,
            app.state.renderer,
            app.state.settings,
            apply=False,
            check_remote=False,
            check_router=False,
            gateway_driver=app.state.gateway_driver,
            kernel_capabilities=app.state.kernel_capabilities,
        ):
            events.append((ev, payload))
        return events

    ev_112 = asyncio.run(_preview())
    res_112 = [d for ev, d in ev_112 if ev == "result"][-1]
    assert res_112["passed"] is False
    assert any(
        d["capability_id"] == "source_mac_rule" and d["action"] == "block_with_warning"
        for d in res_112["degradations"]
    )
    assert any("strict-mac-iso" in e for e in res_112["errors"])
    # Source policy.yaml NEVER modified on downgrade!
    assert app.state.store.read_draft_policy()["client_routes"][0]["strict"] is True

    # 2. Target kernel 1.14 + pbr_router (network_mode=pbr_return) -> emits non-blocking topology warning!
    client.put("/api/settings", json={"deployment_mode": "pbr_router", "target_singbox_version": "1.14"})
    ev_114_pbr = asyncio.run(_preview())
    res_114_pbr = [d for ev, d in ev_114_pbr if ev == "result"][-1]
    assert res_114_pbr["passed"] is True
    assert any(
        "pbr_return" in w and "source_ip_cidr" in w and "strict-mac-iso" in w
        for w in res_114_pbr["warnings"]
    )


def _preview_policy(app, client, policy, version):
    app.state.store.save_nodes([{"id": "hk", "enabled": True, "outbound": _sample_proxies()[0]}])
    assert client.put("/api/policy", json={"policy": policy}).json()["compile"]["ok"]
    assert client.put("/api/settings", json={
        "deployment_mode": "client_only", "target_singbox_version": version,
    }).status_code == 200

    async def preview():
        async for event, payload in run_validation_pipeline(
            app.state.store, app.state.renderer, app.state.settings,
            apply=False, check_remote=False, check_router=False,
            gateway_driver=app.state.gateway_driver, kernel_capabilities=app.state.kernel_capabilities,
        ):
            if event == "result":
                return payload
    return asyncio.run(preview())


def test_pruned_client_targets_block_strict_and_warn_otherwise(tmp_path):
    app, client, _, _ = _make_app(tmp_path)
    policy = _base_policy()
    policy["scenes"].extend([
        {"name": "empty", "options": ["🇯🇵 日本"]},
        {"name": "indirect", "options": ["empty"]},
    ])
    for version in ("1.12", "1.14"):
        for strict in (True, False):
            policy["client_routes"] = [
                {"tag": tag, "to": target, "strict": strict, "match": {"source_mac_address": ["aa:bb:cc:dd:ee:01"]}}
                for tag, target in [("region", "🇯🇵 日本"), ("scene", "indirect")]
            ]
            result = _preview_policy(app, client, policy, version)
            assert result["passed"] is not strict
            action = "block_with_warning" if strict else "omit_safely"
            assert {d["target"] for d in result["degradations"] if d["action"] == action} == {
                "client_routes.region", "client_routes.scene",
            }


def test_dns_template_validation_paths_and_unique_tags():
    policy = _base_policy()
    dns = policy["dns"]
    dns["evaluate_cn_fallback"] = {"enabled": True}
    dns["timeout"] = ""
    dns["rules"] = [{"strategy": "ipv4_only"}, {"type": "logical", "rules": [
        {"ip_cidr": ["192.0.2.0/24"], "geoip": "cn", "ip_is_private": True, "timeout": ""},
    ]}]
    errors = "\n".join(compile_policy(policy).errors)
    for label in ("dns.timeout", "dns.rules[0].strategy", "dns.rules[1].rules[0].ip_cidr",
                  "dns.rules[1].rules[0].geoip", "dns.rules[1].rules[0].ip_is_private",
                  "dns.rules[1].rules[0].timeout"):
        assert label in errors
    del dns["timeout"]
    dns["rules"] = [{"action": "evaluate", "tag": "pg_cn_resp", "server": "local"},
                    {"action": "respond", "match_response": "pg_cn_resp", "ip_is_private": True}]
    compiled = compile_policy(policy)
    assert compiled.ok
    config = json.loads(Renderer(BACKEND_ROOT / "engine").render(
        "singbox", compiled.rules_json, _sample_proxies(), compat="1.14.9"))
    assert config["dns"]["rules"][-2] == {"action": "evaluate", "tag": "pg_cn_resp_2", "server": "local"}
    assert config["dns"]["rules"][-1]["match_response"] == "pg_cn_resp_2"
    dns["servers"] = {}
    assert any("未配置任何 DNS" in e for e in compile_policy(policy).errors)


def test_recursive_dns_downgrade_drops_entire_dependent_tree():
    policy = _base_policy()
    policy["dns"]["rules"] = [
        {"action": "evaluate", "tag": "saved", "server": "local"},
        {"type": "logical", "mode": "and", "server": "local",
         "rules": [{"match_response": "saved", "ip_is_private": True}, {"domain": ["dependent.test"]}]},
        {"type": "logical", "mode": "or", "server": "local", "speculative": True, "rules": [
            {"domain": ["kept.test"], "timeout": "3s", "speculative": True, "disable_optimistic_cache": True},
            {"domain": ["other.test"]},
        ]},
    ]
    compiled = compile_policy(policy)
    assert compiled.ok
    for version in ("1.12.25", "1.13.5"):
        result = json.loads(Renderer(BACKEND_ROOT / "engine").render(
            "singbox", compiled.rules_json, _sample_proxies(), compat=version))
        assert result["dns"]["rules"] == [
            {"type": "logical", "mode": "or", "server": "local", "rules": [
                {"domain": ["kept.test"]}, {"domain": ["other.test"]},
            ]},
        ]


def test_dhcp_paths_overlay_policy_and_and_warning(tmp_path):
    import pytest
    from app.renderer import RenderError

    policy = _base_policy()
    policy["route"] = {"dhcp_lease_files": ["/tmp/dhcp.leases"]}
    policy["client_routes"] = [{"tag": "mixed", "to": "direct", "match": {
        "source_ip_cidr": ["192.0.2.1"], "source_hostname": ["desktop"],
    }}]
    compiled = compile_policy(policy)
    renderer = Renderer(BACKEND_ROOT / "engine")
    for overlay in ({}, {"route": {"dhcp_lease_files": ["/run/dnsmasq.leases"]}}):
        for version in ("1.12.25", "1.14.9"):
            result = json.loads(renderer.render("singbox", compiled.rules_json, _sample_proxies(),
                                                overlay, compat=version))
            if version == "1.14.9":
                assert result["route"]["dhcp_lease_files"] == (overlay or policy)["route"]["dhcp_lease_files"]
                assert result["route"]["find_neighbor"]
            else:
                assert "dhcp_lease_files" not in result["route"]
    app, client, _, _ = _make_app(tmp_path)
    result = _preview_policy(app, client, policy, "1.14")
    assert any("AND" in warning for warning in result["warnings"])
    policy["route"]["dhcp_lease_files"] = ["/tmp/../invalid"]
    assert not compile_policy(policy).ok
    with pytest.raises(RenderError):
        renderer.render("singbox", compiled.rules_json, _sample_proxies(), {"route": policy["route"]}, compat="1.14.9")


def test_manual_newer_target_skips_only_incompatible_local_check(tmp_path):
    from app.validator import _validate_singbox_detailed

    binary = tmp_path / "sing-box"
    binary.write_text('#!/bin/sh\nif [ "$1" = version ]; then echo "sing-box version 1.12.25"; exit 0; fi\necho "unknown field"; exit 1\n')
    binary.chmod(0o700)
    app, client, _, _ = _make_app(tmp_path, singbox_bin=str(binary))
    policy = _base_policy()
    policy["dns"]["timeout"] = "5s"
    result = _preview_policy(app, client, policy, "1.14")
    assert result["passed"] and result["target_kernel"]["effective_version"] == "1.14.0"
    assert any("已跳过跨版本" in w and "1.12.25" in w for w in result["warnings"])
    assert _validate_singbox_detailed("{}", app.state.settings, False, target_kernel=result["target_kernel"])[0] == "error"
    assert not _preview_policy(app, client, policy, "1.12")["passed"]
