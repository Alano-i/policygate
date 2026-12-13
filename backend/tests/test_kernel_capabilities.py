"""Comprehensive unit & integration tests for Phase 1 version-gated sing-box capabilities."""
from __future__ import annotations

import asyncio
import http.server
import json
import socketserver
import subprocess
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest
from fastapi.testclient import TestClient

from app.config import BACKEND_ROOT, Settings
from app.gateway_driver import LegacySSHDriver
from app.kernel_capabilities import (
    CAPABILITY_REGISTRY,
    _probe_local_singbox_version,
    evaluate_capabilities,
    parse_clash_api_singbox_version,
    parse_semver,
    parse_singbox_version_output,
    version_gte,
    version_to_profile,
)
from app.main import create_app
from app.renderer import Renderer
from app.validator import run_validation_pipeline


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


class _MockHTTPServer:
    """Minimal threaded HTTP server mocking either gateway-ctl (/v1/info) or Clash API (/version)."""

    def __init__(self, handler_fn: Any) -> None:
        self.handler_fn = handler_fn
        self.calls: list[tuple[str, str]] = []
        self._server: socketserver.TCPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def __enter__(self) -> "_MockHTTPServer":
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _dispatch(self, method: str) -> None:
                path = urlparse(self.path).path
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                outer.calls.append((method, path))
                status, payload = outer.handler_fn(method, path, raw, self.headers)
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._dispatch("GET")

            def do_POST(self) -> None:
                self._dispatch("POST")

        socketserver.TCPServer.allow_reuse_address = True
        self._server = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()


def test_semver_parsing_and_profile_mapping():
    v11 = parse_semver("1.11")
    assert v11 is not None and v11.core_tuple == (1, 11, 0) and version_to_profile(v11) == "v1.11"

    v12 = parse_semver("1.12.25")
    assert v12 is not None and v12.core_tuple == (1, 12, 25) and version_to_profile(v12) == "v1.12"

    v13 = parse_semver("1.13.1")
    assert v13 is not None and v13.core_tuple == (1, 13, 1) and version_to_profile(v13) == "v1.13"

    v14 = parse_semver("1.14.9")
    assert v14 is not None and v14.core_tuple == (1, 14, 9) and version_to_profile(v14) == "v1.14"

    v15_pre = parse_semver("1.15.0-beta.1")
    assert v15_pre is not None
    assert v15_pre.core_tuple == (1, 15, 0)
    assert v15_pre.prerelease == "beta.1"
    assert v15_pre.normalized == "1.15.0-beta.1"
    assert version_to_profile(v15_pre) == "v1.14+"
    assert version_gte(v15_pre, "1.14.0") is True

    assert parse_semver("unknown") is None
    assert parse_semver("") is None


def test_parse_singbox_version_output_preserves_tags():
    raw = (
        "sing-box version 1.14.9\n\n"
        "Environment: go1.26.11 linux/arm64\n"
        "Tags: with_gvisor,with_quic,with_utls,with_clash_api,with_naive_outbound\n"
        "Revision: 45705f2fd5aaece9b64ee55802b5ec04e658c6a0\n"
        "CGO: disabled\n"
    )
    parsed = parse_singbox_version_output(raw)
    assert parsed["version"] == "1.14.9"
    assert parsed["tags_known"] is True
    assert parsed["tags"] == [
        "with_gvisor",
        "with_quic",
        "with_utls",
        "with_clash_api",
        "with_naive_outbound",
    ]

    raw_no_tags = "sing-box version 1.12.25\n"
    parsed2 = parse_singbox_version_output(raw_no_tags)
    assert parsed2["version"] == "1.12.25"
    assert parsed2["tags_known"] is False
    assert parsed2["tags"] == []


def test_dns_evaluate_threshold_is_114_in_python_and_js():
    # Python SSoT check: 1.13.1 -> False, 1.14.0 -> True
    items_13, eff_13, _ = evaluate_capabilities(
        effective_version="1.13.1",
        tags=["with_quic", "with_clash_api"],
        tags_known=True,
        deployment_mode="pbr_router",
        network_mode="pbr_return",
        proxy_engine="tproxy",
    )
    by_id_13 = {i["id"]: i for i in items_13}
    assert by_id_13["dns_evaluate"]["min_version"] == "1.14.0"
    assert by_id_13["dns_evaluate"]["supported"] is False
    assert eff_13["dns_evaluate"] is False

    items_14, eff_14, _ = evaluate_capabilities(
        effective_version="1.14.0",
        tags=["with_quic", "with_clash_api"],
        tags_known=True,
        deployment_mode="pbr_router",
        network_mode="pbr_return",
        proxy_engine="tproxy",
    )
    by_id_14 = {i["id"]: i for i in items_14}
    assert by_id_14["dns_evaluate"]["supported"] is True
    assert eff_14["dns_evaluate"] is True

    # JS generator.js resolveSingBoxCompat check via node
    script = (
        "const fs=require('fs'), vm=require('vm');"
        "const s={console,module:{exports:{}},exports:{},JSON,Object,Array,RegExp,String,Number,Boolean,Math,Date,Error};"
        "vm.createContext(s);"
        "vm.runInContext(fs.readFileSync('backend/engine/generator.js','utf8'), s);"
        "console.log(JSON.stringify({c13:s.resolveSingBoxCompat('1.13.1').dns_evaluate, c14:s.resolveSingBoxCompat('1.14.0').dns_evaluate}));"
    )
    proc = subprocess.run(["node", "-e", script], cwd=str(BACKEND_ROOT.parent), capture_output=True, text=True, check=True)
    res = json.loads(proc.stdout.strip())
    assert res["c13"] is False
    assert res["c14"] is True


def test_tags_and_runtime_preconditions_matrix():
    # 1.14.9 in pbr_return + tproxy without libcronet / ktls / with_quic
    items, eff, summary = evaluate_capabilities(
        effective_version="1.14.9",
        tags=["with_clash_api", "with_naive_outbound"],  # missing with_quic
        tags_known=True,
        deployment_mode="pbr_router",
        network_mode="pbr_return",
        proxy_engine="tproxy",
        runtime_hints={"has_libcronet": False, "kernel_tls_module": False},
        feature_toggles={},  # Tier B default OFF
    )
    by_id = {c["id"]: c for c in items}

    # Tier B default OFF even when supported
    assert by_id["dns_optimistic"]["supported"] is True
    assert by_id["dns_optimistic"]["user_enabled"] is False
    assert by_id["dns_optimistic"]["effective_enabled"] is False
    assert by_id["dns_optimistic"]["reason_code"] == "disabled_by_user"
    assert eff["dns_optimistic"] is False
    assert eff["dns_timeout"] is True

    # Missing with_quic blocks hysteria2_v114
    assert by_id["hysteria2_v114"]["supported"] is False
    assert by_id["hysteria2_v114"]["reason_code"] == "missing_tags"

    # pbr_return blocks source_mac_rule with topology_incompatible
    assert by_id["source_mac_rule"]["supported"] is False
    assert by_id["source_mac_rule"]["reason_code"] == "topology_incompatible"

    # with_naive_outbound present, but libcronet.so missing -> runtime_unmet
    assert by_id["naive_outbound"]["tags_supported"] is True
    assert by_id["naive_outbound"]["runtime_supported"] is False
    assert by_id["naive_outbound"]["supported"] is False
    assert by_id["naive_outbound"]["reason_code"] == "runtime_unmet"

    # TProxy blocks icmp_proxy
    assert by_id["icmp_proxy"]["supported"] is False
    assert by_id["icmp_proxy"]["reason_code"] == "runtime_unmet"

    # Missing ktls module blocks tls_ktls
    assert by_id["tls_ktls"]["supported"] is False
    assert by_id["tls_ktls"]["reason_code"] == "runtime_unmet"

    # Now flip to side_router + tun + with_quic + libcronet + ktls + Tier B toggle ON
    items2, eff2, summary2 = evaluate_capabilities(
        effective_version="1.14.9",
        tags=["with_quic", "with_naive_outbound", "with_clash_api"],
        tags_known=True,
        deployment_mode="side_router",
        network_mode="side_router",
        proxy_engine="tun",
        runtime_hints={"has_libcronet": True, "kernel_tls_module": True},
        feature_toggles={"dns_optimistic": True, "dns_timeout": True},
    )
    by_id2 = {c["id"]: c for c in items2}
    assert by_id2["dns_optimistic"]["effective_enabled"] is True
    assert by_id2["dns_timeout"]["effective_enabled"] is True
    assert by_id2["source_mac_rule"]["supported"] is True
    assert by_id2["hysteria2_v114"]["supported"] is True
    assert by_id2["naive_outbound"]["supported"] is True
    assert by_id2["icmp_proxy"]["supported"] is True
    assert by_id2["tls_ktls"]["supported"] is True
    assert summary2["tier_b_enabled"] == 1
    assert summary2["tier_c_supported"] > summary["tier_c_supported"]

    # tags_known=False conservatively gates tag-dependent features while allowing pure-version features
    items3, _, _ = evaluate_capabilities(
        effective_version="1.14.9",
        tags=[],
        tags_known=False,
        deployment_mode="pbr_router",
        network_mode="pbr_return",
        proxy_engine="tproxy",
    )
    by_id3 = {c["id"]: c for c in items3}
    assert by_id3["dns_evaluate"]["supported"] is True
    assert by_id3["snell_outbound"]["supported"] is True
    assert by_id3["hysteria2_v114"]["supported"] is False
    assert by_id3["hysteria2_v114"]["reason_code"] == "missing_tags"
    assert "未知" in by_id3["hysteria2_v114"]["reason"]


def test_native_agent_probe_cache_stale_fallback_and_tier_b_toggles(tmp_path: Path):
    online = {"flag": True}
    version_state = {"ver": "1.14.9"}

    def handler(method: str, path: str, raw: bytes, headers: Any):
        if not online["flag"]:
            return 503, {"ok": False, "error": "gateway restarting"}
        if path == "/v1/info":
            return 200, {
                "agent_version": "0.3.0",
                "arch": "arm64",
                "network_mode": "pbr_return",
                "proxy_engine": "tproxy",
                "singbox": {
                    "version": version_state["ver"],
                    "raw": f"sing-box version {version_state['ver']}",
                    "tags": ["with_gvisor", "with_quic", "with_utls", "with_clash_api"],
                    "runtime": {
                        "has_libcronet": False,
                        "kernel_tls_module": True,
                        "os_kernel": "6.8.12-generic",
                    },
                },
            }
        return 404, {"ok": False, "error": "not found"}

    with _MockHTTPServer(handler) as srv:
        app, client, data_dir, _sec = _make_app(
            tmp_path / "native_caps",
            gateway_driver="native_agent",
            gateway_ctl_url=srv.url,
            gateway_ctl_token="tok-123",
        )

        # 1. GET /api/gateway/capabilities live probe
        r1 = client.get("/api/gateway/capabilities")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["driver"] == "native_agent"
        assert d1["source"] == "native_agent_live"
        assert d1["stale"] is False
        assert d1["effective_version"] == "1.14.9"
        assert d1["effective_profile"] == "v1.14"
        assert d1["tags_known"] is True
        assert d1["runtime_hints"]["kernel_tls_module"] is True
        # Tier B default OFF
        assert d1["effective_map"]["dns_optimistic"] is False
        assert d1["effective_map"]["dns_timeout"] is True
        assert d1["effective_map"]["dns_evaluate"] is True
        assert d1["effective_map"]["tls_ktls"] is True
        assert d1["effective_map"]["naive_outbound"] is False
        assert (data_dir / "cache" / "gateway_kernel.json").is_file()
        assert len(srv.calls) == 1

        # 2. Cached within TTL (no extra /v1/info request)
        r2 = client.get("/api/gateway/capabilities")
        assert r2.status_code == 200
        assert len(srv.calls) == 1

        # 3. Non-blocking /api/features & /api/status embed lightweight gateway_kernel summary
        feat = client.get("/api/features").json()
        assert feat["gateway_kernel"]["effective_version"] == "1.14.9"
        assert feat["gateway_kernel"]["effective_profile"] == "v1.14"
        assert "dns_evaluate" in feat["gateway_kernel"]["unlocked_features"]
        st = client.get("/api/status").json()
        assert st["gateway_kernel"]["effective_version"] == "1.14.9"
        assert st["features"]["gateway_kernel"]["effective_version"] == "1.14.9"
        assert len(srv.calls) == 1

        # 4. Enable Tier B toggle via PUT /api/settings -> invalidates cache and flips effective_map
        r_put = client.put(
            "/api/settings",
            json={"kernel_feature_toggles": {"dns_optimistic": True}},
        )
        assert r_put.status_code == 200
        assert r_put.json()["kernel_feature_toggles"]["dns_optimistic"] is True
        assert "dns_timeout" not in r_put.json()["kernel_feature_toggles"]

        r3 = client.get("/api/gateway/capabilities")
        assert r3.status_code == 200
        d3 = r3.json()
        assert d3["effective_map"]["dns_optimistic"] is True
        assert d3["effective_map"]["dns_timeout"] is True
        assert len(srv.calls) == 2

        # 5. Force refresh when gateway is offline -> falls back to disk snapshot marked stale=True
        online["flag"] = False
        r4 = client.get("/api/gateway/capabilities?refresh=1")
        assert r4.status_code == 200
        d4 = r4.json()
        assert d4["stale"] is True
        assert d4["effective_version"] == "1.14.9"
        assert d4["probe_error"] is not None


def test_legacy_ssh_probe_and_clash_api_fallback_and_ssh_test(tmp_path: Path, monkeypatch):
    def clash_handler(method: str, path: str, raw: bytes, headers: Any):
        if path == "/version":
            return 200, {"version": "sing-box 1.14.4", "meta": True, "premium": True}
        return 404, {"error": "not found"}

    with _MockHTTPServer(clash_handler) as clash_srv:
        app, client, _data_dir, _sec = _make_app(
            tmp_path / "legacy_ssh_caps",
            gateway_driver="legacy_ssh",
            router_ssh="root@192.0.2.10",
            gateway_api_url=clash_srv.url,
        )

        # 1. SSH succeeds with full `sing-box version` + `Tags:`
        def fake_ssh_ok(cmd, *args, **kwargs):
            if cmd[0] == "ssh":
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=(
                        "sing-box version 1.14.9\n"
                        "Environment: go1.26.11 linux/amd64\n"
                        "Tags: with_gvisor,with_quic,with_utls,with_clash_api\n"
                    ),
                    stderr="",
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr("app.gateway_driver.subprocess.run", fake_ssh_ok)
        res = client.get("/api/gateway/capabilities?refresh=1").json()
        assert res["driver"] == "legacy_ssh"
        assert res["source"] == "legacy_ssh_live"
        assert res["effective_version"] == "1.14.9"
        assert res["tags_known"] is True
        assert "with_quic" in res["tags"]
        assert res["effective_map"]["hysteria2_v114"] is True

        # 2. SSH times out -> gracefully falls back to Clash API /version (tags_known=False)
        def fake_ssh_timeout(cmd, *args, **kwargs):
            if cmd[0] == "ssh":
                raise subprocess.TimeoutExpired(cmd, 8)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr("app.gateway_driver.subprocess.run", fake_ssh_timeout)
        res_fb = client.get("/api/gateway/capabilities?refresh=1").json()
        assert res_fb["source"] == "clash_api_version"
        assert res_fb["effective_version"] == "1.14.4"
        assert res_fb["tags_known"] is False
        assert res_fb["effective_map"]["dns_evaluate"] is True
        assert res_fb["effective_map"]["hysteria2_v114"] is False

        # 3. POST /api/settings/ssh/test preserves full version + Tags and updates kernel_capabilities cache
        def fake_settings_ssh_test(cmd, *args, **kwargs):
            if cmd[0] == "ssh":
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=(
                        "SSH_OK\n"
                        "sing-box version 1.13.5\n"
                        "Tags: with_quic,with_clash_api\n"
                    ),
                    stderr="",
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr("app.routers.settings.subprocess.run", fake_settings_ssh_test)
        r_ssh = client.post(
            "/api/settings/ssh/test",
            json={"router_ssh": "root@192.0.2.10", "scan_host_key": False},
        )
        assert r_ssh.status_code == 200
        body = r_ssh.json()
        assert body["ok"] is True
        assert "1.13.5" in (body["singbox_version"] or "")
        assert body["singbox_semver"] == "1.13.5"
        assert body["singbox_tags"] == ["with_quic", "with_clash_api"]
        assert body["tags_known"] is True

        # Cache immediately reflects 1.13.5 without re-running SSH!
        cached_snap = client.get("/api/gateway/capabilities").json()
        assert cached_snap["effective_version"] == "1.13.5"
        assert cached_snap["effective_profile"] == "v1.13"
        assert cached_snap["source"] == "legacy_ssh_live"
        assert cached_snap["effective_map"]["dns_evaluate"] is False


def test_client_only_default_112_baseline_and_manual_override(tmp_path: Path):
    app, client, _data_dir, _sec = _make_app(tmp_path / "client_only")
    client.put("/api/settings", json={"deployment_mode": "client_only"})

    # Default auto -> 1.12.0 safe baseline
    r0 = client.get("/api/gateway/capabilities").json()
    assert r0["deployment_mode"] == "client_only"
    assert r0["source"] == "safe_baseline_112"
    assert r0["effective_version"] == "1.12.0"
    assert r0["effective_profile"] == "v1.12"
    assert r0["effective_map"]["dns_evaluate"] is False
    assert r0["effective_map"]["legacy_domain_strategy_removed"] is False

    # Manual override to 1.14
    r_upd = client.put("/api/settings", json={"target_singbox_version": "1.14"})
    assert r_upd.status_code == 200
    assert r_upd.json()["target_singbox_version"] == "1.14"

    r14 = client.get("/api/gateway/capabilities").json()
    assert r14["source"] == "manual_override"
    assert r14["version_override"] == "1.14"
    assert r14["effective_version"] == "1.14.0"
    assert r14["effective_profile"] == "v1.14"
    assert r14["effective_map"]["dns_evaluate"] is True
    assert r14["effective_map"]["legacy_domain_strategy_removed"] is True

    # Invalid override rejected with HTTP 422/400
    r_bad = client.put("/api/settings", json={"target_singbox_version": "9.99"})
    assert r_bad.status_code in (400, 422)


def test_sub_fallback_propagates_manifest_singbox_compat_and_clash_surge_isolated(tmp_path: Path):
    app, client, data_dir, secrets_dir = _make_app(tmp_path / "sub_fallback")

    # Configure token + node + legacy 1.12 overlay with store_rdrc + sniff (stripped on 1.14, kept on 1.12)
    app.state.store.save_tokens_raw({"tokens": [{"token": "test-sub-tok-114", "enabled": True}], "legacy_prefix": ""})
    app.state.store.save_nodes([
        {
            "id": "n1",
            "enabled": True,
            "note": "",
            "tier": "standard",
            "tags": [],
            "outbound": {
                "tag": "🇭🇰 HK-01",
                "type": "trojan",
                "server": "203.0.113.20",
                "server_port": 443,
                "password": "secret-pass",
                "domain_strategy": "ipv4_only",
            },
        }
    ])
    legacy_overlay = {
        "native_gateway": True,
        "inbounds": [
            {
                "type": "tproxy",
                "tag": "tproxy-in",
                "listen": "::",
                "listen_port": 7895,
                "sniff": True,
                "domain_strategy": "ipv4_only",
            }
        ],
        "experimental": {
            "cache_file": {
                "enabled": True,
                "path": "/var/lib/policygate-gateway/cache.db",
                "store_rdrc": True,
            }
        },
    }
    (secrets_dir / "singbox-overlay.json").write_text(json.dumps(legacy_overlay), encoding="utf-8")

    # Lock target version to 1.14 and publish live bundle via run_validation_pipeline
    client.put("/api/settings", json={"deployment_mode": "client_only", "target_singbox_version": "1.14"})

    async def _publish():
        events = []
        async for ev, data in run_validation_pipeline(
            app.state.store,
            app.state.renderer,
            app.state.settings,
            apply=True,
            message="Publish for 1.14",
            check_remote=False,
            check_router=False,
            gateway_driver=app.state.gateway_driver,
            kernel_capabilities=app.state.kernel_capabilities,
        ):
            events.append((ev, data))
        return events

    events = asyncio.run(_publish())
    result_ev = [d for ev, d in events if ev == "result"][-1]
    assert result_ev["applied"] is True
    assert result_ev["target_kernel"]["effective_version"] == "1.14.0"

    manifest = app.state.store.load_live_manifest()
    assert manifest is not None
    assert manifest["singbox_compat"]["semver"] == "1.14.0"
    assert manifest["target_kernel"]["effective_profile"] == "v1.14"

    # Fetch published singbox.json, then delete cached live/rendered/singbox.json to force /sub fallback re-render
    published_resp = client.get("/sub?token=test-sub-tok-114&target=singbox")
    assert published_resp.status_code == 200
    published_cfg = published_resp.json()
    assert "sniff" not in published_cfg["inbounds"][0]
    assert "store_rdrc" not in published_cfg["experimental"]["cache_file"]

    (data_dir / "live" / "rendered" / "singbox.json").unlink()
    fallback_resp = client.get("/sub?token=test-sub-tok-114&target=singbox")
    assert fallback_resp.status_code == 200
    fallback_cfg = fallback_resp.json()
    assert fallback_cfg == published_cfg
    assert "sniff" not in fallback_cfg["inbounds"][0]
    assert "store_rdrc" not in fallback_cfg["experimental"]["cache_file"]

    # Byte-for-byte Clash and Surge isolation across 1.12 vs 1.14 sing-box compat
    live_rules = app.state.store.read_live_rules()
    proxies = app.state.store.get_enabled_outbounds()
    client_ov = app.state.store.load_client_overlay()
    renderer = Renderer(engine_dir=BACKEND_ROOT / "engine")

    res_112, meta_112 = renderer.render_all_with_meta(
        live_rules, proxies, legacy_overlay, client_ov, None, {}, singbox_compat="1.12.25"
    )
    res_114, meta_114 = renderer.render_all_with_meta(
        live_rules,
        proxies,
        legacy_overlay,
        client_ov,
        None,
        {},
        singbox_compat={
            "semver": "1.14.9",
            "major": 1,
            "minor": 14,
            "patch": 9,
            "profile": "v1.14",
            "features": {
                "legacy_inbound_fields_removed": True,
                "legacy_outbound_fields_removed": True,
                "legacy_domain_strategy_removed": True,
                "legacy_dns_outbound_rule_removed": True,
                "store_rdrc_deprecated": True,
                "dns_optimistic": True,
                "dns_timeout": True,
            },
        },
    )
    assert res_112["singbox"] != res_114["singbox"]
    assert res_112["clash"] == res_114["clash"]
    assert res_112["surge"] == res_114["surge"]
    assert meta_112.get("degradations") == []
    assert meta_114.get("degradations") == []


def test_degradation_metadata_hook_strips_unsupported_fields_safely():
    renderer = Renderer(engine_dir=BACKEND_ROOT / "engine")
    rules_json = {
        "settings": {},
        "dns": {
            "servers": {"public": {"type": "udp", "server": "223.5.5.5"}},
            "rules": [],
            "final": "public",
        },
        "regions": [],
        "groups": [],
        "rules": [],
        "final": "🎯 全球直连",
    }
    proxies = [
        {
            "tag": "HK-kTLS",
            "type": "trojan",
            "server": "203.0.113.30",
            "server_port": 443,
            "password": "pw",
            "tls": {"enabled": True, "server_name": "example.test", "kernel_tx": True},
        }
    ]
    res, meta = renderer.render_all_with_meta(
        rules_json,
        proxies,
        {},
        {},
        None,
        {},
        singbox_compat={"semver": "1.12.25", "major": 1, "minor": 12, "features": {"tls_ktls": False}},
    )
    sb_doc = json.loads(res["singbox"])
    hk = next(ob for ob in sb_doc["outbounds"] if ob["tag"] == "HK-kTLS")
    assert "kernel_tx" not in hk["tls"]
    # Source proxies list was NEVER mutated
    assert proxies[0]["tls"]["kernel_tx"] is True
    degs = meta.get("degradations") or []
    assert any(d["capability_id"] == "tls_ktls" and d["action"] == "omit_safely" for d in degs)


def test_registry_has_expected_structure_and_all_tiers():
    ids = [c.id for c in CAPABILITY_REGISTRY]
    assert len(ids) == len(set(ids))
    modes = {c.mode for c in CAPABILITY_REGISTRY}
    assert modes == {"auto_compat", "auto_optimize", "user_feature"}
    by_id = {c.id: c for c in CAPABILITY_REGISTRY}
    assert by_id["dns_evaluate"].min_version == "1.14.0"
    assert by_id["dns_optimistic"].mode == "auto_optimize"
    assert by_id["dns_timeout"].mode == "user_feature"


def test_unknown_version_does_not_pick_up_go_environment_or_mihomo(tmp_path):
    for text in ("sing-box version unknown\nEnvironment: go1.26.11 linux/arm64",
                 "Environment: go1.26.11", "sing-box version unknown 1.14.9"):
        assert parse_singbox_version_output(text)["version"] is None
    app, _, _, _ = _make_app(tmp_path)
    probe = app.state.kernel_capabilities._probe_clash_api_version
    for payload in ({"meta": True, "version": "1.19.0"}, {"version": "Mihomo 1.19.0"}, {"version": "1.19.0"}):
        with _MockHTTPServer(lambda *_: (200, payload)) as srv:
            assert probe(LegacySSHDriver(srv.url))[0] is None


def test_timeout_availability_is_independent_of_legacy_toggle():
    for flag in (True, False):
        items, effective, _ = evaluate_capabilities(
            effective_version="1.14.9", tags=[], tags_known=False, deployment_mode="client_only",
            network_mode="none", proxy_engine="", feature_toggles={"dns_timeout": flag},
        )
        item = next(c for c in items if c["id"] == "dns_timeout")
        assert item["mode"] == "user_feature" and item["user_enabled"] is None and effective["dns_timeout"]


def test_version_probes_require_explicit_product_identity(monkeypatch):
    from types import SimpleNamespace

    assert parse_clash_api_singbox_version({"version": "sing-box 1.14.9", "meta": True, "premium": True}) == "1.14.9"
    assert parse_clash_api_singbox_version({"version": "Sing-Box version 1.15.0-beta.1"}) == "1.15.0-beta.1"
    for data in (None, [], {"meta": True, "version": "v1.19.1"}, {"version": "sing-box 1.14.9 other"}):
        assert parse_clash_api_singbox_version(data) is None
    settings = SimpleNamespace(singbox_bin="sing-box", has_singbox=lambda: True)
    for stdout in ("sing-box version unknown\nEnvironment: go1.26.11", "Environment: go1.26.11"):
        monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess([], 0, stdout=stdout))
        assert _probe_local_singbox_version(settings) == ""


@pytest.mark.parametrize("path", ["/api/runtime/overview", "/api/settings/gateway/test"])
def test_clash_version_cache_identity(tmp_path, path):
    payload = {"version": "v1.19.1", "meta": True}
    with _MockHTTPServer(lambda method, route, *_: (200, payload if route == "/version" else {})) as srv:
        app, client, data, _ = _make_app(tmp_path, gateway_api_url=srv.url, gateway_driver="legacy_ssh")
        resolver = app.state.kernel_capabilities
        cache = data / "cache/gateway_kernel.json"

        def observe():
            response = client.get(path) if path.endswith("overview") else client.post(path, json={"url": srv.url})
            assert response.status_code == 200
            assert response.json()["version"] == payload["version"]

        observe()
        assert resolver._mem_probe is None and not cache.exists()
        payload.update(version="sing-box 1.14.9", premium=True)
        observe()
        assert resolver._mem_probe["detected_version"] == "1.14.9"
        cached = cache.read_bytes()
        payload.update(version="v1.19.1")
        observe()
        assert resolver._mem_probe["detected_version"] == "1.14.9" and cache.read_bytes() == cached
