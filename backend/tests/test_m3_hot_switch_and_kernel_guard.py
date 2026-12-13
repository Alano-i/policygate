"""M3 tests: hot-switch gateway driver, native zero-SSH detection, Target-First validation & generator compat."""
from __future__ import annotations

import asyncio
import http.server
import json
import socketserver
import stat
import subprocess
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest
from fastapi.testclient import TestClient

from app.config import BACKEND_ROOT, Settings
from app.gateway_driver import LegacySSHDriver, NativeAgentDriver
from app.main import create_app
from app.renderer import Renderer
from app.validator import _validate_singbox_detailed, run_validation_pipeline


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


class _MockCtlServer:
    def __init__(
        self,
        *,
        token: str,
        singbox_version: str = "1.12.25",
        singbox_tags: list[str] | None = None,
        capabilities: dict[str, Any] | None = None,
        network_mode: str = "pbr_return",
        proxy_engine: str = "tproxy",
        lkg_available: bool = True,
        validate_ok: bool = True,
        validate_warnings: list[str] | None = None,
    ) -> None:
        self.token = token
        self.singbox_version = singbox_version
        self.singbox_tags = singbox_tags if singbox_tags is not None else ["with_quic", "with_utls", "with_clash_api"]
        self.capabilities = capabilities if capabilities is not None else {
            "semver": singbox_version,
            "major": 1,
            "minor": 12,
            "profile": "v1.12",
            "rule_actions": True,
            "typed_dns_servers": True,
            "default_domain_resolver": True,
            "tun_address_array": True,
        }
        self.network_mode = network_mode
        self.proxy_engine = proxy_engine
        self.lkg_available = lkg_available
        self.validate_ok = validate_ok
        self.validate_warnings = list(validate_warnings or [])
        self.last_validated_config: dict[str, Any] | None = None
        self.calls: list[tuple[str, str]] = []
        self._server: socketserver.TCPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def __enter__(self) -> "_MockCtlServer":
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, code: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _check_auth(self) -> bool:
                if not outer.token:
                    return True
                auth = (self.headers.get("Authorization") or "").strip()
                if auth != f"Bearer {outer.token}":
                    self._send(401, {"ok": False, "error": f"unauthorized token={outer.token}"})
                    return False
                return True

            def do_GET(self) -> None:
                if not self._check_auth():
                    return
                path = urlparse(self.path).path
                outer.calls.append(("GET", path))
                if path == "/v1/info":
                    self._send(
                        200,
                        {
                            "agent_version": "0.2.0",
                            "arch": "arm64",
                            "network_mode": outer.network_mode,
                            "proxy_engine": outer.proxy_engine,
                            "singbox": {
                                "version": outer.singbox_version,
                                "raw": f"sing-box version {outer.singbox_version}",
                                "tags": outer.singbox_tags,
                                "capabilities": outer.capabilities,
                            },
                            "active_config": {
                                "path": "/var/lib/policygate-gateway/config.json",
                                "sha256": "abc123",
                                "commit_sha": "deadbeef",
                                "lkg_available": outer.lkg_available,
                                "overlay": {
                                    "tproxy_port": 7895,
                                    "dns_port": 1053,
                                    "mixed_port": 7890,
                                    "clash_api_listen": "0.0.0.0:9095",
                                    "clash_api_secret_set": False,
                                    "cache_file_path": "/var/lib/policygate-gateway/cache.db",
                                },
                            },
                        },
                    )
                elif path == "/v1/healthz":
                    self._send(
                        200,
                        {
                            "ok": True,
                            "status": "ready",
                            "singbox": {
                                "running": True,
                                "pid": 777,
                                "uptime_sec": 120,
                                "restarts": 0,
                                "clash_api_ready": True,
                            },
                        },
                    )
                else:
                    self._send(404, {"ok": False, "error": "not found"})

            def do_POST(self) -> None:
                if not self._check_auth():
                    return
                path = urlparse(self.path).path
                length = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b""
                outer.calls.append(("POST", path))
                if path == "/v1/validate":
                    try:
                        req_json = json.loads(raw_body.decode("utf-8"))
                        if isinstance(req_json, dict) and isinstance(req_json.get("config_json"), str):
                            outer.last_validated_config = json.loads(req_json["config_json"])
                    except Exception:
                        outer.last_validated_config = None
                    if outer.validate_ok:
                        self._send(
                            200,
                            {
                                "ok": True,
                                "singbox_version": outer.singbox_version,
                                "duration_ms": 18,
                                "warnings": outer.validate_warnings,
                                "error": None,
                            },
                        )
                    else:
                        self._send(
                            200,
                            {
                                "ok": False,
                                "singbox_version": outer.singbox_version,
                                "duration_ms": 12,
                                "warnings": [],
                                "error": "invalid config syntax",
                            },
                        )
                else:
                    self._send(404, {"ok": False, "error": "not found"})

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


def test_runtime_settings_native_driver_precedence_clear_and_token_file_fallback(tmp_path: Path):
    token_file = tmp_path / "gateway-ctl.token"
    token_file.write_text("file-mounted-secret-token\n", encoding="utf-8")

    # 1. Default auto-inference with no socket / no ctl url -> legacy_ssh
    app, client, _d, secrets_dir = _make_app(
        tmp_path / "case1",
        gateway_ctl_token_file=str(token_file),
    )
    d0 = client.get("/api/settings").json()
    assert d0["gateway_driver"] == "legacy_ssh"
    assert d0["sources"]["gateway_driver"] == "default"
    assert d0["gateway_ctl_socket"] == "/run/policygate/gateway-ctl.sock"
    assert d0["gateway_ctl_url"] == ""
    assert d0["gateway_ctl_token_set"] is False
    assert d0["gateway_ctl_token_file_available"] is True
    assert app.state.runtime_settings.effective_gateway_ctl_token() == "file-mounted-secret-token"

    # 2. Setting gateway_ctl_url triggers auto-inference -> native_agent; panel token overrides file token
    panel_token = "panel-ctl-secret-xyz987"
    r1 = client.put(
        "/api/settings",
        json={
            "gateway_ctl_url": "http://192.0.2.10:9099/",
            "gateway_ctl_token": panel_token,
            "momo_api_url": "http://192.0.2.10:9095/",
        },
    )
    assert r1.status_code == 200
    assert panel_token not in r1.text
    assert "file-mounted-secret-token" not in r1.text
    d1 = r1.json()
    assert d1["gateway_driver"] == "native_agent"
    assert d1["gateway_ctl_url"] == "http://192.0.2.10:9099"
    assert d1["gateway_ctl_token_set"] is True
    assert d1["gateway_api_url"] == "http://192.0.2.10:9095"
    assert d1["momo_api_url"] == "http://192.0.2.10:9095"
    assert app.state.runtime_settings.effective_gateway_ctl_token() == panel_token
    assert stat.S_IMODE((secrets_dir / "runtime_settings.json").stat().st_mode) == 0o600

    # 3. Explicit clear_gateway_ctl_token clears panel token (set=False) and falls back to same-host token file
    r2 = client.put("/api/settings", json={"clear_gateway_ctl_token": True})
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["gateway_ctl_token_set"] is False
    assert app.state.runtime_settings.gateway_ctl_token() == ""
    assert app.state.runtime_settings.effective_gateway_ctl_token() == "file-mounted-secret-token"

    # 4. Validation rejects relative socket paths & shell injection
    assert client.put("/api/settings", json={"gateway_ctl_socket": "relative/path.sock"}).status_code == 400
    assert client.put("/api/settings", json={"gateway_ctl_socket": "/run/a;id.sock"}).status_code == 400
    assert client.put("/api/settings", json={"gateway_ctl_url": "ftp://192.0.2.10:9099"}).status_code == 400


def test_hot_switch_gateway_driver_zero_restart(tmp_path: Path):
    app, client, _d, _s = _make_app(
        tmp_path / "hotswitch",
        router_ssh="root@192.0.2.2",
        gateway_api_url="http://192.0.2.2:9095",
    )

    reconnect_calls: list[int] = []
    orig_reconnect = app.state.traffic_collector.trigger_reconnect

    def _spy_reconnect() -> None:
        reconnect_calls.append(1)
        orig_reconnect()

    app.state.traffic_collector.trigger_reconnect = _spy_reconnect

    # Starts as legacy_ssh
    assert isinstance(app.state.gateway_driver, LegacySSHDriver)
    st0 = client.get("/api/status").json()
    assert st0["gateway"]["driver_name"] == "legacy_ssh"
    assert st0["gateway"]["ssh_available"] is True

    # Hot-switch to native_agent WITHOUT restarting app
    r_native = client.put(
        "/api/settings",
        json={
            "gateway_driver": "native_agent",
            "gateway_ctl_url": "http://192.0.2.2:9099",
        },
    )
    assert r_native.status_code == 200
    assert isinstance(app.state.gateway_driver, NativeAgentDriver)
    assert len(reconnect_calls) == 1
    st1 = client.get("/api/status").json()
    assert st1["gateway"]["driver_name"] == "native_agent"
    assert st1["gateway"]["ssh_available"] is False
    assert st1["gateway"]["control_available"] is True
    assert client.get("/api/features").json()["gateway_driver"] == "native_agent"

    # Hot-switch to client_only -> control_available becomes False immediately
    r_client = client.put("/api/settings", json={"deployment_mode": "client_only"})
    assert r_client.status_code == 200
    assert app.state.gateway_driver.control_available is False
    assert len(reconnect_calls) == 2

    # Hot-switch back to pbr_router + legacy_ssh -> immediately restores LegacySSHDriver
    r_ssh = client.put(
        "/api/settings",
        json={"deployment_mode": "pbr_router", "gateway_driver": "legacy_ssh"},
    )
    assert r_ssh.status_code == 200
    assert isinstance(app.state.gateway_driver, LegacySSHDriver)
    assert app.state.gateway_driver.ssh_available is True
    assert len(reconnect_calls) == 3


def test_native_overlay_detect_zero_ssh_and_native_preset(tmp_path: Path, monkeypatch):
    ctl_secret = "native-ctl-bearer-secret-4242"
    with _MockCtlServer(
        token=ctl_secret,
        singbox_version="1.12.25",
        singbox_tags=["with_gvisor", "with_quic", "with_utls", "with_clash_api"],
        network_mode="pbr_return",
        proxy_engine="tproxy",
        lkg_available=True,
    ) as mock_ctl:
        app, client, _d, secrets_dir = _make_app(tmp_path / "native_detect")

        # Guard: SSH subprocess must NEVER be invoked during native detection
        def _forbid_ssh(*args, **kwargs):
            raise AssertionError("SSH subprocess must not be called in native_agent mode")

        monkeypatch.setattr("app.gateway_driver.subprocess.run", _forbid_ssh)

        # Configure native_agent via panel settings
        client.put(
            "/api/settings",
            json={
                "gateway_driver": "native_agent",
                "gateway_ctl_socket": "",
                "gateway_ctl_url": mock_ctl.url,
                "gateway_ctl_token": ctl_secret,
            },
        )

        # Call detect WITHOUT router_ssh
        r_det = client.post("/api/settings/gateway/overlay/detect", json={})
        assert r_det.status_code == 200
        assert ctl_secret not in r_det.text
        body = r_det.json()
        assert body["ok"] is True
        assert body["driver"] == "native_agent"
        assert body["preset"] == "native_gateway"
        assert body["singbox_version"] == "1.12.25"
        assert "with_quic" in body["singbox_tags"]
        assert body["network_mode"] == "pbr_return"
        assert body["proxy_engine"] == "tproxy"
        assert body["lkg_available"] is True
        assert body["tproxy_port"] == 7895
        assert body["dns_port"] == 1053
        assert body["mixed_port"] == 7890
        assert body["cache_file_path"] == "/var/lib/policygate-gateway/cache.db"
        assert body["health"]["status"] == "ready"
        assert ("GET", "/v1/info") in mock_ctl.calls
        assert ("GET", "/v1/healthz") in mock_ctl.calls

        # Gateway test endpoint in native_agent mode also queries /v1/info + /v1/healthz with zero SSH
        r_test = client.post("/api/settings/gateway/test", json={"gateway_driver": "native_agent"})
        assert r_test.status_code == 200
        assert ctl_secret not in r_test.text
        tbody = r_test.json()
        assert tbody["ok"] is True
        assert tbody["driver"] == "native_agent"
        assert tbody["singbox_version"] == "1.12.25"
        assert tbody["lkg_available"] is True

        # Save native_gateway overlay preset -> persists native_gateway=True & default_mark=512
        r_ov = client.put(
            "/api/settings/gateway/overlay",
            json={
                "preset": "native_gateway",
                "tproxy_port": 7895,
                "dns_port": 1053,
                "mixed_port": 7890,
                "clash_api_listen": "127.0.0.1:9095",
                "cache_file_path": "/var/lib/policygate-gateway/cache.db",
            },
        )
        assert r_ov.status_code == 200
        ov_resp = r_ov.json()
        assert ov_resp["preset"] == "native_gateway"
        assert ov_resp["default_mark"] == 512
        raw_ov = json.loads((secrets_dir / "singbox-overlay.json").read_text(encoding="utf-8"))
        assert raw_ov["native_gateway"] is True
        assert raw_ov["default_mark"] == 512


def test_target_first_validation_version_diff_and_missing_quic_tag_warning(tmp_path: Path, monkeypatch):
    token = "val-target-token-123"
    with _MockCtlServer(
        token=token,
        singbox_version="1.13.0",
        singbox_tags=["with_clash_api", "with_utls"],  # intentionally missing with_quic!
        capabilities={
            "semver": "1.13.0",
            "major": 1,
            "minor": 13,
            "profile": "v1.13+",
            "rule_actions": True,
            "typed_dns_servers": True,
            "default_domain_resolver": True,
            "tun_address_array": True,
            "legacy_outbound_fields_removed": True,
        },
        validate_ok=True,
    ) as mock_ctl:
        # Pretend panel local sing-box is older (1.12.25) AND would fail `sing-box check` if erroneously invoked
        fake_sb = tmp_path / "fake-sing-box"
        fake_sb.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_sb.chmod(0o755)

        def _fake_subprocess(cmd, *args, **kwargs):
            if len(cmd) >= 2 and cmd[1] == "version":
                return subprocess.CompletedProcess(cmd, 0, stdout="sing-box version 1.12.25\n", stderr="")
            if len(cmd) >= 2 and cmd[1] == "check":
                raise AssertionError("Local sing-box check must NOT reject a valid target native_agent config")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr("app.validator.subprocess.run", _fake_subprocess)

        cfg = Settings(
            data_dir=tmp_path / "data",
            secrets_dir=tmp_path / "secrets",
            frontend_dist_dir=tmp_path / "dist",
            engine_dir=BACKEND_ROOT / "engine",
            router_ssh="",
            mihomo_bin="mihomo",
            singbox_bin=str(fake_sb),
            node_bin="node",
            legacy_sub_prefix="",
            admin_auth_token="",
            sub_base_url="http://192.0.2.50:8080",
            gateway_driver="native_agent",
            gateway_ctl_url=mock_ctl.url,
            gateway_ctl_token=token,
        )
        driver = NativeAgentDriver(
            base_url="http://192.0.2.2:9095",
            control_url=mock_ctl.url,
            control_token=token,
        )
        sample_cfg = json.dumps(
            {
                "outbounds": [
                    {"tag": "HK-HY2", "type": "hysteria2", "server": "203.0.113.1", "server_port": 443},
                    {"tag": "US-TUIC", "type": "tuic", "server": "203.0.113.2", "server_port": 443},
                    {"tag": "direct", "type": "direct"},
                ],
                "route": {"rules": [], "final": "direct"},
            }
        )

        status, detail, warnings = _validate_singbox_detailed(
            sample_cfg,
            cfg,
            check_router=True,
            gateway_driver=driver,
        )
        assert status == "ok"
        assert "1.13.0" in detail
        assert any("主次版本不同" in w and "1.12.25" in w and "1.13.0" in w for w in warnings)
        assert any("with_quic" in w and "HK-HY2" in w and "US-TUIC" in w for w in warnings)


def test_generator_singbox_compat_parameter():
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
        {"tag": "HK-1", "type": "trojan", "server": "203.0.113.10", "server_port": 443, "password": "pw"},
    ]
    overlay = {
        "native_gateway": True,
        "proxy_engine": "tun",
        "tun_address": ["172.19.0.1/30"],
    }

    # 1. Omitted compat == explicit "v1.12"
    out_default = json.loads(renderer.render("singbox", rules_json, proxies, overlay))
    out_v112 = json.loads(renderer.render("singbox", rules_json, proxies, overlay, compat="v1.12"))
    assert out_default == out_v112
    assert out_default["route"]["default_mark"] == 512
    assert out_default["route"]["default_domain_resolver"] == {"server": "public"}
    assert out_default["inbounds"][0]["address"] == ["172.19.0.1/30"]

    # 2. v1.13+ compat profile succeeds cleanly
    out_v113 = json.loads(
        renderer.render(
            "singbox",
            rules_json,
            proxies,
            overlay,
            compat={"semver": "1.13.0", "major": 1, "minor": 13, "profile": "v1.13+"},
        )
    )
    assert out_v113["route"]["default_mark"] == 512

    # 3. Legacy compat flags adapt default_domain_resolver and TUN address array
    out_legacy = json.loads(
        renderer.render(
            "singbox",
            rules_json,
            proxies,
            overlay,
            compat={"default_domain_resolver": False, "tun_address_array": False},
        )
    )
    assert "default_domain_resolver" not in out_legacy["route"]
    assert "address" not in out_legacy["inbounds"][0]
    assert out_legacy["inbounds"][0]["inet4_address"] == "172.19.0.1/30"


def test_generator_singbox_v114_dual_track_adaptation_and_pcre_region_regex():
    renderer = Renderer(engine_dir=BACKEND_ROOT / "engine")
    rules_json = {
        "settings": {},
        "dns": {
            "servers": {
                "local": {"type": "udp", "server": "223.5.5.5"},
                "public": {"type": "https", "server": "dns.alidns.com", "domain_resolver": "local"},
            },
            "rules": [
                {"outbound": "any", "server": "local"},
                {"clash_mode": "direct", "server": "local"},
            ],
            "final": "public",
            "strategy": "ipv4_only",
        },
        "regions": [
            {"id": "🇭🇰 香港", "type": "fallback", "filter": "(?i)港|HK"},
            {"id": "🇸🇬 新加坡", "type": "fallback", "filter": "(?i)新|SG"},
        ],
        "groups": [
            {"id": "🚀 默认代理", "type": "selector", "children": ["🇭🇰 香港", "🇸🇬 新加坡"]},
        ],
        "rules": [],
        "final": "🚀 默认代理",
    }
    proxies = [
        {
            "tag": "🇭🇰hk-node",
            "type": "trojan",
            "server": "hk.example.test",
            "server_port": 443,
            "password": "pw",
            "domain_strategy": "ipv4_only",
        },
        {
            "tag": "🇸🇬sg-chained",
            "type": "anytls",
            "server": "sg.example.test",
            "server_port": 443,
            "password": "pw",
            "detour": "🇭🇰 香港",
        },
    ]
    overlay = {
        "native_gateway": True,
        "inbounds": [
            {
                "type": "tproxy",
                "tag": "tproxy-in",
                "listen": "::",
                "listen_port": 7895,
                "sniff": True,
                "sniff_override_destination": True,
                "sniff_timeout": "300ms",
                "domain_strategy": "ipv4_only",
            },
        ],
        "route_prepend_rules": [
            {"inbound": "dns-in", "action": "hijack-dns"},
        ],
        "experimental": {
            "cache_file": {
                "enabled": True,
                "path": "/var/lib/policygate-gateway/cache.db",
                "store_rdrc": True,
                "rdrc_timeout": "7d",
            },
        },
    }

    caps_114 = {
        "semver": "1.14.9",
        "major": 1,
        "minor": 14,
        "patch": 9,
        "profile": "v1.14",
        "rule_actions": True,
        "typed_dns": True,
        "typed_dns_servers": True,
        "default_domain_resolver": True,
        "tun_address_array": True,
        "legacy_outbound_fields_removed": True,
        "legacy_inbound_fields_removed": True,
        "legacy_domain_strategy_removed": True,
        "legacy_dns_outbound_rule_removed": True,
        "store_rdrc_deprecated": True,
        "ktls": True,
        "dns_evaluate": True,
        "optimistic_dns": True,
        "ruleset_initial_path": True,
        "source_mac_rule": True,
    }
    out_114 = json.loads(renderer.render("singbox", rules_json, proxies, overlay, compat=caps_114))

    # 1. (?i) region filters accurately split HK and SG (no circular detour into 🇭🇰 香港)
    by_tag = {ob["tag"]: ob for ob in out_114["outbounds"]}
    assert by_tag["🇭🇰 香港"]["outbounds"] == ["🇭🇰hk-node"]
    assert by_tag["🇸🇬 新加坡"]["outbounds"] == ["🇸🇬sg-chained"]

    # 2. Legacy inbound fields stripped and sniff rule action injected after hijack-dns
    tproxy_ib = out_114["inbounds"][0]
    for legacy_key in ("sniff", "sniff_override_destination", "sniff_timeout", "domain_strategy"):
        assert legacy_key not in tproxy_ib
    assert out_114["route"]["rules"][0]["action"] == "hijack-dns"
    assert out_114["route"]["rules"][1] == {"action": "sniff", "timeout": "300ms"}

    # 3. Outbound domain_strategy migrated to domain_resolver
    assert "domain_strategy" not in by_tag["🇭🇰hk-node"]
    assert by_tag["🇭🇰hk-node"]["domain_resolver"] == {"server": "public", "strategy": "ipv4_only"}

    # 4. Legacy DNS outbound rule dropped while valid clash_mode rule preserved
    assert out_114["dns"]["rules"] == [{"clash_mode": "direct", "server": "local"}]

    # 5. Deprecated experimental.cache_file.store_rdrc / rdrc_timeout stripped
    assert "store_rdrc" not in out_114["experimental"]["cache_file"]
    assert "rdrc_timeout" not in out_114["experimental"]["cache_file"]
    assert out_114["experimental"]["cache_file"]["enabled"] is True

    # 6. String compat="1.14.9" yields identical output to structured capabilities dict
    out_114_str = json.loads(renderer.render("singbox", rules_json, proxies, overlay, compat="1.14.9"))
    assert out_114_str == out_114


def test_target_first_pipeline_passes_1149_capabilities_and_does_not_reject_via_local_112(tmp_path: Path, monkeypatch):
    token = "val-1149-token"
    caps_114 = {
        "semver": "1.14.9",
        "major": 1,
        "minor": 14,
        "patch": 9,
        "profile": "v1.14",
        "rule_actions": True,
        "typed_dns": True,
        "typed_dns_servers": True,
        "default_domain_resolver": True,
        "tun_address_array": True,
        "legacy_outbound_fields_removed": True,
        "legacy_inbound_fields_removed": True,
        "legacy_domain_strategy_removed": True,
        "legacy_dns_outbound_rule_removed": True,
        "store_rdrc_deprecated": True,
        "ktls": True,
        "dns_evaluate": True,
        "optimistic_dns": True,
        "ruleset_initial_path": True,
        "source_mac_rule": True,
    }
    with _MockCtlServer(
        token=token,
        singbox_version="1.14.9",
        singbox_tags=["with_gvisor", "with_quic", "with_utls", "with_clash_api"],
        capabilities=caps_114,
        validate_ok=True,
    ) as mock_ctl:
        fake_sb = tmp_path / "fake-sing-box-112"
        fake_sb.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_sb.chmod(0o755)

        orig_run = subprocess.run

        def _fake_subprocess(cmd, *args, **kwargs):
            if cmd and str(cmd[0]) == str(fake_sb):
                if len(cmd) >= 2 and cmd[1] == "version":
                    return subprocess.CompletedProcess(cmd, 0, stdout="sing-box version 1.12.25\n", stderr="")
                if len(cmd) >= 2 and cmd[1] == "check":
                    raise AssertionError("Local 1.12.25 sing-box check must NOT run when target native_agent is 1.14.9")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return orig_run(cmd, *args, **kwargs)

        monkeypatch.setattr("app.validator.subprocess.run", _fake_subprocess)

        app, _client, _data_dir, secrets_dir = _make_app(
            tmp_path / "pipeline_1149",
            singbox_bin=str(fake_sb),
            gateway_driver="native_agent",
            gateway_ctl_url=mock_ctl.url,
            gateway_ctl_token=token,
        )
        # Seed a legacy singbox-overlay with deprecated 1.13/1.14 fields to verify capabilities pass-through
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
                },
            ],
            "experimental": {
                "cache_file": {
                    "enabled": True,
                    "path": "/var/lib/policygate-gateway/cache.db",
                    "store_rdrc": True,
                },
            },
        }
        (secrets_dir / "singbox-overlay.json").write_text(json.dumps(legacy_overlay), encoding="utf-8")

        async def _collect():
            events = []
            async for ev, data in run_validation_pipeline(
                app.state.store,
                app.state.renderer,
                app.state.settings,
                apply=False,
                check_remote=False,
                check_router=True,
                gateway_driver=app.state.gateway_driver,
            ):
                events.append((ev, data))
            return events

        events = asyncio.run(_collect())
        result_ev = [d for ev, d in events if ev == "result"][-1]
        assert result_ev["passed"] is True, f"Pipeline failed: errors={result_ev.get('errors')} steps={result_ev.get('steps')}"
        assert any("1.12.25" in w and "1.14.9" in w for w in result_ev["warnings"])
        # Confirm the config sent to POST /v1/validate was adapted with 1.14.9 capabilities
        sent_cfg = mock_ctl.last_validated_config
        assert sent_cfg is not None
        assert "sniff" not in sent_cfg["inbounds"][0]
        assert "domain_strategy" not in sent_cfg["inbounds"][0]
        assert "store_rdrc" not in sent_cfg["experimental"]["cache_file"]
