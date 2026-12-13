"""Unit & API tests for Setup Wizard, hot-reloadable runtime settings, overlay, SSH & UniFi."""
from __future__ import annotations

import json
import stat
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import BACKEND_ROOT, Settings
from app.gateway_driver import LegacySSHDriver
from app.main import create_app


def _make_fresh_app(tmp_path: Path, **overrides: Any) -> tuple[Any, TestClient, Path, Path]:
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


def test_setup_status_matrix_empty_existing_and_complete(tmp_path: Path):
    # 1. Truly fresh empty instance -> needs_setup=True
    _app1, c1, _d1, _s1 = _make_fresh_app(tmp_path / "fresh")
    r1 = c1.get("/api/setup/status")
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["setup_completed"] is False
    assert b1["auto_detected_existing"] is False
    assert b1["needs_setup"] is True

    # Explicit complete persists setup_completed=True and flips needs_setup=False
    r_done = c1.post(
        "/api/setup/complete",
        json={"deployment_mode": "side_router", "sub_base_url": "http://192.0.2.50:8080"},
    )
    assert r_done.status_code == 200
    bd = r_done.json()
    assert bd["setup_completed"] is True
    assert bd["needs_setup"] is False
    assert bd["deployment_mode"] == "side_router"

    # 2. Existing live/policy.yaml -> auto_detected_existing=True, needs_setup=False
    d2 = tmp_path / "with_live" / "data"
    (d2 / "live").mkdir(parents=True)
    (d2 / "live" / "policy.yaml").write_text("version: 1\n", encoding="utf-8")
    _app2, c2, _, _ = _make_fresh_app(tmp_path / "with_live")
    b2 = c2.get("/api/setup/status").json()
    assert b2["has_live_policy"] is True
    assert b2["auto_detected_existing"] is True
    assert b2["needs_setup"] is False

    # 3. Existing GATEWAY_API_URL / MOMO_API_URL env -> auto_detected_existing=True, needs_setup=False
    _app3, c3, _, _ = _make_fresh_app(tmp_path / "with_env", momo_api_url="http://192.0.2.2:9095")
    b3 = c3.get("/api/setup/status").json()
    assert b3["auto_detected_existing"] is True
    assert b3["needs_setup"] is False
    assert b3["gateway_configured"] is True

    # 4. Existing nodes -> auto_detected_existing=True, needs_setup=False
    s4 = tmp_path / "with_nodes" / "secrets"
    s4.mkdir(parents=True)
    (s4 / "nodes.json").write_text(
        json.dumps({"nodes": [{"id": "n1", "enabled": True, "outbound": {"tag": "HK", "type": "trojan"}}]}),
        encoding="utf-8",
    )
    _app4, c4, _, _ = _make_fresh_app(tmp_path / "with_nodes")
    b4 = c4.get("/api/setup/status").json()
    assert b4["has_nodes_or_subs"] is True
    assert b4["auto_detected_existing"] is True
    assert b4["needs_setup"] is False


def test_runtime_settings_permissions_precedence_clear_and_validation(tmp_path: Path):
    app, client, _data_dir, secrets_dir = _make_fresh_app(
        tmp_path / "rt",
        sub_base_url="http://192.0.2.50:8080",
        gateway_api_url="http://192.0.2.2:9095",
        router_ssh="root@192.0.2.2",
        sub_fetch_proxy="http://192.0.2.2:7890",
        conn_agents=(("192.0.2.50", "http://192.0.2.50:9105"),),
    )

    # Initial values fall back to env
    r0 = client.get("/api/settings")
    assert r0.status_code == 200
    d0 = r0.json()
    assert d0["sub_base_url"] == "http://192.0.2.50:8080"
    assert d0["sources"]["sub_base_url"] == "env"
    assert d0["sources"]["router_ssh"] == "env"
    assert d0["sources"]["sub_fetch_proxy"] == "env"
    assert len(d0["conn_agents"]) == 1

    # Save panel values + secret -> 0600 file, secret never returned in GET
    secret_val = "super-secret-clash-token-9988"
    r1 = client.put(
        "/api/settings",
        json={
            "deployment_mode": "side_router",
            "sub_base_url": "http://192.0.2.99:8080/",
            "gateway_api_url": "http://192.0.2.9:9095/",
            "gateway_api_secret": secret_val,
            "router_ssh": "admin@192.0.2.9:2222",
            "gateway_reload_cmd": "systemctl restart sing-box",
            "sub_fetch_proxy": "socks5h://192.0.2.9:7891",
            "conn_agents": [{"name": "192.0.2.99", "url": "http://192.0.2.99:9105"}],
            "diag_domestic_domain": "www.qq.com",
            "diag_overseas_domain": "www.cloudflare.com",
            "diag_dns_server": "192.0.2.3:53",
            "diag_pbr_probe_enabled": True,
        },
    )
    assert r1.status_code == 200
    assert secret_val not in r1.text
    d1 = r1.json()
    assert d1["gateway_api_secret_set"] is True
    assert d1["sources"]["gateway_api_secret"] == "panel"
    assert d1["sub_base_url"] == "http://192.0.2.99:8080"
    assert d1["router_ssh"] == "admin@192.0.2.9:2222"
    assert d1["effective_diag_pbr_probe_enabled"] is True

    rt_file = secrets_dir / "runtime_settings.json"
    assert rt_file.is_file()
    assert stat.S_IMODE(rt_file.stat().st_mode) == 0o600
    assert app.state.gateway_driver.get_clash_secret() == secret_val

    # Explicit clear of env-backed fields (`""` and `[]` and secret clear) overrides env!
    r2 = client.put(
        "/api/settings",
        json={
            "router_ssh": "",
            "sub_fetch_proxy": "",
            "conn_agents": [],
            "clear_gateway_api_secret": True,
            "diag_pbr_probe_enabled": None,
        },
    )
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["router_ssh"] == ""
    assert d2["sources"]["router_ssh"] == "panel"
    assert d2["sub_fetch_proxy"] == ""
    assert d2["conn_agents"] == []
    assert d2["gateway_api_secret_set"] is False
    assert app.state.gateway_driver.get_clash_secret() == ""
    # Tri-state None in side_router -> auto disables PBR probe
    assert d2["diag_pbr_probe_enabled"] is None
    assert d2["effective_diag_pbr_probe_enabled"] is False

    # Validation rejects control chars, shell injection, and bad URLs
    bad_payloads = [
        {"router_ssh": "root@192.0.2.2; rm -rf /"},
        {"router_ssh": "root@192.0.2.2\nid"},
        {"router_ssh": "-oProxyCommand=id"},
        {"gateway_reload_cmd": "/etc/init.d/momo restart; id"},
        {"gateway_reload_cmd": "echo hi\nwhoami"},
        {"gateway_api_url": "ftp://192.0.2.2:9095"},
        {"sub_base_url": "http://192.0.2.50:8080\nX-Injected: 1"},
        {"sub_fetch_proxy": "javascript:alert(1)"},
        {"diag_domestic_domain": "bad domain; ls"},
    ]
    for payload in bad_payloads:
        resp = client.put("/api/settings", json=payload)
        assert resp.status_code == 400, f"Expected 400 for {payload}, got {resp.status_code}"


def test_gateway_test_and_secret_redaction(tmp_path: Path, monkeypatch):
    _app, client, _, _ = _make_fresh_app(tmp_path / "gwtest")
    sec = "gw-secret-leak-guard-777"

    class MockClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, url: str, headers=None):
            if "fail.test" in url:
                raise httpx.ConnectError(f"failed with bearer={sec}")
            assert headers and headers.get("Authorization") == f"Bearer {sec}"
            return httpx.Response(200, json={"version": "sing-box 1.12.25"})

    monkeypatch.setattr("app.routers.settings.httpx.AsyncClient", MockClient)

    r_ok = client.post("/api/settings/gateway/test", json={"url": "http://192.0.2.2:9095", "secret": sec})
    assert r_ok.status_code == 200
    assert r_ok.json()["ok"] is True
    assert r_ok.json()["version"] == "sing-box 1.12.25"
    assert sec not in r_ok.text

    r_err = client.post("/api/settings/gateway/test", json={"url": "http://fail.test:9095", "secret": sec})
    assert r_err.status_code == 200
    assert r_err.json()["ok"] is False
    assert sec not in r_err.text
    assert "***" in (r_err.json()["error"] or "")


def test_gateway_overlay_presets_secret_sync_and_client_overlay_seed(tmp_path: Path):
    app, client, _, secrets_dir = _make_fresh_app(tmp_path / "overlay")

    # Initial GET returns defaults without leaking secrets
    r0 = client.get("/api/settings/gateway/overlay")
    assert r0.status_code == 200
    assert r0.json()["exists"] is False
    assert r0.json()["client_overlay_exists"] is False

    # PUT openwrt_momo preset with secret -> writes 0600, auto-seeds client-overlay.json, syncs gateway_api_secret
    ov_secret = "overlay-secret-abc123"
    r1 = client.put(
        "/api/settings/gateway/overlay",
        json={
            "preset": "openwrt_momo",
            "tproxy_port": 7895,
            "dns_port": 1053,
            "mixed_port": 7890,
            "clash_api_listen": "0.0.0.0:9095",
            "cache_file_path": "/etc/momo/run/cache.db",
            "clash_api_secret": ov_secret,
            "sync_gateway_secret": True,
        },
    )
    assert r1.status_code == 200
    assert ov_secret not in r1.text
    b1 = r1.json()
    assert b1["exists"] is True
    assert b1["preset"] == "openwrt_momo"
    assert b1["clash_api_secret_set"] is True
    assert b1["client_overlay_exists"] is True
    assert stat.S_IMODE((secrets_dir / "singbox-overlay.json").stat().st_mode) == 0o600
    assert stat.S_IMODE((secrets_dir / "client-overlay.json").stat().st_mode) == 0o600
    assert app.state.gateway_driver.get_clash_secret() == ov_secret

    # Inject a custom extra key and confirm update preserves extra keys + preserves existing secret when omitted
    raw_ov = json.loads((secrets_dir / "singbox-overlay.json").read_text(encoding="utf-8"))
    raw_ov["custom_user_flag"] = "keep-me"
    (secrets_dir / "singbox-overlay.json").write_text(json.dumps(raw_ov), encoding="utf-8")

    r2 = client.put(
        "/api/settings/gateway/overlay",
        json={
            "preset": "linux_singbox",
            "tproxy_port": 7895,
            "dns_port": 1053,
            "mixed_port": 7890,
            "clash_api_listen": "0.0.0.0:9095",
            "cache_file_path": "/var/lib/sing-box/cache.db",
        },
    )
    assert r2.status_code == 200
    assert r2.json()["preset"] == "linux_singbox"
    assert r2.json()["clash_api_secret_set"] is True
    raw_after = json.loads((secrets_dir / "singbox-overlay.json").read_text(encoding="utf-8"))
    assert raw_after["custom_user_flag"] == "keep-me"
    assert raw_after["experimental"]["clash_api"]["secret"] == ov_secret

    # Explicit clear sets secret="" and syncs to runtime_settings
    r3 = client.put(
        "/api/settings/gateway/overlay",
        json={
            "preset": "custom",
            "tproxy_port": 7896,
            "dns_port": 1054,
            "mixed_port": 7891,
            "clash_api_listen": "127.0.0.1:9096",
            "cache_file_path": "/tmp/cache.db",
            "clear_clash_api_secret": True,
            "sync_gateway_secret": True,
        },
    )
    assert r3.status_code == 200
    assert r3.json()["preset"] == "custom"
    assert r3.json()["clash_api_secret_set"] is False
    assert app.state.gateway_driver.get_clash_secret() == ""


def test_ssh_key_generation_rotation_test_and_driver_args(tmp_path: Path, monkeypatch):
    app, client, _, secrets_dir = _make_fresh_app(tmp_path / "ssh")

    # Generate managed ed25519 keypair
    r_gen = client.post("/api/settings/ssh/generate", json={"rotate": False})
    assert r_gen.status_code == 200
    g1 = r_gen.json()
    assert g1["has_managed_key"] is True
    assert g1["active_key_source"] == "managed"
    assert g1["public_key"].startswith("ssh-ed25519 ")
    assert "PRIVATE KEY" not in r_gen.text
    assert "/etc/dropbear/authorized_keys" in g1["install_cmd_dropbear"]
    assert "~/.ssh/authorized_keys" in g1["install_cmd_openssh"]

    ssh_dir = secrets_dir / "ssh"
    priv_path = ssh_dir / "id_ed25519"
    pub_path = ssh_dir / "id_ed25519.pub"
    assert stat.S_IMODE(ssh_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(priv_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(pub_path.stat().st_mode) == 0o644

    # Idempotent non-rotate keeps exact same key
    r_same = client.post("/api/settings/ssh/generate", json={"rotate": False})
    assert r_same.json()["public_key"] == g1["public_key"]

    # Explicit rotate creates a brand-new keypair
    r_rot = client.post("/api/settings/ssh/generate", json={"rotate": True})
    assert r_rot.status_code == 200
    assert r_rot.json()["public_key"] != g1["public_key"]

    # Mock ssh-keyscan + ssh execution for POST /api/settings/ssh/test
    def fake_run(cmd, *args, **kwargs):
        if cmd[0] == "ssh-keyscan":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="[192.0.2.2]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockHostKeyData\n",
                stderr="",
            )
        if cmd[0] == "ssh":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="SSH_OK\nsing-box version 1.12.25\n",
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr("app.routers.settings.subprocess.run", fake_run)
    r_test = client.post("/api/settings/ssh/test", json={"router_ssh": "root@192.0.2.2:2222", "scan_host_key": True})
    assert r_test.status_code == 200
    tb = r_test.json()
    assert tb["ok"] is True
    assert tb["ssh_ok"] is True
    assert tb["host_key_saved"] is True
    assert "sing-box" in (tb["singbox_version"] or "")
    kh_path = ssh_dir / "known_hosts"
    assert kh_path.is_file()

    # Running ssh test twice deduplicates known_hosts cleanly
    client.post("/api/settings/ssh/test", json={"router_ssh": "root@192.0.2.2:2222", "scan_host_key": True})
    kh_lines = [l for l in kh_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(kh_lines) == 1

    # Verify LegacySSHDriver.build_ssh_cmd prefers managed key + known_hosts + parses :port
    drv = app.state.gateway_driver
    assert isinstance(drv, LegacySSHDriver)
    argv = drv.build_ssh_cmd("echo hi", target_override="root@192.0.2.2:2222")
    assert "-p" in argv and "2222" in argv
    assert "-i" in argv and str(priv_path) in argv
    assert "IdentitiesOnly=yes" in argv
    assert any(a.startswith("UserKnownHostsFile=") and str(kh_path) in a for a in argv)
    assert "root@192.0.2.2" in argv

    # When managed key is removed, driver falls back seamlessly without -i
    priv_path.unlink()
    kh_path.unlink()
    fallback_argv = drv.build_ssh_cmd("echo hi", target_override="root@192.0.2.2")
    assert "-i" not in fallback_argv
    assert "-p" not in fallback_argv
    assert "root@192.0.2.2" in fallback_argv


def test_unifi_settings_crud_and_secret_redaction(tmp_path: Path, monkeypatch):
    _app, client, _, secrets_dir = _make_fresh_app(tmp_path / "unifi")
    api_key = "unifi-super-secret-key-555"

    r_save = client.put(
        "/api/settings/unifi",
        json={"url": "https://192.0.2.1", "api_key": api_key, "site": "default", "verify_ssl": False},
    )
    assert r_save.status_code == 200
    assert api_key not in r_save.text
    assert r_save.json()["configured"] is True
    assert r_save.json()["has_api_key"] is True
    unifi_env = secrets_dir / "unifi.env"
    assert stat.S_IMODE(unifi_env.stat().st_mode) == 0o600

    # Updating non-secret field preserves existing API key
    r_upd = client.put(
        "/api/settings/unifi",
        json={"url": "https://192.0.2.1:443", "site": "home", "verify_ssl": True},
    )
    assert r_upd.status_code == 200
    assert r_upd.json()["has_api_key"] is True
    assert r_upd.json()["site"] == "home"
    assert api_key in unifi_env.read_text(encoding="utf-8")

    # Test UniFi connection (success & secret-redacted error)
    async def fake_fetch_ok(host, key, *, site="default", verify_ssl=False, timeout=6.0):
        assert key == api_key
        return {"192.0.2.10": {"name": "Mac"}, "192.0.2.11": {"name": "iPhone"}}

    monkeypatch.setattr("app.routers.settings.fetch_unifi_clients", fake_fetch_ok)
    r_test = client.post("/api/settings/unifi/test", json={"use_saved_key": True})
    assert r_test.status_code == 200
    assert r_test.json()["ok"] is True
    assert r_test.json()["device_count"] == 2

    async def fake_fetch_err(host, key, *, site="default", verify_ssl=False, timeout=6.0):
        raise RuntimeError(f"auth failed for key={key}")

    monkeypatch.setattr("app.routers.settings.fetch_unifi_clients", fake_fetch_err)
    r_err = client.post("/api/settings/unifi/test", json={"use_saved_key": True})
    assert r_err.status_code == 200
    assert r_err.json()["ok"] is False
    assert api_key not in r_err.text
    assert "***" in (r_err.json()["error"] or "")

    # Delete clears unifi.env & updates /api/features immediately
    r_del = client.delete("/api/settings/unifi")
    assert r_del.status_code == 200
    assert r_del.json()["configured"] is False
    assert not unifi_env.exists()
    assert client.get("/api/features").json()["unifi_configured"] is False


def test_hot_reload_mode_switching_features_links_and_diagnostics(tmp_path: Path):
    app, client, _, _ = _make_fresh_app(
        tmp_path / "hotreload",
        gateway_api_url="http://192.0.2.2:9095",
        router_ssh="root@192.0.2.2",
        sub_base_url="http://192.0.2.50:8080",
    )

    # Initial: pbr_router
    f0 = client.get("/api/features").json()
    assert f0["deployment_mode"] == "pbr_router"
    assert f0["gateway_configured"] is True
    assert f0["ssh_configured"] is True
    assert f0["sub_base_url"] == "http://192.0.2.50:8080"

    # Hot-switch to client_only + update sub_base_url & sub_fetch_proxy (NO restart!)
    client.put(
        "/api/settings",
        json={
            "deployment_mode": "client_only",
            "sub_base_url": "http://192.0.2.88:9000",
            "sub_fetch_proxy": "http://192.0.2.2:7890",
        },
    )
    f1 = client.get("/api/features").json()
    assert f1["deployment_mode"] == "client_only"
    assert f1["sub_base_url"] == "http://192.0.2.88:9000"
    assert f1["fetch_proxy_configured"] is True
    assert app.state.subscriptions.fetch_proxy == "http://192.0.2.2:7890"
    assert app.state.gateway_driver.ssh_available is False

    # Subscription links reflect new sub_base_url immediately
    links_resp = client.get("/api/nodes/subscription-links").json()
    assert links_resp["links"][0]["url"].startswith("http://192.0.2.88:9000/sub?")

    # Diagnostics in client_only cleanly skips gateway_proxy, pbr_return, dns_realip
    diag_client = client.post("/api/diagnostics/run").json()
    assert diag_client["deployment_mode"] == "client_only"
    checks_map = {c["id"]: c for c in diag_client["checks"]}
    assert checks_map["gateway_proxy"]["status"] == "skipped"
    assert checks_map["pbr_return"]["status"] == "skipped"
    assert checks_map["dns_realip"]["status"] == "skipped"
    assert diag_client["status"] == "ok"

    # Hot-switch to side_router -> pbr_return still skipped by default, gateway_driver active again
    client.put("/api/settings", json={"deployment_mode": "side_router"})
    assert app.state.gateway_driver.deployment_mode == "side_router"
    assert app.state.gateway_driver.ssh_available is True
    assert app.state.gateway_driver.pbr_probe_enabled is False
    pbr_res = app.state.gateway_driver.probe_pbr_return()
    assert pbr_res["status"] == "skipped"
    assert "旁路由" in pbr_res["summary"]

    # Hot-switch back to pbr_router -> pbr_probe_enabled becomes True immediately
    client.put("/api/settings", json={"deployment_mode": "pbr_router"})
    assert app.state.gateway_driver.deployment_mode == "pbr_router"
    assert app.state.gateway_driver.pbr_probe_enabled is True


def test_gateway_overlay_detect_momo_linux_and_secret_redaction(tmp_path: Path, monkeypatch):
    _app, client, _, _ = _make_fresh_app(
        tmp_path / "detect",
        router_ssh="root@192.0.2.2",
    )

    momo_secret = "momo-clash-secret-never-leak-999"
    outbound_pw = "outbound-node-password-never-leak-888"
    momo_cfg = {
        "inbounds": [
            {"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7891},
            {"type": "direct", "tag": "dns-in", "listen": "::", "listen_port": 1053},
            {"type": "mixed", "tag": "mixed-in", "listen": "0.0.0.0", "listen_port": 7890},
        ],
        "outbounds": [
            {"type": "trojan", "tag": "node-1", "server": "203.0.113.10", "password": outbound_pw},
        ],
        "experimental": {
            "clash_api": {"external_controller": "0.0.0.0:9095", "secret": momo_secret},
            "cache_file": {"enabled": True, "path": "/etc/momo/run/cache.db"},
        },
    }

    captured_cmds: list[list[str]] = []

    def fake_run_momo(cmd, *args, **kwargs):
        captured_cmds.append(list(cmd))
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=f"POLICYGATE_CFG_PATH=/etc/momo/run/config.json\n{json.dumps(momo_cfg)}",
            stderr="",
        )

    monkeypatch.setattr("app.gateway_driver.subprocess.run", fake_run_momo)

    # Empty body falls back to saved router_ssh
    r_momo = client.post("/api/settings/gateway/overlay/detect", json={})
    assert r_momo.status_code == 200
    assert momo_secret not in r_momo.text
    assert outbound_pw not in r_momo.text
    assert "outbounds" not in r_momo.text
    bm = r_momo.json()
    assert bm["ok"] is True
    assert bm["config_path"] == "/etc/momo/run/config.json"
    assert bm["preset"] == "openwrt_momo"
    assert bm["tproxy_port"] == 7891
    assert bm["dns_port"] == 1053
    assert bm["mixed_port"] == 7890
    assert bm["clash_api_listen"] == "0.0.0.0:9095"
    assert bm["clash_api_secret_set"] is True
    assert bm["cache_file_path"] == "/etc/momo/run/cache.db"
    assert bm["error"] is None
    assert "BatchMode=yes" in captured_cmds[-1]
    assert "root@192.0.2.2" in captured_cmds[-1]

    # Generic Linux sing-box config with unsaved router_ssh override, socks fallback, and direct DNS preference
    linux_cfg = {
        "inbounds": [
            {"type": "direct", "tag": "redir-other", "listen_port": 1234},
            {"type": "direct", "tag": "dns-listen", "listen_port": 5353},
            {"type": "tproxy", "tag": "tp-in", "listen_port": 7895},
            {"type": "socks", "tag": "socks-in", "listen_port": 1080},
        ],
        "outbounds": [{"type": "vless", "tag": "edge", "uuid": "11111111-2222-3333-4444-555555555555"}],
        "experimental": {
            "clash_api": {"external_controller": "127.0.0.1:9090", "secret": ""},
            "cache_file": {"enabled": True, "path": "/var/lib/sing-box/cache.db"},
        },
    }

    def fake_run_linux(cmd, *args, **kwargs):
        captured_cmds.append(list(cmd))
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=f"POLICYGATE_CFG_PATH=/etc/sing-box/config.json\n{json.dumps(linux_cfg)}",
            stderr="",
        )

    monkeypatch.setattr("app.gateway_driver.subprocess.run", fake_run_linux)

    r_linux = client.post(
        "/api/settings/gateway/overlay/detect",
        json={"router_ssh": "admin@192.0.2.9:2222"},
    )
    assert r_linux.status_code == 200
    assert "11111111-2222-3333-4444-555555555555" not in r_linux.text
    bl = r_linux.json()
    assert bl["ok"] is True
    assert bl["config_path"] == "/etc/sing-box/config.json"
    assert bl["preset"] == "linux_singbox"
    assert bl["tproxy_port"] == 7895
    assert bl["dns_port"] == 5353
    assert bl["mixed_port"] == 1080
    assert bl["clash_api_listen"] == "127.0.0.1:9090"
    assert bl["clash_api_secret_set"] is False
    assert bl["cache_file_path"] == "/var/lib/sing-box/cache.db"
    assert "admin@192.0.2.9" in captured_cmds[-1]
    assert "-p" in captured_cmds[-1] and "2222" in captured_cmds[-1]


def test_gateway_overlay_detect_error_cases(tmp_path: Path, monkeypatch):
    # 1. Missing SSH target returns graceful Chinese message
    _app, client, _, _ = _make_fresh_app(tmp_path / "detect_err", router_ssh="")
    r_missing_ssh = client.post("/api/settings/gateway/overlay/detect", json={})
    assert r_missing_ssh.status_code == 200
    b_missing = r_missing_ssh.json()
    assert b_missing["ok"] is False
    assert "SSH" in (b_missing["error"] or "")

    # 2. Malicious / invalid router_ssh rejected with 400
    r_bad = client.post(
        "/api/settings/gateway/overlay/detect",
        json={"router_ssh": "root@192.0.2.2; cat /etc/passwd"},
    )
    assert r_bad.status_code == 400

    # 3. Missing remote config file
    client.put("/api/settings", json={"router_ssh": "root@192.0.2.2"})
    monkeypatch.setattr(
        "app.gateway_driver.subprocess.run",
        lambda cmd, *a, **kw: subprocess.CompletedProcess(cmd, 0, stdout="POLICYGATE_CFG_MISSING\n", stderr=""),
    )
    r_no_cfg = client.post("/api/settings/gateway/overlay/detect", json={})
    assert r_no_cfg.status_code == 200
    assert r_no_cfg.json()["ok"] is False
    assert "未找到" in (r_no_cfg.json()["error"] or "")

    # 4. SSH failure & timeout & invalid JSON (with secret redaction)
    gw_secret = "saved-gateway-secret-456"
    client.put("/api/settings", json={"gateway_api_secret": gw_secret})

    monkeypatch.setattr(
        "app.gateway_driver.subprocess.run",
        lambda cmd, *a, **kw: subprocess.CompletedProcess(
            cmd, 255, stdout="", stderr=f"Permission denied (publickey) token={gw_secret}"
        ),
    )
    r_ssh_err = client.post("/api/settings/gateway/overlay/detect", json={})
    assert r_ssh_err.status_code == 200
    assert r_ssh_err.json()["ok"] is False
    assert gw_secret not in r_ssh_err.text
    assert "SSH 探测失败" in (r_ssh_err.json()["error"] or "")

    def raise_timeout(cmd, *a, **kw):
        raise subprocess.TimeoutExpired(cmd, 8)

    monkeypatch.setattr("app.gateway_driver.subprocess.run", raise_timeout)
    r_timeout = client.post("/api/settings/gateway/overlay/detect", json={})
    assert r_timeout.status_code == 200
    assert r_timeout.json()["ok"] is False
    assert "超时" in (r_timeout.json()["error"] or "")

    monkeypatch.setattr(
        "app.gateway_driver.subprocess.run",
        lambda cmd, *a, **kw: subprocess.CompletedProcess(
            cmd,
            0,
            stdout=f'POLICYGATE_CFG_PATH=/etc/momo/run/config.json\n{{"secret":"{gw_secret}",',
            stderr="",
        ),
    )
    r_bad_json = client.post("/api/settings/gateway/overlay/detect", json={})
    assert r_bad_json.status_code == 200
    assert r_bad_json.json()["ok"] is False
    assert gw_secret not in r_bad_json.text
    assert "JSON" in (r_bad_json.json()["error"] or "")
