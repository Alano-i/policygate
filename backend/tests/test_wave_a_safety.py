"""Admin sessions, publishing, SSH, pinning and route ownership."""
import json
import os
import secrets
import shlex
import shutil
import stat
import subprocess
from unittest.mock import patch

import pytest
import yaml
from starlette.websockets import WebSocketDisconnect

from app.compiler import compile_policy
from app.config import BACKEND_ROOT
from app.device_id import validate_device_id
from app.gateway_driver import LegacySSHDriver
from app.node_parser import build_outbound_from_structured, clash_proxy_to_singbox, client_compat, parse_uri, serialize_uri
from app.renderer import Renderer
from app.runtime_settings import validate_gateway_reload_cmd, validate_url_field
from app.store import PolicyStore
from test_version_gated_phase2 import _base_policy, _make_app, _sample_proxies

ROOT = BACKEND_ROOT.parent
SCRIPT = ROOT / "gateway/scripts/policygate-dataplane.sh"
EXTRA = ROOT / "extras/pbr-return/pbr-return.sh"


def test_admin_http_and_ws_sessions(tmp_path):
    token = secrets.token_urlsafe()
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "index.html").write_text("sign in")
    _, client, _, _ = _make_app(tmp_path, admin_auth_token=token, frontend_dist_dir=dist)
    assert client.get("/").text == "sign in"
    assert client.get("/health").status_code == 200
    assert client.get("/sub").json()["detail"] != "Admin authentication required"
    assert client.get("/api/auth/status").json() == {"auth_required": True, "authenticated": False}
    assert client.get("/api/policy").status_code == 401
    assert client.post("/api/auth/login", json={"token": "wrong"}).status_code == 401
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/policy", headers=headers).status_code == 200
    assert client.get("/api/policy", headers={"x-admin-token": token}).status_code == 200
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/connections"):
            pytest.fail("accepted unauthenticated connection")
    with client.websocket_connect("/api/clash/connections", headers=headers):
        pass
    login = client.post("/api/auth/login", json={"token": token})
    cookie = login.headers["set-cookie"]
    assert token not in cookie + login.text
    assert "pg_session=" in cookie and "HttpOnly" in cookie and "SameSite=lax" in cookie
    assert client.get("/api/auth/status").json()["authenticated"]
    assert client.get("/api/policy").status_code == 200
    assert client.get("/api/policy", headers={"origin": "https://other.test"}).status_code == 401
    with client.websocket_connect("/ws/connections"):
        pass
    assert client.post("/api/auth/logout").status_code == 200
    assert client.get("/api/policy").status_code == 401
    client.cookies.set("pg_session", "9999999999.invalid")
    assert client.get("/api/policy").status_code == 401
    login = client.post("/api/auth/login", json={"token": token}, headers={"X-Forwarded-Proto": "https"})
    assert "Secure" in login.headers["set-cookie"]
    _, public, _, _ = _make_app(tmp_path / "public")
    assert public.get("/api/auth/status").json() == {"auth_required": False, "authenticated": True}
    assert public.get("/api/policy").status_code == 200
    assert "PANEL_BIND_IP:-127.0.0.1" in (ROOT / "docker-compose.stack.yml").read_text()


@pytest.mark.parametrize("bad", ["..", "a..b", ".dot", "a/b", "a\\b", "d:e", "/tmp/file", "a\n", "x ", "a"*65])
def test_reject_device_ids(bad, tmp_path):
    with pytest.raises(ValueError):
        validate_device_id(bad)
    assert not compile_policy(dict(_base_policy(), devices={bad: {}})).ok
    renderer = Renderer(BACKEND_ROOT / "engine")
    with pytest.raises(ValueError):
        renderer.render_all({}, [], {}, {}, {}, {bad: {}})
    store = PolicyStore(tmp_path / "data", tmp_path / "secrets")
    with pytest.raises(ValueError):
        store.publish_live_atomic("", {}, {f"device:{bad}:clash": "test"}, "invalid")
    with pytest.raises(ValueError):
        store.get_live_rendered("clash", bad)


def test_private_snapshots_and_device_membership(tmp_path):
    app, client, data, sec = _make_app(tmp_path)
    store = app.state.store
    rendered = dict(singbox="{}", clash="global", surge="text")
    rendered.update({"device:phone:clash": "private", "device:phone:surge": "device"})
    for _ in range(2):
        store.publish_live_atomic(store.read_draft_yaml(), {}, rendered, "publish")
    for directory in (store.live_dir, store.backups_dir):
        for path in [directory, *directory.rglob("*")]:
            assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600)
    dev = store.live_dir / "rendered/devices"
    assert store.get_live_rendered("clash", "PHONE") == "private"
    (dev / "other.yaml").write_text("not a published device")
    assert store.get_live_rendered("clash", "other") is None
    (dev / "phone.yaml").unlink()
    (dev / "phone.yaml").symlink_to(store.policy_path)
    assert store.get_live_rendered("clash", "phone") is None
    dev.chmod(0o755)
    PolicyStore(data, sec)
    assert stat.S_IMODE(dev.stat().st_mode) == 0o700
    with patch.object(store, "verify_sub_token", return_value=True):
        for device, expected in [("../escape", 400), ("space ", 400), ("other", 404)]:
            assert client.get("/sub", params={"token": "test", "target": "clash", "device": device}).status_code == expected


def test_health_url_and_scoped_reload():
    for char in ["'", chr(96), "\n", "\x7f", "\t"]:
        with pytest.raises(ValueError):
            validate_url_field("https://example.test/a" + char, "url")
    for cmd in ["sh -c id", "systemctl restart sing-box; echo", "echo hi", "systemctl restart *"]:
        with pytest.raises(ValueError):
            validate_gateway_reload_cmd(cmd)
    for cmd in ["/etc/init.d/momo restart", "/etc/init.d/sing-box restart", "systemctl restart sing-box",
                "/usr/local/bin/gateway-reload"]:
        assert validate_gateway_reload_cmd(cmd) == cmd
    url = "http://localhost/version?first=1&second=2"
    with patch("app.gateway_driver.subprocess.run") as run:
        driver = LegacySSHDriver("", router_ssh="router", local_check_url=url)
        run.return_value.returncode = 0
        assert driver.reload_gateway()[0]
        assert shlex.quote(url) in run.call_args.args[0][-1]
        run.reset_mock()
        driver = LegacySSHDriver("", router_ssh="router", local_check_url=url + "'")
        assert not driver.reload_gateway()[0]
        run.assert_not_called()


def test_hysteria_leaf_pin_preserved_and_never_implicitly_insecure():
    pin = "ab" * 32
    uri = f"hysteria2://p@host.example.test:443?pinSHA256={pin}#HK-Pin"
    node = parse_uri(uri)
    clash = clash_proxy_to_singbox(dict(type="hysteria2", name="HK-Pin", server="host.example.test",
                                       port=443, password="p", fingerprint=pin))
    for imported in (node, clash):
        assert imported["_tls_pin_sha256"] == pin and not imported["tls"].get("insecure")
        assert client_compat(imported) == {"singbox": False, "clash": True, "surge": False}
        assert parse_uri(serialize_uri(imported))["_tls_pin_sha256"] == pin
    renderer = Renderer(BACKEND_ROOT / "engine")
    rules = compile_policy(_base_policy()).rules_json
    rendered, meta = renderer.render_all_with_meta(rules, _sample_proxies() + [node], {}, {}, {})
    assert "HK-Pin" not in rendered["singbox"] and "HK-Pin" not in rendered["surge"]
    assert any("pinSHA256" in d["message"] for d in meta["degradations"])
    proxy = next(p for p in yaml.safe_load(rendered["clash"])["proxies"] if p["name"] == "HK-Pin")
    assert proxy["fingerprint"] == pin and not proxy.get("skip-cert-verify")
    explicit = parse_uri(uri.replace("?", "?insecure=1&"))
    assert explicit["tls"]["insecure"] and client_compat(explicit)["singbox"]
    result = renderer.render("singbox", rules, [explicit])
    assert "_tls_pin" not in result and "HK-Pin" in result


def test_overlay_enforces_safe_listeners(tmp_path):
    app, client, _, _ = _make_app(tmp_path)
    endpoint = "/api/settings/gateway/overlay"
    assert client.put(endpoint, json={}).status_code == 200
    store = app.state.store
    overlay = store.load_singbox_overlay()
    assert overlay["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:9095"
    mixed = next(i for i in overlay["inbounds"] if i["type"] == "mixed")
    assert mixed["listen"] == "127.0.0.1"
    for listen in ("localhost:9095", "[::1]:9095"):
        assert client.put(endpoint, json={"clash_api_listen": listen}).status_code == 200
    payload = {"clash_api_listen": "0.0.0.0:9095"}
    assert client.put(endpoint, json=payload).status_code == 422
    assert client.put(endpoint, json=dict(payload, clash_api_secret=secrets.token_urlsafe())).status_code == 200
    assert client.put(endpoint, json=dict(payload, clear_clash_api_secret=True)).status_code == 422
    mixed["listen"] = "0.0.0.0"
    store.singbox_overlay_path.write_text(json.dumps(overlay))
    assert client.put(endpoint, json={}).status_code == 422
    mixed["users"] = [{"username": "tester", "password": secrets.token_urlsafe()}]
    store.singbox_overlay_path.write_text(json.dumps(overlay))
    assert client.put(endpoint, json={}).status_code == 200


def test_scoped_route_cleanup_and_dash_status(tmp_path):
    for tool in ("ip", "nft"):
        stub = tmp_path / tool
        missing = "RTNETLINK answers: No such process" if tool == "ip" else "Error: No such file or directory"
        stub.write_text(
            '#!/bin/sh\necho "$@" >> "$TRACE"\n'
            'if [ "$*" = "-4 route get 192.0.2.1" ]; then echo "$ROUTE"; exit 0; fi\n'
            f'echo "${{STUB_ERROR:-{missing}}}" >&2\nexit 1\n'
        )
        stub.chmod(0o700)
    trace = tmp_path / "trace"

    def run(script, action, **settings):
        trace.write_text("")
        env = dict(os.environ, PATH=f"{tmp_path}:/usr/bin:/bin", TRACE=str(trace),
                   PBR_RETURN_ENV=str(tmp_path / "none"), **settings)
        return subprocess.run([shutil.which("dash") or "sh", script, action], env=env,
                              capture_output=True, text=True, timeout=4)
    for bad in ("0", "253", "254", "255", "main", "local", "default", "0100", "101", "90"):
        assert run(SCRIPT, "apply", TPROXY_TABLE=bad).returncode != 0
        assert not trace.read_text()
    assert run(EXTRA, "stop", PBR_TABLE="main").returncode != 0
    assert run(SCRIPT, "clear", PBR_RETURN_TABLE="100").returncode != 0
    assert run(SCRIPT, "clear", GATEWAY_NETWORK_MODE="none").returncode == 0
    assert not trace.read_text()
    for engine, expected, excluded in [("tun", "default dev tun0 table 101", "table 100"),
                                        ("tproxy", "local default dev lo table 100", "table 101")]:
        assert run(SCRIPT, "clear", GATEWAY_NETWORK_MODE="side_router", GATEWAY_PROXY_ENGINE=engine).returncode == 0
        calls = trace.read_text()
        assert "route del " + expected in calls
        assert excluded not in calls and "table 90" not in calls and "flush" not in calls
    assert run(SCRIPT, "clear", GATEWAY_TRANSIT_IFACE="eth1", GATEWAY_PBR_GW="192.0.2.1").returncode == 0
    assert "route del default via 192.0.2.1 dev eth1 table 90" in trace.read_text()
    assert run(SCRIPT, "clear", GATEWAY_NETWORK_MODE="side_router",
               STUB_ERROR="ip: can't find device 'tun0'").returncode == 0
    denied = run(SCRIPT, "clear", GATEWAY_NETWORK_MODE="side_router", STUB_ERROR="Operation not permitted")
    assert denied.returncode != 0 and "Operation not permitted" in denied.stderr
    discovery = dict(GATEWAY_TRANSIT_IFACE="auto", GATEWAY_PBR_GW=" 192.0.2.1 ")
    assert run(SCRIPT, "clear", **discovery, ROUTE="192.0.2.1 dev eth0 src 192.0.2.2").returncode == 0
    assert "route del default via 192.0.2.1 dev eth0 table 90" in trace.read_text()
    assert run(SCRIPT, "clear", **discovery, ROUTE="192.0.2.1 via 192.0.2.3 dev eth1").returncode != 0
    assert "route del default via" not in trace.read_text()
    assert run(EXTRA, "stop").returncode == 0
    assert "route del default via" in trace.read_text() and "flush" not in trace.read_text()
    status = run(SCRIPT, "status")
    assert status.returncode == 0 and "--- nftables ---" in status.stdout and "Illegal option" not in status.stderr


def test_structured_hysteria_edit_retains_pin_and_ignores_blank_fingerprints():
    proxy = dict(type="hysteria2", name="original", server="example.test", port=443, password="p")
    blank = clash_proxy_to_singbox(dict(proxy, fingerprint=" \t "))
    assert "_tls_pin_sha256" not in blank and not blank["tls"].get("insecure")
    pin = "ab" * 32
    existing = clash_proxy_to_singbox(dict(proxy, fingerprint=f" {pin}  "))
    edit = dict(type="hysteria2", tag="renamed", server="example.test", server_port=8443)
    changed = build_outbound_from_structured(edit, existing)
    assert changed["_tls_pin_sha256"] == pin
    assert not changed["tls"].get("insecure") and not client_compat(changed)["singbox"]


@pytest.mark.parametrize("loopback", ["127.0.0.1", "::1"])
def test_mixed_overlay_upgrade_requires_explicit_reset_and_preserves_legacy_skip(tmp_path, loopback):
    app, client, _, _ = _make_app(tmp_path, gateway_driver="legacy_ssh")
    endpoint = "/api/settings/gateway/overlay"
    path = app.state.store.singbox_overlay_path
    public = {"type": "mixed", "tag": "mixed-in", "listen": "0.0.0.0", "listen_port": 7890}
    custom = dict(public, tag="custom", listen_port=7891, users=[{"username": "tester", "password": secrets.token_urlsafe()}])
    path.write_text(json.dumps({"inbounds": [public, custom]}))
    before = path.read_bytes()
    # A legacy wizard skip or a runtime-only update must not migrate a stored overlay.
    overlay = client.get(endpoint).json()
    assert overlay["mixed_needs_loopback"] is True and overlay["mixed_port"] == public["listen_port"]
    assert client.put("/api/settings", json={"gateway_driver": "legacy_ssh"}).status_code == 200
    assert path.read_bytes() == before
    for body in ({}, {"mixed_listen": "0.0.0.0"}, {"mixed_listen": "192.0.2.1"}):
        assert client.put(endpoint, json=body).status_code == 422
        assert path.read_bytes() == before
    response = client.put(endpoint, json={"mixed_listen": loopback, "mixed_port": overlay["mixed_port"]})
    assert response.status_code == 200 and response.json()["mixed_needs_loopback"] is False
    assert "users" not in response.text
    saved = json.loads(path.read_text())["inbounds"]
    assert saved[0]["listen"] == loopback and saved[1] == custom
    assert client.put(endpoint, json={}).status_code == 200
