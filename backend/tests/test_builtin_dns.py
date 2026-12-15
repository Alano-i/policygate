"""Offline panel → NativeAgentDriver → authenticated Unix socket integration."""
import json
import secrets
import stat
import tempfile
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler
from socketserver import UnixStreamServer
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from app.config import load_settings
from app.main import create_app


@pytest.fixture
def gateway(test_env, monkeypatch):
    monkeypatch.delenv("AGH_URL", raising=False)
    token = secrets.token_hex(16)
    state = {"enabled": True, "items": [], "calls": []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def handle_dns(self):
            url = urlsplit(self.path)
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            state["calls"].append((self.command, url.path, parse_qs(url.query), body))
            code, data = 200, {"ok": True}
            if self.headers.get("Authorization") != f"Bearer {token}":
                code, data = 401, {"error": "unauthorized"}
            elif url.path == "/v1/dns/status":
                data = {"enabled": state["enabled"], "running": state["enabled"], "num_dns_queries": 7,
                        "upstream": "127.0.0.1:1053", "private_field": token}
            elif url.path == "/v1/dns/querylog":
                data = {"total": 2, "items": [
                    {"time": "2026-01-02T03:04:05Z", "client": ip,
                     "question": {"name": "box.test", "type": "A", "class": "IN"},
                     "elapsed_ms": 0.25, "reason": "Rewrite", "status": "rewritten",
                     "answer": [{"value": "192.0.2.3", "type": "A", "ttl": 60}]}
                    for ip in ("192.0.2.1", "192.0.2.2")
                ]}
            elif url.path == "/v1/dns/rewrites":
                if self.command == "GET":
                    data = {"items": state["items"]}
                elif self.command == "POST":
                    if body in state["items"]:
                        code, data = 400, {"error": "duplicate"}
                    else:
                        state["items"].append(body)
                        data["item"] = body
                elif self.command == "PUT":
                    state["items"].remove(body["target"])
                    state["items"].append(body["update"])
                    data["item"] = body["update"]
                elif self.command == "DELETE":
                    state["items"].remove(body)
            elif url.path != "/v1/dns/cache/clear":
                code, data = 404, {"error": "unknown endpoint"}
            self.send_response(code)
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        do_GET = do_POST = do_PUT = do_DELETE = handle_dns

    with tempfile.TemporaryDirectory() as folder, UnixStreamServer(folder + "/ctl", Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        try:
            client = test_env["client"]
            resp = client.put("/api/settings/runtime", json={
                "gateway_driver": "native_agent", "gateway_ctl_socket": server.server_address,
                "gateway_ctl_token": token,
            })
            assert resp.status_code == 200 and token not in resp.text
            yield state
        finally:
            server.shutdown()
            thread.join()


def test_select_provider(test_env, gateway, monkeypatch):
    client = test_env["client"]
    cfg = client.get("/api/dns/config").json()
    assert cfg["dns_provider"] == "auto" and cfg["effective_provider"] == "builtin"
    assert cfg["builtin_available"] and not cfg["supports_protection"]
    assert "private_field" not in cfg["builtin_status"]
    gateway["enabled"] = False
    assert client.get("/api/dns/config").json()["effective_provider"] == "disabled"
    gateway["enabled"] = True
    monkeypatch.setenv("AGH_URL", "http://agh.test")
    cfg = client.get("/api/dns/config").json()
    assert cfg["effective_provider"] == "adguard" and cfg["supports_protection"]
    for value in ("adguard", "builtin", "disabled"):
        response = client.put("/api/dns/config", json={"dns_provider": value})
        assert response.json()["effective_provider"] == value
        assert response.json()["url"] == "http://agh.test"
        assert client.get("/api/settings/runtime").json()["dns_provider"] == value
    count = len(gateway["calls"])
    assert not client.get("/api/dns/status").json()["configured"]
    assert client.post("/api/dns/cache/clear").status_code == 503
    assert len(gateway["calls"]) == count
    runtime = test_env["secrets_dir"] / "runtime_settings.json"
    assert stat.S_IMODE(runtime.stat().st_mode) == 0o600
    assert json.loads(runtime.read_text())["dns_provider"] == "disabled"
    assert client.put("/api/settings/runtime", json={"dns_provider": "bad"}).status_code == 422
    assert client.put("/api/dns/config", json={"dns_provider": "bad"}).status_code == 422
    monkeypatch.setenv("DNS_PROVIDER", "builtin")
    assert load_settings().dns_provider == "builtin"
    saved = client.put("/api/dns/config", json={"dns_provider": "auto", "url": "http://agh.test"})
    assert saved.json()["effective_provider"] == "adguard"
    assert stat.S_IMODE((runtime.parent / "agh.env").stat().st_mode) == 0o600


def test_builtin_uds_contract(test_env, gateway):
    client = test_env["client"]
    assert client.put("/api/dns/config", json={"dns_provider": "builtin"}).status_code == 200
    status = client.get("/api/dns/status").json()
    assert status["reachable"] and status["running"] and status["num_dns_queries"] == 7
    assert status["upstream_dns"] == ["127.0.0.1:1053"] and "private_field" not in status
    registry = test_env["app"].state.device_registry
    registry.set_alias("192.0.2.1", "Lab", "")
    registry.set_unifi_clients_for_test({"192.0.2.2": {"name": "Tablet", "source": "unifi-sta"}})
    rows = client.get("/api/dns/querylog?search=box&response_status=rewritten&limit=5").json()["items"]
    assert [(r["device_name"], r["device_source"]) for r in rows] == [("Lab", "manual"), ("Tablet", "unifi")]
    assert rows[0]["answers"] == ["192.0.2.3"] and rows[0]["domain"] == "box.test"
    assert rows[0]["query_type"] == "A" and rows[0]["elapsed_ms"] == 0.25
    assert gateway["calls"][-1][2] == {"limit": ["5"], "search": ["box"], "status": ["rewritten"]}
    assert len(client.get("/api/dns/querylog?client=lab").json()["items"]) == 1

    path = "/api/dns/rewrites"
    old = {"domain": "box.test", "answer": "192.0.2.3"}
    new = {"domain": "*.box.test", "answer": "2001:db8::1"}
    assert client.post(path, json=old).json()["item"] == dict(old, enabled=True)
    assert client.post(path, json=old).status_code == 400
    assert client.put(path, json={"target": old, "update": new}).json()["ok"]
    assert gateway["calls"][-1][-1] == {"target": old, "update": new}
    assert client.get(path).json()["items"] == [dict(new, enabled=True)]
    assert client.request("DELETE", path, json=new).json()["ok"]
    assert not gateway["items"]
    assert client.post("/api/dns/cache/clear").json()["ok"]
    assert gateway["calls"][-1][:2] == ("POST", "/v1/dns/cache/clear")
    protection = client.post("/api/dns/protection", json={"enabled": True})
    assert protection.status_code == 400 and "内置 DNS 不含广告拦截保护开关" in protection.text
    gateway["enabled"] = False
    assert not client.get("/api/dns/status").json()["reachable"]
    assert client.post(path, json=old).status_code == 503


def test_dns_auth_and_csrf(test_env):
    token = secrets.token_hex(20)
    client = TestClient(create_app(replace(test_env["settings"], admin_auth_token=token)))
    assert client.get("/api/dns/status").status_code == 401
    for path in ("/api/dns/config", "/api/settings/runtime"):
        body = {"dns_provider": "disabled"}
        assert client.put(path, json=body).status_code == 401
        headers = {"Authorization": f"Bearer {token}", "Origin": "https://untrusted.test"}
        assert client.put(path, json=body, headers=headers).status_code == 403
        headers["Origin"] = "http://testserver"
        assert client.put(path, json=body, headers=headers).status_code == 200
