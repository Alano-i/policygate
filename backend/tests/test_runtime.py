"""Unit and API tests for momo Clash same-origin proxy, runtime overview, and delay tests."""
from __future__ import annotations

import json
from typing import Any

import httpx

from app.config import Settings
from app.main import create_app
from app.routers.runtime import parse_failover_log_line
from fastapi.testclient import TestClient


def test_parse_failover_log_line_levels():
    up = parse_failover_log_line("Thu Dec  3 22:51:24 2026 user.notice gateway-failover: node UP: 🇺🇸US-RackNerd (286ms)")
    assert up is not None
    assert up["level"] == "up"
    assert up["timestamp"] == "Thu Dec  3 22:51:24 2026"
    assert "286ms" in up["message"]

    down = parse_failover_log_line("Thu Dec  3 22:50:09 2026 user.notice gateway-failover: node DOWN: 🇺🇸US-RackNerd")
    assert down is not None and down["level"] == "down"

    sw = parse_failover_log_line("Fri Dec  4 01:00:00 2026 user.notice gateway-failover: group 🇺🇲 美国: 🇺🇸US-Premium-1 -> 🇺🇸US-RackNerd")
    assert sw is not None and sw["level"] == "switch"

    info = parse_failover_log_line("Fri Dec  4 01:00:01 2026 user.notice gateway-failover: started (groups: 🇺🇲 美国)")
    assert info is not None and info["level"] == "info"


def test_clash_http_proxy_success_auth_and_502(test_env, monkeypatch):
    client = test_env["client"]
    secrets_dir = test_env["secrets_dir"]

    # Inject optional clash_api.secret into overlay and verify Bearer header is sent (never leaked)
    clash_secret = "synthetic-clash-secret-4242"
    overlay_path = secrets_dir / "singbox-momo-overlay.json"
    overlay = json.loads(overlay_path.read_text(encoding="utf-8"))
    overlay["experimental"]["clash_api"]["secret"] = clash_secret
    overlay_path.write_text(json.dumps(overlay), encoding="utf-8")

    captured: list[dict[str, Any]] = []

    class MockAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, method: str, url: str, headers=None, content=None):
            captured.append({"method": method, "url": url, "headers": dict(headers or {}), "content": content})
            if url.endswith("/version"):
                return httpx.Response(200, json={"version": "sing-box 1.12.25", "meta": True})
            if method == "PUT" and "/proxies/" in url:
                return httpx.Response(204)
            return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr("app.routers.runtime.httpx.AsyncClient", MockAsyncClient)

    r_ver = client.get("/api/clash/version")
    assert r_ver.status_code == 200
    assert r_ver.json()["version"] == "sing-box 1.12.25"
    assert clash_secret not in r_ver.text
    assert captured[-1]["headers"].get("Authorization") == f"Bearer {clash_secret}"

    # PUT proxy switch with emoji/CJK name returns 204 cleanly
    r_put = client.put("/api/clash/proxies/%F0%9F%9A%80%20%E9%BB%98%E8%AE%A4%E4%BB%A3%E7%90%86", json={"name": "🇯🇵 日本"})
    assert r_put.status_code == 204
    assert captured[-1]["method"] == "PUT"
    assert "%F0%9F%9A%80" in captured[-1]["url"]

    # Upstream failure -> clean HTTP 502 JSON (no secret leak)
    class FailingAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, method: str, url: str, headers=None, content=None):
            raise httpx.ConnectError(f"Connection refused (secret={clash_secret})")

    monkeypatch.setattr("app.routers.runtime.httpx.AsyncClient", FailingAsyncClient)
    r_err = client.get("/api/clash/version")
    assert r_err.status_code == 502
    assert clash_secret not in r_err.text
    assert "detail" in r_err.json()


def test_runtime_overview_and_delay_test(test_env, monkeypatch):
    client = test_env["client"]

    mock_proxies = {
        "proxies": {
            "🚀 默认代理": {
                "type": "Selector",
                "now": "🇺🇲 美国",
                "all": ["🇺🇲 美国", "🇯🇵 日本"],
                "history": [],
            },
            "🇺🇲 美国": {
                "type": "Selector",
                "now": "🇺🇸US-Premium-1",
                "all": ["🇺🇸US-Premium-1", "🇺🇸US-RackNerd"],
                "history": [{"time": "2026-12-04T12:00:00Z", "delay": 165}],
            },
            "🇺🇸US-Premium-1": {
                "type": "Trojan",
                "history": [{"time": "2026-12-04T12:00:00Z", "delay": 165}],
            },
            "🇺🇸US-RackNerd": {
                "type": "Trojan",
                "history": [{"time": "2026-12-04T12:00:00Z", "delay": 290}],
            },
        }
    }
    mock_conns = {
        "uploadTotal": 102400,
        "downloadTotal": 909600,
        "memory": 45_000_000,
        "connections": [
            {"id": "c1", "metadata": {"host": "example.com"}, "chains": ["🇺🇸US-Premium-1", "🇺🇲 美国"]},
            {"id": "c2", "metadata": {"host": "github.com"}, "chains": ["🇺🇸US-Premium-1", "🇺🇲 美国"]},
        ],
    }

    class MockAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, url: str, headers=None):
            if url.endswith("/version"):
                return httpx.Response(200, json={"version": "sing-box 1.12.25"})
            if url.endswith("/proxies"):
                return httpx.Response(200, json=mock_proxies)
            if url.endswith("/connections"):
                return httpx.Response(200, json=mock_conns)
            if "/delay?" in url:
                if "RackNerd" in url:
                    return httpx.Response(504, json={"message": "timeout"})
                return httpx.Response(200, json={"delay": 148})
            return httpx.Response(404)

    monkeypatch.setattr("app.routers.runtime.httpx.AsyncClient", MockAsyncClient)
    monkeypatch.setattr(
        "app.routers.runtime._fetch_failover_logs_sync",
        lambda _ssh: [
            {"timestamp": "Fri Dec  4 01:24:34 2026", "level": "up", "message": "node UP: 🇺🇸US-RackNerd (372ms)", "raw": "raw"}
        ],
    )

    r_ov = client.get("/api/runtime/overview")
    assert r_ov.status_code == 200
    ov = r_ov.json()
    assert ov["online"] is True
    assert ov["version"] == "sing-box 1.12.25"
    assert ov["connections_count"] == 2
    assert ov["upload_total"] == 102400
    assert ov["download_total"] == 909600
    assert ov["memory_bytes"] == 45_000_000
    assert len(ov["groups"]) == 2
    # Scene group resolved delay via nested region group -> leaf node!
    scene_grp = next(g for g in ov["groups"] if g["name"] == "🚀 默认代理")
    assert scene_grp["category"] == "scene"
    assert scene_grp["resolved_node"] == "🇺🇸US-Premium-1"
    assert scene_grp["delay"] == 165
    assert ov["proxies"]["🇺🇸US-Premium-1"]["delay"] == 165
    assert ov["proxies"]["🇺🇸US-Premium-1"]["alive"] is True
    assert ov["failover_logs"][0]["level"] == "up"

    r_dt = client.post(
        "/api/runtime/delay-test",
        json={"names": ["🇺🇸US-Premium-1", "🇺🇸US-RackNerd"], "timeout_ms": 3000},
    )
    assert r_dt.status_code == 200
    res = r_dt.json()["results"]
    assert res["🇺🇸US-Premium-1"]["delay_ms"] == 148
    assert res["🇺🇸US-RackNerd"]["delay_ms"] is None
    assert "timeout" in res["🇺🇸US-RackNerd"]["error"]


def test_spa_mount_and_api_exclusion(tmp_path):
    data_dir = tmp_path / "data"
    secrets_dir = tmp_path / "secrets"
    dist_dir = tmp_path / "dist"
    for d in (data_dir, secrets_dir, dist_dir):
        d.mkdir()
    (dist_dir / "index.html").write_text("<html><body>POLICY_PANEL_SPA</body></html>", encoding="utf-8")

    cfg = Settings(
        data_dir=data_dir,
        secrets_dir=secrets_dir,
        frontend_dist_dir=dist_dir,
        router_ssh="",
        mihomo_bin="mihomo",
        singbox_bin="sing-box",
        legacy_sub_prefix="",
        admin_auth_token="",
        sub_base_url="http://testserver",
        auto_warmup_rulesets=False,
        ruleset_auto_refresh=False,
        vps_auto_refresh=False,
    )
    app = create_app(cfg)
    client = TestClient(app)

    r_api_missing = client.get("/api/nonexistent")
    assert r_api_missing.status_code == 404
    assert r_api_missing.json() == {"detail": "Not found"}

    r_spa = client.get("/")
    assert r_spa.status_code == 200
    assert "POLICY_PANEL_SPA" in r_spa.text


def test_clash_websocket_proxy_bridge(test_env, monkeypatch):
    client = test_env["client"]
    captured_urls: list[str] = []

    class FakeUpstreamWS:
        def __init__(self):
            self._messages = ['{"up":1200,"down":4500}', '{"up":300,"down":900}']

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def __aiter__(self):
            return self

        async def __anext__(self):
            if not self._messages:
                raise StopAsyncIteration
            return self._messages.pop(0)

        async def send(self, data):
            pass

    def fake_connect(url: str, **kwargs):
        captured_urls.append(url)
        return FakeUpstreamWS()

    monkeypatch.setattr("app.routers.runtime.websockets.connect", fake_connect)

    with client.websocket_connect("/api/clash/logs?level=info") as ws:
        m1 = ws.receive_text()
        m2 = ws.receive_text()
        assert json.loads(m1)["down"] == 4500
        assert json.loads(m2)["up"] == 300

    assert captured_urls and captured_urls[0].endswith("/logs?level=info")

