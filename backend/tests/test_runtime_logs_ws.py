"""Tests for proxy core real-time WebSocket `/logs` proxy (level validation, forwarding, disconnects)."""
from __future__ import annotations

import json

import pytest
from starlette.websockets import WebSocketDisconnect

from app.config import Settings
from app.main import create_app
from fastapi.testclient import TestClient


def test_runtime_logs_ws_forwarding_and_default_level(test_env, monkeypatch):
    client = test_env["client"]
    captured_urls: list[str] = []

    class FakeUpstreamWS:
        def __init__(self):
            self._msgs = [
                json.dumps({"type": "info", "payload": "dns: lookup example.com => 93.184.216.34"}),
                json.dumps({"type": "warning", "payload": "outbound: dial timeout"}),
            ]

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def __aiter__(self):
            return self

        async def __anext__(self):
            if not self._msgs:
                raise StopAsyncIteration
            return self._msgs.pop(0)

        async def send(self, data):
            pass

    def fake_connect(url: str, **kwargs):
        captured_urls.append(url)
        return FakeUpstreamWS()

    monkeypatch.setattr("app.routers.runtime.websockets.connect", fake_connect)

    # Default level -> info
    with client.websocket_connect("/api/runtime/logs/ws") as ws:
        f1 = json.loads(ws.receive_text())
        f2 = json.loads(ws.receive_text())
        assert f1["type"] == "info"
        assert "example.com" in f1["payload"]
        assert f2["type"] == "warning"

    assert captured_urls[0].endswith("/logs?level=info")

    # Explicit valid level -> debug
    with client.websocket_connect("/api/runtime/logs/ws?level=debug") as ws:
        f1 = json.loads(ws.receive_text())
        assert f1["type"] == "info"

    assert captured_urls[1].endswith("/logs?level=debug")


def test_runtime_logs_ws_rejects_invalid_level(test_env, monkeypatch):
    client = test_env["client"]
    called = False

    def should_not_connect(url: str, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("Should not connect upstream when log level is invalid")

    monkeypatch.setattr("app.routers.runtime.websockets.connect", should_not_connect)

    for bad_path in ["/api/runtime/logs/ws?level=invalid", "/api/clash/logs?level=trace"]:
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect(bad_path) as ws:
                ws.receive_text()
        assert exc_info.value.code == 1008
    assert called is False


def test_runtime_logs_ws_handles_upstream_failure_without_secret_leak(test_env, monkeypatch):
    client = test_env["client"]
    secrets_dir = test_env["secrets_dir"]
    clash_secret = "ws-clash-secret-99999"

    overlay_path = secrets_dir / "singbox-momo-overlay.json"
    overlay = json.loads(overlay_path.read_text(encoding="utf-8"))
    overlay["experimental"]["clash_api"]["secret"] = clash_secret
    overlay_path.write_text(json.dumps(overlay), encoding="utf-8")

    def failing_connect(url: str, **kwargs):
        raise RuntimeError(f"upstream failed with secret={clash_secret}")

    monkeypatch.setattr("app.routers.runtime.websockets.connect", failing_connect)

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/api/runtime/logs/ws?level=error") as ws:
            ws.receive_text()
    assert exc_info.value.code == 1011
    assert clash_secret not in (exc_info.value.reason or "")


def test_runtime_logs_ws_enforces_admin_token(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    secrets_dir = tmp_path / "secrets"
    data_dir.mkdir()
    secrets_dir.mkdir()

    cfg = Settings(
        data_dir=data_dir,
        secrets_dir=secrets_dir,
        frontend_dist_dir=tmp_path / "dist",
        router_ssh="",
        mihomo_bin="mihomo",
        singbox_bin="sing-box",
        legacy_sub_prefix="",
        admin_auth_token="secret-admin-tok",
        sub_base_url="http://testserver",
        auto_warmup_rulesets=False,
        ruleset_auto_refresh=False,
        vps_auto_refresh=False,
        traffic_collector_enabled=False,
    )
    app = create_app(cfg)
    client = TestClient(app)

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/api/runtime/logs/ws?level=info") as ws:
            ws.receive_text()
    assert exc_info.value.code == 1008
