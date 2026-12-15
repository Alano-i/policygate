"""Tests for AdGuard Home DNS integration (`/api/dns/*`), config CRUD, connection test & secret redaction."""
from __future__ import annotations

import base64
import os
import stat
from typing import Any

import httpx

from app.agh_client import is_blocked_reason, load_agh_config, redact_agh_secret


def test_agh_unconfigured_graceful_behavior(test_env, monkeypatch):
    monkeypatch.delenv("AGH_URL", raising=False)
    monkeypatch.delenv("AGH_USERNAME", raising=False)
    monkeypatch.delenv("AGH_PASSWORD", raising=False)
    client = test_env["client"]

    # Read endpoints return 200 with configured=False
    r_status = client.get("/api/dns/status")
    assert r_status.status_code == 200
    st = r_status.json()
    assert st["configured"] is False
    assert st["reachable"] is False

    r_qlog = client.get("/api/dns/querylog")
    assert r_qlog.status_code == 200
    assert r_qlog.json() == {
        "configured": False,
        "mode": "fast",
        "scanned_count": 0,
        "items": [],
        "oldest": "",
    }

    r_rw = client.get("/api/dns/rewrites")
    assert r_rw.status_code == 200
    assert r_rw.json() == {"configured": False, "items": []}

    # Write/action endpoints return 503 with clear Chinese message
    for method, path, body in [
        ("POST", "/api/dns/rewrites", {"domain": "app.lan", "answer": "192.0.2.10", "enabled": True}),
        (
            "PUT",
            "/api/dns/rewrites",
            {
                "target": {"domain": "app.lan", "answer": "192.0.2.10", "enabled": True},
                "update": {"domain": "app.lan", "answer": "192.0.2.11", "enabled": False},
            },
        ),
        ("DELETE", "/api/dns/rewrites", {"domain": "app.lan", "answer": "192.0.2.10"}),
        ("POST", "/api/dns/cache/clear", None),
        ("POST", "/api/dns/protection", {"enabled": True}),
    ]:
        resp = client.request(method, path, json=body)
        assert resp.status_code == 503
        assert "AdGuard Home" in resp.json()["detail"]


def test_agh_env_loading_and_env_fallback(tmp_path, monkeypatch):
    env_file = tmp_path / "agh.env"
    env_file.write_text(
        '# comment\nAGH_URL="http://192.0.2.3:3000/"\nAGH_USERNAME=admin\nAGH_PASSWORD=\'super-secret-pass!\'\nAGH_TIMEOUT_SECONDS=7\n',
        encoding="utf-8",
    )
    cfg = load_agh_config(env_file)
    assert cfg.configured is True
    assert cfg.url == "http://192.0.2.3:3000"
    assert cfg.username == "admin"
    assert cfg.password == "super-secret-pass!"
    assert cfg.timeout_seconds == 7.0
    # Password never appears in repr
    assert "super-secret-pass!" not in repr(cfg)

    # Env fallback when agh.env is absent
    missing = tmp_path / "missing.env"
    monkeypatch.setenv("AGH_URL", "192.0.2.9:3000")
    monkeypatch.setenv("AGH_USERNAME", "ops")
    monkeypatch.setenv("AGH_PASSWORD", "env-secret-pw")
    cfg2 = load_agh_config(missing)
    assert cfg2.url == "http://192.0.2.9:3000"
    assert cfg2.username == "ops"
    assert cfg2.password == "env-secret-pw"
    assert cfg2.timeout_seconds == 5.0


def test_agh_status_querylog_device_enrichment_and_actions(test_env, monkeypatch):
    client = test_env["client"]
    app = test_env["app"]
    secrets_dir = test_env["secrets_dir"]

    secret_pw = "agh-TopSecret-98765!"
    (secrets_dir / "agh.env").write_text(
        f"AGH_URL=http://192.0.2.3:3000\nAGH_USERNAME=admin\nAGH_PASSWORD={secret_pw}\nAGH_TIMEOUT_SECONDS=4\n",
        encoding="utf-8",
    )

    # Seed device registry: manual alias + UniFi client
    app.state.device_registry.set_alias("192.0.2.50", "Home Server", "manual alias")
    app.state.device_registry.set_unifi_clients_for_test(
        {"192.0.2.60": {"name": "LivingRoom AppleTV", "hostname": "appletv", "mac": "aa:bb:cc:dd:ee:ff", "source": "unifi-sta"}}
    )

    captured_calls: list[dict[str, Any]] = []

    class MockAGHAsyncClient:
        def __init__(self, *args, **kwargs):
            self.auth = kwargs.get("auth")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, method: str, url: str, params=None, json=None):
            captured_calls.append({"method": method, "url": url, "params": params, "json": json})
            if url.endswith("/control/status"):
                return httpx.Response(200, json={"version": "v0.107.75", "running": True, "protection_enabled": False})
            if url.endswith("/control/stats"):
                return httpx.Response(
                    200,
                    json={
                        "num_dns_queries": 12450,
                        "num_blocked_filtering": 320,
                        "avg_processing_time": 0.0145,
                        "top_queried_domains": [{"example.com": 500}],
                        "top_clients": [{"192.0.2.50": 800}, {"192.0.2.60": 400}],
                    },
                )
            if url.endswith("/control/dns_info"):
                return httpx.Response(
                    200,
                    json={
                        "upstream_dns": ["192.0.2.2:5353"],
                        "fallback_dns": ["223.5.5.5", "119.29.29.29"],
                        "cache_size": 4194304,
                        "cache_optimistic": True,
                        "aaaa_disabled": True,
                    },
                )
            if url.endswith("/control/filtering/status"):
                return httpx.Response(200, json={"enabled": True, "filters": []})
            if "/control/querylog" in url:
                return httpx.Response(
                    200,
                    json={
                        "oldest": "2026-12-09T00:00:00Z",
                        "data": [
                            {
                                "time": "2026-12-09T00:10:00Z",
                                "client": "192.0.2.50",
                                "question": {"name": "api.github.com.", "type": "A"},
                                "answer": [{"type": "A", "value": "140.82.114.6", "ttl": 60}],
                                "elapsedMs": "12.45",
                                "upstream": "192.0.2.2:5353",
                                "cached": False,
                                "status": "NOERROR",
                                "reason": "NotFilteredNotFound",
                            },
                            {
                                "time": "2026-12-09T00:09:58Z",
                                "client": "192.0.2.60",
                                "question": {"name": "www.apple.com", "type": "A"},
                                "answer": [{"type": "A", "value": "17.253.144.10", "ttl": 120}],
                                "elapsedMs": "0.35",
                                "upstream": "",
                                "cached": True,
                                "status": "NOERROR",
                                "reason": "NotFilteredNotFound",
                            },
                        ],
                    },
                )
            if url.endswith("/control/cache_clear") and method == "POST":
                return httpx.Response(200, text="OK")
            if url.endswith("/control/protection") and method == "POST":
                return httpx.Response(200, text="OK")
            return httpx.Response(404)

    monkeypatch.setattr("app.agh_client.httpx.AsyncClient", MockAGHAsyncClient)

    # 1. Status aggregation & device enrichment
    r_st = client.get("/api/dns/status")
    assert r_st.status_code == 200
    st = r_st.json()
    assert secret_pw not in r_st.text
    assert st["configured"] is True
    assert st["reachable"] is True
    assert st["version"] == "v0.107.75"
    assert st["running"] is True
    # Live state reflected accurately (never auto-enables protection)
    assert st["protection_enabled"] is False
    assert st["filtering_enabled"] is True
    assert st["cache_enabled"] is True
    assert st["cache_optimistic"] is True
    assert st["aaaa_disabled"] is True
    assert st["num_dns_queries"] == 12450
    assert st["num_blocked_filtering"] == 320
    assert st["avg_processing_time_ms"] == 14.5
    assert st["cache_hit_ratio"] == 50.0
    assert st["cache_hit_sample_size"] == 2
    assert st["cache_hit_source"] == "recent_querylog_sample"
    assert st["top_clients"][0]["device_name"] == "Home Server"
    assert st["top_clients"][0]["device_source"] == "manual"
    assert st["top_clients"][1]["device_name"] == "LivingRoom AppleTV"
    assert st["top_clients"][1]["device_source"] == "unifi"

    # 2. Querylog with device enrichment & client filter
    r_ql = client.get("/api/dns/querylog?limit=50")
    assert r_ql.status_code == 200
    items = r_ql.json()["items"]
    assert len(items) == 2
    assert items[0]["domain"] == "api.github.com"
    assert items[0]["device_name"] == "Home Server"
    assert items[0]["device_source"] == "manual"
    assert items[0]["answers"] == ["140.82.114.6"]
    assert items[0]["elapsed_ms"] == 12.45
    assert items[0]["blocked"] is False
    assert items[1]["device_name"] == "LivingRoom AppleTV"
    assert items[1]["cached"] is True
    assert items[1]["blocked"] is False

    r_ql_filtered = client.get("/api/dns/querylog?client=AppleTV")
    assert r_ql_filtered.status_code == 200
    assert len(r_ql_filtered.json()["items"]) == 1
    assert r_ql_filtered.json()["items"][0]["client"] == "192.0.2.60"

    # 3. Cache clear & protection toggle
    r_cc = client.post("/api/dns/cache/clear")
    assert r_cc.status_code == 200 and r_cc.json()["ok"] is True

    r_pr = client.post("/api/dns/protection", json={"enabled": True})
    assert r_pr.status_code == 200
    assert r_pr.json()["enabled"] is True
    assert any(c["url"].endswith("/control/protection") and c["json"] == {"enabled": True} for c in captured_calls)


def test_agh_rewrites_crud_and_update_fallback(test_env, monkeypatch):
    client = test_env["client"]
    secrets_dir = test_env["secrets_dir"]
    (secrets_dir / "agh.env").write_text(
        "AGH_URL=http://192.0.2.3:3000\nAGH_USERNAME=admin\nAGH_PASSWORD=pw123\n",
        encoding="utf-8",
    )

    calls: list[tuple[str, str, Any]] = []
    simulate_old_agh = False

    class MockRewriteClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, method: str, url: str, params=None, json=None):
            calls.append((method, url, json))
            if url.endswith("/control/rewrite/list"):
                return httpx.Response(
                    200,
                    json=[
                        {"domain": "nas.home.arpa", "answer": "192.0.2.10", "enabled": True},
                        {"domain": "old.home.arpa", "answer": "192.0.2.11"},
                    ],
                )
            if url.endswith("/control/rewrite/add"):
                return httpx.Response(200, text="OK")
            if url.endswith("/control/rewrite/update"):
                if simulate_old_agh:
                    return httpx.Response(404, text="not found")
                return httpx.Response(200, text="OK")
            if url.endswith("/control/rewrite/delete"):
                return httpx.Response(200, text="OK")
            return httpx.Response(404)

    monkeypatch.setattr("app.agh_client.httpx.AsyncClient", MockRewriteClient)

    # List preserves enabled (defaults True if missing on older AGH)
    r_list = client.get("/api/dns/rewrites")
    assert r_list.status_code == 200
    items = r_list.json()["items"]
    assert items == [
        {"domain": "nas.home.arpa", "answer": "192.0.2.10", "enabled": True},
        {"domain": "old.home.arpa", "answer": "192.0.2.11", "enabled": True},
    ]

    # Add validates whitespace-only domain/answer
    r_bad = client.post("/api/dns/rewrites", json={"domain": "   ", "answer": "192.0.2.10"})
    assert r_bad.status_code == 400

    # Add strips whitespace
    r_add = client.post("/api/dns/rewrites", json={"domain": " panel.home.arpa ", "answer": " 192.0.2.20 ", "enabled": True})
    assert r_add.status_code == 200
    assert r_add.json()["item"] == {"domain": "panel.home.arpa", "answer": "192.0.2.20", "enabled": True}

    # Update via PUT /control/rewrite/update
    r_upd = client.put(
        "/api/dns/rewrites",
        json={
            "target": {"domain": "panel.home.arpa", "answer": "192.0.2.20", "enabled": True},
            "update": {"domain": "panel.home.arpa", "answer": "192.0.2.21", "enabled": False},
        },
    )
    assert r_upd.status_code == 200
    assert r_upd.json()["fallback_used"] is False

    # Update graceful fallback on 404/405 -> delete + add
    simulate_old_agh = True
    calls.clear()
    r_fb = client.put(
        "/api/dns/rewrites",
        json={
            "target": {"domain": "nas.home.arpa", "answer": "192.0.2.10", "enabled": True},
            "update": {"domain": "nas.home.arpa", "answer": "192.0.2.12", "enabled": True},
        },
    )
    assert r_fb.status_code == 200
    assert r_fb.json()["fallback_used"] is True
    assert [c[1].split("/control/")[1] for c in calls] == [
        "rewrite/update",
        "rewrite/delete",
        "rewrite/add",
    ]

    # Delete
    r_del = client.request("DELETE", "/api/dns/rewrites", json={"domain": "nas.home.arpa", "answer": "192.0.2.12"})
    assert r_del.status_code == 200 and r_del.json()["ok"] is True


def test_agh_password_never_leaks_on_upstream_error(test_env, monkeypatch):
    client = test_env["client"]
    secrets_dir = test_env["secrets_dir"]
    pw = "UltraSecretAGHP@ss2026!"
    (secrets_dir / "agh.env").write_text(
        f"AGH_URL=http://192.0.2.3:3000\nAGH_USERNAME=admin\nAGH_PASSWORD={pw}\n",
        encoding="utf-8",
    )

    b64_token = base64.b64encode(f"admin:{pw}".encode("utf-8")).decode("ascii")
    assert pw not in redact_agh_secret(f"Authorization: Basic {b64_token} pass={pw}", pw, "admin")
    assert b64_token not in redact_agh_secret(f"Authorization: Basic {b64_token}", pw, "admin")

    class FailingClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, method: str, url: str, params=None, json=None):
            raise httpx.ConnectError(f"failed with password={pw} Authorization: Basic {b64_token}")

    monkeypatch.setattr("app.agh_client.httpx.AsyncClient", FailingClient)

    r_st = client.get("/api/dns/status")
    assert r_st.status_code == 200
    assert r_st.json()["reachable"] is False
    assert pw not in r_st.text
    assert b64_token not in r_st.text

    r_act = client.post("/api/dns/cache/clear")
    assert r_act.status_code == 502
    assert pw not in r_act.text
    assert b64_token not in r_act.text


def test_agh_config_crud_permissions_password_preservation_and_validation(test_env, monkeypatch):
    monkeypatch.delenv("AGH_URL", raising=False)
    monkeypatch.delenv("AGH_USERNAME", raising=False)
    monkeypatch.delenv("AGH_PASSWORD", raising=False)
    monkeypatch.delenv("AGH_TIMEOUT_SECONDS", raising=False)

    client = test_env["client"]
    secrets_dir = test_env["secrets_dir"]
    agh_env = secrets_dir / "agh.env"

    # 1. Unconfigured initial state
    r0 = client.get("/api/dns/config")
    assert r0.status_code == 200
    assert r0.json() == {
        "dns_provider": "auto",
        "effective_provider": "disabled",
        "builtin_available": False,
        "builtin_status": None,
        "supports_protection": False,
        "configured": False,
        "source": "none",
        "url": "",
        "username": "",
        "password_set": False,
        "timeout_seconds": 5.0,
    }
    assert "password" not in {k for k in r0.json() if k == "password"}

    # 2. Env fallback reports source="env" and never returns raw password
    monkeypatch.setenv("AGH_URL", "http://192.0.2.8:3000")
    monkeypatch.setenv("AGH_USERNAME", "envuser")
    monkeypatch.setenv("AGH_PASSWORD", "env-only-secret-pw")
    r_env = client.get("/api/dns/config")
    assert r_env.status_code == 200
    assert r_env.json()["source"] == "env"
    assert r_env.json()["password_set"] is True
    assert "env-only-secret-pw" not in r_env.text
    monkeypatch.delenv("AGH_URL")
    monkeypatch.delenv("AGH_USERNAME")
    monkeypatch.delenv("AGH_PASSWORD")

    # 3. Validation rejects control chars / newline injection / invalid schemes / bad timeout
    bad_payloads = [
        {"url": "ftp://192.0.2.3:3000"},
        {"url": "http://192.0.2.3:3000\nAGH_PASSWORD=pwned"},
        {"url": "http://192.0.2.3:3000", "username": "admin\r\nINJECT=1"},
        {"url": "http://192.0.2.3:3000", "password": "pw\x00null"},
        {"url": "http://192.0.2.3:3000", "timeout_seconds": 0},
        {"url": "http://192.0.2.3:3000", "timeout_seconds": 99},
    ]
    for bad in bad_payloads:
        r_bad = client.put("/api/dns/config", json=bad)
        assert r_bad.status_code == 400, f"Expected 400 for {bad}, got {r_bad.status_code}"
    assert not agh_env.exists()

    # 4. Save valid config -> atomic 0600 file, never returns password, immediately hot-reloaded
    pw1 = "FirstSecret#2026!"
    r_save = client.put(
        "/api/dns/config",
        json={
            "url": "http://192.0.2.3:3000/",
            "username": "admin",
            "password": pw1,
            "timeout_seconds": 8,
        },
    )
    assert r_save.status_code == 200
    body = r_save.json()
    assert pw1 not in r_save.text
    assert body == {
        "configured": True,
        "source": "file",
        "url": "http://192.0.2.3:3000",
        "username": "admin",
        "password_set": True,
        "timeout_seconds": 8.0,
    }
    assert agh_env.is_file()
    assert stat.S_IMODE(os.stat(agh_env).st_mode) == 0o600
    assert client.get("/api/features").json()["agh_configured"] is True

    # Verify /api/dns/status immediately picks up hot-reloaded config
    class QuickStatusClient:
        def __init__(self, *args, **kwargs):
            self.auth = kwargs.get("auth")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, method: str, url: str, params=None, json=None):
            if url.endswith("/control/status"):
                return httpx.Response(200, json={"version": "v0.107.75", "running": True, "protection_enabled": True})
            if url.endswith("/control/stats"):
                return httpx.Response(200, json={"num_dns_queries": 42, "num_blocked_filtering": 2, "avg_processing_time": 0.005})
            if url.endswith("/control/dns_info"):
                return httpx.Response(200, json={"upstream_dns": ["192.0.2.2:1053"], "fallback_dns": ["223.5.5.5"], "cache_enabled": True})
            if url.endswith("/control/filtering/status"):
                return httpx.Response(200, json={"enabled": True})
            if "/control/querylog" in url:
                return httpx.Response(200, json={"data": []})
            return httpx.Response(404)

    monkeypatch.setattr("app.agh_client.httpx.AsyncClient", QuickStatusClient)
    st_hot = client.get("/api/dns/status").json()
    assert st_hot["configured"] is True
    assert st_hot["reachable"] is True
    assert st_hot["version"] == "v0.107.75"

    # 5. Update URL/username with blank password -> preserves existing password
    r_upd = client.put(
        "/api/dns/config",
        json={
            "url": "http://192.0.2.4:3000",
            "username": "ops",
            "password": "",
            "timeout_seconds": 6,
        },
    )
    assert r_upd.status_code == 200
    assert r_upd.json()["password_set"] is True
    assert load_agh_config(agh_env).password == pw1
    assert load_agh_config(agh_env).url == "http://192.0.2.4:3000"
    assert load_agh_config(agh_env).username == "ops"

    # 6. clear_password=True clears saved password
    r_clr = client.put(
        "/api/dns/config",
        json={
            "url": "http://192.0.2.4:3000",
            "username": "",
            "clear_password": True,
            "timeout_seconds": 5,
        },
    )
    assert r_clr.status_code == 200
    assert r_clr.json()["password_set"] is False
    assert load_agh_config(agh_env).password == ""

    # 7. DELETE /api/dns/config removes agh.env and reverts to unconfigured
    r_del = client.delete("/api/dns/config")
    assert r_del.status_code == 200
    assert r_del.json() == {"ok": True, "configured": False, "source": "none"}
    assert not agh_env.exists()
    assert client.get("/api/dns/config").json()["configured"] is False
    assert client.get("/api/features").json()["agh_configured"] is False


def test_agh_config_test_endpoint_success_auth_fail_unreachable_and_saved_password(test_env, monkeypatch):
    monkeypatch.delenv("AGH_URL", raising=False)
    monkeypatch.delenv("AGH_USERNAME", raising=False)
    monkeypatch.delenv("AGH_PASSWORD", raising=False)

    client = test_env["client"]
    secrets_dir = test_env["secrets_dir"]
    agh_env = secrets_dir / "agh.env"

    # Invalid URL returns HTTP 400
    assert client.post("/api/dns/config/test", json={"url": "not-a-url"}).status_code == 400

    mode = {"behavior": "ok"}
    seen_auth: list[Any] = []
    secret_pw = "TestProbeSecret!999"

    class ProbeMockClient:
        def __init__(self, *args, **kwargs):
            seen_auth.append(kwargs.get("auth"))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, method: str, url: str, params=None, json=None):
            if mode["behavior"] == "ok":
                return httpx.Response(
                    200,
                    json={"version": "v0.107.75", "running": True, "protection_enabled": True},
                )
            if mode["behavior"] == "auth_fail":
                return httpx.Response(401, text="Unauthorized")
            if mode["behavior"] == "unreachable":
                b64 = base64.b64encode(f"admin:{secret_pw}".encode("utf-8")).decode("ascii")
                raise httpx.ConnectError(f"Connection refused password={secret_pw} Authorization: Basic {b64}")
            return httpx.Response(500)

    monkeypatch.setattr("app.agh_client.httpx.AsyncClient", ProbeMockClient)

    # 1. Success without modifying disk (agh.env remains absent)
    r_ok = client.post(
        "/api/dns/config/test",
        json={"url": "http://192.0.2.3:3000", "username": "admin", "password": secret_pw},
    )
    assert r_ok.status_code == 200
    d_ok = r_ok.json()
    assert d_ok["ok"] is True
    assert d_ok["version"] == "v0.107.75"
    assert d_ok["running"] is True
    assert d_ok["protection_enabled"] is True
    assert isinstance(d_ok["latency_ms"], (int, float))
    assert not agh_env.exists()

    # 2. 401 auth failure returns HTTP 200 with ok=False & clear Chinese error
    mode["behavior"] = "auth_fail"
    r_401 = client.post(
        "/api/dns/config/test",
        json={"url": "http://192.0.2.3:3000", "username": "admin", "password": "wrong"},
    )
    assert r_401.status_code == 200
    assert r_401.json()["ok"] is False
    assert "认证失败" in (r_401.json()["error"] or "")

    # 3. Unreachable error strictly redacts password & Basic Auth
    mode["behavior"] = "unreachable"
    r_err = client.post(
        "/api/dns/config/test",
        json={"url": "http://192.0.2.3:3000", "username": "admin", "password": secret_pw},
    )
    assert r_err.status_code == 200
    assert r_err.json()["ok"] is False
    assert secret_pw not in r_err.text
    assert "无法连接" in (r_err.json()["error"] or "")

    # 4. use_saved_password reuses saved password from agh.env without exposing it
    saved_pw = "SavedAGHPass#777"
    client.put(
        "/api/dns/config",
        json={"url": "http://192.0.2.3:3000", "username": "admin", "password": saved_pw},
    )
    seen_auth.clear()
    mode["behavior"] = "ok"
    r_saved = client.post(
        "/api/dns/config/test",
        json={"url": "http://192.0.2.3:3000", "username": "admin", "use_saved_password": True},
    )
    assert r_saved.status_code == 200
    assert r_saved.json()["ok"] is True
    assert saved_pw not in r_saved.text
    assert len(seen_auth) == 1 and isinstance(seen_auth[0], httpx.BasicAuth)
    expected_header = "Basic " + base64.b64encode(f"admin:{saved_pw}".encode("utf-8")).decode("ascii")
    assert seen_auth[0]._auth_header == expected_header


def test_agh_reason_not_filtered_is_never_marked_blocked():
    # Normal/allowed/whitelisted/rewritten reasons must NEVER be treated as blocked
    for allowed_reason in (
        "",
        "NotFilteredNotFound",
        "NotFilteredWhiteList",
        "NotFilteredError",
        "NotFilteredSafeSearch",
        "Rewrite",
        "RewriteEtcHosts",
        "RewriteRule",
    ):
        assert is_blocked_reason(allowed_reason) is False, f"{allowed_reason} should not be blocked"

    # Actual blocked/filtered reasons must be marked blocked
    for blocked_reason in (
        "FilteredBlackList",
        "FilteredSafeBrowsing",
        "FilteredParental",
        "FilteredInvalid",
        "FilteredBlockedService",
        "Blocked",
    ):
        assert is_blocked_reason(blocked_reason) is True, f"{blocked_reason} should be blocked"


def test_agh_status_disable_ipv6_mapping(test_env, monkeypatch):
    client = test_env["client"]
    secrets_dir = test_env["secrets_dir"]
    (secrets_dir / "agh.env").write_text(
        "AGH_URL=http://192.0.2.3:3000\nAGH_USERNAME=admin\nAGH_PASSWORD=pw123\n",
        encoding="utf-8",
    )

    dns_info_payload: dict[str, Any] = {
        "upstream_dns": ["192.0.2.2:1053"],
        "fallback_dns": ["223.5.5.5"],
        "cache_enabled": True,
        "cache_optimistic": True,
        "disable_ipv6": True,
    }

    class MockDnsInfoClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, method: str, url: str, params=None, json=None):
            if url.endswith("/control/status"):
                return httpx.Response(200, json={"version": "v0.107.75", "running": True, "protection_enabled": True})
            if url.endswith("/control/stats"):
                return httpx.Response(200, json={"num_dns_queries": 10, "num_blocked_filtering": 0, "avg_processing_time": 0.002})
            if url.endswith("/control/dns_info"):
                return httpx.Response(200, json=dns_info_payload)
            if url.endswith("/control/filtering/status"):
                return httpx.Response(200, json={"enabled": True})
            if "/control/querylog" in url:
                return httpx.Response(200, json={"data": [], "oldest": ""})
            return httpx.Response(404)

    monkeypatch.setattr("app.agh_client.httpx.AsyncClient", MockDnsInfoClient)

    r1 = client.get("/api/dns/status")
    assert r1.status_code == 200
    assert r1.json()["aaaa_disabled"] is True

    # Explicit disable_ipv6=False overrides legacy key
    dns_info_payload["disable_ipv6"] = False
    dns_info_payload["aaaa_disabled"] = True
    r2 = client.get("/api/dns/status")
    assert r2.status_code == 200
    assert r2.json()["aaaa_disabled"] is False


def test_agh_querylog_fast_mode_filtering_and_no_upstream_disk_scan(test_env, monkeypatch):
    client = test_env["client"]
    app = test_env["app"]
    secrets_dir = test_env["secrets_dir"]
    (secrets_dir / "agh.env").write_text(
        "AGH_URL=http://192.0.2.3:3000\nAGH_USERNAME=admin\nAGH_PASSWORD=pw123\nAGH_TIMEOUT_SECONDS=5\n",
        encoding="utf-8",
    )
    app.state.device_registry.set_alias("192.0.2.50", "MacBook Pro", "manual")

    seen_calls: list[dict[str, Any]] = []
    sample_rows = [
        {
            "time": "2026-12-09T01:00:05Z",
            "client": "192.0.2.50",
            "question": {"name": "ads.tracker.example.", "type": "A"},
            "answer": [],
            "elapsedMs": "0.5",
            "upstream": "",
            "cached": False,
            "status": "NOERROR",
            "reason": "FilteredBlackList",
            "rule": "||ads.tracker.example^",
        },
        {
            "time": "2026-12-09T01:00:04Z",
            "client": "192.0.2.50",
            "question": {"name": "nas.home.arpa.", "type": "A"},
            "answer": [{"type": "A", "value": "192.0.2.10", "ttl": 10}],
            "elapsedMs": "0.2",
            "upstream": "",
            "cached": False,
            "status": "NOERROR",
            "reason": "Rewrite",
            "rule": "",
        },
        {
            "time": "2026-12-09T01:00:03Z",
            "client": "192.0.2.60",
            "question": {"name": "allow.partner.example.", "type": "A"},
            "answer": [{"type": "A", "value": "203.0.113.5", "ttl": 60}],
            "elapsedMs": "11.2",
            "upstream": "192.0.2.2:1053",
            "cached": False,
            "status": "NOERROR",
            "reason": "NotFilteredWhiteList",
            "rule": "@@||allow.partner.example^",
        },
        {
            "time": "2026-12-09T01:00:02Z",
            "client": "192.0.2.60",
            "question": {"name": "cdn.cached.example.", "type": "A"},
            "answer": [{"type": "A", "value": "198.51.100.7", "ttl": 300}],
            "elapsedMs": "0.1",
            "upstream": "",
            "cached": True,
            "status": "NOERROR",
            "reason": "NotFilteredNotFound",
            "rule": "",
        },
        {
            "time": "2026-12-09T01:00:01Z",
            "client": "192.0.2.60",
            "question": {"name": "normal.allowed.example.", "type": "A"},
            "answer": [{"type": "A", "value": "203.0.113.42", "ttl": 60}],
            "elapsedMs": "9.4",
            "upstream": "192.0.2.2:1053",
            "cached": False,
            "status": "NOERROR",
            "reason": "NotFilteredNotFound",
            "rule": "",
        },
        {
            "time": "2026-12-09T01:00:00Z",
            "client": "192.0.2.60",
            "question": {"name": "broken.err.example.", "type": "A"},
            "answer": [],
            "elapsedMs": "5.0",
            "upstream": "192.0.2.2:1053",
            "cached": False,
            "status": "SERVFAIL",
            "reason": "NotFilteredError",
            "rule": "",
        },
    ]

    class MockFastQuerylogClient:
        def __init__(self, *args, **kwargs):
            self.timeout = kwargs.get("timeout")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, method: str, url: str, params=None, json=None):
            seen_calls.append({"url": url, "params": dict(params or {}), "timeout": self.timeout})
            return httpx.Response(200, json={"oldest": "2026-12-09T01:00:02Z", "data": sample_rows})

    monkeypatch.setattr("app.agh_client.httpx.AsyncClient", MockFastQuerylogClient)

    # 1. Filtered by response_status=blocked: must NOT pass response_status or search to AGH
    r_blocked = client.get("/api/dns/querylog?response_status=blocked&limit=50")
    assert r_blocked.status_code == 200
    body = r_blocked.json()
    assert body["mode"] == "fast"
    assert body["scanned_count"] == 6
    assert [i["domain"] for i in body["items"]] == ["ads.tracker.example"]
    last_params = seen_calls[-1]["params"]
    assert "response_status" not in last_params
    assert "search" not in last_params
    assert last_params["limit"] == 500  # min(max(50*5, 500), 1000)

    # 2. response_status=rewritten
    r_rw = client.get("/api/dns/querylog?response_status=rewritten")
    assert r_rw.status_code == 200
    assert [i["domain"] for i in r_rw.json()["items"]] == ["nas.home.arpa"]
    assert "response_status" not in seen_calls[-1]["params"]

    # 3. response_status=whitelisted
    r_wl = client.get("/api/dns/querylog?response_status=whitelisted")
    assert r_wl.status_code == 200
    assert [i["domain"] for i in r_wl.json()["items"]] == ["allow.partner.example"]

    # 4. response_status=processed (strictly matches "已放行": excludes cached, whitelist, error, rewrite, blocked)
    r_proc = client.get("/api/dns/querylog?response_status=processed")
    assert r_proc.status_code == 200
    assert [i["domain"] for i in r_proc.json()["items"]] == ["normal.allowed.example"]

    # 5. response_status=cached
    r_cached = client.get("/api/dns/querylog?response_status=cached")
    assert r_cached.status_code == 200
    assert [i["domain"] for i in r_cached.json()["items"]] == ["cdn.cached.example"]

    # 6. search matches answers / device_name / rule in-process without forwarding search to AGH
    r_search_ip = client.get("/api/dns/querylog?search=198.51.100.7")
    assert r_search_ip.status_code == 200
    assert [i["domain"] for i in r_search_ip.json()["items"]] == ["cdn.cached.example"]
    assert "search" not in seen_calls[-1]["params"]

    r_search_dev = client.get("/api/dns/querylog?search=MacBook")
    assert r_search_dev.status_code == 200
    assert [i["domain"] for i in r_search_dev.json()["items"]] == ["ads.tracker.example", "nas.home.arpa"]

    # 7. Unfiltered fast request preserves requested limit directly
    r_plain = client.get("/api/dns/querylog?limit=80")
    assert r_plain.status_code == 200
    assert seen_calls[-1]["params"] == {"limit": 80}


def test_agh_querylog_deep_mode_forwarding_and_timeout_guidance(test_env, monkeypatch):
    client = test_env["client"]
    secrets_dir = test_env["secrets_dir"]
    (secrets_dir / "agh.env").write_text(
        "AGH_URL=http://192.0.2.3:3000\nAGH_USERNAME=admin\nAGH_PASSWORD=pw123\nAGH_TIMEOUT_SECONDS=5\n",
        encoding="utf-8",
    )

    captured: list[dict[str, Any]] = []
    simulate_timeout = {"value": False}

    class MockDeepClient:
        def __init__(self, *args, **kwargs):
            self.timeout = kwargs.get("timeout")

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def request(self, method: str, url: str, params=None, json=None):
            captured.append({"url": url, "params": dict(params or {}), "timeout": self.timeout})
            if simulate_timeout["value"]:
                raise httpx.ReadTimeout("timed out reading disk querylog")
            return httpx.Response(
                200,
                json={
                    "oldest": "2026-10-01T00:00:00Z",
                    "data": [
                        {
                            "time": "2026-10-01T00:00:01Z",
                            "client": "192.0.2.50",
                            "question": {"name": "old-ad.example.", "type": "A"},
                            "answer": [],
                            "elapsedMs": "1.0",
                            "upstream": "",
                            "cached": False,
                            "status": "NOERROR",
                            "reason": "FilteredBlackList",
                        }
                    ],
                },
            )

    monkeypatch.setattr("app.agh_client.httpx.AsyncClient", MockDeepClient)

    # 1. Deep mode forwards response_status & search with extended timeout >= 25s
    r_deep = client.get("/api/dns/querylog?mode=deep&response_status=blocked&search=old-ad&limit=50")
    assert r_deep.status_code == 200
    body = r_deep.json()
    assert body["mode"] == "deep"
    assert body["scanned_count"] == 1
    assert [i["domain"] for i in body["items"]] == ["old-ad.example"]
    assert captured[-1]["timeout"] >= 25.0
    assert captured[-1]["params"]["response_status"] == "blocked"
    assert captured[-1]["params"]["search"] == "old-ad"
    assert captured[-1]["params"]["limit"] == 50

    # 1b. Deep mode response_status=processed still post-filters out cached/whitelist rows
    class MockDeepProcessedClient(MockDeepClient):
        async def request(self, method: str, url: str, params=None, json=None):
            captured.append({"url": url, "params": dict(params or {}), "timeout": self.timeout})
            return httpx.Response(
                200,
                json={
                    "oldest": "2026-10-01T00:00:00Z",
                    "data": [
                        {
                            "time": "2026-10-01T00:00:03Z",
                            "client": "192.0.2.50",
                            "question": {"name": "cached-deep.example.", "type": "A"},
                            "answer": [{"type": "A", "value": "198.51.100.1", "ttl": 60}],
                            "elapsedMs": "0.1",
                            "upstream": "",
                            "cached": True,
                            "status": "NOERROR",
                            "reason": "NotFilteredNotFound",
                        },
                        {
                            "time": "2026-10-01T00:00:02Z",
                            "client": "192.0.2.50",
                            "question": {"name": "wl-deep.example.", "type": "A"},
                            "answer": [{"type": "A", "value": "198.51.100.2", "ttl": 60}],
                            "elapsedMs": "1.2",
                            "upstream": "192.0.2.2:1053",
                            "cached": False,
                            "status": "NOERROR",
                            "reason": "NotFilteredWhiteList",
                        },
                        {
                            "time": "2026-10-01T00:00:01Z",
                            "client": "192.0.2.50",
                            "question": {"name": "live-deep.example.", "type": "A"},
                            "answer": [{"type": "A", "value": "198.51.100.3", "ttl": 60}],
                            "elapsedMs": "8.5",
                            "upstream": "192.0.2.2:1053",
                            "cached": False,
                            "status": "NOERROR",
                            "reason": "NotFilteredNotFound",
                        },
                    ],
                },
            )

    monkeypatch.setattr("app.agh_client.httpx.AsyncClient", MockDeepProcessedClient)
    r_deep_proc = client.get("/api/dns/querylog?mode=deep&response_status=processed")
    assert r_deep_proc.status_code == 200
    assert [i["domain"] for i in r_deep_proc.json()["items"]] == ["live-deep.example"]
    assert captured[-1]["params"]["response_status"] == "processed"
    monkeypatch.setattr("app.agh_client.httpx.AsyncClient", MockDeepClient)

    # 2. ReadTimeout in deep mode surfaces clear Chinese guidance
    simulate_timeout["value"] = True
    r_to = client.get("/api/dns/querylog?mode=deep&response_status=blocked")
    assert r_to.status_code == 502
    detail = r_to.json()["detail"]
    assert "AdGuard Home 历史日志文件较大" in detail
    assert "25s" in detail
    assert "快速筛选（最近日志）" in detail
