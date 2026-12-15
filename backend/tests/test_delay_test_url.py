"""End-to-end coverage of the shared delay URL without contacting any probes."""
import json
from dataclasses import replace
from stat import S_IMODE
from unittest.mock import AsyncMock

import pytest
import yaml
from fastapi.testclient import TestClient

from app.compiler import compile_policy
from app.config import BACKEND_ROOT, DEFAULT_DELAY_TEST_URL, load_settings
from app.gateway_driver import GatewayDriver
from app.main import create_app
from app.renderer import Renderer, RenderError
from app.validator import _validate_surge
from conftest import SYNTHETIC_NODES

PROBE = "https://probe.example.test:8443/check/?a=1&b=2"
OVERRIDE = "http://other.example.test/check/"
SETTINGS = "/api/settings/runtime"
DELAY = "/api/runtime/delay-test"


def test_delay_default_env_persistence_and_reset(test_env, monkeypatch):
    monkeypatch.delenv("DELAY_TEST_URL", raising=False)
    assert load_settings().delay_test_url == DEFAULT_DELAY_TEST_URL == "http://cp.cloudflare.com/generate_204"
    initial = test_env["client"].get(SETTINGS).json()
    assert initial["delay_test_url"] == DEFAULT_DELAY_TEST_URL
    assert initial["sources"]["delay_test_url"] == "default"

    monkeypatch.setenv("DELAY_TEST_URL", PROBE)
    cfg = replace(test_env["settings"], delay_test_url=load_settings().delay_test_url)
    client = TestClient(create_app(cfg))
    assert client.get(SETTINGS).json()["sources"]["delay_test_url"] == "env"
    assert client.app.state.settings.delay_test_url == PROBE
    response = client.put(SETTINGS, json={"delay_test_url": OVERRIDE})
    assert response.status_code == 200
    assert response.json()["sources"]["delay_test_url"] == "panel"
    assert client.app.state.settings.delay_test_url == OVERRIDE
    path = cfg.secrets_dir / "runtime_settings.json"
    assert S_IMODE(path.stat().st_mode) == 0o600
    assert json.loads(path.read_text())["delay_test_url"] == OVERRIDE
    restarted = TestClient(create_app(cfg))
    assert restarted.app.state.settings.delay_test_url == OVERRIDE
    assert restarted.get("/api/settings").json()["delay_test_url"] == OVERRIDE
    assert restarted.put("/api/settings", json={"delay_test_url": ""}).status_code == 200
    assert restarted.app.state.settings.delay_test_url == DEFAULT_DELAY_TEST_URL
    assert restarted.get(SETTINGS).json()["delay_test_url"] == DEFAULT_DELAY_TEST_URL


def test_invalid_file_and_env_urls_are_not_rendered(test_env):
    path = test_env["secrets_dir"] / "runtime_settings.json"
    path.write_text(json.dumps({"delay_test_url": PROBE + "\n"}))
    cfg = replace(test_env["settings"], delay_test_url="file:///bad")
    app = create_app(cfg)
    assert app.state.settings.delay_test_url == DEFAULT_DELAY_TEST_URL
    assert app.state.runtime_settings.get_sanitized_settings()["sources"]["delay_test_url"] == "default"
    assert DEFAULT_DELAY_TEST_URL in app.state.renderer.render("surge", {}, [])


def test_delay_inherits_hot_settings_and_rejects_invalid_urls(test_env, monkeypatch):
    client = test_env["client"]
    probe = AsyncMock(return_value={"delay_ms": 42})
    monkeypatch.setattr(GatewayDriver, "test_proxy_delay", probe)

    def check(expected, **extra):
        response = client.post(DELAY, json={"names": ["node"], **extra})
        assert response.json()["results"]["node"]["delay_ms"] == 42
        assert probe.await_args.kwargs["url"] == expected

    check(DEFAULT_DELAY_TEST_URL)
    assert client.put(SETTINGS, json={"delay_test_url": PROBE}).status_code == 200
    check(PROBE)
    check(PROBE, url=None)
    check(PROBE, url="")
    check(OVERRIDE, url=OVERRIDE)
    boundary = "https://a/" + "x" * 246
    check(boundary, url=boundary)
    check(PROBE)
    probe.reset_mock()
    for invalid in (
        "ftp://example.test", "https:///path", "http://[bad", "https://bad..host", "https://[v1.example]/",
        "http://-host.test", "http://example.test:99999/", "https://a@host.test",
        " ", PROBE + " ", " " + PROBE, PROBE + "\n", PROBE + "\t", PROBE + "\x00",
        PROBE + '"', PROBE + "'", PROBE + ",timeout=1", PROBE + "\\", "https://a/" + "x" * 247,
    ):
        for response in (
            client.put(SETTINGS, json={"delay_test_url": invalid}),
            client.post(DELAY, json={"names": ["node"], "url": invalid}),
        ):
            assert response.status_code == 422, invalid
            assert "节点测速 URL" in response.json()["detail"]
    probe.assert_not_awaited()
    assert client.get(SETTINGS).json()["delay_test_url"] == PROBE
    assert client.put(SETTINGS, json={"delay_test_url": ""}).status_code == 200
    check(DEFAULT_DELAY_TEST_URL)


@pytest.mark.parametrize("version", ["1.12.0", "1.14.0"])
def test_group_url_precedence_across_clients(test_env, synthetic_policy, version):
    regions = synthetic_policy["regions"]["list"]
    regions[0]["url"] = OVERRIDE
    regions[1].update(type="urltest", url=OVERRIDE)
    scene = synthetic_policy["scenes"][1]
    scene.update(type="urltest", url=OVERRIDE)
    compiled = compile_policy(synthetic_policy)
    assert compiled.ok, compiled.errors
    rules = compiled.rules_json
    # Use nodes supported by all clients so the same groups survive pruning.
    proxies = [node["outbound"] for node in SYNTHETIC_NODES if node["outbound"]["type"] == "trojan"]
    overlay = {"groups": [
        {"id": "Failover", "type": "fallback", "children": ["DIRECT"]},
        {"id": "Custom", "type": "urltest", "url": OVERRIDE, "children": ["DIRECT"]},
    ]}
    standalone = Renderer(BACKEND_ROOT / "engine")
    assert DEFAULT_DELAY_TEST_URL in standalone.render("surge", rules, proxies)
    renderer = test_env["app"].state.renderer
    assert test_env["client"].put(SETTINGS, json={"delay_test_url": PROBE}).status_code == 200
    rendered = renderer.render_all(
        rules, proxies, None, overlay, None, devices={"phone": {"clients": ["Clash", "Surge"]}},
        singbox_compat=version,
    )
    outbounds = {item["tag"]: item for item in json.loads(rendered["singbox"])["outbounds"]}
    assert outbounds[regions[0]["name"]]["type"] == "selector"
    assert all("url" not in ob for ob in outbounds.values() if ob["type"] == "selector")
    for tag in ("♻️ 自动选择", "🍃 延迟辅助", regions[1]["name"], scene["name"]):
        outbound = outbounds[tag]
        assert outbound["type"] == "urltest"
        assert outbound["url"] == (OVERRIDE if tag in (regions[1]["name"], scene["name"]) else PROBE)
        assert outbound.keys() <= {"type", "tag", "outbounds", "url", "interval", "tolerance"}

    for prefix in ("", "device:phone:"):
        clash = yaml.safe_load(rendered[prefix + "clash"])["proxy-groups"]
        surge = rendered[prefix + "surge"]
        assert _validate_surge(surge)[0] == "ok"
        groups = {g["name"]: g for g in clash if g["type"] in ("fallback", "url-test")}
        custom = {regions[0]["name"], regions[1]["name"], scene["name"], "Custom"}
        assert custom | {"Failover", "♻️ 自动选择", "🍃 延迟辅助"} <= groups.keys()
        for name, group in groups.items():
            url = OVERRIDE if name in custom else PROBE
            assert group["url"] == url
            line = next(line for line in surge.splitlines() if line.startswith(name + " = "))
            assert f"url = {url}, " in line


def test_reject_unsafe_group_urls(synthetic_policy):
    invalid = PROBE + ",interval=1"
    synthetic_policy["regions"]["list"][0]["url"] = invalid
    compiled = compile_policy(synthetic_policy)
    assert not compiled.ok and any("节点测速 URL" in error for error in compiled.errors)
    overlay = {"groups": [{"id": "Unsafe", "type": "fallback", "children": ["DIRECT"], "url": invalid}]}
    with pytest.raises(RenderError, match="节点测速 URL"):
        Renderer(BACKEND_ROOT / "engine").render("surge", compiled.rules_json, [], overlay)
