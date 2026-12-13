"""Regression coverage for publish isolation, gateway transport and policy rendering."""
import asyncio
import copy
import ipaddress
import ssl
import json
import secrets
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import Mock, patch

import httpx
import pytest

from app.compiler import compile_policy
from app.config import BACKEND_ROOT, load_settings
from app.gateway_driver import LegacySSHDriver, NativeAgentDriver
from app.renderer import Renderer, RenderError
from app.routers.settings import _build_native_probe_driver
from app.subscriptions import _OriginTLSContext, _public_subscription_target
from app.validator import run_validation_pipeline


def run_publish(state, hook=None, reload=False):
    async def collect():
        async for event, data in run_validation_pipeline(
            state.store, state.renderer, state.settings, apply=True, check_router=False,
            reload_gateway=reload, gateway_driver=state.gateway_driver,
            kernel_capabilities=state.kernel_capabilities,
        ):
            if event == "step" and data["step"] == 5 and data["status"] == "running" and hook:
                hook()
            if event == "result":
                return data
    return asyncio.run(collect())


def cycle_config(version):
    config = {
        "dns": {"servers": {"local": {"type": "local"}}},
        "groups": [{"id": "fallback", "children": ["🐸 手动选择"]}],
        "final": "fallback",
    }
    nodes = [
        {"tag": "HK-01", "type": "socks", "server": "first.example.test",
         "server_port": 1080, "detour": "🐸 手动选择"},
        {"tag": "HK-02", "type": "socks", "server": "second.example.test", "server_port": 1080},
    ]
    return Renderer(BACKEND_ROOT / "engine").render("singbox", config, nodes, compat=version)


@pytest.mark.parametrize("version", ["1.14.9", "1.12.25"])
def test_group_cycle_with_grounded_sibling_and_local_resolver(version):
    doc = json.loads(cycle_config(version))
    groups = {item["tag"]: item for item in doc["outbounds"]}
    assert "HK-01" not in groups
    assert groups["🐸 手动选择"]["outbounds"] == ["HK-02"]
    assert groups["fallback"]["outbounds"] == ["🐸 手动选择"]
    assert doc["route"]["default_domain_resolver"] == {"server": "local"}


def test_bootstrap_and_explicit_resolvers(synthetic_policy):
    renderer = Renderer(BACKEND_ROOT / "engine")
    synthetic_policy["route"] = {"default_domain_resolver": {"server": "local", "strategy": "prefer_ipv4"}}
    compiled = compile_policy(synthetic_policy)
    doc = json.loads(renderer.render("singbox", compiled.rules_json, []))
    assert doc["route"]["default_domain_resolver"] == synthetic_policy["route"]["default_domain_resolver"]
    synthetic_policy["route"]["default_domain_resolver"] = "absent"
    assert not compile_policy(synthetic_policy).ok
    with pytest.raises(RenderError, match="default_domain_resolver"):
        renderer.render("singbox", {"dns": {"servers": {"only": {"type": "https", "detour": "proxy"}}}},
                        [{"type": "socks", "tag": "proxy", "server": "node.example.test", "server_port": 1080}])


def test_rule_set_identity_and_dns_references(synthetic_policy):
    policy = synthetic_policy
    policy["routes"].append({"geosite": "cn", "to": "DIRECT"})
    extra = {"tag": "dns-only", "type": "inline", "rules": [{"domain": ["example.test"]}]}
    policy["dns"]["rule_set"] = [extra]
    policy["dns"]["rules"].append({"rule_set": "dns-only", "server": "local"})
    compiled = compile_policy(policy)
    assert compiled.ok
    doc = json.loads(Renderer(BACKEND_ROOT / "engine").render("singbox", compiled.rules_json, []))
    tags = [item["tag"] for item in doc["route"]["rule_set"]]
    assert tags.count("geosite-cn") == tags.count("dns-only") == 1
    policy["route"] = {"rule_set": [{**extra, "rules": []}]}
    assert any("冲突" in e for e in compile_policy(policy).errors)
    policy["dns"]["rules"].append({"rules": [{"rule_set": ["missing"]}]})
    assert any("missing" in e for e in compile_policy(policy).errors)


def test_duplicate_inline_tag_blocks_even_identical_payload(test_env):
    state = test_env["app"].state
    policy = state.store.read_draft_policy()
    policy["routes"].append(copy.deepcopy(policy["routes"][0]))
    state.store.write_draft_policy(policy)
    result = run_publish(state)
    assert not result["passed"] and not result["applied"] and not state.store.has_live()
    assert any("重复" in error for error in result["errors"])


def test_publish_commits_validated_blob_and_fingerprint(test_env):
    state = test_env["app"].state
    store = state.store
    raw = store.read_draft_yaml()
    fingerprint = store.compute_nodes_fingerprint()

    def edit():
        store.write_draft_yaml(raw + "# concurrent edit\n")
        store.save_nodes([])

    result = run_publish(state, edit)
    assert result["applied"]
    assert raw == store.read_live_yaml() == store.git_show_policy(result["commit_sha"])
    assert store.load_live_manifest()["nodes_fingerprint"] == fingerprint
    assert store.is_nodes_dirty() and store.read_draft_yaml().endswith("# concurrent edit\n")


def test_failed_sync_retry_and_endpoint_switch_keep_live_sha(test_env, monkeypatch):
    state, client = test_env["app"].state, test_env["client"]
    state.runtime_settings.update({"router_ssh": "router.example.test"})
    reload = Mock(side_effect=[(False, "offline"), (True, "ok"), (True, "ok")])
    monkeypatch.setattr(LegacySSHDriver, "reload_gateway", reload)
    monkeypatch.setattr(LegacySSHDriver, "validate_remote_config", lambda *_: ("ok", "valid"))
    first = run_publish(state, reload=True)
    assert first["applied"] and first["gateway_out_of_sync"]
    assert client.get("/api/publish/diff").json()["diff"]["gateway_out_of_sync"]
    retry = run_publish(state, reload=True)
    assert retry["commit_sha"] == first["commit_sha"] and retry["gateway_reloaded"]
    assert run_publish(state, reload=True)["no_changes"]
    state.runtime_settings.update({"router_ssh": "other.example.test"})
    assert client.get("/api/status").json()["gateway_out_of_sync"]
    state.store.save_nodes([])
    res = client.post("/api/publish/reapply", params={"sha": first["commit_sha"]})
    assert res.json()["ok"] and state.store.is_nodes_dirty()
    assert not client.get("/api/status").json()["gateway_out_of_sync"]
    assert reload.call_count == 3


def test_subscription_uses_only_verified_published_bytes(test_env):
    state, client = test_env["app"].state, test_env["client"]
    assert run_publish(state)["applied"]
    store = state.store
    expected = store.get_live_rendered("singbox")
    store.save_nodes([])
    (store.live_dir / "rendered/singbox.json").unlink()
    digest = store.load_live_manifest()["digests"]["singbox"]
    with patch.object(store, "verify_sub_token", return_value=True):
        assert client.get("/sub?token=test").text == expected
        (store.live_dir / "artifacts" / digest).write_text("invalid")
        assert client.get("/sub?token=test").status_code == 503
    with patch.object(state.renderer, "_invoke", return_value={
        "content": "{}", "meta": {"degradations": [{"action": "block_with_warning"}]},
    }), pytest.raises(RenderError):
        state.renderer.render("singbox", {}, [])


def test_changed_settings_abort_before_reload(test_env, monkeypatch):
    state = test_env["app"].state
    rt = state.runtime_settings
    rt.update({"router_ssh": "a.example.test"})
    frozen = state.gateway_driver.frozen()
    reload = Mock()
    monkeypatch.setattr(LegacySSHDriver, "reload_gateway", reload)
    result = run_publish(state, lambda: rt.update({"router_ssh": "b.example.test"}), reload=True)
    assert not result["passed"] and "设置已更改" in result["errors"][0]
    assert frozen.router_ssh == "a.example.test"
    reload.assert_not_called()


def test_explicit_transport_and_probe_credentials(test_env):
    app, client = test_env["app"], test_env["client"]
    rt = app.state.runtime_settings
    mounted = rt.secrets_dir / "gateway-ctl.token"
    mounted.write_text(secrets.token_urlsafe())
    rt.update({"gateway_ctl_socket": "/run/missing.sock", "gateway_ctl_url": "https://a.example.test",
               "gateway_ctl_token": secrets.token_urlsafe(), "gateway_api_secret": secrets.token_urlsafe()})
    driver = _build_native_probe_driver(SimpleNamespace(app=app), rt, use_saved_ctl_token=False)
    assert driver.control_endpoint == "unix:///run/missing.sock"
    assert not driver._resolve_control_token()
    url = "https://b.example.test"
    probe = {"gateway_driver": "native_agent", "gateway_ctl_socket": "", "gateway_ctl_url": url}
    assert client.post("/api/settings/gateway/overlay/detect", json=probe).status_code == 400
    assert client.post("/api/settings/gateway/test", json={"url": url}).status_code == 400
    with patch.object(NativeAgentDriver, "probe_singbox_overlay", return_value={"ok": True}):
        probe["gateway_ctl_token"] = secrets.token_urlsafe()
        assert client.post("/api/settings/gateway/overlay/detect", json=probe).json()["endpoint"] == url


def test_unique_remote_file_and_strict_health():
    driver = LegacySSHDriver("", router_ssh="router.example.test")
    with patch("app.gateway_driver.subprocess.run") as run:
        run.return_value.returncode = 1
        assert driver.validate_remote_config("{}")[0] == "error"
        cmd = run.call_args.args[0][-1]
        assert "mktemp" in cmd and "trap" in cmd and 'cat > "$tmp" || exit 1' in cmd
        assert not driver.reload_gateway()[0]
        cmd = run.call_args.args[0][-1]
        assert "curl -fsS" in cmd and "2??" in cmd
    for reload_rc, status, expected in [(1, 200, 1), (0, 302, 1), (0, 503, 1), (0, 204, 0)]:
        script = cmd.replace(driver.reload_cmd, "true" if not reload_rc else "false")
        script = f"curl() {{ echo {status}; }}; sleep() {{ :; }}; " + script
        assert subprocess.run(["sh", "-c", script]).returncode == expected


def test_legacy_reload_auth_is_scoped_to_loopback_clash():
    secret = secrets.token_urlsafe()
    for url, authenticated in [
        ("http://127.0.0.1:9095/version", True),
        ("http://127.0.0.1:9096/version", False),
        ("http://127.0.0.1:9095/other", False),
        ("http://other.example.test:9095/version", False),
    ]:
        driver = LegacySSHDriver("http://router.example.test:9095", router_ssh="router.example.test",
                                 local_check_url=url)
        with patch.object(driver, "get_clash_secret", return_value=secret), \
                patch("app.gateway_driver.subprocess.run") as run:
            run.return_value.returncode = 1
            run.return_value.stderr = secret if authenticated else "failed"
            ok, detail = driver.reload_gateway()
            assert not ok and secret not in detail
            argv = run.call_args.args[0]
            assert secret not in str(argv)
            assert ("-H @-" in argv[-1]) == authenticated
            assert run.call_args.kwargs["input"] == (f"Authorization: Bearer {secret}\n" if authenticated else None)


def test_native_preflight_preserves_tls_bytes():
    driver = NativeAgentDriver("", control_url="https://gateway.example.test")
    config = '{"tls":{"certificate_path":"missing"}}'
    with patch.object(driver, "_request_control", return_value=(200, {"ok": True}, "")) as call:
        driver.validate_remote_config(config)
        assert call.call_args.kwargs["json_body"] == {"config_json": config, "substitute_missing_certs": False}


def test_stale_probe_rejected_and_richer_observations_retained(test_env):
    state = test_env["app"].state
    rt, kc = state.runtime_settings, state.kernel_capabilities
    ctx = kc._current_context()
    identity = dict(driver_name=ctx["driver_name"], endpoint=ctx["endpoint"], settings_generation=rt.generation)
    kc.record_probe(version="1.14.9", source="legacy_ssh_live", tags=["with_quic"], tags_known=True,
                    runtime_hints={"dhcp_lease_files_ready": True}, **identity)
    kc.record_probe(version="1.14.9", source="clash_api_version", **identity)
    assert kc._mem_probe["tags"] == ["with_quic"]
    assert kc._mem_probe["runtime_hints"]["dhcp_lease_files_ready"]
    before = kc.cache_path.read_bytes()
    rt.update({"target_singbox_version": "1.14"})
    kc.record_probe(version="1.12.25", source="legacy_ssh_live", **identity)
    rt.update({"router_ssh": "changed.example.test"})
    identity["settings_generation"] = rt.generation
    kc.record_probe(version="1.12.25", source="legacy_ssh_live", **identity)
    assert kc.cache_path.read_bytes() == before and kc._mem_probe["detected_version"] == "1.14.9"


@pytest.mark.parametrize("destination", ["http://localhost/", "http://[::1]/", "file:///invalid", "/redirect"])
def test_subscription_redirect_hops_are_checked(test_env, monkeypatch, destination):
    service = test_env["app"].state.subscriptions
    calls = []
    async def lookup(loop, host, *args, **kwargs):
        address = "8.8.8.8" if host == "public.example.test" else "::1"
        return [(None, None, None, None, (address, 443))]
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", lookup)

    def handle(request):
        calls.append(request)
        assert request.url.host == "8.8.8.8"
        assert request.headers["host"] == "public.example.test"
        return httpx.Response(302, headers={"Location": destination})

    factory = httpx.AsyncClient
    def client(**kwargs):
        assert not kwargs["follow_redirects"]
        return factory(transport=httpx.MockTransport(handle))
    with patch("app.subscriptions.httpx.AsyncClient", side_effect=client), pytest.raises((ValueError, RuntimeError)):
        asyncio.run(service._fetch_remote("https://public.example.test/start", user_agent="", use_proxy=False))
    assert len(calls) == (6 if destination == "/redirect" else 1)


def test_concurrent_toggle_writes_and_rendered_diff(test_env):
    state, client = test_env["app"].state, test_env["client"]
    rt = state.runtime_settings
    rt.update({"target_singbox_version": "1.14"})
    assert run_publish(state)["applied"]
    generation = rt.generation
    barrier = threading.Barrier(2)
    def update(key):
        barrier.wait(timeout=3)
        rt.update({"kernel_feature_toggles": {key: True}})
    with ThreadPoolExecutor(max_workers=2) as executor:
        list(executor.map(update, ["dns_optimistic", "ruleset_initial_path"]))
    assert rt.generation == generation + 2
    assert all(rt.kernel_feature_toggles().values())
    assert "singbox" in client.get("/api/publish/diff").json()["diff"]["rendered_changed_targets"]


@pytest.mark.parametrize("scheme", ["socks5", "socks5h"])
def test_socks_proxy_dependency(scheme):
    assert "httpx[socks]" in (BACKEND_ROOT / "requirements.txt").read_text()
    async def construct():
        async with httpx.AsyncClient(proxy=f"{scheme}://proxy.example.test:1080"):
            pass
    asyncio.run(construct())


def test_overlay_updates_only_canonical_tag_and_rejects_type_collision(test_env):
    store, client = test_env["app"].state.store, test_env["client"]
    custom = {"type": "direct", "tag": "external", "listen_port": 10001}
    path = store.singbox_overlay_path
    path.write_text(json.dumps({"inbounds": [custom]}))
    endpoint = "/api/settings/gateway/overlay"
    assert client.put(endpoint, json={"dns_port": 5353}).status_code == 200
    entries = store.load_singbox_overlay()["inbounds"]
    assert entries[0] == custom
    dns = next(item for item in entries if item["tag"] == "dns-in")
    assert dns["listen_port"] == 5353
    dns["type"] = "mixed"
    path.write_text(json.dumps({"inbounds": entries}))
    assert client.put(endpoint, json={}).status_code == 422
    assert store.load_singbox_overlay()["inbounds"] == entries


def test_publish_reads_each_input_once_and_binds_native_credentials(test_env):
    state = test_env["app"].state
    rt, store = state.runtime_settings, state.store
    token = secrets.token_urlsafe()
    rt.update({"gateway_driver": "native_agent", "gateway_ctl_url": "https://a.example.test",
               "gateway_ctl_socket": "", "gateway_ctl_token": token})
    state.gateway_driver = NativeAgentDriver("", runtime_settings=rt)
    frozen = state.gateway_driver.frozen()

    def change():
        # Direct write avoids the independent settings response reading overlay metadata.
        rt.save_panel_data({**rt.load_panel_data(), "gateway_ctl_url": "https://b.example.test",
                            "gateway_ctl_token": secrets.token_urlsafe()})

    with ExitStack() as stack:
        reads = [stack.enter_context(patch.object(store, name, wraps=getattr(store, name))) for name in (
            "read_draft_yaml", "get_enabled_outbounds", "load_singbox_overlay", "load_client_overlay", "load_home_wg",
        )]
        apply = stack.enter_context(patch.object(NativeAgentDriver, "apply_config"))
        result = run_publish(state, change, reload=True)
        assert not result["passed"]
        apply.assert_not_called()
        assert [m.call_count for m in reads] == [1] * len(reads)
    assert frozen.control_endpoint == "https://a.example.test"
    assert frozen._resolve_control_token() == token


def test_cycle_pruned_on_all_clients_and_overlay_keeps_other_members():
    renderer = Renderer(BACKEND_ROOT / "engine")
    config = {"dns": {"servers": {"local": {"type": "local"}}}}
    node = {"type": "trojan", "server": "node.example.test", "server_port": 443,
            "password": secrets.token_urlsafe(), "tls": {"enabled": True}}
    nodes = [dict(node, tag="HK-01", detour="🐸 手动选择"), dict(node, tag="HK-02")]
    overlay = {
        "nodes": {"clash": [{"name": "loop", "dialer-proxy": "extra"}]},
        "groups": [{"id": "extra", "children": ["loop", "HK-02"]}],
    }
    rendered = renderer.render_all(config, nodes, {}, overlay, None)
    for content in rendered.values():
        assert "HK-01" not in content and "HK-02" in content
    assert "loop" not in rendered["clash"] and "extra" in rendered["clash"]


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_public_redirect_preserves_origin_and_proxy(test_env, monkeypatch, scheme):
    state = test_env["app"].state
    proxy = f"{scheme}://proxy.example.test:3128"
    state.runtime_settings.update({"sub_fetch_proxy": proxy})
    async def lookup(loop, host, *args, **kwargs):
        return [(None, None, None, None, ("8.8.8.8", 443))]
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", lookup)
    hosts = []

    def handle(request):
        hosts.append(request.headers["host"])
        assert request.url.host == "8.8.8.8"
        assert "sni_hostname" not in request.extensions
        if len(hosts) == 2:
            return httpx.Response(302, headers={"Location": "http://third.example.test/body"})
        if len(hosts) == 1:
            return httpx.Response(307, headers={"Location": "https://second.example.test/body"})
        return httpx.Response(200, text="ok")

    factory = httpx.AsyncClient
    def client(**kwargs):
        assert kwargs["proxy"] == proxy
        if len(hosts) == 2:
            assert "verify" not in kwargs
        else:
            context = kwargs["verify"]
            assert context.check_hostname and context.cert_store_stats()["x509_ca"] > 0
            assert context.hostname == ("first.example.test" if not hosts else "second.example.test")
        return factory(transport=httpx.MockTransport(handle))
    with patch("app.subscriptions.httpx.AsyncClient", side_effect=client):
        body, _ = asyncio.run(state.subscriptions._fetch_remote(
            "https://first.example.test/start", user_agent="", use_proxy=True,
        ))
    assert body == "ok" and hosts == ["first.example.test", "second.example.test", "third.example.test"]


def test_origin_tls_supports_anyio_positional_session():
    context = _OriginTLSContext(ssl.PROTOCOL_TLS_CLIENT)
    context.hostname = "origin.example.test"
    tls = context.wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO(), False, "192.0.2.1", None)
    assert tls.server_hostname == context.hostname and context.check_hostname


@pytest.mark.parametrize(("address", "allowed"), [
    ("64:ff9b::127.0.0.1", "64:ff9b::7f00:1/128"),
    ("::ffff:127.0.0.1", "127.0.0.1/32"),
])
def test_subscription_checks_every_answer_including_translated_addresses(monkeypatch, address, allowed):
    async def lookup(*args, **kwargs):
        return [(None, None, None, None, (ip, 443)) for ip in ("8.8.8.8", address)]
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", lookup)
    url = "https://mixed.example.test/"
    with pytest.raises(ValueError):
        asyncio.run(_public_subscription_target(url))
    target, _, _ = asyncio.run(_public_subscription_target(url, (ipaddress.ip_network(allowed),)))
    assert target.host == "8.8.8.8"


def test_subscription_cidrs_fail_closed_and_are_env_only(test_env, monkeypatch):
    key = "SUBSCRIPTION_ALLOW_PRIVATE_CIDRS"
    monkeypatch.delenv(key, raising=False)
    assert load_settings().subscription_allow_private_cidrs == ()
    monkeypatch.setenv(key, "192.0.2.1/32, invalid")
    with pytest.raises(ValueError, match=key):
        load_settings()
    monkeypatch.setenv(key, "192.0.2.1/32, 2001:db8::/64")
    assert tuple(map(str, load_settings().subscription_allow_private_cidrs)) == ("192.0.2.1/32", "2001:db8::/64")
    client = test_env["client"]
    client.put("/api/settings", json={key.lower(): "192.0.2.1/32"})
    assert key.lower() not in client.get("/api/settings").json()
    assert test_env["app"].state.subscriptions.allow_private_cidrs == ()


@pytest.mark.parametrize("change_settings", [True, False])
def test_reapply_preflight_conflict_keeps_manifest_unchanged(test_env, change_settings):
    state = test_env["app"].state
    state.runtime_settings.update({"router_ssh": "a.example.test"})
    sha = run_publish(state)["commit_sha"]
    path = state.store.live_dir / "manifest.json"
    before = path.read_bytes()

    def preflight(config):
        if change_settings:
            state.runtime_settings.update({"router_ssh": "b.example.test"})
            return "ok", "valid"
        return "error", "preflight rejected"

    with patch.object(LegacySSHDriver, "validate_remote_config", side_effect=preflight), \
            patch.object(LegacySSHDriver, "apply_config") as apply:
        result = test_env["client"].post("/api/publish/reapply", params={"sha": sha})
        assert result.status_code == 409
        assert path.read_bytes() == before
        apply.assert_not_called()


def test_only_committed_publish_downgrades_sync_conflict(test_env):
    state = test_env["app"].state
    state.runtime_settings.update({"router_ssh": "a.example.test"})
    with patch("app.validator.sync_live_gateway", side_effect=ValueError("settings changed")):
        published = run_publish(state, reload=True)
        assert published["applied"] and "settings changed" in published["warnings"]
        assert published["gateway_out_of_sync"] and "gateway_sync" not in state.store.load_live_manifest()
        retry = run_publish(state, reload=True)
        assert not retry["applied"] and "settings changed" in retry["errors"]


def test_loopback_probe_allows_secretless_but_blocks_saved_secret(test_env):
    state, client = test_env["app"].state, test_env["client"]
    state.store.singbox_overlay_path.write_text("{}")
    assert not state.runtime_settings.gateway_api_secret()
    endpoint = "/api/settings/gateway/test"
    payload = {"url": "http://127.0.0.1:9095"}
    with patch.object(httpx.AsyncClient, "get", return_value=httpx.Response(200, json={"version": "online"})) as get:
        assert client.post(endpoint, json=payload).json()["ok"]
        state.runtime_settings.update({"gateway_api_secret": secrets.token_urlsafe()})
        assert client.post(endpoint, json=payload).status_code == 400
        assert client.post(endpoint, json={**payload, "use_saved_secret": False}).json()["ok"]
        assert get.call_count == 2
        assert all("Authorization" not in call.kwargs["headers"] for call in get.call_args_list)
