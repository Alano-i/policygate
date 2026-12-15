"""Tests for Go rendering across all targets and devices."""
from __future__ import annotations

import json
import yaml

from app.compiler import compile_policy
from app.renderer import Renderer
from tests.conftest import (
    SYNTHETIC_CLIENT_OVERLAY,
    SYNTHETIC_HOME_WG,
    SYNTHETIC_NODES,
    SYNTHETIC_SINGBOX_OVERLAY,
)


def test_render_all_targets_and_devices(synthetic_policy):
    compiled = compile_policy(synthetic_policy)
    assert compiled.ok

    proxies = [n["outbound"] for n in SYNTHETIC_NODES]
    renderer = Renderer()
    rendered = renderer.render_all(
        rules_json=compiled.rules_json,
        proxies=proxies,
        singbox_overlay=SYNTHETIC_SINGBOX_OVERLAY,
        client_overlay=SYNTHETIC_CLIENT_OVERLAY,
        home_wg=SYNTHETIC_HOME_WG,
        devices=synthetic_policy["devices"],
    )

    # 1. sing-box JSON
    singbox_cfg = json.loads(rendered["singbox"])
    assert "outbounds" in singbox_cfg and "route" in singbox_cfg and "dns" in singbox_cfg
    us_group = next(o for o in singbox_cfg["outbounds"] if o.get("tag") == "🇺🇲 美国")
    # Premium preferred over RackNerd
    assert us_group["outbounds"][0] == "🇺🇸US-Premium-1"
    assert us_group["default"] == "🇺🇸US-Premium-1"

    # 2. Clash YAML (base)
    cl = yaml.safe_load(rendered["clash"])
    assert len(cl["proxies"]) == len(proxies)
    assert not any(p["name"] == "🏠 WG" for p in cl["proxies"])
    assert cl["dns"] == {
        "enable": True,
        "ipv6": False,
        "enhanced-mode": "fake-ip",
        "default-nameserver": ["223.5.5.5", "119.29.29.29"],
        "proxy-server-nameserver": ["223.5.5.5", "https://dns.alidns.com/dns-query"],
        "nameserver": ["223.5.5.5", "https://dns.alidns.com/dns-query"],
        "fallback": ["https://8.8.8.8/dns-query", "https://1.1.1.1/dns-query"],
    }

    # 3. Clash device=mbp & device=phone inject 🏠 WG and keep hardened DNS
    cl_mbp = yaml.safe_load(rendered["device:mbp:clash"])
    wg_proxy = next(p for p in cl_mbp["proxies"] if p["name"] == "🏠 WG")
    assert wg_proxy["type"] == "wireguard"
    assert wg_proxy["ip"] == "10.99.0.2"
    assert wg_proxy["server"] == "wg-home.example.test"
    home_group = next(g for g in cl_mbp["proxy-groups"] if g["name"] == "🏠 Home")
    assert "🏠 WG" in home_group["proxies"]
    assert cl_mbp["dns"] == cl["dns"]
    cl_mate = yaml.safe_load(rendered["device:phone:clash"])
    assert cl_mate["dns"] == cl["dns"]

    # 4. Surge base: no missing surge sources, VLESS nodes excluded
    sg_base = rendered["surge"]
    assert "# [no surge source]" not in sg_base
    assert "JP-Node-2" not in sg_base
    assert "US-Premium-1 = trojan" in sg_base
    assert "[WireGuard HomeWG]" not in sg_base

    # 5. Surge device=iphone & device=mbp inject [WireGuard HomeWG] with respective self-ip
    sg_iphone = rendered["device:iphone:surge"]
    assert "# [no surge source]" not in sg_iphone
    assert "[WireGuard HomeWG]" in sg_iphone
    assert "self-ip = 10.99.0.3" in sg_iphone
    assert "🏠 WG = wireguard, section-name=HomeWG" in sg_iphone

    sg_mbp = rendered["device:mbp:surge"]
    assert "[WireGuard HomeWG]" in sg_mbp
    assert "self-ip = 10.99.0.2" in sg_mbp


def test_validate_singbox_runs_both_local_and_router_when_enabled(tmp_path, monkeypatch):
    import subprocess
    from app.config import Settings
    from app.validator import _validate_singbox

    fake_sb = tmp_path / "sing-box"
    fake_sb.write_text("#!/bin/sh\nexit 0\n")
    settings = Settings(
        data_dir=tmp_path / "data",
        secrets_dir=tmp_path / "secrets",
        frontend_dist_dir=tmp_path / "dist",
        router_ssh="root@192.168.1.2",
        mihomo_bin="mihomo",
        singbox_bin=str(fake_sb),
        legacy_sub_prefix="",
        admin_auth_token="",
        sub_base_url="",
        auto_warmup_rulesets=False,
        ruleset_auto_refresh=False,
    )

    calls: list[list[str]] = []

    def fake_run(cmd, *args, **kwargs):
        calls.append(list(cmd))
        if cmd[0] == str(fake_sb) and cmd[1] == "version":
            return subprocess.CompletedProcess(cmd, 0, stdout="sing-box version 1.12.25\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    status, detail = _validate_singbox(json.dumps({"outbounds": [], "route": {}}), settings, check_router=True)
    assert status == "ok"
    assert "sing-box version 1.12.25" in detail
    assert "root@192.168.1.2" in detail
    assert any(c[0] == str(fake_sb) and c[1] == "check" for c in calls)
    assert any(c[0] == "ssh" and "root@192.168.1.2" in c for c in calls)


def test_render_singbox_native_gateway_default_mark_and_tun(synthetic_policy):
    compiled = compile_policy(synthetic_policy)
    assert compiled.ok

    proxies = [n["outbound"] for n in SYNTHETIC_NODES]
    renderer = Renderer()

    # 1. Legacy overlay without default_mark/native_gateway must NOT inject route.default_mark
    legacy_raw = renderer.render("singbox", compiled.rules_json, proxies, overlay=SYNTHETIC_SINGBOX_OVERLAY)
    legacy_cfg = json.loads(legacy_raw)
    assert "default_mark" not in legacy_cfg["route"]
    assert not any(ib.get("type") == "tun" for ib in legacy_cfg["inbounds"])

    native_inbounds = [
        {"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
        {"type": "direct", "tag": "dns-in", "listen": "::", "listen_port": 1053},
        {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
    ]

    # 2. Native gateway overlay injects route.default_mark = 512 (0x0200) and keeps TProxy
    native_overlay = {
        **SYNTHETIC_SINGBOX_OVERLAY,
        "inbounds": native_inbounds,
        "native_gateway": True,
        "default_mark": 512,
    }
    native_raw = renderer.render("singbox", compiled.rules_json, proxies, overlay=native_overlay)
    native_cfg = json.loads(native_raw)
    assert native_cfg["route"]["default_mark"] == 512
    assert any(ib.get("type") == "tproxy" for ib in native_cfg["inbounds"])

    # 3. route_default_mark alias also works
    alias_raw = renderer.render(
        "singbox",
        compiled.rules_json,
        proxies,
        overlay={**SYNTHETIC_SINGBOX_OVERLAY, "route_default_mark": 512},
    )
    assert json.loads(alias_raw)["route"]["default_mark"] == 512

    # 4. proxy_engine="tun" generates compliant sing-box 1.12.x TUN inbound + default_mark=512
    tun_overlay = {
        **SYNTHETIC_SINGBOX_OVERLAY,
        "inbounds": native_inbounds,
        "proxy_engine": "tun",
        "tun_interface_name": "tun0",
        "tun_address": ["172.19.0.1/30"],
    }
    tun_raw = renderer.render("singbox", compiled.rules_json, proxies, overlay=tun_overlay)
    tun_cfg = json.loads(tun_raw)
    assert tun_cfg["route"]["default_mark"] == 512
    assert not any(ib.get("type") == "tproxy" for ib in tun_cfg["inbounds"])
    tun_ibs = [ib for ib in tun_cfg["inbounds"] if ib.get("type") == "tun"]
    assert len(tun_ibs) == 1
    assert tun_ibs[0]["interface_name"] == "tun0"
    assert tun_ibs[0]["address"] == ["172.19.0.1/30"]
    assert tun_ibs[0]["auto_route"] is False
    assert tun_ibs[0]["stack"] == "mixed"
    # Non-tproxy inbounds (e.g. dns-in / mixed-in) are preserved
    assert any(ib.get("tag") == "dns-in" for ib in tun_cfg["inbounds"])



def test_render_bin_override_and_missing_executable(monkeypatch, tmp_path):
    import pytest
    from app.config import load_settings
    from app.renderer import RenderError

    binary = tmp_path / "custom-render"
    monkeypatch.setenv("RENDER_BIN", str(binary))
    assert load_settings().render_bin == str(binary)
    renderer = Renderer()
    assert not renderer.available()
    with pytest.raises(RenderError, match="RENDER_BIN"):
        renderer.render("surge", {}, [])
    binary.write_text('#!/bin/sh\nprintf \'%s\' \'{"ok":true,"content":"fixture"}\'\n')
    binary.chmod(0o700)
    assert renderer.available()
    assert renderer.render("surge", {}, []) == "fixture"


def test_cli_batch_failure_keeps_credentials_private():
    import subprocess
    from app.renderer import _resolve_binary

    binary = _resolve_binary(Renderer().render_bin)
    data = {"batch": [
        {"id": "valid", "target": "clash"},
        {"id": "invalid", "target": "surge", "device": "phone", "remote_access": {
            "fqdn": "example.test",
            "endpoints": [{"protocol": "trojan", "secret": "fixture,invalid", "port": 443}],
        }},
    ]}
    proc = subprocess.run([binary], input=json.dumps(data), capture_output=True, text=True)
    assert proc.returncode != 0
    assert not proc.stdout
    assert proc.stderr and "fixture" not in proc.stderr
