"""Comprehensive tests for multi-protocol URI/Clash parsing and 3-target rendering (sing-box / Mihomo / Surge)."""
from __future__ import annotations

import base64
import json
import yaml
import pytest

from app.compiler import compile_policy, match_nodes_for_region
from app.config import BACKEND_ROOT
from app.node_parser import (
    UnsupportedProxyError,
    build_outbound_from_structured,
    clash_proxy_to_singbox,
    client_compat,
    is_surge_compatible,
    normalize_detour,
    parse_uri,
    serialize_uri,
)
from app.renderer import Renderer
from app.validator import _validate_surge


def test_parse_and_roundtrip_hysteria2_tuic_anytls_and_ss_plugins():
    # 1. hysteria2:// and hy2://
    hy2_uri = (
        "hy2://hy2-secret-pass@hy2.example.test:443"
        "?sni=cdn.example.test&insecure=1&obfs=salamander&obfs-password=obfs-key-9"
        "&alpn=h3&mport=20000-20010,30000&up=100&down=500#🇭🇰HK-Hy2-Obfs"
    )
    ob_hy2 = parse_uri(hy2_uri)
    assert ob_hy2["type"] == "hysteria2"
    assert ob_hy2["tag"] == "🇭🇰HK-Hy2-Obfs"
    assert ob_hy2["password"] == "hy2-secret-pass"
    assert ob_hy2["tls"] == {"enabled": True, "server_name": "cdn.example.test", "insecure": True, "alpn": ["h3"]}
    assert ob_hy2["obfs"] == {"type": "salamander", "password": "obfs-key-9"}
    assert ob_hy2["server_ports"] == ["20000:20010", "30000:30000"]
    assert ob_hy2["up_mbps"] == 100
    assert ob_hy2["down_mbps"] == 500
    assert client_compat(ob_hy2) == {"singbox": True, "clash": True, "surge": False}

    # Plain hysteria2 (no obfs) -> Surge 5 compatible!
    hy2_plain = parse_uri("hysteria2://plainpass@hy2-plain.example.test:443?sni=hy2.example.test#🇭🇰HK-Hy2-Plain")
    assert client_compat(hy2_plain) == {"singbox": True, "clash": True, "surge": True}
    assert parse_uri(serialize_uri(hy2_plain)) == hy2_plain

    # hysteria2 preserves pinSHA256 outside the sing-box TLS schema
    pin = "ab" * 32
    hy2_pin = parse_uri(f"hysteria2://p@host.example.test:443?pinSHA256={pin}#HK-Pin")
    assert "insecure" not in hy2_pin["tls"]
    assert hy2_pin["_tls_pin_sha256"] == pin
    assert "pinSHA256" not in hy2_pin["tls"]

    # 2. tuic://
    tuic_uri = (
        "tuic://11111111-2222-3333-4444-555555555555:tuicPass@tuic.example.test:8443"
        "?sni=tuic.example.test&alpn=h3&congestion_control=bbr&udp_relay_mode=native&allow_insecure=1&disable_sni=1#🇯🇵JP-TUIC"
    )
    ob_tuic = parse_uri(tuic_uri)
    assert ob_tuic["type"] == "tuic"
    assert ob_tuic["uuid"] == "11111111-2222-3333-4444-555555555555"
    assert ob_tuic["password"] == "tuicPass"
    assert ob_tuic["congestion_control"] == "bbr"
    assert ob_tuic["udp_relay_mode"] == "native"
    assert ob_tuic["tls"]["insecure"] is True
    assert ob_tuic["tls"]["disable_sni"] is True
    assert client_compat(ob_tuic) == {"singbox": True, "clash": True, "surge": False}
    assert parse_uri(serialize_uri(ob_tuic)) == ob_tuic

    # 3. anytls:// (supported by Surge iOS 5.17+ / Mac 6.4.3+)
    anytls_uri = (
        "anytls://anyPass99@anytls.example.test:443"
        "?sni=anytls.example.test&insecure=1&alpn=h2&fp=chrome#🇸🇬SG-AnyTLS"
    )
    ob_anytls = parse_uri(anytls_uri)
    assert ob_anytls["type"] == "anytls"
    assert ob_anytls["password"] == "anyPass99"
    assert ob_anytls["tls"]["utls"] == {"enabled": True, "fingerprint": "chrome"}
    assert client_compat(ob_anytls) == {"singbox": True, "clash": True, "surge": True}
    assert parse_uri(serialize_uri(ob_anytls)) == ob_anytls

    # 4. ss:// with simple-obfs plugin -> normalized to obfs-local & Surge compatible
    ss_userinfo = base64.urlsafe_b64encode(b"aes-256-gcm:ss-secret").decode().rstrip("=")
    ss_obfs_uri = f"ss://{ss_userinfo}@ss.example.test:8388/?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.test#🇭🇰HK-SS-Obfs"
    ob_ss_obfs = parse_uri(ss_obfs_uri)
    assert ob_ss_obfs["plugin"] == "obfs-local"
    assert ob_ss_obfs["plugin_opts"] == "obfs=http;obfs-host=cdn.example.test"
    assert client_compat(ob_ss_obfs) == {"singbox": True, "clash": True, "surge": True}

    # 5. ss:// with v2ray-plugin -> NOT Surge compatible
    ss_v2_uri = f"ss://{ss_userinfo}@ss2.example.test:443/?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Dws.example.test#🇭🇰HK-SS-V2"
    ob_ss_v2 = parse_uri(ss_v2_uri)
    assert ob_ss_v2["plugin"] == "v2ray-plugin"
    assert client_compat(ob_ss_v2) == {"singbox": True, "clash": True, "surge": False}

    # 6. ss:// SS2022 AES-GCM ciphers (128 & 256) -> preserves colon in password & Surge compatible;
    #    chacha20-poly1305 SS2022 remains Surge-incompatible
    psk_16 = base64.b64encode(b"0123456789abcdef").decode("ascii")
    psk_32 = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")
    ss2022_uri = f"ss://2022-blake3-aes-128-gcm:{psk_16}%3A{psk_16}@ss2022.example.test:8388#🇯🇵JP-SS2022"
    ob_ss2022 = parse_uri(ss2022_uri)
    assert ob_ss2022["method"] == "2022-blake3-aes-128-gcm"
    assert ob_ss2022["password"] == f"{psk_16}:{psk_16}"
    assert client_compat(ob_ss2022) == {"singbox": True, "clash": True, "surge": True}

    ss2022_256_uri = f"ss://2022-blake3-aes-256-gcm:{psk_32}@ss2022-256.example.test:8388#🇯🇵JP-SS2022-256"
    ob_ss2022_256 = parse_uri(ss2022_256_uri)
    assert ob_ss2022_256["method"] == "2022-blake3-aes-256-gcm"
    assert ob_ss2022_256["password"] == psk_32
    assert client_compat(ob_ss2022_256) == {"singbox": True, "clash": True, "surge": True}

    ss2022_chacha_uri = f"ss://2022-blake3-chacha20-poly1305:{psk_32}@ss2022c.example.test:8388#🇯🇵JP-SS2022-ChaCha"
    ob_ss2022_chacha = parse_uri(ss2022_chacha_uri)
    assert client_compat(ob_ss2022_chacha) == {"singbox": True, "clash": True, "surge": False}


def test_clash_proxy_to_singbox_all_protocols_and_unsupported():
    proxies = [
        {
            "name": "🇭🇰HK-SS",
            "type": "ss",
            "server": "hk-ss.example.test",
            "port": 8388,
            "cipher": "aes-256-gcm",
            "password": "p1",
            "plugin": "obfs",
            "plugin-opts": {"mode": "tls", "host": "cdn.example.test"},
        },
        {
            "name": "🇯🇵JP-VMess-WS",
            "type": "vmess",
            "server": "jp-vm.example.test",
            "port": 443,
            "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "alterId": 0,
            "cipher": "auto",
            "tls": True,
            "servername": "jp-vm.example.test",
            "skip-cert-verify": True,
            "network": "ws",
            "ws-opts": {"path": "/v2", "headers": {"Host": "jp-vm.example.test"}},
        },
        {
            "name": "🇺🇲US-VLESS-Reality",
            "type": "vless",
            "server": "us-vl.example.test",
            "port": 443,
            "uuid": "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
            "flow": "xtls-rprx-vision",
            "tls": True,
            "servername": "www.microsoft.com",
            "client-fingerprint": "chrome",
            "reality-opts": {"public-key": "PUBKEY_SYNTH", "short-id": "a1b2"},
        },
        {
            "name": "🇸🇬SG-Trojan",
            "type": "trojan",
            "server": "sg-tr.example.test",
            "port": 443,
            "password": "tr-pw",
            "sni": "sg-tr.example.test",
            "client-fingerprint": "firefox",
            "skip-cert-verify": False,
        },
        {
            "name": "🇭🇰HK-Hy2",
            "type": "hysteria2",
            "server": "hk-hy2.example.test",
            "port": 443,
            "password": "hy2-pw",
            "sni": "hk-hy2.example.test",
            "ports": "10000-10020",
            "up": "50 Mbps",
            "down": "200 Mbps",
        },
        {
            "name": "🇯🇵JP-TUIC",
            "type": "tuic",
            "server": "jp-tuic.example.test",
            "port": 8443,
            "uuid": "cccccccc-dddd-eeee-ffff-000000000000",
            "password": "tuic-pw",
            "sni": "jp-tuic.example.test",
            "alpn": ["h3"],
            "congestion-controller": "bbr",
            "udp-relay-mode": "native",
        },
        {
            "name": "🇸🇬SG-AnyTLS",
            "type": "anytls",
            "server": "sg-any.example.test",
            "port": 443,
            "password": "any-pw",
            "sni": "sg-any.example.test",
            "client-fingerprint": "chrome",
            "idle-session-check-interval": 30,
            "idle-session-timeout": 60,
            "min-idle-session": 2,
            "dialer-proxy": "🇭🇰 香港",
        },
    ]

    converted = [clash_proxy_to_singbox(p) for p in proxies]
    assert [c["type"] for c in converted] == [
        "shadowsocks",
        "vmess",
        "vless",
        "trojan",
        "hysteria2",
        "tuic",
        "anytls",
    ]
    assert converted[0]["plugin"] == "obfs-local"
    assert converted[0]["plugin_opts"] == "obfs=tls;obfs-host=cdn.example.test"
    assert converted[2]["tls"]["reality"]["public_key"] == "PUBKEY_SYNTH"
    assert converted[3]["tls"]["utls"]["fingerprint"] == "firefox"
    assert converted[4]["server_ports"] == ["10000:10020"]
    assert converted[4]["down_mbps"] == 200
    assert converted[6]["idle_session_check_interval"] == "30s"
    assert converted[6]["min_idle_session"] == 2
    assert converted[6]["detour"] == "🇭🇰 香港"

    # Underscore alias dialer_proxy is independently accepted
    underscore_proxy = clash_proxy_to_singbox({
        "name": "🇺🇲US-Relay-Underscore",
        "type": "trojan",
        "server": "us-tr.example.test",
        "port": 443,
        "password": "tr-pw",
        "dialer_proxy": "  🇭🇰 香港  ",
    })
    assert underscore_proxy["detour"] == "🇭🇰 香港"

    # Non-strings, built-in direct/reject policies, and INI-injection strings are stripped
    for bad_val in (
        True,
        123,
        "DIRECT",
        "direct",
        "🎯 全球直连",
        "REJECT",
        "reject-drop",
        "BLOCK",
        "🇭🇰 香港, skip-cert-verify=true",
        "a\nb",
        "a\rb",
        "foo=bar",
    ):
        assert normalize_detour(bad_val) == ""
        cleaned = clash_proxy_to_singbox({
            "name": "🇺🇲US-Clean",
            "type": "trojan",
            "server": "us-clean.example.test",
            "port": 443,
            "password": "pw",
            "dialer-proxy": bad_val,
        })
        assert "detour" not in cleaned

    with pytest.raises(UnsupportedProxyError):
        clash_proxy_to_singbox({"name": "Old-SSR", "type": "ssr", "server": "x.test", "port": 443})
    with pytest.raises(UnsupportedProxyError):
        clash_proxy_to_singbox({"name": "Snell-Node", "type": "snell", "server": "x.test", "port": 443})


def test_three_target_rendering_multi_protocol_and_surge_allowlist(synthetic_policy):
    compiled = compile_policy(synthetic_policy)
    assert compiled.ok

    psk_16 = base64.b64encode(b"0123456789abcdef").decode("ascii")
    psk_32 = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")

    proxies = [
        # Surge-compatible
        parse_uri("trojan://pw1@hk-tr.example.test:443?sni=hk-tr.example.test&fp=chrome#🇭🇰HK-Trojan-Strict"),
        parse_uri("trojan://pw2@hk-ws.example.test:443?sni=hk-ws.example.test&allowInsecure=1&type=ws&path=%2Fws&host=ws.example.test#🇭🇰HK-Trojan-WS"),
        parse_uri("hysteria2://hy2pw@hk-hy2.example.test:443?sni=hk-hy2.example.test&down=300#🇭🇰HK-Hy2-Plain"),
        parse_uri(
            "ss://"
            + base64.urlsafe_b64encode(b"aes-256-gcm:sspw").decode().rstrip("=")
            + "@jp-ss.example.test:8388/?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.test#🇯🇵JP-SS-Obfs"
        ),
        parse_uri(
            "vmess://"
            + base64.b64encode(
                json.dumps({
                    "v": "2",
                    "ps": "🇺🇲US-VMess-WS",
                    "add": "us-vm.example.test",
                    "port": "443",
                    "id": "11111111-2222-3333-4444-555555555555",
                    "aid": "0",
                    "scy": "auto",
                    "net": "ws",
                    "path": "/chat",
                    "host": "us-vm.example.test",
                    "tls": "tls",
                    "sni": "us-vm.example.test",
                }).encode()
            ).decode()
        ),
        parse_uri("anytls://anypw@sg-any.example.test:443?sni=sg.example.test&fp=chrome#🇸🇬SG-AnyTLS"),
        parse_uri("anytls://anypw2@sg-any2.example.test:443?sni=sg2.example.test&insecure=1#🇸🇬SG-AnyTLS-Insecure"),
        {**parse_uri(f"ss://2022-blake3-aes-128-gcm:{psk_16}%3A{psk_16}@us-ss22.example.test:8388#🇺🇲US-SS2022"), "detour": "🇭🇰 香港"},
        parse_uri(f"ss://2022-blake3-aes-256-gcm:{psk_32}@us-ss22-256.example.test:8388#🇺🇲US-SS2022-256"),
        # NOT Surge-compatible (must be excluded from Surge, never rendered as `= direct`)
        parse_uri("hysteria2://hy2obfs@hk-hy2-obfs.example.test:443?sni=hk.example.test&obfs=salamander&obfs-password=op#🇭🇰HK-Hy2-Obfs"),
        parse_uri("tuic://11111111-2222-3333-4444-555555555555:tpw@jp-tuic.example.test:8443?sni=jp.example.test&congestion_control=bbr#🇯🇵JP-TUIC"),
        parse_uri(f"ss://2022-blake3-chacha20-poly1305:{psk_32}@us-ss22-chacha.example.test:8388#🇺🇲US-SS2022-ChaCha"),
        parse_uri(
            "vmess://"
            + base64.b64encode(
                json.dumps({
                    "v": "2",
                    "ps": "🇯🇵JP-VMess-gRPC",
                    "add": "jp-grpc.example.test",
                    "port": "443",
                    "id": "11111111-2222-3333-4444-555555555555",
                    "net": "grpc",
                    "path": "grpc-svc",
                    "tls": "tls",
                    "sni": "jp-grpc.example.test",
                }).encode()
            ).decode()
        ),
        # Unknown type -> cleanly excluded from both Clash and Surge
        {"tag": "🇺🇲US-Unknown-Proto", "type": "custom_unknown", "server": "x.example.test", "server_port": 443},
    ]

    renderer = Renderer(BACKEND_ROOT / "engine")
    singbox_json = renderer.render("singbox", compiled.rules_json, proxies[:-1])
    clash_yaml = renderer.render("clash", compiled.rules_json, proxies)
    surge_conf = renderer.render("surge", compiled.rules_json, proxies)

    # Verify sing-box output preserves valid detour
    sb_doc = json.loads(singbox_json)
    sb_by_tag = {o["tag"]: o for o in sb_doc["outbounds"] if isinstance(o, dict) and o.get("tag")}
    assert sb_by_tag["🇺🇲US-SS2022"]["detour"] == "🇭🇰 香港"
    assert sb_by_tag["🇸🇬SG-AnyTLS"]["type"] == "anytls"

    # Verify Mihomo/Clash output
    clash_doc = yaml.safe_load(clash_yaml)
    clash_by_name = {p["name"]: p for p in clash_doc["proxies"]}
    assert "🇺🇲US-Unknown-Proto" not in clash_by_name
    assert clash_by_name["🇭🇰HK-Trojan-Strict"]["client-fingerprint"] == "chrome"
    assert clash_by_name["🇭🇰HK-Hy2-Obfs"]["type"] == "hysteria2"
    assert clash_by_name["🇭🇰HK-Hy2-Obfs"]["obfs"] == "salamander"
    assert clash_by_name["🇭🇰HK-Hy2-Obfs"]["obfs-password"] == "op"
    assert clash_by_name["🇯🇵JP-TUIC"]["type"] == "tuic"
    assert clash_by_name["🇯🇵JP-TUIC"]["congestion-controller"] == "bbr"
    assert clash_by_name["🇸🇬SG-AnyTLS"]["type"] == "anytls"
    assert clash_by_name["🇸🇬SG-AnyTLS"]["password"] == "anypw"
    assert clash_by_name["🇺🇲US-SS2022"]["dialer-proxy"] == "🇭🇰 香港"
    assert clash_by_name["🇯🇵JP-SS-Obfs"]["plugin"] == "obfs"
    assert clash_by_name["🇯🇵JP-SS-Obfs"]["plugin-opts"] == {"mode": "http", "host": "cdn.example.test"}

    # Verify Surge output
    proxy_section = surge_conf.split("[Proxy]\n", 1)[1].split("\n\n", 1)[0].splitlines()
    non_compat_direct = [l for l in proxy_section if l.endswith("= direct") and not l.startswith("COMPATIBLE =")]
    assert non_compat_direct == [], f"Unexpected '= direct' fallback lines in Surge: {non_compat_direct}"

    # Verify supported lines and options
    assert any("🇭🇰HK-Trojan-Strict = trojan," in l and "skip-cert-verify=false" in l for l in proxy_section)
    assert any("🇭🇰HK-Trojan-WS = trojan," in l and "skip-cert-verify=true" in l and "ws=true" in l and "ws-path=/ws" in l for l in proxy_section)
    assert any("🇭🇰HK-Hy2-Plain = hysteria2," in l and "password=hy2pw" in l and "download-bandwidth=300" in l for l in proxy_section)
    assert any("🇯🇵JP-SS-Obfs = ss," in l and "udp-relay=true" in l and "obfs=http" in l and "obfs-host=cdn.example.test" in l for l in proxy_section)
    assert any("🇺🇲US-VMess-WS = vmess," in l and "vmess-aead=true" in l and "ws=true" in l for l in proxy_section)
    assert any("🇸🇬SG-AnyTLS = anytls, sg-any.example.test, 443, password=anypw, sni=sg.example.test" in l for l in proxy_section)
    assert any(
        "🇸🇬SG-AnyTLS-Insecure = anytls, sg-any2.example.test, 443, password=anypw2, sni=sg2.example.test, skip-cert-verify=true" in l
        for l in proxy_section
    )
    assert any(
        f"🇺🇲US-SS2022 = ss, us-ss22.example.test, 8388, encrypt-method=2022-blake3-aes-128-gcm, password={psk_16}:{psk_16}, udp-relay=true, underlying-proxy=🇭🇰 香港" in l
        for l in proxy_section
    )
    assert any(
        f"🇺🇲US-SS2022-256 = ss, us-ss22-256.example.test, 8388, encrypt-method=2022-blake3-aes-256-gcm, password={psk_32}, udp-relay=true" in l
        for l in proxy_section
    )

    # Verify unsupported nodes are completely absent from Surge
    for excluded in ("🇭🇰HK-Hy2-Obfs", "🇯🇵JP-TUIC", "🇺🇲US-SS2022-ChaCha", "🇯🇵JP-VMess-gRPC", "🇺🇲US-Unknown-Proto"):
        assert excluded not in surge_conf

    # Verify static Surge validator passes cleanly on valid chained output
    sg_status, sg_detail, _ = _validate_surge(surge_conf)
    assert sg_status == "ok", sg_detail

    # Verify compiler.match_nodes_for_region matches Surge allowlist 1:1 (including SG AnyTLS & US SS2022)
    hk_region = {"name": "🇭🇰 香港", "filter": "港|HK"}
    hk_surge = [m["tag"] for m in match_nodes_for_region(hk_region, proxies, client="surge")]
    assert hk_surge == ["🇭🇰HK-Trojan-Strict", "🇭🇰HK-Trojan-WS", "🇭🇰HK-Hy2-Plain"]

    sg_region = {"name": "🇸🇬 新加坡", "filter": "新|SG"}
    sg_surge = [m["tag"] for m in match_nodes_for_region(sg_region, proxies, client="surge")]
    assert sg_surge == ["🇸🇬SG-AnyTLS", "🇸🇬SG-AnyTLS-Insecure"]

    us_region = {"name": "🇺🇲 美国", "filter": "美|US"}
    us_surge = [m["tag"] for m in match_nodes_for_region(us_region, proxies, client="surge")]
    assert us_surge == ["🇺🇲US-VMess-WS", "🇺🇲US-SS2022", "🇺🇲US-SS2022-256"]


def test_apply_home_wg_parameterized_no_hardcoded_ips(synthetic_policy):
    compiled = compile_policy(synthetic_policy)
    renderer = Renderer(BACKEND_ROOT / "engine")
    home_wg_minimal = {
        "endpoint": "wg.example.test",
        "port": 51820,
        "public_key": "PUBKEY_000",
        "devices": {
            "laptop": {"ip": "10.88.0.2", "private_key": "PRIVKEY_000"},
        },
    }
    surge_conf = renderer.render(
        "surge",
        compiled.rules_json,
        [],
        overlay={},
        home_wg=home_wg_minimal,
        device="laptop",
    )
    assert "192.168." not in surge_conf
    assert "test-url=" not in surge_conf
    assert "dns-server =" not in surge_conf

    home_wg_custom = {
        "endpoint": "wg.example.test",
        "port": 51820,
        "public_key": "PUBKEY_000",
        "test_url": "http://10.88.0.1",
        "dns": "10.88.0.53",
        "devices": {
            "laptop": {"ip": "10.88.0.2", "private_key": "PRIVKEY_000"},
        },
    }
    surge_custom = renderer.render(
        "surge",
        compiled.rules_json,
        [],
        overlay={},
        home_wg=home_wg_custom,
        device="laptop",
    )
    assert "test-url=http://10.88.0.1" in surge_custom
    assert "dns-server = 10.88.0.53" in surge_custom


def test_detour_sanitization_and_builtin_stripping_across_all_three_targets(synthetic_policy):
    compiled = compile_policy(synthetic_policy)
    renderer = Renderer(BACKEND_ROOT / "engine")
    proxies = [
        {**parse_uri("trojan://p1@hk1.example.test:443#🇭🇰HK-Direct"), "detour": "DIRECT"},
        {**parse_uri("trojan://p2@hk2.example.test:443#🇭🇰HK-CNDirect"), "detour": "🎯 全球直连"},
        {**parse_uri("trojan://p3@hk3.example.test:443#🇭🇰HK-Reject"), "detour": "REJECT"},
        {**parse_uri("trojan://p4@hk4.example.test:443#🇭🇰HK-Bool"), "detour": True},
        {**parse_uri("trojan://p5@hk5.example.test:443#🇭🇰HK-Int"), "detour": 123},
        {**parse_uri("trojan://p6@hk6.example.test:443#🇭🇰HK-InjectComma"), "detour": "🇭🇰 香港, skip-cert-verify=true"},
        {**parse_uri("trojan://p7@hk7.example.test:443#🇭🇰HK-InjectNewline"), "detour": "a\nb"},
    ]

    sb_doc = json.loads(renderer.render("singbox", compiled.rules_json, proxies))
    sb_nodes = {o["tag"]: o for o in sb_doc["outbounds"] if o.get("type") == "trojan"}
    assert len(sb_nodes) == 7
    for ob in sb_nodes.values():
        assert "detour" not in ob

    clash_doc = yaml.safe_load(renderer.render("clash", compiled.rules_json, proxies))
    assert len(clash_doc["proxies"]) == 7
    for p in clash_doc["proxies"]:
        assert "dialer-proxy" not in p

    surge_conf = renderer.render("surge", compiled.rules_json, proxies)
    assert "underlying-proxy=" not in surge_conf
    # Ensure injected skip-cert-verify=true did not leak into HK-InjectComma line
    proxy_lines = surge_conf.split("[Proxy]\n", 1)[1].split("\n\n", 1)[0].splitlines()
    inject_line = next(l for l in proxy_lines if l.startswith("🇭🇰HK-InjectComma ="))
    assert "skip-cert-verify=false" in inject_line
    assert "skip-cert-verify=true" not in inject_line
    sg_status, sg_detail, _ = _validate_surge(surge_conf)
    assert sg_status == "ok", sg_detail


def test_detour_fail_closed_surge_filtered_upstream_and_empty_region(synthetic_policy):
    compiled = compile_policy(synthetic_policy)
    renderer = Renderer(BACKEND_ROOT / "engine")
    psk_16 = base64.b64encode(b"0123456789abcdef").decode("ascii")

    proxies = [
        # Only HK node is VLESS -> present on sing-box & Clash, absent on Surge (making 🇭🇰 香港 empty on Surge)
        parse_uri("vless://11111111-2222-3333-4444-555555555555@hk-vl.example.test:443?security=tls&sni=hk-vl.example.test#🇭🇰HK-VLESS"),
        # Normal JP node (present on all 3 clients)
        parse_uri("trojan://jp-pw@jp-tr.example.test:443?sni=jp-tr.example.test#🇯🇵JP-Trojan"),
        # Chained directly to VLESS node -> must be kept on sing-box/Clash, fail-closed dropped on Surge
        {**parse_uri(f"ss://2022-blake3-aes-128-gcm:{psk_16}@us-exit-node.example.test:8388#🇺🇲US-Via-VLESS"), "detour": "🇭🇰HK-VLESS"},
        # Chained to 🇭🇰 香港 region group -> empty on Surge -> must be kept on sing-box/Clash, fail-closed dropped on Surge
        {**parse_uri(f"ss://2022-blake3-aes-128-gcm:{psk_16}@us-exit-region.example.test:8388#🇺🇲US-Via-HKGroup"), "detour": "🇭🇰 香港"},
        # Chained to valid JP region -> kept on all 3 clients
        {**parse_uri(f"ss://2022-blake3-aes-128-gcm:{psk_16}@us-exit-jp.example.test:8388#🇺🇲US-Via-JPGroup"), "detour": "🇯🇵 日本"},
    ]

    sb_doc = json.loads(renderer.render("singbox", compiled.rules_json, proxies))
    sb_tags = {o["tag"] for o in sb_doc["outbounds"]}
    assert {"🇭🇰HK-VLESS", "🇺🇲US-Via-VLESS", "🇺🇲US-Via-HKGroup", "🇺🇲US-Via-JPGroup"} <= sb_tags

    clash_doc = yaml.safe_load(renderer.render("clash", compiled.rules_json, proxies))
    clash_names = {p["name"] for p in clash_doc["proxies"]}
    assert {"🇭🇰HK-VLESS", "🇺🇲US-Via-VLESS", "🇺🇲US-Via-HKGroup", "🇺🇲US-Via-JPGroup"} <= clash_names

    surge_conf = renderer.render("surge", compiled.rules_json, proxies)
    # Fail-closed: both nodes whose upstream became unavailable in Surge MUST be excluded, never degraded to direct
    assert "🇭🇰HK-VLESS" not in surge_conf
    assert "🇺🇲US-Via-VLESS" not in surge_conf
    assert "🇺🇲US-Via-HKGroup" not in surge_conf
    assert "🇺🇲US-Via-JPGroup = ss," in surge_conf
    assert "underlying-proxy=🇯🇵 日本" in surge_conf
    sg_status, sg_detail, _ = _validate_surge(surge_conf)
    assert sg_status == "ok", sg_detail


def test_detour_fail_closed_cycles_and_single_node_region_cycle(synthetic_policy):
    compiled = compile_policy(synthetic_policy)
    renderer = Renderer(BACKEND_ROOT / "engine")

    proxies = [
        # Healthy anchor node in JP
        parse_uri("trojan://ok@jp-ok.example.test:443#🇯🇵JP-OK"),
        # 1. Self-reference: A -> A
        {**parse_uri("trojan://p1@self.example.test:443#🇺🇸US-Self"), "detour": "🇺🇸US-Self"},
        # 2. Mutual 2-cycle: B -> C -> B
        {**parse_uri("trojan://p2@b.example.test:443#🇺🇸US-CycleB"), "detour": "🇺🇸US-CycleC"},
        {**parse_uri("trojan://p3@c.example.test:443#🇺🇸US-CycleC"), "detour": "🇺🇸US-CycleB"},
        # 3. Single-node region group cycle: HK-Solo -> 🇭🇰 香港 -> [HK-Solo]
        {**parse_uri("trojan://p4@hk-solo.example.test:443#🇭🇰HK-Solo"), "detour": "🇭🇰 香港"},
        # 4. Node pointing at a cycle
        {**parse_uri("trojan://p5@tail.example.test:443#🇺🇸US-Tail"), "detour": "🇺🇸US-CycleB"},
    ]

    dropped_tags = ("🇺🇸US-Self", "🇺🇸US-CycleB", "🇺🇸US-CycleC", "🇭🇰HK-Solo", "🇺🇸US-Tail")

    sb_doc = json.loads(renderer.render("singbox", compiled.rules_json, proxies))
    sb_tags = {o["tag"] for o in sb_doc["outbounds"]}
    assert "🇯🇵JP-OK" in sb_tags
    assert "🇭🇰 香港" not in sb_tags
    for tag in dropped_tags:
        assert tag not in sb_tags

    clash_doc = yaml.safe_load(renderer.render("clash", compiled.rules_json, proxies))
    clash_names = {p["name"] for p in clash_doc["proxies"]}
    clash_groups = {g["name"] for g in clash_doc["proxy-groups"]}
    assert "🇯🇵JP-OK" in clash_names
    assert "🇭🇰 香港" not in clash_groups
    for tag in dropped_tags:
        assert tag not in clash_names

    surge_conf = renderer.render("surge", compiled.rules_json, proxies)
    assert "🇯🇵JP-OK" in surge_conf
    for tag in dropped_tags:
        assert tag not in surge_conf
    sg_status, sg_detail, _ = _validate_surge(surge_conf)
    assert sg_status == "ok", sg_detail


def test_detour_device_home_wg_overlay_visibility(synthetic_policy):
    compiled = compile_policy(synthetic_policy)
    renderer = Renderer(BACKEND_ROOT / "engine")
    home_wg = {
        "endpoint": "wg.example.test",
        "port": 51820,
        "public_key": "PUBKEY_000",
        "devices": {
            "laptop": {"ip": "10.88.0.2", "private_key": "PRIVKEY_000"},
        },
    }
    proxies = [
        parse_uri("trojan://ok@jp-ok.example.test:443#🇯🇵JP-OK"),
        {**parse_uri("trojan://wg@us-wg.example.test:443#🇺🇲US-Via-WG"), "detour": "🏠 WG"},
    ]

    # Without device WG overlay: fail-closed drop on all 3 targets
    assert "🇺🇲US-Via-WG" not in renderer.render("singbox", compiled.rules_json, proxies)
    assert "🇺🇲US-Via-WG" not in renderer.render("clash", compiled.rules_json, proxies)
    assert "🇺🇲US-Via-WG" not in renderer.render("surge", compiled.rules_json, proxies)

    # With device="laptop" WG overlay: kept on Clash & Surge
    clash_dev = yaml.safe_load(renderer.render("clash", compiled.rules_json, proxies, home_wg=home_wg, device="laptop"))
    clash_by_name = {p["name"]: p for p in clash_dev["proxies"]}
    assert clash_by_name["🇺🇲US-Via-WG"]["dialer-proxy"] == "🏠 WG"

    surge_dev = renderer.render("surge", compiled.rules_json, proxies, home_wg=home_wg, device="laptop")
    assert "🇺🇲US-Via-WG = trojan," in surge_dev
    assert "underlying-proxy=🏠 WG" in surge_dev
    sg_status, sg_detail, _ = _validate_surge(surge_dev, expect_wg_ip="10.88.0.2")
    assert sg_status == "ok", sg_detail


def test_build_outbound_from_structured_preserves_detour_and_anytls_idle_params():
    existing_anytls = {
        "tag": "🇸🇬SG-AnyTLS",
        "type": "anytls",
        "server": "sg-any.example.test",
        "server_port": 443,
        "password": "orig-password",
        "tls": {"enabled": True, "server_name": "sg-any.example.test"},
        "idle_session_check_interval": "30s",
        "idle_session_timeout": "60s",
        "min_idle_session": 2,
        "detour": "🇭🇰 香港",
    }
    # Editing node without specifying detour or password preserves both + AnyTLS idle params
    updated = build_outbound_from_structured(
        {
            "tag": "🇸🇬SG-AnyTLS-Edited",
            "type": "anytls",
            "server": "sg-any-new.example.test",
            "server_port": 8443,
            "sni": "sg-any-new.example.test",
        },
        existing_outbound=existing_anytls,
    )
    assert updated["password"] == "orig-password"
    assert updated["detour"] == "🇭🇰 香港"
    assert updated["idle_session_check_interval"] == "30s"
    assert updated["idle_session_timeout"] == "60s"
    assert updated["min_idle_session"] == 2

    # Explicitly overriding detour (or clearing with DIRECT) respects req
    overridden = build_outbound_from_structured(
        {
            "tag": "🇸🇬SG-AnyTLS-Edited",
            "type": "anytls",
            "server": "sg-any-new.example.test",
            "server_port": 8443,
            "detour": "🇯🇵 日本",
        },
        existing_outbound=existing_anytls,
    )
    assert overridden["detour"] == "🇯🇵 日本"

    cleared = build_outbound_from_structured(
        {
            "tag": "🇸🇬SG-AnyTLS-Edited",
            "type": "anytls",
            "server": "sg-any-new.example.test",
            "server_port": 8443,
            "detour": "DIRECT",
        },
        existing_outbound=existing_anytls,
    )
    assert "detour" not in cleared

    # is_surge_compatible rejects missing server/port cleanly
    assert is_surge_compatible({"type": "anytls", "server": "", "server_port": 443}) is False
    assert is_surge_compatible({"type": "anytls", "server": "a.test", "server_port": 0}) is False
    assert is_surge_compatible({"type": " anytls ", "server": " a.test ", "server_port": 443}) is True


def test_validate_surge_rejects_undefined_and_cyclic_underlying_proxy():
    base_tail = """
[Proxy Group]
🇭🇰 香港 = select, 🇭🇰HK-A
🚀 默认代理 = select, 🇭🇰 香港, DIRECT

[Rule]
FINAL,🚀 默认代理
"""
    # 1. Undefined underlying-proxy target
    undef_conf = (
        "[General]\nloglevel = notify\n\n[Proxy]\n"
        "🇭🇰HK-A = trojan, hk.example.test, 443, password=p, underlying-proxy=MissingTarget\n"
        + base_tail
    )
    st, msg, _ = _validate_surge(undef_conf)
    assert st == "error"
    assert "未定义" in msg

    # 2. Self-reference
    self_conf = (
        "[General]\nloglevel = notify\n\n[Proxy]\n"
        "🇭🇰HK-A = trojan, hk.example.test, 443, password=p, underlying-proxy=🇭🇰HK-A\n"
        + base_tail
    )
    st, msg, _ = _validate_surge(self_conf)
    assert st == "error"
    assert "自引用" in msg

    # 3. Direct 2-node cycle
    cycle_conf = (
        "[General]\nloglevel = notify\n\n[Proxy]\n"
        "🇭🇰HK-A = trojan, hk1.example.test, 443, password=p, underlying-proxy=🇭🇰HK-B\n"
        "🇭🇰HK-B = trojan, hk2.example.test, 443, password=p, underlying-proxy=🇭🇰HK-A\n"
        + base_tail
    )
    st, msg, _ = _validate_surge(cycle_conf)
    assert st == "error"
    assert "循环引用" in msg

    # 4. Single-node group-mediated cycle (HK-A -> 🇭🇰 香港 -> [HK-A])
    group_cycle_conf = (
        "[General]\nloglevel = notify\n\n[Proxy]\n"
        "🇭🇰HK-A = trojan, hk.example.test, 443, password=p, underlying-proxy=🇭🇰 香港\n"
        + base_tail
    )
    st, msg, _ = _validate_surge(group_cycle_conf)
    assert st == "error"
    assert "循环引用" in msg

    # 5. Built-in DIRECT as underlying-proxy
    direct_conf = (
        "[General]\nloglevel = notify\n\n[Proxy]\n"
        "🇭🇰HK-A = trojan, hk.example.test, 443, password=p, underlying-proxy=DIRECT\n"
        + base_tail
    )
    st, msg, _ = _validate_surge(direct_conf)
    assert st == "error"
    assert "内置策略" in msg


def test_is_surge_compatible_port_validation_matches_js(synthetic_policy):
    """Python is_surge_compatible and JS isSurgeCompatible must agree on float/bool/string ports."""
    compiled = compile_policy(synthetic_policy)
    renderer = Renderer(BACKEND_ROOT / "engine")

    cases = [
        ("🇯🇵JP-Port-Int", 443, True),
        ("🇯🇵JP-Port-IntFloat", 443.0, True),
        ("🇯🇵JP-Port-StrInt", " 443 ", True),
        ("🇯🇵JP-Port-NonIntFloat", 443.5, False),
        ("🇯🇵JP-Port-StrFloat", "443.5", False),
        ("🇯🇵JP-Port-StrFloatZero", "443.0", False),
        ("🇯🇵JP-Port-BoolTrue", True, False),
        ("🇯🇵JP-Port-BoolFalse", False, False),
        ("🇯🇵JP-Port-Zero", 0, False),
        ("🇯🇵JP-Port-TooHigh", 65536, False),
        ("🇯🇵JP-Port-EmptyStr", "", False),
    ]

    proxies = []
    for tag, port, expected in cases:
        ob = {
            "tag": tag,
            "type": "trojan",
            "server": "jp.example.test",
            "server_port": port,
            "password": "pw",
            "tls": {"enabled": True, "server_name": "jp.example.test"},
        }
        assert is_surge_compatible(ob) is expected, f"{tag} ({port!r}) expected {expected}"
        proxies.append(ob)

    # Non-finite floats are also rejected by Python before JSON serialization
    for bad_float in (float("nan"), float("inf"), float("-inf")):
        assert is_surge_compatible({
            "tag": "🇯🇵JP-NonFinite",
            "type": "trojan",
            "server": "jp.example.test",
            "server_port": bad_float,
            "password": "pw",
        }) is False

    # Region matching in Python and Surge rendering in JS must agree 1:1
    jp_region = {"name": "🇯🇵 日本", "filter": "日|JP"}
    expected_tags = [tag for tag, _, expected in cases if expected]
    matched_tags = [m["tag"] for m in match_nodes_for_region(jp_region, proxies, client="surge")]
    assert matched_tags == expected_tags

    surge_conf = renderer.render("surge", compiled.rules_json, proxies)
    proxy_section = surge_conf.split("[Proxy]\n", 1)[1].split("\n\n", 1)[0]
    for tag, _, expected in cases:
        if expected:
            assert f"{tag} = trojan, jp.example.test, 443," in proxy_section
        else:
            assert tag not in surge_conf
    sg_status, sg_detail, _ = _validate_surge(surge_conf)
    assert sg_status == "ok", sg_detail


def test_service_groups_prune_detour_dropped_nodes_and_empty_groups_across_all_targets(synthetic_policy):
    """Service groups referencing detour-dropped nodes or empty groups must be pruned on sing-box, Clash, and Surge."""
    compiled = compile_policy(synthetic_policy)
    renderer = Renderer(BACKEND_ROOT / "engine")

    rules_json = json.loads(json.dumps(compiled.rules_json))
    # Append custom service groups referencing:
    # 1. Mixed valid + detour-invalid node
    # 2. Exclusively detour-invalid/cyclic nodes (must be dropped)
    # 3. Cascading service group pointing only to the dropped group (must also be dropped)
    # 4. Mixed cascading service group pointing to dropped group + valid node
    rules_json["groups"].extend([
        {
            "id": "🧩 混合服务组",
            "type": "selector",
            "children": ["🇺🇸US-BadDetour", "🇺🇸US-CycleA", "🇯🇵JP-OK"],
        },
        {
            "id": "💀 全失效服务组",
            "type": "selector",
            "children": ["🇺🇸US-BadDetour", "🇺🇸US-CycleA"],
        },
        {
            "id": "💀 级联空服务组",
            "type": "selector",
            "children": ["💀 全失效服务组"],
        },
        {
            "id": "🧩 级联混合组",
            "type": "selector",
            "children": ["💀 级联空服务组", "🧩 混合服务组"],
        },
    ])
    # Route rules targeting the dropped group and the surviving mixed group
    rules_json["rules"].insert(0, {
        "type": "inline",
        "tag": "rule-to-dropped-group",
        "domain_suffix": ["dropped-svc.example.test"],
        "outbound": "💀 级联空服务组",
    })
    rules_json["rules"].insert(1, {
        "type": "inline",
        "tag": "rule-to-mixed-group",
        "domain_suffix": ["mixed-svc.example.test"],
        "outbound": "🧩 混合服务组",
    })

    proxies = [
        parse_uri("trojan://ok@jp-ok.example.test:443#🇯🇵JP-OK"),
        # Invalid detour target -> dropped
        {**parse_uri("trojan://bad@us-bad.example.test:443#🇺🇸US-BadDetour"), "detour": "MissingUpstream"},
        # Mutual cycle -> both dropped
        {**parse_uri("trojan://ca@us-ca.example.test:443#🇺🇸US-CycleA"), "detour": "🇺🇸US-CycleB"},
        {**parse_uri("trojan://cb@us-cb.example.test:443#🇺🇸US-CycleB"), "detour": "🇺🇸US-CycleA"},
        # Depends on a service group whose members are all invalid -> must also converge & drop
        {**parse_uri("trojan://dep@sg-dep.example.test:443#🇸🇬SG-Via-DeadGroup"), "detour": "💀 级联空服务组"},
    ]
    dropped_nodes = {"🇺🇸US-BadDetour", "🇺🇸US-CycleA", "🇺🇸US-CycleB", "🇸🇬SG-Via-DeadGroup"}
    dropped_groups = {"💀 全失效服务组", "💀 级联空服务组"}

    # --- 1. sing-box ---
    sb_doc = json.loads(renderer.render("singbox", rules_json, proxies))
    sb_by_tag = {o["tag"]: o for o in sb_doc["outbounds"] if isinstance(o, dict) and o.get("tag")}
    assert "🇯🇵JP-OK" in sb_by_tag
    assert not (dropped_nodes & sb_by_tag.keys())
    assert not (dropped_groups & sb_by_tag.keys())
    assert sb_by_tag["🧩 混合服务组"]["outbounds"] == ["🇯🇵JP-OK"]
    assert sb_by_tag["🧩 级联混合组"]["outbounds"] == ["🧩 混合服务组"]
    # Every outbound reference inside selector/urltest groups must exist in outbounds
    for ob in sb_doc["outbounds"]:
        for child in ob.get("outbounds") or []:
            assert child in sb_by_tag, f"sing-box outbound {ob['tag']} references missing {child}"
    # Every route rule outbound and route.final must exist in outbounds
    for r in sb_doc["route"]["rules"]:
        if "outbound" in r:
            assert r["outbound"] in sb_by_tag, f"sing-box rule references missing {r['outbound']}"
    assert sb_doc["route"]["final"] in sb_by_tag
    assert any(r.get("rule_set") == "rule-to-mixed-group" and r.get("outbound") == "🧩 混合服务组" for r in sb_doc["route"]["rules"])
    assert not any(r.get("outbound") in dropped_groups for r in sb_doc["route"]["rules"])

    # --- 2. Clash ---
    clash_doc = yaml.safe_load(renderer.render("clash", rules_json, proxies))
    clash_proxy_names = {p["name"] for p in clash_doc["proxies"]}
    clash_group_by_name = {g["name"]: g for g in clash_doc["proxy-groups"]}
    clash_valid = clash_proxy_names | set(clash_group_by_name.keys()) | {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
    assert "🇯🇵JP-OK" in clash_proxy_names
    assert not (dropped_nodes & clash_proxy_names)
    assert not (dropped_groups & clash_group_by_name.keys())
    assert clash_group_by_name["🧩 混合服务组"]["proxies"] == ["🇯🇵JP-OK"]
    assert clash_group_by_name["🧩 级联混合组"]["proxies"] == ["🧩 混合服务组"]
    for g in clash_doc["proxy-groups"]:
        for member in g.get("proxies") or []:
            assert member in clash_valid, f"Clash group {g['name']} references missing {member}"
    for rule_line in clash_doc["rules"]:
        parts = rule_line.split(",")
        target = parts[1] if parts[0] == "MATCH" else parts[2]
        assert target in clash_valid, f"Clash rule '{rule_line}' references missing target '{target}'"
    assert "DOMAIN-SUFFIX,mixed-svc.example.test,🧩 混合服务组" in clash_doc["rules"]
    assert not any("dropped-svc.example.test" in r for r in clash_doc["rules"])

    # --- 3. Surge ---
    surge_conf = renderer.render("surge", rules_json, proxies)
    for tag in dropped_nodes:
        assert tag not in surge_conf
    proxy_group_section = surge_conf.split("[Proxy Group]\n", 1)[1].split("\n\n", 1)[0]
    assert "🧩 混合服务组 = select, 🇯🇵JP-OK" in proxy_group_section
    assert "🧩 级联混合组 = select, 🧩 混合服务组" in proxy_group_section
    for dead_grp in dropped_groups:
        assert dead_grp not in proxy_group_section
    assert "DOMAIN-SUFFIX,mixed-svc.example.test,🧩 混合服务组" in surge_conf
    sg_status, sg_detail, _ = _validate_surge(surge_conf)
    assert sg_status == "ok", sg_detail

    # --- 4. All-dropped default/final service groups fallback safely ---
    minimal_rules = {
        "settings": {},
        "dns": {
            "servers": {
                "local": {"type": "udp", "server": "223.5.5.5"},
                "foreign": {"type": "https", "server": "8.8.8.8", "detour": "🚀 默认代理"},
            },
            "rules": [],
            "final": "local",
        },
        "regions": [],
        "groups": [
            {"id": "🚀 默认代理", "type": "selector", "children": ["🇺🇸US-BadDetour"]},
            {"id": "🐠 漏网之鱼", "type": "selector", "children": ["🚀 默认代理"]},
        ],
        "rules": [],
        "final": "🐠 漏网之鱼",
    }
    sb_min = json.loads(renderer.render("singbox", minimal_rules, proxies))
    sb_min_tags = {o["tag"] for o in sb_min["outbounds"]}
    assert "🚀 默认代理" not in sb_min_tags
    assert "🐠 漏网之鱼" not in sb_min_tags
    assert sb_min["route"]["final"] == "🎯 全球直连"
    delay_ob = next(o for o in sb_min["outbounds"] if o["tag"] == "🍃 延迟辅助")
    assert delay_ob["outbounds"] == ["🎯 全球直连"]
    foreign_dns = next(s for s in sb_min["dns"]["servers"] if s["tag"] == "foreign")
    assert "detour" not in foreign_dns

    clash_min = yaml.safe_load(renderer.render("clash", minimal_rules, proxies))
    clash_min_groups = {g["name"]: g for g in clash_min["proxy-groups"]}
    assert "🚀 默认代理" not in clash_min_groups
    assert "🐠 漏网之鱼" not in clash_min_groups
    assert clash_min_groups["🍃 延迟辅助"]["proxies"] == ["DIRECT"]
    assert clash_min["rules"][-1] == "MATCH,DIRECT"

    surge_min = renderer.render("surge", minimal_rules, proxies)
    assert "🍃 延迟辅助 = url-test, DIRECT," in surge_min
    assert "FINAL,DIRECT" in surge_min
    sg_min_status, sg_min_detail, _ = _validate_surge(surge_min)
    assert sg_min_status == "ok", sg_min_detail


def test_is_surge_compatible_rejects_oversized_port_string_without_raising():
    """Oversized quoted digit port strings must return False without hitting Python's int-str digit limit."""
    base = {
        "tag": "🇯🇵JP-OversizedPort",
        "type": "trojan",
        "server": "jp.example.test",
        "password": "pw",
        "tls": {"enabled": True, "server_name": "jp.example.test"},
    }
    assert is_surge_compatible({**base, "server_port": "9" * 5000}) is False
    assert is_surge_compatible({**base, "server_port": "0" * 5000}) is False
    assert is_surge_compatible({**base, "server_port": "100000"}) is False
    assert is_surge_compatible({**base, "server_port": "65536"}) is False
    assert is_surge_compatible({**base, "server_port": "0" * 5000 + "443"}) is True
    assert client_compat({**base, "server_port": "9" * 5000})["surge"] is False


def test_surge_extra_groups_render_pruned_members_preserve_options_and_keep_subnet(synthetic_policy):
    """Non-subnet Surge extra_groups must emit pruned children while preserving options; subnet stays raw."""
    compiled = compile_policy(synthetic_policy)
    renderer = Renderer(BACKEND_ROOT / "engine")

    proxies = [
        parse_uri("trojan://ok@jp-ok.example.test:443#🇯🇵JP-OK"),
        {**parse_uri("trojan://bad@us-bad.example.test:443#🇺🇸US-BadDetour"), "detour": "MissingUpstream"},
    ]

    subnet_line = "🏠Home-Clients = subnet, default = 🚀 默认代理, SSID:HomeWiFi = DIRECT, ROUTER:192.168.1.1 = DIRECT"
    overlay = {
        "surge": {
            "extra_groups": [
                # Non-subnet group with self-ref, dropped node, dead cyclic group, valid node, and key=value options
                (
                    "🧩 ExtraMix = url-test, 🧩 ExtraMix, 🇺🇸US-BadDetour, 🔄 ExtraCycleA, 🇯🇵JP-OK, "
                    "url = http://www.gstatic.com/generate_204, interval = 600, hidden=1, no-alert=1"
                ),
                # Pure 2-group cycle -> both must be pruned away
                "🔄 ExtraCycleA = select, 🔄 ExtraCycleB, hidden=1",
                "🔄 ExtraCycleB = select, 🔄 ExtraCycleA, hidden=1",
                # Non-subnet group with only invalid members and no dynamic selector -> dropped completely
                "💀 DeadExtra = fallback, 🇺🇸US-BadDetour, 💀 DeadExtra, url=http://www.gstatic.com/generate_204, interval=60",
                # Non-subnet group with dynamic selector and quoted comma option -> invalid members pruned, options kept
                '🌐 DynamicRegex = url-test, 🇺🇸US-BadDetour, 🌐 DynamicRegex, policy-regex-filter="HK,JP", include-all-proxies=1, interval=300',
                # Subnet group -> preserved verbatim
                subnet_line,
            ],
        },
    }

    surge_conf = renderer.render("surge", compiled.rules_json, proxies, overlay=overlay)
    proxy_group_section = surge_conf.split("[Proxy Group]\n", 1)[1].split("\n\n", 1)[0]
    group_lines = proxy_group_section.splitlines()

    assert (
        "🧩 ExtraMix = url-test, 🇯🇵JP-OK, url = http://www.gstatic.com/generate_204, interval = 600, hidden=1, no-alert=1"
        in group_lines
    )
    assert (
        '🌐 DynamicRegex = url-test, policy-regex-filter="HK,JP", include-all-proxies=1, interval=300, '
        'url = http://cp.cloudflare.com/generate_204'
        in group_lines
    )
    assert subnet_line in group_lines

    assert "🔄 ExtraCycleA" not in proxy_group_section
    assert "🔄 ExtraCycleB" not in proxy_group_section
    assert "💀 DeadExtra" not in proxy_group_section
    assert "🇺🇸US-BadDetour" not in surge_conf

    sg_status, sg_detail, _ = _validate_surge(surge_conf)
    assert sg_status == "ok", sg_detail
