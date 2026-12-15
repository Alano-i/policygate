"""Synthetic test fixtures for Policy Panel backend tests (zero real secrets)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

# Synthetic policy matching the exact structure of policy.yaml (zero secrets)
SYNTHETIC_POLICY_YAML = """version: 1

settings:
  gh_proxy: https://gh-proxy.com/

regions:
  probe_interval: 60s
  list:
    - { name: 🇺🇲 美国, filter: '美|US|States', prefer: Premium }
    - { name: 🇯🇵 日本, filter: '日|JP|Japan', prefer: Premium }
    - { name: 🇭🇰 香港, filter: '港|HK|Hong', prefer: Premium }
    - { name: 🇸🇬 狮城, filter: '新|狮|SG|Singapore', prefer: Premium }
    - { name: 🇬🇧 英国, filter: '英|UK|Kingdom', prefer: Premium }
  auto_interval: 10m
  auto_tolerance: 100

scenes:
  - name: 🚀 默认代理
    note: 日常、交互类；也是其他场景的回退
    options: [🇺🇲 美国, 🇯🇵 日本, 🇭🇰 香港, 🇬🇧 英国, 🐸 手动选择, ♻️ 自动选择]
  - name: 📺 流媒体
    note: 视频类大流量
    options: [🇺🇲 美国, 🇭🇰 香港, 🇯🇵 日本, 🚀 默认代理, 🐸 手动选择]
  - name: 🧠 AI
    note: 出口地区要稳定，不放自动选择
    options: [🇺🇲 美国, 🇯🇵 日本, 🐸 手动选择]
  - name: ⬇️ 下载
    note: 游戏平台下载、Steam 国内镜像、微软更新/OneDrive
    options: [DIRECT, 🚀 默认代理, 🐸 手动选择]
  - name: 🍏 Apple
    options: [DIRECT, 🚀 默认代理]
  - name: 🐠 漏网之鱼
    note: 没命中任何规则的流量
    options: [🚀 默认代理, DIRECT]

routes:
  - { tag: user-reject-media-hls, domain: [media-hls.example-cdn.test], to: REJECT }
  - { tag: user-direct, domain_suffix: [speedtest.im], to: DIRECT }
  - geosite: binance
    to: 🇯🇵 日本
    why: Binance 屏蔽美区 IP
    surge: { list: Binance }
  - geosite: okx
    to: 🇯🇵 日本
    why: 交易所地区限制
    surge: { list: OKX }
  - tag: user-jp
    domain_suffix: [dmm.co.jp, amazon.co.jp, mgstage.com]
    to: 🇯🇵 日本
    why: 日区内容
  - geosite: paypal
    to: 🇺🇲 美国
    why: 与 PayPal 账号地区一致
  - tag: user-us
    domain_suffix: [javdb.com, huggingface.co, hf.co, cloudflarestorage.com, redpocket.com]
    to: 🇺🇲 美国
    why: 美区服务
  - tag: user-uk
    domain_suffix: [epdg.epc.mnc010.mcc234.pub.3gppnetwork.org]
    to: 🇬🇧 英国
    why: 英国 SIM Wi-Fi 通话
  - geosite: category-game-platforms-download
    to: ⬇️ 下载
    surge:
      domain_suffix: [steamcontent.com, steamserver.net, steampipe.akamaized.net, steamchina.com]
  - { geosite: steam@cn, to: ⬇️ 下载 }
  - { geosite: category-ai-!cn, to: 🧠 AI }
  - { geosite: google-gemini, to: 🧠 AI, surge: { list: Gemini } }
  - { geosite: youtube, to: 📺 流媒体 }
  - { geosite: netflix, to: 📺 流媒体 }
  - { geosite: tiktok, to: 📺 流媒体 }
  - { geosite: google, to: 🚀 默认代理 }
  - { geosite: github, to: 🇯🇵 日本, why: 指定走日本 }
  - { geosite: telegram, to: 🚀 默认代理 }
  - { geosite: steam, to: 🚀 默认代理 }
  - { geosite: onedrive, to: ⬇️ 下载 }
  - { geosite: microsoft, to: ⬇️ 下载 }
  - { geosite: apple, to: 🍏 Apple }
  - { geosite: geolocation-!cn, to: 🚀 默认代理 }
  - { geosite: cn, to: DIRECT }
  - { geoip: google, to: 🚀 默认代理 }
  - { geoip-lite: apple, to: 🍏 Apple }
  - { geoip: telegram, to: 🚀 默认代理 }
  - { geoip: netflix, to: 📺 流媒体 }
  - tag: geoip-cn
    custom:
      behavior: ipcidr
      format: mrs
      urls:
        singbox: https://github.com/qljsyph/ruleset-icon/raw/refs/heads/main/sing-box/geoip/China-ASN-combined-ip.srs
        clash: https://github.com/qljsyph/ruleset-icon/raw/refs/heads/main/mihomo/ipcidr/China-ASN-combined.mrs
        surge: https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/ChinaASN/ChinaASN.list
    to: DIRECT

final: 🐠 漏网之鱼

dns:
  servers:
    local: { type: udp, server: 223.5.5.5 }
    public: { type: https, server: dns.alidns.com, domain_resolver: local }
    foreign: { type: https, server: 8.8.8.8, detour: 🚀 默认代理 }
  rules:
    - { clash_mode: direct, server: local }
    - { clash_mode: global, server: foreign }
    - { rule_set: [geosite-cn, geosite-steam@cn, geosite-apple], server: local }
  final: foreign
  strategy: ipv4_only
  independent_cache: false
  cache_capacity: 10240

devices:
  phone: { name: Synthetic Phone, clients: [FlClash], wg_conf: Home-Synthetic-Phone }
  iphone:   { name: Synthetic iPhone, clients: [Surge], wg_conf: Home-Synthetic-iPhone }
  mbp:      { name: Synthetic MacBook, clients: [Surge, Clash Verge], wg_conf: Home-Synthetic-MBP }
  laptop: { name: Synthetic Laptop, clients: [Clash Verge], wg_conf: Home-Synthetic-Laptop }
"""

SYNTHETIC_NODES: list[dict[str, Any]] = [
    {
        "id": "node-us-rn",
        "enabled": True,
        "note": "bulk traffic",
        "outbound": {
            "tag": "🇺🇸US-RackNerd",
            "type": "trojan",
            "server": "us-bulk.example.test",
            "server_port": 443,
            "password": "synthetic-trojan-pass-us-rn",
            "tls": {"enabled": True, "server_name": "us-bulk.example.test"},
        },
    },
    {
        "id": "node-us-cn2",
        "enabled": True,
        "note": "primary CN2",
        "outbound": {
            "tag": "🇺🇸US-Premium-1",
            "type": "trojan",
            "server": "us-cn2.example.test",
            "server_port": 443,
            "password": "synthetic-trojan-pass-us-cn2",
            "tls": {"enabled": True, "server_name": "us-cn2.example.test", "alpn": ["h2", "http/1.1"]},
        },
    },
    {
        "id": "node-jp-cn2",
        "enabled": True,
        "note": "JP CN2",
        "outbound": {
            "tag": "🇯🇵JP-Premium-1",
            "type": "trojan",
            "server": "jp-cn2.example.test",
            "server_port": 443,
            "password": "synthetic-trojan-pass-jp-cn2",
            "tls": {"enabled": True, "server_name": "jp-cn2.example.test"},
        },
    },
    {
        "id": "node-jp-vless",
        "enabled": True,
        "note": "JP VLESS Reality",
        "outbound": {
            "tag": "🇯🇵JP-Node-2",
            "type": "vless",
            "server": "198.51.100.11",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": True,
                "server_name": "www.microsoft.com",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {"enabled": True, "public_key": "SYNTHETIC_REALITY_PBK_JP_1234567890", "short_id": "a1b2c3d4"},
            },
        },
    },
    {
        "id": "node-hk-vless",
        "enabled": True,
        "note": "HK VLESS Reality",
        "outbound": {
            "tag": "🇭🇰HK-Node-1",
            "type": "vless",
            "server": "198.51.100.22",
            "server_port": 443,
            "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": True,
                "server_name": "www.apple.com",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {"enabled": True, "public_key": "SYNTHETIC_REALITY_PBK_HK_1234567890", "short_id": "deadbeef"},
            },
        },
    },
    {
        "id": "node-uk-vless",
        "enabled": True,
        "note": "UK VLESS Reality",
        "outbound": {
            "tag": "🇬🇧UK-Node-1",
            "type": "vless",
            "server": "198.51.100.33",
            "server_port": 443,
            "uuid": "99999999-8888-7777-6666-555555555555",
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": True,
                "server_name": "www.cloudflare.com",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {"enabled": True, "public_key": "SYNTHETIC_REALITY_PBK_UK_1234567890", "short_id": "01020304"},
            },
        },
    },
]

SYNTHETIC_SINGBOX_OVERLAY: dict[str, Any] = {
    "log": {"level": "info", "timestamp": True},
    "inbounds": [
        {"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
    ],
    "experimental": {
        "clash_api": {"external_controller": "127.0.0.1:9095"},
    },
}

SYNTHETIC_CLIENT_OVERLAY: dict[str, Any] = {
    "groups": [
        {"id": "🏠 Home", "type": "fallback", "children": ["🏠 WG", "DIRECT"], "interval": "60s"},
    ],
    "rules_prepend": [
        {"type": "ip-cidr", "cidr": "192.168.1.0/24", "outbound": "🏠 Home", "no_resolve": True},
    ],
    "nodes": {"clash": [], "surge": []},
    "surge": {
        "general_extra": {
            "loglevel": "notify",
            "skip-proxy": "127.0.0.1, localhost",
            "ipv6": "false",
        },
        "extra_groups": [
            "🏠Home-Clients = subnet, default = 🏠 Home, SSID:SyntheticHomeWiFi = DIRECT",
        ],
    },
}

SYNTHETIC_HOME_WG: dict[str, Any] = {
    "endpoint": "wg-home.example.test",
    "port": 51820,
    "public_key": "SYNTHETIC_SERVER_WG_PUBKEY_BASE64_000000000=",
    "devices": {
        "mbp": {
            "ip": "10.99.0.2",
            "private_key": "SYNTHETIC_MBP_WG_PRIVKEY_BASE64_0000000000=",
            "dns": "192.168.1.3",
        },
        "iphone": {
            "ip": "10.99.0.3",
            "private_key": "SYNTHETIC_IPHONE_WG_PRIVKEY_BASE64_0000000=",
            "dns": "192.168.1.3",
        },
        "phone": {
            "ip": "10.99.0.4",
            "private_key": "SYNTHETIC_MATE_WG_PRIVKEY_BASE64_000000000=",
            "dns": "192.168.1.3",
        },
        "laptop": {
            "ip": "10.99.0.5",
            "private_key": "SYNTHETIC_TP_WG_PRIVKEY_BASE64_00000000000=",
            "dns": "192.168.1.3",
        },
    },
}


@pytest.fixture
def synthetic_policy() -> dict[str, Any]:
    return yaml.safe_load(SYNTHETIC_POLICY_YAML)


@pytest.fixture
def test_env(tmp_path: Path):
    data_dir = tmp_path / "data"
    secrets_dir = tmp_path / "secrets"
    data_dir.mkdir()
    secrets_dir.mkdir()

    (data_dir / "policy.yaml").write_text(SYNTHETIC_POLICY_YAML, encoding="utf-8")
    (secrets_dir / "nodes.json").write_text(json.dumps({"nodes": SYNTHETIC_NODES}, ensure_ascii=False, indent=2), encoding="utf-8")
    (secrets_dir / "singbox-momo-overlay.json").write_text(json.dumps(SYNTHETIC_SINGBOX_OVERLAY), encoding="utf-8")
    (secrets_dir / "client-overlay.json").write_text(json.dumps(SYNTHETIC_CLIENT_OVERLAY), encoding="utf-8")
    (secrets_dir / "home-wg.json").write_text(json.dumps(SYNTHETIC_HOME_WG), encoding="utf-8")
    (secrets_dir / "tokens.json").write_text(
        json.dumps(
            {
                "tokens": [
                    {"id": "test", "name": "Test Token", "token": "test-sub-token-xyz123", "enabled": True},
                ],
                "legacy_prefix": "legacy-secret-path-999",
            }
        ),
        encoding="utf-8",
    )

    settings = Settings(
        data_dir=data_dir,
        secrets_dir=secrets_dir,
        frontend_dist_dir=tmp_path / "nonexistent_dist",
        router_ssh="",
        mihomo_bin="mihomo",
        singbox_bin="sing-box",
        legacy_sub_prefix="",
        admin_auth_token="",
        sub_base_url="http://testserver",
        auto_warmup_rulesets=False,
        ruleset_auto_refresh=False,
        vps_auto_refresh=False,
        sub_auto_refresh=False,
        traffic_collector_enabled=False,
        momo_api_url="http://192.168.1.2:9095",
    )
    app = create_app(settings)
    client = TestClient(app)
    return {"app": app, "client": client, "settings": settings, "data_dir": data_dir, "secrets_dir": secrets_dir}
