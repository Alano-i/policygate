"""Policy compiler, rule conflict analyzer, domain route simulator, and Quick Add helper."""
from __future__ import annotations

import copy
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from .device_id import validate_device_id
from .node_parser import client_compat
from .runtime_settings import DelayTestUrlError, validate_delay_test_url

SPECIAL = {"🐸 手动选择", "♻️ 自动选择"}
DIRECT = "🎯 全球直连"
REJECT = "REJECT"
META = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat"
B7 = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge"

_DURATION_FULL_RE = re.compile(r"^(?:\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h|d))+$")
_DURATION_PART_RE = re.compile(r"(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h|d)")
_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")

# Must match gateway/pkg/render surgeSources
SURGE_CATEGORY_MAP: dict[str, str | None] = {
    "youtube": "YouTube",
    "google": "Google",
    "google-gemini": None,
    "github": "GitHub",
    "onedrive": "OneDrive",
    "microsoft": "Microsoft",
    "apple": "Apple",
    "telegram": "Telegram",
    "tiktok": "TikTok",
    "netflix": "Netflix",
    "paypal": "PayPal",
    "steam": "Steam",
    "steam@cn": "SteamCN",
    "cn": "China",
    "geolocation-!cn": "Proxy",
    "category-ai-!cn": None,
}

SURGE_AI_CATEGORIES = ["OpenAI", "Claude", "Gemini", "Copilot"]

# Known precedence pairs: (more_specific, broader) -> explanation
KNOWN_PRECEDENCE_PAIRS: list[tuple[str, str, str]] = [
    ("google-gemini", "google", "google-gemini 必须排在 google 之前，否则 Gemini 流量会被 google 提前截走"),
    ("category-ai-!cn", "google", "category-ai-!cn 建议排在 google 之前，避免 AI 服务被 google 提前截走"),
    ("youtube", "google", "youtube 必须排在 google 之前，否则 YouTube 流量会被 google 提前截走"),
    ("github", "microsoft", "github 必须排在 microsoft 之前，否则 GitHub 流量可能被 microsoft 提前截走"),
    ("onedrive", "microsoft", "onedrive 建议排在 microsoft 之前"),
    ("category-game-platforms-download", "steam", "游戏平台下载规则必须排在 steam 之前，否则下载流量会被 steam 商店规则截走"),
    ("steam@cn", "steam", "steam@cn 必须排在 steam 之前，否则国内下载镜像会被 steam 规则截走"),
]

CATCH_ALL_GEOSITES = {"geolocation-!cn", "cn"}

# Built-in domain heuristics for popular geosite categories (for instant offline route simulation)
GEOSITE_DOMAIN_HINTS: dict[str, tuple[str, ...]] = {
    "binance": ("binance.com", "binance.me", "bnbstatic.com", "binance.us"),
    "okx": ("okx.com", "okex.com"),
    "paypal": ("paypal.com", "paypalobjects.com", "paypal.me"),
    "category-game-platforms-download": (
        "steamcontent.com", "steamserver.net", "steampipe.akamaized.net",
        "epicgames-download1.akamaized.net", "blzddist1-a.akamaihd.net", "xboxlive.com",
    ),
    "steam@cn": ("steamchina.com", "dl.steam.clngaa.com", "xz.pphimalayanrt.com", "steamcontent.com"),
    "category-ai-!cn": (
        "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
        "claude.ai", "anthropic.com", "perplexity.ai", "poe.com", "grok.com", "x.ai",
        "cursor.sh", "cursor.com", "copilot.microsoft.com",
    ),
    "google-gemini": (
        "gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com",
        "makersuite.google.com", "deepmind.google", "bard.google.com",
    ),
    "youtube": ("youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "yt.be"),
    "netflix": ("netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "fast.com"),
    "tiktok": ("tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly"),
    "google": (
        "google.com", "google.co.jp", "googleapis.com", "gstatic.com", "gmail.com",
        "googleusercontent.com", "g.co", "android.com", "chrome.com", "chromium.org",
    ),
    "github": ("github.com", "githubusercontent.com", "github.io", "githubassets.com", "ghcr.io"),
    "telegram": ("telegram.org", "t.me", "telegra.ph", "tdesktop.com", "telesco.pe"),
    "steam": ("steampowered.com", "steamcommunity.com", "steamstatic.com", "s.team"),
    "onedrive": ("onedrive.live.com", "1drv.ms", "1drv.com", "sharepoint.com"),
    "microsoft": (
        "microsoft.com", "windowsupdate.com", "windows.com", "live.com",
        "office.com", "office365.com", "msn.com", "bing.com", "azure.com", "visualstudio.com",
    ),
    "apple": ("apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "aaplimg.com", "me.com"),
    "cn": (
        "cn", "baidu.com", "qq.com", "weixin.qq.com", "wechat.com", "taobao.com",
        "tmall.com", "jd.com", "bilibili.com", "zhihu.com", "163.com", "126.com",
        "aliyun.com", "aliyuncs.com", "douyin.com", "xiaohongshu.com", "weibo.com",
        "mi.com", "miui.com", "huawei.com", "meituan.com", "pinduoduo.com",
    ),
}


@dataclass
class CompileResult:
    rules_json: dict[str, Any]
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checks: list[tuple[str, str]] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


def norm_target(t: str) -> str:
    return {"DIRECT": DIRECT, "REJECT": REJECT}.get(t, t)


def norm_client_route_target(t: Any) -> str:
    raw = str(t or "").strip()
    low = raw.lower()
    if low == "direct":
        return DIRECT
    if low == "reject":
        return REJECT
    return norm_target(raw)


def validate_positive_duration(raw: Any, field_label: str) -> tuple[str | None, str | None]:
    """Validate a positive Go/sing-box duration string such as `3s`, `5s`, `1500ms`, `3d`."""
    if not isinstance(raw, str):
        return None, f"{field_label} 必须是正时长字符串（如 5s、1500ms、3d）"
    cleaned = raw.strip()
    if not cleaned or not _DURATION_FULL_RE.match(cleaned):
        return None, f"{field_label} 格式无效：{cleaned!r}（示例：3s、5s、1500ms、3d）"
    total = sum(float(m.group(1)) for m in _DURATION_PART_RE.finditer(cleaned))
    if total <= 0:
        return None, f"{field_label} 必须大于 0（当前：{cleaned}）"
    return cleaned, None


def _validate_dns_config(
    dns_raw: Any,
    errors: list[str],
    warnings: list[str],
) -> dict[str, Any]:
    if dns_raw is None:
        return {}
    if not isinstance(dns_raw, dict):
        errors.append("dns 配置必须是映射对象")
        return {}

    dns_out = copy.deepcopy(dns_raw)
    servers_map = dns_out.get("servers") if isinstance(dns_out.get("servers"), dict) else {}

    # 1. dns.optimistic: bool | { enabled: bool, timeout?: "<duration>" }
    opt_enabled = False
    if "optimistic" in dns_out and dns_out["optimistic"] is not None:
        opt = dns_out["optimistic"]
        if isinstance(opt, bool):
            opt_enabled = opt
        elif isinstance(opt, dict):
            if "enabled" not in opt or not isinstance(opt["enabled"], bool):
                errors.append("dns.optimistic.enabled 必须是布尔值")
            else:
                opt_enabled = opt["enabled"]
            if "timeout" in opt:
                norm_dur, err = validate_positive_duration(opt["timeout"], "dns.optimistic.timeout")
                if err:
                    errors.append(err)
                else:
                    opt["timeout"] = norm_dur
        else:
            errors.append("dns.optimistic 必须是布尔值或 {enabled, timeout} 对象")

    if opt_enabled and (dns_out.get("disable_cache") is True or dns_out.get("disable_expire") is True):
        warnings.append(
            "dns.optimistic 与 dns.disable_cache / dns.disable_expire 冲突，渲染 sing-box 时将自动安全跳过 optimistic"
        )

    # 2. dns.timeout: optional positive duration
    if "timeout" in dns_out:
        norm_dur, err = validate_positive_duration(dns_out["timeout"], "dns.timeout")
        if err:
            errors.append(err)
        else:
            dns_out["timeout"] = norm_dur

    # Response matching disables legacy DNS rule behavior throughout the tree.
    template = dns_out.get("evaluate_cn_fallback")
    evaluating = isinstance(template, dict) and template.get("enabled") is True

    def validate_rules(rules: Any, path: str) -> None:
        if not isinstance(rules, list):
            return
        for idx, rule in enumerate(rules):
            label = f"{path}[{idx}]"
            if not isinstance(rule, dict):
                errors.append(f"{label} 必须是映射对象")
                continue
            if "timeout" in rule:
                duration, err = validate_positive_duration(rule["timeout"], f"{label}.timeout")
                if err:
                    errors.append(err)
                else:
                    rule["timeout"] = duration
            if "disable_optimistic_cache" in rule and not isinstance(rule["disable_optimistic_cache"], bool):
                errors.append(f"{label}.disable_optimistic_cache 必须是布尔值")
            if evaluating:
                if "strategy" in rule:
                    errors.append(f"{label}.strategy 与 evaluate_cn_fallback 冲突，请移除规则级 strategy")
                if not rule.get("match_response"):
                    for field_name in ("ip_is_private", "ip_cidr", "geoip", "ip_accept_any"):
                        if field_name in rule:
                            errors.append(f"{label}.{field_name} 与 evaluate_cn_fallback 冲突，请指定 match_response 或移除此条件")
            validate_rules(rule.get("rules"), f"{label}.rules")

    validate_rules(dns_out.get("rules"), "dns.rules")

    # 4. dns.evaluate_cn_fallback: { enabled, server?, fallback_server?, speculative?, race? }
    if "evaluate_cn_fallback" in dns_out and dns_out["evaluate_cn_fallback"] is not None:
        ev = dns_out["evaluate_cn_fallback"]
        if not isinstance(ev, dict):
            errors.append("dns.evaluate_cn_fallback 必须是映射对象")
        else:
            if "enabled" in ev and not isinstance(ev["enabled"], bool):
                errors.append("dns.evaluate_cn_fallback.enabled 必须是布尔值")
            if "speculative" in ev and ev["speculative"] is not None and not isinstance(ev["speculative"], bool):
                errors.append("dns.evaluate_cn_fallback.speculative 必须是布尔值")
            if "race" in ev and ev["race"] is not None and not isinstance(ev["race"], bool):
                errors.append("dns.evaluate_cn_fallback.race 必须是布尔值")
            ev_enabled = bool(ev.get("enabled", False))
            if ev_enabled:
                if not servers_map:
                    errors.append("dns.evaluate_cn_fallback 已启用但未配置任何 DNS 服务器")
                srv = str(ev.get("server") or "").strip()
                if srv:
                    if servers_map and srv not in servers_map:
                        errors.append(f"dns.evaluate_cn_fallback.server 指向不存在的 DNS 服务器：{srv}")
                    ev["server"] = srv
                fb = str(ev.get("fallback_server") or "").strip()
                if fb:
                    if servers_map and fb not in servers_map:
                        errors.append(f"dns.evaluate_cn_fallback.fallback_server 指向不存在的 DNS 服务器：{fb}")
                    ev["fallback_server"] = fb

    return dns_out


def _compile_client_routes(
    raw_client_routes: Any,
    known: set[str],
    scene_names: list[str],
    used_scenes: set[str],
    errors: list[str],
) -> list[dict[str, Any]]:
    if raw_client_routes is None:
        return []
    if not isinstance(raw_client_routes, list):
        errors.append("client_routes 必须是列表")
        return []

    compiled_list: list[dict[str, Any]] = []
    seen_tags: set[str] = set()

    for idx, entry in enumerate(raw_client_routes):
        prefix = f"client_routes[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{prefix} 格式无效（必须是对象）")
            continue

        tag = str(entry.get("tag") or "").strip()
        if not tag:
            errors.append(f"{prefix} 缺少非空 tag")
        elif tag in seen_tags:
            errors.append(f"{prefix} 标签重复：{tag}")
        else:
            seen_tags.add(tag)
        label = tag or prefix

        enabled = entry.get("enabled", True)
        if not isinstance(enabled, bool):
            errors.append(f"设备分流 {label} 的 enabled 必须是布尔值")
            enabled = True

        strict = entry.get("strict", False)
        if not isinstance(strict, bool):
            errors.append(f"设备分流 {label} 的 strict 必须是布尔值")
            strict = False

        to = norm_client_route_target(entry.get("to", ""))
        if not to or to not in known:
            errors.append(f"设备分流 {label} 的目标 {entry.get('to')!r} 不存在")
        elif to in scene_names:
            used_scenes.add(to)

        raw_match = entry.get("match")
        if not isinstance(raw_match, dict):
            errors.append(f"设备分流 {label} 缺少有效的 match 对象")
            continue

        match_out: dict[str, list[str]] = {}

        # source_ip_cidr
        raw_ips = raw_match.get("source_ip_cidr")
        if raw_ips is not None:
            if not isinstance(raw_ips, list):
                errors.append(f"设备分流 {label} 的 match.source_ip_cidr 必须是字符串列表")
            else:
                norm_ips: list[str] = []
                for raw_ip in raw_ips:
                    s = str(raw_ip or "").strip()
                    if not s:
                        continue
                    try:
                        net = ipaddress.ip_network(s, strict=False)
                        norm_val = net.with_prefixlen
                        if norm_val not in norm_ips:
                            norm_ips.append(norm_val)
                    except ValueError:
                        errors.append(f"设备分流 {label} 包含无效 IP/CIDR：{s!r}")
                if norm_ips:
                    match_out["source_ip_cidr"] = norm_ips

        # source_mac_address
        raw_macs = raw_match.get("source_mac_address")
        if raw_macs is not None:
            if not isinstance(raw_macs, list):
                errors.append(f"设备分流 {label} 的 match.source_mac_address 必须是字符串列表")
            else:
                norm_macs: list[str] = []
                for raw_mac in raw_macs:
                    s = str(raw_mac or "").strip()
                    if not s:
                        continue
                    if not _MAC_RE.match(s):
                        errors.append(f"设备分流 {label} 包含无效 MAC 地址：{s!r}（格式应为 aa:bb:cc:dd:ee:ff）")
                        continue
                    low_mac = s.lower()
                    if low_mac not in norm_macs:
                        norm_macs.append(low_mac)
                if norm_macs:
                    match_out["source_mac_address"] = norm_macs

        # source_hostname
        raw_hosts = raw_match.get("source_hostname")
        if raw_hosts is not None:
            if not isinstance(raw_hosts, list):
                errors.append(f"设备分流 {label} 的 match.source_hostname 必须是字符串列表")
            else:
                norm_hosts: list[str] = []
                for raw_h in raw_hosts:
                    s = str(raw_h or "").strip()
                    if not s:
                        continue
                    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s) or not _HOSTNAME_RE.match(s):
                        errors.append(f"设备分流 {label} 包含无效设备主机名：{s!r}")
                        continue
                    if s not in norm_hosts:
                        norm_hosts.append(s)
                if norm_hosts:
                    match_out["source_hostname"] = norm_hosts

        if not match_out:
            errors.append(
                f"设备分流 {label} 至少需要配置一项有效匹配条件（source_ip_cidr / source_mac_address / source_hostname）"
            )
            continue

        item: dict[str, Any] = {
            "tag": label,
            "enabled": enabled,
            "match": match_out,
            "outbound": to,
            "strict": strict,
        }
        why = str(entry.get("why") or "").strip()
        if why:
            item["why"] = why
        compiled_list.append(item)

    return compiled_list


def denorm_target(t: str) -> str:
    return {DIRECT: "DIRECT", REJECT: "REJECT"}.get(t, t)


def rule_identifier(rule: dict[str, Any], index: int = 0) -> str:
    return (
        rule.get("tag")
        or rule.get("geosite")
        or rule.get("geoip")
        or rule.get("geoip-lite")
        or f"routes[{index}]"
    )


def rule_kind(rule: dict[str, Any]) -> str:
    if "custom" in rule:
        return "custom"
    if any(k in rule for k in ("domain", "domain_suffix", "domain_keyword")):
        return "inline"
    for k in ("geosite", "geoip", "geoip-lite"):
        if k in rule:
            return k
    return "unknown"


def has_surge_source(rule: dict[str, Any]) -> tuple[bool, str]:
    if str(rule.get("scope") or "").strip().lower() == "gateway" or isinstance(rule.get("match"), dict):
        return True, "gateway-only"
    kind = rule_kind(rule)
    if kind == "inline":
        return True, "inline"
    if kind == "custom":
        urls = (rule.get("custom") or {}).get("urls") or {}
        if urls.get("surge") or urls.get("clash"):
            return True, "custom"
        return False, "custom 缺少 surge/clash URL"
    surge = rule.get("surge")
    if isinstance(surge, dict):
        if surge.get("list"):
            return True, f"surge.list:{surge['list']}"
        if any(surge.get(k) for k in ("domain", "domain_suffix", "domain_keyword")):
            return True, "surge.inline"
    if kind in {"geosite", "geoip", "geoip-lite"}:
        cat = rule.get(kind, "")
        if cat == "category-ai-!cn":
            return True, "surge-ai-multi"
        mapped = SURGE_CATEGORY_MAP.get(cat)
        if mapped:
            return True, f"blackmatrix7:{mapped}"
        return False, f"Surge 无默认映射（需配置 surge.list 或 surge.domain_suffix）"
    return False, "未知规则类型"


def compile_policy(policy: dict[str, Any]) -> CompileResult:
    """Compile policy.yaml dict -> rules.json dict."""
    errors: list[str] = []
    warnings: list[str] = []
    checks: list[tuple[str, str]] = []

    if not isinstance(policy, dict):
        return CompileResult(rules_json={}, errors=["policy 顶层必须是 YAML 映射对象"])

    devices = policy.get("devices", {})
    if not isinstance(devices, dict):
        errors.append("devices 必须是映射对象")
    else:
        seen_devices = set()
        for key in devices:
            try:
                device = validate_device_id(key)
                if device in seen_devices:
                    errors.append(f"设备 ID 重复：{key}")
                seen_devices.add(device)
            except ValueError as exc:
                errors.append(str(exc))

    regions = policy.get("regions")
    if not isinstance(regions, dict) or not isinstance(regions.get("list"), list):
        errors.append("缺少 regions.list 配置")
        regions = {"list": []}

    scenes = policy.get("scenes")
    if not isinstance(scenes, list):
        errors.append("缺少 scenes 列表")
        scenes = []

    routes = policy.get("routes")
    if not isinstance(routes, list):
        errors.append("缺少 routes 列表")
        routes = []

    region_names = [r["name"] for r in regions["list"] if isinstance(r, dict) and r.get("name")]
    scene_names = [s["name"] for s in scenes if isinstance(s, dict) and s.get("name")]
    known = set(region_names) | set(scene_names) | SPECIAL | {DIRECT, REJECT}

    all_names = scene_names + region_names
    for dup in sorted({n for n in all_names if all_names.count(n) > 1}):
        errors.append(f"重名：{dup}")

    def probe_fields(group: dict[str, Any], default_type: str) -> dict[str, str]:
        kind = group.get("type", default_type)
        if kind == "url-test":
            kind = "urltest"
        if kind not in ("urltest", "fallback"):
            kind = default_type
        fields = {"type": kind}
        if group.get("url") not in (None, ""):
            try:
                fields["url"] = validate_delay_test_url(group["url"])
            except DelayTestUrlError as exc:
                errors.append(f"策略组 {group['name']} 的 {exc}")
        return fields

    out_regions = [
        {
            "id": r["name"],
            **probe_fields(r, "fallback"),
            "filter": r["filter"],
            **({"prefer": r["prefer"]} if r.get("prefer") else {}),
            "interval": regions.get("probe_interval", "60s"),
        }
        for r in regions["list"]
        if isinstance(r, dict) and r.get("name")
    ]
    out_regions += [
        {"id": "🐸 手动选择", "type": "selector", "filter": ".*"},
        {
            "id": "♻️ 自动选择",
            "type": "urltest",
            "filter": ".*",
            "interval": regions.get("auto_interval", "10m"),
            "tolerance": regions.get("auto_tolerance", 100),
        },
    ]

    groups = []
    for s in scenes:
        if not isinstance(s, dict) or not s.get("name"):
            errors.append(f"非法场景定义：{s}")
            continue
        opts = [norm_target(o) for o in s.get("options", [])]
        if not opts:
            errors.append(f"场景 {s['name']} 的 options 不能为空")
        for o in opts:
            if o not in known:
                errors.append(f"场景 {s['name']} 的选项 {o} 不存在")
            if o == s["name"]:
                errors.append(f"场景 {s['name']} 引用了自己")
        groups.append({"id": s["name"], **probe_fields(s, "selector"), "children": opts})

    rules: list[dict[str, Any]] = []
    used_scenes: set[str] = set()
    for i, r in enumerate(routes):
        if not isinstance(r, dict):
            errors.append(f"routes[{i}] 格式无效")
            continue
        to = norm_target(r.get("to", ""))
        where = rule_identifier(r, i)
        if to not in known:
            errors.append(f"路由 {where} 的目标 {to} 不存在")
        if to in scene_names:
            used_scenes.add(to)

        rule: dict[str, Any] = {"outbound": to}
        if "custom" in r:
            if "tag" not in r:
                errors.append(f"routes[{i}] custom 规则缺少 tag")
            rule.update({"type": "custom", "tag": r.get("tag", f"custom-{i}"), **r["custom"]})
        elif any(k in r for k in ("domain", "domain_suffix", "domain_keyword")):
            if "tag" not in r:
                errors.append(f"routes[{i}] 内联规则缺少 tag")
            rule.update({"type": "inline", "tag": r.get("tag", f"inline-{i}")})
            for k in ("domain", "domain_suffix", "domain_keyword"):
                if k in r and r[k] is not None:
                    rule[k] = list(r[k])
        else:
            for k in ("geosite", "geoip", "geoip-lite"):
                if k in r:
                    rule.update({"type": k, "category": r[k]})
                    kind = {"geosite": "geo/geosite", "geoip": "geo/geoip", "geoip-lite": "geo-lite/geoip"}[k]
                    checks.append((f"{k}:{r[k]} sing-box", f"{META}/sing/{kind}/{r[k]}.srs"))
                    checks.append((f"{k}:{r[k]} clash", f"{META}/meta/{kind}/{r[k]}.yaml"))
                    break
            else:
                errors.append(f"routes[{i}] 无法识别：{r}")

        if "surge" in r and r["surge"] is not None:
            rule["surge"] = r["surge"]
            s_list = r["surge"].get("list") if isinstance(r["surge"], dict) else None
            names = [s_list] if isinstance(s_list, str) else (list(s_list) if isinstance(s_list, list) else [])
            for name in names:
                checks.append((f"surge list {name}", f"{B7}/{name}/{name}.list"))
        rules.append(rule)

    final_raw = policy.get("final", "")
    final = norm_target(final_raw)
    if final not in known:
        errors.append(f"final {final} 不存在")
    used_scenes.add(final)

    compiled_client_routes = _compile_client_routes(
        policy.get("client_routes"),
        known,
        scene_names,
        used_scenes,
        errors,
    )
    validated_dns = _validate_dns_config(policy.get("dns"), errors, warnings)
    route = policy.get("route") or {}
    route = route if isinstance(route, dict) else {}
    resolver = route.get("default_domain_resolver", validated_dns.get("default_domain_resolver"))
    if resolver is not None:
        name = resolver.get("server") if isinstance(resolver, dict) else resolver
        if not isinstance(name, str) or name not in (validated_dns.get("servers") or {}):
            errors.append(f"default_domain_resolver 指向不存在的 DNS 服务器：{name}")

    definitions: dict[str, Any] = {}

    def register(tag: Any, definition: Any) -> None:
        if not isinstance(tag, str) or not tag.strip() or definition is None:
            errors.append(f"rule_set 缺少有效定义：{tag}")
        elif tag in definitions and definitions[tag] != definition:
            errors.append(f"rule_set 定义冲突：{tag}")
        else:
            definitions[tag] = definition

    for rule in rules:
        tag = rule.get("tag") or f"{rule.get('type')}-{rule.get('category')}"
        definition = {k: v for k, v in rule.items() if k not in ("outbound", "surge")}
        if rule.get("type") == "inline":
            payload = {k: v for k, v in definition.items() if k not in ("tag", "type") and v}
            definition = {"tag": tag, "type": "inline", "rules": [payload]}
        if rule.get("type") == "custom":
            urls = rule.get("urls")
            if not isinstance(urls, dict) or not urls.get("singbox"):
                register(tag, None)
                continue
        register(tag, definition)
    for section in (route, validated_dns):
        items = section.get("rule_set") or []
        if not isinstance(items, list):
            errors.append("rule_set 定义必须是列表")
            continue
        for item in items:
            register(item.get("tag") if isinstance(item, dict) else None, item)

    def check_refs(entries: list[Any]) -> None:
        if not isinstance(entries, list):
            errors.append("rules 必须是列表")
            return
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            refs = entry.get("rule_set", [])
            for ref in refs if isinstance(refs, list) else [refs]:
                if not isinstance(ref, str) or ref not in definitions:
                    errors.append(f"未定义的 rule_set：{ref}")
            check_refs(entry.get("rules") or [])

    check_refs(validated_dns.get("rules") or [])
    check_refs(route.get("rules") or [])
    leases = route.get("dhcp_lease_files")
    if leases is not None and (not isinstance(leases, list) or any(
        not isinstance(path, str) or not re.fullmatch(r"/[A-Za-z0-9_./-]+", path)
        or any(part in ("", ".", "..") for part in path.split("/")[1:]) for path in leases
    )):
        errors.append("route.dhcp_lease_files 必须是无相对路径段的绝对文件路径列表")

    for s in scene_names:
        referenced = s in used_scenes or any(s in g["children"] for g in groups)
        if not referenced:
            warnings.append(f"场景 {s} 没有被任何规则或场景引用")

    region_id_set = {x["id"] for x in out_regions}
    constraints = sum(1 for r in rules if r["outbound"] in region_id_set)

    rules_json = {
        "settings": policy.get("settings", {}),
        "dns": validated_dns,
        **({"route": {k: route[k] for k in ("dhcp_lease_files", "default_domain_resolver", "rule_set", "rules")
                       if k in route}} if route else {}),
        "regions": out_regions,
        "groups": groups,
        "rules": rules,
        "client_routes": compiled_client_routes,
        "final": final,
    }
    return CompileResult(
        rules_json=rules_json,
        errors=errors,
        warnings=warnings,
        checks=checks,
        stats={
            "regions": len(region_names),
            "scenes": len(groups),
            "rules": len(rules),
            "constraints": constraints,
            "client_routes": len(compiled_client_routes),
        },
    )


def _domain_covered_by(earlier_type: str, earlier_val: str, later_type: str, later_val: str) -> bool:
    e = earlier_val.lower().strip(".")
    l = later_val.lower().strip(".")
    if not e or not l:
        return False
    if earlier_type == "domain":
        return later_type == "domain" and e == l
    if earlier_type == "domain_suffix":
        if later_type in {"domain", "domain_suffix"}:
            return l == e or l.endswith("." + e)
    if earlier_type == "domain_keyword":
        return e in l
    return False


def analyze_conflicts(policy: dict[str, Any]) -> list[dict[str, Any]]:
    """Analyze ordered routes for shadow conflicts, duplicates, precedence issues, and missing Surge sources."""
    routes = policy.get("routes") or []
    findings: list[dict[str, Any]] = []

    seen_tags: dict[str, int] = {}
    seen_geosites: dict[str, int] = {}
    seen_geoips: dict[tuple[str, str], int] = {}
    seen_inline_matchers: list[tuple[int, str, str, str, str]] = []  # (idx, tag, mtype, val, to)
    catch_all_seen: list[tuple[int, str]] = []

    for i, r in enumerate(routes):
        if not isinstance(r, dict):
            continue
        ident = rule_identifier(r, i)
        kind = rule_kind(r)
        to = r.get("to", "")

        # 1. Duplicate tag
        if r.get("tag"):
            t = r["tag"]
            if t in seen_tags:
                findings.append({
                    "rule_index": i,
                    "related_index": seen_tags[t],
                    "severity": "error",
                    "code": "duplicate_tag",
                    "message": f"标签 {t} 与第 {seen_tags[t] + 1} 条规则重复",
                })
            else:
                seen_tags[t] = i

        # 2. Surge coverage check
        ok_surge, surge_reason = has_surge_source(r)
        if not ok_surge:
            findings.append({
                "rule_index": i,
                "related_index": None,
                "severity": "error",
                "code": "missing_surge_source",
                "message": f"{ident}: {surge_reason}",
            })

        # 3. Geosite / GeoIP duplicate & precedence checks
        if kind == "geosite":
            cat = r["geosite"]
            if cat in seen_geosites:
                findings.append({
                    "rule_index": i,
                    "related_index": seen_geosites[cat],
                    "severity": "warning",
                    "code": "duplicate_geosite",
                    "message": f"geosite:{cat} 已被第 {seen_geosites[cat] + 1} 条规则命中，本条不会生效",
                })
            else:
                seen_geosites[cat] = i

            # Check known specific-after-broader precedence
            for spec, broad, msg in KNOWN_PRECEDENCE_PAIRS:
                if cat == spec and broad in seen_geosites:
                    findings.append({
                        "rule_index": i,
                        "related_index": seen_geosites[broad],
                        "severity": "warning",
                        "code": "shadowed_geosite",
                        "message": f"{msg}（当前排在第 {seen_geosites[broad] + 1} 条 geosite:{broad} 之后）",
                    })

            # Check specific geosite after catch-all geolocation-!cn / cn
            if cat in CATCH_ALL_GEOSITES:
                catch_all_seen.append((i, cat))
            elif catch_all_seen:
                ca_idx, ca_cat = catch_all_seen[0]
                findings.append({
                    "rule_index": i,
                    "related_index": ca_idx,
                    "severity": "warning",
                    "code": "after_catch_all",
                    "message": f"geosite:{cat} 排在兜底规则 geosite:{ca_cat}（第 {ca_idx + 1} 条）之后，可能被提前截走",
                })

        elif kind in {"geoip", "geoip-lite"}:
            key = (kind, r[kind])
            if key in seen_geoips:
                findings.append({
                    "rule_index": i,
                    "related_index": seen_geoips[key],
                    "severity": "warning",
                    "code": "duplicate_geoip",
                    "message": f"{kind}:{r[kind]} 与第 {seen_geoips[key] + 1} 条规则重复",
                })
            else:
                seen_geoips[key] = i

        # 4. Inline domain shadowing check
        elif kind == "inline":
            if catch_all_seen:
                ca_idx, ca_cat = catch_all_seen[0]
                findings.append({
                    "rule_index": i,
                    "related_index": ca_idx,
                    "severity": "warning",
                    "code": "inline_after_catch_all",
                    "message": f"自定义规则 {ident} 排在 geosite:{ca_cat}（第 {ca_idx + 1} 条）之后，可能被提前截走",
                })
            for mtype in ("domain", "domain_suffix", "domain_keyword"):
                for val in r.get(mtype) or []:
                    for prev_i, prev_tag, prev_type, prev_val, prev_to in seen_inline_matchers:
                        if _domain_covered_by(prev_type, prev_val, mtype, val):
                            findings.append({
                                "rule_index": i,
                                "related_index": prev_i,
                                "severity": "warning",
                                "code": "shadowed_inline",
                                "message": (
                                    f"规则 {ident} 中的 {mtype}:{val} 已被第 {prev_i + 1} 条 "
                                    f"{prev_tag} ({prev_type}:{prev_val} → {prev_to}) 覆盖"
                                ),
                            })
                    seen_inline_matchers.append((i, ident, mtype, str(val), to))

    return findings


def normalize_domain_input(raw: str) -> str:
    """Extract lowercase hostname from a URL, host:port, or bare domain."""
    s = raw.strip()
    if not s:
        return ""
    if "://" in s:
        parsed = urlparse(s)
        host = parsed.hostname or ""
    else:
        # Handle path or port without scheme
        s_clean = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if s_clean.startswith("["):
            host = s_clean.split("]", 1)[0].lstrip("[")
        elif ":" in s_clean:
            host = s_clean.rsplit(":", 1)[0]
        else:
            host = s_clean
    return host.strip().lower().rstrip(".")


def match_nodes_for_region(region: dict[str, Any], nodes: list[dict[str, Any]], client: str = "singbox") -> list[dict[str, Any]]:
    """Return enabled nodes matching region filter, ordered by region.prefer, filtered by client compatibility."""
    pattern = region.get("filter") or ".*"
    try:
        rx = re.compile(pattern)
    except re.error:
        rx = re.compile(".*")

    matched: list[dict[str, Any]] = []
    for n in nodes:
        if not n.get("enabled", True):
            continue
        ob = n.get("outbound") or n
        compat = client_compat(ob)
        if client == "surge" and not compat["surge"]:
            continue
        if client == "clash" and not compat["clash"]:
            continue
        if client == "singbox" and not compat["singbox"]:
            continue
        tag = ob.get("tag", "")
        if rx.search(tag):
            matched.append(ob)

    prefer = region.get("prefer")
    if prefer:
        try:
            pref_rx = re.compile(prefer)
            head = [m for m in matched if pref_rx.search(m.get("tag", ""))]
            tail = [m for m in matched if not pref_rx.search(m.get("tag", ""))]
            matched = head + tail
        except re.error:
            pass
    return matched


def _resolve_target_for_client(
    policy: dict[str, Any],
    target: str,
    nodes: list[dict[str, Any]],
    client: str,
    depth: int = 0,
) -> dict[str, Any]:
    norm = norm_target(target)
    if depth > 6:
        return {"exit": "循环引用", "chain": [norm], "status": "error", "note": "场景存在循环引用"}
    if norm == DIRECT:
        return {"exit": DIRECT, "chain": [DIRECT], "status": "ok", "note": ""}
    if norm == REJECT:
        return {"exit": REJECT, "chain": [REJECT], "status": "ok", "note": ""}

    # Scene?
    scenes = {s["name"]: s for s in (policy.get("scenes") or []) if isinstance(s, dict) and s.get("name")}
    if norm in scenes:
        opts = [norm_target(o) for o in scenes[norm].get("options") or []]
        # Skip regions with no compatible nodes on this client (matching policygate-render)
        regions_map = {r["name"]: r for r in ((policy.get("regions") or {}).get("list") or [])}
        active_opts = []
        for o in opts:
            if o in regions_map:
                if match_nodes_for_region(regions_map[o], nodes, client):
                    active_opts.append(o)
            else:
                active_opts.append(o)
        if not active_opts:
            return {"exit": "无可用出口", "chain": [norm], "status": "error", "note": f"{client} 下无可用选项"}
        sub = _resolve_target_for_client(policy, active_opts[0], nodes, client, depth + 1)
        return {
            "exit": sub["exit"],
            "chain": [norm] + sub["chain"],
            "status": sub["status"],
            "note": sub["note"],
        }

    # Region?
    regions_map = {r["name"]: r for r in ((policy.get("regions") or {}).get("list") or [])}
    if norm in regions_map:
        members = match_nodes_for_region(regions_map[norm], nodes, client)
        if not members:
            return {
                "exit": "规则跳过（无可用节点）" if client == "surge" else "无可用节点",
                "chain": [norm],
                "status": "warn",
                "note": f"{client} 下 {norm} 没有兼容节点",
            }
        return {
            "exit": members[0]["tag"],
            "chain": [norm, members[0]["tag"]],
            "status": "ok",
            "note": f"备用: {', '.join(m['tag'] for m in members[1:])}" if len(members) > 1 else "",
        }

    # Special groups
    if norm in SPECIAL:
        enabled = [
            (n.get("outbound") or n)
            for n in nodes
            if n.get("enabled", True) and client_compat(n.get("outbound") or n).get(client, True)
        ]
        first = enabled[0]["tag"] if enabled else "DIRECT"
        return {"exit": first, "chain": [norm, first], "status": "ok", "note": ""}

    return {"exit": norm, "chain": [norm], "status": "ok", "note": ""}


def _domain_matches_suffix(host: str, suffix: str) -> bool:
    s = suffix.lower().strip(".")
    return host == s or host.endswith("." + s)


def test_domain(
    policy: dict[str, Any],
    raw_query: str,
    nodes: list[dict[str, Any]] | None = None,
    ruleset_index: Any | None = None,
) -> dict[str, Any]:
    """Simulate how a domain/URL routes through policy.yaml.
    Uses real geosite.dat index when ruleset_index is ready; falls back to heuristics otherwise.
    """
    host = normalize_domain_input(raw_query)
    if not host:
        raise ValueError("请输入有效的域名或 URL")
    node_list = nodes or []
    routes = policy.get("routes") or []
    index_ready = bool(ruleset_index is not None and getattr(ruleset_index, "is_geosite_ready", False))

    matched_rule: dict[str, Any] | None = None
    match_confidence = "final"
    match_detail = ""
    fallback_catch_all: tuple[int, dict[str, Any], str] | None = None

    for idx, r in enumerate(routes):
        if not isinstance(r, dict):
            continue
        kind = rule_kind(r)
        if kind == "inline":
            for d in r.get("domain") or []:
                if host == str(d).lower().strip("."):
                    matched_rule = {"index": idx, "rule": r, "ident": rule_identifier(r, idx), "kind": kind}
                    match_confidence = "exact"
                    match_detail = f"精确域名 domain:{d}"
                    break
            if matched_rule:
                break
            for s in r.get("domain_suffix") or []:
                if _domain_matches_suffix(host, str(s)):
                    matched_rule = {"index": idx, "rule": r, "ident": rule_identifier(r, idx), "kind": kind}
                    match_confidence = "exact"
                    match_detail = f"域名后缀 domain_suffix:{s}"
                    break
            if matched_rule:
                break
            for kw in r.get("domain_keyword") or []:
                if str(kw).lower() in host:
                    matched_rule = {"index": idx, "rule": r, "ident": rule_identifier(r, idx), "kind": kind}
                    match_confidence = "exact"
                    match_detail = f"域名关键词 domain_keyword:{kw}"
                    break
            if matched_rule:
                break
        elif kind == "geosite":
            cat = r["geosite"]
            if index_ready and ruleset_index.has_category(cat):
                ok_cat, detail_cat = ruleset_index.match_category(cat, host)
                if ok_cat:
                    matched_rule = {"index": idx, "rule": r, "ident": f"geosite:{cat}", "kind": kind}
                    match_confidence = "geosite_exact"
                    match_detail = f"geosite:{cat}（geosite.dat 实测命中 {detail_cat}）"
                    break
                continue
            # Heuristic fallback when geosite.dat is unavailable or category missing
            if cat == "geolocation-!cn":
                if not host.endswith(".cn") and fallback_catch_all is None:
                    fallback_catch_all = (idx, r, "内置启发式匹配（非 .cn 域名通常命中 geosite:geolocation-!cn）")
                continue
            hints = GEOSITE_DOMAIN_HINTS.get(cat, ())
            for h in hints:
                if _domain_matches_suffix(host, h):
                    matched_rule = {"index": idx, "rule": r, "ident": f"geosite:{cat}", "kind": kind}
                    match_confidence = "geosite_known"
                    match_detail = f"geosite:{cat}（启发式特征后缀 {h}）"
                    break
            if matched_rule:
                break

    if not matched_rule and fallback_catch_all is not None:
        idx, r, detail = fallback_catch_all
        matched_rule = {"index": idx, "rule": r, "ident": f"geosite:{r['geosite']}", "kind": "geosite"}
        match_confidence = "geosite_heuristic"
        match_detail = detail

    if matched_rule:
        target = matched_rule["rule"].get("to", policy.get("final", ""))
        is_final = False
    else:
        target = policy.get("final", "🐠 漏网之鱼")
        is_final = True
        match_detail = f"未命中具体规则，落入兜底 {target}"

    per_client = {
        client: _resolve_target_for_client(policy, target, node_list, client)
        for client in ("singbox", "clash", "surge")
    }

    inline_groups = [
        {
            "tag": r["tag"],
            "to": r.get("to", ""),
            "why": r.get("why", ""),
            "count": len(r.get("domain_suffix") or []) + len(r.get("domain") or []) + len(r.get("domain_keyword") or []),
        }
        for r in routes
        if isinstance(r, dict) and rule_kind(r) == "inline" and r.get("tag")
    ]

    matching_rulesets = (
        ruleset_index.lookup_domain(host, policy=policy)
        if index_ready
        else {"specific": [], "broad": []}
    )

    return {
        "query": raw_query,
        "domain": host,
        "index_backed": index_ready,
        "is_final_fallback": is_final,
        "match_confidence": match_confidence,
        "match_detail": match_detail,
        "matched_rule": (
            {
                "index": matched_rule["index"],
                "ident": matched_rule["ident"],
                "kind": matched_rule["kind"],
                "to": matched_rule["rule"].get("to", ""),
                "why": matched_rule["rule"].get("why", ""),
            }
            if matched_rule
            else None
        ),
        "target": target,
        "chain": per_client["singbox"]["chain"],
        "default_exit": per_client["singbox"]["exit"],
        "per_client": per_client,
        "available_inline_groups": inline_groups,
        "matching_rulesets": matching_rulesets,
    }


test_domain.__test__ = False  # type: ignore[attr-defined]


def quick_add_rule(policy: dict[str, Any], req: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Mutate a deep copy of policy with a Quick Add action.
    Returns (updated_policy, summary_dict).
    """
    updated = copy.deepcopy(policy)
    routes: list[dict[str, Any]] = updated.setdefault("routes", [])
    mode = req["mode"]

    raw_domains: list[str] = []
    if req.get("domains"):
        raw_domains.extend(req["domains"])
    if req.get("domain"):
        raw_domains.extend(re.split(r"[\s,]+", req["domain"]))
    cleaned_domains = []
    for d in raw_domains:
        nd = normalize_domain_input(d)
        if nd and nd not in cleaned_domains:
            cleaned_domains.append(nd)

    match_type = req.get("match_type") or "domain_suffix"
    if match_type not in {"domain_suffix", "domain", "domain_keyword"}:
        raise ValueError(f"Unsupported match_type: {match_type}")

    if mode == "merge_group":
        group_tag = (req.get("group_tag") or "").strip()
        if not group_tag:
            raise ValueError("merge_group 模式必须指定 group_tag")
        if not cleaned_domains:
            raise ValueError("请提供至少一个域名")
        for idx, r in enumerate(routes):
            if isinstance(r, dict) and r.get("tag") == group_tag:
                existing = list(r.get(match_type) or [])
                added = []
                for d in cleaned_domains:
                    if d not in existing:
                        existing.append(d)
                        added.append(d)
                r[match_type] = existing
                return updated, {
                    "action": "merge_group",
                    "group_tag": group_tag,
                    "rule_index": idx,
                    "added": added,
                    "skipped": [d for d in cleaned_domains if d not in added],
                }
        raise ValueError(f"未找到自定义规则组：{group_tag}")

    if mode == "new_inline":
        if not cleaned_domains:
            raise ValueError("请提供至少一个域名")
        to = (req.get("to") or "").strip()
        if not to:
            raise ValueError("必须指定目标出口 to")
        tag = (req.get("tag") or "").strip()
        if not tag:
            slug = re.sub(r"[^a-z0-9-]+", "-", cleaned_domains[0].lower()).strip("-")
            tag = f"user-{slug[:32]}"
        # Ensure unique tag
        existing_tags = {r.get("tag") for r in routes if isinstance(r, dict) and r.get("tag")}
        base_tag = tag
        suffix_num = 2
        while tag in existing_tags:
            tag = f"{base_tag}-{suffix_num}"
            suffix_num += 1

        new_rule: dict[str, Any] = {
            "tag": tag,
            match_type: cleaned_domains,
            "to": to,
        }
        if req.get("why"):
            new_rule["why"] = req["why"].strip()

        # Smart insert position: before first non-inline or specified insert_index
        insert_idx = req.get("insert_index")
        if insert_idx is None:
            # Place custom inline rules at top of constraints/custom section so they take precedence
            insert_idx = 0
            for idx, r in enumerate(routes):
                if isinstance(r, dict) and rule_kind(r) == "inline":
                    insert_idx = idx + 1
                else:
                    break
        insert_idx = max(0, min(len(routes), int(insert_idx)))
        routes.insert(insert_idx, new_rule)
        return updated, {
            "action": "new_inline",
            "tag": tag,
            "rule_index": insert_idx,
            "rule": new_rule,
        }

    if mode == "new_geosite":
        geosite = (req.get("geosite") or "").strip()
        geoip = (req.get("geoip") or "").strip()
        to = (req.get("to") or "").strip()
        if not (geosite or geoip):
            raise ValueError("必须指定 geosite 或 geoip 名称")
        if not to:
            raise ValueError("必须指定目标出口 to")

        new_rule = {"geosite": geosite} if geosite else {"geoip": geoip}
        new_rule["to"] = to
        if req.get("why"):
            new_rule["why"] = req["why"].strip()
        if req.get("surge_list"):
            new_rule["surge"] = {"list": req["surge_list"]}
        elif req.get("surge_domain_suffix"):
            new_rule["surge"] = {"domain_suffix": [normalize_domain_input(x) for x in req["surge_domain_suffix"] if normalize_domain_input(x)]}

        insert_idx = req.get("insert_index")
        if insert_idx is None:
            # Smart insert position:
            # 1) If known precedence requires placing before a broader geosite, insert right before it
            for spec, broad, _ in KNOWN_PRECEDENCE_PAIRS:
                if geosite == spec:
                    for idx, r in enumerate(routes):
                        if isinstance(r, dict) and r.get("geosite") == broad:
                            insert_idx = idx
                            break
            # 2) Otherwise insert before geolocation-!cn / cn catch-all
            if insert_idx is None:
                for idx, r in enumerate(routes):
                    if isinstance(r, dict) and r.get("geosite") in CATCH_ALL_GEOSITES:
                        insert_idx = idx
                        break
            if insert_idx is None:
                insert_idx = len(routes)
        insert_idx = max(0, min(len(routes), int(insert_idx)))
        routes.insert(insert_idx, new_rule)
        return updated, {
            "action": "new_geosite",
            "rule_index": insert_idx,
            "rule": new_rule,
        }

    raise ValueError(f"Unsupported quick-add mode: {mode}")
