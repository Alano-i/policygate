"""Single Source of Truth for version-gated sing-box kernel capabilities.

Centralizes:
- SemVer parsing (including prerelease markers such as `1.15.0-beta.1`)
- `sing-box version` output parser (version + `Tags:` list)
- Authoritative `CAPABILITY_REGISTRY` covering Tier A (`auto_compat`),
  Tier B (`auto_optimize`, default OFF), and Tier C (`user_feature`)
- `KernelCapabilityResolver` with dual-driver (`native_agent` / `legacy_ssh`)
  probing, Clash API `/version` fallback, `client_only` 1.12 safe baseline +
  manual override, TTL memory cache, and `DATA_DIR/cache/gateway_kernel.json`
  disk snapshot persistence.
"""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import threading
import time
import uuid
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import httpx

logger = logging.getLogger("policy-panel.kernel_capabilities")

SAFE_BASELINE_VERSION = "1.12.0"
NATIVE_AGENT_TTL_SEC = 30.0
LEGACY_SSH_TTL_SEC = 60.0

TIER_B_TOGGLE_IDS = frozenset({
    "dns_optimistic",
    "ruleset_initial_path",
})

_SEMVER_RE = re.compile(
    r"(?P<major>\d+)\.(?P<minor>\d+)(?:\.(?P<patch>\d+))?(?:-(?P<pre>[0-9A-Za-z.-]+))?"
)


@dataclass(frozen=True)
class ParsedSemver:
    raw: str
    major: int
    minor: int
    patch: int
    prerelease: str = ""

    @property
    def normalized(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        return f"{base}-{self.prerelease}" if self.prerelease else base

    @property
    def core_tuple(self) -> tuple[int, int, int]:
        return (self.major, self.minor, self.patch)


def parse_semver(raw: str | None) -> ParsedSemver | None:
    """Parse a sing-box SemVer string such as `1.14.9`, `1.15.0-beta.1`, or `v1.12`."""
    text = str(raw or "").strip()
    if not text or text.lower() == "unknown":
        return None
    m = _SEMVER_RE.search(text)
    if not m:
        return None
    major = int(m.group("major"))
    minor = int(m.group("minor"))
    patch = int(m.group("patch")) if m.group("patch") is not None else 0
    pre = str(m.group("pre") or "").strip()
    return ParsedSemver(
        raw=m.group(0),
        major=major,
        minor=minor,
        patch=patch,
        prerelease=pre,
    )


def version_gte(actual: ParsedSemver | None, minimum: str) -> bool:
    """Compare `(major, minor, patch)` strictly; prerelease matches its target major.minor.patch."""
    if actual is None:
        return False
    min_ver = parse_semver(minimum)
    if min_ver is None:
        return False
    return actual.core_tuple >= min_ver.core_tuple


def version_to_profile(ver: ParsedSemver | None) -> str:
    """Map a parsed SemVer into PolicyGate's canonical sing-box profile string."""
    if ver is None:
        return "v1.12"
    maj, min_v = ver.major, ver.minor
    if maj > 1 or (maj == 1 and min_v > 14):
        return "v1.14+"
    if maj == 1 and min_v == 14:
        return "v1.14"
    if maj == 1 and min_v == 13:
        return "v1.13"
    if maj == 1 and min_v == 12:
        return "v1.12"
    if maj == 1 and min_v == 11:
        return "v1.11"
    return "legacy"


def parse_clash_api_singbox_version(data: Any) -> str | None:
    """Both sing-box and Mihomo can report meta=true. Require the product prefix."""
    if not isinstance(data, dict):
        return None
    raw_ver = str(data.get("version") or "").strip()
    match = re.fullmatch(r"sing-box\s+(?:version\s+)?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)", raw_ver, re.I)
    return match[1] if match else None


def parse_singbox_version_output(raw: str) -> dict[str, Any]:
    """Parse full `sing-box version` stdout into version, tags, and tags_known."""
    trimmed = str(raw or "").strip()
    version: str | None = None
    tags: list[str] = []
    tags_line_seen = False

    for line in trimmed.splitlines():
        ln = line.strip()
        lower = ln.lower()
        match = re.fullmatch(r"sing-box version\s+(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)", ln, re.I)
        if match and version is None:
            parsed = parse_semver(match[1])
            if parsed is not None:
                version = parsed.normalized
        elif lower.startswith("tags:"):
            tags_line_seen = True
            raw_tags = ln[len("tags:"):].strip()
            for part in raw_tags.split(","):
                t = part.strip()
                if t and t not in tags:
                    tags.append(t)

    return {
        "version": version,
        "raw": trimmed,
        "tags": tags,
        "tags_known": bool(tags_line_seen),
    }


@dataclass(frozen=True)
class CapabilitySpec:
    id: str
    category: str  # compat | dns | routing | ruleset | protocol | transport
    mode: str  # auto_compat | auto_optimize | user_feature
    title: str
    description: str
    min_version: str
    required_tags: tuple[str, ...] = ()
    required_runtime: tuple[str, ...] = ()
    downgrade_behavior: str = "omit_safely"  # omit_safely | fallback | block_with_warning
    requires_label: str = ""
    schema_verified: bool = True
    recommended_label: str = ""


CAPABILITY_REGISTRY: tuple[CapabilitySpec, ...] = (
    # ---------------- Tier A: Auto Syntax Compat (9 items, always automatic) ----------------
    CapabilitySpec(
        id="rule_actions",
        category="compat",
        mode="auto_compat",
        title="路由规则动作（Rule Actions）",
        description="路由规则使用 action: hijack-dns / sniff / reject 替代旧版出站式写法。",
        min_version="1.11.0",
        downgrade_behavior="fallback",
        requires_label="sing-box >= 1.11.0",
    ),
    CapabilitySpec(
        id="tun_address_array",
        category="compat",
        mode="auto_compat",
        title="TUN 地址数组语法",
        description="TUN 入站使用 address 数组，低于 1.11 自动兼容拆回 inet4_address / inet6_address。",
        min_version="1.11.0",
        downgrade_behavior="fallback",
        requires_label="sing-box >= 1.11.0",
    ),
    CapabilitySpec(
        id="typed_dns_servers",
        category="compat",
        mode="auto_compat",
        title="强类型 DNS 服务器对象",
        description="DNS 服务器使用 1.12+ 强类型对象格式（type: udp / https / tls）。",
        min_version="1.12.0",
        downgrade_behavior="block_with_warning",
        requires_label="sing-box >= 1.12.0",
    ),
    CapabilitySpec(
        id="default_domain_resolver",
        category="compat",
        mode="auto_compat",
        title="默认域名解析器（default_domain_resolver）",
        description="自动注入 route.default_domain_resolver 供节点域名与直连出站解析使用。",
        min_version="1.12.0",
        downgrade_behavior="omit_safely",
        requires_label="sing-box >= 1.12.0",
    ),
    CapabilitySpec(
        id="legacy_inbound_fields_removed",
        category="compat",
        mode="auto_compat",
        title="1.13+ 入站遗留字段自动迁移",
        description="自动剥离入站已移除的 sniff / domain_strategy 字段并补入 sniff 路由规则动作。",
        min_version="1.13.0",
        downgrade_behavior="fallback",
        requires_label="sing-box >= 1.13.0",
    ),
    CapabilitySpec(
        id="legacy_outbound_fields_removed",
        category="compat",
        mode="auto_compat",
        title="1.13+ 出站遗留字段自动迁移",
        description="自动移除已废弃的 dns 出站类型及 direct/block 上的旧 domain_strategy。",
        min_version="1.13.0",
        downgrade_behavior="fallback",
        requires_label="sing-box >= 1.13.0",
    ),
    CapabilitySpec(
        id="legacy_domain_strategy_removed",
        category="compat",
        mode="auto_compat",
        title="1.14+ 节点 domain_strategy 自动迁移",
        description="将代理节点上的 domain_strategy 自动迁移为 domain_resolver 对象语法。",
        min_version="1.14.0",
        downgrade_behavior="fallback",
        requires_label="sing-box >= 1.14.0",
    ),
    CapabilitySpec(
        id="legacy_dns_outbound_rule_removed",
        category="compat",
        mode="auto_compat",
        title="1.14+ DNS outbound 规则自动剥离",
        description="自动清理 dns.rules[] 中已在 1.14 移除的 outbound 匹配项。",
        min_version="1.14.0",
        downgrade_behavior="fallback",
        requires_label="sing-box >= 1.14.0",
    ),
    CapabilitySpec(
        id="store_rdrc_deprecated",
        category="compat",
        mode="auto_compat",
        title="1.14+ cache_file 废弃字段静默清理",
        description="自动剥离 experimental.cache_file.store_rdrc 与 rdrc_timeout，消除 1.14 弃用告警。",
        min_version="1.14.0",
        downgrade_behavior="omit_safely",
        requires_label="sing-box >= 1.14.0",
    ),
    # ---------------- Tier B: Opt-In Optimizations (2 items, default OFF) ----------------
    CapabilitySpec(
        id="dns_optimistic",
        category="dns",
        mode="auto_optimize",
        title="DNS 乐观缓存（Optimistic Cache）",
        description="缓存过期但在宽限期内立即返回旧记录并后台异步刷新，降低解析尾延迟。",
        min_version="1.14.0",
        downgrade_behavior="omit_safely",
        requires_label="sing-box >= 1.14.0",
        recommended_label="1.14+ 推荐开启",
    ),
    CapabilitySpec(
        id="ruleset_initial_path",
        category="ruleset",
        mode="auto_optimize",
        title="规则集冷启动本地预置（initial_path）",
        description="为远程规则集提供本地 .srs 种子文件，加速网关冷启动并在离线时兜底。",
        min_version="1.14.0",
        required_runtime=("ruleset_seed_dir_ready",),
        downgrade_behavior="omit_safely",
        requires_label="sing-box >= 1.14.0 · 需本地种子目录",
    ),
    # ---------------- Tier C: User-Facing Version-Gated Features (10 items) ----------------
    CapabilitySpec(
        id="dial_tcp_keep_alive",
        category="transport",
        mode="user_feature",
        title="TCP Keep-Alive 拨号调优",
        description="支持按需透传出站 tcp_keep_alive / tcp_keep_alive_interval 高级拨号参数。",
        min_version="1.13.0",
        downgrade_behavior="omit_safely",
        requires_label="sing-box >= 1.13.0",
    ),
    CapabilitySpec(
        id="dns_timeout",
        category="dns",
        mode="user_feature",
        title="DNS 全局与规则级超时控制",
        description="允许在 1.14+ 中透传 dns.timeout 与规则级超时，避免上游异常时长时间阻塞。",
        min_version="1.14.0",
        downgrade_behavior="omit_safely",
        requires_label="sing-box >= 1.14.0",
        recommended_label="请前往「DNS 管理」设置具体超时值",
    ),
    CapabilitySpec(
        id="dns_evaluate",
        category="dns",
        mode="user_feature",
        title="DNS 响应评估防污染（evaluate / race）",
        description="支持 1.14+ evaluate / match_response / respond 流水线，实现 RealIP 国内优先防污染。",
        min_version="1.14.0",
        downgrade_behavior="fallback",
        requires_label="sing-box >= 1.14.0",
    ),
    CapabilitySpec(
        id="source_mac_rule",
        category="routing",
        mode="user_feature",
        title="按局域网设备 MAC 分流",
        description="通过邻居表按终端 MAC 地址匹配路由与 DNS 规则，仅在同二层旁路由拓扑下可靠生效。",
        min_version="1.14.0",
        required_runtime=("same_l2_neighbor",),
        downgrade_behavior="fallback",
        requires_label="sing-box >= 1.14.0 · 仅旁路由 L2",
    ),
    CapabilitySpec(
        id="source_hostname_rule",
        category="routing",
        mode="user_feature",
        title="按设备主机名分流（source_hostname）",
        description="结合 DHCP 租约文件按局域网终端主机名进行分流匹配。",
        min_version="1.14.0",
        required_runtime=("dhcp_lease_source",),
        downgrade_behavior="fallback",
        requires_label="sing-box >= 1.14.0 · 需 DHCP 租约源",
    ),
    CapabilitySpec(
        id="hysteria2_v114",
        category="protocol",
        mode="user_feature",
        title="Hysteria2 1.14 增强参数",
        description="支持 bbr_profile、hop_interval_max 与伪装包长参数，低于 1.14 发布时自动安全剥离。",
        min_version="1.14.0",
        required_tags=("with_quic",),
        downgrade_behavior="omit_safely",
        requires_label="sing-box >= 1.14.0 · with_quic",
    ),
    CapabilitySpec(
        id="snell_outbound",
        category="protocol",
        mode="user_feature",
        title="Snell 出站协议（v4 / v6）",
        description="原生支持 Snell 节点，打通 Surge 与 sing-box 1.14+ 节点共用。",
        min_version="1.14.0",
        downgrade_behavior="fallback",
        requires_label="sing-box >= 1.14.0",
    ),
    CapabilitySpec(
        id="naive_outbound",
        category="protocol",
        mode="user_feature",
        title="NaiveProxy 出站协议",
        description="需要编译标签 with_naive_outbound 及运行环境 libcronet.so 支持。",
        min_version="1.13.0",
        required_tags=("with_naive_outbound",),
        required_runtime=("libcronet",),
        downgrade_behavior="fallback",
        requires_label="sing-box >= 1.13.0 · with_naive_outbound · 需 libcronet.so",
    ),
    CapabilitySpec(
        id="icmp_proxy",
        category="routing",
        mode="user_feature",
        title="ICMP 代理与响应控制",
        description="支持 network: icmp 规则与 reject reply / bridge 出站，仅在 TUN L3 入站下可用。",
        min_version="1.13.0",
        required_runtime=("l3_inbound",),
        downgrade_behavior="omit_safely",
        requires_label="sing-box >= 1.13.0 · 需 TUN 入站",
    ),
    CapabilitySpec(
        id="tls_ktls",
        category="transport",
        mode="user_feature",
        title="Linux kTLS 硬件加速（实验性）",
        description="支持出站 tls.kernel_tx（仅建议纯 TCP+TLS 节点），依赖宿主机内核加载 tls 模块。",
        min_version="1.13.0",
        required_runtime=("linux_ktls_module",),
        downgrade_behavior="omit_safely",
        requires_label="sing-box >= 1.13.0 · 需内核 tls 模块",
    ),
)

CAPABILITY_BY_ID: dict[str, CapabilitySpec] = {c.id: c for c in CAPABILITY_REGISTRY}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp-{uuid.uuid4().hex[:8]}")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _eval_runtime_precondition(
    req: str,
    *,
    deployment_mode: str,
    network_mode: str,
    proxy_engine: str,
    runtime_hints: dict[str, Any],
) -> tuple[bool, str, str]:
    """Evaluate a single runtime precondition. Returns (ok, reason_code, reason_text)."""
    if req == "same_l2_neighbor":
        if deployment_mode == "client_only":
            return False, "topology_incompatible", "纯客户端订阅模式下无局域网二层邻居表"
        if network_mode == "side_router":
            return True, "ok", ""
        if network_mode == "pbr_return":
            return (
                False,
                "topology_incompatible",
                "当前 pbr_return 跨三层转发模式下无法获取终端真实 MAC，建议使用源 IP 规则",
            )
        if network_mode == "none":
            return False, "topology_incompatible", "当前网关未启用数据面转发，无法获取局域网终端 MAC"
        if deployment_mode == "side_router":
            return True, "ok", ""
        return (
            False,
            "topology_incompatible",
            "当前为跨三层策略路由模式（pbr_router），无法直接获取终端真实 MAC，建议使用源 IP 规则",
        )

    if req == "dhcp_lease_source":
        if bool(runtime_hints.get("dhcp_lease_files_ready")):
            return True, "ok", ""
        return False, "runtime_unmet", "网关尚未配置或挂载 DHCP 租约文件源"

    if req == "libcronet":
        if bool(runtime_hints.get("has_libcronet")):
            return True, "ok", ""
        return (
            False,
            "runtime_unmet",
            "运行环境未检测到 libcronet.so（purego 模式下启动 NaiveProxy 会失败）",
        )

    if req == "l3_inbound":
        if str(proxy_engine or "").strip().lower() == "tun":
            return True, "ok", ""
        return (
            False,
            "runtime_unmet",
            "需 TUN L3 入站（当前 TProxy 模式仅拦截 TCP/UDP，内核不向其投递 ICMP）",
        )

    if req == "linux_ktls_module":
        if bool(runtime_hints.get("kernel_tls_module")):
            return True, "ok", ""
        return False, "runtime_unmet", "未检测到宿主机已加载 Linux 内核 tls 模块（modprobe tls）"

    if req == "ruleset_seed_dir_ready":
        if bool(runtime_hints.get("ruleset_seed_dir_ready")):
            return True, "ok", ""
        return False, "runtime_unmet", "网关侧尚未就绪本地 .srs 规则集预置目录"

    return False, "runtime_unmet", f"运行前提 {req} 未满足"


def evaluate_capabilities(
    *,
    effective_version: str,
    tags: list[str],
    tags_known: bool,
    deployment_mode: str,
    network_mode: str,
    proxy_engine: str,
    runtime_hints: dict[str, Any] | None = None,
    feature_toggles: dict[str, bool] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, bool], dict[str, int]]:
    """Evaluate all capabilities in CAPABILITY_REGISTRY against target facts and user toggles."""
    parsed = parse_semver(effective_version)
    normalized_tags = {str(t).strip().lower() for t in (tags or []) if str(t).strip()}
    hints = runtime_hints if isinstance(runtime_hints, dict) else {}
    toggles = feature_toggles if isinstance(feature_toggles, dict) else {}

    items: list[dict[str, Any]] = []
    effective_map: dict[str, bool] = {}

    tier_a_active = 0
    tier_b_supported = 0
    tier_b_enabled = 0
    tier_c_supported = 0
    tier_c_total = 0
    locked_count = 0

    for spec in CAPABILITY_REGISTRY:
        ver_ok = version_gte(parsed, spec.min_version)

        # Tags evaluation
        missing_tags: list[str] = []
        if not spec.required_tags:
            tags_ok = True
        elif not tags_known:
            tags_ok = False
            missing_tags = list(spec.required_tags)
        else:
            missing_tags = [t for t in spec.required_tags if t.lower() not in normalized_tags]
            tags_ok = len(missing_tags) == 0

        # Runtime / topology preconditions evaluation
        runtime_ok = True
        rt_reason_code = "ok"
        rt_reason_text = ""
        for req in spec.required_runtime:
            ok_req, code_req, msg_req = _eval_runtime_precondition(
                req,
                deployment_mode=deployment_mode,
                network_mode=network_mode,
                proxy_engine=proxy_engine,
                runtime_hints=hints,
            )
            if not ok_req:
                runtime_ok = False
                rt_reason_code = code_req
                rt_reason_text = msg_req
                break

        supported = bool(ver_ok and tags_ok and runtime_ok)

        user_enabled: bool | None
        if spec.mode == "auto_compat":
            user_enabled = None
            effective_enabled = supported
        elif spec.mode == "auto_optimize":
            user_enabled = bool(toggles.get(spec.id, False))
            effective_enabled = bool(supported and user_enabled)
        else:
            user_enabled = None
            effective_enabled = supported

        # Reason code & Chinese message (priority: version -> tags -> runtime -> user toggle -> ok)
        if parsed is None:
            reason_code = "kernel_unknown"
            reason = "尚未识别目标 sing-box 内核版本"
        elif not ver_ok:
            reason_code = "version_too_low"
            reason = f"当前目标内核 {parsed.normalized} 低于最低要求 {spec.min_version}"
        elif not tags_ok:
            reason_code = "missing_tags"
            tags_str = ", ".join(missing_tags)
            if not tags_known:
                reason = f"编译标签未知（无法确认包含 {tags_str}），建议配置 SSH 或升级原生网关核验"
            else:
                reason = f"目标内核缺少编译标签 {tags_str}"
        elif not runtime_ok:
            reason_code = rt_reason_code
            reason = rt_reason_text
        elif spec.mode == "auto_optimize" and not user_enabled:
            reason_code = "disabled_by_user"
            reason = f"目标内核 {parsed.normalized} 已支持，当前默认关闭（可在系统设置一键开启）"
        else:
            reason_code = "ok"
            pre_note = "（预发布版本）" if parsed.prerelease else ""
            reason = f"目标内核 sing-box {parsed.normalized}{pre_note} 已满足全部条件"

        if spec.mode == "auto_compat":
            if effective_enabled:
                tier_a_active += 1
        elif spec.mode == "auto_optimize":
            if supported:
                tier_b_supported += 1
            if effective_enabled:
                tier_b_enabled += 1
        else:
            tier_c_total += 1
            if supported:
                tier_c_supported += 1
            else:
                locked_count += 1

        effective_map[spec.id] = effective_enabled
        items.append({
            "id": spec.id,
            "category": spec.category,
            "mode": spec.mode,
            "title": spec.title,
            "description": spec.description,
            "min_version": spec.min_version,
            "required_tags": list(spec.required_tags),
            "required_runtime": list(spec.required_runtime),
            "supported": supported,
            "version_supported": ver_ok,
            "tags_supported": tags_ok,
            "runtime_supported": runtime_ok,
            "user_enabled": user_enabled,
            "effective_enabled": effective_enabled,
            "reason_code": reason_code,
            "reason": reason,
            "requires_label": spec.requires_label or f"sing-box >= {spec.min_version}",
            "recommended_label": spec.recommended_label,
            "downgrade_behavior": spec.downgrade_behavior,
            "schema_verified": spec.schema_verified,
        })

    summary = {
        "tier_a_active": tier_a_active,
        "tier_b_supported": tier_b_supported,
        "tier_b_enabled": tier_b_enabled,
        "tier_c_supported": tier_c_supported,
        "tier_c_total": tier_c_total,
        "locked_count": locked_count,
    }
    return items, effective_map, summary


def _probe_local_singbox_version(settings: Any) -> str:
    if settings is None or not hasattr(settings, "has_singbox") or not settings.has_singbox():
        return ""
    try:
        proc = subprocess.run(
            [settings.singbox_bin, "version"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout:
            return parse_singbox_version_output(proc.stdout)["version"] or ""
    except Exception:
        pass
    return ""


class KernelCapabilityResolver:
    """Thread-safe resolver with TTL memory cache + disk snapshot persistence."""

    def __init__(
        self,
        settings: Any,
        runtime_settings: Any,
        gateway_driver_getter: Callable[[], Any],
        *,
        data_dir: Path | None = None,
    ) -> None:
        self.settings = settings
        self.runtime_settings = runtime_settings
        self._get_driver = gateway_driver_getter
        base_data_dir = Path(data_dir) if data_dir is not None else Path(settings.data_dir)
        self.cache_path = base_data_dir / "cache" / "gateway_kernel.json"
        self._lock = threading.Lock()
        self._mem_probe: dict[str, Any] | None = None
        self._mem_mono: float = 0.0
        self._local_ver_checked: bool = False
        self._local_ver_cache: str = ""

    def _local_panel_version(self) -> str:
        with self._lock:
            if not self._local_ver_checked:
                self._local_ver_cache = _probe_local_singbox_version(self.settings)
                self._local_ver_checked = True
            return self._local_ver_cache

    def _current_context(self, driver: Any = None, *, freeze: bool = True) -> dict[str, Any]:
        if driver is None:
            driver = self._get_driver()
            if freeze and hasattr(driver, "frozen"):
                driver = driver.frozen()
        rt = getattr(driver, "runtime_settings", None) or self.runtime_settings
        deployment_mode = rt.deployment_mode() if rt is not None else "pbr_router"
        driver_name = getattr(driver, "driver_name", None) or (
            rt.effective_gateway_driver() if rt is not None else "legacy_ssh"
        )
        version_override = rt.target_singbox_version() if rt is not None else "auto"
        feature_toggles = rt.kernel_feature_toggles() if rt is not None else {}

        if deployment_mode == "client_only":
            endpoint = "client_only"
        elif driver_name == "native_agent":
            endpoint = str(getattr(driver, "control_endpoint", "") or "")
        else:
            ssh_target = str(getattr(driver, "router_ssh", "") or "")
            base_url = str(getattr(driver, "base_url", "") or "")
            endpoint = f"{ssh_target}|{base_url}"

        return {
            "driver": driver,
            "generation": getattr(rt, "generation", 0),
            "driver_name": driver_name,
            "deployment_mode": deployment_mode,
            "endpoint": endpoint,
            "cache_key": f"{driver_name}::{endpoint}",
            "version_override": version_override,
            "feature_toggles": feature_toggles,
            "ttl": NATIVE_AGENT_TTL_SEC if driver_name == "native_agent" else LEGACY_SSH_TTL_SEC,
        }

    def invalidate(self) -> None:
        with self._lock:
            self._mem_probe = None
            self._mem_mono = 0.0

    def _load_disk_probe(self, expected_cache_key: str) -> dict[str, Any] | None:
        if not self.cache_path.is_file():
            return None
        try:
            raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and raw.get("cache_key") == expected_cache_key:
                return raw
        except Exception:
            return None
        return None

    def _save_disk_probe(self, probe: dict[str, Any]) -> None:
        try:
            _atomic_write_json(self.cache_path, probe)
        except Exception as exc:
            logger.debug("Failed to persist gateway kernel cache: %s", exc)

    def record_probe(
        self,
        *,
        version: str | None,
        source: str,
        tags: list[str] | None = None,
        tags_known: bool = False,
        network_mode: str | None = None,
        proxy_engine: str | None = None,
        runtime_hints: dict[str, Any] | None = None,
        driver_name: str | None = None,
        endpoint: str | None = None,
        settings_generation: int | None = None,
    ) -> None:
        """Record an externally acquired live probe result (e.g. from settings test or runtime overview)."""
        parsed = parse_semver(version)
        if parsed is None:
            return
        clean_tags = [str(t).strip() for t in (tags or []) if str(t).strip()]

        with getattr(self.runtime_settings, "lock", nullcontext()), self._lock:
            current = self._current_context(freeze=False)
            eff_driver = driver_name or current["driver_name"]
            eff_endpoint = endpoint if endpoint is not None else current["endpoint"]
            cache_key = f"{eff_driver}::{eff_endpoint}"
            if (cache_key != current["cache_key"] or
                    (settings_generation is not None and settings_generation != current["generation"])):
                return
            probe = {
                "cache_key": cache_key,
                "driver": eff_driver,
                "endpoint": eff_endpoint,
                "source": source,
                "detected_version": parsed.normalized,
                "tags": clean_tags,
                "tags_known": bool(tags_known),
                "network_mode": (str(network_mode).strip() if network_mode else None),
                "proxy_engine": (str(proxy_engine).strip() if proxy_engine else None),
                "runtime_hints": dict(runtime_hints or {}),
                "probed_at": _utc_now_iso(),
                "probed_epoch": time.time(),
            }
            previous = self._mem_probe
            if not previous or previous["cache_key"] != cache_key:
                previous = self._load_disk_probe(cache_key)
            if previous and previous.get("detected_version") == parsed.normalized:
                if not clean_tags and previous.get("tags_known"):
                    probe["tags"] = previous.get("tags", [])
                    probe["tags_known"] = True
                    probe["source"] = previous["source"]
                for key in ("network_mode", "proxy_engine"):
                    probe[key] = probe[key] or previous.get(key)
                probe["runtime_hints"] = {**(previous.get("runtime_hints") or {}), **probe["runtime_hints"]}
            self._mem_probe = probe
            self._mem_mono = time.monotonic()
            self._save_disk_probe(probe)

    def _probe_clash_api_version(self, driver: Any) -> tuple[str | None, str | None]:
        base_url = str(getattr(driver, "base_url", "") or "").strip()
        if not base_url:
            return None, "未配置网关 Clash API 地址"
        headers = driver.get_clash_headers() if hasattr(driver, "get_clash_headers") else {}
        url = driver.build_http_url("version") if hasattr(driver, "build_http_url") else f"{base_url.rstrip('/')}/version"
        try:
            with httpx.Client(timeout=2.5, trust_env=False) as client:
                resp = client.get(url, headers=headers)
            if resp.status_code == 200:
                data = resp.json() if resp.content else {}
                version = parse_clash_api_singbox_version(data)
                if version:
                    return version, None
                return None, "网关 /version 未返回有效 sing-box 版本号"
            return None, f"网关 /version 返回 HTTP {resp.status_code}"
        except Exception as exc:
            return None, f"Clash API /version 探测失败：{exc}"

    def _do_live_probe(self, ctx: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        driver = ctx["driver"]
        driver_name = ctx["driver_name"]
        cache_key = ctx["cache_key"]
        endpoint = ctx["endpoint"]

        if driver is None:
            return None, "网关驱动未初始化"

        if driver_name == "native_agent":
            if not getattr(driver, "control_available", False) or not hasattr(driver, "get_gateway_info"):
                return None, "未配置原生网关控制口"
            try:
                info = driver.get_gateway_info()
            except Exception as exc:
                return None, f"原生网关控制口探测异常：{exc}"
            if not isinstance(info, dict) or not info.get("ok"):
                return None, str((info or {}).get("error") or "无法连接原生网关控制口")
            singbox_info = info.get("singbox") if isinstance(info.get("singbox"), dict) else {}
            parsed = parse_semver(singbox_info.get("version"))
            if parsed is None:
                return None, "原生网关未返回有效 sing-box 版本号"
            raw_tags = singbox_info.get("tags")
            tags = [str(t).strip() for t in raw_tags if str(t).strip()] if isinstance(raw_tags, list) else []
            rt_hints = singbox_info.get("runtime")
            if not isinstance(rt_hints, dict):
                top_rt = info.get("runtime")
                rt_hints = top_rt if isinstance(top_rt, dict) else {}
            probe = {
                "cache_key": cache_key,
                "driver": driver_name,
                "endpoint": endpoint,
                "source": "native_agent_live",
                "detected_version": parsed.normalized,
                "tags": tags,
                "tags_known": True,
                "network_mode": str(info.get("network_mode") or "").strip() or None,
                "proxy_engine": str(info.get("proxy_engine") or "").strip() or None,
                "runtime_hints": dict(rt_hints),
                "probed_at": _utc_now_iso(),
                "probed_epoch": time.time(),
            }
            return probe, None

        # legacy_ssh path: prefer SSH full `sing-box version`, fallback to Clash API `/version`
        ssh_err: str | None = None
        if getattr(driver, "ssh_available", False) and hasattr(driver, "probe_singbox_version"):
            try:
                ssh_res = driver.probe_singbox_version()
            except Exception as exc:
                ssh_res = {"ok": False, "error": str(exc)}
            if isinstance(ssh_res, dict) and ssh_res.get("ok"):
                parsed = parse_semver(ssh_res.get("version"))
                if parsed is not None:
                    raw_tags = ssh_res.get("tags")
                    tags = [str(t).strip() for t in raw_tags if str(t).strip()] if isinstance(raw_tags, list) else []
                    probe = {
                        "cache_key": cache_key,
                        "driver": driver_name,
                        "endpoint": endpoint,
                        "source": "legacy_ssh_live",
                        "detected_version": parsed.normalized,
                        "tags": tags,
                        "tags_known": bool(ssh_res.get("tags_known", False)),
                        "network_mode": None,
                        "proxy_engine": None,
                        "runtime_hints": {},
                        "probed_at": _utc_now_iso(),
                        "probed_epoch": time.time(),
                    }
                    return probe, None
            ssh_err = str((ssh_res or {}).get("error") or "SSH 探测 sing-box 版本失败")

        ver_str, clash_err = self._probe_clash_api_version(driver)
        if ver_str:
            probe = {
                "cache_key": cache_key,
                "driver": driver_name,
                "endpoint": endpoint,
                "source": "clash_api_version",
                "detected_version": ver_str,
                "tags": [],
                "tags_known": False,
                "network_mode": None,
                "proxy_engine": None,
                "runtime_hints": {},
                "probed_at": _utc_now_iso(),
                "probed_epoch": time.time(),
            }
            return probe, None

        combined_err = ssh_err or clash_err or "未配置网关 SSH 或 Clash API 地址"
        return None, combined_err

    def _can_fast_local_uds_probe(self, ctx: dict[str, Any]) -> bool:
        if ctx["driver_name"] != "native_agent" or ctx["deployment_mode"] == "client_only":
            return False
        driver = ctx["driver"]
        if driver is None or not getattr(driver, "control_available", False):
            return False
        if hasattr(driver, "_use_http_control") and driver._use_http_control():
            return False
        sock = str(getattr(driver, "control_socket", "") or "").strip()
        if not sock:
            return False
        try:
            return Path(sock).exists()
        except OSError:
            return False

    def _infer_topology(
        self,
        deployment_mode: str,
        probe: dict[str, Any] | None,
        overlay: dict[str, Any] | None = None,
    ) -> tuple[str, str]:
        net_mode = str((probe or {}).get("network_mode") or "").strip().lower()
        if not net_mode:
            if deployment_mode == "side_router":
                net_mode = "side_router"
            elif deployment_mode == "client_only":
                net_mode = "none"
            else:
                net_mode = "pbr_return"

        engine = str((probe or {}).get("proxy_engine") or "").strip().lower()
        if not engine:
            # Check singbox-overlay.json proxy_engine hint if available
            try:
                store = getattr(self.runtime_settings, "store", None)
                if overlay is not None or store is not None:
                    ov = overlay if overlay is not None else store.load_singbox_overlay() or {}
                    if isinstance(ov, dict):
                        ov_engine = str(ov.get("proxy_engine") or "").strip().lower()
                        if ov_engine in {"tproxy", "tun"}:
                            engine = ov_engine
                        elif any(
                            isinstance(ib, dict) and str(ib.get("type") or "").lower() == "tun"
                            for ib in (ov.get("inbounds") or [])
                        ):
                            engine = "tun"
            except Exception:
                pass
        if not engine:
            engine = "none" if deployment_mode == "client_only" else "tproxy"
        return net_mode, engine

    def resolve(
        self,
        *,
        refresh: bool = False,
        allow_probe: bool = True,
        driver: Any = None,
        overlay: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Resolve complete unified capability matrix snapshot."""
        ctx = self._current_context(driver)
        driver_name = ctx["driver_name"]
        deployment_mode = ctx["deployment_mode"]
        cache_key = ctx["cache_key"]
        version_override = ctx["version_override"]
        feature_toggles = ctx["feature_toggles"]
        ttl = ctx["ttl"]

        probe: dict[str, Any] | None = None
        stale = False
        probe_error: str | None = None

        if deployment_mode != "client_only":
            # 1. Check in-memory cache
            now_mono = time.monotonic()
            with self._lock:
                if (
                    not refresh
                    and self._mem_probe is not None
                    and self._mem_probe.get("cache_key") == cache_key
                    and (now_mono - self._mem_mono) < ttl
                ):
                    probe = dict(self._mem_probe)

            # 2. Live probe when permitted (or fast local UDS probe)
            if probe is None and (allow_probe or self._can_fast_local_uds_probe(ctx)):
                live_probe, probe_error = self._do_live_probe(ctx)
                if live_probe is not None:
                    probe = live_probe
                    self.record_probe(
                        version=probe["detected_version"], source=probe["source"],
                        tags=probe["tags"], tags_known=probe["tags_known"],
                        network_mode=probe.get("network_mode"), proxy_engine=probe.get("proxy_engine"),
                        runtime_hints=probe.get("runtime_hints"), driver_name=driver_name,
                        endpoint=ctx["endpoint"], settings_generation=ctx["generation"],
                    )

            # 3. Fallback to matching disk snapshot (marked stale if expired or live probe failed)
            if probe is None:
                disk_probe = self._load_disk_probe(cache_key)
                if disk_probe is not None:
                    probe = disk_probe
                    probed_epoch = float(disk_probe.get("probed_epoch") or 0.0)
                    age = max(0.0, time.time() - probed_epoch) if probed_epoch > 0 else ttl + 1.0
                    stale = bool(probe_error is not None or age >= ttl)

        detected_version = str(probe.get("detected_version") or "").strip() if probe else None
        detected_version = detected_version or None
        tags = list(probe.get("tags") or []) if probe else []
        tags_known = bool(probe.get("tags_known", False)) if probe else False
        runtime_hints = dict(probe.get("runtime_hints") or {}) if probe else {}
        probed_at = str(probe.get("probed_at") or "").strip() or None if probe else None

        # Determine effective_version and source
        if version_override in {"1.12", "1.13", "1.14"}:
            effective_version = f"{version_override}.0"
            source = "manual_override"
            stale = False
        elif deployment_mode == "client_only":
            effective_version = SAFE_BASELINE_VERSION
            source = "safe_baseline_112"
            tags = []
            tags_known = False
            stale = False
        elif detected_version:
            effective_version = detected_version
            source = str(probe.get("source") or "native_agent_live") if probe else "safe_baseline_112"
        else:
            effective_version = SAFE_BASELINE_VERSION
            source = "safe_baseline_112"
            tags = []
            tags_known = False

        parsed_eff = parse_semver(effective_version) or parse_semver(SAFE_BASELINE_VERSION)
        assert parsed_eff is not None
        effective_profile = version_to_profile(parsed_eff)
        network_mode, proxy_engine = self._infer_topology(deployment_mode, probe, overlay)

        capabilities, effective_map, summary = evaluate_capabilities(
            effective_version=parsed_eff.normalized,
            tags=tags,
            tags_known=tags_known,
            deployment_mode=deployment_mode,
            network_mode=network_mode,
            proxy_engine=proxy_engine,
            runtime_hints=runtime_hints,
            feature_toggles=feature_toggles,
        )

        local_ver = self._local_panel_version()
        local_parsed = parse_semver(local_ver)
        version_mismatch = bool(
            local_parsed is not None
            and (local_parsed.major, local_parsed.minor) != (parsed_eff.major, parsed_eff.minor)
        )

        return {
            "driver": driver_name,
            "deployment_mode": deployment_mode,
            "network_mode": network_mode,
            "proxy_engine": proxy_engine,
            "source": source,
            "stale": stale,
            "probed_at": probed_at,
            "probe_error": probe_error,
            "version_override": version_override,
            "detected_version": detected_version,
            "effective_version": parsed_eff.normalized,
            "effective_profile": effective_profile,
            "prerelease": bool(parsed_eff.prerelease),
            "tags_known": tags_known,
            "tags": tags,
            "runtime_hints": runtime_hints,
            "local_panel_version": local_ver or None,
            "version_mismatch_with_local": version_mismatch,
            "summary": summary,
            "capabilities": capabilities,
            "effective_map": effective_map,
        }

    def build_summary(self, snapshot: dict[str, Any] | None = None) -> dict[str, Any]:
        """Build lightweight non-blocking `gateway_kernel` summary for /api/features & /api/status."""
        snap = snapshot if snapshot is not None else self.resolve(refresh=False, allow_probe=False)
        unlocked = [
            c["id"]
            for c in snap.get("capabilities", [])
            if c.get("mode") in {"auto_optimize", "user_feature"} and c.get("supported")
        ]
        return {
            "driver": snap["driver"],
            "effective_version": snap["effective_version"],
            "effective_profile": snap["effective_profile"],
            "detected_version": snap["detected_version"],
            "version_override": snap["version_override"],
            "source": snap["source"],
            "stale": snap["stale"],
            "tags_known": snap["tags_known"],
            "version_mismatch_with_local": snap["version_mismatch_with_local"],
            "unlocked_features": unlocked,
            "summary": snap["summary"],
        }

    def build_generator_compat(self, snapshot: dict[str, Any] | None = None) -> dict[str, Any]:
        """Build structured compat payload passed to renderer -> render_bridge.js -> generator.js."""
        snap = snapshot if snapshot is not None else self.resolve(refresh=False, allow_probe=False)
        parsed = parse_semver(snap.get("effective_version")) or parse_semver(SAFE_BASELINE_VERSION)
        assert parsed is not None
        return {
            "semver": parsed.normalized,
            "major": parsed.major,
            "minor": parsed.minor,
            "patch": parsed.patch,
            "profile": snap.get("effective_profile") or version_to_profile(parsed),
            "source": snap.get("source") or "safe_baseline_112",
            "stale": bool(snap.get("stale", False)),
            "driver": snap.get("driver") or "legacy_ssh",
            "tags_known": bool(snap.get("tags_known", False)),
            "tags": list(snap.get("tags") or []),
            "features": dict(snap.get("effective_map") or {}),
            "options": {},
        }
