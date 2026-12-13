"""5-step validation, structured diff, and publish pipeline with SSE streaming."""
from __future__ import annotations

import asyncio
import difflib
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncGenerator

import httpx
import yaml

from .compiler import analyze_conflicts, compile_policy
from .config import Settings
from .gateway_driver import GatewayDriver, NativeAgentDriver, create_gateway_driver, redact_secrets
from .kernel_capabilities import KernelCapabilityResolver, parse_singbox_version_output
from .renderer import Renderer
from .store import PolicyStore, canonicalize_policy_yaml


_KERNEL_SOURCE_LABELS: dict[str, str] = {
    "native_agent_live": "原生控制口实时探测",
    "legacy_ssh_live": "SSH 实时探测",
    "clash_api_version": "Clash API /version",
    "manual_override": "系统设置手动指定",
    "safe_baseline_112": "1.12 安全兼容基线",
}


def _format_kernel_source(source: str, stale: bool = False) -> str:
    base = _KERNEL_SOURCE_LABELS.get(source, source or "默认基线")
    return f"{base}（缓存已过期）" if stale else base


def _rule_label(r: dict[str, Any]) -> str:
    return f"{r.get('category') or r.get('tag')} → {r['outbound']}"


def _canonical_yaml_diff(live_yaml: str | None, draft_yaml: str) -> str:
    """Compute unified diff between canonicalized YAML documents, falling back to raw text on parse error."""
    draft_canonical = canonicalize_policy_yaml(draft_yaml)
    if live_yaml:
        live_canonical = canonicalize_policy_yaml(live_yaml)
        if live_canonical is not None and draft_canonical is not None:
            live_text = live_canonical
            draft_text = draft_canonical
        else:
            live_text = live_yaml
            draft_text = draft_yaml
    else:
        live_text = ""
        draft_text = draft_canonical if draft_canonical is not None else draft_yaml

    return "".join(
        difflib.unified_diff(
            live_text.splitlines(keepends=True),
            draft_text.splitlines(keepends=True),
            fromfile="live/policy.yaml",
            tofile="draft/policy.yaml",
            n=3,
        )
    )


def compute_structured_diff(
    draft_rules: dict[str, Any],
    draft_yaml: str,
    live_rules: dict[str, Any] | None,
    live_yaml: str | None,
    rendered_draft: dict[str, str] | None = None,
    live_manifest: dict[str, Any] | None = None,
    live_rendered: dict[str, str] | None = None,
    nodes_changed: bool = False,
) -> dict[str, Any]:
    """Compute structured group/rule/order diff + unified YAML diff + rendered target byte diff."""
    live_r = live_rules or {"groups": [], "rules": [], "final": ""}

    def _groups_map(d: dict[str, Any]) -> dict[str, list[str]]:
        return {g["id"]: list(g.get("children") or []) for g in d.get("groups", [])}

    ga = _groups_map(live_r)
    gb = _groups_map(draft_rules)
    groups_added = [{"id": k, "children": gb[k]} for k in gb if k not in ga]
    groups_removed = [{"id": k, "children": ga[k]} for k in ga if k not in gb]
    groups_changed = [
        {"id": k, "before": ga[k], "after": gb[k]}
        for k in gb
        if k in ga and ga[k] != gb[k]
    ]

    ra = [_rule_label(r) for r in live_r.get("rules", [])]
    rb = [_rule_label(r) for r in draft_rules.get("rules", [])]
    rules_removed = [x for x in ra if x not in rb]
    rules_added = [x for x in rb if x not in ra]
    common_a = [x for x in ra if x in rb]
    common_b = [x for x in rb if x in ra]
    order_changed = common_a != common_b

    final_changed = (
        {"before": live_r.get("final", ""), "after": draft_rules.get("final", "")}
        if live_r.get("final", "") != draft_rules.get("final", "")
        else None
    )

    yaml_diff = _canonical_yaml_diff(live_yaml, draft_yaml)

    live_sizes = (live_manifest or {}).get("sizes") or {}
    live_dev_sizes = (live_manifest or {}).get("device_sizes") or {}
    sizes: dict[str, Any] = {}
    rendered_changed_targets: list[str] = []
    if rendered_draft:
        for tgt in ("singbox", "clash", "surge"):
            sizes[tgt] = {
                "draft": len(rendered_draft.get(tgt, "").encode("utf-8")),
                "live": live_sizes.get(tgt),
            }
        dev_sizes: dict[str, Any] = {}
        for k, content in rendered_draft.items():
            if k.startswith("device:"):
                _, dev_id, tgt = k.split(":", 2)
                dk = f"{dev_id}:{tgt}"
                dev_sizes[dk] = {
                    "draft": len(content.encode("utf-8")),
                    "live": live_dev_sizes.get(dk),
                }
        sizes["devices"] = dev_sizes

        if live_rendered is not None:
            for k, content in rendered_draft.items():
                if live_rendered.get(k) != content:
                    rendered_changed_targets.append(k)

    effective_nodes_changed = bool(nodes_changed or (rendered_changed_targets and not yaml_diff.strip()))
    has_changes = bool(
        live_rules is None
        or groups_added
        or groups_removed
        or groups_changed
        or rules_added
        or rules_removed
        or order_changed
        or final_changed
        or yaml_diff.strip()
        or nodes_changed
        or bool(rendered_changed_targets)
    )

    return {
        "has_changes": has_changes,
        "has_live": live_rules is not None,
        "nodes_changed": effective_nodes_changed,
        "rendered_changed_targets": rendered_changed_targets,
        "groups": {
            "added": groups_added,
            "removed": groups_removed,
            "changed": groups_changed,
        },
        "rules": {
            "added": rules_added,
            "removed": rules_removed,
            "order_changed": order_changed,
        },
        "final_changed": final_changed,
        "yaml_diff": yaml_diff,
        "sizes": sizes,
    }


def summarize_diff_commit_message(diff: dict[str, Any]) -> str:
    """Generate a concise Chinese commit message from a structured policy diff."""
    if not diff or not diff.get("has_changes"):
        return "更新路由策略"
    if not diff.get("has_live"):
        return "初始化发布路由策略"

    parts: list[str] = []
    rules = diff.get("rules") or {}
    r_add = rules.get("added") or []
    r_rem = rules.get("removed") or []
    if len(r_add) == 1 and not r_rem:
        parts.append(f"新增 1 条规则 ({r_add[0]})")
    elif len(r_rem) == 1 and not r_add:
        parts.append(f"移除 1 条规则 ({r_rem[0]})")
    elif r_add or r_rem:
        seg = []
        if r_add:
            seg.append(f"+{len(r_add)}")
        if r_rem:
            seg.append(f"-{len(r_rem)}")
        parts.append(f"{' / '.join(seg)} 规则")

    if rules.get("order_changed") and not (r_add or r_rem):
        parts.append("调整规则顺序")

    groups = diff.get("groups") or {}
    g_add = groups.get("added") or []
    g_rem = groups.get("removed") or []
    g_chg = groups.get("changed") or []
    if g_add or g_rem or g_chg:
        if len(g_chg) == 1 and not g_add and not g_rem:
            parts.append(f"调整场景 {g_chg[0]['id']}")
        else:
            parts.append("调整场景分组")

    if diff.get("final_changed"):
        parts.append(f"修改兜底出口为 {diff['final_changed']['after']}")

    if diff.get("nodes_changed") or (diff.get("rendered_changed_targets") and not (diff.get("yaml_diff") or "").strip()):
        if not parts:
            return "更新代理节点配置"
        parts.append("更新代理节点")

    return "；".join(parts) if parts else "更新路由策略"


async def _check_remote_urls(checks: list[tuple[str, str]]) -> list[tuple[str, str, bool, int]]:
    results: list[tuple[str, str, bool, int]] = []
    if not checks:
        return results

    async with httpx.AsyncClient(follow_redirects=True, timeout=15.0) as client:
        sem = asyncio.Semaphore(8)

        async def _probe(label: str, url: str) -> tuple[str, str, bool, int]:
            async with sem:
                try:
                    resp = await client.head(url)
                    ok = resp.status_code == 200
                    return (label, url, ok, resp.status_code)
                except Exception:
                    return (label, url, False, 0)

        results = list(await asyncio.gather(*(_probe(l, u) for l, u in checks)))
    return results


def _generate_ephemeral_tls_pair(td: Path, singbox_bin: str) -> tuple[Path, Path]:
    """Generate a throwaway self-signed cert/key pair inside temp dir for offline sing-box check."""
    cert_path = td / "ephemeral.crt"
    key_path = td / "ephemeral.key"
    proc = subprocess.run(
        [singbox_bin, "generate", "tls-keypair", "localhost"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode == 0 and "BEGIN CERTIFICATE" in proc.stdout and "BEGIN" in proc.stdout:
        out = proc.stdout
        m_key = re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----", out)
        m_crt = re.search(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----", out)
        if m_key and m_crt:
            key_path.write_text(m_key.group(0) + "\n", encoding="utf-8")
            cert_path.write_text(m_crt.group(0) + "\n", encoding="utf-8")
            return cert_path, key_path
    # Fallback to openssl if available
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", str(key_path), "-out", str(cert_path),
            "-days", "1", "-subj", "/CN=localhost",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    return cert_path, key_path


_SEMVER_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


def _parse_semver_major_minor(raw: str) -> tuple[int, int] | None:
    m = _SEMVER_RE.search(str(raw or ""))
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def _get_local_singbox_version(settings: Settings) -> str:
    if not settings.has_singbox():
        return ""
    try:
        proc = subprocess.run([settings.singbox_bin, "version"], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0 and proc.stdout:
            return parse_singbox_version_output(proc.stdout)["version"] or ""
    except Exception:
        pass
    return ""


def _check_singbox_build_tags(outbounds: list[dict[str, Any]], tags: list[str]) -> list[str]:
    """Detect enabled nodes whose protocol/TLS features require build tags missing from target sing-box."""
    normalized_tags = {str(t).strip().lower() for t in (tags or []) if str(t).strip()}
    if not normalized_tags:
        return []

    quic_nodes: list[str] = []
    utls_nodes: list[str] = []
    wg_nodes: list[str] = []

    for ob in outbounds or []:
        if not isinstance(ob, dict):
            continue
        otype = str(ob.get("type") or "").strip().lower()
        otag = str(ob.get("tag") or otype or "unnamed").strip()
        if otype in {"hysteria2", "hysteria", "tuic"}:
            quic_nodes.append(f"{otag} ({otype})")
        elif otype == "wireguard":
            wg_nodes.append(f"{otag} ({otype})")

        tls = ob.get("tls")
        if isinstance(tls, dict) and tls.get("enabled"):
            utls = tls.get("utls")
            reality = tls.get("reality")
            if (isinstance(utls, dict) and utls.get("enabled")) or (isinstance(reality, dict) and reality.get("enabled")):
                utls_nodes.append(f"{otag} ({otype})")

    warnings: list[str] = []
    if quic_nodes and "with_quic" not in normalized_tags:
        sample = "、".join(quic_nodes[:5]) + (f" 等 {len(quic_nodes)} 个节点" if len(quic_nodes) > 5 else "")
        warnings.append(
            f"目标网关 sing-box 缺少编译标签 with_quic，以下启用节点可能无法正常启动：{sample}"
        )
    if utls_nodes and "with_utls" not in normalized_tags:
        sample = "、".join(utls_nodes[:5]) + (f" 等 {len(utls_nodes)} 个节点" if len(utls_nodes) > 5 else "")
        warnings.append(
            f"目标网关 sing-box 缺少编译标签 with_utls，以下启用 uTLS/Reality 的节点可能无法正常启动：{sample}"
        )
    if wg_nodes and "with_wireguard" not in normalized_tags:
        sample = "、".join(wg_nodes[:5]) + (f" 等 {len(wg_nodes)} 个节点" if len(wg_nodes) > 5 else "")
        warnings.append(
            f"目标网关 sing-box 缺少编译标签 with_wireguard，以下 WireGuard 节点可能无法正常启动：{sample}"
        )
    return warnings


def _validate_singbox_detailed(
    content: str,
    settings: Settings,
    check_router: bool,
    gateway_driver: GatewayDriver | None = None,
    *,
    gateway_info: dict[str, Any] | None = None,
    target_kernel: dict[str, Any] | None = None,
    proxies: list[dict[str, Any]] | None = None,
) -> tuple[str, str, list[str]]:
    """Target-first sing-box JSON validation. Returns (status: ok|skipped|error, detail, warnings)."""
    warnings: list[str] = []
    try:
        parsed = json.loads(content)
        if (not isinstance(parsed, dict) or not isinstance(parsed.get("outbounds"), list)
                or not isinstance(parsed.get("route"), dict)):
            return "error", "sing-box JSON 缺少 outbounds 或 route 字段或字段类型错误", warnings
        if not all(isinstance(outbound, dict) for outbound in parsed["outbounds"]):
            return "error", "sing-box JSON outbounds 各项必须是对象", warnings
    except Exception as exc:
        return "error", f"sing-box JSON 解析失败: {exc}", warnings

    driver = gateway_driver or create_gateway_driver(settings) if check_router else None

    target_ver = ""
    target_tags: list[str] = []
    if isinstance(target_kernel, dict):
        target_ver = str(target_kernel.get("effective_version") or "").strip()
        raw_tk_tags = target_kernel.get("tags")
        if isinstance(raw_tk_tags, list):
            target_tags = [str(t).strip() for t in raw_tk_tags if str(t).strip()]

    if check_router and driver is not None and driver.driver_name == "native_agent" and driver.control_available:
        info = gateway_info
        if info is None and not target_ver and hasattr(driver, "get_gateway_info"):
            try:
                info = driver.get_gateway_info()
            except Exception:
                info = None

        if isinstance(info, dict) and info.get("ok"):
            sb_info = info.get("singbox") if isinstance(info.get("singbox"), dict) else {}
            if not target_ver:
                target_ver = str(sb_info.get("version") or "").strip()
            raw_tags = sb_info.get("tags")
            if not target_tags and isinstance(raw_tags, list):
                target_tags = [str(t).strip() for t in raw_tags if str(t).strip()]

        if target_tags:
            check_outbounds = proxies if proxies is not None else (parsed.get("outbounds") or [])
            warnings.extend(_check_singbox_build_tags(check_outbounds, target_tags))

        local_ver = _get_local_singbox_version(settings)
        target_mm = _parse_semver_major_minor(target_ver)
        local_mm = _parse_semver_major_minor(local_ver)
        if target_mm and local_mm and target_mm != local_mm:
            warnings.append(
                f"内核版本差异提示：控制面本地 sing-box ({local_ver}) 与目标网关 sing-box ({target_ver}) 主次版本不同，已优先以目标网关实跑校验结果为准"
            )

        try:
            r_status, r_detail = driver.validate_remote_config(content)
            remote_warnings = getattr(driver, "last_validate_warnings", None)
            if isinstance(remote_warnings, list):
                for rw in remote_warnings:
                    rw_text = str(rw or "").strip()
                    if rw_text and rw_text not in warnings:
                        warnings.append(f"目标网关校验告警：{rw_text}")
            if r_status == "ok":
                return "ok", r_detail, warnings
            if r_status == "error":
                return "error", r_detail, warnings
        except Exception as exc:
            return "error", f"原生网关远端校验失败（{exc}）", warnings

    # Non-native driver: check known build tags & target-first when target kernel differs from local binary
    if target_tags:
        check_outbounds = proxies if proxies is not None else (parsed.get("outbounds") or [])
        warnings.extend(_check_singbox_build_tags(check_outbounds, target_tags))

    skip_local_for_version_mismatch = False
    if target_ver:
        local_ver = _get_local_singbox_version(settings)
        target_mm = _parse_semver_major_minor(target_ver)
        local_mm = _parse_semver_major_minor(local_ver)
        remote_available = check_router and driver is not None and driver.control_available
        if target_mm and local_mm and target_mm > local_mm and not remote_available:
            detail = (f"目标版本 {target_ver} 高于面板内置离线校验器 {local_ver}，"
                      "已跳过跨版本本地 sing-box check，仅完成 JSON 结构与语义校验")
            warnings.append(detail)
            return "skipped", detail, warnings
        if remote_available and target_mm and local_mm and target_mm != local_mm:
            skip_local_for_version_mismatch = True
            warnings.append(
                f"内核版本差异提示：控制面本地 sing-box ({local_ver}) 与目标网关 sing-box ({target_ver}) 主次版本不同，已优先以目标网关实跑校验结果为准"
            )

    local_msg: str | None = None
    if settings.has_singbox() and not skip_local_for_version_mismatch:
        with tempfile.TemporaryDirectory(prefix="pp-singbox-") as td:
            td_path = Path(td)
            check_obj = json.loads(content)
            substituted_certs = 0
            ephemeral_pair: tuple[Path, Path] | None = None
            for ib in check_obj.get("inbounds") or []:
                if not isinstance(ib, dict):
                    continue
                tls = ib.get("tls")
                if not isinstance(tls, dict):
                    continue
                cp = tls.get("certificate_path")
                kp = tls.get("key_path")
                missing_cp = isinstance(cp, str) and cp and not Path(cp).is_file()
                missing_kp = isinstance(kp, str) and kp and not Path(kp).is_file()
                if missing_cp or missing_kp:
                    if ephemeral_pair is None:
                        ephemeral_pair = _generate_ephemeral_tls_pair(td_path, settings.singbox_bin)
                    if missing_cp:
                        tls["certificate_path"] = str(ephemeral_pair[0])
                    if missing_kp:
                        tls["key_path"] = str(ephemeral_pair[1])
                    substituted_certs += 1

            cfg = td_path / "config.json"
            cfg.write_text(json.dumps(check_obj, ensure_ascii=False, indent=2), encoding="utf-8")
            proc = subprocess.run(
                [settings.singbox_bin, "check", "-c", str(cfg)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if proc.returncode != 0:
                return "error", f"sing-box check 失败: {(proc.stderr or proc.stdout).strip()}", warnings
            ver_proc = subprocess.run([settings.singbox_bin, "version"], capture_output=True, text=True, timeout=5)
            ver = ver_proc.stdout.splitlines()[0].strip() if ver_proc.returncode == 0 and ver_proc.stdout else "sing-box"
            suffix = f"（{substituted_certs} 个路由器证书路径已用临时自签证书替代校验）" if substituted_certs else ""
            local_msg = f"{ver} check 通过{suffix}"

    if check_router:
        driver = gateway_driver or create_gateway_driver(settings)
        if driver.control_available:
            try:
                r_status, r_detail = driver.validate_remote_config(content)
                if r_status == "ok":
                    return "ok", (f"{local_msg} + {r_detail}" if local_msg else r_detail), warnings
                if r_status == "error":
                    return "error", r_detail, warnings
            except NotImplementedError as exc:
                if local_msg:
                    return "ok", f"{local_msg}（远端校验暂未启用：{exc}）", warnings
                return "skipped", f"远端校验暂未启用：{exc}", warnings
            except Exception as exc:
                if local_msg:
                    return "error", f"网关远端校验失败（{exc}）", warnings
                return "skipped", f"网关远端不可达（{exc}），已降级为 JSON 结构校验", warnings

    if local_msg:
        return "ok", local_msg, warnings

    return "skipped", "离线/开发模式：未配置 sing-box 二进制或网关控制通道，已完成 JSON 结构校验", warnings


def _validate_singbox(
    content: str,
    settings: Settings,
    check_router: bool,
    gateway_driver: GatewayDriver | None = None,
) -> tuple[str, str]:
    """Backward-compatible wrapper returning (status, detail)."""
    status, detail, _warnings = _validate_singbox_detailed(
        content,
        settings,
        check_router,
        gateway_driver,
    )
    return status, detail


def _validate_clash(content: str, settings: Settings, expect_wg_ip: str | None = None) -> tuple[str, str]:
    """Validate Clash YAML + optional mihomo -t + optional WG injection."""
    try:
        parsed = yaml.safe_load(content)
        if not isinstance(parsed, dict) or "proxies" not in parsed or "proxy-groups" not in parsed or "rules" not in parsed:
            return "error", "Clash YAML 缺少 proxies / proxy-groups / rules"
    except Exception as exc:
        return "error", f"Clash YAML 解析失败: {exc}"

    wg_info = ""
    if expect_wg_ip is not None:
        wg_nodes = [p for p in (parsed.get("proxies") or []) if isinstance(p, dict) and p.get("name") == "🏠 WG"]
        if not wg_nodes:
            return "error", "缺少 🏠 WG WireGuard 节点"
        actual_ip = str(wg_nodes[0].get("ip", ""))
        if expect_wg_ip and actual_ip != expect_wg_ip:
            return "error", f"🏠 WG IP 不匹配：期望 {expect_wg_ip}，实际 {actual_ip}"
        wg_info = f" · 🏠 WG={actual_ip}"

    if settings.has_mihomo():
        with tempfile.TemporaryDirectory(prefix="pp-mh-") as td:
            cfg = Path(td) / "config.yaml"
            cfg.write_text(content, encoding="utf-8")
            proc = subprocess.run(
                [settings.mihomo_bin, "-t", "-d", td],
                capture_output=True,
                text=True,
                timeout=30,
            )
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
            if proc.returncode == 0 and "test is successful" in out:
                return "ok", f"mihomo -t 通过{wg_info}"
            return "error", f"mihomo -t 失败: {out.strip()[-400:]}"

    return "skipped", f"mihomo 二进制未安装，已完成 YAML 结构校验{wg_info}"


def _validate_surge(content: str, expect_wg_ip: str | None = None) -> tuple[str, str, list[str]]:
    """Validate Surge conf: no missing source, required sections, underlying-proxy refs/cycles, optional WireGuard HomeWG."""
    warnings: list[str] = []
    lines = content.splitlines()
    missing_sources = [l for l in lines if l.startswith("# [no surge source]")]
    if missing_sources:
        return "error", f"Surge 有 {len(missing_sources)} 条规则缺少来源: {missing_sources[0]}", warnings

    skipped = [l[2:] for l in lines if l.startswith("# [skipped:")]
    warnings.extend(skipped)

    for sec in ("[General]", "[Proxy]", "[Proxy Group]", "[Rule]"):
        if sec not in content:
            return "error", f"Surge 配置缺少段 {sec}", warnings

    # Static validation of [Proxy] underlying-proxy targets & cycle detection
    declared_proxies: set[str] = set()
    declared_groups: set[str] = set()
    group_members: dict[str, list[str]] = {}
    subnet_groups: set[str] = set()
    underlying_refs: dict[str, str] = {}
    section = ""
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip()
            continue
        if "=" not in stripped:
            continue
        lhs, rhs = stripped.split("=", 1)
        entry_name = lhs.strip()
        if not entry_name:
            continue
        if section == "Proxy":
            declared_proxies.add(entry_name)
            for part in rhs.split(","):
                item = part.strip()
                if "=" not in item:
                    continue
                k, v = item.split("=", 1)
                if k.strip().lower() == "underlying-proxy":
                    underlying_refs[entry_name] = v.strip()
        elif section == "Proxy Group":
            declared_groups.add(entry_name)
            parts = [p.strip() for p in rhs.split(",") if p.strip()]
            if parts:
                if parts[0].lower() == "subnet":
                    subnet_groups.add(entry_name)
                else:
                    group_members[entry_name] = [p for p in parts[1:] if "=" not in p]

    disallowed_builtin = {
        "direct",
        "reject",
        "reject-drop",
        "reject-tinygif",
        "reject-no-drop",
        "block",
        "compatible",
        "🎯 全球直连",
    }
    valid_targets = declared_proxies | declared_groups
    for proxy_name, target in underlying_refs.items():
        if not target:
            return "error", f"Surge [Proxy] 节点 '{proxy_name}' 的 underlying-proxy 不能为空", warnings
        if target.lower() in disallowed_builtin:
            return "error", f"Surge [Proxy] 节点 '{proxy_name}' 的 underlying-proxy 不能指向内置策略 '{target}'", warnings
        if target == proxy_name:
            return "error", f"Surge [Proxy] 节点 '{proxy_name}' 的 underlying-proxy 存在自引用", warnings
        if target not in valid_targets:
            return "error", f"Surge [Proxy] 节点 '{proxy_name}' 的 underlying-proxy 指向未定义策略 '{target}'", warnings

    # Direct proxy-to-proxy cycle check
    for start in underlying_refs:
        path: list[str] = [start]
        visited: set[str] = {start}
        cur = underlying_refs[start]
        while cur in underlying_refs:
            if cur in visited:
                cycle = " -> ".join(path[path.index(cur):] + [cur])
                return "error", f"Surge [Proxy] underlying-proxy 存在循环引用: {cycle}", warnings
            visited.add(cur)
            path.append(cur)
            cur = underlying_refs[cur]

    # Groundedness check for group-mediated inevitable cycles (e.g. A -> Group -> [A])
    if underlying_refs:
        grounded: set[str] = {
            "DIRECT",
            "REJECT",
            "REJECT-DROP",
            "REJECT-TINYGIF",
            "REJECT-NO-DROP",
            "COMPATIBLE",
        }
        grounded.update(p for p in declared_proxies if p not in underlying_refs)
        grounded.update(subnet_groups)
        changed = True
        while changed:
            changed = False
            for proxy_name, target in underlying_refs.items():
                if proxy_name not in grounded and target in grounded:
                    grounded.add(proxy_name)
                    changed = True
            for gname, members in group_members.items():
                if gname not in grounded and any(m in grounded for m in members):
                    grounded.add(gname)
                    changed = True
        for proxy_name, target in underlying_refs.items():
            if proxy_name not in grounded:
                return (
                    "error",
                    f"Surge [Proxy] 节点 '{proxy_name}' 的 underlying-proxy '{target}' 存在循环引用",
                    warnings,
                )

    wg_info = ""
    if expect_wg_ip is not None:
        if "[WireGuard HomeWG]" not in content:
            return "error", "Surge 设备配置缺少 [WireGuard HomeWG]", warnings
        m = re.search(r"\[WireGuard HomeWG\][\s\S]*?^self-ip\s*=\s*(\S+)", content, re.MULTILINE)
        actual_ip = m.group(1) if m else ""
        if expect_wg_ip and actual_ip != expect_wg_ip:
            return "error", f"Surge HomeWG self-ip 不匹配：期望 {expect_wg_ip}，实际 {actual_ip}", warnings
        wg_info = f" · HomeWG={actual_ip}"

    return "ok", f"Surge 规则来源齐全{wg_info}", warnings


def _gateway_endpoint(driver: GatewayDriver) -> str:
    if driver.driver_name == "native_agent":
        return getattr(driver, "control_endpoint", "")
    return getattr(driver, "router_ssh", "")


def gateway_status(manifest: dict[str, Any] | None, driver: GatewayDriver) -> dict[str, Any]:
    sync = (manifest or {}).get("gateway_sync") or {}
    endpoint = _gateway_endpoint(driver)
    matches = (sync.get("ok") and sync.get("sha") == (manifest or {}).get("commit_sha")
               and sync.get("driver") == driver.driver_name and sync.get("endpoint") == endpoint)
    return {"gateway_sync": sync or None, "gateway_out_of_sync": bool(
        manifest and driver.control_available and not matches
    )}


def _check_generation(driver: GatewayDriver, runtime: Any) -> None:
    if runtime is not None and (runtime.generation != driver.runtime_settings.generation
                                or driver.driver_name != driver.runtime_settings.effective_gateway_driver()):
        raise ValueError("网关设置已更改，已中止下发，请重新预演")


def sync_live_gateway(store: PolicyStore, manifest: dict[str, Any], driver: GatewayDriver,
                      runtime: Any, *, preflight: bool = False) -> dict[str, Any]:
    """Caller holds publish_lock across verification, apply and recording the acknowledgement."""
    config = store.verified_artifact("singbox")
    if not config or (store.load_live_manifest() or {}).get("commit_sha") != manifest["commit_sha"]:
        raise ValueError("线上网关制品缺失、已变更或摘要校验失败")
    if not driver.control_available:
        raise ValueError("未配置网关控制通道")
    try:
        if preflight:
            _check_generation(driver, runtime)
            status, detail = driver.validate_remote_config(config)
            if status != "ok":
                raise ValueError(detail)
        _check_generation(driver, runtime)
        if hasattr(driver, "apply_config"):
            ok, detail = driver.apply_config(config, commit_sha=manifest["commit_sha"])
        else:
            ok, detail = driver.reload_gateway()
    except ValueError:
        raise
    except Exception as exc:
        ok, detail = False, f"网关下发失败：{exc}"
    if not ok and isinstance(driver, GatewayDriver):
        token = driver._resolve_control_token() if isinstance(driver, NativeAgentDriver) else ""
        detail = redact_secrets(detail, token, driver.get_clash_secret())
    sync = {
        "endpoint": _gateway_endpoint(driver),
        "driver": driver.driver_name, "sha": manifest["commit_sha"], "ok": ok,
        "applied_at": datetime.now(timezone.utc).isoformat() if ok else None,
        "error": None if ok else detail,
    }
    store.record_gateway_sync(sync)
    manifest["gateway_sync"] = sync
    return sync


async def run_validation_pipeline(
    store: PolicyStore,
    renderer: Renderer,
    settings: Settings,
    *,
    apply: bool = False,
    message: str = "Update routing policy",
    check_remote: bool = False,
    check_router: bool = True,
    reload_momo: bool = False,
    reload_gateway: bool | None = None,
    gateway_driver: GatewayDriver | None = None,
    kernel_capabilities: Any = None,
) -> AsyncGenerator[tuple[str, dict[str, Any]], None]:
    """Stream SSE events for the 5-step compile -> render -> validate -> diff -> (publish) pipeline."""
    should_reload_gateway = reload_gateway if reload_gateway is not None else reload_momo
    steps_state: list[dict[str, Any]] = [
        {"step": 1, "title": "编译策略", "status": "pending", "detail": ""},
        {"step": 2, "title": "生成三端与设备配置", "status": "pending", "detail": ""},
        {"step": 3, "title": "三端与设备校验", "status": "pending", "detail": ""},
        {"step": 4, "title": "计算策略差异", "status": "pending", "detail": ""},
        {"step": 5, "title": "发布与生效" if apply else "预览完成", "status": "pending", "detail": ""},
    ]
    all_errors: list[str] = []
    all_warnings: list[str] = []

    def _emit_step(idx: int, status: str, detail: str) -> tuple[str, dict[str, Any]]:
        steps_state[idx]["status"] = status
        steps_state[idx]["detail"] = detail
        return ("step", dict(steps_state[idx]))

    # Capture every input before yielding control to the SSE client.
    snapshot = store.snapshot()
    draft_yaml, draft_policy = snapshot.raw, snapshot.policy
    proxies, nodes_fingerprint = snapshot.proxies, snapshot.fingerprint
    sb_overlay, client_overlay = snapshot.singbox_overlay, snapshot.client_overlay
    home_wg = snapshot.home_wg
    driver = gateway_driver or create_gateway_driver(settings, store=store)
    runtime = getattr(driver, "runtime_settings", None)
    if isinstance(driver, GatewayDriver):
        driver = driver.frozen(sb_overlay)
    resolver = kernel_capabilities or KernelCapabilityResolver(
        settings, runtime, lambda: gateway_driver or driver, data_dir=store.data_dir,
    )
    can_live_probe = bool(check_router and driver.control_available)
    kernel_snapshot = await asyncio.to_thread(
        resolver.resolve, refresh=can_live_probe, allow_probe=can_live_probe,
        **({"driver": driver, "overlay": sb_overlay} if isinstance(resolver, KernelCapabilityResolver) else {}),
    )
    singbox_compat = resolver.build_generator_compat(kernel_snapshot)

    # ---------------- Step 1: Compile ----------------
    yield _emit_step(0, "running", "正在编译 policy.yaml ...")
    compiled = compile_policy(draft_policy)
    conflicts = analyze_conflicts(draft_policy)

    for w in compiled.warnings:
        all_warnings.append(w)
        yield ("log", {"step": 1, "level": "warn", "message": f"⚠️ {w}"})
    for c in conflicts:
        lvl = "error" if c["severity"] == "error" else "warn"
        if c["severity"] == "error":
            all_errors.append(c["message"])
        else:
            all_warnings.append(c["message"])
        yield ("log", {"step": 1, "level": lvl, "message": f"[冲突检测] {c['message']}"})

    if check_remote and compiled.checks:
        yield ("log", {"step": 1, "level": "info", "message": f"正在远程检查 {len(compiled.checks)} 个规则集 URL ..."})
        url_results = await _check_remote_urls(compiled.checks)
        for label, url, ok, code in url_results:
            if not ok:
                msg = f"规则集不存在（HTTP {code}）：{label} → {url}"
                compiled.errors.append(msg)
                yield ("log", {"step": 1, "level": "error", "message": f"❌ {msg}"})
        yield ("log", {"step": 1, "level": "info", "message": f"远程规则集检查完成（{len(url_results)} 项）"})

    if compiled.errors or all_errors:
        all_errors.extend(compiled.errors)
        for e in compiled.errors:
            yield ("log", {"step": 1, "level": "error", "message": f"❌ {e}"})
        yield _emit_step(0, "error", f"编译失败（{len(all_errors)} 个错误）")
        yield (
            "result",
            {
                "passed": False,
                "applied": False,
                "steps": steps_state,
                "errors": all_errors,
                "warnings": all_warnings,
                "diff": None,
            },
        )
        return

    s = compiled.stats
    cr_count = s.get("client_routes", 0)
    summary_1 = (
        f"{s['scenes']} 个场景 · {s['rules']} 条路由（约束 {s['constraints']} 条）"
        + (f" · {cr_count} 条设备分流" if cr_count else "")
    )
    yield ("log", {"step": 1, "level": "ok", "message": f"✅ 编译通过：{summary_1}"})
    yield _emit_step(0, "ok", summary_1)

    # ---------------- Step 2: Render ----------------
    yield _emit_step(1, "running", "正在通过 generator.js 渲染三端配置 ...")
    devices = draft_policy.get("devices") or {}
    target_kernel: dict[str, Any] = {
        "driver": kernel_snapshot["driver"],
        "effective_version": kernel_snapshot["effective_version"],
        "effective_profile": kernel_snapshot["effective_profile"],
        "detected_version": kernel_snapshot["detected_version"],
        "version_override": kernel_snapshot["version_override"],
        "source": kernel_snapshot["source"],
        "stale": kernel_snapshot["stale"],
        "tags_known": kernel_snapshot["tags_known"],
        "tags": kernel_snapshot["tags"],
    }
    yield (
        "log",
        {
            "step": 2,
            "level": "info",
            "message": (
                f"目标渲染内核：sing-box {target_kernel['effective_version']} "
                f"（{target_kernel['effective_profile']} · {_format_kernel_source(target_kernel['source'], target_kernel['stale'])}）"
            ),
        },
    )

    degradations: list[dict[str, Any]] = []
    blocking_degradations: list[str] = []
    try:
        if hasattr(renderer, "render_all_with_meta"):
            rendered, render_meta = await asyncio.to_thread(
                renderer.render_all_with_meta,
                compiled.rules_json,
                proxies,
                sb_overlay,
                client_overlay,
                home_wg,
                devices,
                singbox_compat=singbox_compat,
            )
            raw_degs = render_meta.get("degradations") if isinstance(render_meta, dict) else None
            if isinstance(raw_degs, list):
                degradations = [d for d in raw_degs if isinstance(d, dict)]
        else:
            rendered = await asyncio.to_thread(
                renderer.render_all,
                compiled.rules_json,
                proxies,
                sb_overlay,
                client_overlay,
                home_wg,
                devices,
                singbox_compat=singbox_compat,
            )
    except Exception as exc:
        all_errors.append(f"渲染失败: {exc}")
        yield ("log", {"step": 2, "level": "error", "message": f"❌ 渲染失败: {exc}"})
        yield _emit_step(1, "error", str(exc))
        yield (
            "result",
            {
                "passed": False,
                "applied": False,
                "steps": steps_state,
                "errors": all_errors,
                "warnings": all_warnings,
                "diff": None,
                "target_kernel": target_kernel,
                "degradations": degradations,
            },
        )
        return

    for deg in degradations:
        deg_msg = str(deg.get("message") or deg.get("capability_id") or "特性已降级").strip()
        deg_action = str(deg.get("action") or "omit_safely").strip()
        if deg_action == "block_with_warning":
            blocking_degradations.append(deg_msg)
            all_errors.append(f"[能力降级阻断] {deg_msg}")
            yield ("log", {"step": 2, "level": "error", "message": f"❌ [能力降级阻断] {deg_msg}"})
        else:
            all_warnings.append(f"[能力降级] {deg_msg}")
            yield ("log", {"step": 2, "level": "warn", "message": f"⚠️ [能力降级] {deg_msg}"})

    # Topology-aware advisory warnings for LAN client_routes
    net_mode = str(kernel_snapshot.get("network_mode") or "").strip().lower()
    rt_hints = kernel_snapshot.get("runtime_hints") if isinstance(kernel_snapshot.get("runtime_hints"), dict) else {}
    compiled_client_routes = compiled.rules_json.get("client_routes") or []
    if compiled_client_routes:
        enabled_mac_tags = [
            str(cr.get("tag") or "未命名")
            for cr in compiled_client_routes
            if isinstance(cr, dict)
            and cr.get("enabled", True)
            and isinstance(cr.get("match"), dict)
            and bool(cr["match"].get("source_mac_address"))
        ]
        if enabled_mac_tags and net_mode == "pbr_return":
            sample = "、".join(enabled_mac_tags[:5])
            extra = f" 等 {len(enabled_mac_tags)} 项" if len(enabled_mac_tags) > 5 else ""
            topo_warn = (
                f"[拓扑提示] 设备分流规则（{sample}{extra}）配置了 source_mac_address，"
                f"但当前网关处于 pbr_return 跨三层转发模式，主路由转发会改写以太网源 MAC 导致 MAC 规则难以命中，"
                f"1.14 同条规则的多种条件按 AND 匹配，不会自动回退，建议仅使用 source_ip_cidr（源 IP/网段）"
            )
            all_warnings.append(topo_warn)
            yield ("log", {"step": 2, "level": "warn", "message": f"⚠️ {topo_warn}"})

        eff_major = int(singbox_compat.get("major") or 1)
        eff_minor = int(singbox_compat.get("minor") or 12)
        if eff_major > 1 or (eff_major == 1 and eff_minor >= 14):
            if any(
                cr.get("enabled", True) and sum(bool(cr["match"].get(key)) for key in (
                    "source_ip_cidr", "source_mac_address", "source_hostname"
                )) > 1 for cr in compiled_client_routes
            ):
                match_warn = "[设备分流] 1.14 同条规则的 IP、MAC、主机名按 AND 匹配，缺失任一条件都不会回退到 IP。"
                all_warnings.append(match_warn)
                yield ("log", {"step": 2, "level": "warn", "message": match_warn})
            enabled_host_tags = [
                str(cr.get("tag") or "未命名")
                for cr in compiled_client_routes
                if isinstance(cr, dict)
                and cr.get("enabled", True)
                and isinstance(cr.get("match"), dict)
                and bool(cr["match"].get("source_hostname"))
            ]
            if enabled_host_tags and not bool(rt_hints.get("dhcp_lease_files_ready")):
                sample = "、".join(enabled_host_tags[:5])
                extra = f" 等 {len(enabled_host_tags)} 项" if len(enabled_host_tags) > 5 else ""
                host_warn = (
                    f"[拓扑提示] 设备分流规则（{sample}{extra}）使用了 source_hostname，"
                    f"需在网关侧配置并挂载 DHCP 租约文件（route.dhcp_lease_files）才能生效"
                )
                all_warnings.append(host_warn)
                yield ("log", {"step": 2, "level": "warn", "message": f"⚠️ {host_warn}"})

    dev_keys = [k for k in rendered if k.startswith("device:")]
    for key in ("singbox", "clash", "surge"):
        yield (
            "log",
            {
                "step": 2,
                "level": "info",
                "message": f"生成 {key:8s}: {len(rendered[key].encode('utf-8'))} B",
            },
        )
    yield _emit_step(1, "ok", f"已生成 3 个基础目标 + {len(dev_keys)} 个设备变体（{len(proxies)} 个启用节点）")

    # ---------------- Step 3: Validate ----------------
    yield _emit_step(2, "running", "正在校验 sing-box / Clash / Surge 及设备配置 ...")
    val_failed = bool(blocking_degradations)

    sb_status, sb_detail, sb_warns = await asyncio.to_thread(
        _validate_singbox_detailed,
        rendered["singbox"],
        settings,
        check_router,
        driver,
        target_kernel=target_kernel,
        proxies=proxies,
    )
    yield ("log", {"step": 3, "level": "ok" if sb_status == "ok" else ("warn" if sb_status == "skipped" else "error"), "message": f"[sing-box] {sb_detail}"})
    for sbw in sb_warns:
        all_warnings.append(sbw)
        yield ("log", {"step": 3, "level": "warn", "message": f"⚠️ {sbw}"})
    if sb_status == "error":
        val_failed = True
        all_errors.append(sb_detail)

    cl_status, cl_detail = await asyncio.to_thread(_validate_clash, rendered["clash"], settings, None)
    yield ("log", {"step": 3, "level": "ok" if cl_status == "ok" else ("warn" if cl_status == "skipped" else "error"), "message": f"[Clash] {cl_detail}"})
    if cl_status == "error":
        val_failed = True
        all_errors.append(cl_detail)

    sg_status, sg_detail, sg_warns = _validate_surge(rendered["surge"], None)
    yield ("log", {"step": 3, "level": "ok" if sg_status == "ok" else "error", "message": f"[Surge] {sg_detail}"})
    for sw in sg_warns:
        all_warnings.append(f"Surge {sw}")
        yield ("log", {"step": 3, "level": "warn", "message": f"⚠️ Surge {sw}"})
    if sg_status == "error":
        val_failed = True
        all_errors.append(sg_detail)

    # Validate per-device variants
    wg_devices = (home_wg or {}).get("devices") or {}
    for key in dev_keys:
        _, dev_id, tgt = key.split(":", 2)
        dev_wg = wg_devices.get(dev_id)
        expect_ip = dev_wg.get("ip") if isinstance(dev_wg, dict) else None
        if tgt == "clash":
            st, det = await asyncio.to_thread(_validate_clash, rendered[key], settings, expect_ip)
        else:
            st, det, _ = _validate_surge(rendered[key], expect_ip)
        lvl = "ok" if st == "ok" else ("warn" if st == "skipped" else "error")
        yield ("log", {"step": 3, "level": lvl, "message": f"[{dev_id} ({tgt})] {det}"})
        if st == "error":
            val_failed = True
            all_errors.append(f"{dev_id} ({tgt}): {det}")

    if val_failed:
        yield _emit_step(2, "error", f"校验未通过（{len(all_errors)} 项错误）")
    else:
        skipped_any = any(x == "skipped" for x in (sb_status, cl_status))
        yield _emit_step(
            2,
            "ok" if not skipped_any else "warn",
            "三端及设备校验全部通过" if not skipped_any else "结构校验通过（部分外部校验器未安装/离线跳过）",
        )

    # ---------------- Step 4: Diff ----------------
    yield _emit_step(3, "running", "正在比对草稿与线上版本差异 ...")
    live_manifest = store.load_live_manifest()
    live_rendered_map = store.get_all_live_rendered(list(rendered.keys())) if store.has_live() else None
    diff = compute_structured_diff(
        draft_rules=compiled.rules_json,
        draft_yaml=draft_yaml,
        live_rules=store.read_live_rules(),
        live_yaml=store.read_live_yaml(),
        rendered_draft=rendered,
        live_manifest=live_manifest,
        live_rendered=live_rendered_map,
        nodes_changed=bool(live_manifest and live_manifest.get("nodes_fingerprint", nodes_fingerprint) != nodes_fingerprint),
    )
    diff.update(gateway_status(live_manifest, driver))
    if not diff["has_changes"]:
        diff_summary = "与线上一致"
    elif diff["rules"]["added"] or diff["rules"]["removed"] or diff["rules"]["order_changed"]:
        diff_summary = (
            f"+{len(diff['rules']['added'])} / -{len(diff['rules']['removed'])} 规则"
            + (" · 顺序变化" if diff["rules"]["order_changed"] else "")
        )
    elif diff["nodes_changed"] or diff["rendered_changed_targets"]:
        diff_summary = f"节点/下发产物变更（{len(diff['rendered_changed_targets']) or '多'} 项）"
    else:
        diff_summary = "策略配置有变更"
    yield ("log", {"step": 4, "level": "info", "message": f"差异摘要：{diff_summary}"})
    yield _emit_step(3, "ok", diff_summary)

    if val_failed:
        yield _emit_step(4, "error", "因校验未通过，未发布")
        yield (
            "result",
            {
                "passed": False,
                "applied": False,
                "steps": steps_state,
                "errors": all_errors,
                "warnings": all_warnings,
                "diff": diff,
                "target_kernel": target_kernel,
                "degradations": degradations,
            },
        )
        return

    # ---------------- Step 5: Preview Done OR Apply ----------------
    if not apply:
        yield _emit_step(
            4,
            "ok",
            "预演通过，未改动线上配置" if diff["has_changes"] else "预演通过，与线上完全一致",
        )
        yield (
            "result",
            {
                "passed": True,
                "applied": False,
                "no_changes": not (diff["has_changes"] or diff["gateway_out_of_sync"]),
                "steps": steps_state,
                "errors": all_errors,
                "warnings": all_warnings,
                "diff": diff,
                "target_kernel": target_kernel,
                "degradations": degradations,
            },
        )
        return

    if not diff["has_changes"] and not (should_reload_gateway and diff["gateway_out_of_sync"]):
        yield ("log", {"step": 5, "level": "info", "message": "ℹ️ 策略与全部渲染产物均与当前线上版本一致，已跳过发布与代理网关重载"})
        yield _emit_step(4, "ok", "与线上完全一致，无需发布")
        yield (
            "result",
            {
                "passed": True,
                "applied": False,
                "no_changes": True,
                "momo_reloaded": False,
                "gateway_reloaded": False,
                **gateway_status(live_manifest, driver),
                "steps": steps_state,
                "errors": all_errors,
                "warnings": all_warnings,
                "diff": diff,
                "target_kernel": target_kernel,
                "degradations": degradations,
            },
        )
        return

    yield _emit_step(4, "running", "正在发布与同步网关 ..." if diff["has_changes"] else "正在重新同步线上版本 ...")

    def publish_and_sync() -> tuple[dict[str, Any], dict[str, Any] | None]:
        with store.publish_lock:
            _check_generation(driver, runtime)
            manifest = store.load_live_manifest()
            if (manifest or {}).get("commit_sha") != (live_manifest or {}).get("commit_sha"):
                raise ValueError("线上版本已变更，请重新预演")
            if diff["has_changes"]:
                manifest = store.publish_live_atomic(
                    draft_yaml, compiled.rules_json, rendered,
                    (message or "").strip() or summarize_diff_commit_message(diff),
                    nodes_fingerprint=nodes_fingerprint, singbox_compat=singbox_compat,
                    target_kernel=target_kernel, degradations=degradations,
                )
            if not manifest or store.get_all_live_rendered(list(rendered)) != rendered:
                raise ValueError("线上文件与已校验版本不一致，请重新预演")
            sync = None
            if should_reload_gateway and driver.control_available:
                try:
                    sync = sync_live_gateway(store, manifest, driver, runtime)
                except ValueError as exc:
                    if not diff["has_changes"]:
                        raise
                    # Live already switched. Warn without acknowledging the stale endpoint.
                    sync = {"ok": False, "error": str(exc)}
            return manifest, sync

    try:
        manifest, sync = await asyncio.to_thread(publish_and_sync)
    except ValueError as exc:
        all_errors.append(str(exc))
        yield _emit_step(4, "error", str(exc))
        yield ("result", {"passed": False, "applied": False, "steps": steps_state, "diff": diff,
                          "errors": all_errors, "warnings": all_warnings})
        return

    gateway_reloaded = bool(sync and sync["ok"])
    diff.update(gateway_status(manifest, driver))
    if sync and not gateway_reloaded:
        all_warnings.append(sync["error"])
        yield ("log", {"step": 5, "level": "warn", "message": sync["error"]})
    elif gateway_reloaded:
        yield ("log", {"step": 5, "level": "ok", "message": "网关已同步验证版本"})

    yield _emit_step(
        4,
        "ok",
        f"已发布 {manifest['short_sha']}" + (" · 代理网关已生效" if gateway_reloaded else ""),
    )
    yield (
        "result",
        {
            "passed": True,
            "applied": True,
            "commit_sha": manifest["commit_sha"],
            "short_sha": manifest["short_sha"],
            "published_at": manifest["published_at"],
            "momo_reloaded": gateway_reloaded,
            "gateway_reloaded": gateway_reloaded,
            **gateway_status(manifest, driver),
            "steps": steps_state,
            "errors": all_errors,
            "warnings": all_warnings,
            "diff": diff,
            "target_kernel": target_kernel,
            "degradations": degradations,
        },
    )
