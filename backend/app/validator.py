"""5-step validation, structured diff, and publish pipeline with SSE streaming."""
from __future__ import annotations

import asyncio
import contextlib
import copy
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncGenerator, Iterable, Iterator

import httpx
import yaml

from .acme_manager import ACMEError, ACMEManager
from .compiler import analyze_conflicts, compile_policy
from .config import Settings
from .gateway_driver import GatewayDriver, NativeAgentDriver, create_gateway_driver, redact_secrets
from .kernel_capabilities import KernelCapabilityResolver, parse_singbox_version_output
from .remote_access import (
    ERROR_CODE_MESSAGES,
    RemoteAccessConfigV1,
    RemoteAccessError,
    build_gateway_preflight_payload,
    build_gateway_stage_managed_payload,
    collect_protected_cidrs,
    ensure_private_dir,
    format_short_error,
    gateway_status_is_ready,
    inspect_client_overlay_conflicts,
    reconcile_pending_intent,
    sanitize_sensitive_text,
    strip_managed_inbounds_from_singbox_json,
    validate_grants_against_policy,
    validate_mode_a_cert_source_required,
    validate_overlay_against_remote_access,
    validate_remote_access_against_overlay,
    verify_rendered_remote_access_integrity,
)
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


@contextlib.contextmanager
def private_validation_tempdir(secrets_dir: Path, prefix: str) -> Iterator[Path]:
    """Create a 0700 temp directory inside SECRETS_DIR/tmp/ (never /tmp) and always clean up."""
    tmp_root = ensure_private_dir(Path(secrets_dir).resolve() / "tmp", 0o700)
    td = tmp_root / f"{prefix}{uuid.uuid4().hex}"
    os.mkdir(td, 0o700)
    os.chmod(td, 0o700)
    try:
        yield td
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _write_private_temp_text(path: Path, text: str) -> None:
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError("临时校验路径不安全")
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(text)
        stream.flush()
        os.fchmod(stream.fileno(), 0o600)


def _generate_ephemeral_tls_pair(td: Path, singbox_bin: str) -> tuple[Path, Path]:
    """Generate a throwaway self-signed cert/key pair inside private temp dir for offline sing-box check."""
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
            _write_private_temp_text(key_path, m_key.group(0) + "\n")
            _write_private_temp_text(cert_path, m_crt.group(0) + "\n")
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
    for p in (key_path, cert_path):
        if p.is_file():
            os.chmod(p, 0o600)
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
    managed_remote_access: bool = False,
    revoked_users: list[str] | None = None,
    cert_binding: dict[str, Any] | None = None,
    known_secrets: Iterable[str] = (),
) -> tuple[str, str, list[str]]:
    """Target-first sing-box JSON validation. Returns (status: ok|skipped|error, detail, warnings)."""
    warnings: list[str] = []
    try:
        parsed = json.loads(content)
        if (not isinstance(parsed, dict) or not isinstance(parsed.get("outbounds"), list)
                or not isinstance(parsed.get("route"), dict)):
            return "error", (
                format_short_error("VAL_SINGBOX_FAILED")
                if managed_remote_access
                else "sing-box JSON 缺少 outbounds 或 route 字段或字段类型错误"
            ), warnings
        if not all(isinstance(outbound, dict) for outbound in parsed["outbounds"]):
            return "error", (
                format_short_error("VAL_SINGBOX_FAILED")
                if managed_remote_access
                else "sing-box JSON outbounds 各项必须是对象"
            ), warnings
    except Exception as exc:
        if managed_remote_access:
            return "error", format_short_error("VAL_SINGBOX_FAILED"), warnings
        return "error", f"sing-box JSON 解析失败: {sanitize_sensitive_text(exc, known_secrets)}", warnings

    driver = gateway_driver or create_gateway_driver(settings) if check_router else None

    if managed_remote_access:
        if (
            not check_router
            or driver is None
            or driver.driver_name != "native_agent"
            or not driver.control_available
            or not getattr(driver, "is_uds_transport", False)
        ):
            return "error", format_short_error("RA_GATEWAY_CHECK_REQUIRED"), warnings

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
            if managed_remote_access and isinstance(driver, NativeAgentDriver):
                val_kwargs: dict[str, Any] = {
                    "managed_remote_access": True,
                    "revoked_users": revoked_users,
                }
                if cert_binding is not None:
                    val_kwargs["cert_binding"] = cert_binding
                r_status, r_detail = driver.validate_remote_config(content, **val_kwargs)
            else:
                r_status, r_detail = driver.validate_remote_config(content)
            remote_warnings = getattr(driver, "last_validate_warnings", None)
            if isinstance(remote_warnings, list):
                for rw in remote_warnings:
                    rw_text = sanitize_sensitive_text(str(rw or "").strip(), known_secrets)
                    if rw_text and rw_text not in warnings:
                        warnings.append(f"目标网关校验告警：{rw_text}")
            if r_status == "ok":
                return "ok", sanitize_sensitive_text(r_detail, known_secrets), warnings
            if r_status == "error":
                if managed_remote_access:
                    return "error", format_short_error("VAL_SINGBOX_FAILED"), warnings
                return "error", sanitize_sensitive_text(r_detail, known_secrets), warnings
            if managed_remote_access:
                return "error", format_short_error("RA_GATEWAY_CHECK_REQUIRED"), warnings
        except Exception as exc:
            if managed_remote_access:
                return "error", format_short_error("VAL_SINGBOX_FAILED"), warnings
            return "error", f"原生网关远端校验失败（{sanitize_sensitive_text(exc, known_secrets)}）", warnings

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
        with private_validation_tempdir(settings.secrets_dir, "pp-singbox-") as td_path:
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
            _write_private_temp_text(cfg, json.dumps(check_obj, ensure_ascii=False, indent=2))
            proc = subprocess.run(
                [settings.singbox_bin, "check", "-c", str(cfg)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if proc.returncode != 0:
                safe_out = sanitize_sensitive_text((proc.stderr or proc.stdout).strip(), known_secrets)
                return "error", f"sing-box check 失败: {safe_out}", warnings
            ver_proc = subprocess.run([settings.singbox_bin, "version"], capture_output=True, text=True, timeout=5)
            ver = ver_proc.stdout.splitlines()[0].strip() if ver_proc.returncode == 0 and ver_proc.stdout else "sing-box"
            suffix = f"（{substituted_certs} 个路由器证书路径已用临时自签证书替代校验）" if substituted_certs else ""
            local_msg = f"{ver} check 通过{suffix}"

    if check_router:
        driver = gateway_driver or create_gateway_driver(settings)
        if driver.control_available:
            try:
                r_status, r_detail = driver.validate_remote_config(content)
                safe_r = sanitize_sensitive_text(r_detail, known_secrets)
                if r_status == "ok":
                    return "ok", (f"{local_msg} + {safe_r}" if local_msg else safe_r), warnings
                if r_status == "error":
                    return "error", safe_r, warnings
            except NotImplementedError as exc:
                safe_exc = sanitize_sensitive_text(exc, known_secrets)
                if local_msg:
                    return "ok", f"{local_msg}（远端校验暂未启用：{safe_exc}）", warnings
                return "skipped", f"远端校验暂未启用：{safe_exc}", warnings
            except Exception as exc:
                safe_exc = sanitize_sensitive_text(exc, known_secrets)
                if local_msg:
                    return "error", f"网关远端校验失败（{safe_exc}）", warnings
                return "skipped", f"网关远端不可达（{safe_exc}），已降级为 JSON 结构校验", warnings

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


def _validate_clash(
    content: str,
    settings: Settings,
    expect_wg_ip: str | None = None,
    *,
    known_secrets: Iterable[str] = (),
    strict_sanitized_errors: bool = False,
) -> tuple[str, str]:
    """Validate Clash YAML + optional mihomo -t in SECRETS_DIR/tmp/ (0700/0600) + optional WG injection."""
    try:
        parsed = yaml.safe_load(content)
        if not isinstance(parsed, dict) or "proxies" not in parsed or "proxy-groups" not in parsed or "rules" not in parsed:
            return "error", (
                format_short_error("VAL_CLASH_FAILED")
                if strict_sanitized_errors
                else "Clash YAML 缺少 proxies / proxy-groups / rules"
            )
    except Exception as exc:
        if strict_sanitized_errors:
            return "error", format_short_error("VAL_CLASH_FAILED")
        return "error", f"Clash YAML 解析失败: {sanitize_sensitive_text(exc, known_secrets)}"

    wg_info = ""
    if expect_wg_ip is not None:
        wg_nodes = [p for p in (parsed.get("proxies") or []) if isinstance(p, dict) and p.get("name") == "🏠 WG"]
        if not wg_nodes:
            return "error", format_short_error("VAL_CLASH_FAILED") if strict_sanitized_errors else "缺少 🏠 WG WireGuard 节点"
        actual_ip = str(wg_nodes[0].get("ip", ""))
        if expect_wg_ip and actual_ip != expect_wg_ip:
            return "error", (
                format_short_error("VAL_CLASH_FAILED")
                if strict_sanitized_errors
                else f"🏠 WG IP 不匹配：期望 {expect_wg_ip}，实际 {actual_ip}"
            )
        wg_info = f" · 🏠 WG={actual_ip}"

    if settings.has_mihomo():
        with private_validation_tempdir(settings.secrets_dir, "pp-mh-") as td:
            cfg = td / "config.yaml"
            _write_private_temp_text(cfg, content)
            proc = subprocess.run(
                [settings.mihomo_bin, "-t", "-d", str(td)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
            if proc.returncode == 0 and "test is successful" in out:
                return "ok", f"mihomo -t 通过{wg_info}"
            if strict_sanitized_errors:
                return "error", format_short_error("VAL_CLASH_FAILED")
            safe_tail = sanitize_sensitive_text(out.strip()[-400:], known_secrets)
            return "error", f"mihomo -t 失败: {safe_tail}"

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


@dataclass(frozen=True)
class PublishGateSnapshot:
    """Frozen pre-lock snapshot verified identically by _verify_publish_gate_in_lock across ALL publish/reapply paths."""

    live_sha: str
    artifact_storage: str
    active_generation: str
    private_isolation: bool
    intent_id: str
    intent_status: str
    emergency_disabled: bool
    revocation_version: int


@dataclass
class ManagedDispatchOutcome:
    """Unified post-guard result for every managed gateway /v1/apply exit (success, failure, not-ready, uncertain)."""

    confirmed_ready: bool
    error_code: str = ""
    applied_at: str | None = None
    inflight_revocation: bool = False
    inflight_emergency: bool = False
    matched_pre_state_ready: bool = False
    compensation_confirmed: bool = False
    compensation_error: str = ""
    gateway_cert_leaf_sha256: str = ""


def capture_publish_gate_snapshot(store: PolicyStore) -> PublishGateSnapshot:
    """Atomically capture the baseline live/isolation/intent/revocation tuple under live_lock + ra_store.lock."""
    ra_store = store.remote_access
    with store.live_lock:
        with ra_store.lock:
            manifest = store.load_live_manifest() or {}
            active_rec = ra_store.load_active_record()
            intent = ra_store.load_intent() or {}
            return PublishGateSnapshot(
                live_sha=str(manifest.get("commit_sha") or ""),
                artifact_storage=str(manifest.get("artifact_storage") or "public"),
                active_generation=str(active_rec.get("active_generation") or ""),
                private_isolation=bool(ra_store.is_private_isolation_active()),
                intent_id=str(intent.get("intent_id") or ""),
                intent_status=str(intent.get("status") or "clean"),
                emergency_disabled=bool(active_rec.get("emergency_disabled", False)),
                revocation_version=ra_store.revocation_version(),
            )


def _verify_publish_gate_in_lock(
    store: PolicyStore,
    snapshot: PublishGateSnapshot,
    *,
    live_manifest_sha: str | None = None,
    use_active_remote_access: bool = False,
    allow_convergent_recovery: bool = False,
    allow_emergency_recovery: bool = False,
    ra_private_isolation_planned: bool = False,
) -> tuple[dict[str, Any] | None, dict[str, Any], dict[str, Any]]:
    """Unified publish lock-entry gate called inside store.publish_lock across ALL publish/reapply/auto-refresh paths.

    1. Background tasks (use_active_remote_access=True) and non-recovery paths NEVER hijack, overwrite,
       or clear any pending/gateway_applied/uncertain/emergency_superseded intent or bypass emergency_disabled.
    2. Frozen baseline (live_sha, artifact_storage, active_generation, isolation, intent_id, intent_status,
       emergency_disabled, revocation_version) must strictly match current on-disk state.
    """
    ra_store = store.remote_access
    manifest = store.load_live_manifest()
    cur_live_sha = str((manifest or {}).get("commit_sha") or "")
    cur_artifact_storage = str((manifest or {}).get("artifact_storage") or "public")
    cur_active_rec = ra_store.load_active_record()
    cur_active_gen = str(cur_active_rec.get("active_generation") or "")
    cur_private_isolation = bool(ra_store.is_private_isolation_active())
    cur_emergency = bool(cur_active_rec.get("emergency_disabled", False))
    cur_intent = ra_store.load_intent() or {}
    cur_intent_id = str(cur_intent.get("intent_id") or "")
    cur_intent_status = str(cur_intent.get("status") or "clean")
    cur_rev_ver = ra_store.revocation_version()

    if cur_emergency and (use_active_remote_access or not allow_emergency_recovery):
        raise RemoteAccessError("RA_EMERGENCY_DISABLED_LOCKED")
    if cur_intent_status in {"pending", "gateway_applied", "uncertain"}:
        if use_active_remote_access or not (allow_convergent_recovery or allow_emergency_recovery):
            raise RemoteAccessError("RA_PUBLISH_UNCERTAIN_LOCKED")
    if cur_intent_status == "emergency_superseded":
        if use_active_remote_access or not (allow_emergency_recovery or allow_convergent_recovery):
            raise RemoteAccessError("RA_EMERGENCY_DISABLED_LOCKED")

    if (
        cur_live_sha != snapshot.live_sha
        or (live_manifest_sha is not None and cur_live_sha != live_manifest_sha)
        or cur_artifact_storage != snapshot.artifact_storage
        or cur_active_gen != snapshot.active_generation
        or (cur_private_isolation and not ra_private_isolation_planned)
        or cur_intent_id != snapshot.intent_id
        or cur_intent_status != snapshot.intent_status
        or cur_emergency != snapshot.emergency_disabled
        or cur_rev_ver != snapshot.revocation_version
    ):
        if cur_intent_status in {"pending", "gateway_applied", "uncertain"} and use_active_remote_access:
            raise RemoteAccessError("RA_PUBLISH_UNCERTAIN_LOCKED")
        raise ValueError("线上版本、远程接入隔离、撤销或发布意图状态已变更，请重新预演")

    return manifest, cur_active_rec, cur_intent


def _find_confirmed_singbox_for_compensation(
    ra_store: Any,
    gw_sha: str,
    *,
    allow_active_rollback_on_just_applied: bool = False,
    exclude_generation: str = "",
    confirmed_generation: str = "",
) -> str | None:
    """Locate a CONFIRMED (never uncommitted) sing-box config from panel's committed active generation.

    1. Only trusts panel's confirmed active generation (`active.json` or the pre-transaction
       confirmed `confirmed_generation` when a concurrent `emergency_disable()` cleared `active_generation`)
       — NEVER scans arbitrary uncommitted staged directories in generations/.
    2. Returns confirmed active sing-box if its verified SHA-256 matches `gw_sha` exactly, OR
       when our own `/v1/apply` JUST applied `gw_sha` (`allow_active_rollback_on_just_applied=True`)
       so compensation rolls gateway back off the uncommitted candidate onto confirmed active policy.
    3. Never returns any uncommitted candidate config.
    """
    target_sha = str(gw_sha or "").strip().lower()
    if not target_sha:
        return None
    active_rec = ra_store.load_active_record()
    candidate_confirmed_gens: list[str] = []
    for gid in (str(active_rec.get("active_generation") or ""), str(confirmed_generation or "")):
        if gid and gid != exclude_generation and gid not in candidate_confirmed_gens:
            candidate_confirmed_gens.append(gid)
    if not candidate_confirmed_gens:
        return None
    fallback_raw: str | None = None
    for gid in candidate_confirmed_gens:
        raw = ra_store.read_generation_artifact(
            gid, "singbox", verify_digest=True, check_revocations=False,
        )
        if not raw:
            continue
        if fallback_raw is None:
            fallback_raw = raw
        if hashlib.sha256(raw.encode("utf-8")).hexdigest().lower() == target_sha:
            return raw
    if allow_active_rollback_on_just_applied and fallback_raw is not None:
        return fallback_raw
    return None


def _push_best_effort_gateway_revocation_eviction(
    driver: NativeAgentDriver,
    ra_store: Any,
    *,
    label: str = "revoke-evict",
    exclude_generation: str = "",
    just_applied_sha: str = "",
    confirmed_generation: str = "",
) -> tuple[bool, str]:
    """CAS-protected revocation eviction using ONLY a confirmed panel config (NEVER an uncommitted candidate).

    Queries gateway /v1/remote-access/status for exact `gw_sha`. Only sends a stripped confirmed config
    with strict `expected_active_sha256=gw_sha` + latest `revoked_users`. If `gw_sha` cannot be matched
    to a confirmed generation (e.g. gateway drifted and CAS returned 409), refuses to push any uncommitted
    candidate and returns `(False, "CAS_MISMATCH_NEEDS_RECONCILE")`.
    """
    try:
        gw_st = driver.get_remote_access_status()
    except Exception:
        return False, "CAS_MISMATCH_NEEDS_RECONCILE"
    if not isinstance(gw_st, dict) or not gw_st.get("ok"):
        return False, "CAS_MISMATCH_NEEDS_RECONCILE"
    gw_sha = str(gw_st.get("active_sha256") or "").strip()
    if not gw_sha:
        return False, "CAS_MISMATCH_NEEDS_RECONCILE"

    just_applied_match = bool(just_applied_sha and gw_sha.lower() == just_applied_sha.lower())
    confirmed_sb = _find_confirmed_singbox_for_compensation(
        ra_store,
        gw_sha,
        allow_active_rollback_on_just_applied=just_applied_match,
        exclude_generation=exclude_generation,
        confirmed_generation=confirmed_generation,
    )
    if confirmed_sb is None:
        return False, "CAS_MISMATCH_NEEDS_RECONCILE"

    try:
        stripped_sb = strip_managed_inbounds_from_singbox_json(confirmed_sb)
        evict_res = driver.apply_config_detailed(
            stripped_sb,
            commit_sha=f"ra:{label}",
            generation="",
            expected_active_sha256=gw_sha,
            managed_remote_access=True,
            revoked_users=ra_store.revoked_user_ids(),
        )
        if evict_res.get("ok") and evict_res.get("applied"):
            evict_sha = hashlib.sha256(stripped_sb.encode("utf-8")).hexdigest()
            if str(evict_res.get("active_sha256") or "").lower() != evict_sha:
                return False, "RA_GATEWAY_DIGEST_MISMATCH"
            try:
                evict_post = driver.get_remote_access_status()
            except Exception:
                return False, "GW_UNREACHABLE"
            if not gateway_status_is_ready(evict_post):
                return False, "GW_NOT_READY"
            if str(evict_post.get("active_sha256") or "").lower() != evict_sha:
                return False, "RA_GATEWAY_DIGEST_MISMATCH"
            return True, ""
        if evict_res.get("status_code") == 409 or evict_res.get("error_code") == "RA_EXPECTED_SHA_MISMATCH":
            return False, "CAS_MISMATCH_NEEDS_RECONCILE"
        return False, str(evict_res.get("error_code") or "RA_GATEWAY_APPLY_FAILED")
    except Exception:
        return False, "CAS_MISMATCH_NEEDS_RECONCILE"


def _persist_reapply_uncertain_lock(
    store: PolicyStore,
    *,
    confirmed_generation: str,
    base_rev_version: int,
    reason: str,
) -> bool:
    """Atomically persist an independent 'uncertain' recovery intent when reapply eviction is unconfirmed.

    Preserves higher-priority emergency_disabled / emergency_superseded without downgrading.
    Structured so reconcile_pending_intent never unlocks to 'clean' or 'aborted' until an explicit
    convergent recovery publish confirms latest revocations on the gateway.
    """
    ra_store = store.remote_access
    with store.live_lock:
        with ra_store.lock:
            cur_intent = ra_store.load_intent() or {}
            if ra_store.is_emergency_disabled() or cur_intent.get("status") == "emergency_superseded":
                return False
            cur_rev_version = ra_store.revocation_version()
            err_reason = reason or "CAS_MISMATCH_NEEDS_RECONCILE"
            ra_store.save_intent(
                {
                    "intent_id": f"reapply-evict-{uuid.uuid4().hex[:12]}",
                    "status": "uncertain",
                    "source": "reapply_eviction_unconfirmed",
                    "generation": "",
                    "candidate_sha256": "",
                    "previous_active_generation": confirmed_generation,
                    "previous_active_sha256": "",
                    "gateway_previous_generation": "",
                    "gateway_previous_sha256": "",
                    "gateway_first_managed": False,
                    "convergent_recovery": True,
                    "revocation_version": cur_rev_version,
                    "base_revocation_version": base_rev_version,
                    "reason": err_reason,
                    "last_error_code": err_reason,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            )
            return True


def _gateway_cert_leaf_matches(gw_st: Any, expected_leaf_sha256: str, expected_mode: str = "") -> tuple[bool, str]:
    """Verify gateway live `cert_status` is non-drift, mode matches, and leaf SHA-256 matches expected cert."""
    cert_st = gw_st.get("cert_status") if isinstance(gw_st, dict) else None
    live_leaf = str(cert_st.get("leaf_sha256") or "").strip() if isinstance(cert_st, dict) else ""
    if not expected_leaf_sha256:
        return True, live_leaf
    if not isinstance(cert_st, dict):
        return False, live_leaf
    if str(cert_st.get("status") or "").strip().lower() in {"drift", "invalid", "unconfigured"}:
        return False, live_leaf
    if expected_mode and str(cert_st.get("mode") or "").strip().lower() != expected_mode.strip().lower():
        return False, live_leaf
    return (
        bool(live_leaf) and live_leaf.lower() == expected_leaf_sha256.strip().lower(),
        live_leaf,
    )


def _verify_managed_dispatch_outcome(
    store: PolicyStore,
    driver: NativeAgentDriver,
    *,
    apply_res: dict[str, Any],
    candidate_sha256: str,
    expected_generation: str,
    base_rev_version: int,
    base_emergency_disabled: bool,
    rendered_singbox: str,
    ra_cfg: Any = None,
    gw_prev_sha: str = "",
    gw_prev_gen: str = "",
    gw_first_managed: bool = False,
    confirmed_generation: str = "",
    is_reapply: bool = False,
    expected_cert_leaf_sha256: str = "",
    expected_cert_mode: str = "",
) -> ManagedDispatchOutcome:
    """Unified post-guard for EVERY managed /v1/apply exit (success, not-ready, digest mismatch, uncertain, failure).

    1. Enforces gateway_status_is_ready() AND (for Mode B managed certs) exact live `cert_status.leaf_sha256`
       match before confirming new-generation success OR unlocking to 'aborted'
       (ONLY pre-mutation 400/409/422 rejections with verified ready pre-state may unlock; 500 / rolled_back=false /
       not-ready / stopped ALWAYS keep 'uncertain' locked).
    2. Unconditionally re-checks revocation_version & concurrent emergency-disable on ALL exits and triggers
       CAS-protected compensation using ONLY confirmed old config (never clearing CAS or pushing uncommitted candidates).
    """
    ra_store = store.remote_access
    outcome = ManagedDispatchOutcome(confirmed_ready=False)

    if apply_res.get("ok") and apply_res.get("applied"):
        if apply_res.get("active_sha256") == candidate_sha256 and (
            not expected_generation or apply_res.get("generation") == expected_generation
        ):
            try:
                gw_post = driver.get_remote_access_status()
            except Exception:
                gw_post = {"ok": False, "ready": False}
            cert_ok, live_leaf = _gateway_cert_leaf_matches(gw_post, expected_cert_leaf_sha256, expected_cert_mode)
            outcome.gateway_cert_leaf_sha256 = live_leaf
            if (
                gateway_status_is_ready(gw_post)
                and str(gw_post.get("active_sha256") or "") == candidate_sha256
                and (not expected_generation or str(gw_post.get("generation") or "") == expected_generation)
                and cert_ok
            ):
                outcome.confirmed_ready = True
                outcome.applied_at = apply_res.get("applied_at") or gw_post.get("applied_at")
            else:
                outcome.error_code = "GW_NOT_READY" if is_reapply else "RA_PUBLISH_UNCERTAIN_LOCKED"
        else:
            outcome.error_code = "RA_GATEWAY_DIGEST_MISMATCH"
    elif apply_res.get("transport_uncertain"):
        try:
            gw_st = driver.get_remote_access_status()
        except Exception:
            gw_st = {"ok": False, "ready": False}
        gw_sha = str(gw_st.get("active_sha256") or "")
        gw_gen = str(gw_st.get("generation") or "")
        gw_ready = gateway_status_is_ready(gw_st)
        cert_ok, live_leaf = _gateway_cert_leaf_matches(gw_st, expected_cert_leaf_sha256, expected_cert_mode)
        outcome.gateway_cert_leaf_sha256 = live_leaf
        if gw_ready and gw_sha == candidate_sha256 and (not expected_generation or gw_gen == expected_generation) and cert_ok:
            outcome.confirmed_ready = True
            outcome.applied_at = gw_st.get("applied_at")
        elif gw_ready and (
            (bool(gw_prev_sha) and gw_sha == gw_prev_sha and gw_gen == gw_prev_gen and gw_gen != expected_generation)
            or (gw_first_managed and gw_gen == "" and gw_sha == gw_prev_sha)
        ):
            outcome.matched_pre_state_ready = True
            outcome.error_code = "RA_GATEWAY_APPLY_FAILED"
        else:
            outcome.error_code = "GW_NOT_READY" if is_reapply else "RA_PUBLISH_UNCERTAIN_LOCKED"
    else:
        outcome.error_code = str(apply_res.get("error_code") or "RA_GATEWAY_APPLY_FAILED")
        status_code = int(apply_res.get("status_code") or 0)
        # Only allow unlocking to 'aborted' when gateway explicitly rejected at a pre-mutation gate
        # (400/409/422, NEVER 500 or failed rollback) AND live status proves gateway_status_is_ready()
        # with active_sha256 & generation still matching the recorded pre-state!
        if status_code in {400, 409, 422} and not is_reapply:
            try:
                gw_st = driver.get_remote_access_status()
            except Exception:
                gw_st = {"ok": False, "ready": False}
            gw_sha = str(gw_st.get("active_sha256") or "")
            gw_gen = str(gw_st.get("generation") or "")
            if gateway_status_is_ready(gw_st) and (
                (bool(gw_prev_sha) and gw_sha == gw_prev_sha and gw_gen == gw_prev_gen and gw_gen != expected_generation)
                or (gw_first_managed and gw_gen == "" and gw_sha == gw_prev_sha)
            ):
                outcome.matched_pre_state_ready = True

    # ALL-EXIT in-flight revocation & emergency-disable re-check (never skipped on early not-ready or error exits!)
    with ra_store.lock:
        inflight_emergency = bool(not base_emergency_disabled and ra_store.is_emergency_disabled())
        inflight_revocation = bool(
            ra_store.revocation_version() != base_rev_version
            or (ra_cfg is not None and ra_cfg.enabled and ra_store.check_config_for_revoked_users(ra_cfg))
            or ra_store.check_singbox_json_for_revoked_users(rendered_singbox)
        )
    just_applied_sha = (
        candidate_sha256
        if (apply_res.get("ok") and apply_res.get("applied") and apply_res.get("active_sha256") == candidate_sha256)
        else ""
    )
    exclude_gen = "" if is_reapply else expected_generation
    if inflight_emergency:
        outcome.confirmed_ready = False
        outcome.inflight_emergency = True
        outcome.error_code = "RA_EMERGENCY_DISABLED_LOCKED"
        ev_ok, comp_err = _push_best_effort_gateway_revocation_eviction(
            driver,
            ra_store,
            label=f"emergency-evict-{expected_generation or 'reapply'}",
            exclude_generation=exclude_gen,
            just_applied_sha=just_applied_sha,
            confirmed_generation=confirmed_generation,
        )
        outcome.compensation_confirmed = ev_ok
        if comp_err:
            outcome.compensation_error = comp_err
    elif inflight_revocation:
        outcome.confirmed_ready = False
        outcome.inflight_revocation = True
        outcome.error_code = "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"
        ev_ok, comp_err = _push_best_effort_gateway_revocation_eviction(
            driver,
            ra_store,
            label=f"revoke-evict-{expected_generation or 'reapply'}",
            exclude_generation=exclude_gen,
            just_applied_sha=just_applied_sha,
            confirmed_generation=confirmed_generation,
        )
        outcome.compensation_confirmed = ev_ok
        if comp_err:
            outcome.compensation_error = comp_err

    return outcome


def _singbox_has_managed_tls_inbound(raw_json: str) -> bool:
    try:
        doc = json.loads(raw_json)
    except Exception:
        return False
    if not isinstance(doc, dict):
        return False
    for ib in doc.get("inbounds") or []:
        if not isinstance(ib, dict):
            continue
        tag = str(ib.get("tag") or "").strip().lower()
        if not tag.startswith("ra-"):
            continue
        tls_cfg = ib.get("tls")
        if isinstance(tls_cfg, dict) and tls_cfg.get("enabled") is True:
            if str(tls_cfg.get("certificate_path") or "").strip() and str(tls_cfg.get("key_path") or "").strip():
                return True
    return False


def sync_live_gateway(store: PolicyStore, manifest: dict[str, Any], driver: GatewayDriver,
                      runtime: Any, *, preflight: bool = False) -> dict[str, Any]:
    """Caller holds publish_lock across verification, apply and recording the acknowledgement."""
    ra_store = store.remote_access

    # Atomically read the single consistent reapply baseline under live_lock + ra_store.lock
    # so no concurrent revocation or emergency-disable can slip between reading revoked_users and revocation_version!
    active_ra_cfg: RemoteAccessConfigV1 | None = None
    with store.live_lock:
        with ra_store.lock:
            gate_snap = capture_publish_gate_snapshot(store)
            is_private = manifest.get("artifact_storage") == "private"
            gen = str(manifest.get("private_generation") or "")
            ra_active = store.is_remote_access_enabled()
            ra_strict = bool(is_private or ra_active or ra_store.is_private_isolation_active())

            try:
                _verify_publish_gate_in_lock(
                    store,
                    gate_snap,
                    live_manifest_sha=str(manifest.get("commit_sha") or ""),
                    use_active_remote_access=False,
                    allow_convergent_recovery=False,
                    allow_emergency_recovery=False,
                    ra_private_isolation_planned=ra_strict,
                )
            except RemoteAccessError as exc:
                raise ValueError(format_short_error(exc.code)) from exc

            active_ra_overlay: dict[str, Any] | None = None
            if ra_strict:
                if not isinstance(driver, NativeAgentDriver) or driver.deployment_mode == "client_only":
                    raise ValueError(format_short_error("RA_NATIVE_DRIVER_REQUIRED"))
                if not driver.is_uds_transport:
                    raise ValueError(format_short_error("RA_UDS_TRANSPORT_REQUIRED"))
                # Strictly load the SAME-GENERATION active remote-access config (NEVER draft!)
                active_rec = ra_store.load_active_record()
                if is_private and gen and str(active_rec.get("active_generation") or "") != gen:
                    raise ValueError("线上私密制品代与活动指针不一致，请重新发布")
                active_ra_cfg = RemoteAccessConfigV1.model_validate(active_rec.get("config") or {})
                if active_ra_cfg.legacy_takeover.taken_over:
                    active_ra_overlay = store.load_singbox_overlay()
            if is_private and gen and ra_store.check_generation_revocations(gen, "singbox"):
                raise ValueError(format_short_error("RA_REVOKED_CREDENTIAL_IN_ARTIFACT"))
            config = store.verified_artifact("singbox")
            if not config or (store.load_live_manifest() or {}).get("commit_sha") != manifest["commit_sha"]:
                raise ValueError("线上网关制品缺失、已变更或摘要校验失败")
            if ra_store.check_singbox_json_for_revoked_users(config):
                raise ValueError(format_short_error("RA_REVOKED_CREDENTIAL_IN_ARTIFACT"))
            revoked_users = ra_store.revoked_user_ids()
            base_rev_version = gate_snap.revocation_version
            base_emergency = gate_snap.emergency_disabled
            # Defense-in-depth against same-thread re-entrant mutation while building the baseline snapshot
            if not base_emergency and ra_store.is_emergency_disabled():
                raise ValueError(format_short_error("RA_EMERGENCY_DISABLED_LOCKED"))
            if ra_store.revocation_version() != base_rev_version:
                raise ValueError(format_short_error("RA_REVOKED_CREDENTIAL_IN_ARTIFACT"))

    if not driver.control_available:
        raise ValueError("未配置网关控制通道")
    expected_sha = hashlib.sha256(config.encode("utf-8")).hexdigest()
    has_managed_tls = _singbox_has_managed_tls_inbound(config)
    reapply_cert_binding: dict[str, Any] | None = None
    reapply_managed_prod_cert: dict[str, Any] | None = None
    err_code_override = ""
    compensation_code = ""
    eviction_needed = False
    eviction_confirmed = False
    try:
        # Mode A / Mode B reapply with rendered managed TLS listeners: stage a fresh cert_binding strictly from
        # the SAME-GENERATION active config (NEVER draft) and pass the same binding to BOTH /v1/validate and /v1/apply.
        if (
            ra_strict
            and isinstance(driver, NativeAgentDriver)
            and active_ra_cfg is not None
            and active_ra_cfg.enabled
            and active_ra_cfg.mode == "external"
            and has_managed_tls
        ):
            _check_generation(driver, runtime)
            gw_ra_st = driver.get_remote_access_status() if hasattr(driver, "get_remote_access_status") else {}
            if not isinstance(gw_ra_st, dict) or not gw_ra_st.get("ok"):
                err_c = str((gw_ra_st or {}).get("error_code") or "GW_UNREACHABLE") if isinstance(gw_ra_st, dict) else "GW_UNREACHABLE"
                raise ValueError(format_short_error(err_c))
            if gw_ra_st.get("contract_version") != "phase1a":
                if (
                    not active_ra_cfg.cert_source.external_chain_relpath
                    or not active_ra_cfg.cert_source.external_key_relpath
                ):
                    raise ValueError(format_short_error("RA_CERT_MISSING"))
                if not hasattr(driver, "preflight_remote_access"):
                    raise ValueError(format_short_error("RA_GATEWAY_CAPABILITY_MISSING"))
                pf_payload = build_gateway_preflight_payload(active_ra_cfg, active_ra_overlay, stage_cert=True)
                pf_res = driver.preflight_remote_access(pf_payload)
                if not isinstance(pf_res, dict) or not pf_res.get("ok"):
                    pf_code = str((pf_res or {}).get("error_code") or "RA_CERT_INVALID")
                    raise ValueError(format_short_error(pf_code))
                staged_cert_gen = str(pf_res.get("cert_generation") or "").strip()
                if not staged_cert_gen:
                    raise ValueError(format_short_error("RA_CERT_BINDING_REQUIRED"))
                reapply_cert_binding = {
                    "mode": active_ra_cfg.mode,
                    "generation": staged_cert_gen,
                    "fqdn": active_ra_cfg.fqdn,
                    "external_chain_relpath": active_ra_cfg.cert_source.external_chain_relpath,
                    "external_key_relpath": active_ra_cfg.cert_source.external_key_relpath,
                }
        elif (
            ra_strict
            and isinstance(driver, NativeAgentDriver)
            and active_ra_cfg is not None
            and active_ra_cfg.enabled
            and active_ra_cfg.mode == "managed"
            and has_managed_tls
        ):
            _check_generation(driver, runtime)
            gw_ra_st = driver.get_remote_access_status() if hasattr(driver, "get_remote_access_status") else {}
            if not isinstance(gw_ra_st, dict) or not gw_ra_st.get("ok"):
                err_c = str((gw_ra_st or {}).get("error_code") or "GW_UNREACHABLE") if isinstance(gw_ra_st, dict) else "GW_UNREACHABLE"
                raise ValueError(format_short_error(err_c))
            if not hasattr(driver, "stage_managed_cert"):
                raise ValueError(format_short_error("RA_GATEWAY_CAPABILITY_MISSING"))
            acme_mgr = ACMEManager(store=store, gateway_driver_getter=lambda: driver)
            try:
                reapply_managed_prod_cert = acme_mgr.load_cert_for_gateway(
                    active_ra_cfg.fqdn,
                    environment="production",
                )
            except ACMEError as exc:
                err_code = exc.code
                if err_code == "RA_ACME_PRODUCTION_CERT_REQUIRED" and acme_mgr.has_staging_cert_for_fqdn(active_ra_cfg.fqdn):
                    err_code = "RA_ACME_STAGING_CERT_FORBIDDEN"
                raise ValueError(format_short_error(err_code)) from exc
            stage_payload = build_gateway_stage_managed_payload(
                active_ra_cfg,
                chain_pem=reapply_managed_prod_cert["chain_pem"],
                key_pem=reapply_managed_prod_cert["key_pem"],
                source_generation=reapply_managed_prod_cert["generation"],
                overlay=active_ra_overlay,
            )
            stage_res = driver.stage_managed_cert(stage_payload)
            if not isinstance(stage_res, dict) or not stage_res.get("ok"):
                st_code = str((stage_res or {}).get("error_code") or "RA_CERT_INVALID")
                raise ValueError(format_short_error(st_code))
            staged_cert_gen = str(stage_res.get("candidate_generation") or stage_res.get("cert_generation") or "").strip()
            if not staged_cert_gen:
                raise ValueError(format_short_error("RA_CERT_BINDING_REQUIRED"))
            reapply_cert_binding = {
                "mode": "managed",
                "generation": staged_cert_gen,
                "fqdn": active_ra_cfg.fqdn,
                "source_generation": reapply_managed_prod_cert["generation"],
            }

        if preflight:
            _check_generation(driver, runtime)
            if ra_strict and isinstance(driver, NativeAgentDriver):
                val_kwargs: dict[str, Any] = {
                    "managed_remote_access": True,
                    "revoked_users": revoked_users,
                }
                if reapply_cert_binding is not None:
                    val_kwargs["cert_binding"] = reapply_cert_binding
                status, detail = driver.validate_remote_config(config, **val_kwargs)
            else:
                status, detail = driver.validate_remote_config(config)
            if status != "ok":
                raise ValueError(format_short_error("VAL_SINGBOX_FAILED") if ra_strict else detail)
        _check_generation(driver, runtime)
        if ra_strict and isinstance(driver, NativeAgentDriver):
            apply_kwargs: dict[str, Any] = {
                "commit_sha": manifest["commit_sha"],
                "generation": gen,
                "managed_remote_access": True,
                "revoked_users": revoked_users,
            }
            if reapply_cert_binding is not None:
                apply_kwargs["cert_binding"] = reapply_cert_binding
            res = driver.apply_config_detailed(config, **apply_kwargs)
            outcome = _verify_managed_dispatch_outcome(
                store,
                driver,
                apply_res=res,
                candidate_sha256=expected_sha,
                expected_generation=gen,
                base_rev_version=base_rev_version,
                base_emergency_disabled=base_emergency,
                rendered_singbox=config,
                confirmed_generation=gen,
                is_reapply=True,
                expected_cert_leaf_sha256=(
                    str(reapply_managed_prod_cert["leaf_sha256"]) if reapply_managed_prod_cert is not None else ""
                ),
                expected_cert_mode=("managed" if reapply_managed_prod_cert is not None else ""),
            )
            if outcome.inflight_revocation or outcome.inflight_emergency:
                eviction_needed = True
                eviction_confirmed = outcome.compensation_confirmed
            if outcome.compensation_error:
                compensation_code = outcome.compensation_error
            if outcome.confirmed_ready:
                ok, detail = True, str(res.get("detail") or "ok")
                if (
                    reapply_managed_prod_cert is not None
                    and active_ra_cfg is not None
                    and outcome.gateway_cert_leaf_sha256.lower() == str(reapply_managed_prod_cert["leaf_sha256"]).lower()
                ):
                    try:
                        ACMEManager(store=store, gateway_driver_getter=lambda: driver).record_gateway_installed(
                            generation=reapply_managed_prod_cert["generation"],
                            leaf_sha256=reapply_managed_prod_cert["leaf_sha256"],
                            fqdn=active_ra_cfg.fqdn,
                            reload_mode="reapply_activated",
                        )
                    except Exception:
                        pass
            else:
                ok = False
                err_code_override = outcome.error_code or "GW_SYNC_FAILED"
                detail = format_short_error(err_code_override, compensation_code)
        elif hasattr(driver, "apply_config"):
            ok, detail = driver.apply_config(config, commit_sha=manifest["commit_sha"])
        else:
            ok, detail = driver.reload_gateway()
    except ValueError:
        if ra_strict and isinstance(driver, NativeAgentDriver) and (
            ra_store.revocation_version() != base_rev_version
            or (not base_emergency and ra_store.is_emergency_disabled())
        ):
            ev_ok, comp_err = _push_best_effort_gateway_revocation_eviction(
                driver, ra_store, label="reapply-exc-evict", confirmed_generation=gen
            )
            if not ev_ok:
                _persist_reapply_uncertain_lock(
                    store,
                    confirmed_generation=gen,
                    base_rev_version=base_rev_version,
                    reason=comp_err or "CAS_MISMATCH_NEEDS_RECONCILE",
                )
        raise
    except Exception as exc:
        if ra_strict and isinstance(driver, NativeAgentDriver) and (
            ra_store.revocation_version() != base_rev_version
            or (not base_emergency and ra_store.is_emergency_disabled())
        ):
            ev_ok, comp_err = _push_best_effort_gateway_revocation_eviction(
                driver, ra_store, label="reapply-exc-evict", confirmed_generation=gen
            )
            eviction_needed = True
            eviction_confirmed = ev_ok
            err_code_override = (
                "RA_EMERGENCY_DISABLED_LOCKED"
                if (not base_emergency and ra_store.is_emergency_disabled())
                else "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"
            )
            compensation_code = comp_err
        ok, detail = False, (
            format_short_error(err_code_override or "GW_SYNC_FAILED", compensation_code)
            if ra_strict
            else f"网关下发失败：{exc}"
        )

    # Final atomic re-check under live_lock + ra_store.lock right before recording ok=True
    if ra_strict and ok:
        late_conflict_code = ""
        with store.live_lock:
            with ra_store.lock:
                if not base_emergency and ra_store.is_emergency_disabled():
                    late_conflict_code = "RA_EMERGENCY_DISABLED_LOCKED"
                elif ra_store.has_pending_or_uncertain_intent():
                    late_conflict_code = "RA_PUBLISH_UNCERTAIN_LOCKED"
                elif (
                    ra_store.revocation_version() != base_rev_version
                    or (is_private and gen and ra_store.check_generation_revocations(gen, "singbox"))
                    or ra_store.check_singbox_json_for_revoked_users(config)
                ):
                    late_conflict_code = "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"
                elif (store.load_live_manifest() or {}).get("commit_sha") != manifest["commit_sha"]:
                    late_conflict_code = "GW_SYNC_FAILED"
                else:
                    sync = {
                        "endpoint": _gateway_endpoint(driver),
                        "driver": driver.driver_name, "sha": manifest["commit_sha"], "ok": True,
                        "applied_at": datetime.now(timezone.utc).isoformat(),
                        "error": None,
                    }
                    store.record_gateway_sync(sync)
                    manifest["gateway_sync"] = sync
                    return sync
        ok = False
        err_code_override = late_conflict_code
        eviction_needed = True
        eviction_confirmed = False
        if isinstance(driver, NativeAgentDriver):
            ev_ok, comp_err = _push_best_effort_gateway_revocation_eviction(
                driver,
                ra_store,
                label="reapply-late-evict",
                just_applied_sha=expected_sha,
                confirmed_generation=gen,
            )
            eviction_confirmed = ev_ok
            if comp_err:
                compensation_code = comp_err

    if ra_strict and not ok:
        if not eviction_needed and isinstance(driver, NativeAgentDriver) and (
            ra_store.revocation_version() != base_rev_version
            or (not base_emergency and ra_store.is_emergency_disabled())
        ):
            ev_ok, comp_err = _push_best_effort_gateway_revocation_eviction(
                driver, ra_store, label="reapply-tail-evict", confirmed_generation=gen
            )
            eviction_needed = True
            eviction_confirmed = ev_ok
            if not err_code_override or err_code_override == "GW_SYNC_FAILED":
                err_code_override = (
                    "RA_EMERGENCY_DISABLED_LOCKED"
                    if (not base_emergency and ra_store.is_emergency_disabled())
                    else "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"
                )
            if comp_err:
                compensation_code = comp_err
        if eviction_needed and not eviction_confirmed:
            _persist_reapply_uncertain_lock(
                store,
                confirmed_generation=gen,
                base_rev_version=base_rev_version,
                reason=compensation_code or err_code_override or "CAS_MISMATCH_NEEDS_RECONCILE",
            )

    if not ok:
        extra_secrets = store.collect_known_secrets()
        if isinstance(driver, GatewayDriver):
            token = driver._resolve_control_token() if isinstance(driver, NativeAgentDriver) else ""
            if token:
                extra_secrets.append(token)
            clash_sec = driver.get_clash_secret()
            if clash_sec:
                extra_secrets.append(clash_sec)
        detail = sanitize_sensitive_text(redact_secrets(detail, *extra_secrets), extra_secrets)
        if ra_strict:
            detail = format_short_error(err_code_override or "GW_SYNC_FAILED", compensation_code)
    sync = {
        "endpoint": _gateway_endpoint(driver),
        "driver": driver.driver_name, "sha": manifest["commit_sha"], "ok": ok,
        "applied_at": datetime.now(timezone.utc).isoformat() if ok else None,
        "error": None if ok else detail,
    }
    if ra_strict and not ok:
        sync["error_code"] = err_code_override or "GW_SYNC_FAILED"
        if compensation_code:
            sync["compensation_code"] = compensation_code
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
    use_active_remote_access: bool = False,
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

    # Fail-Closed gate when remote access was enabled/active but ADMIN_TOKEN is missing
    if store.remote_access.is_admin_auth_locked(settings):
        err_msg = format_short_error("RA_ADMIN_AUTH_MISSING")
        all_errors.append(err_msg)
        yield ("log", {"step": 1, "level": "error", "message": f"❌ {err_msg}"})
        yield _emit_step(0, "error", err_msg)
        yield (
            "result",
            {
                "passed": False,
                "applied": False,
                "error_code": "RA_ADMIN_AUTH_MISSING",
                "steps": steps_state,
                "errors": all_errors,
                "warnings": all_warnings,
                "diff": None,
            },
        )
        return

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

    # Freeze baseline live/isolation/generation/intent/revocation tuple BEFORE yielding to SSE client.
    gate_snapshot = capture_publish_gate_snapshot(store)
    ra_store = store.remote_access
    ra_active_rec = ra_store.load_active_record()
    ra_active_cfg = ra_store.load_active()
    ra_cfg = ra_active_cfg if use_active_remote_access else ra_store.load_draft()
    ra_emergency_disabled = bool(ra_active_rec.get("emergency_disabled", False))
    ra_has_pending_intent = bool(ra_store.has_pending_or_uncertain_intent())
    ra_managed = bool(ra_cfg.enabled)
    ra_transitioning_off = bool(ra_active_cfg.enabled and not ra_cfg.enabled)
    ra_private_isolation = bool(ra_managed or ra_active_cfg.enabled or ra_store.is_private_isolation_active())

    known_secrets = store.collect_known_secrets(
        proxies=proxies,
        singbox_overlay=sb_overlay,
        home_wg=home_wg,
    )
    if settings.admin_auth_token:
        known_secrets.append(settings.admin_auth_token)
    if isinstance(driver, NativeAgentDriver):
        ctl_tok = driver._resolve_control_token()
        if ctl_tok:
            known_secrets.append(ctl_tok)
    if isinstance(driver, GatewayDriver):
        clash_sec = driver.get_clash_secret()
        if clash_sec:
            known_secrets.append(clash_sec)

    # Unified pre-branch security gates (apply BEFORE any public/private branch even when draft is disabled!)
    if (ra_emergency_disabled or gate_snapshot.intent_status == "emergency_superseded") and use_active_remote_access:
        err_msg = format_short_error("RA_EMERGENCY_DISABLED_LOCKED")
        all_errors.append(err_msg)
        yield ("log", {"step": 1, "level": "error", "message": f"❌ {err_msg}"})
        yield _emit_step(0, "error", err_msg)
        yield (
            "result",
            {
                "passed": False,
                "applied": False,
                "error_code": "RA_EMERGENCY_DISABLED_LOCKED",
                "steps": steps_state,
                "errors": all_errors,
                "warnings": all_warnings,
                "diff": None,
            },
        )
        return

    convergent_recovery = False
    if ra_has_pending_intent and not ra_emergency_disabled:
        reconcile_res = await asyncio.to_thread(reconcile_pending_intent, store, driver)
        # Refresh frozen snapshot after reconciliation committed or aborted an undelivered intent
        gate_snapshot = capture_publish_gate_snapshot(store)
        ra_active_rec = ra_store.load_active_record()
        ra_active_cfg = ra_store.load_active()
        ra_cfg = ra_active_cfg if use_active_remote_access else ra_store.load_draft()
        ra_managed = bool(ra_cfg.enabled)
        ra_transitioning_off = bool(ra_active_cfg.enabled and not ra_cfg.enabled)
        ra_has_pending_intent = bool(ra_store.has_pending_or_uncertain_intent())
        ra_private_isolation = bool(ra_managed or ra_active_cfg.enabled or ra_store.is_private_isolation_active())

        if reconcile_res.get("status") == "uncertain" or ra_has_pending_intent:
            # Allow manual convergent recovery publish (never background auto-publish/rollback) to break
            # uncertain + revoke deadlocks using a clean, revocation-free candidate pushed to the gateway.
            if use_active_remote_access:
                err_msg = format_short_error("RA_PUBLISH_UNCERTAIN_LOCKED")
                all_errors.append(err_msg)
                yield ("log", {"step": 1, "level": "error", "message": f"❌ {err_msg}"})
                yield _emit_step(0, "error", err_msg)
                yield (
                    "result",
                    {
                        "passed": False,
                        "applied": False,
                        "error_code": "RA_PUBLISH_UNCERTAIN_LOCKED",
                        "steps": steps_state,
                        "errors": all_errors,
                        "warnings": all_warnings,
                        "diff": None,
                    },
                )
                return
            convergent_recovery = True
            recovery_warn = "检测到上次受管发布处于待对账状态（uncertain），本次将执行受控收敛恢复发布以强制同步最新撤销表与洁净配置"
            all_warnings.append(recovery_warn)
            yield ("log", {"step": 1, "level": "warn", "message": f"⚠️ {recovery_warn}"})

    # Any enabled RA, transition-off, emergency-disable recovery, or convergent recovery MUST use
    # Path A (same-host UDS gateway-first transaction; offline publish can never clear emergency/uncertain locks).
    ra_gateway_tx = bool(ra_managed or ra_transitioning_off or ra_emergency_disabled or convergent_recovery)

    # Managed Remote Access strict pre-flight gates (no offline bypass, no check_router=false, no skip reload)
    gw_ra_status: dict[str, Any] = {}
    if ra_gateway_tx:
        caps = ra_store.evaluate_capabilities(
            settings=settings,
            runtime_settings=runtime,
            gateway_driver=driver,
            probe_gateway=False,
        )
        if not caps["ready_to_enable"]:
            first_block = caps["blocking_reasons"][0]
            err_msg = format_short_error(first_block["code"])
            all_errors.append(err_msg)
            yield ("log", {"step": 1, "level": "error", "message": f"❌ {err_msg}"})
            yield _emit_step(0, "error", err_msg)
            yield (
                "result",
                {
                    "passed": False,
                    "applied": False,
                    "error_code": first_block["code"],
                    "steps": steps_state,
                    "errors": all_errors,
                    "warnings": all_warnings,
                    "diff": None,
                },
            )
            return

        if not check_router or (apply and not should_reload_gateway):
            err_msg = format_short_error("RA_GATEWAY_CHECK_REQUIRED")
            all_errors.append(err_msg)
            yield ("log", {"step": 1, "level": "error", "message": f"❌ {err_msg}"})
            yield _emit_step(0, "error", err_msg)
            yield (
                "result",
                {
                    "passed": False,
                    "applied": False,
                    "error_code": "RA_GATEWAY_CHECK_REQUIRED",
                    "steps": steps_state,
                    "errors": all_errors,
                    "warnings": all_warnings,
                    "diff": None,
                },
            )
            return

        try:
            validate_overlay_against_remote_access(sb_overlay, [ra_cfg])
            if ra_cfg.enabled:
                validate_mode_a_cert_source_required(ra_cfg)
                validate_remote_access_against_overlay(ra_cfg, sb_overlay)
                validate_grants_against_policy(ra_cfg, draft_policy)
        except RemoteAccessError as exc:
            err_msg = format_short_error(exc.code)
            all_errors.append(err_msg)
            yield ("log", {"step": 1, "level": "error", "message": f"❌ {err_msg}"})
            yield _emit_step(0, "error", err_msg)
            yield (
                "result",
                {
                    "passed": False,
                    "applied": False,
                    "error_code": exc.code,
                    "steps": steps_state,
                    "errors": all_errors,
                    "warnings": all_warnings,
                    "diff": None,
                },
            )
            return

        if ra_cfg.enabled and ra_store.check_config_for_revoked_users(ra_cfg):
            err_msg = format_short_error("RA_REVOKED_CREDENTIAL_IN_ARTIFACT")
            all_errors.append(err_msg)
            yield ("log", {"step": 1, "level": "error", "message": f"❌ {err_msg}"})
            yield _emit_step(0, "error", err_msg)
            yield (
                "result",
                {
                    "passed": False,
                    "applied": False,
                    "error_code": "RA_REVOKED_CREDENTIAL_IN_ARTIFACT",
                    "steps": steps_state,
                    "errors": all_errors,
                    "warnings": all_warnings,
                    "diff": None,
                },
            )
            return

        gw_ra_status = (
            await asyncio.to_thread(driver.get_remote_access_status)
            if hasattr(driver, "get_remote_access_status")
            else {"ok": False, "managed_remote_access_supported": False}
        )
        if not gw_ra_status.get("ok") or not gw_ra_status.get("managed_remote_access_supported"):
            code = "RA_GATEWAY_CAPABILITY_MISSING"
            err_msg = format_short_error(code)
            all_errors.append(err_msg)
            yield ("log", {"step": 1, "level": "error", "message": f"❌ {err_msg}"})
            yield _emit_step(0, "error", err_msg)
            yield (
                "result",
                {
                    "passed": False,
                    "applied": False,
                    "error_code": code,
                    "steps": steps_state,
                    "errors": all_errors,
                    "warnings": all_warnings,
                    "diff": None,
                },
            )
            return

    resolver = kernel_capabilities or KernelCapabilityResolver(
        settings, runtime, lambda: gateway_driver or driver, data_dir=store.data_dir,
    )
    can_live_probe = bool(check_router and driver.control_available)
    kernel_snapshot = await asyncio.to_thread(
        resolver.resolve, refresh=can_live_probe, allow_probe=can_live_probe,
        **({"driver": driver, "overlay": sb_overlay} if isinstance(resolver, KernelCapabilityResolver) else {}),
    )
    singbox_compat = resolver.build_generator_compat(kernel_snapshot)
    if isinstance(singbox_compat, dict):
        singbox_compat = dict(singbox_compat)
        singbox_compat.setdefault("tags_known", bool(kernel_snapshot.get("tags_known", False)))

    # Strong with_quic gate whenever Hysteria2 managed remote access endpoint is enabled
    if ra_cfg.enabled and any(ep.protocol == "hysteria2" for ep in ra_cfg.endpoints):
        eff_tags = {
            str(t).strip().lower()
            for t in (
                (gw_ra_status.get("singbox_tags") or [])
                or (kernel_snapshot.get("tags") or [])
            )
            if str(t).strip()
        }
        tags_verified = bool(gw_ra_status.get("singbox_tags")) or bool(kernel_snapshot.get("tags_known", False))
        if not tags_verified or "with_quic" not in eff_tags:
            err_msg = format_short_error("RA_QUIC_TAG_MISSING")
            all_errors.append(err_msg)
            yield ("log", {"step": 1, "level": "error", "message": f"❌ {err_msg}"})
            yield _emit_step(0, "error", err_msg)
            yield (
                "result",
                {
                    "passed": False,
                    "applied": False,
                    "error_code": "RA_QUIC_TAG_MISSING",
                    "steps": steps_state,
                    "errors": all_errors,
                    "warnings": all_warnings,
                    "diff": None,
                },
            )
            return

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
    yield _emit_step(1, "running", "正在通过 policygate-render 渲染三端配置 ...")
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
    ra_conflicts: list[dict[str, Any]] = []
    gw_preflight: dict[str, Any] | None = None
    ra_cert_binding: dict[str, Any] | None = None
    ra_managed_prod_cert: dict[str, Any] | None = None
    if ra_cfg.enabled and ra_gateway_tx and ra_cfg.mode == "external":
        if not ra_cfg.cert_source.external_chain_relpath or not ra_cfg.cert_source.external_key_relpath:
            err_msg = format_short_error("RA_CERT_MISSING")
            all_errors.append(err_msg)
            yield ("log", {"step": 2, "level": "error", "message": f"❌ {err_msg}"})
            yield _emit_step(1, "error", err_msg)
            yield (
                "result",
                {
                    "passed": False,
                    "applied": False,
                    "error_code": "RA_CERT_MISSING",
                    "steps": steps_state,
                    "errors": all_errors,
                    "warnings": all_warnings,
                    "diff": None,
                    "target_kernel": target_kernel,
                    "degradations": degradations,
                    "remote_access_conflicts": ra_conflicts,
                },
            )
            return
        if gw_ra_status.get("contract_version") == "phase1b":
            if not hasattr(driver, "preflight_remote_access"):
                err_msg = format_short_error("RA_GATEWAY_CAPABILITY_MISSING")
                all_errors.append(err_msg)
                yield ("log", {"step": 2, "level": "error", "message": f"❌ {err_msg}"})
                yield _emit_step(1, "error", err_msg)
                yield (
                    "result",
                    {
                        "passed": False,
                        "applied": False,
                        "error_code": "RA_GATEWAY_CAPABILITY_MISSING",
                        "steps": steps_state,
                        "errors": all_errors,
                        "warnings": all_warnings,
                        "diff": None,
                        "target_kernel": target_kernel,
                        "degradations": degradations,
                        "remote_access_conflicts": ra_conflicts,
                    },
                )
                return
            pf_payload = build_gateway_preflight_payload(ra_cfg, sb_overlay, stage_cert=True)
            gw_preflight = await asyncio.to_thread(driver.preflight_remote_access, pf_payload)
            if not isinstance(gw_preflight, dict) or not gw_preflight.get("ok"):
                pf_code = str((gw_preflight or {}).get("error_code") or "RA_CERT_INVALID")
                err_msg = format_short_error(pf_code)
                all_errors.append(err_msg)
                yield ("log", {"step": 2, "level": "error", "message": f"❌ {err_msg}"})
                yield _emit_step(1, "error", err_msg)
                yield (
                    "result",
                    {
                        "passed": False,
                        "applied": False,
                        "error_code": pf_code,
                        "steps": steps_state,
                        "errors": all_errors,
                        "warnings": all_warnings,
                        "diff": None,
                        "target_kernel": target_kernel,
                        "degradations": degradations,
                        "remote_access_conflicts": ra_conflicts,
                    },
                )
                return
            staged_cert_gen = str(gw_preflight.get("cert_generation") or "").strip()
            if staged_cert_gen:
                ra_cert_binding = {
                    "mode": ra_cfg.mode,
                    "generation": staged_cert_gen,
                    "fqdn": ra_cfg.fqdn,
                    "external_chain_relpath": ra_cfg.cert_source.external_chain_relpath,
                    "external_key_relpath": ra_cfg.cert_source.external_key_relpath,
                }
    elif ra_cfg.enabled and ra_gateway_tx and ra_cfg.mode == "managed":
        if not hasattr(driver, "stage_managed_cert"):
            err_msg = format_short_error("RA_GATEWAY_CAPABILITY_MISSING")
            all_errors.append(err_msg)
            yield ("log", {"step": 2, "level": "error", "message": f"❌ {err_msg}"})
            yield _emit_step(1, "error", err_msg)
            yield (
                "result",
                {
                    "passed": False,
                    "applied": False,
                    "error_code": "RA_GATEWAY_CAPABILITY_MISSING",
                    "steps": steps_state,
                    "errors": all_errors,
                    "warnings": all_warnings,
                    "diff": None,
                    "target_kernel": target_kernel,
                    "degradations": degradations,
                    "remote_access_conflicts": ra_conflicts,
                },
            )
            return
        acme_mgr = ACMEManager(store=store, gateway_driver_getter=lambda: driver)
        try:
            ra_managed_prod_cert = await asyncio.to_thread(
                acme_mgr.load_cert_for_gateway,
                ra_cfg.fqdn,
                environment="production",
            )
        except ACMEError as exc:
            err_code = exc.code
            if err_code == "RA_ACME_PRODUCTION_CERT_REQUIRED" and await asyncio.to_thread(
                acme_mgr.has_staging_cert_for_fqdn, ra_cfg.fqdn
            ):
                err_code = "RA_ACME_STAGING_CERT_FORBIDDEN"
            err_msg = format_short_error(err_code)
            all_errors.append(err_msg)
            yield ("log", {"step": 2, "level": "error", "message": f"❌ {err_msg}"})
            yield _emit_step(1, "error", err_msg)
            yield (
                "result",
                {
                    "passed": False,
                    "applied": False,
                    "error_code": err_code,
                    "steps": steps_state,
                    "errors": all_errors,
                    "warnings": all_warnings,
                    "diff": None,
                    "target_kernel": target_kernel,
                    "degradations": degradations,
                    "remote_access_conflicts": ra_conflicts,
                },
            )
            return
        stage_payload = build_gateway_stage_managed_payload(
            ra_cfg,
            chain_pem=ra_managed_prod_cert["chain_pem"],
            key_pem=ra_managed_prod_cert["key_pem"],
            source_generation=ra_managed_prod_cert["generation"],
            overlay=sb_overlay,
        )
        gw_preflight = await asyncio.to_thread(driver.stage_managed_cert, stage_payload)
        if not isinstance(gw_preflight, dict) or not gw_preflight.get("ok"):
            pf_code = str((gw_preflight or {}).get("error_code") or "RA_CERT_INVALID")
            err_msg = format_short_error(pf_code)
            all_errors.append(err_msg)
            yield ("log", {"step": 2, "level": "error", "message": f"❌ {err_msg}"})
            yield _emit_step(1, "error", err_msg)
            yield (
                "result",
                {
                    "passed": False,
                    "applied": False,
                    "error_code": pf_code,
                    "steps": steps_state,
                    "errors": all_errors,
                    "warnings": all_warnings,
                    "diff": None,
                    "target_kernel": target_kernel,
                    "degradations": degradations,
                    "remote_access_conflicts": ra_conflicts,
                },
            )
            return
        staged_cert_gen = str(
            gw_preflight.get("candidate_generation") or gw_preflight.get("cert_generation") or ""
        ).strip()
        if staged_cert_gen:
            ra_cert_binding = {
                "mode": "managed",
                "generation": staged_cert_gen,
                "fqdn": ra_cfg.fqdn,
                "source_generation": ra_managed_prod_cert["generation"],
            }

    cert_chain_path = (
        str((gw_preflight or {}).get("installed_chain_path") or gw_ra_status.get("installed_chain_path") or "").strip()
        or "/secrets/tls/active/chain.pem"
    )
    cert_key_path = (
        str((gw_preflight or {}).get("installed_key_path") or gw_ra_status.get("installed_key_path") or "").strip()
        or "/secrets/tls/active/key.pem"
    )
    protected_cidrs = collect_protected_cidrs(
        ra_cfg,
        singbox_overlay=sb_overlay,
        runtime_settings=runtime,
    ) if ra_cfg.enabled else []
    try:
        ra_materials = ra_store.build_render_materials(
            ra_cfg,
            cert_chain_path=cert_chain_path,
            cert_key_path=cert_key_path,
            protected_cidrs=protected_cidrs,
        )
    except RemoteAccessError as exc:
        err_msg = format_short_error(exc.code)
        all_errors.append(err_msg)
        yield ("log", {"step": 2, "level": "error", "message": f"❌ {err_msg}"})
        yield _emit_step(1, "error", err_msg)
        yield (
            "result",
            {
                "passed": False,
                "applied": False,
                "error_code": exc.code,
                "steps": steps_state,
                "errors": all_errors,
                "warnings": all_warnings,
                "diff": None,
                "target_kernel": target_kernel,
                "degradations": degradations,
                "remote_access_conflicts": ra_conflicts,
            },
        )
        return

    has_rendered_ra_listeners = bool(
        isinstance(ra_materials, dict)
        and isinstance(ra_materials.get("server"), dict)
        and ra_materials["server"].get("endpoints")
    )
    if (
        ra_cfg.enabled
        and ra_gateway_tx
        and (
            (ra_cfg.mode == "external" and gw_ra_status.get("contract_version") == "phase1b")
            or ra_cfg.mode == "managed"
        )
        and has_rendered_ra_listeners
        and ra_cert_binding is None
    ):
        err_msg = format_short_error("RA_CERT_BINDING_REQUIRED")
        all_errors.append(err_msg)
        yield ("log", {"step": 2, "level": "error", "message": f"❌ {err_msg}"})
        yield _emit_step(1, "error", err_msg)
        yield (
            "result",
            {
                "passed": False,
                "applied": False,
                "error_code": "RA_CERT_BINDING_REQUIRED",
                "steps": steps_state,
                "errors": all_errors,
                "warnings": all_warnings,
                "diff": None,
                "target_kernel": target_kernel,
                "degradations": degradations,
                "remote_access_conflicts": ra_conflicts,
            },
        )
        return
    render_kwargs: dict[str, Any] = {"singbox_compat": singbox_compat}
    if ra_materials is not None:
        render_kwargs["remote_access_materials"] = ra_materials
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
                **render_kwargs,
            )
            raw_degs = render_meta.get("degradations") if isinstance(render_meta, dict) else None
            if isinstance(raw_degs, list):
                degradations = [d for d in raw_degs if isinstance(d, dict)]
            raw_ra_conflicts = render_meta.get("remote_access_conflicts") if isinstance(render_meta, dict) else None
            if isinstance(raw_ra_conflicts, list):
                ra_conflicts = [c for c in raw_ra_conflicts if isinstance(c, dict)]
        else:
            rendered = await asyncio.to_thread(
                renderer.render_all,
                compiled.rules_json,
                proxies,
                sb_overlay,
                client_overlay,
                home_wg,
                devices,
                **render_kwargs,
            )
    except Exception as exc:
        safe_exc = format_short_error("VAL_RENDER_FAILED") if ra_private_isolation else f"渲染失败: {sanitize_sensitive_text(exc, known_secrets)}"
        all_errors.append(safe_exc)
        yield ("log", {"step": 2, "level": "error", "message": f"❌ {safe_exc}"})
        yield _emit_step(1, "error", safe_exc)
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
                "remote_access_conflicts": ra_conflicts,
            },
        )
        return

    if ra_cfg.enabled:
        seen_conflict_keys: set[tuple[str, str, str]] = {
            (str(c.get("code") or ""), str(c.get("group") or ""), str(c.get("proxy_name") or ""))
            for c in ra_conflicts
        }
        for extra_c in inspect_client_overlay_conflicts(ra_cfg, client_overlay):
            ckey = (str(extra_c.get("code") or ""), str(extra_c.get("group") or ""), str(extra_c.get("proxy_name") or ""))
            if ckey not in seen_conflict_keys:
                seen_conflict_keys.add(ckey)
                ra_conflicts.append(extra_c)
        for conflict in ra_conflicts:
            c_msg = sanitize_sensitive_text(str(conflict.get("message") or conflict.get("code") or ""), known_secrets)
            if c_msg and c_msg not in all_warnings:
                all_warnings.append(f"[远程接入冲突提示] {c_msg}")
                yield ("log", {"step": 2, "level": "warn", "message": f"⚠️ [远程接入冲突提示] {c_msg}"})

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

    revoked_users_list = ra_store.revoked_user_ids()
    if ra_store.check_singbox_json_for_revoked_users(rendered["singbox"]):
        val_failed = True
        rev_err = format_short_error("RA_REVOKED_CREDENTIAL_IN_ARTIFACT")
        all_errors.append(rev_err)
        yield ("log", {"step": 3, "level": "error", "message": f"[sing-box] {rev_err}"})

    if ra_materials is not None:
        integrity_errors = verify_rendered_remote_access_integrity(rendered, ra_cfg, ra_materials)
        if integrity_errors:
            val_failed = True
            for i_err in integrity_errors:
                safe_ie = format_short_error("RA_CLIENT_INTEGRITY_FAILED", sanitize_sensitive_text(i_err, known_secrets))
                all_errors.append(safe_ie)
                yield ("log", {"step": 3, "level": "error", "message": f"[远程接入完整性] {safe_ie}"})

    sb_status, sb_detail, sb_warns = await asyncio.to_thread(
        _validate_singbox_detailed,
        rendered["singbox"],
        settings,
        check_router,
        driver,
        target_kernel=target_kernel,
        proxies=proxies,
        managed_remote_access=ra_gateway_tx,
        revoked_users=revoked_users_list,
        cert_binding=ra_cert_binding,
        known_secrets=known_secrets,
    )
    sb_detail = sanitize_sensitive_text(sb_detail, known_secrets)
    yield ("log", {"step": 3, "level": "ok" if sb_status == "ok" else ("warn" if sb_status == "skipped" else "error"), "message": f"[sing-box] {sb_detail}"})
    for sbw in sb_warns:
        clean_sbw = sanitize_sensitive_text(sbw, known_secrets)
        all_warnings.append(clean_sbw)
        yield ("log", {"step": 3, "level": "warn", "message": f"⚠️ {clean_sbw}"})
    if sb_status == "error":
        val_failed = True
        all_errors.append(sb_detail)

    cl_status, cl_detail = await asyncio.to_thread(
        _validate_clash,
        rendered["clash"],
        settings,
        None,
        known_secrets=known_secrets,
        strict_sanitized_errors=ra_private_isolation,
    )
    cl_detail = sanitize_sensitive_text(cl_detail, known_secrets)
    yield ("log", {"step": 3, "level": "ok" if cl_status == "ok" else ("warn" if cl_status == "skipped" else "error"), "message": f"[Clash] {cl_detail}"})
    if cl_status == "error":
        val_failed = True
        all_errors.append(cl_detail)

    sg_status, sg_detail, sg_warns = _validate_surge(rendered["surge"], None)
    sg_detail = format_short_error("VAL_SURGE_FAILED") if (sg_status == "error" and ra_private_isolation) else sanitize_sensitive_text(sg_detail, known_secrets)
    yield ("log", {"step": 3, "level": "ok" if sg_status == "ok" else "error", "message": f"[Surge] {sg_detail}"})
    for sw in sg_warns:
        clean_sw = sanitize_sensitive_text(sw, known_secrets)
        all_warnings.append(f"Surge {clean_sw}")
        yield ("log", {"step": 3, "level": "warn", "message": f"⚠️ Surge {clean_sw}"})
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
            st, det = await asyncio.to_thread(
                _validate_clash,
                rendered[key],
                settings,
                expect_ip,
                known_secrets=known_secrets,
                strict_sanitized_errors=ra_private_isolation,
            )
        else:
            st, det, _ = _validate_surge(rendered[key], expect_ip)
            if st == "error" and ra_private_isolation:
                det = format_short_error("VAL_SURGE_FAILED")
        det = sanitize_sensitive_text(det, known_secrets)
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
    ra_config_changed = ra_cfg.model_dump(mode="json") != ra_active_cfg.model_dump(mode="json")
    storage_migrating = bool(ra_private_isolation and (not live_manifest or live_manifest.get("artifact_storage") != "private"))
    emergency_recovering = bool(ra_active_rec.get("emergency_disabled", False))
    if ra_config_changed or storage_migrating or convergent_recovery or emergency_recovering:
        diff["has_changes"] = True
        diff["remote_access_changed"] = True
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
                "remote_access_conflicts": ra_conflicts,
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
                "remote_access_conflicts": ra_conflicts,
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
                "remote_access_conflicts": ra_conflicts,
            },
        )
        return

    yield _emit_step(4, "running", "正在发布与同步网关 ..." if diff["has_changes"] else "正在重新同步线上版本 ...")

    def publish_and_sync() -> tuple[dict[str, Any], dict[str, Any] | None]:
        with store.publish_lock:
            _check_generation(driver, runtime)
            # Unified publish lock-entry gate across ALL paths (Path A, Path B, Path C, auto-refresh, rollback):
            # verifies frozen snapshot consistency AND forbids background tasks from hijacking/overwriting uncertain intents!
            manifest, cur_active_rec, prior_intent = _verify_publish_gate_in_lock(
                store,
                gate_snapshot,
                live_manifest_sha=str((live_manifest or {}).get("commit_sha") or ""),
                use_active_remote_access=use_active_remote_access,
                allow_convergent_recovery=bool(convergent_recovery and not use_active_remote_access),
                allow_emergency_recovery=bool(ra_emergency_disabled and not use_active_remote_access),
                ra_private_isolation_planned=ra_private_isolation,
            )

            # Path A: Gateway-First Managed / Recovery Remote Access Transaction
            if ra_gateway_tx:
                current_src_cfg = ra_store.load_active() if use_active_remote_access else ra_store.load_draft()
                if current_src_cfg.revision != ra_cfg.revision:
                    raise RemoteAccessError("RA_REVISION_CONFLICT")
                if (ra_cfg.enabled and ra_store.check_config_for_revoked_users(ra_cfg)) or ra_store.check_singbox_json_for_revoked_users(rendered["singbox"]):
                    raise RemoteAccessError("RA_REVOKED_CREDENTIAL_IN_ARTIFACT")

                # Preserve any existing uncertain/pending intent so failed recovery attempts NEVER clear the lock!
                had_prior_uncertain_lock = (
                    isinstance(prior_intent, dict)
                    and prior_intent.get("status") in {"pending", "gateway_applied", "uncertain"}
                )
                prior_intent_snapshot = copy.deepcopy(prior_intent) if had_prior_uncertain_lock else None
                base_rev_version = ra_store.revocation_version()

                commit_msg = (message or "").strip() or summarize_diff_commit_message(diff)
                gen = ra_store.new_generation_id()
                candidate_sha256 = hashlib.sha256(rendered["singbox"].encode("utf-8")).hexdigest()
                prev_active_gen = str(cur_active_rec.get("active_generation") or "")
                prev_active_sha = str(cur_active_rec.get("active_sha256") or "")

                # Query REAL gateway pre-state inside publish_lock before writing intent.json!
                assert isinstance(driver, NativeAgentDriver)
                gw_pre = driver.get_remote_access_status()
                if not gw_pre.get("ok") or not gw_pre.get("managed_remote_access_supported"):
                    raise RemoteAccessError("RA_GATEWAY_CAPABILITY_MISSING")
                if gw_pre.get("apply_in_progress"):
                    raise RemoteAccessError("RA_PUBLISH_UNCERTAIN_LOCKED")
                gw_prev_sha = str(gw_pre.get("active_sha256") or "")
                gw_prev_gen = str(gw_pre.get("generation") or "")
                gw_first_managed = gw_prev_gen == ""

                # Re-verify latest Mode B production certificate generation INSIDE `store.publish_lock`
                # BEFORE writing `ever_enabled`, staging generations, or persisting `intent.json`!
                # If a background ACME renewal completed while this publish was rendering/validating,
                # upgrade the staged cert binding to the newer generation so an older publish NEVER
                # overwrites a freshly renewed certificate on gateway-ctl!
                eff_cert_binding = ra_cert_binding
                eff_managed_prod_cert = ra_managed_prod_cert
                if ra_cfg.enabled and ra_cfg.mode == "managed" and eff_managed_prod_cert is not None:
                    lock_acme_mgr = ACMEManager(store=store, gateway_driver_getter=lambda: driver)
                    try:
                        latest_prod_cert = lock_acme_mgr.load_cert_for_gateway(
                            ra_cfg.fqdn,
                            environment="production",
                        )
                    except ACMEError as exc:
                        raise RemoteAccessError(exc.code) from exc
                    if (
                        latest_prod_cert["generation"] != eff_managed_prod_cert["generation"]
                        or latest_prod_cert["leaf_sha256"].lower() != eff_managed_prod_cert["leaf_sha256"].lower()
                    ):
                        fresh_stage_payload = build_gateway_stage_managed_payload(
                            ra_cfg,
                            chain_pem=latest_prod_cert["chain_pem"],
                            key_pem=latest_prod_cert["key_pem"],
                            source_generation=latest_prod_cert["generation"],
                            overlay=sb_overlay,
                        )
                        fresh_stage_res = driver.stage_managed_cert(fresh_stage_payload)
                        if not isinstance(fresh_stage_res, dict) or not fresh_stage_res.get("ok"):
                            pf_code = str((fresh_stage_res or {}).get("error_code") or "RA_CERT_INVALID")
                            raise RemoteAccessError(pf_code)
                        fresh_staged_gen = str(
                            fresh_stage_res.get("candidate_generation")
                            or fresh_stage_res.get("cert_generation")
                            or ""
                        ).strip()
                        if not fresh_staged_gen:
                            raise RemoteAccessError("RA_CERT_BINDING_REQUIRED")
                        fresh_binding = {
                            "mode": "managed",
                            "generation": fresh_staged_gen,
                            "fqdn": ra_cfg.fqdn,
                            "source_generation": latest_prod_cert["generation"],
                        }
                        val_st, _val_det = driver.validate_remote_config(
                            rendered["singbox"],
                            managed_remote_access=True,
                            revoked_users=ra_store.revoked_user_ids(),
                            cert_binding=fresh_binding,
                        )
                        if val_st != "ok":
                            raise RemoteAccessError("VAL_SINGBOX_FAILED")
                        eff_cert_binding = fresh_binding
                        eff_managed_prod_cert = latest_prod_cert

                # Before flipping ever_enabled=True for the first time, atomically snapshot verified public
                # base Clash/Surge artifacts ONLY (NEVER singbox or device variants) into SECRETS_DIR/remote-access/base_fallback/
                # so an explicit 422 rejection never breaks general Clash/Surge subscriptions.
                with store.live_lock:
                    with ra_store.lock:
                        if not ra_store.is_migrated() and manifest and manifest.get("artifact_storage") != "private":
                            fb_artifacts: dict[str, str] = {}
                            for base_tgt in ("clash", "surge"):
                                base_text = store.verified_artifact(base_tgt)
                                if base_text:
                                    fb_artifacts[base_tgt] = base_text
                            if fb_artifacts:
                                ra_store.capture_base_fallback(
                                    str(manifest.get("commit_sha") or ""),
                                    str(manifest.get("short_sha") or ""),
                                    fb_artifacts,
                                )
                        ra_store.mark_ever_enabled()

                # Step 5.1: Stage immutable candidate generation strictly in SECRETS_DIR/remote-access/generations/<gen>/
                gen_index = ra_store.stage_generation(gen, rendered, config=ra_cfg)

                # Step 5.2: Persist durable intent with REAL gateway pre-state & revocation version BEFORE invoking /v1/apply
                intent = ra_store.save_intent(
                    {
                        "intent_id": f"intent-{uuid.uuid4().hex[:12]}",
                        "status": "pending",
                        "generation": gen,
                        "candidate_sha256": candidate_sha256,
                        "previous_active_generation": prev_active_gen,
                        "previous_active_sha256": prev_active_sha,
                        "gateway_previous_generation": gw_prev_gen,
                        "gateway_previous_sha256": gw_prev_sha,
                        "gateway_first_managed": gw_first_managed,
                        "convergent_recovery": convergent_recovery,
                        "prior_uncertain_intent": prior_intent_snapshot,
                        "base_revocation_version": base_rev_version,
                        "remote_access_revision": ra_cfg.revision,
                        "remote_access_enabled": bool(ra_cfg.enabled),
                        "candidate_config": ra_cfg.model_dump(mode="json"),
                        "policy_yaml": draft_yaml,
                        "rules_json": compiled.rules_json,
                        "commit_message": commit_msg,
                        "nodes_fingerprint": nodes_fingerprint,
                        "singbox_compat": singbox_compat,
                        "target_kernel": target_kernel,
                        "degradations": degradations,
                        "created_at": datetime.now(timezone.utc).isoformat(),
                    }
                )

                def _preserve_prior_or_abort(err_code: str) -> None:
                    if had_prior_uncertain_lock and isinstance(prior_intent_snapshot, dict):
                        restored = copy.deepcopy(prior_intent_snapshot)
                        restored["status"] = "uncertain"
                        restored["last_recovery_error"] = err_code
                        ra_store.save_intent(restored)
                    else:
                        intent["status"] = "aborted"
                        intent["last_error_code"] = err_code
                        ra_store.save_intent(intent)

                # Step 5.3: Apply to gateway FIRST using real gateway pre-state CAS + bound staged cert generation
                apply_kwargs: dict[str, Any] = {
                    "commit_sha": f"ra:{gen}",
                    "generation": gen,
                    "expected_active_sha256": gw_prev_sha,
                    "managed_remote_access": True,
                    "revoked_users": ra_store.revoked_user_ids(),
                }
                if eff_cert_binding is not None:
                    apply_kwargs["cert_binding"] = eff_cert_binding
                apply_res = driver.apply_config_detailed(rendered["singbox"], **apply_kwargs)
                outcome = _verify_managed_dispatch_outcome(
                    store,
                    driver,
                    apply_res=apply_res,
                    candidate_sha256=candidate_sha256,
                    expected_generation=gen,
                    base_rev_version=base_rev_version,
                    base_emergency_disabled=ra_emergency_disabled,
                    rendered_singbox=rendered["singbox"],
                    ra_cfg=ra_cfg,
                    gw_prev_sha=gw_prev_sha,
                    gw_prev_gen=gw_prev_gen,
                    gw_first_managed=gw_first_managed,
                    confirmed_generation=prev_active_gen,
                    is_reapply=False,
                    expected_cert_leaf_sha256=(
                        str(eff_managed_prod_cert["leaf_sha256"]) if eff_managed_prod_cert is not None else ""
                    ),
                    expected_cert_mode=("managed" if eff_managed_prod_cert is not None else ""),
                )

                if not outcome.confirmed_ready:
                    comp_suffix = outcome.compensation_error or ""
                    if outcome.inflight_emergency:
                        intent["status"] = "emergency_superseded"
                        intent["last_error_code"] = comp_suffix or "RA_EMERGENCY_DISABLED_LOCKED"
                        ra_store.save_intent(intent)
                        raise RemoteAccessError("RA_EMERGENCY_DISABLED_LOCKED", comp_suffix or None)
                    if outcome.inflight_revocation:
                        intent["status"] = "uncertain"
                        intent["last_error_code"] = comp_suffix or "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"
                        ra_store.save_intent(intent)
                        raise RemoteAccessError("RA_REVOKED_CREDENTIAL_IN_ARTIFACT", comp_suffix or None)
                    if outcome.matched_pre_state_ready:
                        _preserve_prior_or_abort(outcome.error_code or "RA_GATEWAY_APPLY_FAILED")
                        raise RemoteAccessError("RA_GATEWAY_APPLY_FAILED")
                    intent["status"] = "uncertain"
                    intent["last_error_code"] = outcome.error_code or "RA_PUBLISH_UNCERTAIN_LOCKED"
                    ra_store.save_intent(intent)
                    safe_code = (
                        outcome.error_code
                        if outcome.error_code in ERROR_CODE_MESSAGES
                        else "RA_PUBLISH_UNCERTAIN_LOCKED"
                    )
                    raise RemoteAccessError(safe_code)

                # Step 5.4: Final atomic re-check + commit under live_lock + ra_store.lock so no concurrent
                # revocation or emergency-disable can slip between post-guard and active pointer switch!
                ra_meta = {
                    "enabled": bool(ra_cfg.enabled),
                    "mode": ra_cfg.mode,
                    "generation": gen,
                    "revision": ra_cfg.revision,
                    "endpoint_count": len(ra_cfg.endpoints),
                    "grant_count": sum(1 for g in ra_cfg.grants if g.enabled),
                }
                sync = {
                    "endpoint": _gateway_endpoint(driver),
                    "driver": driver.driver_name,
                    "ok": True,
                    "applied_at": outcome.applied_at or datetime.now(timezone.utc).isoformat(),
                    "generation": gen,
                    "error": None,
                }
                inflight_revocation_conflict = False
                inflight_emergency_conflict = False
                with store.live_lock:
                    with ra_store.lock:
                        if not ra_emergency_disabled and ra_store.is_emergency_disabled():
                            inflight_emergency_conflict = True
                            intent["status"] = "emergency_superseded"
                            intent["last_error_code"] = "RA_EMERGENCY_DISABLED_LOCKED"
                            ra_store.save_intent(intent)
                        elif (
                            ra_store.revocation_version() != base_rev_version
                            or (ra_cfg.enabled and ra_store.check_config_for_revoked_users(ra_cfg))
                            or ra_store.check_singbox_json_for_revoked_users(rendered["singbox"])
                        ):
                            inflight_revocation_conflict = True
                            intent["status"] = "uncertain"
                            intent["last_error_code"] = "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"
                            ra_store.save_intent(intent)
                        else:
                            # Checkpoint: gateway confirmed ready + zero in-flight revocation; switch active atomically!
                            intent["status"] = "gateway_applied"
                            ra_store.save_intent(intent)
                            ra_store.activate_generation(
                                ra_cfg,
                                generation=gen,
                                active_sha256=candidate_sha256,
                                clear_emergency_disabled=True,
                            )
                            manifest = store.commit_private_live_atomic(
                                draft_yaml,
                                compiled.rules_json,
                                gen_index,
                                commit_msg,
                                nodes_fingerprint=nodes_fingerprint,
                                singbox_compat=singbox_compat,
                                target_kernel=target_kernel,
                                degradations=degradations,
                                remote_access_meta=ra_meta,
                                gateway_sync=sync,
                            )

                if inflight_emergency_conflict:
                    _ev_ok, comp_err = _push_best_effort_gateway_revocation_eviction(
                        driver,
                        ra_store,
                        label=f"emergency-evict-{gen}",
                        exclude_generation=gen,
                        just_applied_sha=candidate_sha256,
                        confirmed_generation=prev_active_gen,
                    )
                    if comp_err:
                        intent["last_error_code"] = comp_err
                        ra_store.save_intent(intent)
                    raise RemoteAccessError("RA_EMERGENCY_DISABLED_LOCKED", comp_err or None)

                if inflight_revocation_conflict:
                    _ev_ok, comp_err = _push_best_effort_gateway_revocation_eviction(
                        driver,
                        ra_store,
                        label=f"revoke-evict-{gen}",
                        exclude_generation=gen,
                        just_applied_sha=candidate_sha256,
                        confirmed_generation=prev_active_gen,
                    )
                    if comp_err:
                        intent["last_error_code"] = comp_err
                        ra_store.save_intent(intent)
                    raise RemoteAccessError("RA_REVOKED_CREDENTIAL_IN_ARTIFACT", comp_err or None)

                sync["sha"] = manifest["commit_sha"]
                intent["status"] = "committed"
                intent["commit_sha"] = manifest["commit_sha"]
                ra_store.save_intent(intent)
                if (
                    ra_cfg.enabled
                    and ra_cfg.mode == "managed"
                    and eff_managed_prod_cert is not None
                    and outcome.gateway_cert_leaf_sha256.lower() == str(eff_managed_prod_cert["leaf_sha256"]).lower()
                ):
                    try:
                        ACMEManager(store=store, gateway_driver_getter=lambda: driver).record_gateway_installed(
                            generation=eff_managed_prod_cert["generation"],
                            leaf_sha256=eff_managed_prod_cert["leaf_sha256"],
                            fqdn=ra_cfg.fqdn,
                            reload_mode="apply_activated",
                        )
                    except Exception:
                        pass
                ra_store.prune_generations(protect=(gen,))
                return manifest, sync

            # Path B: Post-migration disabled state (persist private artifact isolation; NEVER clear emergency_disabled!)
            if ra_private_isolation:
                if diff["has_changes"]:
                    commit_msg = (message or "").strip() or summarize_diff_commit_message(diff)
                    gen = ra_store.new_generation_id()
                    candidate_sha256 = hashlib.sha256(rendered["singbox"].encode("utf-8")).hexdigest()
                    gen_index = ra_store.stage_generation(gen, rendered, config=ra_cfg)
                    ra_meta = {
                        "enabled": False,
                        "mode": ra_cfg.mode,
                        "generation": gen,
                        "revision": ra_cfg.revision,
                        "endpoint_count": len(ra_cfg.endpoints),
                        "grant_count": 0,
                    }
                    with store.live_lock:
                        with ra_store.lock:
                            if ra_store.is_emergency_disabled():
                                raise RemoteAccessError("RA_EMERGENCY_DISABLED_LOCKED")
                            if ra_store.has_pending_or_uncertain_intent():
                                raise RemoteAccessError("RA_PUBLISH_UNCERTAIN_LOCKED")
                            ra_store.activate_generation(
                                ra_cfg,
                                generation=gen,
                                active_sha256=candidate_sha256,
                                clear_emergency_disabled=False,
                            )
                            manifest = store.commit_private_live_atomic(
                                draft_yaml,
                                compiled.rules_json,
                                gen_index,
                                commit_msg,
                                nodes_fingerprint=nodes_fingerprint,
                                singbox_compat=singbox_compat,
                                target_kernel=target_kernel,
                                degradations=degradations,
                                remote_access_meta=ra_meta,
                            )
                    ra_store.prune_generations(protect=(gen,))
                if not manifest or store.get_all_live_rendered(list(rendered)) != rendered:
                    raise ValueError("线上文件与已校验版本不一致，请重新预演")
                sync = None
                if should_reload_gateway and driver.control_available:
                    try:
                        sync = sync_live_gateway(store, manifest, driver, runtime)
                    except ValueError as exc:
                        if not diff["has_changes"]:
                            raise
                        sync = {"ok": False, "error": format_short_error("GW_SYNC_FAILED")}
                return manifest, sync

            # Path C: Default unmigrated disabled state (100% original behavior, zero regression)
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
                    sync = {"ok": False, "error": sanitize_sensitive_text(exc, known_secrets)}
            return manifest, sync

    try:
        manifest, sync = await asyncio.to_thread(publish_and_sync)
    except RemoteAccessError as exc:
        comp_code = "CAS_MISMATCH_NEEDS_RECONCILE" if exc.detail == "CAS_MISMATCH_NEEDS_RECONCILE" else ""
        err_msg = format_short_error(exc.code, comp_code)
        all_errors.append(err_msg)
        yield ("log", {"step": 5, "level": "error", "message": f"❌ {err_msg}"})
        yield _emit_step(4, "error", err_msg)
        result_payload: dict[str, Any] = {
            "passed": False,
            "applied": False,
            "error_code": exc.code,
            "steps": steps_state,
            "diff": diff,
            "errors": all_errors,
            "warnings": all_warnings,
        }
        if comp_code:
            result_payload["compensation_code"] = comp_code
        yield ("result", result_payload)
        return
    except ValueError as exc:
        safe_exc = sanitize_sensitive_text(exc, known_secrets)
        all_errors.append(safe_exc)
        yield _emit_step(4, "error", safe_exc)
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
            "remote_access_conflicts": ra_conflicts,
        },
    )
