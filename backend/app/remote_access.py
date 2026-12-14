"""Remote Access Phase 1A security foundation: strict config schema, private credential/artifact
isolation under SECRETS_DIR/remote-access/, device-bound opaque tokens, irreversible revocations,
reserved tag/port conflict validation, and sanitized short error codes.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import sys
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
import yaml

from .device_id import validate_device_id

logger = logging.getLogger("policy-panel.remote-access")

RESERVED_INBOUND_TAG_PREFIX = "ra-"
RESERVED_OUTBOUND_TAGS = frozenset({"ra-lan", "ra-exit"})
STATIC_EXCLUDED_PORTS = frozenset({53, 8080})
DEFAULT_OVERLAY_PORTS: dict[int, str] = {
    7895: "tproxy-in",
    1053: "dns-in",
    7890: "mixed-in",
    9095: "clash_api",
}
DEFAULT_GENERATION_RETENTION = 10

_TOKEN_HASH_DOMAIN = "policygate:ra:device-token:v1:"
_CRED_FP_DOMAIN = "policygate:ra:cred-fp:v1:"
_DNS_CRED_FP_DOMAIN = "policygate:ra:dns-cred-fp:v1:"

DNS_PROVIDER_REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    "cloudflare": ("api_token",),
    "alidns": ("access_key_id", "access_key_secret"),
    "tencentcloud": ("secret_id", "secret_key"),
}
_ALL_DNS_CRED_FIELDS: frozenset[str] = frozenset(
    field for fields in DNS_PROVIDER_REQUIRED_FIELDS.values() for field in fields
)

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_LONG_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_GEN_ID_RE = re.compile(r"^gen-[0-9]{14}-[0-9a-f]{8}$")
_UNIFI_WAN_KEY_RE = re.compile(r"^wan[1-9][0-9]?$")
_FQDN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FORBIDDEN_FQDN_CHARS = frozenset({"*", "/", "\\", "?", "#", "@", ":", ",", ";", "'", '"', "`", "$", "!", "%"})

_METADATA_V4 = ipaddress.ip_network("169.254.169.254/32")
_METADATA_V6 = ipaddress.ip_network("fd00:ec2::254/128")

_FORBIDDEN_V4_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)
_FORBIDDEN_V6_NETS = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    _METADATA_V6,
)

# Short error code allowlist (never echoes credentials, raw config, or validator stderr)
ERROR_CODE_MESSAGES: dict[str, str] = {
    "RA_ADMIN_AUTH_MISSING": "管理员认证未配置，远程接入已 Fail-Closed 锁定",
    "RA_ADMIN_AUTH_REQUIRED": "启用远程接入前必须配置非空 ADMIN_TOKEN",
    "RA_NATIVE_DRIVER_REQUIRED": "远程接入仅支持同机原生网关驱动 (native_agent)",
    "RA_UDS_TRANSPORT_REQUIRED": "远程接入仅支持本地 Unix Socket (UDS) 控制通道",
    "RA_CLIENT_ONLY_UNSUPPORTED": "纯客户端模式不支持启用远程接入",
    "RA_DRIVER_SWITCH_BLOCKED": "远程接入启用期间禁止切换至不兼容驱动或部署模式",
    "RA_CSRF_REJECTED": "跨源写操作被拒绝，请从同源面板或携带认证凭据发起请求",
    "RA_PRECONDITION_REQUIRED": "缺少版本前置条件（If-Match 或 expected_revision）",
    "RA_REVISION_CONFLICT": "配置版本已变更，请刷新草稿后重试",
    "RA_VALIDATION_FAILED": "远程接入配置校验失败",
    "RA_OVERLAY_CONFLICT": "配置与受管远程接入保留标签或端口冲突",
    "RA_SINGBOX_SUB_DISABLED": "远程接入已启用，已禁止通过通用订阅拉取网关配置",
    "RA_TARGET_REQUIRED": "远程接入已启用，请显式指定客户端目标（clash 或 surge）",
    "RA_TOKEN_MISSING": "缺少访问令牌",
    "RA_DEVICE_TOKEN_REQUIRED": "设备订阅必须使用该设备专属令牌",
    "RA_DEVICE_TOKEN_INVALID": "设备令牌无效",
    "RA_DEVICE_TOKEN_REVOKED": "设备令牌已被撤销",
    "RA_DEVICE_TOKEN_EXPIRED": "设备令牌已过期",
    "RA_DEVICE_TOKEN_SCOPE_MISMATCH": "设备令牌与请求的设备或目标不匹配",
    "RA_GRANT_NOT_FOUND": "设备授权不存在",
    "RA_TOKEN_NOT_FOUND": "设备令牌不存在",
    "RA_GRANT_REVOKED_OR_INACTIVE": "设备授权已撤销、停用或过期",
    "RA_REVOKED_CREDENTIAL_IN_ARTIFACT": "目标制品包含已撤销凭据，已禁止恢复或下发",
    "RA_GATEWAY_CHECK_REQUIRED": "远程接入启用期间必须执行远端网关严格校验与重载",
    "RA_GATEWAY_CAPABILITY_MISSING": "目标网关不支持受管远程接入契约，请升级 gateway-ctl",
    "RA_GATEWAY_APPLY_FAILED": "网关应用配置失败，线上订阅保持旧版本不变",
    "RA_GATEWAY_DIGEST_MISMATCH": "网关返回的配置摘要或代号与候选不一致，已中止切换",
    "RA_PUBLISH_UNCERTAIN_LOCKED": "上次受管发布状态待对账，受影响设备订阅已临时锁定",
    "RA_EMERGENCY_LOCAL_ONLY": "紧急停用仅允许本机直连请求并提供本地哨兵凭证",
    "RA_EMERGENCY_DISABLED_LOCKED": "远程接入已处于紧急停用隔离态，请恢复管理员认证后重新发布洁净配置",
    "RA_REVOCATIONS_UNREADABLE": "撤销表不可读或已损坏，已按 Fail-Closed 拒绝操作",
    "VAL_SINGBOX_FAILED": "sing-box 配置校验未通过",
    "VAL_CLASH_FAILED": "Clash 配置校验未通过",
    "VAL_SURGE_FAILED": "Surge 配置校验未通过",
    "VAL_RENDER_FAILED": "配置渲染失败",
    "GW_SYNC_FAILED": "网关同步失败",
    "GW_NOT_READY": "网关进程未运行或未就绪，已拒绝确认生效",
    "REQUEST_VALIDATION_FAILED": "请求参数校验未通过",
    "RA_QUIC_TAG_MISSING": "目标网关 sing-box 缺少 with_quic 编译标签，禁止启用 Hysteria2 远程接入",
    "RA_CERT_MISSING": "受管远程接入 TLS 证书链或私钥文件缺失",
    "RA_CERT_INVALID": "外部证书校验未通过（域名 SAN、扩展用途、证书链或有效期不符合要求）",
    "RA_CERT_STAGED_MISMATCH": "候选证书代与当前草稿域名或源路径不匹配，请重新预检后再发布",
    "RA_CERT_BINDING_REQUIRED": "模式 A 受管远程接入发布必须携带已通过预检的候选证书代绑定",
    "RA_PORT_UNAVAILABLE": "受管远程接入监听端口已被占用或不可绑定",
    "RA_LEGACY_TAKEOVER_MISMATCH": "存量入站接管标记与当前 overlay 中同名入站的类型或指纹不匹配，已拒绝静默删除，请重新确认",
    "RA_CREDENTIAL_PROTOCOL_MISMATCH": "受管授权凭据格式与端点协议不兼容（VMess 必须为合法 UUIDv4）",
    "RA_ENDPOINT_NOT_PUBLISHED": "目标端点尚未发布生效，无法执行自检探活",
    "RA_CLIENT_INTEGRITY_FAILED": "客户端受管配置反向完整性校验未通过",
    "RA_ACL_ASSERTION_FAILED": "受管网关 ACL 规则顺序或出站断言校验未通过",
    "DNS_CREDENTIALS_MISSING": "尚未配置 DNS 服务商凭据，请先录入后再执行验证或同步",
    "DNS_CREDENTIALS_INVALID": "DNS 服务商凭据格式不合法或缺少必填字段",
    "DNS_AUTH_FAILED": "DNS 服务商凭据认证失败，请核对密钥有效性",
    "DNS_PERMISSION_DENIED": "DNS 服务商凭据权限不足，请检查区域与记录读写授权",
    "DNS_ZONE_NOT_FOUND": "未在当前 DNS 凭据下找到匹配目标域名的权威托管区",
    "DNS_ZONE_DELEGATED_UNOWNED": "目标子域存在未授权的 NS 委派，拒绝在父区写入记录",
    "DNS_RECORD_TAKEOVER_REQUIRED": "目标域名已存在非本系统归属的 DNS 记录，需显式确认接管",
    "DNS_RECORD_CONFLICT_CNAME": "目标域名存在 CNAME 冲突，已停止写入 A/AAAA 记录",
    "DNS_RECORD_CONFLICT_MULTIPLE": "目标域名存在多条同类型记录，已停止写入以避免覆盖",
    "DNS_RECORD_CONFLICT_PROXIED": "目标域名记录已开启 Cloudflare 代理 (proxied=true)，拒绝自动关闭代理",
    "DNS_RECORD_CONFLICT_LINE": "目标域名记录使用非默认解析线路，存在线路歧义，已停止写入",
    "DNS_RECORD_MODIFIED_EXTERNALLY": "受管 DNS 记录已被外部并发修改，已暂停写入并告警",
    "DNS_RATE_LIMITED": "DNS 服务商接口触发限流，已进入指数退避并保持旧记录不变",
    "DNS_PROVIDER_ERROR": "DNS 服务商接口返回错误，已保持既有解析不变",
    "DNS_NETWORK_ERROR": "连接 DNS 服务商接口失败或超时，已进入退避并保持旧记录不变",
    "DNS_TXT_CLEANUP_MISMATCH": "TXT 挑战记录归属或内容不匹配，已拒绝删除",
    "DNS_PAGINATION_TRUNCATED": "DNS 服务商分页结果超出上限且未读取完整，为防遗漏冲突记录已中止操作",
    "DNS_TTL_TOO_LOW": "当前 DNS 服务商免费/基础套餐要求 TTL 不少于 600 秒，请调整 TTL 或显式启用付费套餐低 TTL",
    "DDNS_PROXY_IP_DETECTED": "探测到的公网 IP 命中已知上游代理节点地址，已拒绝写入 DDNS",
    "DDNS_PROXY_LIST_UNAVAILABLE": "无法读取已知上游代理节点列表，为防代理 IP 污染已 Fail-Closed 暂停写入 DDNS",
    "DDNS_CREDENTIALS_CHANGED": "DNS 凭据在同步期间已变更或被清除，已中止本次写入",
    "DDNS_CONFIG_CHANGED": "远程接入配置在同步期间已停用或变更，已中止本次写入",
    "DDNS_ABORTED_SHUTDOWN": "面板正在关闭停机，已中止本次 DDNS 写入",
    "DDNS_NON_PUBLIC_IP_REJECTED": "探测到的地址为私网、CGNAT、文档或保留网段，已拒绝写入 DDNS",
    "DDNS_WAN_UNVERIFIED_UPSTREAM": "未能确认稳定的公网出口地址（可能为运营商内网/CGNAT），已暂停写入 DDNS",
    "DDNS_WAN_CGNAT_OR_PRIVATE": "探测到私网或运营商内网 (CGNAT) 地址，已暂停写入 DDNS",
    "DDNS_WAN_INCONSISTENT": "多个国内公网探测源返回结果不一致，已暂停写入 DDNS",
    "DDNS_WAN_UNAVAILABLE": "未能获取足够的国内公网探测结果，已暂停写入 DDNS",
    "DDNS_UNIFI_UNCONFIGURED": "尚未在系统设置中配置 UniFi 本地接口，无法从 UniFi 网关读取 WAN 口公网 IP，已暂停写入 DDNS",
    "DDNS_UNIFI_API_ERROR": "请求 UniFi 本地网关接口失败，已进入退避并保持既有 DNS 记录不变",
    "DDNS_UNIFI_WAN_NOT_FOUND": "在 UniFi 网关中未找到指定的 WAN 接口，已暂停写入 DDNS",
    "DDNS_UNIFI_WAN_DOWN": "所选 UniFi 网关 WAN 接口当前处于离线或停用状态，已暂停写入 DDNS",
    "DDNS_UNIFI_WAN_NOT_PUBLIC": "所选 UniFi 网关 WAN 接口当前无合法公网 IP（可能为 CGNAT、私网或未获取地址），已拒绝写入 DDNS",
    "DDNS_IPV6_UNVERIFIED_INTERFACE": "IPv6 地址未匹配本机固定公网接口，已暂缓写入 AAAA",
    "DDNS_COOLDOWN_ACTIVE": "距离上次成功更新尚未满冷却期，暂缓写入",
    "RA_WAN_PROBE_RATE_LIMITED": "网关直连 WAN 探针触发限流，请稍后重试",
    "RA_WAN_PROBE_PARAMS_FORBIDDEN": "网关直连 WAN 探针禁止传入任何查询参数或自定义目标",
    "RA_ACME_PRODUCTION_CERT_REQUIRED": "当前托管模式（Mode B）尚未签发匹配该域名的有效 Production 证书，请先执行正式证书签发",
    "RA_ACME_STAGING_CERT_FORBIDDEN": "Staging 测试证书仅用于验证 DNS-01 流程，绝对禁止交付、暂存或用于生产发布",
    "RA_ACME_TOS_REQUIRED": "注册或使用 ACME 账户前必须显式同意服务条款 (tos_accepted=true)",
    "RA_ACME_BACKOFF_ACTIVE": "ACME 签发处于限流或失败退避窗口内，请等待退避期满后重试（手动触发不可绕过退避）",
    "RA_ACME_CIRCUIT_OPEN": "ACME 签发已因持续认证、CAA 或策略错误触发熔断，请修复配置或凭据后重置熔断再试",
    "RA_ACME_RATE_LIMITED": "ACME 服务端触发速率限制 (429/rateLimited)，已进入指数退避并严格遵循 Retry-After",
    "RA_ACME_DNS_PROPAGATION_TIMEOUT": "等待 _acme-challenge TXT 记录 DNS 传播超时，已清理挑战记录并进入退避，未重复下单",
    "RA_ACME_CHALLENGE_FAILED": "ACME DNS-01 挑战验证失败，已清理挑战记录",
    "RA_ACME_CAA_REJECTED": "域名 CAA 记录禁止当前 ACME CA 签发证书，已触发熔断，请修正 CAA 记录后重置重试",
    "RA_ACME_ACCOUNT_REJECTED": "ACME 账户注册或校验被服务端拒绝，已触发熔断",
    "RA_ACME_POLICY_REJECTED": "ACME 服务端因策略限制拒绝该域名签发请求，已触发熔断",
    "RA_ACME_ORDER_FAILED": "ACME 证书订单创建、提交 CSR 或签发失败",
    "RA_ACME_CERT_INVALID": "ACME 返回的证书链 X.509 强校验未通过（叶证书顺序、密钥匹配、SAN、EKU 或有效期异常）",
    "RA_ACME_DELIVERY_FAILED": "新代证书已本地落盘，但交付至本地网关热更新失败，已安排退避重试交付（不会重复向 ACME 下单）",
    "RA_ACME_DELIVERY_DRIFT": "证书交付后网关状态未就绪或实际呈现证书指纹漂移，已保留待交付状态以便重试",
    "RA_ACME_DELIVERY_UNVERIFIED": "证书交付后无法确认网关最新状态与指纹，已保留待交付状态以便重试",
    "RA_ACME_INDEX_CORRUPTED": "Production 证书权威索引 current.json 缺失或已损坏，已拒绝无权威索引交付",
    "RA_ACME_CERT_MISSING": "Production 证书权威索引中缺少目标域名的有效证书记录，已拒绝交付",
    "RA_ACME_NETWORK_ERROR": "连接 ACME 服务端失败或超时，已进入退避",
    "RA_ACME_ABORTED_SHUTDOWN": "面板正在关闭停机，已中止本次 ACME 证书操作",
    "RA_ACME_CREDENTIALS_CHANGED": "DNS 凭据在证书签发期间已变更或被清除，已中止本次写入",
    "RA_ACME_CONFIG_CHANGED": "远程接入配置在证书续签期间已停用或变更，已中止本次操作",
    "RA_CERT_PAYLOAD_TOO_LARGE": "托管证书交付请求体积超过网关安全上限 (256 KiB)",
    "RA_CERT_MODE_MISMATCH": "当前网关不处于托管证书模式 (Mode B)，拒绝覆盖活动证书",
    "RA_CERT_FQDN_MISMATCH": "交付证书域名与当前活动托管域名不匹配，已拒绝安装",
    "RA_CERT_INTENT_PENDING": "网关存在未收敛的证书安装事务 (.install_intent.json)，请等待恢复完成后再执行新证书写入",
}

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|secret|password|pass|key|api_key|api_token|access_key_id|access_key_secret|secret_id|secret_key|signature|uuid|auth)=)([^&#\s\"']+)"
)
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)([^\s\"',;]+)")
_KV_SECRET_RE = re.compile(
    r"(?i)([\"']?(?:password|secret|token|private_key|private-key|key_pem|uuid|api_key|api_token|access_key_id|access_key_secret|secret_id|secret_key|signature|authorization)[\"']?\s*[:=]\s*[\"']?)([^\s&,\"'}\];]+)"
)


class RemoteAccessError(ValueError):
    """Structured error carrying an allowlisted short error code and HTTP status."""

    def __init__(self, code: str, detail: str | None = None, *, status_code: int = 400) -> None:
        safe_code = code if code in ERROR_CODE_MESSAGES else "RA_VALIDATION_FAILED"
        msg = detail or ERROR_CODE_MESSAGES[safe_code]
        super().__init__(msg)
        self.code = safe_code
        self.detail = msg
        self.status_code = status_code

    def to_payload(self) -> dict[str, Any]:
        return {"code": self.code, "detail": self.detail}


def format_short_error(code: str, suffix: str = "") -> str:
    safe_code = code if code in ERROR_CODE_MESSAGES else "RA_VALIDATION_FAILED"
    base = ERROR_CODE_MESSAGES[safe_code]
    cleaned_suffix = suffix.strip()
    if cleaned_suffix:
        return f"[{safe_code}] {base}：{cleaned_suffix}"
    return f"[{safe_code}] {base}"


def sanitize_sensitive_text(value: Any, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub known secrets, PEM private keys, Bearer headers, query-string tokens, and credential key-value pairs."""
    text = str(value) if value is not None else ""
    if not text:
        return ""
    text = _PEM_PRIVATE_KEY_RE.sub("***REDACTED_PRIVATE_KEY***", text)
    ordered = sorted({str(s) for s in extra_secrets if s and len(str(s)) >= 4}, key=len, reverse=True)
    for sec in ordered:
        text = text.replace(sec, "***")
    text = _BEARER_RE.sub(r"\1***", text)
    text = _QUERY_SECRET_RE.sub(r"\1***", text)
    text = _KV_SECRET_RE.sub(r"\1***", text)
    return text


_PRINTF_SPEC_RE = re.compile(
    r"%(?:\([^)]+\))?[#0 +-]?(?:\d+|\*)?(?:\.(?:\d+|\*))?[hlL]?[diouxXeEfFgGcrsa%]"
)
_SENSITIVE_PREFIX_RE = re.compile(
    r"(?i)(?:[?&](?:token|secret|password|pass|key|api_key|api_token|access_key_id|access_key_secret|secret_id|secret_key|signature|uuid|auth)=|Bearer\s+|(?:password|secret|token|private_key|private-key|uuid|api_key|api_token|access_key_id|access_key_secret|secret_id|secret_key|signature|authorization)\s*[:=]\s*[\"']?)$"
)


def _sanitize_format_template_and_args(
    msg: Any,
    args: Any,
    extra: list[str],
) -> tuple[Any, Any]:
    """Sanitize printf format string & args while strictly preserving args tuple/dict shape."""
    if not isinstance(msg, str):
        return msg, args

    if not args:
        return sanitize_sensitive_text(msg, extra), args

    # Sanitize ONLY literal segments between format specifiers so placeholders (%s, %(k)s, %d, etc.)
    # are never consumed by secret regexes, while marking string placeholders preceded by a sensitive
    # prefix (e.g. token=%s, password=%s) so their corresponding argument values are redacted to "***".
    parts: list[str] = []
    sensitive_pos_indices: set[int] = set()
    sensitive_named_keys: set[str] = set()
    pos_idx = 0
    offset = 0

    for match in _PRINTF_SPEC_RE.finditer(msg):
        literal = msg[offset : match.start()]
        if literal:
            parts.append(sanitize_sensitive_text(literal, extra))
        spec = match.group(0)
        parts.append(spec)
        offset = match.end()

        if spec == "%%":
            continue
        is_str_spec = spec[-1] in ("s", "r", "a")
        prefix = msg[: match.start()]
        is_sensitive = is_str_spec and bool(_SENSITIVE_PREFIX_RE.search(prefix))
        if spec.startswith("%(") and ")" in spec:
            key = spec[2 : spec.index(")")]
            if is_sensitive:
                sensitive_named_keys.add(key)
        else:
            if is_sensitive:
                sensitive_pos_indices.add(pos_idx)
            pos_idx += 1

    if offset < len(msg):
        parts.append(sanitize_sensitive_text(msg[offset:], extra))
    sanitized_msg = "".join(parts)

    def _sanitize_arg_value(item: Any) -> Any:
        if isinstance(item, str):
            return sanitize_sensitive_text(item, extra)
        if item is None or isinstance(item, (bool, int, float)):
            return item
        try:
            raw_text = str(item)
        except Exception:
            return item
        cleaned = sanitize_sensitive_text(raw_text, extra)
        return cleaned if cleaned != raw_text else item

    if isinstance(args, tuple):
        sanitized_args: Any = tuple(
            "***" if idx in sensitive_pos_indices else _sanitize_arg_value(item)
            for idx, item in enumerate(args)
        )
    elif isinstance(args, list):
        sanitized_args = [
            "***" if idx in sensitive_pos_indices else _sanitize_arg_value(item)
            for idx, item in enumerate(args)
        ]
    elif isinstance(args, dict):
        sanitized_args = {
            k: ("***" if k in sensitive_named_keys else _sanitize_arg_value(v))
            for k, v in args.items()
        }
    else:
        sanitized_args = _sanitize_arg_value(args)

    return sanitized_msg, sanitized_args


class SecretRedactingLogFilter(logging.Filter):
    """Logging filter scrubbing query tokens, Bearer headers, and registered secrets while keeping record.args shape."""

    def __init__(self, secret_provider=None) -> None:
        super().__init__()
        self._secret_provider = secret_provider

    def filter(self, record: logging.LogRecord) -> bool:
        extra: list[str] = []
        if callable(self._secret_provider):
            try:
                extra = list(self._secret_provider() or [])
            except Exception:
                extra = []
        record.msg, record.args = _sanitize_format_template_and_args(record.msg, record.args, extra)
        return True


# ---------------- Filesystem Primitives (0700 dirs, 0600 files, fsync + dir fsync) ----------------


def _fsync_dir(directory: Path) -> None:
    try:
        dir_fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def ensure_private_dir(path: Path, mode: int = 0o700) -> Path:
    if path.is_symlink():
        raise ValueError(f"私有目录不能是符号链接: {path.name}")
    path.mkdir(parents=True, exist_ok=True, mode=mode)
    if path.is_symlink():
        raise ValueError(f"私有目录不能是符号链接: {path.name}")
    os.chmod(path, mode)
    return path


def atomic_write_private_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Atomic 0600 write: exclusive temp file + fchmod + fsync(fd) + os.replace + parent dir fsync."""
    parent = path.parent
    ensure_private_dir(parent, 0o700)
    if path.is_symlink():
        raise ValueError(f"私有文件不能是符号链接: {path.name}")
    tmp = parent / f".{path.name}.tmp-{uuid.uuid4().hex}"
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        _fsync_dir(parent)
    finally:
        tmp.unlink(missing_ok=True)


def atomic_write_private_text(path: Path, text: str, mode: int = 0o600) -> None:
    atomic_write_private_bytes(path, text.encode("utf-8"), mode=mode)


def atomic_write_private_json(path: Path, data: Any, mode: int = 0o600) -> None:
    payload = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    atomic_write_private_text(path, payload, mode=mode)


# ---------------- Strict Field & Conflict Validators ----------------


def _has_control_or_ws(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value)


def normalize_and_validate_unifi_wan(value: str) -> str:
    """Normalize UniFi WAN key to lowercase and allow only '' or ^wan[1-9][0-9]?$."""
    if not isinstance(value, str):
        raise ValueError("UniFi WAN 接口名必须是字符串")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError("UniFi WAN 接口名不能包含控制字符")
    cleaned = value.strip().lower()
    if not cleaned:
        return ""
    if not _UNIFI_WAN_KEY_RE.fullmatch(cleaned):
        raise ValueError("UniFi WAN 接口名格式无效，仅允许留空或填写 wan1–wan99（如 wan1、wan2）")
    return cleaned


def normalize_and_validate_fqdn(value: str, *, allow_empty: bool = False) -> str:
    """IDNA-normalize and strictly validate an FQDN. Rejects URLs, bare IPs, wildcards, control chars."""
    if not isinstance(value, str):
        raise ValueError("域名必须是字符串")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError("域名不能包含控制字符")
    if value != value.strip() or any(ch.isspace() for ch in value):
        raise ValueError("域名不能包含空白字符")
    if not value:
        if allow_empty:
            return ""
        raise ValueError("域名不能为空")
    if "://" in value or any(ch in _FORBIDDEN_FQDN_CHARS for ch in value):
        raise ValueError("域名格式无效，禁止 URL、通配符或非法分隔符")
    if value.startswith(".") or value.endswith(".") or ".." in value:
        raise ValueError("域名不能包含前导点、尾随点或连续点")

    # Reject bare IPv4/IPv6 addresses (including bracketed IPv6)
    bare = value.strip("[]")
    try:
        ipaddress.ip_address(bare)
        raise ValueError("域名不能为裸 IP 地址")
    except ValueError as exc:
        if "裸 IP" in str(exc):
            raise

    try:
        ascii_fqdn = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("域名 IDNA 编码无效") from exc

    if len(ascii_fqdn) > 253 or "." not in ascii_fqdn:
        raise ValueError("域名必须为完整的 FQDN（至少包含两段且不超过 253 字符）")

    labels = ascii_fqdn.split(".")
    for label in labels:
        if not label or len(label) > 63 or not _FQDN_LABEL_RE.fullmatch(label):
            raise ValueError("域名包含非法标签格式")
    # Reject all-numeric TLD (e.g., malformed numeric/IPv4-like host)
    if labels[-1].isdigit():
        raise ValueError("域名顶级标签不能为纯数字")
    # Re-check after IDNA normalization
    try:
        ipaddress.ip_address(ascii_fqdn)
        raise ValueError("域名不能为裸 IP 地址")
    except ValueError as exc:
        if "裸 IP" in str(exc):
            raise
    return ascii_fqdn


def validate_bind_address(value: str, family: str) -> str:
    """Validate explicit gateway LAN bind IP matching family; reject wildcard, loopback, link-local, multicast."""
    if not isinstance(value, str):
        raise ValueError("绑定地址必须是字符串")
    if _has_control_or_ws(value):
        raise ValueError("绑定地址不能包含空白或控制字符")
    raw = value.strip()
    if not raw or raw in {"*", "0.0.0.0", "::", "localhost"}:
        raise ValueError("绑定地址禁止通配地址（0.0.0.0 / :: / *）或 localhost")
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise ValueError("绑定地址必须是合法 IPv4 或 IPv6 地址") from exc

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        raise ValueError("绑定地址不允许使用 IPv4 映射的 IPv6 地址")
    if ip.is_unspecified:
        raise ValueError("绑定地址禁止通配/未指定地址")
    if ip.is_loopback:
        raise ValueError("绑定地址禁止回环地址")
    if ip.is_link_local:
        raise ValueError("绑定地址禁止链路本地地址")
    if ip.is_multicast:
        raise ValueError("绑定地址禁止组播地址")
    if isinstance(ip, ipaddress.IPv4Address) and (ip in _METADATA_V4 or ip == ipaddress.IPv4Address("255.255.255.255")):
        raise ValueError("绑定地址禁止元数据或广播地址")
    if isinstance(ip, ipaddress.IPv6Address) and ip in _METADATA_V6:
        raise ValueError("绑定地址禁止元数据地址")

    if family == "ipv4" and not isinstance(ip, ipaddress.IPv4Address):
        raise ValueError("IPv4 端点的绑定地址必须是 IPv4 地址")
    if family == "ipv6" and not isinstance(ip, ipaddress.IPv6Address):
        raise ValueError("IPv6 端点的绑定地址必须是 IPv6 地址")
    return ip.compressed


def validate_lan_cidrs(cidrs: list[str], *, require_non_empty: bool = False) -> list[str]:
    """Strict CIDR parsing & deduplication; rejects default routes, loopback, link-local, multicast, metadata."""
    if not isinstance(cidrs, list):
        raise ValueError("lan_cidrs 必须是数组")
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in cidrs:
        if not isinstance(raw, str) or _has_control_or_ws(raw) or not raw:
            raise ValueError("lan_cidrs 包含无效或空白条目")
        try:
            net = ipaddress.ip_network(raw, strict=True)
        except ValueError as exc:
            raise ValueError("lan_cidrs 网段格式无效（需严格规范 CIDR）") from exc

        if net.prefixlen == 0:
            raise ValueError(f"lan_cidrs 禁止默认路由: {net}")

        if isinstance(net, ipaddress.IPv4Network):
            if net.overlaps(_METADATA_V4):
                raise ValueError(f"lan_cidrs 禁止包含元数据网段 (169.254.169.254/32): {net}")
            for forbidden in _FORBIDDEN_V4_NETS:
                if net.overlaps(forbidden):
                    raise ValueError(f"lan_cidrs 禁止包含环回、链路本地、组播或保留网段: {net}")
        else:
            if net.overlaps(_METADATA_V6):
                raise ValueError(f"lan_cidrs 禁止包含 IPv6 元数据网段: {net}")
            for forbidden in _FORBIDDEN_V6_NETS:
                if net.overlaps(forbidden):
                    raise ValueError(f"lan_cidrs 禁止包含环回、链路本地、组播或映射网段: {net}")

        text = str(net)
        if text not in seen:
            seen.add(text)
            normalized.append(text)

    if require_non_empty and not normalized:
        raise ValueError("启用远程接入时每个端点的 lan_cidrs 不能为空")
    return normalized


def validate_relpath(value: str, label: str) -> str:
    """Validate controlled relative path (no absolute paths, no .., no NUL/control/whitespace)."""
    if not isinstance(value, str):
        raise ValueError(f"{label} 必须是字符串")
    if value == "":
        return ""
    if _has_control_or_ws(value) or "\x00" in value or "\\" in value:
        raise ValueError(f"{label} 包含非法字符")
    if value.startswith("/"):
        raise ValueError(f"{label} 必须是受控目录内的相对路径")
    parts = value.split("/")
    if any(p in {"", ".", ".."} for p in parts):
        raise ValueError(f"{label} 不能包含空段或路径穿越段 (..)")
    return value


def validate_expires_at(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or _has_control_or_ws(value):
        raise ValueError("expires_at 必须是合法的 ISO-8601 UTC 时间戳")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("expires_at 时间格式无效") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def parse_utc_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def is_reserved_inbound_tag(tag: Any) -> bool:
    if not isinstance(tag, str):
        return False
    return tag.strip().lower().startswith(RESERVED_INBOUND_TAG_PREFIX)


def is_reserved_outbound_tag(tag: Any) -> bool:
    if not isinstance(tag, str):
        return False
    lower = tag.strip().lower()
    return lower in RESERVED_OUTBOUND_TAGS or lower.startswith(RESERVED_INBOUND_TAG_PREFIX)


def _extract_port_from_addr(addr: Any) -> int | None:
    if not isinstance(addr, str) or ":" not in addr:
        return None
    port_str = addr.rsplit(":", 1)[1].strip()
    if port_str.isdigit():
        port = int(port_str)
        if 1 <= port <= 65535:
            return port
    return None


def collect_overlay_used_ports(
    overlay: dict[str, Any] | None,
    *,
    include_defaults_if_empty: bool = True,
) -> dict[int, str]:
    """Collect ports owned by standard/custom overlay inbounds and Clash API controller."""
    used: dict[int, str] = {}
    if isinstance(overlay, dict) and overlay:
        for ib in overlay.get("inbounds") or []:
            if not isinstance(ib, dict):
                continue
            port = ib.get("listen_port")
            if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
                tag = str(ib.get("tag") or ib.get("type") or "inbound").strip()
                used[port] = tag
        exp = overlay.get("experimental") if isinstance(overlay.get("experimental"), dict) else {}
        capi = exp.get("clash_api") if isinstance(exp.get("clash_api"), dict) else {}
        capi_port = _extract_port_from_addr(capi.get("external_controller"))
        if capi_port is not None:
            used.setdefault(capi_port, "clash_api")
    elif include_defaults_if_empty:
        used.update(DEFAULT_OVERLAY_PORTS)
    return used


def _endpoint_transport(protocol: str) -> str:
    return "udp" if protocol == "hysteria2" else "tcp"


_UUID_CANONICAL_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def is_valid_uuid_str(value: Any) -> bool:
    """Strictly verify canonical 36-char RFC 4122 UUID strings for VMess."""
    if not isinstance(value, str) or len(value) != 36:
        return False
    if not _UUID_CANONICAL_RE.fullmatch(value):
        return False
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return False
    return str(parsed) == value.lower()


def is_safe_client_secret(value: Any) -> bool:
    """Verify Surge/Clash-safe secret characters (no control chars, CR/LF, comma, or '=')."""
    if not isinstance(value, str) or not value:
        return False
    return not any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in {",", "=", "\r", "\n"} for ch in value)


def is_credential_compatible_with_protocol(cred_doc: dict[str, Any] | None, protocol: str) -> bool:
    """Verify an existing credential record is format- and protocol-compatible with the target endpoint protocol."""
    if not isinstance(cred_doc, dict):
        return False
    secret = cred_doc.get("secret")
    if not is_safe_client_secret(secret):
        return False
    proto = str(protocol or "").strip().lower()
    stored_proto = str(cred_doc.get("protocol") or "").strip().lower()
    if proto == "vmess":
        if stored_proto and stored_proto != "vmess":
            return False
        return is_valid_uuid_str(secret)
    if proto in {"trojan", "hysteria2"}:
        if stored_proto == "vmess":
            return False
        return len(str(secret)) >= 16
    return False


def compute_overlay_inbound_fingerprint(ib: dict[str, Any]) -> str:
    """Deterministic canonical SHA-256 fingerprint for a sing-box overlay inbound object."""
    canonical_bytes = json.dumps(ib, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def evaluate_legacy_takeover_match(
    overlay: dict[str, Any] | None,
    takeover: RemoteAccessLegacyTakeover | None,
) -> dict[str, Any]:
    """Verify whether overlay's inbound matching takeover.source_tag has BOTH expected type (vmess) AND source_fingerprint.

    Returns status in:
    - "none": takeover not active/configured
    - "absent": overlay has no inbound with takeover.source_tag (already removed)
    - "matched": exact legacy vmess inbound matched by BOTH type and SHA-256 source_fingerprint
    - "conflict": overlay has an inbound reusing source_tag with a different type or changed/missing fingerprint
    """
    if (
        takeover is None
        or not takeover.taken_over
        or not takeover.suppress_legacy_inbound
        or not takeover.source_tag
    ):
        return {"status": "none", "inbound": None, "reason": ""}

    ov = overlay if isinstance(overlay, dict) else {}
    inbounds = ov.get("inbounds") if isinstance(ov.get("inbounds"), list) else []
    tag_hits = [
        ib for ib in inbounds
        if isinstance(ib, dict) and str(ib.get("tag") or "").strip() == takeover.source_tag
    ]
    if not tag_hits:
        return {"status": "absent", "inbound": None, "reason": ""}

    if len(tag_hits) > 1:
        return {
            "status": "conflict",
            "inbound": tag_hits[0],
            "reason": f"overlay 中存在多个同名入站 {takeover.source_tag}，拒绝静默删除，请重新确认",
        }

    ib = tag_hits[0]
    ib_type = str(ib.get("type") or "").strip().lower()
    if ib_type != "vmess":
        return {
            "status": "conflict",
            "inbound": ib,
            "reason": f"入站 {takeover.source_tag} 类型已变为 {ib_type or 'unknown'}（非原 vmess 入站），拒绝静默删除，请重新确认",
        }

    actual_fp = compute_overlay_inbound_fingerprint(ib)
    if not takeover.source_fingerprint or actual_fp != takeover.source_fingerprint.lower():
        return {
            "status": "conflict",
            "inbound": ib,
            "reason": f"入站 {takeover.source_tag} 内容指纹已变更（与接管记录不匹配），拒绝静默删除，请重新确认",
        }

    return {"status": "matched", "inbound": ib, "reason": ""}


def build_gateway_preflight_payload(
    config: RemoteAccessConfigV1,
    overlay: dict[str, Any] | None = None,
    *,
    stage_cert: bool = False,
) -> dict[str, Any]:
    """Construct strict /v1/remote-access/preflight payload (always stage-only; includes verified legacy_takeover)."""
    payload: dict[str, Any] = {
        "mode": config.mode,
        "fqdn": config.fqdn,
        "external_chain_relpath": config.cert_source.external_chain_relpath,
        "external_key_relpath": config.cert_source.external_key_relpath,
        "endpoints": [
            {
                "id": ep.id,
                "protocol": ep.protocol,
                "bind_address": ep.bind_address,
                "listen_port": ep.listen_port,
                "family": ep.family,
            }
            for ep in config.endpoints
        ],
        "install_cert": bool(stage_cert),
    }
    match = evaluate_legacy_takeover_match(overlay, config.legacy_takeover)
    if match["status"] == "matched" and isinstance(match["inbound"], dict):
        ib = match["inbound"]
        raw_port = ib.get("listen_port")
        payload["legacy_takeover"] = {
            "taken_over": True,
            "source_tag": config.legacy_takeover.source_tag,
            "source_protocol": str(ib.get("type") or "vmess").strip().lower(),
            "source_bind_address": str(ib.get("listen") or "").strip(),
            "source_listen_port": int(raw_port) if isinstance(raw_port, int) and not isinstance(raw_port, bool) else 0,
            "suppress_legacy_inbound": True,
        }
    return payload


def build_gateway_stage_managed_payload(
    config: RemoteAccessConfigV1,
    *,
    chain_pem: str,
    key_pem: str,
    source_generation: str = "",
    overlay: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct strict /v1/remote-access/certs/stage-managed payload (no external_chain/key_relpath)."""
    payload: dict[str, Any] = {
        "fqdn": config.fqdn,
        "chain_pem": chain_pem,
        "key_pem": key_pem,
        "endpoints": [
            {
                "id": ep.id,
                "protocol": ep.protocol,
                "bind_address": ep.bind_address,
                "listen_port": ep.listen_port,
                "family": ep.family,
            }
            for ep in config.endpoints
        ],
    }
    if source_generation:
        payload["source_generation"] = source_generation
    match = evaluate_legacy_takeover_match(overlay, config.legacy_takeover)
    if match["status"] == "matched" and isinstance(match["inbound"], dict):
        ib = match["inbound"]
        raw_port = ib.get("listen_port")
        payload["legacy_takeover"] = {
            "taken_over": True,
            "source_tag": config.legacy_takeover.source_tag,
            "source_protocol": str(ib.get("type") or "vmess").strip().lower(),
            "source_bind_address": str(ib.get("listen") or "").strip(),
            "source_listen_port": int(raw_port) if isinstance(raw_port, int) and not isinstance(raw_port, bool) else 0,
            "suppress_legacy_inbound": True,
        }
    return payload


# ---------------- Strict Pydantic Data Contracts (extra="forbid") ----------------


class RemoteAccessCertSource(BaseModel):
    model_config = ConfigDict(extra="forbid")

    external_chain_relpath: str = ""
    external_key_relpath: str = ""
    provider: Literal["", "cloudflare", "alidns", "tencentcloud"] = ""
    zone: str = ""
    record_id: str = ""
    account_ref: str = ""
    environment: Literal["staging", "production"] = "staging"

    @field_validator("external_chain_relpath")
    @classmethod
    def _v_chain(cls, v: str) -> str:
        return validate_relpath(v, "证书链相对路径")

    @field_validator("external_key_relpath")
    @classmethod
    def _v_key(cls, v: str) -> str:
        return validate_relpath(v, "私钥相对路径")

    @field_validator("zone", "record_id", "account_ref")
    @classmethod
    def _v_meta_str(cls, v: str) -> str:
        if _has_control_or_ws(v):
            raise ValueError("证书来源字段不能包含控制字符或空白")
        if len(v) > 128:
            raise ValueError("证书来源字段长度超限")
        return v


class RemoteAccessEndpoint(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., min_length=1, max_length=32)
    protocol: Literal["trojan", "vmess", "hysteria2"] = "trojan"
    bind_address: str = Field(..., min_length=1)
    listen_port: int = Field(..., ge=1, le=65535)
    public_port: int | None = Field(default=None, ge=1, le=65535)
    family: Literal["ipv4", "ipv6"] = "ipv4"
    scope: Literal["lan_only", "lan_direct_exit"] = "lan_only"
    lan_cidrs: list[str] = Field(default_factory=list)
    allowed_ports: list[int] = Field(default_factory=list)

    @property
    def inbound_tag(self) -> str:
        return f"{RESERVED_INBOUND_TAG_PREFIX}{self.id}"

    @field_validator("id")
    @classmethod
    def _v_id(cls, v: str) -> str:
        if not isinstance(v, str) or not _ID_RE.fullmatch(v):
            raise ValueError("端点 id 必须为 1–32 位小写字母、数字、下划线或短横线")
        if v.startswith(RESERVED_INBOUND_TAG_PREFIX):
            raise ValueError("端点 id 不应重复包含保留前缀 ra-")
        return v

    @field_validator("listen_port")
    @classmethod
    def _v_listen_port(cls, v: int) -> int:
        if v in STATIC_EXCLUDED_PORTS:
            raise ValueError(f"监听端口 {v} 属于系统/面板保留端口，禁止使用")
        return v

    @field_validator("public_port")
    @classmethod
    def _v_public_port(cls, v: int | None) -> int | None:
        if v is None:
            return None
        if v == 53:
            raise ValueError("公网端口禁止使用 53 (DNS)")
        return v

    @field_validator("lan_cidrs")
    @classmethod
    def _v_lan_cidrs(cls, v: list[str]) -> list[str]:
        return validate_lan_cidrs(v, require_non_empty=False)

    @field_validator("allowed_ports")
    @classmethod
    def _v_allowed_ports(cls, v: list[int]) -> list[int]:
        dedup: list[int] = []
        seen: set[int] = set()
        for p in v:
            if isinstance(p, bool) or not isinstance(p, int) or not (1 <= p <= 65535):
                raise ValueError("allowed_ports 端口必须在 1 到 65535 之间")
            if p not in seen:
                seen.add(p)
                dedup.append(p)
        return sorted(dedup)

    @model_validator(mode="after")
    def _validate_endpoint_consistency(self) -> RemoteAccessEndpoint:
        self.bind_address = validate_bind_address(self.bind_address, self.family)
        if self.public_port is None:
            self.public_port = self.listen_port
        return self


class RemoteAccessGrant(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default="", max_length=48)
    device_id: str = Field(..., min_length=1, max_length=64)
    targets: list[Literal["clash", "surge"]] = Field(..., min_length=1)
    endpoint_id: str = Field(..., min_length=1, max_length=32)
    opaque_user_id: str = Field(default="", max_length=64)
    credential_ref: str = Field(default="", max_length=64)
    enabled: bool = True
    expires_at: str | None = None

    @field_validator("id")
    @classmethod
    def _v_id(cls, v: str) -> str:
        if v == "":
            return ""
        if not _LONG_ID_RE.fullmatch(v):
            raise ValueError("授权 id 格式无效")
        return v

    @field_validator("device_id")
    @classmethod
    def _v_device_id(cls, v: str) -> str:
        return validate_device_id(v)

    @field_validator("targets")
    @classmethod
    def _v_targets(cls, v: list[Literal["clash", "surge"]]) -> list[Literal["clash", "surge"]]:
        dedup: list[Literal["clash", "surge"]] = []
        for item in v:
            if item not in dedup:
                dedup.append(item)
        if not dedup:
            raise ValueError("授权目标 targets 不能为空")
        return dedup

    @field_validator("endpoint_id")
    @classmethod
    def _v_endpoint_id(cls, v: str) -> str:
        if not _ID_RE.fullmatch(v):
            raise ValueError("授权引用的 endpoint_id 格式无效")
        return v

    @field_validator("opaque_user_id", "credential_ref")
    @classmethod
    def _v_opaque_ref(cls, v: str) -> str:
        if v == "":
            return ""
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", v):
            raise ValueError("不透明用户标识或凭据引用格式无效")
        return v

    @field_validator("expires_at")
    @classmethod
    def _v_expires(cls, v: str | None) -> str | None:
        return validate_expires_at(v)


class RemoteAccessLegacyTakeover(BaseModel):
    """Persisted smooth takeover marker for legacy unmanaged vmess-in inbound."""

    model_config = ConfigDict(extra="forbid")

    taken_over: bool = False
    source_tag: str = ""
    source_fingerprint: str = ""
    strategy: Literal["", "isomorphic_takeover", "parallel_migration"] = ""
    taken_over_at: str | None = None
    suppress_legacy_inbound: bool = True

    @field_validator("source_tag")
    @classmethod
    def _v_source_tag(cls, v: str) -> str:
        if v == "":
            return ""
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", v):
            raise ValueError("接管来源入站 tag 格式无效")
        if is_reserved_inbound_tag(v):
            raise ValueError("接管来源入站 tag 不能使用保留前缀 ra-")
        return v

    @field_validator("source_fingerprint")
    @classmethod
    def _v_fp(cls, v: str) -> str:
        if v == "":
            return ""
        if not re.fullmatch(r"[0-9a-fA-F]{64}", v):
            raise ValueError("source_fingerprint 必须为 64 位 SHA-256 十六进制字符串")
        return v.lower()

    @field_validator("taken_over_at")
    @classmethod
    def _v_ts(cls, v: str | None) -> str | None:
        return validate_expires_at(v)


class RemoteAccessConfigV1(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    revision: int = Field(default=0, ge=0)
    enabled: bool = False
    mode: Literal["external", "managed"] = "external"
    fqdn: str = ""
    families: list[Literal["ipv4", "ipv6"]] = Field(default_factory=lambda: ["ipv4"])
    ddns_enabled: bool = True
    ddns_ttl: int = Field(default=600, ge=60, le=86400)
    ddns_ip_source: Literal["public_probe", "unifi_wan"] = "public_probe"
    ddns_unifi_wan: str = ""
    cert_source: RemoteAccessCertSource = Field(default_factory=RemoteAccessCertSource)
    endpoints: list[RemoteAccessEndpoint] = Field(default_factory=list)
    grants: list[RemoteAccessGrant] = Field(default_factory=list)
    legacy_takeover: RemoteAccessLegacyTakeover = Field(default_factory=RemoteAccessLegacyTakeover)

    @field_validator("ddns_unifi_wan")
    @classmethod
    def _v_ddns_unifi_wan(cls, v: str) -> str:
        return normalize_and_validate_unifi_wan(v)

    @field_validator("families")
    @classmethod
    def _v_families(cls, v: list[Literal["ipv4", "ipv6"]]) -> list[Literal["ipv4", "ipv6"]]:
        dedup: list[Literal["ipv4", "ipv6"]] = []
        for f in v:
            if f not in dedup:
                dedup.append(f)
        return dedup

    @model_validator(mode="after")
    def _validate_cross_fields(self) -> RemoteAccessConfigV1:
        self.fqdn = normalize_and_validate_fqdn(self.fqdn, allow_empty=not self.enabled)
        if (
            self.enabled
            and self.mode == "managed"
            and self.ddns_enabled
            and self.ddns_ip_source == "unifi_wan"
            and not self.ddns_unifi_wan
        ):
            raise ValueError("启用托管 DDNS 且选择 UniFi 网关 WAN 口来源时，必须指定有效的 WAN 接口（如 wan1、wan2）")
        if self.enabled and not self.families:
            raise ValueError("启用远程接入时 families 不能为空")
        if self.enabled and not self.endpoints:
            raise ValueError("启用远程接入时至少需要配置一个受管端点")

        ep_ids: set[str] = set()
        used_bindings: set[tuple[str, str, int]] = set()
        for ep in self.endpoints:
            if ep.id in ep_ids:
                raise ValueError(f"端点 id 重复: {ep.id}")
            ep_ids.add(ep.id)
            if self.families and ep.family not in self.families:
                raise ValueError(f"端点 {ep.id} 的地址族 {ep.family} 未包含在 families 中")
            bind_key = (ep.family, _endpoint_transport(ep.protocol), ep.listen_port)
            if bind_key in used_bindings:
                raise ValueError(f"端点端口冲突: {ep.family}/{bind_key[1]}:{ep.listen_port}")
            used_bindings.add(bind_key)
            if self.enabled and not ep.lan_cidrs:
                raise ValueError(f"启用远程接入时端点 {ep.id} 的 lan_cidrs 不能为空")

        grant_ids: set[str] = set()
        opaque_users: set[str] = set()
        for grant in self.grants:
            if grant.endpoint_id not in ep_ids:
                raise ValueError(f"授权引用的端点不存在: {grant.endpoint_id}")
            if grant.id:
                if grant.id in grant_ids:
                    raise ValueError(f"授权 id 重复: {grant.id}")
                grant_ids.add(grant.id)
            if grant.opaque_user_id:
                if grant.opaque_user_id in opaque_users:
                    raise ValueError(f"opaque_user_id 重复: {grant.opaque_user_id}")
                opaque_users.add(grant.opaque_user_id)
        return self


def has_missing_external_cert_source(config: RemoteAccessConfigV1) -> bool:
    """Return True when Mode A is enabled but external certificate chain/key relative paths are incomplete."""
    return bool(
        config.enabled
        and config.mode == "external"
        and (
            not config.cert_source.external_chain_relpath
            or not config.cert_source.external_key_relpath
        )
    )


def validate_mode_a_cert_source_required(config: RemoteAccessConfigV1) -> None:
    """Enforce complete non-empty cert_source paths for enabled Mode A writes and publishes."""
    if has_missing_external_cert_source(config):
        raise RemoteAccessError(
            "RA_CERT_MISSING",
            "启用外部证书模式（Mode A）时必须完整配置 cert_source.external_chain_relpath 和 cert_source.external_key_relpath",
            status_code=422,
        )


class RemoteAccessDraftUpdateRequest(BaseModel):
    """Strict PUT /api/remote-access payload (rejects unknown fields)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    expected_revision: int | None = Field(default=None, ge=0)
    enabled: bool = False
    mode: Literal["external", "managed"] = "external"
    fqdn: str = ""
    families: list[Literal["ipv4", "ipv6"]] = Field(default_factory=lambda: ["ipv4"])
    ddns_enabled: bool = True
    ddns_ttl: int = Field(default=600, ge=60, le=86400)
    ddns_ip_source: Literal["public_probe", "unifi_wan"] = "public_probe"
    ddns_unifi_wan: str = ""
    cert_source: RemoteAccessCertSource = Field(default_factory=RemoteAccessCertSource)
    endpoints: list[RemoteAccessEndpoint] = Field(default_factory=list)
    grants: list[RemoteAccessGrant] = Field(default_factory=list)
    legacy_takeover: RemoteAccessLegacyTakeover | None = None

    @field_validator("ddns_unifi_wan")
    @classmethod
    def _v_ddns_unifi_wan(cls, v: str) -> str:
        return normalize_and_validate_unifi_wan(v)

    def to_config(
        self,
        revision: int,
        *,
        existing_takeover: RemoteAccessLegacyTakeover | None = None,
    ) -> RemoteAccessConfigV1:
        takeover = self.legacy_takeover
        if takeover is None:
            takeover = existing_takeover if existing_takeover is not None else RemoteAccessLegacyTakeover()
        elif (
            not takeover.taken_over
            and existing_takeover is not None
            and existing_takeover.taken_over
            and existing_takeover.suppress_legacy_inbound
            and not self.enabled
        ):
            # Disabling remote access MUST preserve the legacy takeover suppression marker
            # so the old unmanaged vmess-in in the overlay never auto-resurrects!
            takeover = existing_takeover
        return RemoteAccessConfigV1(
            schema_version=self.schema_version,
            revision=revision,
            enabled=self.enabled,
            mode=self.mode,
            fqdn=self.fqdn,
            families=list(self.families),
            ddns_enabled=self.ddns_enabled,
            ddns_ttl=self.ddns_ttl,
            ddns_ip_source=self.ddns_ip_source,
            ddns_unifi_wan=self.ddns_unifi_wan,
            cert_source=self.cert_source,
            endpoints=list(self.endpoints),
            grants=list(self.grants),
            legacy_takeover=takeover,
        )


class RemoteAccessCheckRequest(BaseModel):
    """Strict POST /api/remote-access/check payload (draft preflight NEVER mutates active cert)."""

    model_config = ConfigDict(extra="forbid")

    use_active: bool = False
    install_cert: bool = False


class RemoteAccessProbeRequest(BaseModel):
    """SSRF-locked POST /api/remote-access/probe payload: strictly ONLY published endpoint_id."""

    model_config = ConfigDict(extra="forbid")

    endpoint_id: str = Field(..., min_length=1, max_length=32)

    @field_validator("endpoint_id")
    @classmethod
    def _v_ep_id(cls, v: str) -> str:
        if not isinstance(v, str) or not _ID_RE.fullmatch(v):
            raise ValueError("endpoint_id 格式无效")
        return v


class IssueDeviceTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: Literal["clash", "surge"]
    expires_in_days: int = Field(default=90, ge=1, le=365)
    generation_policy: str = Field(default="active", min_length=1, max_length=64)

    @field_validator("generation_policy")
    @classmethod
    def _v_policy(cls, v: str) -> str:
        if v == "active" or _GEN_ID_RE.fullmatch(v):
            return v
        raise ValueError("generation_policy 必须为 'active' 或合法的 generation 编号")


class RevokeGrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="manual_revoke", min_length=1, max_length=64)

    @field_validator("reason")
    @classmethod
    def _v_reason(cls, v: str) -> str:
        if _has_control_or_ws(v):
            raise ValueError("撤销原因不能包含控制字符或空白")
        return v


class EmergencyDisableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm: bool = False
    sentinel_token: str = ""


class ManagedDNSCredentialsUpdateRequest(BaseModel):
    """Strict write-only PUT /api/remote-access/managed/credentials payload (never echoes secrets)."""

    model_config = ConfigDict(extra="forbid")

    provider: Literal["cloudflare", "alidns", "tencentcloud"]
    api_token: str | None = None
    access_key_id: str | None = None
    access_key_secret: str | None = None
    secret_id: str | None = None
    secret_key: str | None = None

    def extract_validated_credentials(self) -> dict[str, str]:
        required = DNS_PROVIDER_REQUIRED_FIELDS[self.provider]
        creds: dict[str, str] = {}
        for field_name in _ALL_DNS_CRED_FIELDS:
            val = getattr(self, field_name)
            if field_name not in required:
                if val is not None and val != "":
                    raise ValueError(f"服务商 {self.provider} 不接受字段 {field_name}")
                continue
            if not isinstance(val, str) or not val:
                raise ValueError(f"服务商 {self.provider} 必须提供非空字段 {field_name}（清空输入不会删除凭据，请使用 DELETE 接口清除）")
            if _has_control_or_ws(val):
                raise ValueError(f"凭据字段 {field_name} 不能包含空白或控制字符")
            if len(val) < 4 or len(val) > 512:
                raise ValueError(f"凭据字段 {field_name} 长度必须在 4 到 512 字符之间")
            if self.provider == "tencentcloud" and field_name == "secret_id" and "," in val:
                raise ValueError("腾讯云 DNSPod 请使用腾讯云 API SecretId/SecretKey，不支持旧版 DNSPod Token 格式")
            creds[field_name] = val
        return creds


class ManagedVerifyProviderRequest(BaseModel):
    """Strict read-only POST /api/remote-access/managed/verify-provider payload (zero DNS writes)."""

    model_config = ConfigDict(extra="forbid")

    fqdn: str | None = None


class ManagedDDNSSyncRequest(BaseModel):
    """Strict POST /api/remote-access/managed/ddns/sync payload."""

    model_config = ConfigDict(extra="forbid")

    allow_takeover: bool = False
    families: list[Literal["ipv4", "ipv6"]] | None = None


_ACME_EMAIL_RE = re.compile(r"^[^@\s<>\"'`]+@[^@\s<>\"'`]+\.[^@\s<>\"'`]+$")


class ManagedACMEIssueRequest(BaseModel):
    """Strict POST /api/remote-access/managed/acme/issue payload."""

    model_config = ConfigDict(extra="forbid")

    environment: Literal["staging", "production"] = "staging"
    tos_accepted: bool = False
    contact_email: str | None = None
    force_renew: bool = False
    reset_circuit: bool = False
    fqdn: str | None = None

    @field_validator("contact_email")
    @classmethod
    def _v_email(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return None
        if len(cleaned) > 128 or _has_control_or_ws(cleaned) or not _ACME_EMAIL_RE.fullmatch(cleaned):
            raise ValueError("contact_email 格式无效")
        return cleaned


class ManagedACMERenewNowRequest(BaseModel):
    """Strict POST /api/remote-access/managed/acme/renew-now payload."""

    model_config = ConfigDict(extra="forbid")

    force_renew: bool = False
    reset_circuit: bool = False


class ManagedACMECleanupTxtRequest(BaseModel):
    """Strict POST /api/remote-access/managed/acme/cleanup-txt payload."""

    model_config = ConfigDict(extra="forbid")


# ---------------- Shared Overlay & Policy Cross-Validators ----------------


def validate_overlay_against_remote_access(
    overlay: dict[str, Any] | None,
    ra_configs: Iterable[RemoteAccessConfigV1] = (),
) -> None:
    """Reject reserved `ra-*` inbound tags, `ra-lan`/`ra-exit` outbounds, and port clashes in gateway overlay."""
    if not isinstance(overlay, dict):
        return

    # 1. Reserved inbound tags
    for ib in overlay.get("inbounds") or []:
        if not isinstance(ib, dict):
            continue
        tag = ib.get("tag")
        if is_reserved_inbound_tag(tag):
            raise RemoteAccessError(
                "RA_OVERLAY_CONFLICT",
                f"普通网关 overlay 禁止使用受管远程接入保留入站前缀 '{RESERVED_INBOUND_TAG_PREFIX}': {tag}",
                status_code=422,
            )

    # 2. Reserved outbound tags
    for ob in overlay.get("outbounds") or []:
        if not isinstance(ob, dict):
            continue
        tag = ob.get("tag")
        if is_reserved_outbound_tag(tag):
            raise RemoteAccessError(
                "RA_OVERLAY_CONFLICT",
                f"普通网关 overlay 禁止使用受管远程接入保留出站标签: {tag}",
                status_code=422,
            )

    # 3. Route rules referencing reserved tags
    route_rules: list[Any] = []
    if isinstance(overlay.get("route_prepend_rules"), list):
        route_rules.extend(overlay["route_prepend_rules"])
    route_obj = overlay.get("route")
    if isinstance(route_obj, dict) and isinstance(route_obj.get("rules"), list):
        route_rules.extend(route_obj["rules"])
    for rule in route_rules:
        if not isinstance(rule, dict):
            continue
        ob_ref = rule.get("outbound")
        if is_reserved_outbound_tag(ob_ref):
            raise RemoteAccessError(
                "RA_OVERLAY_CONFLICT",
                f"普通网关 overlay 路由禁止引用受管出站标签: {ob_ref}",
                status_code=422,
            )
        inb_ref = rule.get("inbound")
        refs = [inb_ref] if isinstance(inb_ref, str) else (inb_ref if isinstance(inb_ref, list) else [])
        for r in refs:
            if is_reserved_inbound_tag(r):
                raise RemoteAccessError(
                    "RA_OVERLAY_CONFLICT",
                    f"普通网关 overlay 路由禁止引用受管入站前缀: {r}",
                    status_code=422,
                )

    # 4. Legacy takeover type/fingerprint verification & port conflicts against configured remote access endpoints
    overlay_ports = collect_overlay_used_ports(overlay, include_defaults_if_empty=False)
    for cfg in ra_configs:
        match = evaluate_legacy_takeover_match(overlay, cfg.legacy_takeover)
        if match["status"] == "conflict":
            raise RemoteAccessError(
                "RA_LEGACY_TAKEOVER_MISMATCH",
                match["reason"],
                status_code=422,
            )
        takeover_tag = cfg.legacy_takeover.source_tag if match["status"] == "matched" else ""
        for ep in cfg.endpoints:
            if ep.listen_port in overlay_ports:
                owner = overlay_ports[ep.listen_port]
                if takeover_tag and owner == takeover_tag:
                    continue
                raise RemoteAccessError(
                    "RA_OVERLAY_CONFLICT",
                    f"网关 overlay 端口 {ep.listen_port} ({owner}) 与远程接入端点 {ep.id} 冲突",
                    status_code=422,
                )


def validate_remote_access_against_overlay(
    config: RemoteAccessConfigV1,
    overlay: dict[str, Any] | None,
    *,
    extra_excluded_ports: dict[int, str] | None = None,
) -> None:
    """Validate that remote access endpoints do not collide with overlay or control/panel ports."""
    used = dict(DEFAULT_OVERLAY_PORTS)
    overlay_ports = collect_overlay_used_ports(overlay, include_defaults_if_empty=False)
    match = evaluate_legacy_takeover_match(overlay, config.legacy_takeover)
    if match["status"] == "conflict":
        raise RemoteAccessError(
            "RA_LEGACY_TAKEOVER_MISMATCH",
            match["reason"],
            status_code=422,
        )
    takeover_tag = config.legacy_takeover.source_tag if match["status"] == "matched" else ""
    for port, owner in overlay_ports.items():
        if takeover_tag and owner == takeover_tag:
            continue
        used[port] = owner
    if extra_excluded_ports:
        used.update(extra_excluded_ports)

    for ep in config.endpoints:
        if ep.listen_port in STATIC_EXCLUDED_PORTS:
            raise RemoteAccessError(
                "RA_OVERLAY_CONFLICT",
                f"端点 {ep.id} 监听端口 {ep.listen_port} 与系统/面板保留端口冲突",
                status_code=422,
            )
        if ep.listen_port in used:
            raise RemoteAccessError(
                "RA_OVERLAY_CONFLICT",
                f"端点 {ep.id} 监听端口 {ep.listen_port} 与网关端口 ({used[ep.listen_port]}) 冲突",
                status_code=422,
            )


def _policy_device_targets(policy: dict[str, Any] | None) -> dict[str, set[str]]:
    devices = (policy or {}).get("devices") if isinstance(policy, dict) else {}
    if not isinstance(devices, dict):
        return {}
    result: dict[str, set[str]] = {}
    for raw_dev_id, meta in devices.items():
        if not isinstance(meta, dict):
            continue
        try:
            dev_id = validate_device_id(str(raw_dev_id))
        except ValueError:
            continue
        targets: set[str] = set()
        for client in meta.get("clients") or []:
            targets.add("surge" if str(client).strip().lower() == "surge" else "clash")
        result[dev_id] = targets
    return result


def validate_grants_against_policy(config: RemoteAccessConfigV1, policy: dict[str, Any] | None) -> None:
    """Ensure every grant references a device declared in policy.yaml and targets declared for that device."""
    if not config.grants:
        return
    declared = _policy_device_targets(policy)
    for grant in config.grants:
        if grant.device_id not in declared:
            raise RemoteAccessError(
                "RA_VALIDATION_FAILED",
                f"授权设备 '{grant.device_id}' 未在 policy.yaml 的 devices 中声明",
                status_code=422,
            )
        dev_targets = declared[grant.device_id]
        for tgt in grant.targets:
            if tgt not in dev_targets:
                raise RemoteAccessError(
                    "RA_VALIDATION_FAILED",
                    f"设备 '{grant.device_id}' 未在 policy.yaml 中声明目标 '{tgt}'",
                    status_code=422,
                )


# ---------------- Hashing Helpers ----------------


def hash_device_token(raw_token: str) -> str:
    return hashlib.sha256((_TOKEN_HASH_DOMAIN + raw_token).encode("utf-8")).hexdigest()


def credential_fingerprint_short(raw_secret: str) -> str:
    return hashlib.sha256((_CRED_FP_DOMAIN + raw_secret).encode("utf-8")).hexdigest()[:12]


def dns_credential_fingerprint_short(provider: str, credentials: dict[str, str]) -> str:
    """Non-reversible 8-char hex SHA-256 fingerprint for UI change detection (zero secret exposure)."""
    canonical = json.dumps(
        {"provider": str(provider).strip().lower(), "credentials": credentials},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256((_DNS_CRED_FP_DOMAIN + canonical).encode("utf-8")).hexdigest()[:8]


def _default_ddns_family_state(family: str) -> dict[str, Any]:
    return {
        "family": family,
        "status": "disabled",
        "current_ip": "",
        "pending_candidate_ip": "",
        "consecutive_hits": 0,
        "first_seen_at": None,
        "last_seen_at": None,
        "last_updated_at": None,
        "last_remote_verified_at": None,
        "next_retry_at": None,
        "consecutive_errors": 0,
        "owned_record_id": "",
        "owned_provider": "",
        "owned_fqdn": "",
        "zone_id": "",
        "zone_name": "",
        "last_error_code": "",
        "last_error_message": "",
        "evidence_level": "unavailable",
        "sources_succeeded": 0,
        "sources_agreed": 0,
        "sources_total": 3,
        "direct_interface_match": False,
        "matched_interface": "",
        "source_reverify_required": False,
        "conflicts": [],
    }


def default_ddns_state() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "updated_at": None,
        "last_sync_at": None,
        "fqdn": "",
        "provider": "",
        "ip_source": "public_probe",
        "unifi_wan": "",
        "provider_next_retry_at": None,
        "provider_consecutive_rate_limits": 0,
        "provider_last_rate_limit_code": "",
        "families": {
            "ipv4": _default_ddns_family_state("ipv4"),
            "ipv6": _default_ddns_family_state("ipv6"),
        },
    }


# ---------------- RemoteAccessStore ----------------


class RemoteAccessStore:
    """Manages all private remote-access state exclusively inside SECRETS_DIR/remote-access/ (0700/0600)."""

    def __init__(self, secrets_dir: Path) -> None:
        self.lock = threading.RLock()
        self.secrets_dir = Path(secrets_dir).resolve()
        self.root = self.secrets_dir / "remote-access"
        self.draft_path = self.root / "draft.json"
        self.active_path = self.root / "active.json"
        self.generations_dir = self.root / "generations"
        self.credentials_dir = self.root / "credentials"
        self.tokens_path = self.root / "tokens.json"
        self.revocations_path = self.root / "revocations.json"
        self.intent_path = self.root / "intent.json"
        self.emergency_sentinel_path = self.root / "emergency_disable.token"
        self.base_fallback_dir = self.root / "base_fallback"
        self.last_health_path = self.root / "last_health.json"
        self.dns_credentials_path = self.root / "dns_credentials.json"
        self.ddns_state_path = self.root / "ddns_state.json"
        self.acme_dir = self.root / "acme"

    def ensure_layout(self) -> None:
        with self.lock:
            ensure_private_dir(self.secrets_dir, 0o700)
            ensure_private_dir(self.root, 0o700)
            ensure_private_dir(self.generations_dir, 0o700)
            ensure_private_dir(self.credentials_dir, 0o700)
            if not self.draft_path.exists():
                atomic_write_private_json(self.draft_path, RemoteAccessConfigV1().model_dump(mode="json"))
            if not self.active_path.exists():
                atomic_write_private_json(
                    self.active_path,
                    {
                        "config": RemoteAccessConfigV1().model_dump(mode="json"),
                        "active_generation": "",
                        "active_sha256": "",
                        "activated_at": None,
                        "migrated": False,
                        "ever_enabled": False,
                        "emergency_disabled": False,
                    },
                )
            if not self.tokens_path.exists():
                atomic_write_private_json(self.tokens_path, {"schema_version": 1, "tokens": []})
            if not self.revocations_path.exists():
                atomic_write_private_json(self.revocations_path, self._empty_revocations())
            if not self.intent_path.exists():
                atomic_write_private_json(self.intent_path, {"status": "clean"})

    @staticmethod
    def _empty_revocations() -> dict[str, Any]:
        return {
            "schema_version": 1,
            "revocation_version": 0,
            "opaque_user_ids": {},
            "credential_refs": {},
            "token_ids": {},
            "grant_ids": {},
        }

    def _read_json_if_exists(self, path: Path) -> dict[str, Any] | None:
        if not path.exists():
            return None
        if path.is_symlink() or path.parent.is_symlink():
            raise ValueError(f"拒绝读取符号链接文件: {path.name}")
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None

    # ---------------- Draft & Active Config ----------------

    def load_draft(self) -> RemoteAccessConfigV1:
        with self.lock:
            raw = self._read_json_if_exists(self.draft_path)
            if not raw:
                return RemoteAccessConfigV1()
            return RemoteAccessConfigV1.model_validate(raw)

    def load_active_record(self) -> dict[str, Any]:
        with self.lock:
            raw = self._read_json_if_exists(self.active_path)
            if not raw:
                return {
                    "config": RemoteAccessConfigV1().model_dump(mode="json"),
                    "active_generation": "",
                    "active_sha256": "",
                    "activated_at": None,
                    "migrated": False,
                    "ever_enabled": False,
                    "emergency_disabled": False,
                }
            cfg_obj = RemoteAccessConfigV1.model_validate(raw.get("config") or {})
            migrated = bool(raw.get("migrated", False)) or bool(cfg_obj.enabled)
            ever_enabled = bool(raw.get("ever_enabled", False)) or migrated or bool(raw.get("emergency_disabled", False))
            return {
                "config": cfg_obj.model_dump(mode="json"),
                "active_generation": str(raw.get("active_generation") or ""),
                "active_sha256": str(raw.get("active_sha256") or ""),
                "activated_at": raw.get("activated_at"),
                "migrated": migrated,
                "ever_enabled": ever_enabled,
                "emergency_disabled": bool(raw.get("emergency_disabled", False)),
            }

    def load_active(self) -> RemoteAccessConfigV1:
        rec = self.load_active_record()
        return RemoteAccessConfigV1.model_validate(rec["config"])

    def is_draft_enabled(self) -> bool:
        return bool(self.load_draft().enabled)

    def is_active_enabled(self) -> bool:
        return bool(self.load_active().enabled)

    def is_ever_enabled_or_active(self) -> bool:
        return self.is_draft_enabled() or self.is_active_enabled() or self.is_ever_enabled()

    def is_ever_enabled(self) -> bool:
        with self.lock:
            if not self.active_path.exists():
                return False
            rec = self.load_active_record()
            return bool(rec.get("ever_enabled", False))

    def mark_ever_enabled(self) -> None:
        """Persist irreversible ever_enabled=True BEFORE writing intent or contacting gateway."""
        with self.lock:
            self.ensure_layout()
            rec = self.load_active_record()
            if not rec.get("ever_enabled"):
                rec["ever_enabled"] = True
                atomic_write_private_json(self.active_path, rec)

    def has_pending_or_uncertain_intent(self) -> bool:
        with self.lock:
            if not self.intent_path.exists():
                return False
            intent = self.load_intent()
            if not isinstance(intent, dict):
                return False
            return intent.get("status") in {"pending", "gateway_applied", "uncertain"}

    def is_migrated(self) -> bool:
        with self.lock:
            if not self.active_path.exists():
                return False
            rec = self.load_active_record()
            return bool(rec.get("migrated", False))

    def is_emergency_disabled(self) -> bool:
        with self.lock:
            if not self.active_path.exists():
                return False
            rec = self.load_active_record()
            return bool(rec.get("emergency_disabled", False))

    def is_private_isolation_active(self) -> bool:
        """Unified hard invariant: True once RA is active, ever enabled/attempted, migrated, emergency-disabled, or has pending/uncertain intent."""
        with self.lock:
            return (
                self.is_active_enabled()
                or self.is_migrated()
                or self.is_ever_enabled()
                or self.is_emergency_disabled()
                or self.has_pending_or_uncertain_intent()
            )

    def has_acme_keys(self) -> bool:
        with self.lock:
            if not self.acme_dir.is_dir() or self.acme_dir.is_symlink():
                return False
            for env_name in ("staging", "production"):
                env_dir = self.acme_dir / env_name
                if not env_dir.is_dir() or env_dir.is_symlink():
                    continue
                if (env_dir / "account_key.pem").is_file():
                    return True
                certs_dir = env_dir / "certs"
                if certs_dir.is_dir() and not certs_dir.is_symlink():
                    for gen_dir in certs_dir.iterdir():
                        if gen_dir.is_dir() and not gen_dir.is_symlink() and (gen_dir / "key.pem").is_file():
                            return True
                orders_dir = env_dir / "orders"
                if orders_dir.is_dir() and not orders_dir.is_symlink():
                    for order_dir in orders_dir.iterdir():
                        if order_dir.is_dir() and not order_dir.is_symlink() and (order_dir / "pending_key.pem").is_file():
                            return True
            return False

    def is_admin_auth_locked(self, settings: Any) -> bool:
        """Fail-Closed lock: once remote access is drafted enabled, active, ever enabled, migrated, emergency-disabled, uncertain, has DNS credentials, or holds ACME keys, missing ADMIN_TOKEN locks all APIs."""
        token = str(getattr(settings, "admin_auth_token", "") or "").strip()
        if token:
            return False
        return (
            self.is_draft_enabled()
            or self.is_private_isolation_active()
            or self.has_dns_credentials()
            or self.has_acme_keys()
        )

    def save_draft(
        self,
        candidate: RemoteAccessConfigV1,
        *,
        expected_revision: int,
    ) -> RemoteAccessConfigV1:
        """Atomically update draft.json with optimistic revision guard and automatic credential provisioning."""
        with self.lock:
            self.ensure_layout()
            current = self.load_draft()
            if expected_revision != current.revision:
                raise RemoteAccessError(
                    "RA_REVISION_CONFLICT",
                    f"草稿版本不匹配：期望 {expected_revision}，当前 {current.revision}",
                    status_code=412,
                )

            validate_mode_a_cert_source_required(candidate)

            existing_by_id = {g.id: g for g in current.grants if g.id}
            ep_protocols = {ep.id: ep.protocol for ep in candidate.endpoints}
            rev = self.load_revocations()

            normalized_grants: list[RemoteAccessGrant] = []
            for grant in candidate.grants:
                gid = grant.id or f"grant-{secrets.token_hex(6)}"
                prev = existing_by_id.get(gid)
                opaque_uid = grant.opaque_user_id or (prev.opaque_user_id if prev else f"ra-u-{secrets.token_hex(6)}")
                cred_ref = grant.credential_ref or (prev.credential_ref if prev else f"cred-{secrets.token_hex(8)}")

                if grant.enabled:
                    if gid in rev["grant_ids"] or opaque_uid in rev["opaque_user_ids"] or cred_ref in rev["credential_refs"]:
                        raise RemoteAccessError(
                            "RA_GRANT_REVOKED_OR_INACTIVE",
                            f"授权 {gid} 引用的用户或凭据已被永久撤销，无法重新启用",
                            status_code=409,
                        )

                protocol = ep_protocols.get(grant.endpoint_id, "trojan")
                cred_path = self._credential_path(cred_ref)
                existing_cred_doc = self._read_json_if_exists(cred_path) if cred_path.is_file() else None
                if existing_cred_doc is None:
                    self.provision_credential(
                        grant_id=gid,
                        opaque_user_id=opaque_uid,
                        protocol=protocol,
                        credential_ref=cred_ref,
                    )
                elif not is_credential_compatible_with_protocol(existing_cred_doc, protocol):
                    # Endpoint switched protocol (e.g. Trojan -> VMess) or existing secret is incompatible:
                    # preserve the old credential_ref file intact for active/rollback generations and
                    # allocate a fresh credential_ref + protocol-valid secret (UUIDv4 for VMess, random password otherwise).
                    cred_ref = f"cred-{secrets.token_hex(8)}"
                    self.provision_credential(
                        grant_id=gid,
                        opaque_user_id=opaque_uid,
                        protocol=protocol,
                        credential_ref=cred_ref,
                    )

                normalized_grants.append(
                    RemoteAccessGrant(
                        id=gid,
                        device_id=grant.device_id,
                        targets=list(grant.targets),
                        endpoint_id=grant.endpoint_id,
                        opaque_user_id=opaque_uid,
                        credential_ref=cred_ref,
                        enabled=grant.enabled,
                        expires_at=grant.expires_at,
                    )
                )

            takeover = candidate.legacy_takeover
            if not takeover.taken_over and current.legacy_takeover.taken_over and current.legacy_takeover.suppress_legacy_inbound:
                if not candidate.enabled:
                    takeover = current.legacy_takeover
            elif takeover.taken_over and not takeover.taken_over_at:
                takeover = takeover.model_copy(
                    update={"taken_over_at": datetime.now(timezone.utc).isoformat()}
                )

            updated = RemoteAccessConfigV1(
                schema_version=1,
                revision=current.revision + 1,
                enabled=candidate.enabled,
                mode=candidate.mode,
                fqdn=candidate.fqdn,
                families=list(candidate.families),
                ddns_enabled=candidate.ddns_enabled,
                ddns_ttl=candidate.ddns_ttl,
                ddns_ip_source=candidate.ddns_ip_source,
                ddns_unifi_wan=candidate.ddns_unifi_wan,
                cert_source=candidate.cert_source,
                endpoints=list(candidate.endpoints),
                grants=normalized_grants,
                legacy_takeover=takeover,
            )
            atomic_write_private_json(self.draft_path, updated.model_dump(mode="json"))
            return updated

    def activate_generation(
        self,
        config: RemoteAccessConfigV1,
        *,
        generation: str,
        active_sha256: str,
        clear_emergency_disabled: bool = False,
    ) -> dict[str, Any]:
        with self.lock:
            self.ensure_layout()
            prev_rec = self.load_active_record()
            emergency_flag = False if clear_emergency_disabled else bool(prev_rec.get("emergency_disabled", False))
            record = {
                "config": config.model_dump(mode="json"),
                "active_generation": generation,
                "active_sha256": active_sha256,
                "activated_at": datetime.now(timezone.utc).isoformat(),
                "migrated": True,
                "ever_enabled": True,
                "emergency_disabled": emergency_flag,
            }
            atomic_write_private_json(self.active_path, record)
            self.clear_base_fallback()
            return record

    # ---------------- Pre-Migration Private Base Fallback (clash / surge ONLY) ----------------

    _BASE_FALLBACK_FILES: dict[str, str] = {
        "clash": "clash.yaml",
        "surge": "surge.conf",
    }

    def capture_base_fallback(
        self,
        commit_sha: str,
        short_sha: str,
        artifacts: dict[str, str],
    ) -> dict[str, Any] | None:
        """Atomically copy verified base clash/surge artifacts (NEVER singbox or device variants) into SECRETS_DIR/remote-access/base_fallback/ (0700/0600)."""
        with self.lock:
            filtered: dict[str, str] = {}
            for tgt in ("clash", "surge"):
                val = artifacts.get(tgt)
                if isinstance(val, str) and val:
                    filtered[tgt] = val
            if not filtered:
                return None
            self.ensure_layout()
            ensure_private_dir(self.base_fallback_dir, 0o700)
            digests: dict[str, str] = {}
            for tgt, content in filtered.items():
                fname = self._BASE_FALLBACK_FILES[tgt]
                target_path = self.base_fallback_dir / fname
                if target_path.is_symlink():
                    raise ValueError(f"回退制品不能是符号链接: {fname}")
                atomic_write_private_text(target_path, content, mode=0o600)
                digests[tgt] = hashlib.sha256(content.encode("utf-8")).hexdigest()
            index = {
                "schema_version": 1,
                "commit_sha": str(commit_sha or ""),
                "short_sha": str(short_sha or ""),
                "captured_at": datetime.now(timezone.utc).isoformat(),
                "digests": digests,
            }
            atomic_write_private_json(self.base_fallback_dir / "index.json", index, mode=0o600)
            return index

    def read_base_fallback(self, target: str, *, expected_commit_sha: str = "") -> str | None:
        """Read and cryptographically verify base clash/surge fallback copy (strictly forbids singbox and device variants)."""
        tgt = str(target or "").strip().lower()
        if tgt not in self._BASE_FALLBACK_FILES:
            return None
        with self.lock:
            index_path = self.base_fallback_dir / "index.json"
            if not index_path.is_file() or index_path.is_symlink() or self.base_fallback_dir.is_symlink():
                return None
            try:
                index = json.loads(index_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
            if not isinstance(index, dict):
                return None
            if expected_commit_sha and str(index.get("commit_sha") or "") != expected_commit_sha:
                return None
            expected_digest = str((index.get("digests") or {}).get(tgt) or "")
            if len(expected_digest) != 64:
                return None
            art_path = self.base_fallback_dir / self._BASE_FALLBACK_FILES[tgt]
            if not art_path.is_file() or art_path.is_symlink():
                return None
            try:
                content = art_path.read_bytes().decode("utf-8")
            except (OSError, UnicodeError):
                return None
            actual_digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
            if not hmac.compare_digest(actual_digest, expected_digest):
                return None
            return content

    def clear_base_fallback(self) -> None:
        with self.lock:
            if self.base_fallback_dir.is_dir() and not self.base_fallback_dir.is_symlink():
                shutil.rmtree(self.base_fallback_dir, ignore_errors=True)

    def verify_and_consume_emergency_sentinel(self, supplied_token: str) -> bool:
        """Verify and atomically destroy the host-local one-time emergency_disable.token sentinel."""
        supplied = str(supplied_token or "").strip()
        if len(supplied) < 16 or _has_control_or_ws(supplied):
            return False
        with self.lock:
            path = self.emergency_sentinel_path
            if not path.exists() or path.is_symlink() or path.parent.is_symlink() or not path.is_file():
                return False
            try:
                expected = path.read_text(encoding="utf-8").strip()
            except OSError:
                return False
            if len(expected) < 16 or _has_control_or_ws(expected):
                return False
            if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
                return False
            try:
                path.unlink()
                _fsync_dir(path.parent)
            except OSError:
                return False
            return True

    def emergency_disable(self) -> dict[str, Any]:
        """Local emergency disable: disarm draft/active, clear active generation access, and revoke active tokens."""
        with self.lock:
            self.ensure_layout()
            now_iso = datetime.now(timezone.utc).isoformat()
            draft = self.load_draft()
            next_draft = RemoteAccessConfigV1(
                schema_version=1,
                revision=draft.revision + 1,
                enabled=False,
                mode=draft.mode,
                fqdn=draft.fqdn,
                families=list(draft.families),
                ddns_enabled=draft.ddns_enabled,
                ddns_ttl=draft.ddns_ttl,
                ddns_ip_source=draft.ddns_ip_source,
                ddns_unifi_wan=draft.ddns_unifi_wan,
                cert_source=draft.cert_source,
                endpoints=list(draft.endpoints),
                grants=list(draft.grants),
                legacy_takeover=draft.legacy_takeover,
            )
            atomic_write_private_json(self.draft_path, next_draft.model_dump(mode="json"))

            # Revoke all currently issued remote-access device tokens so old managed artifacts cannot be fetched
            tokens_doc = self._load_tokens_doc()
            rev = self.load_revocations()
            revoked_tokens = 0
            for entry in tokens_doc.get("tokens") or []:
                if not entry.get("revoked"):
                    entry["revoked"] = True
                    entry["revoked_at"] = now_iso
                    tid = str(entry.get("token_id") or "")
                    if tid:
                        rev["token_ids"][tid] = {"revoked_at": now_iso, "reason": "emergency_disable"}
                    revoked_tokens += 1
            rev["revocation_version"] = int(rev.get("revocation_version") or 0) + 1
            atomic_write_private_json(self.tokens_path, tokens_doc, mode=0o600)
            atomic_write_private_json(self.revocations_path, rev, mode=0o600)

            active_rec = self.load_active_record()
            active_cfg = RemoteAccessConfigV1.model_validate(active_rec["config"])
            disabled_active = RemoteAccessConfigV1(
                schema_version=1,
                revision=active_cfg.revision,
                enabled=False,
                mode=active_cfg.mode,
                fqdn=active_cfg.fqdn,
                families=list(active_cfg.families),
                ddns_enabled=active_cfg.ddns_enabled,
                ddns_ttl=active_cfg.ddns_ttl,
                ddns_ip_source=active_cfg.ddns_ip_source,
                ddns_unifi_wan=active_cfg.ddns_unifi_wan,
                cert_source=active_cfg.cert_source,
                endpoints=list(active_cfg.endpoints),
                grants=list(active_cfg.grants),
                legacy_takeover=active_cfg.legacy_takeover,
            )
            active_rec["config"] = disabled_active.model_dump(mode="json")
            active_rec["active_generation"] = ""
            active_rec["active_sha256"] = ""
            active_rec["migrated"] = True
            active_rec["ever_enabled"] = True
            active_rec["emergency_disabled"] = True
            atomic_write_private_json(self.active_path, active_rec)
            self.clear_base_fallback()

            # Atomically supersede any unfinished/uncertain publish intent so GET/startup reconciliation
            # can NEVER re-activate a stale pre-emergency candidate!
            cur_intent = self.load_intent()
            if isinstance(cur_intent, dict) and cur_intent.get("status") in {"pending", "gateway_applied", "uncertain"}:
                cur_intent["status"] = "emergency_superseded"
                cur_intent["superseded_at"] = now_iso
                cur_intent["last_reconcile_error"] = "RA_EMERGENCY_DISABLED_LOCKED"
                self.save_intent(cur_intent)

            return {
                "ok": True,
                "enabled": False,
                "emergency_disabled": True,
                "revoked_token_count": revoked_tokens,
                "draft_revision": next_draft.revision,
                "note": "已紧急停用并阻断旧受管代订阅访问；请恢复非空 ADMIN_TOKEN 后重新发布洁净配置并移除主路由端口映射",
            }

    # ---------------- Credentials (SECRETS_DIR/remote-access/credentials/) ----------------

    def _credential_path(self, credential_ref: str) -> Path:
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", credential_ref):
            raise ValueError("credential_ref 格式无效")
        path = self.credentials_dir / f"{credential_ref}.json"
        if path.is_symlink():
            raise ValueError("凭据文件不能是符号链接")
        return path

    def provision_credential(
        self,
        *,
        grant_id: str,
        opaque_user_id: str,
        protocol: str,
        credential_ref: str | None = None,
        secret_override: str | None = None,
    ) -> dict[str, Any]:
        with self.lock:
            self.ensure_layout()
            ref = credential_ref or f"cred-{secrets.token_hex(8)}"
            raw_secret = secret_override if secret_override else (
                str(uuid.uuid4()) if protocol == "vmess" else secrets.token_urlsafe(32)
            )
            doc = {
                "credential_ref": ref,
                "grant_id": grant_id,
                "opaque_user_id": opaque_user_id,
                "protocol": protocol,
                "secret": raw_secret,
                "fingerprint_short": credential_fingerprint_short(raw_secret),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            atomic_write_private_json(self._credential_path(ref), doc, mode=0o600)
            return {
                "credential_ref": ref,
                "has_credential": True,
                "credential_fingerprint_short": doc["fingerprint_short"],
            }

    def set_grant_credential(
        self,
        credential_ref: str,
        raw_secret: str,
        *,
        grant_id: str = "",
        opaque_user_id: str = "",
        protocol: str = "trojan",
    ) -> dict[str, Any]:
        if not is_safe_client_secret(raw_secret):
            raise ValueError("凭据值无效或包含非法字符")
        if str(protocol or "").strip().lower() == "vmess" and not is_valid_uuid_str(raw_secret):
            raise ValueError("VMess 凭据必须为合法的 36 位 UUID")
        return self.provision_credential(
            grant_id=grant_id,
            opaque_user_id=opaque_user_id,
            protocol=protocol,
            credential_ref=credential_ref,
            secret_override=raw_secret,
        )

    def get_credential_doc(self, credential_ref: str) -> dict[str, Any] | None:
        """Read full credential metadata/secret strictly for internal compatibility checks & rendering."""
        if not credential_ref:
            return None
        with self.lock:
            try:
                path = self._credential_path(credential_ref)
                raw = self._read_json_if_exists(path)
            except Exception:
                return None
            return raw if isinstance(raw, dict) else None

    def get_credential_secret(self, credential_ref: str) -> str | None:
        """Read raw credential secret strictly for in-memory rendering (NEVER return via API)."""
        raw = self.get_credential_doc(credential_ref)
        if not isinstance(raw, dict):
            return None
        secret = raw.get("secret")
        if isinstance(secret, str) and secret:
            return secret
        return None

    def build_render_materials(
        self,
        config: RemoteAccessConfigV1,
        *,
        cert_chain_path: str = "/secrets/tls/active/chain.pem",
        cert_key_path: str = "/secrets/tls/active/key.pem",
        protected_cidrs: Iterable[str] = (),
    ) -> dict[str, Any] | None:
        """Build strictly isolated render materials for singbox (server) and per-device clash/surge jobs.

        - Returns None when disabled AND no legacy takeover suppression is active (guarantees 100% byte-identical baseline).
        - Excludes disabled, revoked, or expired grants.
        - Never emits any inbound listener that has zero valid active non-revoked users.
        - Enforces protocol/credential format compatibility (VMess MUST have a valid RFC 4122 UUID).
        - Passes strict (tag, type, source_fingerprint) legacy_strip_targets so reused tags are NEVER blindly deleted.
        - Isolates per-device credentials strictly into `devices["<device_id>:<target>"]`.
        """
        strip_targets: list[dict[str, str]] = []
        if (
            config.legacy_takeover.taken_over
            and config.legacy_takeover.suppress_legacy_inbound
            and config.legacy_takeover.source_tag
        ):
            strip_targets.append(
                {
                    "tag": config.legacy_takeover.source_tag,
                    "type": "vmess",
                    "source_fingerprint": config.legacy_takeover.source_fingerprint,
                }
            )

        if not config.enabled:
            if strip_targets:
                return {
                    "server": {
                        "enabled": False,
                        "legacy_strip_targets": strip_targets,
                    },
                    "devices": {},
                    "device_secrets": {},
                    "all_secrets": {},
                }
            return None

        with self.lock:
            rev = self.load_revocations()
            now = datetime.now(timezone.utc)
            ep_by_id = {ep.id: ep for ep in config.endpoints}

            # Map active, non-revoked, non-expired grants per endpoint
            endpoint_users: dict[str, list[dict[str, str]]] = {}
            devices_map: dict[str, dict[str, Any]] = {}
            device_secrets: dict[str, set[str]] = {}
            all_secrets: dict[str, str] = {}

            for grant in config.grants:
                if not grant.enabled:
                    continue
                if (
                    grant.id in rev["grant_ids"]
                    or grant.opaque_user_id in rev["opaque_user_ids"]
                    or grant.credential_ref in rev["credential_refs"]
                ):
                    continue
                exp = parse_utc_iso(grant.expires_at)
                if exp is not None and exp <= now:
                    continue
                ep = ep_by_id.get(grant.endpoint_id)
                if ep is None:
                    continue
                cred_doc = self.get_credential_doc(grant.credential_ref)
                secret = str(cred_doc.get("secret") or "") if isinstance(cred_doc, dict) else ""
                if not secret:
                    continue

                # Validate Surge-safe characters and protocol format compatibility (VMess MUST be valid UUID)
                if not is_safe_client_secret(secret):
                    raise RemoteAccessError(
                        "RA_CREDENTIAL_PROTOCOL_MISMATCH",
                        f"授权 {grant.id} 的凭据包含非法字符",
                        status_code=422,
                    )
                if ep.protocol == "vmess" and not is_valid_uuid_str(secret):
                    raise RemoteAccessError(
                        "RA_CREDENTIAL_PROTOCOL_MISMATCH",
                        f"授权 {grant.id} 指向 VMess 端点 {ep.id}，但凭据不是合法 UUID",
                        status_code=422,
                    )

                uname = grant.opaque_user_id or grant.id
                endpoint_users.setdefault(ep.id, []).append({"name": uname, "secret": secret})
                all_secrets[secret] = grant.device_id

                for tgt in grant.targets:
                    dkey = f"{grant.device_id}:{tgt}"
                    entry = devices_map.setdefault(
                        dkey,
                        {
                            "device": grant.device_id,
                            "fqdn": config.fqdn,
                            "endpoints": [],
                        },
                    )
                    entry["endpoints"].append(
                        {
                            "id": ep.id,
                            "proxy_name": f"Home-{ep.id}",
                            "protocol": ep.protocol,
                            "port": int(ep.public_port or ep.listen_port),
                            "family": ep.family,
                            "scope": ep.scope,
                            "lan_cidrs": list(ep.lan_cidrs),
                            "secret": secret,
                        }
                    )
                    device_secrets.setdefault(dkey, set()).add(secret)

            server_endpoints: list[dict[str, Any]] = []
            for ep in config.endpoints:
                users = endpoint_users.get(ep.id) or []
                if not users:
                    # Zero valid non-revoked users -> NEVER emit inbound listener
                    continue
                server_endpoints.append(
                    {
                        "id": ep.id,
                        "tag": ep.inbound_tag,
                        "protocol": ep.protocol,
                        "bind_address": ep.bind_address,
                        "listen_port": ep.listen_port,
                        "family": ep.family,
                        "scope": ep.scope,
                        "lan_cidrs": list(ep.lan_cidrs),
                        "allowed_ports": list(ep.allowed_ports),
                        "users": users,
                    }
                )

            prot_list: list[str] = []
            prot_seen: set[str] = set()
            for c in protected_cidrs:
                s = str(c or "").strip()
                if s and s not in prot_seen:
                    prot_seen.add(s)
                    prot_list.append(s)

            server_spec = {
                "enabled": len(server_endpoints) > 0,
                "fqdn": config.fqdn,
                "cert_chain_path": cert_chain_path,
                "cert_key_path": cert_key_path,
                "protected_cidrs": prot_list,
                "legacy_strip_targets": strip_targets,
                "endpoints": server_endpoints,
            }
            return {
                "server": server_spec,
                "devices": devices_map,
                "device_secrets": {k: sorted(v) for k, v in device_secrets.items()},
                "all_secrets": all_secrets,
            }

    def get_credential_meta(self, credential_ref: str) -> dict[str, Any]:
        if not credential_ref:
            return {"has_credential": False, "credential_fingerprint_short": None}
        try:
            path = self._credential_path(credential_ref)
            raw = self._read_json_if_exists(path)
        except Exception:
            return {"has_credential": False, "credential_fingerprint_short": None}
        if not raw or not raw.get("secret"):
            return {"has_credential": False, "credential_fingerprint_short": None}
        fp = str(raw.get("fingerprint_short") or credential_fingerprint_short(str(raw["secret"])))
        return {"has_credential": True, "credential_fingerprint_short": fp}

    def collect_all_secrets(self) -> list[str]:
        """Return raw credential strings strictly for in-memory output redaction."""
        with self.lock:
            secrets_found: list[str] = []
            if self.credentials_dir.is_dir() and not self.credentials_dir.is_symlink():
                for item in self.credentials_dir.iterdir():
                    if item.is_symlink() or not item.is_file() or item.suffix != ".json":
                        continue
                    try:
                        doc = json.loads(item.read_text(encoding="utf-8"))
                    except Exception:
                        continue
                    if isinstance(doc, dict) and isinstance(doc.get("secret"), str) and doc["secret"]:
                        secrets_found.append(doc["secret"])
            # Also register write-only Mode B DNS provider credentials dynamically
            dns_doc = self.get_dns_credentials_raw()
            if isinstance(dns_doc, dict):
                creds = dns_doc.get("credentials")
                if isinstance(creds, dict):
                    for val in creds.values():
                        if isinstance(val, str) and val:
                            secrets_found.append(val)
            # Also register ACME account keys & site private keys dynamically (both staging and production)
            if self.acme_dir.is_dir() and not self.acme_dir.is_symlink():
                for env_name in ("staging", "production"):
                    env_dir = self.acme_dir / env_name
                    if not env_dir.is_dir() or env_dir.is_symlink():
                        continue
                    key_paths: list[Path] = [env_dir / "account_key.pem"]
                    certs_dir = env_dir / "certs"
                    if certs_dir.is_dir() and not certs_dir.is_symlink():
                        for gen_dir in certs_dir.iterdir():
                            if gen_dir.is_dir() and not gen_dir.is_symlink():
                                key_paths.append(gen_dir / "key.pem")
                    orders_dir = env_dir / "orders"
                    if orders_dir.is_dir() and not orders_dir.is_symlink():
                        for order_dir in orders_dir.iterdir():
                            if order_dir.is_dir() and not order_dir.is_symlink():
                                key_paths.append(order_dir / "pending_key.pem")
                    for kp in key_paths:
                        if kp.is_symlink() or not kp.is_file():
                            continue
                        try:
                            raw_pem = kp.read_text(encoding="utf-8").strip()
                        except Exception:
                            continue
                        if not raw_pem:
                            continue
                        secrets_found.append(raw_pem)
                        body_lines = [
                            ln.strip()
                            for ln in raw_pem.splitlines()
                            if ln.strip() and not ln.strip().startswith("-----")
                        ]
                        for bl in body_lines:
                            if len(bl) >= 16:
                                secrets_found.append(bl)
                        joined_body = "".join(body_lines)
                        if len(joined_body) >= 16:
                            secrets_found.append(joined_body)
            # Also register UNIFI_API_KEY from SECRETS_DIR/unifi.env if present (defense-in-depth redaction)
            try:
                from .device_registry import parse_unifi_env

                _, unifi_key = parse_unifi_env(self.secrets_dir / "unifi.env")
                if unifi_key:
                    secrets_found.append(unifi_key)
            except Exception:
                pass
            return secrets_found

    # ---------------- Mode B Write-Only DNS Credentials (SECRETS_DIR/remote-access/dns_credentials.json) ----------------

    def has_dns_credentials(self) -> bool:
        with self.lock:
            doc = self.get_dns_credentials_raw()
            if not isinstance(doc, dict):
                return False
            provider = str(doc.get("provider") or "").strip().lower()
            if provider not in DNS_PROVIDER_REQUIRED_FIELDS:
                return False
            creds = doc.get("credentials")
            if not isinstance(creds, dict):
                return False
            return all(
                isinstance(creds.get(f), str) and bool(creds.get(f))
                for f in DNS_PROVIDER_REQUIRED_FIELDS[provider]
            )

    def get_dns_credentials_raw(self) -> dict[str, Any] | None:
        """Read raw Mode B DNS credentials strictly for in-memory adapter use & log redaction (NEVER expose via API)."""
        with self.lock:
            try:
                raw = self._read_json_if_exists(self.dns_credentials_path)
            except Exception:
                return None
            if not isinstance(raw, dict):
                return None
            provider = str(raw.get("provider") or "").strip().lower()
            if provider not in DNS_PROVIDER_REQUIRED_FIELDS:
                return None
            creds = raw.get("credentials")
            if not isinstance(creds, dict):
                return None
            required = DNS_PROVIDER_REQUIRED_FIELDS[provider]
            clean_creds: dict[str, str] = {}
            for field in required:
                val = creds.get(field)
                if not isinstance(val, str) or not val:
                    return None
                clean_creds[field] = val
            return {
                "schema_version": 1,
                "provider": provider,
                "credentials": clean_creds,
                "credential_fingerprint_short": str(
                    raw.get("credential_fingerprint_short")
                    or dns_credential_fingerprint_short(provider, clean_creds)
                )[:8],
                "updated_at": raw.get("updated_at"),
            }

    def save_dns_credentials(self, provider: str, credentials: dict[str, str]) -> dict[str, Any]:
        """Atomically persist minimal Mode B DNS credentials (0600 + fsync + dir fsync); return sanitized summary ONLY."""
        prov = str(provider or "").strip().lower()
        if prov not in DNS_PROVIDER_REQUIRED_FIELDS:
            raise RemoteAccessError("DNS_CREDENTIALS_INVALID", f"不支持的 DNS 服务商: {prov}", status_code=422)
        required = DNS_PROVIDER_REQUIRED_FIELDS[prov]
        clean_creds: dict[str, str] = {}
        for field in required:
            val = credentials.get(field)
            if not isinstance(val, str) or not val or _has_control_or_ws(val):
                raise RemoteAccessError("DNS_CREDENTIALS_INVALID", f"凭据字段 {field} 无效或为空", status_code=422)
            clean_creds[field] = val
        extra_keys = set(credentials.keys()) - set(required)
        if extra_keys:
            raise RemoteAccessError("DNS_CREDENTIALS_INVALID", "包含与当前服务商不匹配的凭据字段", status_code=422)

        now_iso = datetime.now(timezone.utc).isoformat()
        fp_short = dns_credential_fingerprint_short(prov, clean_creds)
        doc = {
            "schema_version": 1,
            "provider": prov,
            "credentials": clean_creds,
            "credential_fingerprint_short": fp_short,
            "updated_at": now_iso,
        }
        with self.lock:
            self.ensure_layout()
            atomic_write_private_json(self.dns_credentials_path, doc, mode=0o600)
            return self.get_dns_credentials_summary()

    def delete_dns_credentials(self) -> dict[str, Any]:
        """Explicitly delete stored Mode B DNS credentials file and fsync parent directory."""
        with self.lock:
            existed = False
            path = self.dns_credentials_path
            if path.is_symlink():
                raise RemoteAccessError("DNS_CREDENTIALS_INVALID", "凭据文件不能是符号链接", status_code=400)
            if path.exists():
                path.unlink()
                _fsync_dir(path.parent)
                existed = True
            return {
                "ok": True,
                "cleared": existed,
                "dns_credentials_summary": self.get_dns_credentials_summary(),
            }

    def get_dns_credentials_summary(self) -> dict[str, Any]:
        """Strictly write-only sanitized DNS credential summary (never returns raw secrets)."""
        with self.lock:
            doc = self.get_dns_credentials_raw()
            if not doc:
                return {
                    "configured": False,
                    "provider": "",
                    "fields_present": [],
                    "fingerprint_short": None,
                    "updated_at": None,
                }
            return {
                "configured": True,
                "provider": doc["provider"],
                "fields_present": sorted(doc["credentials"].keys()),
                "fingerprint_short": doc["credential_fingerprint_short"],
                "updated_at": doc["updated_at"],
            }

    # ---------------- Mode B DDNS State (SECRETS_DIR/remote-access/ddns_state.json) ----------------

    def load_ddns_state(self) -> dict[str, Any]:
        with self.lock:
            base = default_ddns_state()
            try:
                raw = self._read_json_if_exists(self.ddns_state_path)
            except Exception:
                return base
            if not isinstance(raw, dict):
                return base
            base["updated_at"] = raw.get("updated_at")
            base["last_sync_at"] = raw.get("last_sync_at")
            base["fqdn"] = str(raw.get("fqdn") or "")
            base["provider"] = str(raw.get("provider") or "")
            raw_ip_source = str(raw.get("ip_source") or "public_probe").strip().lower()
            base["ip_source"] = raw_ip_source if raw_ip_source in {"public_probe", "unifi_wan"} else "public_probe"
            base["unifi_wan"] = str(raw.get("unifi_wan") or "").strip().lower()
            base["provider_next_retry_at"] = raw.get("provider_next_retry_at")
            try:
                base["provider_consecutive_rate_limits"] = max(
                    0, int(raw.get("provider_consecutive_rate_limits") or 0)
                )
            except (TypeError, ValueError):
                base["provider_consecutive_rate_limits"] = 0
            base["provider_last_rate_limit_code"] = str(raw.get("provider_last_rate_limit_code") or "")
            raw_fams = raw.get("families") if isinstance(raw.get("families"), dict) else {}
            for fam in ("ipv4", "ipv6"):
                f_default = _default_ddns_family_state(fam)
                f_raw = raw_fams.get(fam)
                if isinstance(f_raw, dict):
                    for k in f_default:
                        if k in f_raw:
                            f_default[k] = f_raw[k]
                f_default["family"] = fam
                f_default["source_reverify_required"] = bool(f_default.get("source_reverify_required", False))
                base["families"][fam] = f_default
            return base

    def save_ddns_state(self, state: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            self.ensure_layout()
            payload = dict(state)
            payload["schema_version"] = 1
            payload["updated_at"] = datetime.now(timezone.utc).isoformat()
            atomic_write_private_json(self.ddns_state_path, payload, mode=0o600)
            return payload

    def get_ddns_status_summary(self) -> dict[str, Any]:
        """Return strictly sanitized Mode B DDNS status summary."""
        with self.lock:
            state = self.load_ddns_state()
            known = self.collect_all_secrets()
            for fam in ("ipv4", "ipv6"):
                fstate = state["families"][fam]
                if fstate.get("last_error_message"):
                    fstate["last_error_message"] = sanitize_sensitive_text(fstate["last_error_message"], known)
            return state

    # ---------------- Device Tokens (SECRETS_DIR/remote-access/tokens.json) ----------------

    def _load_tokens_doc(self) -> dict[str, Any]:
        raw = self._read_json_if_exists(self.tokens_path)
        if not raw or not isinstance(raw.get("tokens"), list):
            return {"schema_version": 1, "tokens": []}
        return raw

    def issue_device_token(
        self,
        grant_id: str,
        target: Literal["clash", "surge"],
        *,
        expires_in_days: int = 90,
        generation_policy: str = "active",
        raw_token_override: str | None = None,
    ) -> dict[str, Any]:
        """Issue a high-entropy opaque device token bound to grant+device+target. Plaintext returned ONCE."""
        with self.lock:
            self.ensure_layout()
            draft = self.load_draft()
            active = self.load_active()
            grant = next((g for g in active.grants if g.id == grant_id), None)
            if grant is None:
                grant = next((g for g in draft.grants if g.id == grant_id), None)
            if grant is None:
                raise RemoteAccessError("RA_GRANT_NOT_FOUND", status_code=404)

            rev = self.load_revocations()
            if (
                not grant.enabled
                or grant.id in rev["grant_ids"]
                or grant.opaque_user_id in rev["opaque_user_ids"]
                or grant.credential_ref in rev["credential_refs"]
            ):
                raise RemoteAccessError("RA_GRANT_REVOKED_OR_INACTIVE", status_code=403)

            now = datetime.now(timezone.utc)
            grant_exp = parse_utc_iso(grant.expires_at)
            if grant_exp is not None and grant_exp <= now:
                raise RemoteAccessError("RA_GRANT_REVOKED_OR_INACTIVE", "设备授权已过期", status_code=403)

            if target not in grant.targets:
                raise RemoteAccessError(
                    "RA_DEVICE_TOKEN_SCOPE_MISMATCH",
                    f"授权 {grant_id} 未允许目标 {target}",
                    status_code=400,
                )

            raw_token = raw_token_override if raw_token_override else secrets.token_urlsafe(32)
            token_id = f"rat-{secrets.token_hex(8)}"
            expires_at_dt = now + timedelta(days=int(expires_in_days))
            if grant_exp is not None and grant_exp < expires_at_dt:
                expires_at_dt = grant_exp

            record = {
                "token_id": token_id,
                "token_hash": hash_device_token(raw_token),
                "grant_id": grant.id,
                "device_id": grant.device_id,
                "target": target,
                "generation_policy": generation_policy,
                "created_at": now.isoformat(),
                "expires_at": expires_at_dt.isoformat(),
                "revoked": False,
                "revoked_at": None,
            }
            doc = self._load_tokens_doc()
            doc["tokens"].append(record)
            atomic_write_private_json(self.tokens_path, doc, mode=0o600)

            return {
                "token_id": token_id,
                "token": raw_token,  # One-time plaintext display ONLY
                "grant_id": grant.id,
                "device_id": grant.device_id,
                "target": target,
                "generation_policy": generation_policy,
                "created_at": record["created_at"],
                "expires_at": record["expires_at"],
            }

    def verify_device_token(
        self,
        raw_token: str,
        *,
        device_id: str,
        target: str,
        active_generation: str = "",
    ) -> tuple[bool, str, dict[str, Any] | None]:
        """Constant-time verification of a device-specific token bound to device+target+grant+expiry."""
        if not raw_token:
            return False, "RA_TOKEN_MISSING", None

        supplied_hash = hash_device_token(raw_token)
        norm_device = validate_device_id(device_id)
        norm_target = target.strip().lower()

        with self.lock:
            doc = self._load_tokens_doc()
            matched: dict[str, Any] | None = None
            for entry in doc.get("tokens") or []:
                stored_hash = str(entry.get("token_hash") or "")
                if stored_hash and hmac.compare_digest(supplied_hash, stored_hash):
                    matched = entry
            if matched is None:
                return False, "RA_DEVICE_TOKEN_INVALID", None

            rev = self.load_revocations()
            token_id = str(matched.get("token_id") or "")
            if matched.get("revoked") or token_id in rev["token_ids"]:
                return False, "RA_DEVICE_TOKEN_REVOKED", None

            now = datetime.now(timezone.utc)
            exp = parse_utc_iso(matched.get("expires_at"))
            if exp is not None and exp <= now:
                return False, "RA_DEVICE_TOKEN_EXPIRED", None

            if str(matched.get("device_id") or "").lower() != norm_device:
                return False, "RA_DEVICE_TOKEN_SCOPE_MISMATCH", None
            if str(matched.get("target") or "").lower() != norm_target:
                return False, "RA_DEVICE_TOKEN_SCOPE_MISMATCH", None

            gen_policy = str(matched.get("generation_policy") or "active")
            if gen_policy != "active" and active_generation and gen_policy != active_generation:
                return False, "RA_DEVICE_TOKEN_SCOPE_MISMATCH", None

            # Verify bound grant is still active, enabled, unrevoked, and unexpired
            active_cfg = self.load_active()
            if not active_cfg.enabled:
                return False, "RA_GRANT_REVOKED_OR_INACTIVE", None
            grant_id = str(matched.get("grant_id") or "")
            grant = next((g for g in active_cfg.grants if g.id == grant_id), None)
            if grant is None or not grant.enabled:
                return False, "RA_GRANT_REVOKED_OR_INACTIVE", None
            if grant.device_id != norm_device or norm_target not in grant.targets:
                return False, "RA_DEVICE_TOKEN_SCOPE_MISMATCH", None
            if (
                grant.id in rev["grant_ids"]
                or grant.opaque_user_id in rev["opaque_user_ids"]
                or grant.credential_ref in rev["credential_refs"]
            ):
                return False, "RA_GRANT_REVOKED_OR_INACTIVE", None
            grant_exp = parse_utc_iso(grant.expires_at)
            if grant_exp is not None and grant_exp <= now:
                return False, "RA_GRANT_REVOKED_OR_INACTIVE", None

            safe_meta = {
                "token_id": token_id,
                "grant_id": grant.id,
                "device_id": grant.device_id,
                "target": norm_target,
                "opaque_user_id": grant.opaque_user_id,
                "credential_ref": grant.credential_ref,
                "expires_at": matched.get("expires_at"),
            }
            return True, "", safe_meta

    def revoke_token(self, token_id: str, *, reason: str = "manual_revoke") -> dict[str, Any]:
        with self.lock:
            self.ensure_layout()
            doc = self._load_tokens_doc()
            found: dict[str, Any] | None = None
            now_iso = datetime.now(timezone.utc).isoformat()
            for entry in doc.get("tokens") or []:
                if str(entry.get("token_id") or "") == token_id:
                    entry["revoked"] = True
                    entry["revoked_at"] = entry.get("revoked_at") or now_iso
                    found = entry
                    break
            if found is None:
                raise RemoteAccessError("RA_TOKEN_NOT_FOUND", status_code=404)
            atomic_write_private_json(self.tokens_path, doc, mode=0o600)

            rev = self.load_revocations()
            rev["token_ids"][token_id] = {"revoked_at": now_iso, "reason": reason}
            rev["revocation_version"] = int(rev.get("revocation_version") or 0) + 1
            atomic_write_private_json(self.revocations_path, rev, mode=0o600)
            return {
                "ok": True,
                "token_id": token_id,
                "grant_id": found.get("grant_id"),
                "device_id": found.get("device_id"),
                "target": found.get("target"),
                "revoked": True,
                "revoked_at": found.get("revoked_at"),
            }

    def list_tokens_sanitized(self) -> list[dict[str, Any]]:
        with self.lock:
            doc = self._load_tokens_doc()
            rev = self.load_revocations()
            out: list[dict[str, Any]] = []
            for entry in doc.get("tokens") or []:
                tid = str(entry.get("token_id") or "")
                is_revoked = bool(entry.get("revoked")) or tid in rev["token_ids"]
                out.append(
                    {
                        "token_id": tid,
                        "grant_id": entry.get("grant_id"),
                        "device_id": entry.get("device_id"),
                        "target": entry.get("target"),
                        "generation_policy": entry.get("generation_policy", "active"),
                        "created_at": entry.get("created_at"),
                        "expires_at": entry.get("expires_at"),
                        "revoked": is_revoked,
                        "revoked_at": entry.get("revoked_at") or (rev["token_ids"].get(tid) or {}).get("revoked_at"),
                    }
                )
            return out

    def count_active_tokens_for_device(self, device_id: str, target: str) -> int:
        norm_dev = validate_device_id(device_id)
        norm_tgt = target.strip().lower()
        now = datetime.now(timezone.utc)
        count = 0
        for tok in self.list_tokens_sanitized():
            if tok["revoked"]:
                continue
            if str(tok.get("device_id") or "").lower() != norm_dev:
                continue
            if str(tok.get("target") or "").lower() != norm_tgt:
                continue
            exp = parse_utc_iso(tok.get("expires_at"))
            if exp is not None and exp <= now:
                continue
            count += 1
        return count

    # ---------------- Irreversible Revocations (SECRETS_DIR/remote-access/revocations.json) ----------------

    def load_revocations(self) -> dict[str, Any]:
        with self.lock:
            raw = self._read_json_if_exists(self.revocations_path)
            base = self._empty_revocations()
            if isinstance(raw, dict):
                try:
                    base["revocation_version"] = max(0, int(raw.get("revocation_version") or 0))
                except (TypeError, ValueError):
                    base["revocation_version"] = 0
                for key in ("opaque_user_ids", "credential_refs", "token_ids", "grant_ids"):
                    val = raw.get(key)
                    if isinstance(val, dict):
                        base[key] = dict(val)
            return base

    def revocation_version(self) -> int:
        return int(self.load_revocations().get("revocation_version") or 0)

    def revoked_user_ids(self) -> list[str]:
        rev = self.load_revocations()
        return sorted(rev["opaque_user_ids"].keys())

    def revoke_grant(self, grant_id: str, *, reason: str = "manual_revoke") -> dict[str, Any]:
        """Durably revoke grant, its opaque_user_id, credential_ref, and all bound tokens."""
        with self.lock:
            self.ensure_layout()
            draft = self.load_draft()
            active_rec = self.load_active_record()
            active_cfg = RemoteAccessConfigV1.model_validate(active_rec["config"])

            draft_grant = next((g for g in draft.grants if g.id == grant_id), None)
            active_grant = next((g for g in active_cfg.grants if g.id == grant_id), None)
            target_grant = active_grant or draft_grant
            if target_grant is None:
                raise RemoteAccessError("RA_GRANT_NOT_FOUND", status_code=404)

            now_iso = datetime.now(timezone.utc).isoformat()
            rev = self.load_revocations()
            rev["grant_ids"][grant_id] = {"revoked_at": now_iso, "reason": reason}
            if target_grant.opaque_user_id:
                rev["opaque_user_ids"][target_grant.opaque_user_id] = {"revoked_at": now_iso, "reason": reason}
            if target_grant.credential_ref:
                rev["credential_refs"][target_grant.credential_ref] = {"revoked_at": now_iso, "reason": reason}

            # Revoke all tokens bound to this grant
            tokens_doc = self._load_tokens_doc()
            revoked_token_ids: list[str] = []
            for entry in tokens_doc.get("tokens") or []:
                if str(entry.get("grant_id") or "") == grant_id:
                    tid = str(entry.get("token_id") or "")
                    entry["revoked"] = True
                    entry["revoked_at"] = entry.get("revoked_at") or now_iso
                    if tid:
                        rev["token_ids"][tid] = {"revoked_at": now_iso, "reason": reason}
                        revoked_token_ids.append(tid)
            rev["revocation_version"] = int(rev.get("revocation_version") or 0) + 1
            atomic_write_private_json(self.tokens_path, tokens_doc, mode=0o600)
            atomic_write_private_json(self.revocations_path, rev, mode=0o600)

            # Disable grant in draft and active so it cannot be served immediately
            if draft_grant is not None:
                draft_grant.enabled = False
                next_draft = RemoteAccessConfigV1(
                    schema_version=1,
                    revision=draft.revision + 1,
                    enabled=draft.enabled,
                    mode=draft.mode,
                    fqdn=draft.fqdn,
                    families=list(draft.families),
                    ddns_enabled=draft.ddns_enabled,
                    ddns_ttl=draft.ddns_ttl,
                    ddns_ip_source=draft.ddns_ip_source,
                    ddns_unifi_wan=draft.ddns_unifi_wan,
                    cert_source=draft.cert_source,
                    endpoints=list(draft.endpoints),
                    grants=list(draft.grants),
                    legacy_takeover=draft.legacy_takeover,
                )
                atomic_write_private_json(self.draft_path, next_draft.model_dump(mode="json"), mode=0o600)

            if active_grant is not None:
                active_grant.enabled = False
                active_rec["config"] = active_cfg.model_dump(mode="json")
                atomic_write_private_json(self.active_path, active_rec, mode=0o600)

            return {
                "ok": True,
                "grant_id": grant_id,
                "opaque_user_id": target_grant.opaque_user_id,
                "revoked_token_count": len(revoked_token_ids),
                "revoked_at": now_iso,
            }

    def check_config_for_revoked_users(self, config: RemoteAccessConfigV1) -> list[str]:
        rev = self.load_revocations()
        hits: list[str] = []
        for grant in config.grants:
            if not grant.enabled:
                continue
            if (
                grant.id in rev["grant_ids"]
                or grant.opaque_user_id in rev["opaque_user_ids"]
                or grant.credential_ref in rev["credential_refs"]
            ):
                hits.append(grant.opaque_user_id or grant.id)
        return hits

    def check_singbox_json_for_revoked_users(self, raw_json: str) -> list[str]:
        rev = self.load_revocations()
        revoked_users = set(rev["opaque_user_ids"].keys())
        if not revoked_users:
            return []
        try:
            doc = json.loads(raw_json)
        except Exception:
            return []
        if not isinstance(doc, dict):
            return []
        hits: list[str] = []
        for ib in doc.get("inbounds") or []:
            if not isinstance(ib, dict) or not is_reserved_inbound_tag(ib.get("tag")):
                continue
            for user in ib.get("users") or []:
                if not isinstance(user, dict):
                    continue
                uname = str(user.get("name") or "").strip()
                if uname and uname in revoked_users and uname not in hits:
                    hits.append(uname)
        return hits

    # ---------------- Immutable Generations (SECRETS_DIR/remote-access/generations/<gen>/) ----------------

    @staticmethod
    def new_generation_id() -> str:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        return f"gen-{ts}-{secrets.token_hex(4)}"

    def _validate_generation_id(self, generation: str) -> Path:
        if not isinstance(generation, str) or not _GEN_ID_RE.fullmatch(generation):
            raise ValueError("generation 标识格式无效")
        gen_dir = self.generations_dir / generation
        if gen_dir.is_symlink() or self.generations_dir.is_symlink():
            raise ValueError("generation 目录不能是符号链接")
        return gen_dir

    def stage_generation(
        self,
        generation: str,
        rendered: dict[str, str],
        *,
        config: RemoteAccessConfigV1,
        commit_sha: str = "",
    ) -> dict[str, Any]:
        """Atomically stage an immutable private generation directory (0700/0600 + fsync)."""
        with self.lock:
            self.ensure_layout()
            target_dir = self._validate_generation_id(generation)
            if target_dir.exists():
                raise ValueError(f"generation 已存在，禁止覆盖不可变代目录: {generation}")

            stage_dir = self.generations_dir / f".tmp-{generation}-{uuid.uuid4().hex[:6]}"
            devices_dir = stage_dir / "devices"
            ensure_private_dir(stage_dir, 0o700)
            ensure_private_dir(devices_dir, 0o700)

            digests: dict[str, str] = {}
            sizes: dict[str, int] = {}
            device_sizes: dict[str, int] = {}
            filenames = {"singbox": "singbox.json", "clash": "clash.yaml", "surge": "surge.conf"}

            try:
                for key, content in rendered.items():
                    encoded = content.encode("utf-8")
                    digests[key] = hashlib.sha256(encoded).hexdigest()
                    if key in filenames:
                        atomic_write_private_bytes(stage_dir / filenames[key], encoded, mode=0o600)
                        sizes[key] = len(encoded)
                    elif key.startswith("device:"):
                        _, dev_id, tgt = key.split(":", 2)
                        dev_id = validate_device_id(dev_id)
                        if tgt not in {"clash", "surge"}:
                            raise ValueError("设备订阅目标无效")
                        ext = "yaml" if tgt == "clash" else "conf"
                        atomic_write_private_bytes(devices_dir / f"{dev_id}.{ext}", encoded, mode=0o600)
                        device_sizes[f"{dev_id}:{tgt}"] = len(encoded)

                enabled_grants = [g for g in config.grants if g.enabled] if config.enabled else []
                device_grants: dict[str, list[dict[str, str]]] = {}
                for grant in enabled_grants:
                    for tgt in grant.targets:
                        dkey = f"{grant.device_id}:{tgt}"
                        device_grants.setdefault(dkey, []).append(
                            {
                                "grant_id": grant.id,
                                "opaque_user_id": grant.opaque_user_id,
                                "credential_ref": grant.credential_ref,
                            }
                        )

                index_doc = {
                    "schema_version": 1,
                    "generation": generation,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    "commit_sha": commit_sha,
                    "remote_access_enabled": bool(config.enabled),
                    "remote_access_revision": config.revision,
                    "singbox_sha256": digests.get("singbox", ""),
                    "digests": digests,
                    "sizes": sizes,
                    "device_sizes": device_sizes,
                    "managed_users": sorted({g.opaque_user_id for g in enabled_grants if g.opaque_user_id}),
                    "managed_credential_refs": sorted({g.credential_ref for g in enabled_grants if g.credential_ref}),
                    "managed_grant_ids": sorted({g.id for g in enabled_grants if g.id}),
                    "device_grants": device_grants,
                }
                atomic_write_private_json(stage_dir / "index.json", index_doc, mode=0o600)
                os.replace(stage_dir, target_dir)
                _fsync_dir(self.generations_dir)
                return index_doc
            except Exception:
                shutil.rmtree(stage_dir, ignore_errors=True)
                raise

    def load_generation_index(self, generation: str) -> dict[str, Any] | None:
        with self.lock:
            try:
                gen_dir = self._validate_generation_id(generation)
            except ValueError:
                return None
            return self._read_json_if_exists(gen_dir / "index.json")

    def check_generation_revocations(
        self,
        generation: str,
        target: str = "",
        device: str = "",
    ) -> list[str]:
        """Return revoked identifiers present in the given generation (for gateway or specific device artifact)."""
        index = self.load_generation_index(generation)
        if not index:
            return []
        rev = self.load_revocations()
        hits: list[str] = []

        if device:
            dev_id = validate_device_id(device)
            tgt = target.strip().lower()
            entries = (index.get("device_grants") or {}).get(f"{dev_id}:{tgt}") or []
            for item in entries:
                if not isinstance(item, dict):
                    continue
                gid = str(item.get("grant_id") or "")
                uid = str(item.get("opaque_user_id") or "")
                cref = str(item.get("credential_ref") or "")
                if gid in rev["grant_ids"] or uid in rev["opaque_user_ids"] or cref in rev["credential_refs"]:
                    hits.append(uid or gid)
            return hits

        if target in {"", "singbox"}:
            for uid in index.get("managed_users") or []:
                if uid in rev["opaque_user_ids"]:
                    hits.append(uid)
            for cref in index.get("managed_credential_refs") or []:
                if cref in rev["credential_refs"]:
                    hits.append(cref)
            for gid in index.get("managed_grant_ids") or []:
                if gid in rev["grant_ids"]:
                    hits.append(gid)
        return sorted(set(hits))

    def read_generation_artifact(
        self,
        generation: str,
        target: str,
        device: str = "",
        *,
        verify_digest: bool = True,
        check_revocations: bool = True,
    ) -> str | None:
        with self.lock:
            try:
                gen_dir = self._validate_generation_id(generation)
            except ValueError:
                return None
            if not gen_dir.is_dir():
                return None
            index = self.load_generation_index(generation)
            if not index:
                return None

            tgt = target.strip().lower()
            dev_id = validate_device_id(device) if device else ""
            if check_revocations and self.check_generation_revocations(generation, tgt, dev_id):
                return None

            if dev_id and tgt in {"clash", "surge"}:
                ext = "yaml" if tgt == "clash" else "conf"
                file_path = gen_dir / "devices" / f"{dev_id}.{ext}"
                key = f"device:{dev_id}:{tgt}"
            else:
                file_map = {
                    "singbox": gen_dir / "singbox.json",
                    "clash": gen_dir / "clash.yaml",
                    "surge": gen_dir / "surge.conf",
                }
                file_path = file_map.get(tgt)
                key = tgt

            if file_path is None or file_path.is_symlink() or file_path.parent.is_symlink() or not file_path.is_file():
                return None
            if not file_path.resolve().is_relative_to(gen_dir.resolve()):
                return None

            content = file_path.read_bytes().decode("utf-8")
            if verify_digest:
                expected = (index.get("digests") or {}).get(key)
                if not isinstance(expected, str) or len(expected) != 64:
                    return None
                if hashlib.sha256(content.encode("utf-8")).hexdigest() != expected:
                    return None
            if check_revocations and tgt == "singbox":
                if self.check_singbox_json_for_revoked_users(content):
                    return None
            return content

    def prune_generations(
        self,
        keep: int = DEFAULT_GENERATION_RETENTION,
        *,
        protect: Iterable[str] = (),
    ) -> list[str]:
        with self.lock:
            if not self.generations_dir.is_dir():
                return []
            protected = {g for g in protect if g}
            active_gen = str(self.load_active_record().get("active_generation") or "")
            if active_gen:
                protected.add(active_gen)
            intent = self.load_intent() or {}
            if intent.get("status") in {"pending", "gateway_applied", "uncertain"} and intent.get("generation"):
                protected.add(str(intent["generation"]))

            gens = sorted(
                (p.name for p in self.generations_dir.iterdir() if p.is_dir() and _GEN_ID_RE.fullmatch(p.name)),
            )
            if len(gens) <= keep:
                return []
            removed: list[str] = []
            for gen_name in gens[:-keep]:
                if gen_name in protected:
                    continue
                shutil.rmtree(self.generations_dir / gen_name, ignore_errors=True)
                removed.append(gen_name)
            return removed

    # ---------------- Publish Intent (SECRETS_DIR/remote-access/intent.json) ----------------

    def load_intent(self) -> dict[str, Any] | None:
        with self.lock:
            return self._read_json_if_exists(self.intent_path)

    def save_intent(self, intent: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            self.ensure_layout()
            payload = dict(intent)
            payload["updated_at"] = datetime.now(timezone.utc).isoformat()
            atomic_write_private_json(self.intent_path, payload, mode=0o600)
            return payload

    def is_subscription_locked_by_intent(self) -> bool:
        intent = self.load_intent()
        if not isinstance(intent, dict):
            return False
        return intent.get("status") in {"pending", "gateway_applied", "uncertain"}

    # ---------------- Capabilities & Sanitized State ----------------

    def evaluate_capabilities(
        self,
        *,
        settings: Any,
        runtime_settings: Any = None,
        gateway_driver: Any = None,
        probe_gateway: bool = False,
    ) -> dict[str, Any]:
        admin_auth_configured = bool(str(getattr(settings, "admin_auth_token", "") or "").strip())
        deployment_mode = (
            runtime_settings.deployment_mode()
            if runtime_settings is not None
            else (getattr(gateway_driver, "deployment_mode", "pbr_router") if gateway_driver is not None else "pbr_router")
        )
        driver_name = (
            runtime_settings.effective_gateway_driver()
            if runtime_settings is not None
            else (getattr(gateway_driver, "driver_name", "legacy_ssh") if gateway_driver is not None else "legacy_ssh")
        )
        ctl_socket = (
            runtime_settings.gateway_ctl_socket()
            if runtime_settings is not None
            else str(getattr(gateway_driver, "control_socket", "") or "")
        )
        ctl_url = (
            runtime_settings.gateway_ctl_url()
            if runtime_settings is not None
            else str(getattr(gateway_driver, "control_url", "") or "")
        )
        transport_is_uds = bool(driver_name == "native_agent" and ctl_socket and ctl_socket.startswith("/"))
        deployment_supported = deployment_mode != "client_only"

        blocking_reasons: list[dict[str, str]] = []
        if not admin_auth_configured:
            blocking_reasons.append(
                {"code": "RA_ADMIN_AUTH_REQUIRED", "message": ERROR_CODE_MESSAGES["RA_ADMIN_AUTH_REQUIRED"]}
            )
        if not deployment_supported:
            blocking_reasons.append(
                {"code": "RA_CLIENT_ONLY_UNSUPPORTED", "message": ERROR_CODE_MESSAGES["RA_CLIENT_ONLY_UNSUPPORTED"]}
            )
        if driver_name != "native_agent":
            blocking_reasons.append(
                {"code": "RA_NATIVE_DRIVER_REQUIRED", "message": ERROR_CODE_MESSAGES["RA_NATIVE_DRIVER_REQUIRED"]}
            )
        elif not transport_is_uds:
            blocking_reasons.append(
                {"code": "RA_UDS_TRANSPORT_REQUIRED", "message": ERROR_CODE_MESSAGES["RA_UDS_TRANSPORT_REQUIRED"]}
            )

        gateway_status_info: dict[str, Any] | None = None
        if probe_gateway and gateway_driver is not None and transport_is_uds and deployment_supported:
            if hasattr(gateway_driver, "get_remote_access_status"):
                try:
                    gateway_status_info = gateway_driver.get_remote_access_status()
                except Exception:
                    gateway_status_info = {"ok": False, "error_code": "GW_UNREACHABLE"}

        unifi_configured = False
        try:
            from .device_registry import parse_unifi_env_full

            unifi_env_path: Path | None = None
            if settings is not None:
                eff_fn = getattr(settings, "effective_unifi_env_path", None)
                if callable(eff_fn):
                    unifi_env_path = Path(eff_fn())
                elif getattr(settings, "unifi_env_path", None) is not None:
                    unifi_env_path = Path(settings.unifi_env_path)
                elif getattr(settings, "secrets_dir", None) is not None:
                    unifi_env_path = Path(settings.secrets_dir) / "unifi.env"
            if unifi_env_path is None:
                unifi_env_path = self.secrets_dir / "unifi.env"
            unifi_cfg = parse_unifi_env_full(unifi_env_path)
            unifi_configured = bool(unifi_cfg.get("host") and unifi_cfg.get("api_key"))
        except Exception:
            unifi_configured = False

        return {
            "ready_to_enable": len(blocking_reasons) == 0,
            "admin_auth_configured": admin_auth_configured,
            "driver_is_native_agent": driver_name == "native_agent",
            "gateway_driver": driver_name,
            "deployment_mode": deployment_mode,
            "deployment_mode_supported": deployment_supported,
            "transport_is_uds": transport_is_uds,
            "unifi_configured": unifi_configured,
            "panel_platform": sys.platform,
            "is_linux": sys.platform.startswith("linux"),
            "blocking_reasons": blocking_reasons,
            "gateway_status": gateway_status_info,
        }

    def _sanitize_config_view(self, config: RemoteAccessConfigV1) -> dict[str, Any]:
        rev = self.load_revocations()
        tokens = self.list_tokens_sanitized()
        active_tokens_by_grant: dict[str, int] = {}
        now = datetime.now(timezone.utc)
        for tok in tokens:
            if tok["revoked"]:
                continue
            exp = parse_utc_iso(tok.get("expires_at"))
            if exp is not None and exp <= now:
                continue
            gid = str(tok.get("grant_id") or "")
            active_tokens_by_grant[gid] = active_tokens_by_grant.get(gid, 0) + 1

        sanitized_grants: list[dict[str, Any]] = []
        for grant in config.grants:
            cred_meta = self.get_credential_meta(grant.credential_ref)
            is_revoked = (
                grant.id in rev["grant_ids"]
                or grant.opaque_user_id in rev["opaque_user_ids"]
                or grant.credential_ref in rev["credential_refs"]
            )
            sanitized_grants.append(
                {
                    "id": grant.id,
                    "device_id": grant.device_id,
                    "targets": list(grant.targets),
                    "endpoint_id": grant.endpoint_id,
                    "opaque_user_id": grant.opaque_user_id,
                    "enabled": bool(grant.enabled and not is_revoked),
                    "revoked": is_revoked,
                    "expires_at": grant.expires_at,
                    "has_credential": cred_meta["has_credential"],
                    "credential_fingerprint_short": cred_meta["credential_fingerprint_short"],
                    "active_token_count": active_tokens_by_grant.get(grant.id, 0),
                }
            )

        return {
            "schema_version": config.schema_version,
            "revision": config.revision,
            "enabled": config.enabled,
            "mode": config.mode,
            "fqdn": config.fqdn,
            "families": list(config.families),
            "ddns_enabled": config.ddns_enabled,
            "ddns_ttl": config.ddns_ttl,
            "ddns_ip_source": config.ddns_ip_source,
            "ddns_unifi_wan": config.ddns_unifi_wan,
            "cert_source": config.cert_source.model_dump(mode="json"),
            "endpoints": [ep.model_dump(mode="json") for ep in config.endpoints],
            "grants": sanitized_grants,
            "legacy_takeover": config.legacy_takeover.model_dump(mode="json"),
            "needs_cert_source": has_missing_external_cert_source(config),
        }

    def save_cached_health(self, summary: dict[str, Any]) -> None:
        """Persist sanitized non-secret check/probe health summary for zero-network diagnostics attachment."""
        with self.lock:
            self.ensure_layout()
            payload = dict(summary)
            payload["cached_at"] = datetime.now(timezone.utc).isoformat()
            atomic_write_private_json(self.last_health_path, payload, mode=0o600)

    def load_cached_health(self) -> dict[str, Any] | None:
        with self.lock:
            return self._read_json_if_exists(self.last_health_path)

    def build_cached_diagnostics_summary(self) -> dict[str, Any]:
        """Strictly read-only, zero-network summary of remote access health for /api/diagnostics/run."""
        with self.lock:
            active_rec = self.load_active_record()
            active_cfg = RemoteAccessConfigV1.model_validate(active_rec["config"])
            intent = self.load_intent() or {"status": "clean"}
            cached = self.load_cached_health()
            enabled = bool(active_cfg.enabled)
            emergency = bool(active_rec.get("emergency_disabled", False))
            intent_status = str(intent.get("status") or "clean")

            if emergency:
                status = "warn"
                summary = "远程接入处于紧急停用隔离态，请恢复管理员认证后重新发布"
            elif intent_status in {"pending", "gateway_applied", "uncertain"}:
                status = "warn"
                summary = "远程接入存在待对账发布意图，受影响设备订阅已锁定"
            elif not enabled:
                status = "disabled"
                summary = "远程接入当前未启用（默认关闭）"
            else:
                cached_ok = cached.get("ok") if isinstance(cached, dict) else None
                if cached_ok is True:
                    status = "ok"
                    summary = f"远程接入已生效（{len(active_cfg.endpoints)} 个端点，最近缓存自检通过；公网可达性需外网设备独立验证）"
                elif cached_ok is False:
                    status = "warn"
                    summary = f"远程接入已启用，但最近缓存检查存在异常（{cached.get('error_code') or '待核实'}）"
                else:
                    status = "ok"
                    summary = f"远程接入已生效（{len(active_cfg.endpoints)} 个端点，尚无缓存自检记录；未自动发起公网连接）"

            return {
                "enabled": enabled,
                "status": status,
                "summary": summary,
                "mode": active_cfg.mode,
                "fqdn": active_cfg.fqdn if enabled else "",
                "active_generation": active_rec.get("active_generation") or "",
                "endpoint_count": len(active_cfg.endpoints),
                "active_grant_count": sum(1 for g in active_cfg.grants if g.enabled),
                "emergency_disabled": emergency,
                "intent_status": intent_status,
                "cached_probe": cached,
                "public_network_triggered": False,
            }

    def get_acme_status_summary(
        self,
        *,
        gateway_status: dict[str, Any] | None = None,
        target_fqdn: str = "",
    ) -> dict[str, Any]:
        """Return strictly sanitized ACME staging/production status (NEVER reads or returns private keys)."""
        with self.lock:
            known = self.collect_all_secrets()
            now = datetime.now(timezone.utc)
            gw_cert = (
                gateway_status.get("cert_status")
                if isinstance(gateway_status, dict) and isinstance(gateway_status.get("cert_status"), dict)
                else {}
            )
            gw_live_sha = (
                str(gw_cert.get("leaf_sha256") or "")
                if str(gw_cert.get("mode") or "").lower() == "managed"
                else ""
            )

            norm_target = str(target_fqdn or "").strip().lower().rstrip(".")

            def _select_current_entry(raw_current: Any) -> tuple[dict[str, Any], int]:
                if not isinstance(raw_current, dict):
                    return {}, 0
                raw_map = raw_current.get("by_fqdn")
                by_fqdn: dict[str, dict[str, Any]] = {}
                if isinstance(raw_map, dict):
                    for k, v in raw_map.items():
                        if isinstance(v, dict) and v.get("generation"):
                            kf = str(v.get("fqdn") or k or "").strip().lower().rstrip(".")
                            if kf:
                                by_fqdn[kf] = v
                if not by_fqdn and raw_current.get("generation"):
                    tf = str(raw_current.get("fqdn") or "").strip().lower().rstrip(".")
                    if tf:
                        by_fqdn[tf] = raw_current
                if norm_target and norm_target in by_fqdn:
                    return by_fqdn[norm_target], len(by_fqdn)
                latest_fqdn = str(raw_current.get("latest_fqdn") or raw_current.get("fqdn") or "").strip().lower().rstrip(".")
                if latest_fqdn and latest_fqdn in by_fqdn:
                    return by_fqdn[latest_fqdn], len(by_fqdn)
                if by_fqdn:
                    return next(iter(by_fqdn.values())), len(by_fqdn)
                return {}, 0

            def _env_summary(env_name: str) -> dict[str, Any]:
                env_dir = self.acme_dir / env_name
                state = self._read_json_if_exists(env_dir / "state.json") if env_dir.is_dir() else None
                account = self._read_json_if_exists(env_dir / "account.json") if env_dir.is_dir() else None
                raw_current = self._read_json_if_exists(env_dir / "current.json") if env_dir.is_dir() else None
                state = state if isinstance(state, dict) else {}
                account = account if isinstance(account, dict) else {}
                current, by_fqdn_count = _select_current_entry(raw_current)

                not_before = current.get("not_before")
                not_after = current.get("not_after")
                days_remaining: int | None = None
                total_lifetime_days: float | None = current.get("total_lifetime_days")
                cert_valid = False
                nb_dt = parse_utc_iso(not_before)
                na_dt = parse_utc_iso(not_after)
                if nb_dt is not None and na_dt is not None:
                    rem_sec = (na_dt - now).total_seconds()
                    days_remaining = int(rem_sec // 86400) if rem_sec >= 0 else int(-((-rem_sec) // 86400))
                    if total_lifetime_days is None:
                        total_lifetime_days = round(max(0.0, (na_dt - nb_dt).total_seconds() / 86400.0), 2)
                    cert_valid = nb_dt <= now < na_dt
                elif isinstance(current.get("days_remaining"), int):
                    days_remaining = current["days_remaining"]

                stored_gw_sha = str(state.get("gateway_installed_sha256") or "")
                effective_gw_sha = (gw_live_sha or stored_gw_sha) if env_name == "production" else ""
                err_msg = str(state.get("last_error_message") or "")
                if err_msg:
                    err_msg = sanitize_sensitive_text(err_msg, known)

                selected_fqdn = str(current.get("fqdn") or state.get("fqdn") or "").strip().lower().rstrip(".")
                pending_gen = ""
                if env_name == "production":
                    p_map = state.get("pending_delivery_by_fqdn")
                    p_key = norm_target or selected_fqdn
                    if isinstance(p_map, dict) and p_key and isinstance(p_map.get(p_key), dict):
                        pending_gen = str(p_map[p_key].get("generation") or "")
                    if not pending_gen:
                        top_pgen = str(state.get("pending_delivery_generation") or "")
                        top_pfqdn = str(state.get("pending_delivery_fqdn") or "").strip().lower().rstrip(".")
                        if top_pgen and (not top_pfqdn or not p_key or top_pfqdn == p_key):
                            pending_gen = top_pgen

                status_val = str(state.get("status") or "")
                if not status_val:
                    if current.get("generation"):
                        status_val = "valid" if cert_valid else "expired"
                    else:
                        status_val = "unconfigured"

                return {
                    "environment": env_name,
                    "status": status_val,
                    "fqdn": selected_fqdn,
                    "has_account": bool(account.get("account_url")),
                    "account_registered_at": account.get("created_at"),
                    "active_generation": str(current.get("generation") or state.get("active_generation") or ""),
                    "by_fqdn_count": by_fqdn_count,
                    "leaf_sha256": str(current.get("leaf_sha256") or ""),
                    "not_before": not_before,
                    "not_after": not_after,
                    "total_lifetime_days": total_lifetime_days,
                    "days_remaining": days_remaining,
                    "cert_valid": cert_valid,
                    "gateway_installed_sha256": effective_gw_sha,
                    "gateway_installed_generation": str(state.get("gateway_installed_generation") or "") if env_name == "production" else "",
                    "pending_delivery_generation": pending_gen,
                    "delivery_next_retry_at": state.get("delivery_next_retry_at") if env_name == "production" else None,
                    "next_allowed_at": state.get("next_allowed_at"),
                    "consecutive_failures": int(state.get("consecutive_failures") or 0),
                    "circuit_open": bool(state.get("circuit_open", False)),
                    "circuit_reason": str(state.get("circuit_reason") or ""),
                    "last_error_code": str(state.get("last_error_code") or ""),
                    "last_error_message": err_msg,
                    "last_attempt_at": state.get("last_attempt_at"),
                    "last_success_at": state.get("last_success_at"),
                }

            pending_doc = (
                self._read_json_if_exists(self.acme_dir / "pending_txt_cleanups.json")
                if self.acme_dir.is_dir()
                else None
            )
            raw_entries = (
                pending_doc.get("entries")
                if isinstance(pending_doc, dict) and isinstance(pending_doc.get("entries"), list)
                else []
            )
            pending_summary: list[dict[str, Any]] = []
            for item in raw_entries:
                if not isinstance(item, dict):
                    continue
                pending_summary.append(
                    {
                        "id": str(item.get("id") or ""),
                        "provider": str(item.get("provider") or ""),
                        "zone_name": str(item.get("zone_name") or ""),
                        "challenge_fqdn": str(item.get("challenge_fqdn") or ""),
                        "environment": str(item.get("environment") or ""),
                        "created_at": item.get("created_at"),
                    }
                )

            staging_summary = _env_summary("staging")
            production_summary = _env_summary("production")
            norm_target = str(target_fqdn or "").strip().lower().rstrip(".")
            prod_ready = bool(
                production_summary["cert_valid"]
                and production_summary["active_generation"]
                and (not norm_target or production_summary["fqdn"].lower() == norm_target)
            )
            return {
                "staging": staging_summary,
                "production": production_summary,
                "pending_txt_cleanup_count": len(pending_summary),
                "pending_txt_cleanups": pending_summary,
                "production_ready_for_fqdn": prod_ready,
            }

    def build_sanitized_state(
        self,
        *,
        settings: Any,
        runtime_settings: Any = None,
        gateway_driver: Any = None,
        probe_gateway: bool = False,
    ) -> dict[str, Any]:
        # Run gateway UDS status probing OUTSIDE self.lock so a slow/6s gateway probe
        # NEVER holds ra_store.lock and stalls concurrent readers or event-loop tasks.
        caps = self.evaluate_capabilities(
            settings=settings,
            runtime_settings=runtime_settings,
            gateway_driver=gateway_driver,
            probe_gateway=probe_gateway,
        )
        with self.lock:
            draft = self.load_draft()
            active_rec = self.load_active_record()
            active_cfg = RemoteAccessConfigV1.model_validate(active_rec["config"])
            rev = self.load_revocations()
            intent = self.load_intent() or {"status": "clean"}
            locked = self.is_admin_auth_locked(settings)
            needs_cert_source = has_missing_external_cert_source(draft)
            warnings: list[dict[str, str]] = []
            if needs_cert_source:
                warnings.append(
                    {
                        "code": "RA_CERT_MISSING",
                        "message": "当前模式 A 远程接入草稿缺少外部证书链/私钥路径，请补填 cert_source 或停用后再发布",
                    }
                )
            return {
                "draft": self._sanitize_config_view(draft),
                "active": self._sanitize_config_view(active_cfg),
                "needs_cert_source": needs_cert_source,
                "warnings": warnings,
                "active_generation": active_rec.get("active_generation") or "",
                "activated_at": active_rec.get("activated_at"),
                "migrated": bool(active_rec.get("migrated", False)),
                "emergency_disabled": bool(active_rec.get("emergency_disabled", False)),
                "capabilities": caps,
                "tokens": self.list_tokens_sanitized(),
                "revocations_summary": {
                    "opaque_user_ids": len(rev["opaque_user_ids"]),
                    "credential_refs": len(rev["credential_refs"]),
                    "token_ids": len(rev["token_ids"]),
                    "grant_ids": len(rev["grant_ids"]),
                },
                "intent": {
                    "status": intent.get("status", "clean"),
                    "generation": intent.get("generation", ""),
                    "updated_at": intent.get("updated_at"),
                },
                "dns_credentials_summary": self.get_dns_credentials_summary(),
                "ddns_status": self.get_ddns_status_summary(),
                "acme_status": self.get_acme_status_summary(
                    gateway_status=caps.get("gateway_status"),
                    target_fqdn=active_cfg.fqdn if (active_cfg.enabled and active_cfg.mode == "managed") else draft.fqdn,
                ),
                "locked": locked,
                "lock_code": "RA_ADMIN_AUTH_MISSING" if locked else None,
            }


def gateway_status_is_ready(gw_status: Any) -> bool:
    """Verify gateway status explicitly proves the sing-box process is running, ready, and not mid-apply."""
    if not isinstance(gw_status, dict) or not gw_status.get("ok"):
        return False
    if gw_status.get("apply_in_progress"):
        return False
    if gw_status.get("ready") is not True:
        return False
    if "singbox_running" in gw_status and gw_status.get("singbox_running") is not True:
        return False
    return True


def strip_managed_inbounds_from_singbox_json(raw_json: str) -> str:
    """Remove all reserved ra-* inbounds, ra-lan/ra-exit outbounds, and referencing route rules."""
    doc = json.loads(raw_json)
    if not isinstance(doc, dict):
        return raw_json
    if isinstance(doc.get("inbounds"), list):
        doc["inbounds"] = [
            ib for ib in doc["inbounds"]
            if not (isinstance(ib, dict) and is_reserved_inbound_tag(ib.get("tag")))
        ]
    if isinstance(doc.get("outbounds"), list):
        doc["outbounds"] = [
            ob for ob in doc["outbounds"]
            if not (isinstance(ob, dict) and is_reserved_outbound_tag(ob.get("tag")))
        ]
    route_obj = doc.get("route")
    if isinstance(route_obj, dict) and isinstance(route_obj.get("rules"), list):
        kept_rules = []
        for rule in route_obj["rules"]:
            if not isinstance(rule, dict):
                kept_rules.append(rule)
                continue
            if is_reserved_outbound_tag(rule.get("outbound")):
                continue
            ib_ref = rule.get("inbound")
            if isinstance(ib_ref, str) and is_reserved_inbound_tag(ib_ref):
                continue
            if isinstance(ib_ref, list) and any(is_reserved_inbound_tag(x) for x in ib_ref):
                continue
            kept_rules.append(rule)
        route_obj["rules"] = kept_rules
    return json.dumps(doc, ensure_ascii=False, indent=2)


def reconcile_pending_intent(store: Any, gateway_driver: Any) -> dict[str, Any]:
    """Serialized (publish_lock) & CAS-guarded reconciliation of unfinished publish intent."""
    ra_store: RemoteAccessStore = store.remote_access
    with store.publish_lock:
        if ra_store.is_emergency_disabled():
            cur_intent = ra_store.load_intent()
            if isinstance(cur_intent, dict) and cur_intent.get("status") in {"pending", "gateway_applied", "uncertain"}:
                cur_intent["status"] = "emergency_superseded"
                cur_intent["last_reconcile_error"] = "RA_EMERGENCY_DISABLED_LOCKED"
                ra_store.save_intent(cur_intent)
            return {"status": "emergency_disabled", "reconciled": False, "error_code": "RA_EMERGENCY_DISABLED_LOCKED"}

        intent = ra_store.load_intent()
        if not isinstance(intent, dict) or intent.get("status") not in {"pending", "gateway_applied", "uncertain"}:
            return {"status": "clean", "reconciled": False}

        intent_id = str(intent.get("intent_id") or "")
        cand_gen = str(intent.get("generation") or "")
        cand_sha = str(intent.get("candidate_sha256") or "")
        prev_sha = str(intent.get("gateway_previous_sha256") or intent.get("previous_active_sha256") or "")
        prev_gen = str(intent.get("gateway_previous_generation") if "gateway_previous_generation" in intent else (intent.get("previous_active_generation") or ""))
        gw_first_managed = bool(intent.get("gateway_first_managed", False))
        prior_uncertain = intent.get("prior_uncertain_intent")
        has_prior_uncertain = isinstance(prior_uncertain, dict) or bool(intent.get("convergent_recovery", False))

        def _cas_save(new_status: str, last_err: str = "") -> bool:
            latest = ra_store.load_intent() or {}
            if intent_id and str(latest.get("intent_id") or "") != intent_id:
                return False
            intent["status"] = new_status
            intent["last_reconcile_error"] = last_err
            ra_store.save_intent(intent)
            return True

        def _restore_prior_or_abort() -> dict[str, Any]:
            if has_prior_uncertain:
                if isinstance(prior_uncertain, dict):
                    restored = dict(prior_uncertain)
                    restored["status"] = "uncertain"
                    restored["last_reconcile_error"] = "RA_PUBLISH_UNCERTAIN_LOCKED"
                    ra_store.save_intent(restored)
                else:
                    _cas_save("uncertain", "RA_PUBLISH_UNCERTAIN_LOCKED")
                return {"status": "uncertain", "reconciled": False, "error_code": "RA_PUBLISH_UNCERTAIN_LOCKED"}
            _cas_save("aborted", "")
            return {"status": "aborted", "reconciled": True, "generation": prev_gen}

        if gateway_driver is None or not hasattr(gateway_driver, "get_remote_access_status"):
            _cas_save("uncertain", "GW_UNREACHABLE")
            return {"status": "uncertain", "reconciled": False, "error_code": "RA_PUBLISH_UNCERTAIN_LOCKED"}

        try:
            gw_status = gateway_driver.get_remote_access_status()
        except Exception:
            gw_status = {"ok": False, "error_code": "GW_UNREACHABLE"}

        if not isinstance(gw_status, dict) or not gw_status.get("ok"):
            _cas_save("uncertain", str((gw_status or {}).get("error_code") or "GW_UNREACHABLE"))
            return {"status": "uncertain", "reconciled": False, "error_code": "RA_PUBLISH_UNCERTAIN_LOCKED"}

        # Unified readiness gate: NEVER commit a new generation OR abort/unlock back to an old generation
        # unless gateway explicitly proves ready=True, singbox_running=True, and apply_in_progress=False!
        if not gateway_status_is_ready(gw_status):
            reason = "GW_APPLY_IN_PROGRESS" if gw_status.get("apply_in_progress") else "GW_NOT_READY"
            _cas_save("uncertain", reason)
            return {"status": "uncertain", "reconciled": False, "error_code": "RA_PUBLISH_UNCERTAIN_LOCKED"}

        gw_sha = str(gw_status.get("active_sha256") or "")
        gw_gen = str(gw_status.get("generation") or "")

        # Case 1: Gateway confirmed exact (generation, active_sha256) match AND ready=True (sing-box actually running & healthy)
        if cand_gen and cand_sha and gw_sha == cand_sha and gw_gen == cand_gen:
            gen_index = ra_store.load_generation_index(cand_gen)
            verified_gw = ra_store.read_generation_artifact(
                cand_gen, "singbox", verify_digest=True, check_revocations=True,
            )
            if not gen_index or verified_gw is None:
                _cas_save("uncertain", "RA_REVOKED_CREDENTIAL_IN_ARTIFACT")
                return {
                    "status": "uncertain",
                    "reconciled": False,
                    "error_code": "RA_REVOKED_CREDENTIAL_IN_ARTIFACT",
                }

            cand_cfg = RemoteAccessConfigV1.model_validate(intent.get("candidate_config") or {})
            base_rev_ver = intent.get("base_revocation_version")
            with store.live_lock:
                with ra_store.lock:
                    if ra_store.is_emergency_disabled():
                        _cas_save("emergency_superseded", "RA_EMERGENCY_DISABLED_LOCKED")
                        return {"status": "emergency_disabled", "reconciled": False, "error_code": "RA_EMERGENCY_DISABLED_LOCKED"}
                    if (
                        ra_store.check_config_for_revoked_users(cand_cfg)
                        or ra_store.check_singbox_json_for_revoked_users(verified_gw)
                        or (base_rev_ver is not None and ra_store.revocation_version() != int(base_rev_ver))
                    ):
                        _cas_save("uncertain", "RA_REVOKED_CREDENTIAL_IN_ARTIFACT")
                        return {
                            "status": "uncertain",
                            "reconciled": False,
                            "error_code": "RA_REVOKED_CREDENTIAL_IN_ARTIFACT",
                        }
                    ra_store.activate_generation(
                        cand_cfg,
                        generation=cand_gen,
                        active_sha256=cand_sha,
                        clear_emergency_disabled=True,
                    )
                    manifest = store.load_live_manifest() or {}
                    if manifest.get("private_generation") != cand_gen:
                        policy_yaml = str(intent.get("policy_yaml") or store.read_draft_yaml())
                        rules_json = (
                            intent.get("rules_json")
                            if isinstance(intent.get("rules_json"), dict)
                            else (store.read_live_rules() or {})
                        )
                        commit_msg = str(intent.get("commit_message") or "Reconcile managed remote-access publish")
                        ra_meta = {
                            "enabled": bool(cand_cfg.enabled),
                            "mode": cand_cfg.mode,
                            "generation": cand_gen,
                            "revision": cand_cfg.revision,
                            "endpoint_count": len(cand_cfg.endpoints),
                            "grant_count": sum(1 for g in cand_cfg.grants if g.enabled),
                        }
                        gw_sync = {
                            "endpoint": getattr(gateway_driver, "control_endpoint", ""),
                            "driver": getattr(gateway_driver, "driver_name", "native_agent"),
                            "ok": True,
                            "applied_at": gw_status.get("applied_at") or datetime.now(timezone.utc).isoformat(),
                            "generation": cand_gen,
                            "error": None,
                        }
                        store.commit_private_live_atomic(
                            policy_yaml,
                            rules_json,
                            gen_index,
                            commit_msg,
                            nodes_fingerprint=intent.get("nodes_fingerprint"),
                            singbox_compat=intent.get("singbox_compat"),
                            target_kernel=intent.get("target_kernel"),
                            degradations=intent.get("degradations"),
                            remote_access_meta=ra_meta,
                            gateway_sync=gw_sync,
                        )

            _cas_save("committed", "")
            ra_store.prune_generations(protect=(cand_gen,))
            return {"status": "committed", "reconciled": True, "generation": cand_gen}

        # Case 2: Gateway confirmed still running exact recorded pre-state (including first-publish undelivered!)
        matches_prev = (
            (bool(prev_sha) and gw_sha == prev_sha and gw_gen == prev_gen and gw_gen != cand_gen)
            or (gw_first_managed and gw_gen == "" and gw_sha == prev_sha)
        )
        if matches_prev:
            return _restore_prior_or_abort()

        # Case 3: Indeterminate -> keep locked until convergent recovery publish
        _cas_save("uncertain", "RA_GATEWAY_DIGEST_MISMATCH")
        return {"status": "uncertain", "reconciled": False, "error_code": "RA_PUBLISH_UNCERTAIN_LOCKED"}


def _ip_literal_to_cidr(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    text = raw.strip()
    if not text:
        return ""
    if "/" in text:
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            return ""
    host = text
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    elif ":" in host and host.count(":") == 1:
        host = host.split(":", 1)[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return ""
    if ip.is_unspecified:
        return ""
    return f"{ip.compressed}/{'128' if isinstance(ip, ipaddress.IPv6Address) else '32'}"


def collect_protected_cidrs(
    config: RemoteAccessConfigV1,
    *,
    singbox_overlay: dict[str, Any] | None = None,
    runtime_settings: Any = None,
) -> list[str]:
    """Collect gateway bind, router management, and control-plane IP literals for ACL priority rejection."""
    out: list[str] = []
    seen: set[str] = set()

    def _add(val: Any) -> None:
        c = _ip_literal_to_cidr(val)
        if c and c not in seen:
            seen.add(c)
            out.append(c)

    for ep in config.endpoints:
        _add(ep.bind_address)
    for env_key in ("GATEWAY_PBR_GW", "GATEWAY_LAN_IP"):
        _add(os.environ.get(env_key, ""))

    if isinstance(singbox_overlay, dict):
        for ib in singbox_overlay.get("inbounds") or []:
            if isinstance(ib, dict):
                _add(ib.get("listen"))
        exp = singbox_overlay.get("experimental") if isinstance(singbox_overlay.get("experimental"), dict) else {}
        capi = exp.get("clash_api") if isinstance(exp.get("clash_api"), dict) else {}
        _add(capi.get("external_controller"))

    if runtime_settings is not None:
        for getter in ("gateway_api_url", "gateway_ctl_url"):
            fn = getattr(runtime_settings, getter, None)
            if callable(fn):
                url = str(fn() or "").strip()
                if "://" in url:
                    hostport = url.split("://", 1)[1].split("/", 1)[0]
                    _add(hostport)
    return out


def build_port_forwarding_guide(config: RemoteAccessConfigV1) -> dict[str, Any]:
    """Generate copyable main-router port-forwarding rules, IPv6 firewall guidance, and management port warnings."""
    rules: list[dict[str, Any]] = []
    has_ipv6 = False
    for ep in config.endpoints:
        transport = "UDP" if ep.protocol == "hysteria2" else "TCP"
        pub_port = int(ep.public_port or ep.listen_port)
        if ep.family == "ipv6":
            has_ipv6 = True
            rule_text = f"IPv6 允许入站 {transport} → [{ep.bind_address}]:{ep.listen_port}"
            note = "IPv6 通常为直接路由，只需在主路由/宿主防火墙允许入站至网关稳定全局 IPv6 地址与监听端口，无需 IPv4 DNAT。"
        else:
            rule_text = f"{transport} {pub_port} → {ep.bind_address}:{ep.listen_port}"
            note = (
                "外网公网端口与网关内部监听端口不同，请在主路由转发时分别填写外部端口与内部目标端口。"
                if pub_port != ep.listen_port
                else "在主路由配置固定端口转发至网关静态 LAN 地址。"
            )
        rules.append(
            {
                "endpoint_id": ep.id,
                "protocol": ep.protocol,
                "transport": transport,
                "family": ep.family,
                "public_port": pub_port,
                "bind_address": ep.bind_address,
                "listen_port": ep.listen_port,
                "scope": ep.scope,
                "rule_text": rule_text,
                "note": note,
            }
        )

    return {
        "fqdn": config.fqdn,
        "rules": rules,
        "copyable_text": "\n".join(r["rule_text"] for r in rules),
        "ipv6_guidance": (
            "已启用 IPv6 端点：请确保网关使用稳定非临时全局 IPv6 地址，并在主路由防火墙仅放行对应协议与监听端口，不照搬 IPv4 DNAT。"
            if has_ipv6 or "ipv6" in config.families
            else "当前仅启用 IPv4 端点；若后续开启 IPv6，请在主路由防火墙按稳定全局地址单独放行入站。"
        ),
        "forbidden_management_ports": [53, 1053, 7890, 7895, 8080, 9095],
        "security_warnings": [
            "严禁向公网映射或放行管理面板 (8080)、DNS (53/1053)、透明代理 (7895)、mixed (7890)、Clash API (9095) 或 SSH / 控制通道端口。",
            "请为网关 LAN 接口配置固定 DHCP 静态租约，避免 IP 变更导致转发失效。",
            "建议在主路由/宿主防火墙按协议限速新建连接并限制 UDP 放大滥用；停用远程接入后请同步删除主路由端口映射。",
        ],
    }


def inspect_client_overlay_conflicts(
    config: RemoteAccessConfigV1,
    client_overlay: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Inspect client-overlay.json for 🏠 Home fallback+DIRECT conflicts, proxy name clashes, and skip-proxy/ipv6 caveats."""
    conflicts: list[dict[str, Any]] = []
    ov = client_overlay if isinstance(client_overlay, dict) else {}

    # 1. Inspect 🏠 Home group type & DIRECT fallback hazard
    for grp in ov.get("groups") or []:
        if not isinstance(grp, dict) or grp.get("id") != "🏠 Home":
            continue
        gtype = str(grp.get("type") or "select").strip().lower()
        children = grp.get("children") if isinstance(grp.get("children"), list) else []
        has_direct = any(str(c or "").strip().lower() in {"direct", "🎯 全球直连"} for c in children)
        if gtype != "select" or has_direct:
            conflicts.append(
                {
                    "code": "RA_CLIENT_HOME_GROUP_CONFLICT",
                    "severity": "warning",
                    "group": "🏠 Home",
                    "existing_type": gtype,
                    "has_direct": has_direct,
                    "managed_group": "🏠 Home (Remote)",
                    "message": (
                        f"存量 client-overlay.json 中的「🏠 Home」为 {gtype}"
                        + ("（含 DIRECT 回落）" if has_direct else "")
                        + "；LAN Only 模式下外部测速会失败并可能误回落至 DIRECT。发布时将保留原组不静默覆盖，并新建独立安全 select 组「🏠 Home (Remote)」承接受管回家流量。"
                    ),
                    "recommendation": "建议将 client-overlay.json 中的「🏠 Home」一次性转换为 select 并移除 DIRECT（可保留 🏠 WG）。",
                }
            )

    # 2. Check proxy name collisions against Home-<ep.id>
    existing_names: set[str] = set()
    nodes_obj = ov.get("nodes") if isinstance(ov.get("nodes"), dict) else {}
    for item in nodes_obj.get("clash") or []:
        if isinstance(item, dict) and item.get("name"):
            existing_names.add(str(item["name"]))
    for item in nodes_obj.get("surge") or []:
        if isinstance(item, dict) and item.get("name"):
            existing_names.add(str(item["name"]))
    for ep in config.endpoints:
        candidate_name = f"Home-{ep.id}"
        if candidate_name in existing_names:
            conflicts.append(
                {
                    "code": "RA_CLIENT_PROXY_NAME_CONFLICT",
                    "severity": "warning",
                    "proxy_name": candidate_name,
                    "endpoint_id": ep.id,
                    "message": f"存量 client-overlay.json 已存在同名节点「{candidate_name}」，发布时将自动避让重命名，不覆盖原有节点。",
                }
            )

    # 3. Check Surge general_extra skip-proxy / ipv6=false overlaps
    surge_extra = ov.get("surge") if isinstance(ov.get("surge"), dict) else {}
    gen_extra = surge_extra.get("general_extra") if isinstance(surge_extra.get("general_extra"), dict) else {}
    skip_proxy_raw = str(gen_extra.get("skip-proxy") or "")
    has_ipv6_lan = any(":" in c for ep in config.endpoints for c in ep.lan_cidrs)
    if has_ipv6_lan and str(gen_extra.get("ipv6", "false")).strip().lower() in {"false", "0", ""}:
        conflicts.append(
            {
                "code": "RA_CLIENT_IPV6_DISABLED_HINT",
                "severity": "info",
                "message": "已配置 IPv6 内网网段，但客户端默认 ipv6=false；如需访问 IPv6 内网，请确认客户端启用 IPv6 开关。",
            }
        )
    if skip_proxy_raw:
        skip_tokens = [tok.strip() for tok in skip_proxy_raw.split(",") if tok.strip()]
        overlapping: list[str] = []
        for ep in config.endpoints:
            for cidr_str in ep.lan_cidrs:
                try:
                    lan_net = ipaddress.ip_network(cidr_str, strict=False)
                except ValueError:
                    continue
                for tok in skip_tokens:
                    try:
                        skip_net = ipaddress.ip_network(tok, strict=False)
                    except ValueError:
                        continue
                    if lan_net.version == skip_net.version and lan_net.overlaps(skip_net):
                        if cidr_str not in overlapping:
                            overlapping.append(cidr_str)
        if overlapping:
            conflicts.append(
                {
                    "code": "RA_CLIENT_SKIP_PROXY_OVERLAP",
                    "severity": "info",
                    "overlapping_cidrs": overlapping,
                    "message": f"Surge skip-proxy 覆盖了受管内网网段（{', '.join(overlapping[:4])}），使用系统代理访问时可能绕过回家隧道，请按需精细拆分 skip-proxy（切勿全量删除旁路）。",
                }
            )

    return conflicts


def inspect_legacy_vmess_inbound(
    overlay: dict[str, Any] | None,
    *,
    overlay_filename: str = "",
    takeover: RemoteAccessLegacyTakeover | None = None,
) -> dict[str, Any]:
    """Read-only sanitized inventory of unmanaged legacy vmess-in (or non-ra-* vmess) inbounds.

    NEVER returns raw UUIDs, passwords, or raw inbound JSON.
    """
    ov = overlay if isinstance(overlay, dict) else {}
    inbounds = ov.get("inbounds") if isinstance(ov.get("inbounds"), list) else []

    found_items: list[dict[str, Any]] = []
    for ib in inbounds:
        if not isinstance(ib, dict):
            continue
        itype = str(ib.get("type") or "").strip().lower()
        itag = str(ib.get("tag") or "").strip()
        if itype != "vmess" or is_reserved_inbound_tag(itag):
            continue

        users = ib.get("users") if isinstance(ib.get("users"), list) else []
        user_count = sum(1 for u in users if isinstance(u, dict))
        has_nonzero_alter_id = any(
            isinstance(u, dict)
            and isinstance(u.get("alterId", u.get("alter_id", 0)), int)
            and int(u.get("alterId", u.get("alter_id", 0)) or 0) != 0
            for u in users
        )

        tls_cfg = ib.get("tls") if isinstance(ib.get("tls"), dict) else {}
        tls_enabled = bool(tls_cfg.get("enabled", False))
        cert_set = bool(str(tls_cfg.get("certificate_path") or "").strip())
        key_set = bool(str(tls_cfg.get("key_path") or "").strip())

        transport = ib.get("transport") if isinstance(ib.get("transport"), dict) else {}
        transport_type = str(transport.get("type") or "").strip().lower()
        has_transport = bool(transport_type)

        has_legacy_sniff = any(
            k in ib for k in ("sniff", "sniff_override_destination", "sniff_timeout", "domain_strategy")
        )

        # Deterministic non-reversible fingerprint (does not expose UUIDs)
        source_fp = compute_overlay_inbound_fingerprint(ib)

        reasons: list[str] = []
        can_isomorphic = True
        if not tls_enabled or not (cert_set and key_set):
            can_isomorphic = False
            reasons.append("缺少完整 TLS 证书链/私钥配置（明文或未启用 TLS 禁止同形接管）")
        if has_transport:
            can_isomorphic = False
            reasons.append(f"使用了非纯 TCP 传输层 ({transport_type})，建议并行过渡至受管 TLS 入站")
        if has_nonzero_alter_id:
            can_isomorphic = False
            reasons.append("检测到非零 alterId（非纯 AEAD），建议并行过渡并轮换凭据")
        if user_count == 0:
            can_isomorphic = False
            reasons.append("未配置有效用户列表")
        if has_legacy_sniff:
            reasons.append("包含 sing-box 1.13+ 已移除的旧 sniff/domain_strategy 字段，接管后将自动清理")
        if can_isomorphic and not reasons:
            reasons.append("满足纯 TCP + TLS + AEAD (alterId=0) 条件，支持同形接管（建议同时轮换旧凭据）")

        found_items.append(
            {
                "tag": itag or "vmess-in",
                "type": "vmess",
                "listen": str(ib.get("listen") or ""),
                "listen_port": ib.get("listen_port") if isinstance(ib.get("listen_port"), int) else None,
                "user_count": user_count,
                "tls_enabled": tls_enabled,
                "tls_cert_path_set": cert_set,
                "tls_key_path_set": key_set,
                "has_transport": has_transport,
                "transport_type": transport_type or None,
                "has_legacy_sniff": has_legacy_sniff,
                "has_nonzero_alter_id": has_nonzero_alter_id,
                "source_fingerprint": source_fp,
                "strategy": "isomorphic_takeover" if can_isomorphic else "parallel_migration",
                "strategy_reasons": reasons,
            }
        )

    # Prioritize tag == "vmess-in" first
    found_items.sort(key=lambda x: (0 if x["tag"] == "vmess-in" else 1, x["tag"]))

    return {
        "found": len(found_items) > 0,
        "overlay_file": overlay_filename,
        "inbounds": found_items,
        "takeover_state": (
            takeover.model_dump(mode="json")
            if takeover is not None
            else RemoteAccessLegacyTakeover().model_dump(mode="json")
        ),
    }


def _parse_surge_sections(content: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    cur = ""
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            cur = stripped[1:-1].strip()
            sections.setdefault(cur, [])
            continue
        if cur:
            sections.setdefault(cur, []).append(stripped)
    return sections


def verify_rendered_remote_access_integrity(
    rendered: dict[str, str],
    config: RemoteAccessConfigV1,
    materials: dict[str, Any] | None,
) -> list[str]:
    """Reverse integrity verification of rendered sing-box, Clash, and Surge artifacts.

    Verifies:
    - Zero managed credentials in base clash/surge
    - Zero cross-device credential leaks across device:*:* variants
    - Correct managed proxy count, safe select 🏠 Home / 🏠 Home (Remote) group (no DIRECT),
      anti-recursion & LAN rules before GEOIP/MATCH/FINAL, untouched MATCH/FINAL
    - sing-box ACL ordering & outbound invariants when managed inbounds are active
    """
    errors: list[str] = []
    if not materials or not isinstance(materials, dict):
        return errors

    all_secrets: dict[str, str] = materials.get("all_secrets") or {}
    devices_spec: dict[str, dict[str, Any]] = materials.get("devices") or {}
    server_spec: dict[str, Any] = materials.get("server") or {}

    # 1. Base clash and surge MUST NEVER contain any managed credential
    for base_tgt in ("clash", "surge"):
        base_text = rendered.get(base_tgt) or ""
        for sec in all_secrets:
            if sec and sec in base_text:
                errors.append(f"基础订阅 {base_tgt} 意外包含受管远程接入凭据")
                break

    # 2. Per-device reverse integrity & cross-device zero-leak check
    for key, content in rendered.items():
        if not key.startswith("device:"):
            continue
        _, dev_id, tgt = key.split(":", 2)
        dkey = f"{dev_id}:{tgt}"
        allowed_secrets = set((materials.get("device_secrets") or {}).get(dkey) or [])
        for sec, owner_dev in all_secrets.items():
            if sec and owner_dev != dev_id and sec in content:
                errors.append(f"设备制品 {dkey} 检测到跨设备凭据串味")
                break

        dev_spec = devices_spec.get(dkey)
        if not dev_spec or not dev_spec.get("endpoints"):
            for sec in all_secrets:
                if sec and sec in content:
                    errors.append(f"未授权目标 {dkey} 意外包含受管远程接入凭据")
                    break
            continue

        fqdn = str(dev_spec.get("fqdn") or "")
        expected_eps = dev_spec["endpoints"]
        expected_secrets = [str(ep["secret"]) for ep in expected_eps if ep.get("secret")]
        expected_cidrs: list[str] = []
        for ep in expected_eps:
            for c in ep.get("lan_cidrs") or []:
                if c not in expected_cidrs:
                    expected_cidrs.append(c)

        if tgt == "clash":
            try:
                doc = yaml.safe_load(content) or {}
            except Exception:
                errors.append(f"{dkey}: Clash YAML 反向解析失败")
                continue
            proxies = [p for p in (doc.get("proxies") or []) if isinstance(p, dict)]
            matched_proxy_names = []
            for p in proxies:
                if str(p.get("server") or "") != fqdn:
                    continue
                ptype = str(p.get("type") or "").strip().lower()
                psec = str(p.get("uuid") or "") if ptype == "vmess" else str(p.get("password") or "")
                if psec in expected_secrets:
                    if ptype == "vmess" and not is_valid_uuid_str(psec):
                        errors.append(f"{dkey}: Clash VMess 节点包含非法 UUID")
                    matched_proxy_names.append(str(p.get("name") or ""))
            if len(matched_proxy_names) != len(expected_eps) or len(set(matched_proxy_names)) != len(expected_eps):
                errors.append(f"{dkey}: 受管 Clash 节点数量或名称唯一性不匹配（期望 {len(expected_eps)}，实际 {len(matched_proxy_names)}）")
            groups = [g for g in (doc.get("proxy-groups") or []) if isinstance(g, dict)]
            safe_home_groups = [
                g for g in groups
                if str(g.get("name") or "").startswith("🏠 Home")
                and str(g.get("type") or "") == "select"
                and all(m in (g.get("proxies") or []) for m in matched_proxy_names)
                and "DIRECT" not in (g.get("proxies") or [])
            ]
            if not safe_home_groups:
                errors.append(f"{dkey}: 缺少包含受管节点且不含 DIRECT 的安全 select 回家策略组")
            rules = [str(r) for r in (doc.get("rules") or [])]
            anti_rec = f"DOMAIN,{fqdn},DIRECT"
            if anti_rec not in rules:
                errors.append(f"{dkey}: 缺少防递归直连规则 {anti_rec}")
            match_idx = next((idx for idx, r in enumerate(rules) if r.startswith("MATCH,")), len(rules))
            if match_idx < len(rules):
                match_target = rules[match_idx].split(",", 1)[1].strip()
                if match_target.startswith("🏠 Home") or match_target in matched_proxy_names:
                    errors.append(f"{dkey}: 禁止修改默认 MATCH 出口指向受管回家组")
            home_group_names = {str(g.get("name")) for g in safe_home_groups}
            for cidr in expected_cidrs:
                kind = "IP-CIDR6" if ":" in cidr else "IP-CIDR"
                found_rule = any(
                    r.startswith(f"{kind},{cidr},")
                    and r.split(",")[2].strip() in home_group_names
                    and idx < match_idx
                    for idx, r in enumerate(rules)
                )
                if not found_rule:
                    errors.append(f"{dkey}: 缺少指向安全回家组的 {kind} 规则 ({cidr})")
        elif tgt == "surge":
            sections = _parse_surge_sections(content)
            proxy_lines = sections.get("Proxy") or []
            matched_proxy_names = []
            for ln in proxy_lines:
                if "=" not in ln:
                    continue
                lhs, rhs = ln.split("=", 1)
                if fqdn in rhs and any(sec in rhs for sec in expected_secrets):
                    if rhs.strip().lower().startswith("vmess,"):
                        m_user = re.search(r"(?:^|,)\s*username\s*=\s*([^,\s]+)", rhs)
                        if not m_user or not is_valid_uuid_str(m_user.group(1).strip()):
                            errors.append(f"{dkey}: Surge VMess 节点包含非法 UUID")
                    matched_proxy_names.append(lhs.strip())
            if len(matched_proxy_names) != len(expected_eps) or len(set(matched_proxy_names)) != len(expected_eps):
                errors.append(f"{dkey}: 受管 Surge 节点数量或名称唯一性不匹配（期望 {len(expected_eps)}，实际 {len(matched_proxy_names)}）")
            group_lines = sections.get("Proxy Group") or []
            safe_home_names: set[str] = set()
            for gln in group_lines:
                if "=" not in gln:
                    continue
                gname, grhs = gln.split("=", 1)
                gname = gname.strip()
                parts = [p.strip() for p in grhs.split(",") if p.strip()]
                if (
                    gname.startswith("🏠 Home")
                    and parts
                    and parts[0].lower() == "select"
                    and all(m in parts[1:] for m in matched_proxy_names)
                    and "DIRECT" not in parts[1:]
                ):
                    safe_home_names.add(gname)
            if not safe_home_names:
                errors.append(f"{dkey}: Surge 缺少包含受管节点且不含 DIRECT 的安全 select 回家策略组")
            rule_lines = sections.get("Rule") or []
            anti_rec = f"DOMAIN,{fqdn},DIRECT"
            if anti_rec not in rule_lines:
                errors.append(f"{dkey}: Surge 缺少防递归直连规则 {anti_rec}")
            final_idx = next((idx for idx, r in enumerate(rule_lines) if r.startswith("FINAL,")), len(rule_lines))
            if final_idx < len(rule_lines):
                final_target = rule_lines[final_idx].split(",", 1)[1].strip()
                if final_target.startswith("🏠 Home") or final_target in matched_proxy_names:
                    errors.append(f"{dkey}: 禁止修改 Surge 默认 FINAL 出口指向受管回家组")
            for cidr in expected_cidrs:
                kind = "IP-CIDR6" if ":" in cidr else "IP-CIDR"
                found_rule = any(
                    r.startswith(f"{kind},{cidr},")
                    and r.split(",")[2].strip() in safe_home_names
                    and idx < final_idx
                    for idx, r in enumerate(rule_lines)
                )
                if not found_rule:
                    errors.append(f"{dkey}: Surge 缺少指向安全回家组的 {kind} 规则 ({cidr})")

    # 3. Server sing-box ACL invariants when enabled with active endpoints
    if config.enabled and server_spec.get("enabled") and server_spec.get("endpoints"):
        try:
            sb = json.loads(rendered.get("singbox") or "{}")
        except Exception:
            errors.append("singbox JSON 反向解析失败")
            return errors
        outbounds = {
            str(ob.get("tag")): ob
            for ob in (sb.get("outbounds") or [])
            if isinstance(ob, dict) and ob.get("tag")
        }
        ra_lan = outbounds.get("ra-lan")
        if not ra_lan or ra_lan.get("type") != "direct" or ra_lan.get("routing_mark") != 16896:
            errors.append("singbox 缺少合法的 ra-lan 出站 (routing_mark=16896)")
        needs_exit = any(ep.get("scope") == "lan_direct_exit" for ep in server_spec["endpoints"])
        ra_exit = outbounds.get("ra-exit")
        if needs_exit:
            if not ra_exit or ra_exit.get("type") != "direct" or ra_exit.get("routing_mark") != 33280:
                errors.append("singbox 缺少合法的 ra-exit 出站 (routing_mark=33280)")
        elif ra_exit is not None:
            errors.append("singbox 仅内网模式下不应存在 ra-exit 出站")
        rules = (sb.get("route") or {}).get("rules") or []
        if len(rules) < 3 or rules[0].get("action") != "reject" or rules[1].get("action") != "reject":
            errors.append("singbox 受管 ACL 前置阻断规则顺序异常")
        for ib in sb.get("inbounds") or []:
            if not isinstance(ib, dict):
                continue
            itag = str(ib.get("tag") or "")
            if is_reserved_inbound_tag(itag) and str(ib.get("type") or "").strip().lower() == "vmess":
                for u in ib.get("users") or []:
                    if not isinstance(u, dict) or not is_valid_uuid_str(u.get("uuid")):
                        errors.append(f"singbox 受管 VMess 入站 {itag} 包含非法 UUID")
                        break

    return errors


def classify_dns_answers_ssrf_safe(
    fqdn: str,
    raw_ipv4: Iterable[str],
    raw_ipv6: Iterable[str],
    *,
    configured_families: Iterable[str],
    endpoint_family: str,
) -> dict[str, Any]:
    """Classify DNS answers strictly without private/SSRF exceptions (normalizes IPv4-mapped IPv6)."""
    v4_public: list[str] = []
    v4_non_public: list[str] = []
    v6_public: list[str] = []
    v6_non_public: list[str] = []

    def _is_strict_public(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if isinstance(addr, ipaddress.IPv4Address):
            if addr in _METADATA_V4:
                return False
            if any(addr in net for net in _FORBIDDEN_V4_NETS):
                return False
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
                return False
            # Also exclude CGNAT 100.64.0.0/10 & doc nets
            if addr in ipaddress.ip_network("100.64.0.0/10"):
                return False
            return bool(addr.is_global)
        if addr in _METADATA_V6 or any(addr in net for net in _FORBIDDEN_V6_NETS):
            return False
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
            return False
        return bool(addr.is_global)

    for raw in raw_ipv4:
        try:
            addr = ipaddress.ip_address(str(raw).strip())
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if isinstance(addr, ipaddress.IPv4Address):
            bucket = v4_public if _is_strict_public(addr) else v4_non_public
            if addr.compressed not in bucket:
                bucket.append(addr.compressed)

    for raw in raw_ipv6:
        try:
            addr = ipaddress.ip_address(str(raw).strip())
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv6Address):
            if addr.ipv4_mapped is not None:
                v4 = addr.ipv4_mapped
                bucket = v4_public if _is_strict_public(v4) else v4_non_public
                if v4.compressed not in bucket:
                    bucket.append(v4.compressed)
                continue
            bucket = v6_public if _is_strict_public(addr) else v6_non_public
            if addr.compressed not in bucket:
                bucket.append(addr.compressed)

    fams = set(configured_families)
    has_non_public = bool(v4_non_public or v6_non_public)
    ep_fam_ok = bool(v4_public) if endpoint_family == "ipv4" else bool(v6_public)
    mixed_public_private = bool((v4_public and v4_non_public) or (v6_public and v6_non_public))
    extra_unconfigured_v6 = bool(v6_public and "ipv6" not in fams)

    if not (v4_public or v6_public or v4_non_public or v6_non_public):
        status = "warn"
        summary = f"域名 {fqdn} 未返回任何 A/AAAA 解析记录"
    elif has_non_public:
        status = "warn"
        summary = f"域名 {fqdn} 解析包含非公网/私网/特殊地址，可能处于内网 DNS 劫持或双层 NAT/CGNAT"
    elif not ep_fam_ok:
        status = "warn"
        summary = f"域名 {fqdn} 缺少端点地址族 ({endpoint_family}) 对应的公网解析记录"
    elif extra_unconfigured_v6:
        status = "warn"
        summary = f"域名 {fqdn} 存在公网 AAAA 记录但未启用 IPv6 端点，双栈客户端可能优先尝试 IPv6 导致连接超时"
    else:
        status = "ok"
        summary = f"域名 {fqdn} 公网解析与端点地址族 ({endpoint_family}) 一致（模式 A 无可信 WAN 源，仍需核对是否与主路由公网出口一致）"

    return {
        "fqdn": fqdn,
        "status": status,
        "summary": summary,
        "resolved_ipv4": v4_public,
        "resolved_ipv6": v6_public,
        "non_public_ipv4": v4_non_public,
        "non_public_ipv6": v6_non_public,
        "has_private_or_special": has_non_public,
        "mixed_public_private": mixed_public_private,
        "family_consistent": ep_fam_ok and not has_non_public and not extra_unconfigured_v6,
    }


def run_local_emergency_disable_cli(secrets_dir: Path | None = None) -> dict[str, Any]:
    """Host-local CLI escape hatch (no HTTP required) for emergency disabling remote access."""
    resolved = Path(secrets_dir or os.environ.get("SECRETS_DIR", "")).resolve()
    ra_store = RemoteAccessStore(resolved)
    return ra_store.emergency_disable()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="PolicyGate Remote Access local maintenance CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_em = sub.add_parser("emergency-disable", help="Locally disarm remote access and revoke active device tokens")
    p_em.add_argument("--secrets-dir", default=os.environ.get("SECRETS_DIR", ""), help="Path to SECRETS_DIR")
    ns = parser.parse_args()
    if ns.cmd == "emergency-disable":
        if not ns.secrets_dir:
            raise SystemExit("SECRETS_DIR or --secrets-dir is required")
        result = run_local_emergency_disable_cli(Path(ns.secrets_dir))
        print(json.dumps(result, ensure_ascii=False, indent=2))

