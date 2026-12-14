"""Unified lightweight DNS provider adapters (Cloudflare, AliDNS, TencentCloud DNSPod).

Zero external cloud SDKs: strictly built on existing `httpx` and Python stdlib.
Security invariants:
- Fixed official HTTPS API endpoints ONLY (no configurable endpoint URLs, anti-SSRF).
- Redirects disabled (`follow_redirects=False`), TLS verification enforced (`verify=True`),
  environment proxy variables ignored (`trust_env=False`).
- Request headers, credentials, signatures, and raw response bodies are NEVER logged or
  included in raised errors.
- Per-target serialization lock `(provider, zone_id, fqdn, record_type)` prevents DDNS
  and ACME DNS-01 TXT writes from stepping on each other.
- Strict record ownership & conflict protection: never silently overwrites unowned records,
  never disables Cloudflare proxy (`proxied=True`), never touches non-owned TXT records.
"""
from __future__ import annotations

import base64
import contextlib
import email.utils
import hashlib
import hmac
import ipaddress
import json
import logging
import threading
import urllib.parse
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Iterator, Literal

import httpx

from .remote_access import normalize_and_validate_fqdn, sanitize_sensitive_text

logger = logging.getLogger("policy-panel.dns")

DNSProviderName = Literal["cloudflare", "alidns", "tencentcloud"]
SUPPORTED_DNS_PROVIDERS: frozenset[str] = frozenset({"cloudflare", "alidns", "tencentcloud"})

# Strictly pinned official HTTPS API endpoints (never user-configurable)
CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4"
ALIDNS_API_URL = "https://alidns.aliyuncs.com/"
TENCENTCLOUD_DNSPOD_HOST = "dnspod.tencentcloudapi.com"
TENCENTCLOUD_DNSPOD_URL = f"https://{TENCENTCLOUD_DNSPOD_HOST}/"
TENCENTCLOUD_DNSPOD_SERVICE = "dnspod"
TENCENTCLOUD_DNSPOD_VERSION = "2021-03-23"

_DEFAULT_TIMEOUT = 15.0
_MAX_PAGES = 20
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB hard response cap
DEFAULT_DNS_TTL = 600

_TARGET_LOCKS_GUARD = threading.Lock()
_TARGET_LOCKS: dict[tuple[str, str, str, str], threading.RLock] = {}


@contextlib.contextmanager
def acquire_dns_target_lock(
    provider: str,
    zone_id: str,
    fqdn: str,
    record_type: str,
) -> Iterator[None]:
    """Serialize DNS mutations per `(provider, zone_id, fqdn, record_type)`."""
    key = (
        str(provider or "").strip().lower(),
        str(zone_id or "").strip(),
        str(fqdn or "").strip().lower().rstrip("."),
        str(record_type or "").strip().upper(),
    )
    with _TARGET_LOCKS_GUARD:
        lock = _TARGET_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _TARGET_LOCKS[key] = lock
    with lock:
        yield


@dataclass(frozen=True)
class DNSZone:
    provider: str
    zone_id: str
    zone_name: str
    rr_name: str
    fqdn: str

    def to_summary(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "zone_id": self.zone_id,
            "zone_name": self.zone_name,
            "rr_name": self.rr_name,
            "fqdn": self.fqdn,
        }


@dataclass(frozen=True)
class DNSRecord:
    record_id: str
    name: str
    rr_name: str
    record_type: str
    value: str
    ttl: int
    proxied: bool = False
    line: str = ""
    status: str = ""

    def to_summary(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "name": self.name,
            "rr_name": self.rr_name,
            "type": self.record_type,
            "value": self.value,
            "ttl": self.ttl,
            "proxied": self.proxied,
            "line": self.line,
        }


@dataclass(frozen=True)
class UpsertResult:
    action: Literal["created", "updated", "noop"]
    record: DNSRecord
    previous_value: str | None
    zone: DNSZone

    def to_summary(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "record": self.record.to_summary(),
            "previous_value": self.previous_value,
            "zone": self.zone.to_summary(),
        }


class DNSProviderError(Exception):
    """Structured sanitized DNS provider error (never carries secrets or raw response bodies)."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        retry_after: int | None = None,
        status_code: int | None = None,
        conflicts: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.retry_after = retry_after
        self.status_code = status_code
        self.conflicts = list(conflicts) if conflicts else None

    def to_payload(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "detail": self.message,
        }
        if self.retry_after is not None:
            out["retry_after"] = self.retry_after
        if self.conflicts:
            out["conflicts"] = self.conflicts
        return out


# ---------------- Shared Pure Helpers ----------------


def _parse_retry_after(header_value: str | None, *, now: datetime | None = None) -> int | None:
    if not header_value:
        return None
    raw = header_value.strip()
    if not raw:
        return None
    if raw.isdigit():
        val = int(raw)
        return max(1, min(val, 86400))
    try:
        dt = email.utils.parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ref = now or datetime.now(timezone.utc)
    delta = int((dt.astimezone(timezone.utc) - ref.astimezone(timezone.utc)).total_seconds())
    return max(1, min(delta, 86400))


def compute_rr_name(fqdn: str, zone_name: str) -> str:
    """Compute relative RR name (`@` for apex, or exact subdomain labels) strictly within `zone_name`."""
    norm_fqdn = fqdn.strip().lower().rstrip(".")
    norm_zone = zone_name.strip().lower().rstrip(".")
    if norm_fqdn == norm_zone:
        return "@"
    suffix = "." + norm_zone
    if not norm_fqdn.endswith(suffix):
        raise DNSProviderError(
            "DNS_ZONE_NOT_FOUND",
            f"域名 {norm_fqdn} 不属于托管区 {norm_zone}",
        )
    rr = norm_fqdn[: -len(suffix)]
    if not rr or rr.startswith(".") or rr.endswith("."):
        raise DNSProviderError("DNS_ZONE_NOT_FOUND", f"无法计算合法记录前缀: {norm_fqdn}")
    return rr


def compose_fqdn(rr_name: str, zone_name: str) -> str:
    norm_zone = zone_name.strip().lower().rstrip(".")
    rr = rr_name.strip().lower().rstrip(".")
    if not rr or rr == "@":
        return norm_zone
    if rr == norm_zone or rr.endswith("." + norm_zone):
        return rr
    return f"{rr}.{norm_zone}"


def build_acme_challenge_fqdn(fqdn: str) -> str:
    """Return normalized `_acme-challenge.<fqdn>` (idempotent if already prefixed)."""
    raw = str(fqdn or "").strip().lower().rstrip(".")
    if raw.startswith("_acme-challenge."):
        base = normalize_and_validate_fqdn(raw[len("_acme-challenge.") :])
        return f"_acme-challenge.{base}"
    base = normalize_and_validate_fqdn(raw)
    return f"_acme-challenge.{base}"


def _normalize_ip_for_record(record_type: str, ip_value: str) -> str:
    rtype = str(record_type or "").strip().upper()
    if rtype not in {"A", "AAAA"}:
        raise DNSProviderError("DNS_PROVIDER_ERROR", f"upsert_address 仅允许 A/AAAA 记录，拒绝类型: {rtype}")
    try:
        addr = ipaddress.ip_address(str(ip_value or "").strip())
    except ValueError as exc:
        raise DNSProviderError("DNS_PROVIDER_ERROR", "目标 IP 地址格式无效") from exc
    if rtype == "A":
        if not isinstance(addr, ipaddress.IPv4Address):
            raise DNSProviderError("DNS_PROVIDER_ERROR", "A 记录仅接受 IPv4 地址")
        return addr.compressed
    if not isinstance(addr, ipaddress.IPv6Address) or addr.ipv4_mapped is not None:
        raise DNSProviderError("DNS_PROVIDER_ERROR", "AAAA 记录仅接受纯 IPv6 地址")
    return addr.compressed


def _try_normalize_ip(value: str) -> str:
    raw = str(value or "").strip()
    try:
        return ipaddress.ip_address(raw).compressed
    except ValueError:
        return raw


def _validate_txt_value(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise DNSProviderError("DNS_PROVIDER_ERROR", "TXT 记录值不能为空")
    if len(value) > 512:
        raise DNSProviderError("DNS_PROVIDER_ERROR", "TXT 记录值长度超限")
    if any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in value):
        raise DNSProviderError("DNS_PROVIDER_ERROR", "TXT 记录值包含非法或非 ASCII 字符")
    return value


def _strip_txt_quotes(value: str) -> str:
    s = str(value or "").strip()
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        return s[1:-1]
    return s


def _validate_ttl(ttl: int) -> int:
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not (60 <= ttl <= 86400):
        raise DNSProviderError("DNS_PROVIDER_ERROR", "DNS TTL 必须在 60 到 86400 秒之间")
    return ttl


def _is_valid_hosted_zone_name(zone_name: str) -> bool:
    """Reject empty, single-label TLD, wildcard, or malformed zone names."""
    z = str(zone_name or "").strip().lower().rstrip(".")
    if not z or "." not in z:
        return False
    try:
        normalized = normalize_and_validate_fqdn(z)
    except ValueError:
        return False
    return normalized == z


def _select_longest_matching_zone(
    provider: str,
    fqdn: str,
    candidates: Iterable[tuple[str, str]],
) -> DNSZone:
    """Pick the longest authoritative hosted zone matching `fqdn` (never blindly splits last 2 labels)."""
    norm_fqdn = normalize_and_validate_fqdn(fqdn)
    best: tuple[int, int, str, str] | None = None
    for raw_id, raw_name in candidates:
        zid = str(raw_id or "").strip()
        zname = str(raw_name or "").strip().lower().rstrip(".")
        if not zid or not _is_valid_hosted_zone_name(zname):
            continue
        if norm_fqdn == zname or norm_fqdn.endswith("." + zname):
            label_count = zname.count(".") + 1
            score = (label_count, len(zname), zid, zname)
            if best is None or (score[0], score[1]) > (best[0], best[1]):
                best = score
    if best is None:
        raise DNSProviderError(
            "DNS_ZONE_NOT_FOUND",
            f"当前凭据下未找到匹配域名 {norm_fqdn} 的权威托管区（拒绝非托管根域或无权限域名）",
        )
    _, _, zone_id, zone_name = best
    rr_name = compute_rr_name(norm_fqdn, zone_name)
    return DNSZone(
        provider=provider,
        zone_id=zone_id,
        zone_name=zone_name,
        rr_name=rr_name,
        fqdn=norm_fqdn,
    )


def _check_unowned_ns_delegation(fqdn: str, zone: DNSZone, ns_records: Iterable[DNSRecord]) -> None:
    """Reject subdomain when parent hosted zone contains an NS delegation covering `fqdn` or any ancestor."""
    norm_fqdn = fqdn.strip().lower().rstrip(".")
    if norm_fqdn == zone.zone_name:
        return
    for rec in ns_records:
        if rec.record_type.upper() != "NS":
            continue
        rname = rec.name.strip().lower().rstrip(".")
        if not rname or rname == zone.zone_name:
            continue
        if norm_fqdn == rname or norm_fqdn.endswith("." + rname):
            raise DNSProviderError(
                "DNS_ZONE_DELEGATED_UNOWNED",
                f"子域 {rname} 在托管区 {zone.zone_name} 中存在 NS 委派，且当前凭据未持有委派子区权限",
                conflicts=[rec.to_summary()],
            )


def _alidns_percent_encode(value: str) -> str:
    return urllib.parse.quote(str(value), safe="-_.~")


def sign_alidns_rpc_v1(
    params: dict[str, str],
    access_key_secret: str,
    *,
    http_method: str = "POST",
) -> str:
    """Compute official AliDNS 2015-01-09 RPC HMAC-SHA1 signature."""
    sorted_items = sorted((str(k), str(v)) for k, v in params.items() if k != "Signature")
    canonical_query = "&".join(
        f"{_alidns_percent_encode(k)}={_alidns_percent_encode(v)}"
        for k, v in sorted_items
    )
    string_to_sign = (
        f"{http_method.upper()}&{_alidns_percent_encode('/')}&{_alidns_percent_encode(canonical_query)}"
    )
    signing_key = (access_key_secret + "&").encode("utf-8")
    digest = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha1).digest()
    return base64.b64encode(digest).decode("ascii")


def sign_tencentcloud_tc3(
    *,
    secret_id: str,
    secret_key: str,
    action: str,
    payload_bytes: bytes,
    timestamp: int,
    service: str = TENCENTCLOUD_DNSPOD_SERVICE,
    host: str = TENCENTCLOUD_DNSPOD_HOST,
    content_type: str = "application/json; charset=utf-8",
) -> str:
    """Compute official TencentCloud API v3 TC3-HMAC-SHA256 Authorization header."""
    date_str = datetime.fromtimestamp(int(timestamp), tz=timezone.utc).strftime("%Y-%m-%d")
    canonical_headers = (
        f"content-type:{content_type.lower()}\n"
        f"host:{host.lower()}\n"
        f"x-tc-action:{action.lower()}\n"
    )
    signed_headers = "content-type;host;x-tc-action"
    hashed_payload = hashlib.sha256(payload_bytes).hexdigest()
    canonical_request = (
        "POST\n"
        "/\n"
        "\n"
        f"{canonical_headers}\n"
        f"{signed_headers}\n"
        f"{hashed_payload}"
    )
    credential_scope = f"{date_str}/{service}/tc3_request"
    hashed_canonical = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    string_to_sign = (
        "TC3-HMAC-SHA256\n"
        f"{int(timestamp)}\n"
        f"{credential_scope}\n"
        f"{hashed_canonical}"
    )
    secret_date = hmac.new(
        ("TC3" + secret_key).encode("utf-8"),
        date_str.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    secret_service = hmac.new(secret_date, service.encode("utf-8"), hashlib.sha256).digest()
    secret_signing = hmac.new(secret_service, b"tc3_request", hashlib.sha256).digest()
    signature = hmac.new(
        secret_signing,
        string_to_sign.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return (
        f"TC3-HMAC-SHA256 Credential={secret_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )


# ---------------- Abstract Base Adapter ----------------


class DNSProviderAdapter(ABC):
    """Unified lightweight DNS provider adapter with ownership, conflict, and concurrency guards."""

    provider_name: str = ""
    _allowed_default_lines: frozenset[str] = frozenset({""})
    min_free_tier_ttl: int = 60

    def __init__(
        self,
        *,
        timeout: float = _DEFAULT_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], datetime] | None = None,
        max_pages: int = _MAX_PAGES,
        allow_low_ttl: bool = False,
    ) -> None:
        self._timeout = float(timeout)
        self._transport = transport
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._max_pages = max(1, int(max_pages))
        self._allow_low_ttl = bool(allow_low_ttl)

    def _validate_provider_ttl(self, ttl: int) -> int:
        valid_ttl = _validate_ttl(ttl)
        if valid_ttl < self.min_free_tier_ttl and not self._allow_low_ttl:
            raise DNSProviderError(
                "DNS_TTL_TOO_LOW",
                f"{self.provider_name} 免费/基础套餐要求 TTL 不少于 {self.min_free_tier_ttl} 秒（当前 {valid_ttl} 秒）；请将 TTL 调整为 >= {self.min_free_tier_ttl} 秒，或确认已开通付费套餐后显式启用低 TTL 覆盖",
            )
        return valid_ttl

    def _build_client(self) -> httpx.Client:
        kwargs: dict[str, Any] = {
            "timeout": self._timeout,
            "follow_redirects": False,
            "verify": True,
            "trust_env": False,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.Client(**kwargs)

    @abstractmethod
    def _secret_values(self) -> list[str]:
        ...

    @abstractmethod
    def _list_zones(self) -> list[tuple[str, str]]:
        """Return list of `(zone_id, zone_name)` for active hosted zones accessible to credentials."""

    @abstractmethod
    def _list_zone_ns_records(self, zone: DNSZone) -> list[DNSRecord]:
        """Return NS records inside `zone` to detect unowned subdomain delegations."""

    @abstractmethod
    def list_records(
        self,
        zone: DNSZone,
        fqdn: str,
        record_type: str | None = None,
    ) -> list[DNSRecord]:
        """List normalized DNS records matching exact `fqdn` (and optional `record_type`)."""

    @abstractmethod
    def _get_record_by_id(self, zone: DNSZone, record_id: str) -> DNSRecord | None:
        """Fetch a single exact record by `record_id`; return None if not found."""

    @abstractmethod
    def _create_record(
        self,
        zone: DNSZone,
        fqdn: str,
        record_type: str,
        value: str,
        *,
        ttl: int,
    ) -> DNSRecord:
        ...

    @abstractmethod
    def _update_record(
        self,
        zone: DNSZone,
        existing: DNSRecord,
        fqdn: str,
        record_type: str,
        value: str,
        *,
        ttl: int,
    ) -> DNSRecord:
        ...

    @abstractmethod
    def _delete_record_by_id(self, zone: DNSZone, record_id: str) -> None:
        ...

    def _safe_json(self, resp: httpx.Response) -> dict[str, Any]:
        if 300 <= resp.status_code < 400:
            raise DNSProviderError(
                "DNS_PROVIDER_ERROR",
                f"{self.provider_name} API 返回重定向 (HTTP {resp.status_code})，已按安全策略拒绝跟随",
                status_code=resp.status_code,
            )
        if len(resp.content) > _MAX_RESPONSE_BYTES:
            raise DNSProviderError(
                "DNS_PROVIDER_ERROR",
                f"{self.provider_name} API 响应体积超出安全上限",
                status_code=resp.status_code,
            )
        try:
            data = resp.json()
        except ValueError as exc:
            raise DNSProviderError(
                "DNS_PROVIDER_ERROR",
                f"{self.provider_name} API 返回非 JSON 响应 (HTTP {resp.status_code})",
                status_code=resp.status_code,
            ) from exc
        if not isinstance(data, dict):
            raise DNSProviderError(
                "DNS_PROVIDER_ERROR",
                f"{self.provider_name} API 返回结构异常 (HTTP {resp.status_code})",
                status_code=resp.status_code,
            )
        return data

    def _sanitize_msg(self, text: str) -> str:
        return sanitize_sensitive_text(text, self._secret_values())

    def verify_and_discover_zone(self, fqdn: str) -> DNSZone:
        """Verify credentials, confirm DNS record read permission, and discover longest authoritative hosted zone."""
        norm_fqdn = normalize_and_validate_fqdn(fqdn)
        zones = self._list_zones()
        zone = _select_longest_matching_zone(self.provider_name, norm_fqdn, zones)
        ns_records = self._list_zone_ns_records(zone)
        if norm_fqdn != zone.zone_name:
            _check_unowned_ns_delegation(norm_fqdn, zone, ns_records)
        return zone

    def _is_ambiguous_line(self, line: str) -> bool:
        cleaned = str(line or "").strip()
        if not cleaned:
            return False
        return cleaned not in self._allowed_default_lines and cleaned.lower() not in self._allowed_default_lines

    def upsert_address(
        self,
        zone: DNSZone,
        fqdn: str,
        record_type: Literal["A", "AAAA"],
        ip_value: str,
        *,
        owned_record_id: str = "",
        allow_takeover: bool = False,
        expected_previous_value: str | None = None,
        ttl: int = DEFAULT_DNS_TTL,
        pre_write_guard: Callable[[], None] | None = None,
    ) -> UpsertResult:
        """Ownership-checked, concurrency-safe A/AAAA upsert (never touches TXT or proxied records)."""
        norm_fqdn = normalize_and_validate_fqdn(fqdn)
        rtype = str(record_type or "").strip().upper()
        norm_ip = _normalize_ip_for_record(rtype, ip_value)
        valid_ttl = self._validate_provider_ttl(ttl)
        compute_rr_name(norm_fqdn, zone.zone_name)

        with acquire_dns_target_lock(self.provider_name, zone.zone_id, norm_fqdn, rtype):
            all_records = self.list_records(zone, norm_fqdn, record_type=None)

            # 1. CNAME conflict check (hard stop — never overwrite or coexist with CNAME)
            cname_recs = [r for r in all_records if r.record_type.upper() == "CNAME"]
            if cname_recs:
                raise DNSProviderError(
                    "DNS_RECORD_CONFLICT_CNAME",
                    f"域名 {norm_fqdn} 已存在 CNAME 记录，无法写入 {rtype} 记录，已停止写入",
                    conflicts=[r.to_summary() for r in cname_recs],
                )

            # 2. Cross-family Cloudflare proxied check (A AND AAAA on the same FQDN!):
            #    NEVER create or update either family when ANY same-name A/AAAA record is proxied=True.
            proxied_addr_recs = [
                r for r in all_records
                if r.record_type.upper() in {"A", "AAAA"} and r.proxied
            ]
            if proxied_addr_recs:
                raise DNSProviderError(
                    "DNS_RECORD_CONFLICT_PROXIED",
                    f"域名 {norm_fqdn} 存在已开启 Cloudflare 代理 (proxied=true) 的 A/AAAA 记录，禁止自动写入或关闭代理，已停止写入",
                    conflicts=[r.to_summary() for r in proxied_addr_recs],
                )

            # 3. Only inspect exact target type (NEVER modify or delete TXT records!)
            same_type = [r for r in all_records if r.record_type.upper() == rtype]

            # 4. Multiple same-type records -> hard conflict stop
            if len(same_type) > 1:
                raise DNSProviderError(
                    "DNS_RECORD_CONFLICT_MULTIPLE",
                    f"域名 {norm_fqdn} 存在 {len(same_type)} 条 {rtype} 记录（多记录/分线路冲突），已停止写入",
                    conflicts=[r.to_summary() for r in same_type],
                )

            # 5. No existing record -> invoke pre_write_guard right before create
            if not same_type:
                if pre_write_guard is not None:
                    pre_write_guard()
                created = self._create_record(zone, norm_fqdn, rtype, norm_ip, ttl=valid_ttl)
                return UpsertResult(action="created", record=created, previous_value=None, zone=zone)

            existing = same_type[0]

            # 6. Non-default split-horizon DNS line -> hard conflict stop
            if self._is_ambiguous_line(existing.line):
                raise DNSProviderError(
                    "DNS_RECORD_CONFLICT_LINE",
                    f"域名 {norm_fqdn} 的 {rtype} 记录使用非默认线路 ({existing.line})，存在线路歧义，已停止写入",
                    conflicts=[existing.to_summary()],
                )

            # 7. Ownership check
            is_owned = bool(owned_record_id and existing.record_id == str(owned_record_id))
            if not is_owned and not allow_takeover:
                raise DNSProviderError(
                    "DNS_RECORD_TAKEOVER_REQUIRED",
                    f"域名 {norm_fqdn} 已存在非本系统归属的 {rtype} 记录，需要管理员显式确认接管后方可更新",
                    conflicts=[existing.to_summary()],
                )

            # 8. Concurrent external modification check (read-before-write)
            existing_val = _try_normalize_ip(existing.value)
            if is_owned and expected_previous_value is not None and not allow_takeover:
                expected_norm = _try_normalize_ip(expected_previous_value)
                if existing_val != expected_norm:
                    raise DNSProviderError(
                        "DNS_RECORD_MODIFIED_EXTERNALLY",
                        f"域名 {norm_fqdn} 的受管 {rtype} 记录值已被外部修改（与上次记录值不符），已暂停写入并告警",
                        conflicts=[existing.to_summary()],
                    )

            # 9. Invoke pre_write_guard right before adopting/updating exact record_id
            if pre_write_guard is not None:
                pre_write_guard()

            # 10. Value unchanged -> no-op (also adopts record_id cleanly if allow_takeover=True)
            if existing_val == norm_ip:
                return UpsertResult(action="noop", record=existing, previous_value=existing_val, zone=zone)

            # 11. Update exact record_id
            updated = self._update_record(zone, existing, norm_fqdn, rtype, norm_ip, ttl=valid_ttl)
            return UpsertResult(action="updated", record=updated, previous_value=existing_val, zone=zone)

    def present_txt(
        self,
        zone: DNSZone,
        fqdn: str,
        value: str,
        *,
        ttl: int = DEFAULT_DNS_TTL,
    ) -> DNSRecord:
        """Create an exact `_acme-challenge.<fqdn>` TXT record (always creates a distinct record)."""
        challenge_fqdn = build_acme_challenge_fqdn(fqdn)
        clean_value = _validate_txt_value(value)
        valid_ttl = self._validate_provider_ttl(ttl)
        compute_rr_name(challenge_fqdn, zone.zone_name)

        with acquire_dns_target_lock(self.provider_name, zone.zone_id, challenge_fqdn, "TXT"):
            return self._create_record(zone, challenge_fqdn, "TXT", clean_value, ttl=valid_ttl)

    def cleanup_owned_txt(
        self,
        zone: DNSZone,
        fqdn: str,
        record_id: str,
        expected_value: str,
    ) -> bool:
        """Delete ONLY the exact owned `_acme-challenge.<fqdn>` TXT record matching fqdn, record_id, and expected_value."""
        raw_fqdn = str(fqdn or "").strip()
        if not raw_fqdn:
            raise DNSProviderError(
                "DNS_TXT_CLEANUP_MISMATCH",
                "cleanup_owned_txt 必须提供非空 fqdn，禁止省略目标主机名",
            )
        rid = str(record_id or "").strip()
        if not rid:
            raise DNSProviderError(
                "DNS_TXT_CLEANUP_MISMATCH",
                "cleanup_owned_txt 必须提供非空 record_id",
            )
        if not isinstance(expected_value, str) or not expected_value.strip():
            raise DNSProviderError(
                "DNS_TXT_CLEANUP_MISMATCH",
                "cleanup_owned_txt 必须提供非空 expected_value，禁止省略预期挑战值",
            )
        try:
            expected_challenge_fqdn = build_acme_challenge_fqdn(raw_fqdn)
        except ValueError as exc:
            raise DNSProviderError("DNS_TXT_CLEANUP_MISMATCH", "cleanup_owned_txt 目标域名格式无效") from exc
        compute_rr_name(expected_challenge_fqdn, zone.zone_name)

        with acquire_dns_target_lock(self.provider_name, zone.zone_id, expected_challenge_fqdn, "TXT"):
            rec = self._get_record_by_id(zone, rid)
            if rec is None:
                return False
            if str(rec.record_id).strip() != rid:
                raise DNSProviderError(
                    "DNS_TXT_CLEANUP_MISMATCH",
                    f"远端返回记录 ID ({rec.record_id}) 与待删除 record_id ({rid}) 不一致，拒绝删除",
                )
            if rec.record_type.upper() != "TXT":
                raise DNSProviderError(
                    "DNS_TXT_CLEANUP_MISMATCH",
                    f"拒绝删除非 TXT 记录 (record_id={rid}, type={rec.record_type})",
                )
            norm_name = rec.name.lower().rstrip(".")
            if norm_name != expected_challenge_fqdn:
                raise DNSProviderError(
                    "DNS_TXT_CLEANUP_MISMATCH",
                    f"TXT 记录主机名与目标 {expected_challenge_fqdn} 不匹配，拒绝删除 (record_id={rid})",
                )
            if _strip_txt_quotes(rec.value) != _strip_txt_quotes(expected_value):
                raise DNSProviderError(
                    "DNS_TXT_CLEANUP_MISMATCH",
                    f"TXT 记录内容与预期挑战值不匹配，拒绝删除 (record_id={rid})",
                )
            self._delete_record_by_id(zone, rid)
            return True


# ---------------- Provider 1: Cloudflare ----------------


class CloudflareDNSAdapter(DNSProviderAdapter):
    """Cloudflare API v4 adapter using scoped API Token (Bearer Auth)."""

    provider_name = "cloudflare"
    _allowed_default_lines = frozenset({"", "default"})
    min_free_tier_ttl = 60

    def __init__(
        self,
        api_token: str,
        *,
        timeout: float = _DEFAULT_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], datetime] | None = None,
        max_pages: int = _MAX_PAGES,
        allow_low_ttl: bool = False,
    ) -> None:
        super().__init__(
            timeout=timeout,
            transport=transport,
            clock=clock,
            max_pages=max_pages,
            allow_low_ttl=allow_low_ttl,
        )
        token = str(api_token or "").strip()
        if not token:
            raise DNSProviderError("DNS_CREDENTIALS_INVALID", "Cloudflare API Token 不能为空")
        self._api_token = token

    def _secret_values(self) -> list[str]:
        return [self._api_token]

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        allow_404: bool = False,
    ) -> dict[str, Any] | None:
        url = f"{CLOUDFLARE_API_BASE}{path}"
        headers = {
            "Authorization": f"Bearer {self._api_token}",
            "Accept": "application/json",
        }
        if json_body is not None:
            headers["Content-Type"] = "application/json"

        try:
            with self._build_client() as client:
                resp = client.request(method, url, params=params, json=json_body, headers=headers)
        except httpx.TimeoutException as exc:
            raise DNSProviderError("DNS_NETWORK_ERROR", "请求 Cloudflare API 超时") from exc
        except httpx.HTTPError as exc:
            raise DNSProviderError("DNS_NETWORK_ERROR", "连接 Cloudflare API 失败") from exc

        if allow_404 and resp.status_code == 404:
            return None
        if resp.status_code == 429:
            retry_after = _parse_retry_after(resp.headers.get("Retry-After"), now=self._clock())
            raise DNSProviderError(
                "DNS_RATE_LIMITED",
                "Cloudflare API 触发频率限制 (HTTP 429)",
                retry_after=retry_after,
                status_code=429,
            )
        if resp.status_code == 401:
            raise DNSProviderError("DNS_AUTH_FAILED", "Cloudflare API Token 认证失败 (HTTP 401)", status_code=401)
        if resp.status_code == 403:
            raise DNSProviderError("DNS_PERMISSION_DENIED", "Cloudflare API Token 权限不足 (HTTP 403)", status_code=403)

        data = self._safe_json(resp)
        if resp.status_code >= 400 or data.get("success") is False:
            errors = data.get("errors") if isinstance(data.get("errors"), list) else []
            first_code = errors[0].get("code") if errors and isinstance(errors[0], dict) else None
            if first_code in {6003, 6111, 9103, 9106, 9109}:
                raise DNSProviderError("DNS_AUTH_FAILED", f"Cloudflare API Token 无效 (code={first_code})", status_code=resp.status_code)
            if first_code in {10000, 10001}:
                raise DNSProviderError("DNS_PERMISSION_DENIED", f"Cloudflare API 权限不足 (code={first_code})", status_code=resp.status_code)
            if first_code == 971:
                retry_after = _parse_retry_after(resp.headers.get("Retry-After"), now=self._clock())
                raise DNSProviderError("DNS_RATE_LIMITED", "Cloudflare API 触发速率限制", retry_after=retry_after, status_code=resp.status_code)
            if allow_404 and first_code in {81044, 7003}:
                return None
            raise DNSProviderError(
                "DNS_PROVIDER_ERROR",
                f"Cloudflare API 请求失败 (HTTP {resp.status_code}, code={first_code or 'unknown'})",
                status_code=resp.status_code,
            )
        return data

    def _cf_pagination_finished(
        self,
        info: dict[str, Any],
        *,
        page: int,
        per_page: int,
        items_len: int,
        fetched_raw: int,
        resource: str,
    ) -> bool:
        raw_total_pages = info.get("total_pages")
        raw_total_count = info.get("total_count")
        total_pages = int(raw_total_pages) if isinstance(raw_total_pages, int) and not isinstance(raw_total_pages, bool) else None
        total_count = int(raw_total_count) if isinstance(raw_total_count, int) and not isinstance(raw_total_count, bool) else None

        has_more = False
        if total_pages is not None and total_pages > 0:
            has_more = page < total_pages
        elif total_count is not None and total_count >= 0:
            has_more = fetched_raw < total_count
        else:
            has_more = items_len >= per_page
        if total_count is not None and fetched_raw < total_count:
            has_more = True

        if not has_more:
            return True
        if items_len == 0 or page >= self._max_pages:
            raise DNSProviderError(
                "DNS_PAGINATION_TRUNCATED",
                f"Cloudflare {resource} 分页未读完（已达上限 {self._max_pages} 页），为防遗漏冲突记录已中止操作",
            )
        return False

    def _list_zones(self) -> list[tuple[str, str]]:
        zones: list[tuple[str, str]] = []
        per_page = 50
        fetched_raw = 0
        for page in range(1, self._max_pages + 1):
            data = self._request("GET", "/zones", params={"per_page": per_page, "page": page})
            if not data:
                break
            items = data.get("result") if isinstance(data.get("result"), list) else []
            fetched_raw += len(items)
            for item in items:
                if not isinstance(item, dict):
                    continue
                status = str(item.get("status") or "active").strip().lower()
                if status in {"deleted", "moved", "deactivated", "pending"}:
                    continue
                zid = str(item.get("id") or "").strip()
                zname = str(item.get("name") or "").strip().lower().rstrip(".")
                if zid and zname:
                    zones.append((zid, zname))
            info = data.get("result_info") if isinstance(data.get("result_info"), dict) else {}
            if self._cf_pagination_finished(
                info,
                page=page,
                per_page=per_page,
                items_len=len(items),
                fetched_raw=fetched_raw,
                resource="托管区列表",
            ):
                break
        return zones

    @staticmethod
    def _parse_cf_record(item: dict[str, Any], zone: DNSZone) -> DNSRecord:
        name = str(item.get("name") or "").strip().lower().rstrip(".")
        try:
            rr = compute_rr_name(name, zone.zone_name)
        except DNSProviderError:
            rr = name
        raw_ttl = item.get("ttl")
        ttl = int(raw_ttl) if isinstance(raw_ttl, int) and not isinstance(raw_ttl, bool) else DEFAULT_DNS_TTL
        return DNSRecord(
            record_id=str(item.get("id") or "").strip(),
            name=name,
            rr_name=rr,
            record_type=str(item.get("type") or "").strip().upper(),
            value=str(item.get("content") or "").strip(),
            ttl=ttl,
            proxied=bool(item.get("proxied", False)),
            line="",
            status="",
        )

    def _list_zone_ns_records(self, zone: DNSZone) -> list[DNSRecord]:
        out: list[DNSRecord] = []
        per_page = 100
        fetched_raw = 0
        for page in range(1, self._max_pages + 1):
            data = self._request(
                "GET",
                f"/zones/{urllib.parse.quote(zone.zone_id, safe='')}/dns_records",
                params={"type": "NS", "per_page": per_page, "page": page},
            )
            if not data:
                break
            items = data.get("result") if isinstance(data.get("result"), list) else []
            fetched_raw += len(items)
            for item in items:
                if isinstance(item, dict):
                    rec = self._parse_cf_record(item, zone)
                    if rec.record_type == "NS":
                        out.append(rec)
            info = data.get("result_info") if isinstance(data.get("result_info"), dict) else {}
            if self._cf_pagination_finished(
                info,
                page=page,
                per_page=per_page,
                items_len=len(items),
                fetched_raw=fetched_raw,
                resource="NS 委派记录",
            ):
                break
        return out

    def list_records(
        self,
        zone: DNSZone,
        fqdn: str,
        record_type: str | None = None,
    ) -> list[DNSRecord]:
        norm_fqdn = fqdn.strip().lower().rstrip(".")
        compute_rr_name(norm_fqdn, zone.zone_name)
        rtype = str(record_type).strip().upper() if record_type else None
        out: list[DNSRecord] = []
        per_page = 100
        fetched_raw = 0
        for page in range(1, self._max_pages + 1):
            params: dict[str, Any] = {"name": norm_fqdn, "per_page": per_page, "page": page}
            if rtype:
                params["type"] = rtype
            data = self._request(
                "GET",
                f"/zones/{urllib.parse.quote(zone.zone_id, safe='')}/dns_records",
                params=params,
            )
            if not data:
                break
            items = data.get("result") if isinstance(data.get("result"), list) else []
            fetched_raw += len(items)
            for item in items:
                if not isinstance(item, dict):
                    continue
                rec = self._parse_cf_record(item, zone)
                if rec.name != norm_fqdn:
                    continue
                if rtype and rec.record_type != rtype:
                    continue
                out.append(rec)
            info = data.get("result_info") if isinstance(data.get("result_info"), dict) else {}
            if self._cf_pagination_finished(
                info,
                page=page,
                per_page=per_page,
                items_len=len(items),
                fetched_raw=fetched_raw,
                resource="DNS 记录列表",
            ):
                break
        return out

    def _get_record_by_id(self, zone: DNSZone, record_id: str) -> DNSRecord | None:
        data = self._request(
            "GET",
            f"/zones/{urllib.parse.quote(zone.zone_id, safe='')}/dns_records/{urllib.parse.quote(record_id, safe='')}",
            allow_404=True,
        )
        if not data:
            return None
        res = data.get("result")
        if not isinstance(res, dict) or not res.get("id"):
            return None
        return self._parse_cf_record(res, zone)

    def _create_record(
        self,
        zone: DNSZone,
        fqdn: str,
        record_type: str,
        value: str,
        *,
        ttl: int,
    ) -> DNSRecord:
        body: dict[str, Any] = {
            "type": record_type.upper(),
            "name": fqdn,
            "content": value,
            "ttl": ttl,
        }
        if record_type.upper() in {"A", "AAAA"}:
            body["proxied"] = False
        data = self._request(
            "POST",
            f"/zones/{urllib.parse.quote(zone.zone_id, safe='')}/dns_records",
            json_body=body,
        )
        res = (data or {}).get("result")
        if not isinstance(res, dict) or not res.get("id"):
            raise DNSProviderError("DNS_PROVIDER_ERROR", "Cloudflare 创建记录响应缺少 record_id")
        return self._parse_cf_record(res, zone)

    def _update_record(
        self,
        zone: DNSZone,
        existing: DNSRecord,
        fqdn: str,
        record_type: str,
        value: str,
        *,
        ttl: int,
    ) -> DNSRecord:
        body: dict[str, Any] = {
            "type": record_type.upper(),
            "name": fqdn,
            "content": value,
            "ttl": ttl,
            "proxied": False,
        }
        data = self._request(
            "PATCH",
            f"/zones/{urllib.parse.quote(zone.zone_id, safe='')}/dns_records/{urllib.parse.quote(existing.record_id, safe='')}",
            json_body=body,
        )
        res = (data or {}).get("result")
        if not isinstance(res, dict) or not res.get("id"):
            raise DNSProviderError("DNS_PROVIDER_ERROR", "Cloudflare 更新记录响应缺少 record_id")
        return self._parse_cf_record(res, zone)

    def _delete_record_by_id(self, zone: DNSZone, record_id: str) -> None:
        self._request(
            "DELETE",
            f"/zones/{urllib.parse.quote(zone.zone_id, safe='')}/dns_records/{urllib.parse.quote(record_id, safe='')}",
            allow_404=True,
        )


# ---------------- Provider 2: Alibaba Cloud DNS (AliDNS 2015-01-09) ----------------


class AliDNSAdapter(DNSProviderAdapter):
    """Alibaba Cloud DNS OpenAPI 2015-01-09 adapter using canonical HMAC-SHA1 RPC signing."""

    provider_name = "alidns"
    _allowed_default_lines = frozenset({"", "default"})
    min_free_tier_ttl = 600

    def __init__(
        self,
        access_key_id: str,
        access_key_secret: str,
        *,
        timeout: float = _DEFAULT_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], datetime] | None = None,
        max_pages: int = _MAX_PAGES,
        allow_low_ttl: bool = False,
    ) -> None:
        super().__init__(
            timeout=timeout,
            transport=transport,
            clock=clock,
            max_pages=max_pages,
            allow_low_ttl=allow_low_ttl,
        )
        ak_id = str(access_key_id or "").strip()
        ak_sec = str(access_key_secret or "").strip()
        if not ak_id or not ak_sec:
            raise DNSProviderError("DNS_CREDENTIALS_INVALID", "阿里云 DNS 需要同时配置 AccessKeyId 与 AccessKeySecret")
        self._access_key_id = ak_id
        self._access_key_secret = ak_sec

    def _secret_values(self) -> list[str]:
        return [self._access_key_id, self._access_key_secret]

    def _rpc(
        self,
        action: str,
        params: dict[str, Any] | None = None,
        *,
        allow_not_found: bool = False,
    ) -> dict[str, Any] | None:
        now = self._clock().astimezone(timezone.utc)
        req_params: dict[str, str] = {
            "Action": action,
            "Format": "JSON",
            "Version": "2015-01-09",
            "AccessKeyId": self._access_key_id,
            "SignatureMethod": "HMAC-SHA1",
            "Timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "SignatureVersion": "1.0",
            "SignatureNonce": uuid.uuid4().hex,
        }
        if params:
            for k, v in params.items():
                if v is not None:
                    req_params[str(k)] = str(v)

        req_params["Signature"] = sign_alidns_rpc_v1(req_params, self._access_key_secret, http_method="POST")
        body = "&".join(
            f"{_alidns_percent_encode(k)}={_alidns_percent_encode(v)}"
            for k, v in sorted(req_params.items())
        ).encode("utf-8")

        try:
            with self._build_client() as client:
                resp = client.post(
                    ALIDNS_API_URL,
                    content=body,
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Accept": "application/json",
                    },
                )
        except httpx.TimeoutException as exc:
            raise DNSProviderError("DNS_NETWORK_ERROR", "请求阿里云 DNS API 超时") from exc
        except httpx.HTTPError as exc:
            raise DNSProviderError("DNS_NETWORK_ERROR", "连接阿里云 DNS API 失败") from exc

        if resp.status_code == 429:
            retry_after = _parse_retry_after(resp.headers.get("Retry-After"), now=now)
            raise DNSProviderError(
                "DNS_RATE_LIMITED",
                "阿里云 DNS API 触发频率限制 (HTTP 429)",
                retry_after=retry_after,
                status_code=429,
            )

        data = self._safe_json(resp)
        err_code = str(data.get("Code") or "").strip()
        if err_code or resp.status_code >= 400:
            if allow_not_found and err_code in {
                "DomainRecordNotFound",
                "InvalidRecordId.NotFound",
                "RecordNotFound",
            }:
                return None
            if err_code in {
                "InvalidAccessKeyId.NotFound",
                "SignatureDoesNotMatch",
                "IncompleteSignature",
                "InvalidTimeStamp.Expired",
            } or resp.status_code == 401:
                raise DNSProviderError(
                    "DNS_AUTH_FAILED",
                    f"阿里云 DNS 鉴权失败 ({err_code or resp.status_code})",
                    status_code=resp.status_code,
                )
            if err_code.startswith("Forbidden") or err_code in {
                "NoPermission",
                "DomainRecordNotBelongToUser",
            } or resp.status_code == 403:
                raise DNSProviderError(
                    "DNS_PERMISSION_DENIED",
                    f"阿里云 DNS RAM 权限不足 ({err_code or resp.status_code})",
                    status_code=resp.status_code,
                )
            if "Throttling" in err_code or "FlowControl" in err_code:
                retry_after = _parse_retry_after(resp.headers.get("Retry-After"), now=now)
                raise DNSProviderError(
                    "DNS_RATE_LIMITED",
                    f"阿里云 DNS API 限流 ({err_code})",
                    retry_after=retry_after,
                    status_code=resp.status_code,
                )
            raise DNSProviderError(
                "DNS_PROVIDER_ERROR",
                f"阿里云 DNS API 请求失败 ({err_code or f'HTTP {resp.status_code}'})",
                status_code=resp.status_code,
            )
        return data

    def _ali_pagination_finished(
        self,
        *,
        total_count: int,
        page: int,
        items_len: int,
        fetched_raw: int,
        resource: str,
    ) -> bool:
        if total_count <= 0 or fetched_raw >= total_count:
            return True
        if items_len == 0 or page >= self._max_pages:
            raise DNSProviderError(
                "DNS_PAGINATION_TRUNCATED",
                f"阿里云 DNS {resource} 分页未读完（已读 {fetched_raw}/{total_count}，上限 {self._max_pages} 页），为防遗漏冲突记录已中止操作",
            )
        return False

    def _list_zones(self) -> list[tuple[str, str]]:
        zones: list[tuple[str, str]] = []
        page_size = 100
        fetched_raw = 0
        for page in range(1, self._max_pages + 1):
            data = self._rpc("DescribeDomains", {"PageNumber": page, "PageSize": page_size})
            if not data:
                break
            domains_wrap = data.get("Domains") if isinstance(data.get("Domains"), dict) else {}
            items = domains_wrap.get("Domain") if isinstance(domains_wrap.get("Domain"), list) else []
            fetched_raw += len(items)
            for item in items:
                if not isinstance(item, dict):
                    continue
                zid = str(item.get("DomainId") or item.get("DomainName") or "").strip()
                zname = str(item.get("DomainName") or "").strip().lower().rstrip(".")
                if zid and zname:
                    zones.append((zid, zname))
            total = int(data.get("TotalCount") if data.get("TotalCount") is not None else fetched_raw)
            if self._ali_pagination_finished(
                total_count=total,
                page=page,
                items_len=len(items),
                fetched_raw=fetched_raw,
                resource="域名列表",
            ):
                break
        return zones

    @staticmethod
    def _parse_ali_record(item: dict[str, Any], zone: DNSZone) -> DNSRecord:
        rr = str(item.get("RR") or "@").strip().lower()
        name = compose_fqdn(rr, zone.zone_name)
        raw_ttl = item.get("TTL")
        try:
            ttl = int(raw_ttl) if raw_ttl is not None else DEFAULT_DNS_TTL
        except (TypeError, ValueError):
            ttl = DEFAULT_DNS_TTL
        return DNSRecord(
            record_id=str(item.get("RecordId") or "").strip(),
            name=name,
            rr_name=rr or "@",
            record_type=str(item.get("Type") or "").strip().upper(),
            value=str(item.get("Value") or "").strip(),
            ttl=ttl,
            proxied=False,
            line=str(item.get("Line") or "default").strip(),
            status=str(item.get("Status") or "").strip(),
        )

    def _list_zone_ns_records(self, zone: DNSZone) -> list[DNSRecord]:
        out: list[DNSRecord] = []
        page_size = 100
        fetched_raw = 0
        for page in range(1, self._max_pages + 1):
            data = self._rpc(
                "DescribeDomainRecords",
                {
                    "DomainName": zone.zone_name,
                    "Type": "NS",
                    "PageNumber": page,
                    "PageSize": page_size,
                },
            )
            if not data:
                break
            recs_wrap = data.get("DomainRecords") if isinstance(data.get("DomainRecords"), dict) else {}
            items = recs_wrap.get("Record") if isinstance(recs_wrap.get("Record"), list) else []
            fetched_raw += len(items)
            for item in items:
                if isinstance(item, dict):
                    rec = self._parse_ali_record(item, zone)
                    if rec.record_type == "NS":
                        out.append(rec)
            total = int(data.get("TotalCount") if data.get("TotalCount") is not None else fetched_raw)
            if self._ali_pagination_finished(
                total_count=total,
                page=page,
                items_len=len(items),
                fetched_raw=fetched_raw,
                resource="NS 委派记录",
            ):
                break
        return out

    def list_records(
        self,
        zone: DNSZone,
        fqdn: str,
        record_type: str | None = None,
    ) -> list[DNSRecord]:
        norm_fqdn = fqdn.strip().lower().rstrip(".")
        expected_rr = compute_rr_name(norm_fqdn, zone.zone_name)
        rtype = str(record_type).strip().upper() if record_type else None
        out: list[DNSRecord] = []
        page_size = 100
        fetched_raw = 0
        for page in range(1, self._max_pages + 1):
            params: dict[str, Any] = {
                "DomainName": zone.zone_name,
                "RRKeyWord": expected_rr,
                "PageNumber": page,
                "PageSize": page_size,
            }
            if rtype:
                params["Type"] = rtype
            data = self._rpc("DescribeDomainRecords", params)
            if not data:
                break
            recs_wrap = data.get("DomainRecords") if isinstance(data.get("DomainRecords"), dict) else {}
            items = recs_wrap.get("Record") if isinstance(recs_wrap.get("Record"), list) else []
            fetched_raw += len(items)
            for item in items:
                if not isinstance(item, dict):
                    continue
                rec = self._parse_ali_record(item, zone)
                # Strict exact RR/name match (RRKeyWord is substring-based on AliDNS!)
                if rec.name != norm_fqdn or rec.rr_name != expected_rr:
                    continue
                if rtype and rec.record_type != rtype:
                    continue
                out.append(rec)
            total = int(data.get("TotalCount") if data.get("TotalCount") is not None else fetched_raw)
            if self._ali_pagination_finished(
                total_count=total,
                page=page,
                items_len=len(items),
                fetched_raw=fetched_raw,
                resource="解析记录列表",
            ):
                break
        return out

    def _get_record_by_id(self, zone: DNSZone, record_id: str) -> DNSRecord | None:
        data = self._rpc("DescribeDomainRecordInfo", {"RecordId": record_id}, allow_not_found=True)
        if not data or not data.get("RecordId"):
            return None
        dname = str(data.get("DomainName") or "").strip().lower().rstrip(".")
        if dname and dname != zone.zone_name:
            return None
        return self._parse_ali_record(data, zone)

    def _create_record(
        self,
        zone: DNSZone,
        fqdn: str,
        record_type: str,
        value: str,
        *,
        ttl: int,
    ) -> DNSRecord:
        rr = compute_rr_name(fqdn, zone.zone_name)
        data = self._rpc(
            "AddDomainRecord",
            {
                "DomainName": zone.zone_name,
                "RR": rr,
                "Type": record_type.upper(),
                "Value": value,
                "TTL": ttl,
                "Line": "default",
            },
        )
        rid = str((data or {}).get("RecordId") or "").strip()
        if not rid:
            raise DNSProviderError("DNS_PROVIDER_ERROR", "阿里云 DNS 创建记录响应缺少 RecordId")
        return DNSRecord(
            record_id=rid,
            name=fqdn,
            rr_name=rr,
            record_type=record_type.upper(),
            value=value,
            ttl=ttl,
            proxied=False,
            line="default",
            status="ENABLE",
        )

    def _update_record(
        self,
        zone: DNSZone,
        existing: DNSRecord,
        fqdn: str,
        record_type: str,
        value: str,
        *,
        ttl: int,
    ) -> DNSRecord:
        rr = compute_rr_name(fqdn, zone.zone_name)
        line = existing.line or "default"
        data = self._rpc(
            "UpdateDomainRecord",
            {
                "RecordId": existing.record_id,
                "RR": rr,
                "Type": record_type.upper(),
                "Value": value,
                "TTL": ttl,
                "Line": line,
            },
        )
        rid = str((data or {}).get("RecordId") or existing.record_id).strip()
        return DNSRecord(
            record_id=rid,
            name=fqdn,
            rr_name=rr,
            record_type=record_type.upper(),
            value=value,
            ttl=ttl,
            proxied=False,
            line=line,
            status=existing.status or "ENABLE",
        )

    def _delete_record_by_id(self, zone: DNSZone, record_id: str) -> None:
        self._rpc("DeleteDomainRecord", {"RecordId": record_id}, allow_not_found=True)


# ---------------- Provider 3: TencentCloud DNSPod (TC3-HMAC-SHA256, 2021-03-23) ----------------


class TencentCloudDNSAdapter(DNSProviderAdapter):
    """TencentCloud DNSPod API v3 (2021-03-23) adapter using TC3-HMAC-SHA256 signing.

    Explicitly uses TencentCloud SecretId + SecretKey (NOT legacy DNSPod id,token).
    """

    provider_name = "tencentcloud"
    _allowed_default_lines = frozenset({"", "默认", "default"})
    min_free_tier_ttl = 600

    def __init__(
        self,
        secret_id: str,
        secret_key: str,
        *,
        timeout: float = _DEFAULT_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], datetime] | None = None,
        max_pages: int = _MAX_PAGES,
        allow_low_ttl: bool = False,
    ) -> None:
        super().__init__(
            timeout=timeout,
            transport=transport,
            clock=clock,
            max_pages=max_pages,
            allow_low_ttl=allow_low_ttl,
        )
        sid = str(secret_id or "").strip()
        skey = str(secret_key or "").strip()
        if not sid or not skey:
            raise DNSProviderError("DNS_CREDENTIALS_INVALID", "腾讯云 DNSPod 需要同时配置 SecretId 与 SecretKey")
        if "," in sid:
            raise DNSProviderError("DNS_CREDENTIALS_INVALID", "请填写腾讯云 API SecretId/SecretKey，不支持旧版 DNSPod Token 格式")
        self._secret_id = sid
        self._secret_key = skey

    def _secret_values(self) -> list[str]:
        return [self._secret_id, self._secret_key]

    def _call(
        self,
        action: str,
        payload: dict[str, Any],
        *,
        allow_no_records: bool = False,
    ) -> dict[str, Any] | None:
        now = self._clock().astimezone(timezone.utc)
        ts = int(now.timestamp())
        content_type = "application/json; charset=utf-8"
        body_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        auth_header = sign_tencentcloud_tc3(
            secret_id=self._secret_id,
            secret_key=self._secret_key,
            action=action,
            payload_bytes=body_bytes,
            timestamp=ts,
            content_type=content_type,
        )
        headers = {
            "Authorization": auth_header,
            "Content-Type": content_type,
            "Host": TENCENTCLOUD_DNSPOD_HOST,
            "X-TC-Action": action,
            "X-TC-Timestamp": str(ts),
            "X-TC-Version": TENCENTCLOUD_DNSPOD_VERSION,
        }

        try:
            with self._build_client() as client:
                resp = client.post(TENCENTCLOUD_DNSPOD_URL, content=body_bytes, headers=headers)
        except httpx.TimeoutException as exc:
            raise DNSProviderError("DNS_NETWORK_ERROR", "请求腾讯云 DNSPod API 超时") from exc
        except httpx.HTTPError as exc:
            raise DNSProviderError("DNS_NETWORK_ERROR", "连接腾讯云 DNSPod API 失败") from exc

        if resp.status_code == 429:
            retry_after = _parse_retry_after(resp.headers.get("Retry-After"), now=now)
            raise DNSProviderError(
                "DNS_RATE_LIMITED",
                "腾讯云 DNSPod API 触发频率限制 (HTTP 429)",
                retry_after=retry_after,
                status_code=429,
            )

        data = self._safe_json(resp)
        body_resp = data.get("Response")
        if not isinstance(body_resp, dict):
            raise DNSProviderError(
                "DNS_PROVIDER_ERROR",
                f"腾讯云 DNSPod API 响应结构异常 (HTTP {resp.status_code})",
                status_code=resp.status_code,
            )
        err_obj = body_resp.get("Error")
        if isinstance(err_obj, dict) and err_obj.get("Code"):
            err_code = str(err_obj["Code"]).strip()
            if allow_no_records and err_code in {
                "ResourceNotFound.NoDataOfRecord",
                "InvalidParameter.RecordIdInvalid",
            }:
                return None
            if err_code.startswith("AuthFailure"):
                raise DNSProviderError(
                    "DNS_AUTH_FAILED",
                    f"腾讯云 DNSPod 鉴权失败 ({err_code})",
                    status_code=resp.status_code,
                )
            if err_code.startswith("UnauthorizedOperation"):
                raise DNSProviderError(
                    "DNS_PERMISSION_DENIED",
                    f"腾讯云 DNSPod CAM 权限不足 ({err_code})",
                    status_code=resp.status_code,
                )
            if err_code.startswith("RequestLimitExceeded") or err_code.startswith("LimitExceeded"):
                retry_after = _parse_retry_after(resp.headers.get("Retry-After"), now=now)
                raise DNSProviderError(
                    "DNS_RATE_LIMITED",
                    f"腾讯云 DNSPod API 触发限流 ({err_code})",
                    retry_after=retry_after,
                    status_code=resp.status_code,
                )
            raise DNSProviderError(
                "DNS_PROVIDER_ERROR",
                f"腾讯云 DNSPod API 请求失败 ({err_code})",
                status_code=resp.status_code,
            )
        if resp.status_code >= 400:
            raise DNSProviderError(
                "DNS_PROVIDER_ERROR",
                f"腾讯云 DNSPod API 返回 HTTP {resp.status_code}",
                status_code=resp.status_code,
            )
        return body_resp

    def _tc_pagination_finished(
        self,
        *,
        total_count: int,
        page_idx: int,
        items_len: int,
        fetched_raw: int,
        resource: str,
    ) -> bool:
        if total_count <= 0 or fetched_raw >= total_count:
            return True
        if items_len == 0 or page_idx + 1 >= self._max_pages:
            raise DNSProviderError(
                "DNS_PAGINATION_TRUNCATED",
                f"腾讯云 DNSPod {resource} 分页未读完（已读 {fetched_raw}/{total_count}，上限 {self._max_pages} 页），为防遗漏冲突记录已中止操作",
            )
        return False

    def _list_zones(self) -> list[tuple[str, str]]:
        zones: list[tuple[str, str]] = []
        limit = 100
        fetched_raw = 0
        expected_total: int | None = None
        for page in range(self._max_pages):
            offset = page * limit
            resp = self._call("DescribeDomainList", {"Offset": offset, "Limit": limit})
            if not resp:
                if expected_total is not None and fetched_raw < expected_total:
                    raise DNSProviderError(
                        "DNS_PAGINATION_TRUNCATED",
                        f"腾讯云 DNSPod 域名列表 分页提前返回无数据（已读 {fetched_raw}/{expected_total}），为防遗漏托管区已中止操作",
                    )
                break
            items = resp.get("DomainList") if isinstance(resp.get("DomainList"), list) else []
            fetched_raw += len(items)
            for item in items:
                if not isinstance(item, dict):
                    continue
                status = str(item.get("Status") or "ENABLE").strip().upper()
                if status in {"PAUSE", "SPAM"}:
                    continue
                zid = str(item.get("DomainId") or item.get("Name") or "").strip()
                zname = str(item.get("Name") or "").strip().lower().rstrip(".")
                if zid and zname:
                    zones.append((zid, zname))
            count_info = resp.get("DomainCountInfo") if isinstance(resp.get("DomainCountInfo"), dict) else {}
            if count_info.get("AllTotal") is not None:
                total = int(count_info["AllTotal"])
                expected_total = max(expected_total or 0, total)
            else:
                total = expected_total if expected_total is not None else fetched_raw
            effective_total = max(expected_total or 0, total)
            if self._tc_pagination_finished(
                total_count=effective_total,
                page_idx=page,
                items_len=len(items),
                fetched_raw=fetched_raw,
                resource="域名列表",
            ):
                break
        return zones

    @staticmethod
    def _parse_tc_record(item: dict[str, Any], zone: DNSZone) -> DNSRecord:
        rr = str(item.get("Name") or item.get("SubDomain") or "@").strip().lower()
        name = compose_fqdn(rr, zone.zone_name)
        raw_ttl = item.get("TTL")
        try:
            ttl = int(raw_ttl) if raw_ttl is not None else DEFAULT_DNS_TTL
        except (TypeError, ValueError):
            ttl = DEFAULT_DNS_TTL
        rid = str(item.get("RecordId") or item.get("Id") or "").strip()
        rtype = str(item.get("Type") or item.get("RecordType") or "").strip().upper()
        line = str(item.get("Line") or item.get("RecordLine") or "默认").strip()
        return DNSRecord(
            record_id=rid,
            name=name,
            rr_name=rr or "@",
            record_type=rtype,
            value=str(item.get("Value") or "").strip(),
            ttl=ttl,
            proxied=False,
            line=line,
            status=str(item.get("Status") or "").strip(),
        )

    def _list_zone_ns_records(self, zone: DNSZone) -> list[DNSRecord]:
        out: list[DNSRecord] = []
        limit = 100
        fetched_raw = 0
        expected_total: int | None = None
        for page in range(self._max_pages):
            offset = page * limit
            resp = self._call(
                "DescribeRecordList",
                {"Domain": zone.zone_name, "RecordType": "NS", "Offset": offset, "Limit": limit},
                allow_no_records=True,
            )
            if not resp:
                if expected_total is not None and fetched_raw < expected_total:
                    raise DNSProviderError(
                        "DNS_PAGINATION_TRUNCATED",
                        f"腾讯云 DNSPod NS 委派记录 分页提前返回无数据（已读 {fetched_raw}/{expected_total}），为防遗漏委派冲突已中止操作",
                    )
                break
            items = resp.get("RecordList") if isinstance(resp.get("RecordList"), list) else []
            fetched_raw += len(items)
            for item in items:
                if isinstance(item, dict):
                    rec = self._parse_tc_record(item, zone)
                    if rec.record_type == "NS":
                        out.append(rec)
            count_info = resp.get("RecordCountInfo") if isinstance(resp.get("RecordCountInfo"), dict) else {}
            if count_info.get("TotalCount") is not None:
                total = int(count_info["TotalCount"])
                expected_total = max(expected_total or 0, total)
            else:
                total = expected_total if expected_total is not None else fetched_raw
            effective_total = max(expected_total or 0, total)
            if self._tc_pagination_finished(
                total_count=effective_total,
                page_idx=page,
                items_len=len(items),
                fetched_raw=fetched_raw,
                resource="NS 委派记录",
            ):
                break
        return out

    def list_records(
        self,
        zone: DNSZone,
        fqdn: str,
        record_type: str | None = None,
    ) -> list[DNSRecord]:
        norm_fqdn = fqdn.strip().lower().rstrip(".")
        expected_rr = compute_rr_name(norm_fqdn, zone.zone_name)
        rtype = str(record_type).strip().upper() if record_type else None
        out: list[DNSRecord] = []
        limit = 100
        fetched_raw = 0
        expected_total: int | None = None
        for page in range(self._max_pages):
            offset = page * limit
            req: dict[str, Any] = {
                "Domain": zone.zone_name,
                "Subdomain": expected_rr,
                "Offset": offset,
                "Limit": limit,
            }
            if rtype:
                req["RecordType"] = rtype
            resp = self._call("DescribeRecordList", req, allow_no_records=True)
            if not resp:
                if expected_total is not None and fetched_raw < expected_total:
                    raise DNSProviderError(
                        "DNS_PAGINATION_TRUNCATED",
                        f"腾讯云 DNSPod 解析记录列表 分页提前返回无数据（已读 {fetched_raw}/{expected_total}），为防遗漏冲突记录已中止操作",
                    )
                break
            items = resp.get("RecordList") if isinstance(resp.get("RecordList"), list) else []
            fetched_raw += len(items)
            for item in items:
                if not isinstance(item, dict):
                    continue
                rec = self._parse_tc_record(item, zone)
                if rec.name != norm_fqdn or rec.rr_name != expected_rr:
                    continue
                if rtype and rec.record_type != rtype:
                    continue
                out.append(rec)
            count_info = resp.get("RecordCountInfo") if isinstance(resp.get("RecordCountInfo"), dict) else {}
            if count_info.get("TotalCount") is not None:
                total = int(count_info["TotalCount"])
                expected_total = max(expected_total or 0, total)
            else:
                total = expected_total if expected_total is not None else fetched_raw
            effective_total = max(expected_total or 0, total)
            if self._tc_pagination_finished(
                total_count=effective_total,
                page_idx=page,
                items_len=len(items),
                fetched_raw=fetched_raw,
                resource="解析记录列表",
            ):
                break
        return out

    @staticmethod
    def _parse_record_id_int(record_id: str) -> int:
        try:
            val = int(str(record_id).strip())
        except ValueError as exc:
            raise DNSProviderError("DNS_PROVIDER_ERROR", "腾讯云 DNSPod RecordId 必须为数字") from exc
        if val <= 0:
            raise DNSProviderError("DNS_PROVIDER_ERROR", "腾讯云 DNSPod RecordId 无效")
        return val

    def _get_record_by_id(self, zone: DNSZone, record_id: str) -> DNSRecord | None:
        rid_int = self._parse_record_id_int(record_id)
        resp = self._call(
            "DescribeRecord",
            {"Domain": zone.zone_name, "RecordId": rid_int},
            allow_no_records=True,
        )
        if not resp:
            return None
        info = resp.get("RecordInfo")
        if not isinstance(info, dict):
            return None
        return self._parse_tc_record(info, zone)

    def _create_record(
        self,
        zone: DNSZone,
        fqdn: str,
        record_type: str,
        value: str,
        *,
        ttl: int,
    ) -> DNSRecord:
        rr = compute_rr_name(fqdn, zone.zone_name)
        resp = self._call(
            "CreateRecord",
            {
                "Domain": zone.zone_name,
                "SubDomain": rr,
                "RecordType": record_type.upper(),
                "RecordLine": "默认",
                "Value": value,
                "TTL": ttl,
            },
        )
        rid = str((resp or {}).get("RecordId") or "").strip()
        if not rid:
            raise DNSProviderError("DNS_PROVIDER_ERROR", "腾讯云 DNSPod 创建记录响应缺少 RecordId")
        return DNSRecord(
            record_id=rid,
            name=fqdn,
            rr_name=rr,
            record_type=record_type.upper(),
            value=value,
            ttl=ttl,
            proxied=False,
            line="默认",
            status="ENABLE",
        )

    def _update_record(
        self,
        zone: DNSZone,
        existing: DNSRecord,
        fqdn: str,
        record_type: str,
        value: str,
        *,
        ttl: int,
    ) -> DNSRecord:
        rr = compute_rr_name(fqdn, zone.zone_name)
        rid_int = self._parse_record_id_int(existing.record_id)
        line = existing.line or "默认"
        resp = self._call(
            "ModifyRecord",
            {
                "Domain": zone.zone_name,
                "RecordId": rid_int,
                "SubDomain": rr,
                "RecordType": record_type.upper(),
                "RecordLine": line,
                "Value": value,
                "TTL": ttl,
            },
        )
        rid = str((resp or {}).get("RecordId") or existing.record_id).strip()
        return DNSRecord(
            record_id=rid,
            name=fqdn,
            rr_name=rr,
            record_type=record_type.upper(),
            value=value,
            ttl=ttl,
            proxied=False,
            line=line,
            status=existing.status or "ENABLE",
        )

    def _delete_record_by_id(self, zone: DNSZone, record_id: str) -> None:
        rid_int = self._parse_record_id_int(record_id)
        self._call(
            "DeleteRecord",
            {"Domain": zone.zone_name, "RecordId": rid_int},
            allow_no_records=True,
        )


# ---------------- Factory & Read-Only Verify/Preview Helper ----------------


def create_dns_provider_adapter(
    provider: str,
    credentials: dict[str, Any],
    *,
    timeout: float = _DEFAULT_TIMEOUT,
    transport: httpx.BaseTransport | None = None,
    clock: Callable[[], datetime] | None = None,
    max_pages: int = _MAX_PAGES,
    allow_low_ttl: bool = False,
) -> DNSProviderAdapter:
    """Instantiate one of the 3 pinned DNS provider adapters from stored credentials."""
    prov = str(provider or "").strip().lower()
    creds = credentials if isinstance(credentials, dict) else {}
    if prov == "cloudflare":
        return CloudflareDNSAdapter(
            api_token=str(creds.get("api_token") or ""),
            timeout=timeout,
            transport=transport,
            clock=clock,
            max_pages=max_pages,
            allow_low_ttl=allow_low_ttl,
        )
    if prov == "alidns":
        return AliDNSAdapter(
            access_key_id=str(creds.get("access_key_id") or ""),
            access_key_secret=str(creds.get("access_key_secret") or ""),
            timeout=timeout,
            transport=transport,
            clock=clock,
            max_pages=max_pages,
            allow_low_ttl=allow_low_ttl,
        )
    if prov == "tencentcloud":
        return TencentCloudDNSAdapter(
            secret_id=str(creds.get("secret_id") or ""),
            secret_key=str(creds.get("secret_key") or ""),
            timeout=timeout,
            transport=transport,
            clock=clock,
            max_pages=max_pages,
            allow_low_ttl=allow_low_ttl,
        )
    raise DNSProviderError("DNS_CREDENTIALS_INVALID", f"不支持的 DNS 服务商: {prov or 'empty'}")


def preview_dns_provider_for_fqdn(
    adapter: DNSProviderAdapter,
    fqdn: str,
    *,
    families: Iterable[str] = ("ipv4", "ipv6"),
    owned_record_ids: dict[str, str] | None = None,
    owned_zone_ids: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Strictly read-only permission check, zone discovery, and conflict preview (ZERO DNS writes)."""
    norm_fqdn = normalize_and_validate_fqdn(fqdn)
    zone = adapter.verify_and_discover_zone(norm_fqdn)
    records = adapter.list_records(zone, norm_fqdn, record_type=None)
    owned = owned_record_ids or {}
    owned_zones = owned_zone_ids or {}

    cname_recs = [r for r in records if r.record_type.upper() == "CNAME"]
    proxied_addr_recs = [
        r for r in records
        if r.record_type.upper() in {"A", "AAAA"} and r.proxied
    ]
    family_previews: dict[str, Any] = {}
    for fam in ("ipv4", "ipv6"):
        if fam not in set(families):
            continue
        rtype = "A" if fam == "ipv4" else "AAAA"
        same = [r for r in records if r.record_type.upper() == rtype]
        owned_id = str(owned.get(fam) or "").strip()
        owned_zid = str(owned_zones.get(fam) or "").strip()
        zone_matches = (not owned_zones) or (owned_zid == zone.zone_id)

        conflict_code = ""
        takeover_required = False
        conflicts: list[dict[str, Any]] = []
        is_owned = False

        if cname_recs:
            conflict_code = "DNS_RECORD_CONFLICT_CNAME"
            conflicts = [r.to_summary() for r in cname_recs]
        elif proxied_addr_recs:
            # Cloudflare same-name proxy rule: ANY proxied A or AAAA blocks BOTH families!
            conflict_code = "DNS_RECORD_CONFLICT_PROXIED"
            conflicts = [r.to_summary() for r in proxied_addr_recs]
        elif len(same) > 1:
            conflict_code = "DNS_RECORD_CONFLICT_MULTIPLE"
            conflicts = [r.to_summary() for r in same]
        elif len(same) == 1:
            rec = same[0]
            if adapter._is_ambiguous_line(rec.line):
                conflict_code = "DNS_RECORD_CONFLICT_LINE"
                conflicts = [rec.to_summary()]
            elif owned_id and zone_matches and rec.record_id == owned_id:
                is_owned = True
            else:
                conflict_code = "DNS_RECORD_TAKEOVER_REQUIRED"
                takeover_required = True
                conflicts = [rec.to_summary()]

        family_previews[fam] = {
            "record_type": rtype,
            "existing_count": len(same),
            "existing_records": [r.to_summary() for r in same],
            "owned": is_owned,
            "takeover_required": takeover_required,
            "conflict_code": conflict_code,
            "conflicts": conflicts,
        }

    return {
        "ok": True,
        "read_only": True,
        "provider": adapter.provider_name,
        "fqdn": norm_fqdn,
        "zone": zone.to_summary(),
        "records": [r.to_summary() for r in records],
        "has_cname_conflict": len(cname_recs) > 0,
        "has_proxied_conflict": len(proxied_addr_recs) > 0,
        "families_preview": family_previews,
    }
