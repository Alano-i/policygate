"""Built-in RFC 8555 ACME v2 DNS-01 Certificate Engine for Mode B Managed Remote Access.

Zero new sidecars; built purely on PyCA `cryptography`, `httpx`, stdlib, and Phase 2A DNS adapters.
Security invariants:
- Strictly pinned official Let's Encrypt v2 Staging & Production directory URLs (anti-SSRF);
  redirects disabled (`follow_redirects=False`), TLS verified (`verify=True`), env proxies
  ignored (`trust_env=False`), and every ACME resource URL pinned to the directory origin.
- Physical isolation between `SECRETS_DIR/remote-access/acme/staging/` and `production/` (`0700`/`0600`).
  Staging certificates are STRICTLY FORBIDDEN from gateway staging, installation, or production publish
  (`RA_ACME_STAGING_CERT_FORBIDDEN`).
- Independent ECDSA P-256 account key and fresh per-issuance ECDSA P-256 site private key (never reused).
- Single-FQDN issuance only (wildcards forbidden), explicit `tos_accepted=True`, full X.509 validation
  (leaf first, public key match, exact DNS SAN, serverAuth EKU, validity window, chain linkage).
- Cross-thread + cross-process `(environment, fqdn)` lock prevents duplicate concurrent orders.
- Persistent exponential backoff (15m -> 24h, honoring longer `Retry-After`) that CANNOT be bypassed
  by manual triggers, plus persistent circuit breaker for auth/CAA/policy errors.
- Crash-recoverable `pending_txt_cleanups.json` written BEFORE DNS propagation wait and cleaned via
  Phase 2A `cleanup_owned_txt` in `finally` and on startup/background/manual recovery.
- Delivery failure after successful issuance retains the local immutable cert generation and retries
  gateway delivery via UDS `install-managed` WITHOUT placing duplicate ACME orders.
- Strictly decoupled from DDNS: functions normally even when DDNS is `paused_unverified_wan`.
"""
from __future__ import annotations

import base64
import contextlib
import email.utils
import hashlib
import json
import logging
import os
import secrets
import shutil
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Literal

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .dns_providers import (
    DEFAULT_DNS_TTL,
    DNSProviderAdapter,
    DNSProviderError,
    DNSZone,
    build_acme_challenge_fqdn,
    compute_rr_name,
    create_dns_provider_adapter,
)
from .remote_access import (
    ERROR_CODE_MESSAGES,
    RemoteAccessError,
    _fsync_dir,
    atomic_write_private_bytes,
    atomic_write_private_json,
    ensure_private_dir,
    gateway_status_is_ready,
    normalize_and_validate_fqdn,
    parse_utc_iso,
    sanitize_sensitive_text,
)

logger = logging.getLogger("policy-panel.acme")

ACMEEnvironment = Literal["staging", "production"]
SUPPORTED_ACME_ENVIRONMENTS: frozenset[str] = frozenset({"staging", "production"})

# Strictly pinned official Let's Encrypt v2 directory URLs (NEVER user-configurable)
LETSENCRYPT_STAGING_DIRECTORY = "https://acme-staging-v02.api.letsencrypt.org/directory"
LETSENCRYPT_PRODUCTION_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory"
PINNED_ACME_DIRECTORY_URLS: dict[str, str] = {
    "staging": LETSENCRYPT_STAGING_DIRECTORY,
    "production": LETSENCRYPT_PRODUCTION_DIRECTORY,
}

# Pinned public recursive DoH JSON endpoints for independent DNS-01 TXT propagation verification
PINNED_DOH_JSON_ENDPOINTS: tuple[str, ...] = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)

DEFAULT_ACME_TIMEOUT_SEC = 20.0
DEFAULT_DOH_TIMEOUT_SEC = 8.0
DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_ACME_MIN_BACKOFF_SEC = 15 * 60       # 15 minutes
DEFAULT_ACME_MAX_BACKOFF_SEC = 24 * 3600     # 24 hours
DEFAULT_DELIVERY_MIN_BACKOFF_SEC = 60        # 1 minute
DEFAULT_DELIVERY_MAX_BACKOFF_SEC = 3600      # 1 hour
DEFAULT_PROPAGATION_TIMEOUT_SEC = 180.0
DEFAULT_PROPAGATION_POLL_INTERVAL_SEC = 5.0
DEFAULT_ORDER_POLL_INTERVAL_SEC = 2.0
DEFAULT_ORDER_POLL_MAX_ATTEMPTS = 30
DEFAULT_ORDER_POLL_TIMEOUT_SEC = 120.0
DEFAULT_CERT_RETENTION = 6
MAX_RENEWAL_WINDOW_DAYS = 30.0
MAX_RETRY_AFTER_SEC = 7 * 24 * 3600

_DNS_CIRCUIT_ERROR_CODES = frozenset(
    {
        "DNS_AUTH_FAILED",
        "DNS_PERMISSION_DENIED",
        "DNS_ZONE_NOT_FOUND",
        "DNS_ZONE_DELEGATED_UNOWNED",
        "DNS_CREDENTIALS_INVALID",
    }
)

_ACME_CIRCUIT_ERROR_CODES = frozenset(
    {
        "RA_ACME_CAA_REJECTED",
        "RA_ACME_ACCOUNT_REJECTED",
        "RA_ACME_POLICY_REJECTED",
    }
)

_ORDER_LOCKS_GUARD = threading.Lock()
_ORDER_LOCKS: dict[tuple[str, str, str], threading.Lock] = {}
_ENV_LOCKS_GUARD = threading.Lock()
_ENV_LOCKS: dict[tuple[str, str], threading.Lock] = {}
_CLEANUP_LOCKS_GUARD = threading.Lock()
_CLEANUP_LOCKS: dict[str, threading.Lock] = {}


class ACMEError(RemoteAccessError):
    """Structured sanitized ACME error (never exposes account keys, site keys, or DNS secrets)."""

    def __init__(
        self,
        code: str,
        detail: str | None = None,
        *,
        status_code: int = 400,
        retry_after: int | None = None,
        circuit_breaking: bool = False,
        next_allowed_at: str | None = None,
        occurred_at: datetime | None = None,
        upstream_status_code: int | None = None,
        acme_problem_type: str = "",
    ) -> None:
        super().__init__(code, detail, status_code=status_code)
        self.retry_after = retry_after
        self.circuit_breaking = bool(circuit_breaking)
        self.next_allowed_at = next_allowed_at
        self.occurred_at = occurred_at
        self.upstream_status_code = upstream_status_code
        self.acme_problem_type = str(acme_problem_type or "")

    def to_payload(self) -> dict[str, Any]:
        out = super().to_payload()
        if self.retry_after is not None:
            out["retry_after"] = self.retry_after
        if self.next_allowed_at:
            out["next_allowed_at"] = self.next_allowed_at
        return out


class _ACMEPreWriteAbort(RuntimeError):
    """Internal control-flow abort when shutdown/emergency/credential/config guard trips."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


# ---------------- Pure Cryptographic & X.509 Helpers (PyCA cryptography) ----------------


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def generate_ec_p256_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def serialize_private_key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_ec_p256_private_key_pem(pem_bytes: bytes) -> ec.EllipticCurvePrivateKey:
    loaded = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(loaded, ec.EllipticCurvePrivateKey) or not isinstance(loaded.curve, ec.SECP256R1):
        raise ACMEError("RA_ACME_ACCOUNT_REJECTED", "ACME 账户密钥必须是 ECDSA P-256 私钥", status_code=500)
    return loaded


def public_key_to_jwk(pub_key: ec.EllipticCurvePublicKey) -> dict[str, str]:
    numbers = pub_key.public_numbers()
    return {
        "crv": "P-256",
        "kty": "EC",
        "x": b64url_encode(numbers.x.to_bytes(32, "big")),
        "y": b64url_encode(numbers.y.to_bytes(32, "big")),
    }


def compute_jwk_thumbprint(jwk: dict[str, str]) -> str:
    """RFC 7638 SHA-256 JWK Thumbprint."""
    canonical = json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return b64url_encode(hashlib.sha256(canonical).digest())


def compute_dns01_txt_value(token: str, jwk_thumbprint: str) -> str:
    """RFC 8555 Section 8.4 DNS-01 TXT value: base64url(sha256(token + '.' + thumbprint))."""
    key_authorization = f"{token}.{jwk_thumbprint}".encode("ascii")
    return b64url_encode(hashlib.sha256(key_authorization).digest())


def build_jws_es256(
    private_key: ec.EllipticCurvePrivateKey,
    *,
    url: str,
    nonce: str,
    payload: dict[str, Any] | None,
    kid: str | None = None,
) -> bytes:
    """Build RFC 8555 flattened JSON JWS with ES256 signature (supports POST-as-GET when payload is None)."""
    protected: dict[str, Any] = {
        "alg": "ES256",
        "nonce": nonce,
        "url": url,
    }
    if kid:
        protected["kid"] = kid
    else:
        protected["jwk"] = public_key_to_jwk(private_key.public_key())

    protected_b64 = b64url_encode(json.dumps(protected, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    if payload is None:
        payload_b64 = ""
    else:
        payload_b64 = b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))

    signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")
    der_sig = private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = asym_utils.decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    sig_b64 = b64url_encode(raw_sig)

    body = {
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": sig_b64,
    }
    return json.dumps(body, separators=(",", ":")).encode("utf-8")


def build_single_domain_csr_der(site_key: ec.EllipticCurvePrivateKey, fqdn: str) -> bytes:
    """Generate DER-encoded single-FQDN X.509 CSR with DNS SAN (wildcards strictly forbidden)."""
    norm_fqdn = normalize_and_validate_fqdn(fqdn, allow_empty=False)
    if "*" in norm_fqdn:
        raise ACMEError("RA_VALIDATION_FAILED", "仅支持单域名证书申请，禁止通配符域名", status_code=422)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, norm_fqdn)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(norm_fqdn)]), critical=False)
        .sign(site_key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.DER)


def validate_issued_cert_chain(
    chain_pem: bytes,
    key_pem: bytes,
    fqdn: str,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Strict PyCA cryptography X.509 verification of an issued certificate chain + private key.

    Verifies:
    - Leaf certificate is first in chain and is NOT a CA
    - Leaf public key cryptographically matches site private key
    - Explicit SubjectAlternativeName DNSName exact match for `fqdn` (rejects CN-only)
    - Explicit ExtendedKeyUsage contains id-kp-serverAuth
    - Validity window (`not_before <= now < not_after`)
    - Adjacent chain certificates verify cryptographic issuer linkage (`verify_directly_issued_by`)
    """
    norm_fqdn = normalize_and_validate_fqdn(fqdn, allow_empty=False)
    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    try:
        certs = x509.load_pem_x509_certificates(chain_pem)
    except Exception as exc:
        raise ACMEError("RA_ACME_CERT_INVALID", "证书链 PEM 解析失败", status_code=502) from exc
    if not certs:
        raise ACMEError("RA_ACME_CERT_INVALID", "证书链不包含任何 X.509 证书", status_code=502)

    try:
        priv_key = serialization.load_pem_private_key(key_pem, password=None)
    except Exception as exc:
        raise ACMEError("RA_ACME_CERT_INVALID", "站点私钥 PEM 解析失败", status_code=500) from exc

    leaf = certs[0]

    # 1. Reject CA certificate placed in leaf slot
    try:
        bc = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        if bc.ca:
            raise ACMEError("RA_ACME_CERT_INVALID", "证书链首张证书不能为 CA 证书（叶证书必须在最前）", status_code=502)
    except x509.ExtensionNotFound:
        pass

    # 2. Verify leaf public key matches site private key (exact SPKI DER match)
    leaf_spki = leaf.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_spki = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if leaf_spki != key_spki:
        raise ACMEError("RA_ACME_CERT_INVALID", "叶证书公钥与本地站点私钥不匹配（或叶证书未位于链首）", status_code=502)

    # 3. Verify explicit DNS SAN containing exact `norm_fqdn` (reject CN-only!)
    try:
        san_ext = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san_dns = [str(name).strip().lower().rstrip(".") for name in san_ext.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound as exc:
        raise ACMEError("RA_ACME_CERT_INVALID", "叶证书缺少 SubjectAlternativeName (SAN) 扩展", status_code=502) from exc
    if not san_dns or norm_fqdn not in san_dns:
        raise ACMEError("RA_ACME_CERT_INVALID", f"叶证书 SAN 未精确包含目标域名 {norm_fqdn}", status_code=502)

    # 4. Verify explicit serverAuth EKU
    try:
        eku_ext = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.SERVER_AUTH not in eku_ext:
            raise ACMEError("RA_ACME_CERT_INVALID", "叶证书缺少 serverAuth 扩展密钥用途 (EKU)", status_code=502)
    except x509.ExtensionNotFound as exc:
        raise ACMEError("RA_ACME_CERT_INVALID", "叶证书缺少 ExtendedKeyUsage 扩展", status_code=502) from exc

    # 5. Verify validity timestamps
    not_before = leaf.not_valid_before_utc
    not_after = leaf.not_valid_after_utc
    if ref_now < not_before:
        raise ACMEError("RA_ACME_CERT_INVALID", "证书尚未生效 (notBefore 在当前时间之后)", status_code=502)
    if ref_now >= not_after:
        raise ACMEError("RA_ACME_CERT_INVALID", "证书已过期 (notAfter 早于当前时间)", status_code=502)

    # 6. Verify chain ordering & direct cryptographic issuer linkage
    for idx in range(len(certs) - 1):
        child = certs[idx]
        issuer = certs[idx + 1]
        try:
            child.verify_directly_issued_by(issuer)
        except Exception as exc:
            raise ACMEError("RA_ACME_CERT_INVALID", "证书链顺序或中间证书签名校验未通过", status_code=502) from exc

    leaf_der = leaf.public_bytes(serialization.Encoding.DER)
    leaf_sha256 = hashlib.sha256(leaf_der).hexdigest()
    bundle_sha256 = hashlib.sha256(chain_pem + b"\n" + key_pem).hexdigest()

    total_lifetime_days = round(max(0.0, (not_after - not_before).total_seconds() / 86400.0), 4)
    rem_sec = (not_after - ref_now).total_seconds()
    days_remaining = int(rem_sec // 86400) if rem_sec >= 0 else int(-((-rem_sec) // 86400))

    cn_attrs = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    subject_cn = str(cn_attrs[0].value) if cn_attrs else ""
    issuer_attrs = leaf.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    issuer_cn = str(issuer_attrs[0].value) if issuer_attrs else ""

    return {
        "valid": True,
        "fqdn": norm_fqdn,
        "leaf_sha256": leaf_sha256,
        "bundle_sha256": bundle_sha256,
        "subject_cn": subject_cn,
        "issuer_cn": issuer_cn,
        "san_dns": san_dns,
        "chain_length": len(certs),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "total_lifetime_days": total_lifetime_days,
        "days_remaining": days_remaining,
    }


def compute_renewal_window_days(total_lifetime_days: float) -> float:
    """Compute RFC/Let's Encrypt recommended renewal threshold: min(30, total_lifetime_days / 3)."""
    if total_lifetime_days <= 0:
        return MAX_RENEWAL_WINDOW_DAYS
    return min(MAX_RENEWAL_WINDOW_DAYS, float(total_lifetime_days) / 3.0)


def is_cert_renewal_due(meta: dict[str, Any] | None, *, now: datetime) -> bool:
    """Return True when certificate is missing, invalid, or within `min(30, total_lifetime_days / 3)` days of expiry."""
    if not isinstance(meta, dict):
        return True
    nb = parse_utc_iso(meta.get("not_before"))
    na = parse_utc_iso(meta.get("not_after"))
    if nb is None or na is None:
        return True
    ref_now = now.astimezone(timezone.utc)
    if ref_now >= na:
        return True
    total_days = max(0.0, (na - nb).total_seconds() / 86400.0)
    remaining_days = (na - ref_now).total_seconds() / 86400.0
    window = compute_renewal_window_days(total_days)
    return remaining_days <= window


def _parse_retry_after_header(value: str | None, *, now: datetime) -> int | None:
    if not value:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    if raw.isdigit():
        return max(1, min(int(raw), MAX_RETRY_AFTER_SEC))
    try:
        dt = email.utils.parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = int((dt.astimezone(timezone.utc) - now.astimezone(timezone.utc)).total_seconds())
    return max(1, min(delta, MAX_RETRY_AFTER_SEC))


def _unquote_dns_txt_data(raw: str) -> str:
    """Parse RFC/DoH JSON TXT answer strings (handles quoted and concatenated chunks)."""
    text = str(raw or "").strip()
    if not text:
        return ""
    if '"' not in text:
        return text
    chunks: list[str] = []
    in_quote = False
    escaped = False
    buf: list[str] = []
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quote:
            escaped = True
            continue
        if ch == '"':
            if in_quote:
                chunks.append("".join(buf))
                buf = []
                in_quote = False
            else:
                in_quote = True
            continue
        if in_quote:
            buf.append(ch)
    if chunks:
        return "".join(chunks)
    return text.strip('"')


def resolve_txt_via_doh(
    challenge_fqdn: str,
    *,
    endpoints: tuple[str, ...] = PINNED_DOH_JSON_ENDPOINTS,
    timeout: float = DEFAULT_DOH_TIMEOUT_SEC,
    transport: httpx.BaseTransport | None = None,
) -> list[str]:
    """Query pinned public recursive DoH JSON resolvers for `_acme-challenge.<fqdn>` TXT records."""
    target = build_acme_challenge_fqdn(challenge_fqdn)
    observed: list[str] = []
    kwargs: dict[str, Any] = {
        "timeout": float(timeout),
        "follow_redirects": False,
        "verify": True,
        "trust_env": False,
    }
    if transport is not None:
        kwargs["transport"] = transport

    with httpx.Client(**kwargs) as client:
        for endpoint in endpoints:
            try:
                resp = client.get(
                    endpoint,
                    params={"name": target, "type": "TXT"},
                    headers={"Accept": "application/dns-json"},
                )
            except httpx.HTTPError:
                continue
            if resp.status_code != 200 or len(resp.content) > DEFAULT_MAX_RESPONSE_BYTES:
                continue
            try:
                doc = resp.json()
            except ValueError:
                continue
            if not isinstance(doc, dict) or int(doc.get("Status", -1)) != 0:
                continue
            answers = doc.get("Answer")
            if not isinstance(answers, list):
                continue
            for ans in answers:
                if not isinstance(ans, dict):
                    continue
                if int(ans.get("type", 0)) != 16:
                    continue
                ans_name = str(ans.get("name") or "").strip().lower().rstrip(".")
                if ans_name and ans_name != target:
                    continue
                val = _unquote_dns_txt_data(str(ans.get("data") or ""))
                if val and val not in observed:
                    observed.append(val)
            if observed:
                break
    return observed


# ---------------- RFC 8555 Protocol Client ----------------


class _ACMEProtocolClient:
    """Low-level RFC 8555 JWS/Nonce HTTP client strictly pinned to one ACME directory origin."""

    def __init__(
        self,
        *,
        directory_url: str,
        account_key: ec.EllipticCurvePrivateKey,
        account_url: str | None = None,
        timeout: float = DEFAULT_ACME_TIMEOUT_SEC,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], datetime] | None = None,
        secret_values_getter: Callable[[], list[str]] | None = None,
    ) -> None:
        parsed = urllib.parse.urlparse(directory_url)
        if parsed.scheme not in {"https", "http"} or not parsed.netloc:
            raise ACMEError("RA_ACME_ORDER_FAILED", "ACME Directory URL 格式无效", status_code=500)
        if parsed.scheme != "https" and transport is None:
            raise ACMEError("RA_ACME_ORDER_FAILED", "ACME Directory 必须使用 HTTPS", status_code=500)
        self._directory_url = directory_url
        self._origin = (parsed.scheme.lower(), parsed.netloc.lower())
        self._account_key = account_key
        self.account_url = account_url
        self._timeout = float(timeout)
        self._transport = transport
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._secret_values_getter = secret_values_getter or (lambda: [])
        self._nonce: str | None = None
        self._directory: dict[str, Any] | None = None

    def _now(self) -> datetime:
        return self._clock().astimezone(timezone.utc)

    def _validate_same_origin_url(self, url: str, label: str) -> str:
        clean = str(url or "").strip()
        parsed = urllib.parse.urlparse(clean)
        if not parsed.scheme or not parsed.netloc:
            raise ACMEError("RA_ACME_ORDER_FAILED", f"ACME {label} URL 无效", status_code=502)
        if (parsed.scheme.lower(), parsed.netloc.lower()) != self._origin:
            raise ACMEError(
                "RA_ACME_ORDER_FAILED",
                f"ACME {label} URL 偏离受信任目录来源，已按安全策略拒绝",
                status_code=502,
            )
        return clean

    def _build_client(self) -> httpx.Client:
        kwargs: dict[str, Any] = {
            "timeout": self._timeout,
            "follow_redirects": False,
            "verify": True,
            "trust_env": False,
            "headers": {"User-Agent": "PolicyGate-ACME/1.0"},
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.Client(**kwargs)

    def _capture_nonce(self, resp: httpx.Response) -> None:
        nonce = resp.headers.get("Replay-Nonce")
        if nonce and nonce.strip():
            self._nonce = nonce.strip()

    def _safe_json(self, resp: httpx.Response, label: str) -> dict[str, Any]:
        if len(resp.content) > DEFAULT_MAX_RESPONSE_BYTES:
            raise ACMEError("RA_ACME_ORDER_FAILED", f"ACME {label} 响应体积超限", status_code=502)
        try:
            data = resp.json()
        except ValueError as exc:
            raise ACMEError("RA_ACME_ORDER_FAILED", f"ACME {label} 返回非 JSON 响应 (HTTP {resp.status_code})", status_code=502) from exc
        if not isinstance(data, dict):
            raise ACMEError("RA_ACME_ORDER_FAILED", f"ACME {label} 响应格式异常", status_code=502)
        return data

    def _parse_problem(self, resp: httpx.Response) -> tuple[str, str, int | None, datetime]:
        resp_now = self._now()
        retry_after = _parse_retry_after_header(resp.headers.get("Retry-After"), now=resp_now)
        ptype = ""
        detail = ""
        try:
            doc = resp.json()
            if isinstance(doc, dict):
                ptype = str(doc.get("type") or "").strip()
                detail = str(doc.get("detail") or "").strip()
        except ValueError:
            pass
        safe_detail = sanitize_sensitive_text(detail, self._secret_values_getter())[:240]
        return ptype, safe_detail, retry_after, resp_now

    def _classify_problem_error(
        self,
        resp: httpx.Response,
        *,
        stage: str,
    ) -> ACMEError:
        ptype, safe_detail, retry_after, resp_now = self._parse_problem(resp)
        low_type = ptype.lower()

        if resp.status_code == 429 or low_type.endswith(":ratelimited"):
            return ACMEError(
                "RA_ACME_RATE_LIMITED",
                safe_detail or ERROR_CODE_MESSAGES["RA_ACME_RATE_LIMITED"],
                status_code=429,
                retry_after=retry_after,
                occurred_at=resp_now,
                upstream_status_code=resp.status_code,
                acme_problem_type=ptype,
            )
        if low_type.endswith(":caa"):
            return ACMEError(
                "RA_ACME_CAA_REJECTED",
                safe_detail or ERROR_CODE_MESSAGES["RA_ACME_CAA_REJECTED"],
                status_code=400,
                circuit_breaking=True,
                occurred_at=resp_now,
                upstream_status_code=resp.status_code,
                acme_problem_type=ptype,
            )
        if any(
            low_type.endswith(suffix)
            for suffix in (":rejectedidentifier", ":unsupportedidentifier", ":badpublickey", ":unsupportedcontact", ":invalidcontact")
        ):
            return ACMEError(
                "RA_ACME_POLICY_REJECTED",
                safe_detail or ERROR_CODE_MESSAGES["RA_ACME_POLICY_REJECTED"],
                status_code=400,
                circuit_breaking=True,
                occurred_at=resp_now,
                upstream_status_code=resp.status_code,
                acme_problem_type=ptype,
            )
        if any(
            low_type.endswith(suffix)
            for suffix in (":accountdoesnotexist", ":useractionrequired", ":agreementrequired")
        ) or (stage == "account" and resp.status_code in {401, 403}):
            return ACMEError(
                "RA_ACME_ACCOUNT_REJECTED",
                safe_detail or ERROR_CODE_MESSAGES["RA_ACME_ACCOUNT_REJECTED"],
                status_code=403,
                circuit_breaking=True,
                occurred_at=resp_now,
                upstream_status_code=resp.status_code,
                acme_problem_type=ptype,
            )
        if low_type.endswith(":dns") or (stage == "challenge" and low_type.endswith(":unauthorized")):
            return ACMEError(
                "RA_ACME_CHALLENGE_FAILED",
                safe_detail or ERROR_CODE_MESSAGES["RA_ACME_CHALLENGE_FAILED"],
                status_code=400,
                occurred_at=resp_now,
                upstream_status_code=resp.status_code,
                acme_problem_type=ptype,
            )
        if resp.status_code >= 500:
            return ACMEError(
                "RA_ACME_NETWORK_ERROR",
                safe_detail or f"ACME 服务端暂时不可用 (HTTP {resp.status_code})",
                status_code=502,
                retry_after=retry_after,
                occurred_at=resp_now,
                upstream_status_code=resp.status_code,
                acme_problem_type=ptype,
            )
        return ACMEError(
            "RA_ACME_ORDER_FAILED",
            safe_detail or f"ACME 请求失败 ({stage}, HTTP {resp.status_code})",
            status_code=502,
            retry_after=retry_after,
            occurred_at=resp_now,
            upstream_status_code=resp.status_code,
            acme_problem_type=ptype,
        )

    def fetch_directory(self) -> dict[str, str]:
        if self._directory is not None:
            return dict(self._directory)
        try:
            with self._build_client() as client:
                resp = client.get(self._directory_url, headers={"Accept": "application/json"})
        except httpx.TimeoutException as exc:
            raise ACMEError("RA_ACME_NETWORK_ERROR", "连接 ACME Directory 超时", status_code=502) from exc
        except httpx.HTTPError as exc:
            raise ACMEError("RA_ACME_NETWORK_ERROR", "连接 ACME Directory 失败", status_code=502) from exc

        if 300 <= resp.status_code < 400:
            raise ACMEError("RA_ACME_NETWORK_ERROR", f"ACME Directory 返回重定向 (HTTP {resp.status_code})，已拒绝跟随", status_code=502)
        if resp.status_code != 200:
            raise self._classify_problem_error(resp, stage="directory")
        self._capture_nonce(resp)
        data = self._safe_json(resp, "directory")
        validated: dict[str, str] = {}
        for key in ("newNonce", "newAccount", "newOrder"):
            if not isinstance(data.get(key), str) or not data[key].strip():
                raise ACMEError("RA_ACME_ORDER_FAILED", f"ACME Directory 缺少必填端点 {key}", status_code=502)
            validated[key] = self._validate_same_origin_url(data[key], key)
        if isinstance(data.get("revokeCert"), str) and data["revokeCert"].strip():
            validated["revokeCert"] = self._validate_same_origin_url(data["revokeCert"], "revokeCert")
        self._directory = validated
        return dict(validated)

    def fetch_fresh_nonce(self) -> str:
        directory = self.fetch_directory()
        nonce_url = directory["newNonce"]
        try:
            with self._build_client() as client:
                resp = client.head(nonce_url)
                if resp.status_code == 405:
                    resp = client.get(nonce_url)
        except httpx.TimeoutException as exc:
            raise ACMEError("RA_ACME_NETWORK_ERROR", "获取 ACME Replay-Nonce 超时", status_code=502) from exc
        except httpx.HTTPError as exc:
            raise ACMEError("RA_ACME_NETWORK_ERROR", "获取 ACME Replay-Nonce 失败", status_code=502) from exc

        if 300 <= resp.status_code < 400:
            raise ACMEError("RA_ACME_NETWORK_ERROR", "ACME newNonce 返回重定向，已拒绝跟随", status_code=502)
        if resp.status_code >= 400:
            raise self._classify_problem_error(resp, stage="nonce")
        self._capture_nonce(resp)
        if not self._nonce:
            raise ACMEError("RA_ACME_ORDER_FAILED", "ACME newNonce 响应缺少 Replay-Nonce 头", status_code=502)
        return self._nonce

    def signed_post(
        self,
        url: str,
        payload: dict[str, Any] | None,
        *,
        use_jwk: bool = False,
        stage: str = "request",
        accept: str = "application/json",
        pre_send_guard: Callable[[str], None] | None = None,
    ) -> httpx.Response:
        target_url = self._validate_same_origin_url(url, stage)
        if not use_jwk and not self.account_url:
            raise ACMEError("RA_ACME_ACCOUNT_REJECTED", "缺少已注册的 ACME 账户 kid URL", status_code=500)

        for attempt in range(2):
            if pre_send_guard is not None:
                pre_send_guard(stage)
            nonce = self._nonce or self.fetch_fresh_nonce()
            if pre_send_guard is not None:
                pre_send_guard(stage)
            self._nonce = None  # consume single-use nonce before transmission
            body = build_jws_es256(
                self._account_key,
                url=target_url,
                nonce=nonce,
                payload=payload,
                kid=None if use_jwk else self.account_url,
            )
            headers = {
                "Content-Type": "application/jose+json",
                "Accept": accept,
            }
            try:
                with self._build_client() as client:
                    resp = client.post(target_url, content=body, headers=headers)
            except httpx.TimeoutException as exc:
                raise ACMEError("RA_ACME_NETWORK_ERROR", f"ACME {stage} 请求超时", status_code=502) from exc
            except httpx.HTTPError as exc:
                raise ACMEError("RA_ACME_NETWORK_ERROR", f"ACME {stage} 请求网络失败", status_code=502) from exc

            if 300 <= resp.status_code < 400:
                raise ACMEError("RA_ACME_NETWORK_ERROR", f"ACME {stage} 返回重定向 (HTTP {resp.status_code})，已拒绝跟随", status_code=502)

            self._capture_nonce(resp)

            if resp.status_code == 400 and attempt == 0:
                ptype, _, _, _ = self._parse_problem(resp)
                if ptype.lower().endswith(":badnonce"):
                    continue

            if resp.status_code >= 400:
                raise self._classify_problem_error(resp, stage=stage)
            return resp

        raise ACMEError("RA_ACME_ORDER_FAILED", "ACME badNonce 重试后仍失败", status_code=502)


# ---------------- Stateful ACME Manager ----------------


def _default_env_state(environment: str) -> dict[str, Any]:
    return {
        "schema_version": 2,
        "environment": environment,
        "status": "unconfigured",
        "fqdn": "",
        "active_generation": "",
        "generation_seq": 0,
        "next_allowed_at": None,
        "consecutive_failures": 0,
        "circuit_open": False,
        "circuit_reason": "",
        "circuit_cred_fingerprint": "",
        "circuit_cred_digest": "",
        "last_error_code": "",
        "last_error_message": "",
        "last_attempt_at": None,
        "last_success_at": None,
        "pending_delivery_generation": "",
        "pending_delivery_fqdn": "",
        "pending_delivery_leaf_sha256": "",
        "pending_delivery_by_fqdn": {},
        "delivery_next_retry_at": None,
        "delivery_consecutive_failures": 0,
        "gateway_installed_fqdn": "",
        "gateway_installed_sha256": "",
        "gateway_installed_generation": "",
        "gateway_last_reload_mode": "",
        "gateway_delivered_at": None,
        "updated_at": None,
    }


def _credential_digest(provider: str, creds: dict[str, Any]) -> str:
    canonical = json.dumps({"provider": str(provider or "").strip().lower(), "credentials": creds}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _max_utc_iso(existing_iso: str | None, candidate_dt: datetime | None) -> str | None:
    existing_dt = parse_utc_iso(existing_iso)
    if existing_dt is not None and candidate_dt is not None:
        return max(existing_dt, candidate_dt).isoformat()
    if candidate_dt is not None:
        return candidate_dt.isoformat()
    if existing_dt is not None:
        return existing_dt.isoformat()
    return None


def _compute_acme_backoff_seconds(
    consecutive_failures: int,
    retry_after: int | None,
    *,
    min_backoff_sec: int = DEFAULT_ACME_MIN_BACKOFF_SEC,
    max_backoff_sec: int = DEFAULT_ACME_MAX_BACKOFF_SEC,
) -> int:
    step = max(1, int(consecutive_failures))
    exp_delay = min(max_backoff_sec, min_backoff_sec * (2 ** min(step - 1, 12)))
    if retry_after is not None and retry_after > 0:
        return max(exp_delay, min(int(retry_after), MAX_RETRY_AFTER_SEC))
    return exp_delay


def _validate_cert_gen_name(gen_id: str, expected_env: str) -> bool:
    if not isinstance(gen_id, str) or not gen_id or len(gen_id) > 64:
        return False
    prefix = "acme-stg-" if expected_env == "staging" else "acme-prod-"
    if not gen_id.startswith(prefix):
        return False
    return all(ch.isalnum() or ch == "-" for ch in gen_id)


def _is_cert_meta_expired_or_invalid(meta: dict[str, Any] | None, *, now: datetime) -> bool:
    if not isinstance(meta, dict):
        return True
    nb = parse_utc_iso(meta.get("not_before"))
    na = parse_utc_iso(meta.get("not_after"))
    if nb is None or na is None:
        return True
    return now < nb or now >= na


class ACMEManager:
    """Built-in Mode B RFC 8555 ACME v2 DNS-01 certificate lifecycle manager."""

    def __init__(
        self,
        store: Any,
        gateway_driver_getter: Callable[[], Any],
        *,
        adapter_factory: Callable[[str, dict[str, str]], DNSProviderAdapter] | None = None,
        acme_transport: httpx.BaseTransport | None = None,
        txt_resolver: Callable[[str], list[str]] | None = None,
        directory_urls: dict[str, str] | None = None,
        clock: Callable[[], datetime] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        propagation_timeout_sec: float = DEFAULT_PROPAGATION_TIMEOUT_SEC,
        propagation_poll_interval_sec: float = DEFAULT_PROPAGATION_POLL_INTERVAL_SEC,
        order_poll_interval_sec: float = DEFAULT_ORDER_POLL_INTERVAL_SEC,
        order_poll_max_attempts: int = DEFAULT_ORDER_POLL_MAX_ATTEMPTS,
        order_poll_timeout_sec: float | None = None,
        min_backoff_sec: int = DEFAULT_ACME_MIN_BACKOFF_SEC,
        max_backoff_sec: int = DEFAULT_ACME_MAX_BACKOFF_SEC,
        delivery_min_backoff_sec: int = DEFAULT_DELIVERY_MIN_BACKOFF_SEC,
        delivery_max_backoff_sec: int = DEFAULT_DELIVERY_MAX_BACKOFF_SEC,
    ) -> None:
        self._store = store
        self._gateway_driver_getter = gateway_driver_getter
        self._adapter_factory = adapter_factory or (
            lambda provider, creds: create_dns_provider_adapter(provider, creds)
        )
        self._acme_transport = acme_transport
        self._txt_resolver = txt_resolver or resolve_txt_via_doh
        self._directory_urls = dict(directory_urls) if directory_urls is not None else dict(PINNED_ACME_DIRECTORY_URLS)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._sleep_fn = sleep_fn
        self.propagation_timeout_sec = max(0.05, float(propagation_timeout_sec))
        self.propagation_poll_interval_sec = max(0.005, float(propagation_poll_interval_sec))
        self.order_poll_interval_sec = max(0.005, float(order_poll_interval_sec))
        self.order_poll_max_attempts = max(1, int(order_poll_max_attempts))
        self.order_poll_timeout_sec = (
            max(0.05, float(order_poll_timeout_sec))
            if order_poll_timeout_sec is not None
            else max(DEFAULT_ORDER_POLL_TIMEOUT_SEC, self.order_poll_interval_sec * self.order_poll_max_attempts)
        )
        self.min_backoff_sec = max(1, int(min_backoff_sec))
        self.max_backoff_sec = max(self.min_backoff_sec, int(max_backoff_sec))
        self.delivery_min_backoff_sec = max(1, int(delivery_min_backoff_sec))
        self.delivery_max_backoff_sec = max(self.delivery_min_backoff_sec, int(delivery_max_backoff_sec))
        self.shutdown_wait_poll_sec = 5.0

        self._cleanup_lock = threading.Lock()
        self._shutdown_event = threading.Event()
        self._inflight_cond = threading.Condition()
        self._inflight_count = 0

    # ---------------- Lifecycle / Shutdown ----------------

    def request_shutdown(self) -> None:
        with self._inflight_cond:
            self._shutdown_event.set()
            self._inflight_cond.notify_all()

    def is_shutting_down(self) -> bool:
        return self._shutdown_event.is_set()

    def wait_idle(self, timeout: float = 10.0) -> bool:
        with self._inflight_cond:
            return self._inflight_cond.wait_for(lambda: self._inflight_count == 0, timeout=max(0.0, float(timeout)))

    def _sleep(self, seconds: float) -> None:
        if seconds <= 0:
            return
        if self._sleep_fn is not None:
            self._sleep_fn(seconds)
            return
        self._shutdown_event.wait(seconds)

    def _now_utc(self, fixed_now: datetime | None = None) -> datetime:
        if fixed_now is not None:
            return fixed_now.astimezone(timezone.utc)
        return self._clock().astimezone(timezone.utc)

    # ---------------- Storage Layout (0700/0600, Staging/Production Isolated) ----------------

    @property
    def acme_root(self) -> Path:
        return self._store.remote_access.acme_dir

    def env_dir(self, environment: str) -> Path:
        if environment not in SUPPORTED_ACME_ENVIRONMENTS:
            raise ACMEError("RA_VALIDATION_FAILED", f"不支持的 ACME 环境: {environment}", status_code=422)
        return self.acme_root / environment

    def pending_cleanups_path(self) -> Path:
        return self.acme_root / "pending_txt_cleanups.json"

    def _ensure_env_layout(self, environment: str) -> Path:
        self._store.remote_access.ensure_layout()
        ensure_private_dir(self.acme_root, 0o700)
        edir = self.env_dir(environment)
        ensure_private_dir(edir, 0o700)
        ensure_private_dir(edir / "orders", 0o700)
        ensure_private_dir(edir / "certs", 0o700)
        return edir

    @staticmethod
    def _read_json_safe(path: Path) -> dict[str, Any] | None:
        if not path.exists():
            return None
        if path.is_symlink() or path.parent.is_symlink():
            raise ACMEError("RA_ACME_CERT_INVALID", f"拒绝读取符号链接文件: {path.name}", status_code=500)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return raw if isinstance(raw, dict) else None

    @contextlib.contextmanager
    def _acquire_env_lock(self, environment: str) -> Iterator[None]:
        """Cross-thread + cross-process lock protecting shared per-environment account/state/current files."""
        edir = self._ensure_env_layout(environment)
        lock_key = (str(self.acme_root.resolve()), environment)
        with _ENV_LOCKS_GUARD:
            tlock = _ENV_LOCKS.get(lock_key)
            if tlock is None:
                tlock = threading.Lock()
                _ENV_LOCKS[lock_key] = tlock
        lock_path = edir / ".env.lock"
        with tlock:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                os.chmod(lock_path, 0o600)
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    if fcntl is not None:
                        fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    @contextlib.contextmanager
    def _acquire_cleanup_lock(self) -> Iterator[None]:
        """Cross-thread + cross-process flock protecting `pending_txt_cleanups.json`."""
        self._store.remote_access.ensure_layout()
        ensure_private_dir(self.acme_root, 0o700)
        lock_key = str(self.acme_root.resolve())
        with _CLEANUP_LOCKS_GUARD:
            tlock = _CLEANUP_LOCKS.get(lock_key)
            if tlock is None:
                tlock = threading.Lock()
                _CLEANUP_LOCKS[lock_key] = tlock
        lock_path = self.acme_root / ".pending_txt_cleanups.lock"
        with tlock:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                os.chmod(lock_path, 0o600)
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    if fcntl is not None:
                        fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _load_env_state_unlocked(self, environment: str) -> dict[str, Any]:
        base = _default_env_state(environment)
        edir = self.env_dir(environment)
        raw = self._read_json_safe(edir / "state.json") if edir.is_dir() else None
        if isinstance(raw, dict):
            for k in base:
                if k in raw:
                    if k == "pending_delivery_by_fqdn":
                        base[k] = dict(raw[k]) if isinstance(raw[k], dict) else {}
                    else:
                        base[k] = raw[k]
        base["environment"] = environment
        return base

    def load_env_state(self, environment: str) -> dict[str, Any]:
        return self._load_env_state_unlocked(environment)

    def _save_env_state_unlocked(self, environment: str, state: dict[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
        edir = self._ensure_env_layout(environment)
        payload = dict(_default_env_state(environment))
        payload.update(state)
        if not isinstance(payload.get("pending_delivery_by_fqdn"), dict):
            payload["pending_delivery_by_fqdn"] = {}
        payload["schema_version"] = 2
        payload["environment"] = environment
        payload["updated_at"] = self._now_utc(now).isoformat()
        atomic_write_private_json(edir / "state.json", payload, mode=0o600)
        return payload

    def save_env_state(self, environment: str, state: dict[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
        with self._acquire_env_lock(environment):
            return self._save_env_state_unlocked(environment, state, now=now)

    def _mutate_env_state(
        self,
        environment: str,
        mutator: Callable[[dict[str, Any]], Any],
        *,
        now: datetime | None = None,
    ) -> tuple[dict[str, Any], Any]:
        """Atomically reload, mutate, and persist per-environment `state.json` under the env lock."""
        with self._acquire_env_lock(environment):
            state = self._load_env_state_unlocked(environment)
            res = mutator(state)
            saved = self._save_env_state_unlocked(environment, state, now=now)
            return saved, res

    def _read_current_cert_index_unlocked(self, environment: str) -> tuple[dict[str, dict[str, Any]], str]:
        edir = self.env_dir(environment)
        if not edir.is_dir():
            return {}, ""
        raw = self._read_json_safe(edir / "current.json")
        if not isinstance(raw, dict):
            return {}, ""
        by_fqdn: dict[str, dict[str, Any]] = {}
        raw_map = raw.get("by_fqdn")
        if isinstance(raw_map, dict):
            for key, entry in raw_map.items():
                if not isinstance(entry, dict):
                    continue
                gen = str(entry.get("generation") or "")
                entry_fqdn = str(entry.get("fqdn") or key or "").strip().lower().rstrip(".")
                if entry_fqdn and _validate_cert_gen_name(gen, environment):
                    by_fqdn[entry_fqdn] = dict(entry)
        # Backward compatibility: v1 flat current.json (or mirrored top-level fields)
        top_gen = str(raw.get("generation") or "")
        top_fqdn = str(raw.get("fqdn") or "").strip().lower().rstrip(".")
        if top_fqdn and _validate_cert_gen_name(top_gen, environment) and top_fqdn not in by_fqdn:
            flat_entry = {
                k: v for k, v in raw.items()
                if k not in {"by_fqdn", "latest_fqdn"}
            }
            by_fqdn[top_fqdn] = flat_entry
        latest_fqdn = str(raw.get("latest_fqdn") or top_fqdn or "").strip().lower().rstrip(".")
        if latest_fqdn and latest_fqdn not in by_fqdn:
            latest_fqdn = next(iter(by_fqdn), "")
        return by_fqdn, latest_fqdn

    def _load_authoritative_current_cert_meta(self, environment: str, *, fqdn: str) -> dict[str, Any]:
        """Strictly load & validate authoritative `current.json` entry for `fqdn`.

        NEVER falls back to caller-supplied generation when `current.json` is missing,
        corrupted, structurally invalid, or lacks a valid entry for `fqdn`.
        """
        norm_fqdn = str(fqdn or "").strip().lower().rstrip(".")
        current_path = self.env_dir(environment) / "current.json"
        if not current_path.is_file() or current_path.is_symlink():
            raise ACMEError(
                "RA_ACME_INDEX_CORRUPTED",
                f"{environment} 证书权威索引 current.json 缺失或不可用，已拒绝交付",
                status_code=500,
            )
        try:
            raw = json.loads(current_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ACMEError(
                "RA_ACME_INDEX_CORRUPTED",
                f"{environment} 证书权威索引 current.json 已损坏或无法解析，已拒绝交付",
                status_code=500,
            ) from exc
        if not isinstance(raw, dict):
            raise ACMEError(
                "RA_ACME_INDEX_CORRUPTED",
                f"{environment} 证书权威索引 current.json 结构异常，已拒绝交付",
                status_code=500,
            )

        entry: dict[str, Any] | None = None
        if "by_fqdn" in raw:
            raw_map = raw.get("by_fqdn")
            if not isinstance(raw_map, dict):
                raise ACMEError(
                    "RA_ACME_INDEX_CORRUPTED",
                    f"{environment} 证书权威索引 current.json 缺少合法的 by_fqdn 映射，已拒绝交付",
                    status_code=500,
                )
            for key, item in raw_map.items():
                norm_key = str(key or "").strip().lower().rstrip(".")
                if norm_key == norm_fqdn:
                    if not isinstance(item, dict):
                        raise ACMEError(
                            "RA_ACME_INDEX_CORRUPTED",
                            f"{environment} 证书权威索引中域名 {norm_fqdn} 条目格式损坏，已拒绝交付",
                            status_code=500,
                        )
                    entry = dict(item)
                    break
            if entry is None:
                raise ACMEError(
                    "RA_ACME_CERT_MISSING",
                    f"{environment} 证书权威索引 current.json 中不存在域名 {norm_fqdn} 的有效记录，已拒绝交付",
                    status_code=409,
                )
        else:
            # Strict v1 flat fallback: ONLY valid if top-level fqdn + generation are structurally valid
            top_fqdn = str(raw.get("fqdn") or "").strip().lower().rstrip(".")
            top_gen = str(raw.get("generation") or "")
            if not top_fqdn or not _validate_cert_gen_name(top_gen, environment):
                raise ACMEError(
                    "RA_ACME_INDEX_CORRUPTED",
                    f"{environment} 证书权威索引 current.json 缺少有效的域名或代号字段，已拒绝交付",
                    status_code=500,
                )
            if top_fqdn != norm_fqdn:
                raise ACMEError(
                    "RA_ACME_CERT_MISSING",
                    f"{environment} 证书权威索引 current.json 中不存在域名 {norm_fqdn} 的有效记录，已拒绝交付",
                    status_code=409,
                )
            entry = dict(raw)

        gen_id = str(entry.get("generation") or "")
        entry_fqdn = str(entry.get("fqdn") or norm_fqdn).strip().lower().rstrip(".")
        if entry_fqdn != norm_fqdn or not _validate_cert_gen_name(gen_id, environment):
            raise ACMEError(
                "RA_ACME_INDEX_CORRUPTED",
                f"{environment} 证书权威索引中域名 {norm_fqdn} 的代号无效，已拒绝交付",
                status_code=500,
            )
        return entry

    def load_current_cert_meta(self, environment: str, *, fqdn: str = "") -> dict[str, Any] | None:
        by_fqdn, latest_fqdn = self._read_current_cert_index_unlocked(environment)
        if not by_fqdn:
            return None
        norm_fqdn = str(fqdn or "").strip().lower().rstrip(".")
        if norm_fqdn:
            entry = by_fqdn.get(norm_fqdn)
            if not isinstance(entry, dict):
                return None
            gen = str(entry.get("generation") or "")
            return dict(entry) if _validate_cert_gen_name(gen, environment) else None
        if latest_fqdn and latest_fqdn in by_fqdn:
            return dict(by_fqdn[latest_fqdn])
        return dict(next(iter(by_fqdn.values())))

    def _save_current_cert_meta_unlocked(self, environment: str, meta_doc: dict[str, Any]) -> None:
        edir = self._ensure_env_layout(environment)
        norm_fqdn = str(meta_doc.get("fqdn") or "").strip().lower().rstrip(".")
        by_fqdn, _ = self._read_current_cert_index_unlocked(environment)
        by_fqdn[norm_fqdn] = dict(meta_doc)
        payload = dict(meta_doc)
        payload["schema_version"] = 2
        payload["latest_fqdn"] = norm_fqdn
        payload["by_fqdn"] = by_fqdn
        atomic_write_private_json(edir / "current.json", payload, mode=0o600)

    def has_staging_cert_for_fqdn(self, fqdn: str) -> bool:
        norm_fqdn = str(fqdn or "").strip().lower().rstrip(".")
        if not norm_fqdn:
            return False
        meta = self.load_current_cert_meta("staging", fqdn=norm_fqdn)
        if not isinstance(meta, dict):
            return False
        return str(meta.get("fqdn") or "").strip().lower() == norm_fqdn

    def _prune_old_order_files(self, environment: str, keep: int = 20) -> None:
        orders_dir = self.env_dir(environment) / "orders"
        if not orders_dir.is_dir() or orders_dir.is_symlink():
            return
        # Handle legacy flat .json files
        files = sorted(p for p in orders_dir.iterdir() if p.is_file() and not p.is_symlink() and p.suffix == ".json")
        if len(files) > keep:
            for old in files[:-keep]:
                try:
                    old.unlink()
                except OSError:
                    pass
        # Handle v2 per-order directories (NEVER prune active finalizing/processing/valid orders!)
        order_dirs = sorted(
            p for p in orders_dir.iterdir()
            if p.is_dir() and not p.is_symlink() and p.name.startswith("order-")
        )
        if len(order_dirs) <= keep:
            return
        for old_dir in order_dirs[:-keep]:
            doc = self._read_json_safe(old_dir / "order.json")
            st = str((doc or {}).get("status") or "").strip().lower()
            if st in {"finalizing", "processing", "valid"} and (old_dir / "pending_key.pem").is_file():
                continue
            shutil.rmtree(old_dir, ignore_errors=True)

    def _mark_order_failed_best_effort(
        self,
        order_meta_path: Path,
        code: str,
        now: datetime,
        *,
        preserve_pending_key: bool = False,
    ) -> None:
        if not order_meta_path.is_file() or order_meta_path.is_symlink():
            return
        doc = self._read_json_safe(order_meta_path)
        if not isinstance(doc, dict):
            return
        if preserve_pending_key and str(doc.get("status") or "").lower() in {"finalizing", "processing", "valid"}:
            # Keep recoverable finalized order intact so retry/restart can poll & download with persisted pending_key.pem!
            doc["last_error_code"] = code
            doc["updated_at"] = now.isoformat()
        else:
            doc["status"] = "failed"
            doc["error_code"] = code
            doc["updated_at"] = now.isoformat()
            pending_key_path = order_meta_path.parent / "pending_key.pem"
            if order_meta_path.name == "order.json" and pending_key_path.is_file() and not pending_key_path.is_symlink():
                try:
                    pending_key_path.unlink()
                except OSError:
                    pass
        try:
            atomic_write_private_json(order_meta_path, doc, mode=0o600)
        except Exception:
            pass

    def _prune_old_cert_generations_unlocked(self, environment: str, keep_gen: str) -> None:
        certs_dir = self.env_dir(environment) / "certs"
        if not certs_dir.is_dir() or certs_dir.is_symlink():
            return
        protected: set[str] = {keep_gen} if keep_gen else set()
        by_fqdn, _ = self._read_current_cert_index_unlocked(environment)
        for entry in by_fqdn.values():
            g = str(entry.get("generation") or "")
            if g:
                protected.add(g)
        state = self._load_env_state_unlocked(environment)
        for key in ("active_generation", "gateway_installed_generation", "pending_delivery_generation"):
            g = str(state.get(key) or "")
            if g:
                protected.add(g)
        pending_map = state.get("pending_delivery_by_fqdn")
        if isinstance(pending_map, dict):
            for p_entry in pending_map.values():
                if isinstance(p_entry, dict) and p_entry.get("generation"):
                    protected.add(str(p_entry["generation"]))

        gens = sorted(
            p.name
            for p in certs_dir.iterdir()
            if p.is_dir() and not p.is_symlink() and _validate_cert_gen_name(p.name, environment)
        )
        if len(gens) <= DEFAULT_CERT_RETENTION:
            return
        for old in gens[:-DEFAULT_CERT_RETENTION]:
            if old in protected:
                continue
            shutil.rmtree(certs_dir / old, ignore_errors=True)

    @contextlib.contextmanager
    def _acquire_order_lock(self, environment: str, fqdn: str) -> Iterator[None]:
        """Cross-thread + cross-process serialization lock per `(environment, fqdn)`."""
        norm_fqdn = normalize_and_validate_fqdn(fqdn, allow_empty=False)
        edir = self._ensure_env_layout(environment)
        lock_key = (str(self.acme_root.resolve()), environment, norm_fqdn)
        with _ORDER_LOCKS_GUARD:
            tlock = _ORDER_LOCKS.get(lock_key)
            if tlock is None:
                tlock = threading.Lock()
                _ORDER_LOCKS[lock_key] = tlock

        lock_hash = hashlib.sha256(norm_fqdn.encode("utf-8")).hexdigest()[:16]
        lock_path = edir / f".lock.{lock_hash}"
        with tlock:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                os.chmod(lock_path, 0o600)
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    if fcntl is not None:
                        fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    @contextlib.contextmanager
    def _try_acquire_order_lock(self, environment: str, fqdn: str) -> Iterator[bool]:
        """Non-blocking cross-thread + cross-process `(environment, fqdn)` lock check for safe TXT cleanup."""
        try:
            norm_fqdn = normalize_and_validate_fqdn(fqdn, allow_empty=False)
        except ValueError:
            yield True
            return
        if environment not in SUPPORTED_ACME_ENVIRONMENTS:
            yield True
            return
        edir = self._ensure_env_layout(environment)
        lock_key = (str(self.acme_root.resolve()), environment, norm_fqdn)
        with _ORDER_LOCKS_GUARD:
            tlock = _ORDER_LOCKS.get(lock_key)
            if tlock is None:
                tlock = threading.Lock()
                _ORDER_LOCKS[lock_key] = tlock

        if not tlock.acquire(blocking=False):
            yield False
            return

        lock_hash = hashlib.sha256(norm_fqdn.encode("utf-8")).hexdigest()[:16]
        lock_path = edir / f".lock.{lock_hash}"
        fd = -1
        flocked = False
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            os.chmod(lock_path, 0o600)
            if fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    flocked = True
                except OSError:
                    yield False
                    return
            yield True
        finally:
            if flocked and fcntl is not None and fd >= 0:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            if fd >= 0:
                os.close(fd)
            tlock.release()

    # ---------------- Pending TXT Cleanup Journal (Crash Recovery) ----------------

    def _load_pending_txt_cleanups_unlocked(self) -> list[dict[str, Any]]:
        path = self.pending_cleanups_path()
        raw = self._read_json_safe(path) if path.exists() else None
        if not isinstance(raw, dict) or not isinstance(raw.get("entries"), list):
            return []
        return [dict(item) for item in raw["entries"] if isinstance(item, dict)]

    def _save_pending_txt_cleanups_unlocked(self, entries: list[dict[str, Any]]) -> None:
        self._store.remote_access.ensure_layout()
        ensure_private_dir(self.acme_root, 0o700)
        atomic_write_private_json(
            self.pending_cleanups_path(),
            {
                "schema_version": 1,
                "updated_at": self._now_utc().isoformat(),
                "entries": entries,
            },
            mode=0o600,
        )

    def has_pending_txt_cleanups(self) -> bool:
        if not self.pending_cleanups_path().exists():
            return False
        with self._acquire_cleanup_lock():
            return len(self._load_pending_txt_cleanups_unlocked()) > 0

    def _record_pending_txt_cleanup(
        self,
        *,
        environment: str,
        zone: DNSZone,
        fqdn: str,
        record_id: str,
        expected_value: str,
        now: datetime,
    ) -> dict[str, Any]:
        entry = {
            "id": f"txt-{secrets.token_hex(8)}",
            "provider": zone.provider,
            "zone_id": zone.zone_id,
            "zone_name": zone.zone_name,
            "fqdn": normalize_and_validate_fqdn(fqdn, allow_empty=False),
            "challenge_fqdn": build_acme_challenge_fqdn(fqdn),
            "record_id": str(record_id),
            "expected_value": str(expected_value),
            "environment": environment,
            "created_at": now.isoformat(),
        }
        with self._acquire_cleanup_lock():
            entries = self._load_pending_txt_cleanups_unlocked()
            entries.append(entry)
            self._save_pending_txt_cleanups_unlocked(entries)
        return entry

    def _remove_pending_txt_cleanup(self, entry_id: str) -> None:
        with self._acquire_cleanup_lock():
            entries = self._load_pending_txt_cleanups_unlocked()
            kept = [e for e in entries if str(e.get("id") or "") != entry_id]
            if len(kept) != len(entries):
                self._save_pending_txt_cleanups_unlocked(kept)

    def _cleanup_single_txt_entry(
        self,
        entry: dict[str, Any],
        *,
        adapter: DNSProviderAdapter | None = None,
    ) -> tuple[bool, str]:
        """Attempt precise `cleanup_owned_txt` for one persisted entry.

        Returns `(remove_from_journal, status)` where `status` is one of:
        `deleted` | `already_absent` | `mismatch_skipped` | `failed`.
        """
        provider = str(entry.get("provider") or "").strip().lower()
        zone_id = str(entry.get("zone_id") or "").strip()
        zone_name = str(entry.get("zone_name") or "").strip().lower().rstrip(".")
        fqdn = str(entry.get("fqdn") or "").strip().lower().rstrip(".")
        record_id = str(entry.get("record_id") or "").strip()
        expected_value = str(entry.get("expected_value") or "").strip()
        if not (provider and zone_id and zone_name and fqdn and record_id and expected_value):
            return True, "mismatch_skipped"

        use_adapter = adapter
        if use_adapter is None or use_adapter.provider_name != provider:
            creds_doc = self._store.remote_access.get_dns_credentials_raw()
            if not isinstance(creds_doc, dict) or str(creds_doc.get("provider") or "").lower() != provider:
                return False, "failed"
            use_adapter = self._adapter_factory(provider, dict(creds_doc["credentials"]))

        try:
            rr_name = compute_rr_name(fqdn, zone_name)
        except DNSProviderError:
            rr_name = "@"
        zone = DNSZone(
            provider=provider,
            zone_id=zone_id,
            zone_name=zone_name,
            rr_name=rr_name,
            fqdn=fqdn,
        )
        try:
            deleted = use_adapter.cleanup_owned_txt(zone, fqdn, record_id, expected_value)
            return True, ("deleted" if deleted else "already_absent")
        except DNSProviderError as exc:
            if exc.code == "DNS_TXT_CLEANUP_MISMATCH":
                # Foreign/mutated record: NEVER delete it, drop stale journal entry so it never retries deleting foreign data.
                logger.warning("ACME TXT cleanup skipped due to ownership/value mismatch (entry_id=%s)", entry.get("id"))
                return True, "mismatch_skipped"
            logger.warning("ACME TXT cleanup deferred (entry_id=%s, code=%s)", entry.get("id"), exc.code)
            return False, "failed"
        except Exception:
            logger.warning("ACME TXT cleanup encountered unexpected error (entry_id=%s)", entry.get("id"))
            return False, "failed"

    def cleanup_pending_txt_records(self) -> dict[str, Any]:
        """Retry cleaning up any leftover `_acme-challenge` TXT records recorded in `pending_txt_cleanups.json`.

        CRITICAL: Never deletes TXT records belonging to an active in-flight issuance/propagation!
        Each entry attempts a non-blocking `(environment, fqdn)` order lock first and skips if busy.
        """
        with self._inflight_cond:
            if self._shutdown_event.is_set():
                return {
                    "ok": False,
                    "error_code": "RA_ACME_ABORTED_SHUTDOWN",
                    "cleaned": 0,
                    "already_absent": 0,
                    "skipped_mismatch": 0,
                    "skipped_active": 0,
                    "remaining": 0,
                }
            self._inflight_count += 1
        try:
            ra_store = self._store.remote_access
            if ra_store.is_emergency_disabled():
                rem = 0
                if self.pending_cleanups_path().exists():
                    with self._acquire_cleanup_lock():
                        rem = len(self._load_pending_txt_cleanups_unlocked())
                return {
                    "ok": False,
                    "error_code": "RA_EMERGENCY_DISABLED_LOCKED",
                    "cleaned": 0,
                    "already_absent": 0,
                    "skipped_mismatch": 0,
                    "skipped_active": 0,
                    "remaining": rem,
                }
            if not self.pending_cleanups_path().exists():
                return {
                    "ok": True,
                    "cleaned": 0,
                    "already_absent": 0,
                    "skipped_mismatch": 0,
                    "skipped_active": 0,
                    "remaining": 0,
                    "acme_status": ra_store.get_acme_status_summary(),
                }
            with self._acquire_cleanup_lock():
                entries = self._load_pending_txt_cleanups_unlocked()
            if not entries:
                return {
                    "ok": True,
                    "cleaned": 0,
                    "already_absent": 0,
                    "skipped_mismatch": 0,
                    "skipped_active": 0,
                    "remaining": 0,
                    "acme_status": ra_store.get_acme_status_summary(),
                }

            cleaned = 0
            already_absent = 0
            skipped_mismatch = 0
            skipped_active = 0
            failed = 0
            for entry in entries:
                if self._shutdown_event.is_set() or ra_store.is_emergency_disabled():
                    break
                entry_id = str(entry.get("id") or "")
                entry_env = str(entry.get("environment") or "production").strip().lower()
                entry_fqdn = str(entry.get("fqdn") or "").strip().lower().rstrip(".")
                with self._try_acquire_order_lock(entry_env, entry_fqdn) as lock_acquired:
                    if not lock_acquired:
                        skipped_active += 1
                        continue
                    # Re-check journal after acquiring order lock in case the issuer's `finally` already cleaned it!
                    with self._acquire_cleanup_lock():
                        latest = self._load_pending_txt_cleanups_unlocked()
                        still_present = any(str(e.get("id") or "") == entry_id for e in latest)
                    if not still_present:
                        continue
                    should_remove, status = self._cleanup_single_txt_entry(entry)
                    if should_remove:
                        self._remove_pending_txt_cleanup(entry_id)
                    if status == "deleted":
                        cleaned += 1
                    elif status == "already_absent":
                        already_absent += 1
                    elif status == "mismatch_skipped":
                        skipped_mismatch += 1
                    else:
                        failed += 1

            with self._acquire_cleanup_lock():
                remaining = len(self._load_pending_txt_cleanups_unlocked())

            return {
                "ok": failed == 0,
                "cleaned": cleaned,
                "already_absent": already_absent,
                "skipped_mismatch": skipped_mismatch,
                "skipped_active": skipped_active,
                "failed": failed,
                "remaining": remaining,
                "acme_status": ra_store.get_acme_status_summary(),
            }
        finally:
            with self._inflight_cond:
                self._inflight_count -= 1
                if self._inflight_count == 0:
                    self._inflight_cond.notify_all()

    # ---------------- Production-Only Gateway Certificate Loader ----------------

    def _load_cert_meta_by_generation(self, environment: str, generation: str) -> dict[str, Any] | None:
        if not _validate_cert_gen_name(generation, environment):
            return None
        gen_dir = self.env_dir(environment) / "certs" / generation
        if not gen_dir.is_dir() or gen_dir.is_symlink():
            return None
        return self._read_json_safe(gen_dir / "meta.json")

    def load_cert_for_gateway(
        self,
        fqdn: str,
        *,
        environment: str = "production",
        generation: str = "",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Load and re-validate a Production ACME certificate for gateway staging/install/publish.

        HARD REDLINE: Strictly rejects `staging` certificates with `RA_ACME_STAGING_CERT_FORBIDDEN`!
        """
        if environment != "production":
            raise ACMEError("RA_ACME_STAGING_CERT_FORBIDDEN", status_code=403)
        if generation and generation.lower().startswith(("acme-stg-", "staging")):
            raise ACMEError("RA_ACME_STAGING_CERT_FORBIDDEN", status_code=403)

        norm_fqdn = normalize_and_validate_fqdn(fqdn, allow_empty=False)
        prod_dir = self.env_dir("production")
        certs_root = prod_dir / "certs"

        meta: dict[str, Any] | None = None
        if generation:
            if not _validate_cert_gen_name(generation, "production"):
                raise ACMEError("RA_ACME_STAGING_CERT_FORBIDDEN" if "stg" in generation.lower() else "RA_ACME_CERT_INVALID", status_code=422)
            gen_dir = certs_root / generation
            meta = self._read_json_safe(gen_dir / "meta.json")
        else:
            meta = self.load_current_cert_meta("production", fqdn=norm_fqdn)

        if not isinstance(meta, dict):
            raise ACMEError("RA_ACME_PRODUCTION_CERT_REQUIRED", status_code=409)

        if str(meta.get("environment") or "").strip().lower() != "production":
            raise ACMEError("RA_ACME_STAGING_CERT_FORBIDDEN", status_code=403)

        gen_id = str(meta.get("generation") or "")
        if not _validate_cert_gen_name(gen_id, "production"):
            raise ACMEError("RA_ACME_STAGING_CERT_FORBIDDEN", status_code=403)

        if str(meta.get("fqdn") or "").strip().lower() != norm_fqdn:
            raise ACMEError(
                "RA_ACME_PRODUCTION_CERT_REQUIRED",
                f"当前已签发的 Production 证书域名 ({meta.get('fqdn') or '无'}) 与目标域名 {norm_fqdn} 不匹配，请重新签发",
                status_code=409,
            )

        gen_dir = certs_root / gen_id
        if (
            not gen_dir.is_dir()
            or gen_dir.is_symlink()
            or certs_root.is_symlink()
            or prod_dir.is_symlink()
            or not gen_dir.resolve().is_relative_to(certs_root.resolve())
        ):
            raise ACMEError("RA_ACME_CERT_INVALID", "Production 证书目录不存在或路径不安全", status_code=500)

        chain_path = gen_dir / "chain.pem"
        key_path = gen_dir / "key.pem"
        if (
            not chain_path.is_file()
            or chain_path.is_symlink()
            or not key_path.is_file()
            or key_path.is_symlink()
        ):
            raise ACMEError("RA_ACME_PRODUCTION_CERT_REQUIRED", "Production 证书链或私钥文件缺失", status_code=409)

        chain_bytes = chain_path.read_bytes()
        key_bytes = key_path.read_bytes()
        ref_now = self._now_utc(now)
        val = validate_issued_cert_chain(chain_bytes, key_bytes, norm_fqdn, now=ref_now)
        if meta.get("leaf_sha256") and str(meta["leaf_sha256"]).lower() != val["leaf_sha256"].lower():
            raise ACMEError("RA_ACME_CERT_INVALID", "Production 证书摘要与元数据不匹配", status_code=500)

        return {
            "environment": "production",
            "generation": gen_id,
            "fqdn": norm_fqdn,
            "chain_pem": chain_bytes.decode("utf-8"),
            "key_pem": key_bytes.decode("utf-8"),
            "leaf_sha256": val["leaf_sha256"],
            "bundle_sha256": val["bundle_sha256"],
            "not_before": val["not_before"],
            "not_after": val["not_after"],
            "total_lifetime_days": val["total_lifetime_days"],
            "days_remaining": val["days_remaining"],
        }

    def _retire_order_dir_best_effort(self, order_dir: Path) -> None:
        """Securely remove a stale/expired/404/410 persisted order directory (including `pending_key.pem`)."""
        if not order_dir.exists() or order_dir.is_symlink():
            return
        pending_key = order_dir / "pending_key.pem"
        if pending_key.is_file() and not pending_key.is_symlink():
            try:
                pending_key.unlink()
            except OSError:
                pass
        shutil.rmtree(order_dir, ignore_errors=True)
        try:
            _fsync_dir(order_dir.parent)
        except OSError:
            pass

    def _query_gateway_live_managed_cert(self, fqdn: str) -> tuple[bool, bool, str, str]:
        """Actively query gateway-ctl `/v1/remote-access/status` for live readiness AND managed leaf SHA-256.

        Returns `(gw_reachable, gw_ready_and_clean, live_leaf_sha256, source_generation)`.
        `gw_ready_and_clean` is True ONLY when gateway reports `ready=True`, `mode="managed"`,
        non-drift/non-invalid `cert_status.status`, and matching `fqdn`!
        """
        norm_fqdn = str(fqdn or "").strip().lower().rstrip(".")
        driver = self._gateway_driver_getter()
        if driver is None or not hasattr(driver, "get_remote_access_status"):
            return False, False, "", ""
        try:
            gw_st = driver.get_remote_access_status()
        except Exception:
            return False, False, "", ""
        if not isinstance(gw_st, dict) or not gw_st.get("ok"):
            return False, False, "", ""
        gw_ready = gateway_status_is_ready(gw_st)
        cert_st = gw_st.get("cert_status")
        if not isinstance(cert_st, dict):
            return True, False, "", ""
        if str(cert_st.get("mode") or "").strip().lower() != "managed":
            return True, False, "", ""
        cert_status_val = str(cert_st.get("status") or "").strip().lower()
        if cert_status_val in {"drift", "invalid", "unconfigured"}:
            return True, False, str(cert_st.get("leaf_sha256") or "").strip(), str(cert_st.get("source_generation") or "").strip()
        cert_fqdn = str(cert_st.get("fqdn") or "").strip().lower().rstrip(".")
        if cert_fqdn and norm_fqdn and cert_fqdn != norm_fqdn:
            return True, False, "", ""
        return (
            True,
            gw_ready,
            str(cert_st.get("leaf_sha256") or "").strip(),
            str(cert_st.get("source_generation") or "").strip(),
        )

    def _clear_pending_delivery_for_fqdn(
        self,
        fqdn: str,
        *,
        expected_generation: str = "",
        now: datetime | None = None,
    ) -> None:
        norm_fqdn = str(fqdn or "").strip().lower().rstrip(".")
        ref_now = self._now_utc(now)

        def _mut(state: dict[str, Any]) -> None:
            pending_map = state.get("pending_delivery_by_fqdn")
            if not isinstance(pending_map, dict):
                pending_map = {}
                state["pending_delivery_by_fqdn"] = pending_map
            entry = pending_map.get(norm_fqdn)
            if isinstance(entry, dict):
                if not expected_generation or str(entry.get("generation") or "") == expected_generation:
                    pending_map.pop(norm_fqdn, None)
            top_gen = str(state.get("pending_delivery_generation") or "")
            top_fqdn = str(state.get("pending_delivery_fqdn") or "").strip().lower().rstrip(".")
            if top_gen and (not top_fqdn or top_fqdn == norm_fqdn) and (not expected_generation or top_gen == expected_generation):
                state["pending_delivery_generation"] = ""
                state["pending_delivery_fqdn"] = ""
                state["pending_delivery_leaf_sha256"] = ""
                state["delivery_next_retry_at"] = None
                state["delivery_consecutive_failures"] = 0
                if state.get("status") == "delivery_pending":
                    existing_next = parse_utc_iso(state.get("next_allowed_at"))
                    if state.get("circuit_open"):
                        state["status"] = "backoff" if (existing_next is not None and existing_next > ref_now) else "circuit_open"
                    else:
                        state["status"] = "backoff" if (existing_next is not None and existing_next > ref_now) else "valid"

        self._mutate_env_state("production", _mut, now=ref_now)

    def record_gateway_installed(
        self,
        *,
        generation: str,
        leaf_sha256: str,
        fqdn: str = "",
        reload_mode: str = "apply_activated",
        now: datetime | None = None,
    ) -> None:
        ref_now = self._now_utc(now)
        norm_fqdn = str(fqdn or "").strip().lower().rstrip(".")
        norm_leaf = str(leaf_sha256 or "").strip().lower()
        gen_str = str(generation or "").strip()

        def _mut(state: dict[str, Any]) -> None:
            eff_fqdn = norm_fqdn or str(state.get("gateway_installed_fqdn") or state.get("fqdn") or "").strip().lower().rstrip(".")
            state["gateway_installed_fqdn"] = eff_fqdn
            state["gateway_installed_sha256"] = str(leaf_sha256 or "")
            state["gateway_installed_generation"] = gen_str
            state["gateway_last_reload_mode"] = str(reload_mode or "")
            state["gateway_delivered_at"] = ref_now.isoformat()

            pending_map = state.get("pending_delivery_by_fqdn")
            if not isinstance(pending_map, dict):
                pending_map = {}
                state["pending_delivery_by_fqdn"] = pending_map

            # Only clear pending delivery if the installed leaf/gen matches the pending entry (never clear a newer pending cert!)
            p_entry = pending_map.get(eff_fqdn) if eff_fqdn else None
            if isinstance(p_entry, dict):
                p_leaf = str(p_entry.get("leaf_sha256") or "").strip().lower()
                p_gen = str(p_entry.get("generation") or "").strip()
                if (norm_leaf and p_leaf and norm_leaf == p_leaf) or (gen_str and p_gen and gen_str == p_gen):
                    pending_map.pop(eff_fqdn, None)

            top_gen = str(state.get("pending_delivery_generation") or "").strip()
            top_leaf = str(state.get("pending_delivery_leaf_sha256") or "").strip().lower()
            top_fqdn = str(state.get("pending_delivery_fqdn") or "").strip().lower().rstrip(".")
            matches_top = (
                not top_gen
                or (
                    (not top_fqdn or not eff_fqdn or top_fqdn == eff_fqdn)
                    and (
                        (norm_leaf and top_leaf and norm_leaf == top_leaf)
                        or (gen_str and top_gen == gen_str)
                        or (not top_leaf and norm_leaf)
                    )
                )
            )
            if matches_top:
                state["pending_delivery_generation"] = ""
                state["pending_delivery_fqdn"] = ""
                state["pending_delivery_leaf_sha256"] = ""
                state["delivery_next_retry_at"] = None
                state["delivery_consecutive_failures"] = 0
                if state.get("last_error_code") == "RA_ACME_DELIVERY_FAILED":
                    state["last_error_code"] = ""
                    state["last_error_message"] = ""
                if state.get("status") == "delivery_pending":
                    existing_next = parse_utc_iso(state.get("next_allowed_at"))
                    if state.get("circuit_open"):
                        state["status"] = "backoff" if (existing_next is not None and existing_next > ref_now) else "circuit_open"
                    else:
                        state["status"] = "backoff" if (existing_next is not None and existing_next > ref_now) else "valid"

        self._mutate_env_state("production", _mut, now=ref_now)

    def deliver_production_cert_to_gateway(
        self,
        fqdn: str,
        *,
        generation: str = "",
        environment: str = "production",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Deliver a validated Production ACME certificate to local gateway-ctl via UDS `install-managed`.

        Coordinates with `store.publish_lock` so background ACME renewals and managed publish/reapply
        can NEVER race or overwrite a freshly renewed certificate with an older generation.
        """
        if environment != "production":
            raise ACMEError("RA_ACME_STAGING_CERT_FORBIDDEN", status_code=403)
        norm_fqdn = normalize_and_validate_fqdn(fqdn, allow_empty=False)
        ra_store = self._store.remote_access
        if self._shutdown_event.is_set():
            raise ACMEError("RA_ACME_ABORTED_SHUTDOWN", status_code=503)
        if ra_store.is_emergency_disabled():
            raise ACMEError("RA_EMERGENCY_DISABLED_LOCKED", status_code=409)

        publish_lock = getattr(self._store, "publish_lock", None)
        lock_ctx = publish_lock if publish_lock is not None else contextlib.nullcontext()
        with lock_ctx:
            ref_now = self._now_utc(now)
            if self._shutdown_event.is_set():
                raise ACMEError("RA_ACME_ABORTED_SHUTDOWN", status_code=503)
            if ra_store.is_emergency_disabled():
                raise ACMEError("RA_EMERGENCY_DISABLED_LOCKED", status_code=409)

            # Re-verify active config is STILL managed Mode B for this exact FQDN inside publish_lock
            active_cfg = ra_store.load_active()
            if not (
                active_cfg.enabled
                and active_cfg.mode == "managed"
                and str(active_cfg.fqdn or "").strip().lower().rstrip(".") == norm_fqdn
            ):
                return {
                    "ok": False,
                    "delivered": False,
                    "skipped": True,
                    "error_code": "RA_ACME_CONFIG_CHANGED",
                }

            # Strictly use `current.json["by_fqdn"][norm_fqdn]` as the SOLE authoritative latest generation!
            # NEVER compare generation IDs lexicographically AND NEVER fall back to caller's stale `generation`
            # if `current.json` is missing, corrupted, or lacks a valid entry for `norm_fqdn`!
            cur_meta = self._load_authoritative_current_cert_meta("production", fqdn=norm_fqdn)
            effective_gen = str(cur_meta["generation"])

            cert = self.load_cert_for_gateway(norm_fqdn, environment="production", generation=effective_gen, now=ref_now)
            driver = self._gateway_driver_getter()
            if driver is None or not hasattr(driver, "install_managed_cert"):
                return self._record_delivery_failure(
                    cert["generation"],
                    "RA_GATEWAY_CAPABILITY_MISSING",
                    ERROR_CODE_MESSAGES["RA_GATEWAY_CAPABILITY_MISSING"],
                    fqdn=norm_fqdn,
                    leaf_sha256=cert["leaf_sha256"],
                    now=ref_now,
                )

            res = driver.install_managed_cert(
                {
                    "fqdn": cert["fqdn"],
                    "chain_pem": cert["chain_pem"],
                    "key_pem": cert["key_pem"],
                    "source_generation": cert["generation"],
                }
            )
            post_now = self._now_utc(now)
            if isinstance(res, dict) and res.get("ok"):
                reload_mode = str(res.get("mode") or "hot_reload")
                # Post-delivery verification: re-query gateway status (when available) to confirm BOTH
                # `ready == True` AND live `leaf_sha256 == cert["leaf_sha256"]` BEFORE clearing pending_delivery!
                if hasattr(driver, "get_remote_access_status"):
                    gw_ok, gw_ready, gw_live_leaf, _ = self._query_gateway_live_managed_cert(norm_fqdn)
                    if not gw_ok:
                        return self._record_delivery_failure(
                            cert["generation"],
                            "RA_ACME_DELIVERY_UNVERIFIED",
                            ERROR_CODE_MESSAGES["RA_ACME_DELIVERY_UNVERIFIED"],
                            fqdn=norm_fqdn,
                            leaf_sha256=cert["leaf_sha256"],
                            now=post_now,
                        )
                    if not gw_ready or gw_live_leaf.lower() != cert["leaf_sha256"].lower():
                        return self._record_delivery_failure(
                            cert["generation"],
                            "RA_ACME_DELIVERY_DRIFT",
                            f"证书交付后网关未就绪或呈现指纹不一致 (ready={gw_ready}, live_leaf={gw_live_leaf[:12] or 'none'})",
                            fqdn=norm_fqdn,
                            leaf_sha256=cert["leaf_sha256"],
                            now=post_now,
                        )
                self.record_gateway_installed(
                    generation=cert["generation"],
                    leaf_sha256=cert["leaf_sha256"],
                    fqdn=norm_fqdn,
                    reload_mode=reload_mode,
                    now=post_now,
                )
                return {
                    "ok": True,
                    "delivered": True,
                    "mode": reload_mode,
                    "changed": bool(res.get("changed", True)),
                    "restarted": bool(res.get("restarted", False)),
                    "generation": cert["generation"],
                    "leaf_sha256": cert["leaf_sha256"],
                    "verification_status": str(res.get("verification_status") or ""),
                }

            err_code = str((res or {}).get("error_code") or "RA_ACME_DELIVERY_FAILED")
            err_msg = sanitize_sensitive_text(
                str((res or {}).get("error") or ERROR_CODE_MESSAGES.get(err_code, ERROR_CODE_MESSAGES["RA_ACME_DELIVERY_FAILED"])),
                self._store.collect_known_secrets(),
            )
            return self._record_delivery_failure(
                cert["generation"],
                err_code,
                err_msg,
                fqdn=norm_fqdn,
                leaf_sha256=cert["leaf_sha256"],
                now=post_now,
            )

    def _record_delivery_failure(
        self,
        generation: str,
        err_code: str,
        err_msg: str,
        *,
        fqdn: str = "",
        leaf_sha256: str = "",
        now: datetime,
    ) -> dict[str, Any]:
        norm_fqdn = str(fqdn or "").strip().lower().rstrip(".")
        safe_msg = sanitize_sensitive_text(err_msg, self._store.collect_known_secrets())

        def _mut(state: dict[str, Any]) -> str:
            fails = int(state.get("delivery_consecutive_failures") or 0) + 1
            delay = _compute_acme_backoff_seconds(
                fails,
                None,
                min_backoff_sec=self.delivery_min_backoff_sec,
                max_backoff_sec=self.delivery_max_backoff_sec,
            )
            retry_at = (now + timedelta(seconds=delay)).isoformat()
            existing_next = parse_utc_iso(state.get("next_allowed_at"))
            if existing_next is None or existing_next <= now:
                state["status"] = "delivery_pending"
            state["pending_delivery_generation"] = generation
            if norm_fqdn:
                state["pending_delivery_fqdn"] = norm_fqdn
            if leaf_sha256:
                state["pending_delivery_leaf_sha256"] = leaf_sha256
            pending_map = state.get("pending_delivery_by_fqdn")
            if not isinstance(pending_map, dict):
                pending_map = {}
                state["pending_delivery_by_fqdn"] = pending_map
            if norm_fqdn:
                prev_entry = pending_map.get(norm_fqdn) if isinstance(pending_map.get(norm_fqdn), dict) else {}
                pending_map[norm_fqdn] = {
                    **prev_entry,
                    "generation": generation,
                    "leaf_sha256": leaf_sha256 or str(prev_entry.get("leaf_sha256") or ""),
                    "delivery_next_retry_at": retry_at,
                }
            state["delivery_consecutive_failures"] = fails
            state["delivery_next_retry_at"] = retry_at
            state["last_error_code"] = "RA_ACME_DELIVERY_FAILED"
            state["last_error_message"] = safe_msg
            return retry_at

        _saved, retry_at = self._mutate_env_state("production", _mut, now=now)
        return {
            "ok": False,
            "delivered": False,
            "generation": generation,
            "error_code": "RA_ACME_DELIVERY_FAILED",
            "gateway_error_code": err_code,
            "delivery_next_retry_at": retry_at,
        }

    # ---------------- Pre-Write Safety Guard ----------------

    def _reverify_pre_write_guard(
        self,
        *,
        expected_provider: str,
        expected_fp: str,
        expected_updated_at: Any,
        expected_fqdn: str,
        expected_cred_digest: str = "",
        require_active_managed: bool = False,
    ) -> None:
        if self._shutdown_event.is_set():
            raise _ACMEPreWriteAbort("RA_ACME_ABORTED_SHUTDOWN", ERROR_CODE_MESSAGES["RA_ACME_ABORTED_SHUTDOWN"])
        ra_store = self._store.remote_access
        with ra_store.lock:
            if self._shutdown_event.is_set():
                raise _ACMEPreWriteAbort("RA_ACME_ABORTED_SHUTDOWN", ERROR_CODE_MESSAGES["RA_ACME_ABORTED_SHUTDOWN"])
            if ra_store.is_emergency_disabled():
                raise _ACMEPreWriteAbort("RA_EMERGENCY_DISABLED_LOCKED", ERROR_CODE_MESSAGES["RA_EMERGENCY_DISABLED_LOCKED"])
            latest_creds = ra_store.get_dns_credentials_raw()
            if not isinstance(latest_creds, dict):
                raise _ACMEPreWriteAbort("DNS_CREDENTIALS_MISSING", ERROR_CODE_MESSAGES["DNS_CREDENTIALS_MISSING"])
            latest_provider = str(latest_creds.get("provider") or "")
            latest_raw = latest_creds.get("credentials") if isinstance(latest_creds.get("credentials"), dict) else {}
            if (
                latest_provider != expected_provider
                or str(latest_creds.get("credential_fingerprint_short") or "") != expected_fp
                or latest_creds.get("updated_at") != expected_updated_at
                or (expected_cred_digest and _credential_digest(latest_provider, latest_raw) != expected_cred_digest)
            ):
                raise _ACMEPreWriteAbort("RA_ACME_CREDENTIALS_CHANGED", ERROR_CODE_MESSAGES["RA_ACME_CREDENTIALS_CHANGED"])
            if require_active_managed:
                active = ra_store.load_active()
                if (
                    not active.enabled
                    or active.mode != "managed"
                    or str(active.fqdn or "").strip().lower() != expected_fqdn
                ):
                    raise _ACMEPreWriteAbort("RA_ACME_CONFIG_CHANGED", ERROR_CODE_MESSAGES["RA_ACME_CONFIG_CHANGED"])

    # ---------------- Account Persistence (Env-Locked) ----------------

    def _ensure_account(
        self,
        environment: str,
        *,
        tos_accepted: bool,
        contact_email: str | None,
        now: datetime,
        pre_send_guard: Callable[[str], None] | None = None,
    ) -> tuple[ec.EllipticCurvePrivateKey, str, str, _ACMEProtocolClient]:
        with self._acquire_env_lock(environment):
            edir = self._ensure_env_layout(environment)
            key_path = edir / "account_key.pem"
            acct_path = edir / "account.json"

            existing_acct = self._read_json_safe(acct_path) if acct_path.exists() else None
            if key_path.exists():
                if key_path.is_symlink():
                    raise ACMEError("RA_ACME_ACCOUNT_REJECTED", "ACME 账户密钥不能是符号链接", status_code=500)
                account_key = load_ec_p256_private_key_pem(key_path.read_bytes())
            else:
                if not tos_accepted:
                    raise ACMEError("RA_ACME_TOS_REQUIRED", status_code=400)
                account_key = generate_ec_p256_key()
                atomic_write_private_bytes(key_path, serialize_private_key_pem(account_key), mode=0o600)

            jwk = public_key_to_jwk(account_key.public_key())
            thumbprint = compute_jwk_thumbprint(jwk)
            directory_url = self._directory_urls[environment]

            if (
                isinstance(existing_acct, dict)
                and existing_acct.get("account_url")
                and existing_acct.get("jwk_thumbprint") == thumbprint
                and bool(existing_acct.get("tos_accepted"))
            ):
                if not tos_accepted and not existing_acct.get("tos_accepted"):
                    raise ACMEError("RA_ACME_TOS_REQUIRED", status_code=400)
                client = _ACMEProtocolClient(
                    directory_url=directory_url,
                    account_key=account_key,
                    account_url=str(existing_acct["account_url"]),
                    transport=self._acme_transport,
                    clock=self._clock,
                    secret_values_getter=self._store.collect_known_secrets,
                )
                return account_key, str(existing_acct["account_url"]), thumbprint, client

            if not tos_accepted:
                raise ACMEError("RA_ACME_TOS_REQUIRED", status_code=400)

            client = _ACMEProtocolClient(
                directory_url=directory_url,
                account_key=account_key,
                account_url=None,
                transport=self._acme_transport,
                clock=self._clock,
                secret_values_getter=self._store.collect_known_secrets,
            )
            directory = client.fetch_directory()
            reg_payload: dict[str, Any] = {"termsOfServiceAgreed": True}
            if contact_email:
                reg_payload["contact"] = [f"mailto:{contact_email.strip()}"]

            resp = client.signed_post(
                directory["newAccount"],
                reg_payload,
                use_jwk=True,
                stage="account",
                pre_send_guard=pre_send_guard,
            )
            acct_url = str(resp.headers.get("Location") or "").strip()
            if not acct_url:
                raise ACMEError("RA_ACME_ACCOUNT_REJECTED", "ACME 账户注册响应缺少 Location (kid)", status_code=502)
            acct_url = client._validate_same_origin_url(acct_url, "account")
            client.account_url = acct_url

            acct_doc = {
                "schema_version": 1,
                "environment": environment,
                "account_url": acct_url,
                "jwk_thumbprint": thumbprint,
                "contact_email": contact_email.strip() if contact_email else "",
                "tos_accepted": True,
                "created_at": now.isoformat(),
                "updated_at": now.isoformat(),
            }
            atomic_write_private_json(acct_path, acct_doc, mode=0o600)
            return account_key, acct_url, thumbprint, client

    # ---------------- Propagation Wait & Honest Retry-After Order Polling ----------------

    def _wait_for_txt_propagation(
        self,
        challenge_fqdn: str,
        expected_value: str,
        *,
        guard_fn: Callable[[], None] | None = None,
    ) -> None:
        deadline = time.monotonic() + self.propagation_timeout_sec
        attempt = 0
        while True:
            if self._shutdown_event.is_set():
                raise _ACMEPreWriteAbort("RA_ACME_ABORTED_SHUTDOWN", ERROR_CODE_MESSAGES["RA_ACME_ABORTED_SHUTDOWN"])
            if guard_fn is not None:
                guard_fn()
            attempt += 1
            try:
                values = self._txt_resolver(challenge_fqdn) or []
            except Exception:
                values = []
            if any(str(v).strip().strip('"') == expected_value for v in values):
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ACMEError(
                    "RA_ACME_DNS_PROPAGATION_TIMEOUT",
                    f"等待 {challenge_fqdn} TXT 记录传播超时（已检查 {attempt} 次）",
                    status_code=504,
                    occurred_at=self._now_utc(),
                )
            self._sleep(min(self.propagation_poll_interval_sec, remaining))

    def _compute_honest_poll_wait(
        self,
        resp: httpx.Response | None,
        *,
        waited_sec: float,
        stage: str,
    ) -> float:
        """Honestly respect ACME server `Retry-After` without truncating long delays (e.g. 120s -> 10s).

        If the server's advised wait exceeds the remaining poll timeout budget, immediately exit polling
        with `retry_after` set so callers wait honestly rather than polling early.
        """
        resp_now = self._now_utc()
        retry_after = (
            _parse_retry_after_header(resp.headers.get("Retry-After"), now=resp_now)
            if resp is not None
            else None
        )
        if retry_after is not None and retry_after > 0:
            wait_s = float(retry_after)
            if waited_sec + wait_s > self.order_poll_timeout_sec:
                err_code = "RA_ACME_ORDER_FAILED" if stage == "order" else "RA_ACME_CHALLENGE_FAILED"
                raise ACMEError(
                    err_code,
                    f"ACME 服务端要求等待 {retry_after} 秒后再轮询（超出当前等待预算），已遵守 Retry-After 延后重试",
                    status_code=503,
                    retry_after=int(retry_after),
                    occurred_at=resp_now,
                )
            return wait_s
        wait_s = self.order_poll_interval_sec
        if waited_sec + wait_s > self.order_poll_timeout_sec:
            err_code = "RA_ACME_ORDER_FAILED" if stage == "order" else "RA_ACME_CHALLENGE_FAILED"
            raise ACMEError(
                err_code,
                "等待 ACME 服务端状态更新超时",
                status_code=504,
                occurred_at=resp_now,
            )
        return wait_s

    def _poll_authorization(
        self,
        client: _ACMEProtocolClient,
        authz_url: str,
        *,
        initial_resp: httpx.Response | None = None,
    ) -> dict[str, Any]:
        waited_sec = 0.0
        # Avoid zero-delay tight polling immediately after triggering challenge validation unless already valid.
        if initial_resp is not None:
            init_status = ""
            try:
                init_doc = initial_resp.json()
                if isinstance(init_doc, dict):
                    init_status = str(init_doc.get("status") or "").strip().lower()
            except ValueError:
                init_status = ""
            if init_status != "valid":
                init_wait = self._compute_honest_poll_wait(initial_resp, waited_sec=waited_sec, stage="challenge")
                self._sleep(init_wait)
                waited_sec += init_wait

        for _ in range(self.order_poll_max_attempts):
            if self._shutdown_event.is_set():
                raise _ACMEPreWriteAbort("RA_ACME_ABORTED_SHUTDOWN", ERROR_CODE_MESSAGES["RA_ACME_ABORTED_SHUTDOWN"])
            resp = client.signed_post(authz_url, None, stage="challenge")
            doc = client._safe_json(resp, "authorization")
            status = str(doc.get("status") or "").strip().lower()
            if status == "valid":
                return doc
            if status in {"invalid", "deactivated", "expired", "revoked"}:
                raise self._extract_challenge_error(doc)
            wait_s = self._compute_honest_poll_wait(resp, waited_sec=waited_sec, stage="challenge")
            self._sleep(wait_s)
            waited_sec += wait_s
        raise ACMEError("RA_ACME_CHALLENGE_FAILED", "等待 ACME 授权校验状态超时", status_code=504, occurred_at=self._now_utc())

    def _extract_challenge_error(self, authz_doc: dict[str, Any]) -> ACMEError:
        known = self._store.collect_known_secrets()
        resp_now = self._now_utc()
        for ch in authz_doc.get("challenges") or []:
            if not isinstance(ch, dict):
                continue
            err = ch.get("error")
            if isinstance(err, dict):
                etype = str(err.get("type") or "").lower()
                detail = sanitize_sensitive_text(str(err.get("detail") or ""), known)[:240]
                if etype.endswith(":caa"):
                    return ACMEError(
                        "RA_ACME_CAA_REJECTED",
                        detail or ERROR_CODE_MESSAGES["RA_ACME_CAA_REJECTED"],
                        status_code=400,
                        circuit_breaking=True,
                        occurred_at=resp_now,
                    )
                if etype.endswith(":ratelimited"):
                    return ACMEError(
                        "RA_ACME_RATE_LIMITED",
                        detail or ERROR_CODE_MESSAGES["RA_ACME_RATE_LIMITED"],
                        status_code=429,
                        occurred_at=resp_now,
                    )
                if etype.endswith(":rejectedidentifier") or etype.endswith(":unsupportedidentifier"):
                    return ACMEError(
                        "RA_ACME_POLICY_REJECTED",
                        detail or ERROR_CODE_MESSAGES["RA_ACME_POLICY_REJECTED"],
                        status_code=400,
                        circuit_breaking=True,
                        occurred_at=resp_now,
                    )
                return ACMEError(
                    "RA_ACME_CHALLENGE_FAILED",
                    detail or ERROR_CODE_MESSAGES["RA_ACME_CHALLENGE_FAILED"],
                    status_code=400,
                    occurred_at=resp_now,
                )
        return ACMEError("RA_ACME_CHALLENGE_FAILED", status_code=400, occurred_at=resp_now)

    def _classify_invalid_order_error(
        self,
        order_doc: dict[str, Any],
        resp: httpx.Response | None,
        *,
        default_generic: bool = True,
    ) -> ACMEError | None:
        """Classify an HTTP 200 ACME order in `status == 'invalid'` preserving circuit-breakers & `Retry-After`."""
        resp_now = self._now_utc()
        retry_after = (
            _parse_retry_after_header(resp.headers.get("Retry-After"), now=resp_now)
            if resp is not None
            else None
        )
        upstream_status = resp.status_code if resp is not None else 200
        err = order_doc.get("error") if isinstance(order_doc.get("error"), dict) else {}
        candidates: list[dict[str, Any]] = []
        if err:
            candidates.append(err)
            subs = err.get("subproblems")
            if isinstance(subs, list):
                candidates.extend(sp for sp in subs if isinstance(sp, dict))

        known = self._store.collect_known_secrets()
        fallback_detail = sanitize_sensitive_text(str(err.get("detail") or ""), known)[:240] if err else ""
        fallback_ptype = str(err.get("type") or "").strip() if err else ""

        for item in candidates:
            ptype = str(item.get("type") or "").strip()
            low_type = ptype.lower()
            detail = sanitize_sensitive_text(str(item.get("detail") or ""), known)[:240] or fallback_detail
            if low_type.endswith(":ratelimited"):
                return ACMEError(
                    "RA_ACME_RATE_LIMITED",
                    detail or ERROR_CODE_MESSAGES["RA_ACME_RATE_LIMITED"],
                    status_code=429,
                    retry_after=retry_after,
                    occurred_at=resp_now,
                    upstream_status_code=upstream_status,
                    acme_problem_type=ptype,
                )
            if low_type.endswith(":caa"):
                return ACMEError(
                    "RA_ACME_CAA_REJECTED",
                    detail or ERROR_CODE_MESSAGES["RA_ACME_CAA_REJECTED"],
                    status_code=400,
                    retry_after=retry_after,
                    circuit_breaking=True,
                    occurred_at=resp_now,
                    upstream_status_code=upstream_status,
                    acme_problem_type=ptype,
                )
            if any(
                low_type.endswith(suffix)
                for suffix in (":rejectedidentifier", ":unsupportedidentifier", ":badpublickey", ":unsupportedcontact", ":invalidcontact")
            ):
                return ACMEError(
                    "RA_ACME_POLICY_REJECTED",
                    detail or ERROR_CODE_MESSAGES["RA_ACME_POLICY_REJECTED"],
                    status_code=400,
                    retry_after=retry_after,
                    circuit_breaking=True,
                    occurred_at=resp_now,
                    upstream_status_code=upstream_status,
                    acme_problem_type=ptype,
                )
            if any(
                low_type.endswith(suffix)
                for suffix in (":accountdoesnotexist", ":useractionrequired", ":agreementrequired")
            ):
                return ACMEError(
                    "RA_ACME_ACCOUNT_REJECTED",
                    detail or ERROR_CODE_MESSAGES["RA_ACME_ACCOUNT_REJECTED"],
                    status_code=403,
                    retry_after=retry_after,
                    circuit_breaking=True,
                    occurred_at=resp_now,
                    upstream_status_code=upstream_status,
                    acme_problem_type=ptype,
                )
        if default_generic:
            return ACMEError(
                "RA_ACME_ORDER_FAILED",
                fallback_detail or "ACME 订单状态变为 invalid",
                status_code=400,
                retry_after=retry_after,
                occurred_at=resp_now,
                upstream_status_code=upstream_status,
                acme_problem_type=fallback_ptype,
            )
        return None

    def _poll_order(
        self,
        client: _ACMEProtocolClient,
        order_url: str,
        *,
        desired_statuses: set[str],
        initial_resp: httpx.Response | None = None,
        wait_before_first: bool = False,
    ) -> dict[str, Any]:
        waited_sec = 0.0
        if wait_before_first:
            init_wait = self._compute_honest_poll_wait(initial_resp, waited_sec=waited_sec, stage="order")
            self._sleep(init_wait)
            waited_sec += init_wait

        for _ in range(self.order_poll_max_attempts):
            if self._shutdown_event.is_set():
                raise _ACMEPreWriteAbort("RA_ACME_ABORTED_SHUTDOWN", ERROR_CODE_MESSAGES["RA_ACME_ABORTED_SHUTDOWN"])
            resp = client.signed_post(order_url, None, stage="order")
            doc = client._safe_json(resp, "order")
            status = str(doc.get("status") or "").strip().lower()
            if status in desired_statuses:
                return doc
            if status == "invalid":
                classified = self._classify_invalid_order_error(doc, resp, default_generic=True)
                assert classified is not None
                raise classified
            wait_s = self._compute_honest_poll_wait(resp, waited_sec=waited_sec, stage="order")
            self._sleep(wait_s)
            waited_sec += wait_s
        raise ACMEError("RA_ACME_ORDER_FAILED", "等待 ACME 订单完成超时", status_code=504, occurred_at=self._now_utc())

    # ---------------- Pre-Finalize Order Persistence & Crash Recovery ----------------

    def _find_recoverable_order(
        self,
        environment: str,
        fqdn: str,
        *,
        account_thumbprint: str,
        now: datetime,
    ) -> tuple[Path, Path, dict[str, Any]] | None:
        """Find the newest unexpired persisted order in `finalizing`/`processing`/`valid` with `pending_key.pem`."""
        orders_dir = self.env_dir(environment) / "orders"
        if not orders_dir.is_dir() or orders_dir.is_symlink():
            return None
        candidates: list[tuple[str, Path, Path, dict[str, Any]]] = []
        for item in orders_dir.iterdir():
            if not item.is_dir() or item.is_symlink() or not item.name.startswith("order-"):
                continue
            meta_path = item / "order.json"
            key_path = item / "pending_key.pem"
            if not meta_path.is_file() or meta_path.is_symlink() or not key_path.is_file() or key_path.is_symlink():
                continue
            doc = self._read_json_safe(meta_path)
            if not isinstance(doc, dict):
                continue
            if str(doc.get("environment") or "").strip().lower() != environment:
                continue
            if str(doc.get("fqdn") or "").strip().lower().rstrip(".") != fqdn:
                continue
            st = str(doc.get("status") or "").strip().lower()
            if st not in {"finalizing", "processing", "valid"}:
                continue
            saved_tp = str(doc.get("account_thumbprint") or "").strip()
            if saved_tp and account_thumbprint and saved_tp != account_thumbprint:
                continue
            if not str(doc.get("order_url") or "").strip():
                continue
            exp_dt = parse_utc_iso(doc.get("expires"))
            if exp_dt is not None and now >= exp_dt:
                self._retire_order_dir_best_effort(item)
                continue
            sort_key = str(doc.get("updated_at") or doc.get("created_at") or item.name)
            candidates.append((sort_key, meta_path, key_path, doc))
        if not candidates:
            return None
        candidates.sort(key=lambda t: t[0], reverse=True)
        _, meta_path, key_path, doc = candidates[0]
        return meta_path, key_path, doc

    # ---------------- Core Issuance & Renewal Operations ----------------

    def _enforce_env_order_gate(
        self,
        environment: str,
        *,
        cred_fp: str,
        cred_digest: str,
        reset_circuit: bool,
        now: datetime,
    ) -> dict[str, Any]:
        """Atomically re-verify environment-level `next_allowed_at` backoff and `circuit_open` under `.env.lock`."""
        with self._acquire_env_lock(environment):
            state = self._load_env_state_unlocked(environment)

            # 1. STRICT UNBYPASSABLE BACKOFF GATE (even manual triggers & force_renew CANNOT bypass!)
            next_allowed_dt = parse_utc_iso(state.get("next_allowed_at"))
            if next_allowed_dt is not None and now < next_allowed_dt:
                rem = max(1, int((next_allowed_dt - now).total_seconds()))
                raise ACMEError(
                    "RA_ACME_BACKOFF_ACTIVE",
                    f"ACME 处于限流/失败退避期，请等待 {rem} 秒后重试（手动触发不可绕过退避）",
                    status_code=429,
                    retry_after=rem,
                    next_allowed_at=next_allowed_dt.isoformat(),
                )

            # 2. CIRCUIT BREAKER GATE (auto-clears DNS auth/zone circuit ONLY when DNS credentials digest rotated)
            if state.get("circuit_open"):
                circuit_reason = str(state.get("circuit_reason") or "")
                old_fp = str(state.get("circuit_cred_fingerprint") or "")
                old_digest = str(state.get("circuit_cred_digest") or "")
                dns_creds_changed = bool(
                    circuit_reason in _DNS_CIRCUIT_ERROR_CODES
                    and (
                        (old_digest and cred_digest and cred_digest != old_digest)
                        or (not old_digest and old_fp and cred_fp != old_fp)
                    )
                )
                if dns_creds_changed or reset_circuit:
                    state["circuit_open"] = False
                    state["circuit_reason"] = ""
                    state["circuit_cred_fingerprint"] = ""
                    state["circuit_cred_digest"] = ""
                    if state.get("status") == "circuit_open":
                        state["status"] = "idle"
                    self._save_env_state_unlocked(environment, state, now=now)
                else:
                    raise ACMEError(
                        "RA_ACME_CIRCUIT_OPEN",
                        f"ACME 签发已熔断（原因: {circuit_reason or '持续错误'}），请先修复配置或凭据并显式重置熔断",
                        status_code=409,
                    )
            return state

    def _record_failure_state(
        self,
        environment: str,
        fqdn: str,
        *,
        code: str,
        message: str,
        retry_after: int | None,
        circuit_breaking: bool,
        cred_fp: str,
        cred_digest: str = "",
        now: datetime,
    ) -> str | None:
        safe_msg = sanitize_sensitive_text(message, self._store.collect_known_secrets())

        def _mut(state: dict[str, Any]) -> str | None:
            fails = int(state.get("consecutive_failures") or 0) + 1
            state["fqdn"] = fqdn
            state["consecutive_failures"] = fails
            state["last_attempt_at"] = now.isoformat()
            state["last_error_code"] = code
            state["last_error_message"] = safe_msg
            next_allowed_iso: str | None = state.get("next_allowed_at")
            if circuit_breaking:
                state["status"] = "circuit_open"
                state["circuit_open"] = True
                state["circuit_reason"] = code
                state["circuit_cred_fingerprint"] = cred_fp
                if cred_digest:
                    state["circuit_cred_digest"] = cred_digest
                if retry_after is not None and retry_after > 0:
                    candidate = now + timedelta(seconds=min(int(retry_after), MAX_RETRY_AFTER_SEC))
                    next_allowed_iso = _max_utc_iso(state.get("next_allowed_at"), candidate)
                    state["next_allowed_at"] = next_allowed_iso
            else:
                delay = _compute_acme_backoff_seconds(
                    fails,
                    retry_after,
                    min_backoff_sec=self.min_backoff_sec,
                    max_backoff_sec=self.max_backoff_sec,
                )
                candidate = now + timedelta(seconds=delay)
                next_allowed_iso = _max_utc_iso(state.get("next_allowed_at"), candidate)
                state["next_allowed_at"] = next_allowed_iso
                state["status"] = "backoff"
            return next_allowed_iso

        _saved, next_allowed_iso = self._mutate_env_state(environment, _mut, now=now)
        return next_allowed_iso

    def issue_certificate(
        self,
        *,
        environment: ACMEEnvironment,
        fqdn: str,
        tos_accepted: bool,
        contact_email: str | None = None,
        force_renew: bool = False,
        reset_circuit: bool = False,
        deliver_if_active: bool = True,
        require_active_managed: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Execute one serialized RFC 8555 DNS-01 certificate issuance/renewal for `(environment, fqdn)`."""
        if environment not in SUPPORTED_ACME_ENVIRONMENTS:
            raise ACMEError("RA_VALIDATION_FAILED", f"不支持的 ACME 环境: {environment}", status_code=422)

        with self._inflight_cond:
            if self._shutdown_event.is_set():
                raise ACMEError("RA_ACME_ABORTED_SHUTDOWN", status_code=503)
            self._inflight_count += 1
        try:
            norm_fqdn = normalize_and_validate_fqdn(fqdn, allow_empty=False)
            with self._acquire_order_lock(environment, norm_fqdn):
                result, pending_delivery_gen = self._issue_certificate_locked(
                    environment=environment,
                    fqdn=norm_fqdn,
                    tos_accepted=bool(tos_accepted),
                    contact_email=contact_email,
                    force_renew=bool(force_renew),
                    reset_circuit=bool(reset_circuit),
                    deliver_if_active=bool(deliver_if_active),
                    require_active_managed=bool(require_active_managed),
                    now=now,
                )
            # Release `(environment, fqdn)` order lock BEFORE acquiring `store.publish_lock` for gateway delivery
            # so lock ordering has zero nesting between order locks and publish_lock!
            if pending_delivery_gen is not None and environment == "production" and deliver_if_active:
                ra_store = self._store.remote_access
                with ra_store.lock:
                    active_cfg = ra_store.load_active()
                    emerg = ra_store.is_emergency_disabled()
                if (
                    not emerg
                    and not self._shutdown_event.is_set()
                    and active_cfg.enabled
                    and active_cfg.mode == "managed"
                    and str(active_cfg.fqdn or "").strip().lower().rstrip(".") == norm_fqdn
                ):
                    gw_del = self.deliver_production_cert_to_gateway(
                        norm_fqdn,
                        generation=pending_delivery_gen,
                        environment="production",
                        now=now,
                    )
                    result["gateway_delivery"] = gw_del
                    if result.get("action") == "skipped_not_due":
                        result["action"] = "delivery_retried"
                        result["ok"] = bool(gw_del.get("ok"))
                    result["acme_status"] = ra_store.get_acme_status_summary(target_fqdn=norm_fqdn)
            return result
        finally:
            with self._inflight_cond:
                self._inflight_count -= 1
                if self._inflight_count == 0:
                    self._inflight_cond.notify_all()

    def _issue_certificate_locked(
        self,
        *,
        environment: ACMEEnvironment,
        fqdn: str,
        tos_accepted: bool,
        contact_email: str | None,
        force_renew: bool,
        reset_circuit: bool,
        deliver_if_active: bool,
        require_active_managed: bool,
        now: datetime | None,
    ) -> tuple[dict[str, Any], str | None]:
        ra_store = self._store.remote_access
        ref_now = self._now_utc(now)

        if self._shutdown_event.is_set():
            raise ACMEError("RA_ACME_ABORTED_SHUTDOWN", status_code=503)
        if ra_store.is_emergency_disabled():
            raise ACMEError("RA_EMERGENCY_DISABLED_LOCKED", status_code=409)

        creds_doc = ra_store.get_dns_credentials_raw()
        if not isinstance(creds_doc, dict):
            raise ACMEError("DNS_CREDENTIALS_MISSING", status_code=400)
        provider = str(creds_doc["provider"])
        raw_creds = dict(creds_doc["credentials"])
        cred_fp = str(creds_doc.get("credential_fingerprint_short") or "")
        cred_updated_at = creds_doc.get("updated_at")
        cred_digest = _credential_digest(provider, raw_creds)

        def _guard() -> None:
            self._reverify_pre_write_guard(
                expected_provider=provider,
                expected_fp=cred_fp,
                expected_updated_at=cred_updated_at,
                expected_fqdn=fqdn,
                expected_cred_digest=cred_digest,
                require_active_managed=require_active_managed,
            )

        def _write_post_guard(_stage: str) -> None:
            _guard()

        def _new_order_post_guard(_stage: str) -> None:
            # Re-verify BOTH pre-write safety guard AND environment backoff/circuit under `.env.lock`,
            # AND re-verify `_guard()` again AFTER exiting `.env.lock` right before sending ANY HTTP POST
            # (including `badNonce` retries) so emergency disable/shutdown/cred changes during lock wait abort!
            _guard()
            self._enforce_env_order_gate(
                environment,
                cred_fp=cred_fp,
                cred_digest=cred_digest,
                reset_circuit=False,
                now=self._now_utc(now),
            )
            _guard()

        state = self._enforce_env_order_gate(
            environment,
            cred_fp=cred_fp,
            cred_digest=cred_digest,
            reset_circuit=reset_circuit,
            now=ref_now,
        )

        # 3. Check existing per-FQDN certificate validity / renewal window BEFORE creating any ACME order!
        existing_meta = self.load_current_cert_meta(environment, fqdn=fqdn)
        existing_matches_fqdn = bool(
            isinstance(existing_meta, dict)
            and str(existing_meta.get("fqdn") or "").strip().lower() == fqdn
        )
        if existing_matches_fqdn and not force_renew and not is_cert_renewal_due(existing_meta, now=ref_now):
            needs_delivery_gen: str | None = None
            if environment == "production" and deliver_if_active:
                active = ra_store.load_active()
                if active.enabled and active.mode == "managed" and str(active.fqdn or "").strip().lower().rstrip(".") == fqdn:
                    cur_leaf_sha = str(existing_meta.get("leaf_sha256") or "")
                    cur_gen = str(existing_meta.get("generation") or "")
                    gw_ok, gw_ready, gw_live_leaf, _ = self._query_gateway_live_managed_cert(fqdn)
                    if gw_ok:
                        if not gw_ready or (cur_leaf_sha and gw_live_leaf.lower() != cur_leaf_sha.lower()):
                            needs_delivery_gen = cur_gen
                    else:
                        installed_sha = str(state.get("gateway_installed_sha256") or "")
                        pending_map = state.get("pending_delivery_by_fqdn") or {}
                        p_entry = pending_map.get(fqdn) if isinstance(pending_map, dict) else None
                        if isinstance(p_entry, dict) and p_entry.get("generation"):
                            needs_delivery_gen = cur_gen
                        elif cur_leaf_sha and installed_sha.lower() != cur_leaf_sha.lower():
                            needs_delivery_gen = cur_gen
            return (
                {
                    "ok": True,
                    "action": "skipped_not_due",
                    "environment": environment,
                    "fqdn": fqdn,
                    "generation": str(existing_meta.get("generation") or ""),
                    "leaf_sha256": str(existing_meta.get("leaf_sha256") or ""),
                    "not_before": existing_meta.get("not_before"),
                    "not_after": existing_meta.get("not_after"),
                    "days_remaining": existing_meta.get("days_remaining"),
                    "gateway_delivery": None,
                    "acme_status": ra_store.get_acme_status_summary(target_fqdn=fqdn),
                },
                needs_delivery_gen,
            )

        # 4. Enforce explicit tos_accepted before touching ACME or DNS
        if not tos_accepted:
            raise ACMEError("RA_ACME_TOS_REQUIRED", status_code=400)

        edir = self._ensure_env_layout(environment)

        def _mark_attempt(st: dict[str, Any]) -> None:
            st["last_attempt_at"] = ref_now.isoformat()
            st["fqdn"] = fqdn

        self._mutate_env_state(environment, _mark_attempt, now=ref_now)

        order_id = f"order-{ref_now.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(4)}"
        order_dir = edir / "orders" / order_id
        order_meta_path = order_dir / "order.json"
        pending_key_path = order_dir / "pending_key.pem"
        order_finalized_persisted = False

        try:
            # 5. Pre-write guard before any external call
            _guard()

            # 6. Register or load persistent ACME account (isolated & locked per environment)
            account_key, _acct_url, thumbprint, client = self._ensure_account(
                environment,
                tos_accepted=tos_accepted,
                contact_email=contact_email,
                now=ref_now,
                pre_send_guard=_write_post_guard,
            )
            directory = client.fetch_directory()

            # 6.5 Crash/retry recovery: check if an unexpired finalized order + `pending_key.pem` already exists!
            #     If so, poll/download certificate paired with the persisted site key WITHOUT creating a duplicate order!
            recovered = self._find_recoverable_order(
                environment,
                fqdn,
                account_thumbprint=thumbprint,
                now=self._now_utc(now),
            )
            order_url = ""
            finalize_url = ""
            order_doc: dict[str, Any] | None = None
            site_key: ec.EllipticCurvePrivateKey | None = None
            recovered_active = False

            if recovered is not None:
                rec_meta_path, rec_key_path, rec_doc = recovered
                rec_order_url = client._validate_same_origin_url(str(rec_doc.get("order_url") or ""), "order")
                rec_finalize_url = str(rec_doc.get("finalize_url") or "").strip()
                try:
                    rec_site_key = load_ec_p256_private_key_pem(rec_key_path.read_bytes())
                except Exception:
                    self._retire_order_dir_best_effort(rec_meta_path.parent)
                    rec_site_key = None

                if rec_site_key is not None:
                    try:
                        rec_resp = client.signed_post(rec_order_url, None, stage="order")
                        rec_remote = client._safe_json(rec_resp, "order")
                    except ACMEError as rec_exc:
                        # Retire stale persisted order (incl. `pending_key.pem`) on upstream HTTP 404/410
                        # or terminal non-`orderNotReady` order errors; preserve key on transient 429/5xx/network!
                        up_status = rec_exc.upstream_status_code
                        low_ptype = str(rec_exc.acme_problem_type or "").lower()
                        is_terminal_stale = (
                            up_status in {404, 410}
                            or rec_exc.status_code in {404, 410}
                            or (
                                up_status in {400, 403}
                                and bool(low_ptype)
                                and not low_ptype.endswith(":ordernotready")
                                and not low_ptype.endswith(":badnonce")
                                and not low_ptype.endswith(":ratelimited")
                                and (
                                    low_ptype.endswith(":malformed")
                                    or low_ptype.endswith(":unauthorized")
                                    or "notfound" in low_ptype
                                    or "expired" in low_ptype
                                )
                            )
                        )
                        if is_terminal_stale:
                            self._retire_order_dir_best_effort(rec_meta_path.parent)
                            rec_remote = None
                        else:
                            raise
                    if isinstance(rec_remote, dict):
                        rec_status = str(rec_remote.get("status") or "").strip().lower()
                        if rec_status in {"valid", "processing", "ready"}:
                            order_id = str(rec_doc.get("order_id") or rec_meta_path.parent.name)
                            order_dir = rec_meta_path.parent
                            order_meta_path = rec_meta_path
                            pending_key_path = rec_key_path
                            order_url = rec_order_url
                            finalize_url = (
                                client._validate_same_origin_url(str(rec_remote.get("finalize") or rec_finalize_url), "finalize")
                                if (rec_remote.get("finalize") or rec_finalize_url)
                                else ""
                            )
                            site_key = rec_site_key
                            order_finalized_persisted = True
                            recovered_active = True
                            if rec_status == "valid":
                                order_doc = rec_remote
                            elif rec_status == "processing":
                                order_doc = self._poll_order(
                                    client,
                                    order_url,
                                    desired_statuses={"valid"},
                                    initial_resp=rec_resp,
                                    wait_before_first=True,
                                )
                            elif rec_status == "ready":
                                if not finalize_url:
                                    raise ACMEError("RA_ACME_ORDER_FAILED", "已恢复订单缺少 finalize URL", status_code=502)
                                csr_der = build_single_domain_csr_der(site_key, fqdn)
                                fin_resp = client.signed_post(
                                    finalize_url,
                                    {"csr": b64url_encode(csr_der)},
                                    stage="finalize",
                                    pre_send_guard=_write_post_guard,
                                )
                                fin_doc = client._safe_json(fin_resp, "finalize")
                                rec_doc["status"] = str(fin_doc.get("status") or "processing")
                                rec_doc["updated_at"] = self._now_utc(now).isoformat()
                                atomic_write_private_json(order_meta_path, rec_doc, mode=0o600)
                                if str(fin_doc.get("status") or "").strip().lower() != "valid" or not fin_doc.get("certificate"):
                                    order_doc = self._poll_order(
                                        client,
                                        order_url,
                                        desired_statuses={"valid"},
                                        initial_resp=fin_resp,
                                        wait_before_first=True,
                                    )
                                else:
                                    order_doc = fin_doc
                        else:
                            # Order became invalid/expired/deactivated -> retire stale dir first!
                            self._retire_order_dir_best_effort(rec_meta_path.parent)
                            if rec_status == "invalid":
                                # Preserve circuit-breaking (caa/policy/account) & rateLimited errors (+ Retry-After)
                                # instead of blindly placing a fresh order immediately!
                                inv_err = self._classify_invalid_order_error(
                                    rec_remote,
                                    rec_resp,
                                    default_generic=False,
                                )
                                if inv_err is not None:
                                    raise inv_err

            if not recovered_active:
                # 7. Create single-FQDN ACME order (re-verifying pre-write guard AND env backoff/circuit before POST & badNonce retry!)
                order_resp = client.signed_post(
                    directory["newOrder"],
                    {"identifiers": [{"type": "dns", "value": fqdn}]},
                    stage="order",
                    pre_send_guard=_new_order_post_guard,
                )
                order_doc = client._safe_json(order_resp, "newOrder")
                order_url = str(order_resp.headers.get("Location") or "").strip()
                if not order_url:
                    raise ACMEError("RA_ACME_ORDER_FAILED", "ACME newOrder 响应缺少 Location 头", status_code=502)
                order_url = client._validate_same_origin_url(order_url, "order")
                finalize_url = client._validate_same_origin_url(str(order_doc.get("finalize") or ""), "finalize")

                ensure_private_dir(order_dir, 0o700)
                order_record = {
                    "schema_version": 2,
                    "order_id": order_id,
                    "environment": environment,
                    "fqdn": fqdn,
                    "order_url": order_url,
                    "finalize_url": finalize_url,
                    "account_thumbprint": thumbprint,
                    "status": str(order_doc.get("status") or "pending"),
                    "expires": order_doc.get("expires"),
                    "created_at": ref_now.isoformat(),
                    "updated_at": ref_now.isoformat(),
                }
                atomic_write_private_json(order_meta_path, order_record, mode=0o600)
                _fsync_dir(edir / "orders")

                # 8. Process DNS-01 authorizations with crash-recoverable TXT journal + guaranteed `finally` cleanup
                adapter: DNSProviderAdapter | None = None
                discovered_zone: DNSZone | None = None
                authz_urls = order_doc.get("authorizations") or []
                if not isinstance(authz_urls, list) or not authz_urls:
                    raise ACMEError("RA_ACME_ORDER_FAILED", "ACME 订单未返回 authorizations 列表", status_code=502)

                for raw_authz_url in authz_urls:
                    authz_url = client._validate_same_origin_url(str(raw_authz_url or ""), "authorization")
                    authz_resp = client.signed_post(authz_url, None, stage="challenge")
                    authz_doc = client._safe_json(authz_resp, "authorization")
                    if str(authz_doc.get("status") or "").strip().lower() == "valid":
                        continue

                    challenges = authz_doc.get("challenges") or []
                    dns01 = next(
                        (
                            ch
                            for ch in challenges
                            if isinstance(ch, dict) and str(ch.get("type") or "").strip().lower() == "dns-01"
                        ),
                        None,
                    )
                    if not isinstance(dns01, dict):
                        raise ACMEError("RA_ACME_CHALLENGE_FAILED", "ACME 授权中不包含 dns-01 挑战类型", status_code=502)

                    token = str(dns01.get("token") or "").strip()
                    challenge_url = client._validate_same_origin_url(str(dns01.get("url") or ""), "challenge")
                    if not token or any(not (c.isalnum() or c in "-_") for c in token):
                        raise ACMEError("RA_ACME_CHALLENGE_FAILED", "ACME dns-01 挑战 token 格式无效", status_code=502)

                    txt_value = compute_dns01_txt_value(token, thumbprint)
                    challenge_fqdn = build_acme_challenge_fqdn(fqdn)

                    # Pre-write guard right before zone discovery and writing TXT record to DNS provider
                    _guard()

                    if adapter is None:
                        adapter = self._adapter_factory(provider, raw_creds)
                    if discovered_zone is None:
                        discovered_zone = adapter.verify_and_discover_zone(fqdn)

                    # Re-verify guard right before `present_txt` in case discovery took time
                    _guard()

                    created_txt = adapter.present_txt(
                        discovered_zone,
                        fqdn,
                        txt_value,
                        ttl=DEFAULT_DNS_TTL,
                    )
                    # Persist cleanup journal BEFORE waiting for DNS propagation (survives crash/restart!)
                    cleanup_entry = self._record_pending_txt_cleanup(
                        environment=environment,
                        zone=discovered_zone,
                        fqdn=fqdn,
                        record_id=created_txt.record_id,
                        expected_value=txt_value,
                        now=self._now_utc(now),
                    )

                    try:
                        self._wait_for_txt_propagation(challenge_fqdn, txt_value, guard_fn=_guard)
                        # Unified pre-write guard right before submitting ACME challenge (and on badNonce retry)!
                        chal_resp = client.signed_post(
                            challenge_url,
                            {},
                            stage="challenge",
                            pre_send_guard=_write_post_guard,
                        )
                        self._poll_authorization(client, authz_url, initial_resp=chal_resp)
                    finally:
                        should_remove, _cleanup_status = self._cleanup_single_txt_entry(
                            cleanup_entry,
                            adapter=adapter,
                        )
                        if should_remove:
                            self._remove_pending_txt_cleanup(cleanup_entry["id"])

                # 9. Poll order until ready (or already valid), persist fresh site key + order URL BEFORE finalize!
                order_doc = self._poll_order(client, order_url, desired_statuses={"ready", "valid"})
                site_key = generate_ec_p256_key()
                # Explicitly verify site key != account key
                if site_key.public_key().public_numbers() == account_key.public_key().public_numbers():
                    site_key = generate_ec_p256_key()

                # Persist `orders/<order_id>/{pending_key.pem, order.json}` (0600 + fsync) BEFORE calling `finalize`!
                ensure_private_dir(order_dir, 0o700)
                atomic_write_private_bytes(pending_key_path, serialize_private_key_pem(site_key), mode=0o600)
                order_record["status"] = "finalizing"
                order_record["updated_at"] = self._now_utc(now).isoformat()
                atomic_write_private_json(order_meta_path, order_record, mode=0o600)
                _fsync_dir(order_dir)
                _fsync_dir(edir / "orders")
                order_finalized_persisted = True

                if str(order_doc.get("status") or "").strip().lower() == "ready":
                    # Unified pre-write guard right before `finalize` (and on badNonce retry)!
                    csr_der = build_single_domain_csr_der(site_key, fqdn)
                    fin_resp = client.signed_post(
                        finalize_url,
                        {"csr": b64url_encode(csr_der)},
                        stage="finalize",
                        pre_send_guard=_write_post_guard,
                    )
                    fin_doc = client._safe_json(fin_resp, "finalize")
                    order_record["status"] = str(fin_doc.get("status") or "processing")
                    order_record["updated_at"] = self._now_utc(now).isoformat()
                    atomic_write_private_json(order_meta_path, order_record, mode=0o600)
                    if str(fin_doc.get("status") or "").strip().lower() != "valid" or not fin_doc.get("certificate"):
                        order_doc = self._poll_order(
                            client,
                            order_url,
                            desired_statuses={"valid"},
                            initial_resp=fin_resp,
                            wait_before_first=True,
                        )
                    else:
                        order_doc = fin_doc

            assert isinstance(order_doc, dict) and site_key is not None
            cert_url_raw = str(order_doc.get("certificate") or "").strip()
            if not cert_url_raw:
                raise ACMEError("RA_ACME_ORDER_FAILED", "ACME 已完成订单未返回 certificate 下载地址", status_code=502)
            cert_url = client._validate_same_origin_url(cert_url_raw, "certificate")

            # 10. Download PEM certificate chain via POST-as-GET and strictly validate X.509
            cert_resp = client.signed_post(
                cert_url,
                None,
                stage="certificate",
                accept="application/pem-certificate-chain",
            )
            if len(cert_resp.content) > DEFAULT_MAX_RESPONSE_BYTES:
                raise ACMEError("RA_ACME_CERT_INVALID", "ACME 返回证书链体积超限", status_code=502)
            chain_pem_bytes = cert_resp.content
            key_pem_bytes = serialize_private_key_pem(site_key)

            post_issue_now = self._now_utc(now)
            val = validate_issued_cert_chain(chain_pem_bytes, key_pem_bytes, fqdn, now=post_issue_now)

            # 11. Atomically persist immutable cert generation under acme/<env>/certs/<gen>/ (0700/0600 + fsync)
            env_prefix = "acme-stg" if environment == "staging" else "acme-prod"
            gen_id = f"{env_prefix}-{post_issue_now.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(4)}"
            certs_dir = edir / "certs"
            stage_dir = certs_dir / f".tmp-{gen_id}-{secrets.token_hex(3)}"
            target_dir = certs_dir / gen_id
            ensure_private_dir(stage_dir, 0o700)

            meta_doc = {
                "schema_version": 1,
                "environment": environment,
                "generation": gen_id,
                "fqdn": fqdn,
                "leaf_sha256": val["leaf_sha256"],
                "bundle_sha256": val["bundle_sha256"],
                "subject_cn": val["subject_cn"],
                "issuer_cn": val["issuer_cn"],
                "san_dns": val["san_dns"],
                "chain_length": val["chain_length"],
                "not_before": val["not_before"],
                "not_after": val["not_after"],
                "total_lifetime_days": val["total_lifetime_days"],
                "days_remaining": val["days_remaining"],
                "issued_at": post_issue_now.isoformat(),
                "order_url": order_url,
            }
            try:
                atomic_write_private_bytes(stage_dir / "chain.pem", chain_pem_bytes, mode=0o600)
                atomic_write_private_bytes(stage_dir / "key.pem", key_pem_bytes, mode=0o600)
                atomic_write_private_json(stage_dir / "meta.json", meta_doc, mode=0o600)
                os.replace(stage_dir, target_dir)
                _fsync_dir(certs_dir)
            except Exception:
                shutil.rmtree(stage_dir, ignore_errors=True)
                raise

            # Atomically update per-FQDN `current.json`, prune unreferenced old gens, and persist pending delivery
            # & state under the environment lock (preserving any active future `next_allowed_at` from another FQDN!).
            with ra_store.lock:
                active_cfg_now = ra_store.load_active()
            active_matches_now = bool(
                environment == "production"
                and active_cfg_now.enabled
                and active_cfg_now.mode == "managed"
                and str(active_cfg_now.fqdn or "").strip().lower().rstrip(".") == fqdn
            )

            with self._acquire_env_lock(environment):
                st = self._load_env_state_unlocked(environment)
                next_seq = int(st.get("generation_seq") or 0) + 1
                st["generation_seq"] = next_seq
                meta_doc["generation_seq"] = next_seq
                atomic_write_private_json(target_dir / "meta.json", meta_doc, mode=0o600)
                self._save_current_cert_meta_unlocked(environment, meta_doc)

                existing_next_dt = parse_utc_iso(st.get("next_allowed_at"))
                active_future_backoff = existing_next_dt is not None and existing_next_dt > post_issue_now
                existing_circuit_open = bool(st.get("circuit_open"))

                st["fqdn"] = fqdn
                st["active_generation"] = gen_id
                st["last_success_at"] = post_issue_now.isoformat()

                # NEVER clear an existing `circuit_open` / `circuit_reason` tripped concurrently by another domain!
                # Circuit clearing ONLY occurs via explicit `reset_circuit=True` or DNS credential digest change.
                if existing_circuit_open:
                    if active_future_backoff:
                        st["next_allowed_at"] = existing_next_dt.isoformat()
                        st["status"] = "backoff"
                    else:
                        st["status"] = "circuit_open"
                elif active_future_backoff:
                    # Preserve concurrent domain's active 429/backoff window (`max(existing, new)`)!
                    st["next_allowed_at"] = existing_next_dt.isoformat()
                    st["status"] = "backoff"
                else:
                    st["next_allowed_at"] = None
                    st["consecutive_failures"] = 0
                    st["last_error_code"] = ""
                    st["last_error_message"] = ""
                    st["status"] = "delivery_pending" if active_matches_now else "valid"

                if environment == "production":
                    pending_map = st.get("pending_delivery_by_fqdn")
                    if not isinstance(pending_map, dict):
                        pending_map = {}
                        st["pending_delivery_by_fqdn"] = pending_map
                    # Persist pending delivery marker IMMEDIATELY upon cert write (survives crash before delivery!)
                    pending_map[fqdn] = {
                        "generation": gen_id,
                        "leaf_sha256": val["leaf_sha256"],
                        "not_before": val["not_before"],
                        "not_after": val["not_after"],
                        "total_lifetime_days": val["total_lifetime_days"],
                        "marked_at": post_issue_now.isoformat(),
                    }
                    if active_matches_now:
                        st["pending_delivery_generation"] = gen_id
                        st["pending_delivery_fqdn"] = fqdn
                        st["pending_delivery_leaf_sha256"] = val["leaf_sha256"]
                        st["delivery_next_retry_at"] = None
                        st["delivery_consecutive_failures"] = 0

                self._save_env_state_unlocked(environment, st, now=post_issue_now)
                self._prune_old_cert_generations_unlocked(environment, gen_id)

            # Finalize order journal & remove `pending_key.pem` (private key now durably persisted in `certs/<gen>/key.pem`)
            atomic_write_private_json(
                order_meta_path,
                {
                    "schema_version": 2,
                    "order_id": order_id,
                    "environment": environment,
                    "fqdn": fqdn,
                    "order_url": order_url,
                    "finalize_url": finalize_url,
                    "account_thumbprint": thumbprint,
                    "status": "completed",
                    "generation": gen_id,
                    "leaf_sha256": val["leaf_sha256"],
                    "created_at": ref_now.isoformat(),
                    "updated_at": post_issue_now.isoformat(),
                },
                mode=0o600,
            )
            if pending_key_path.is_file() and not pending_key_path.is_symlink():
                try:
                    pending_key_path.unlink()
                except OSError:
                    pass
            self._prune_old_order_files(environment)

            return (
                {
                    "ok": True,
                    "action": "issued",
                    "environment": environment,
                    "fqdn": fqdn,
                    "generation": gen_id,
                    "leaf_sha256": val["leaf_sha256"],
                    "not_before": val["not_before"],
                    "not_after": val["not_after"],
                    "total_lifetime_days": val["total_lifetime_days"],
                    "days_remaining": val["days_remaining"],
                    "recovered_order": recovered_active,
                    "gateway_delivery": None,
                    "acme_status": ra_store.get_acme_status_summary(target_fqdn=fqdn),
                },
                (gen_id if (environment == "production" and deliver_if_active and active_matches_now) else None),
            )

        except _ACMEPreWriteAbort as abort_exc:
            abort_now = self._now_utc(now)
            self._mark_order_failed_best_effort(
                order_meta_path,
                abort_exc.code,
                abort_now,
                preserve_pending_key=order_finalized_persisted,
            )

            def _mut_abort(st: dict[str, Any]) -> None:
                st["last_error_code"] = abort_exc.code
                st["last_error_message"] = abort_exc.message

            self._mutate_env_state(environment, _mut_abort, now=abort_now)
            raise ACMEError(abort_exc.code, abort_exc.message, status_code=409) from abort_exc
        except DNSProviderError as dns_exc:
            err_now = self._now_utc(now)
            self._mark_order_failed_best_effort(
                order_meta_path,
                dns_exc.code,
                err_now,
                preserve_pending_key=order_finalized_persisted,
            )
            circuit_breaking = dns_exc.code in _DNS_CIRCUIT_ERROR_CODES
            next_iso = self._record_failure_state(
                environment,
                fqdn,
                code=dns_exc.code,
                message=dns_exc.message,
                retry_after=dns_exc.retry_after,
                circuit_breaking=circuit_breaking,
                cred_fp=cred_fp,
                cred_digest=cred_digest,
                now=err_now,
            )
            status = 429 if dns_exc.code == "DNS_RATE_LIMITED" else (400 if circuit_breaking else 502)
            raise ACMEError(
                dns_exc.code,
                sanitize_sensitive_text(dns_exc.message, self._store.collect_known_secrets()),
                status_code=status,
                retry_after=dns_exc.retry_after,
                circuit_breaking=circuit_breaking,
                next_allowed_at=next_iso,
            ) from dns_exc
        except ACMEError as acme_exc:
            if acme_exc.code in {"RA_ACME_BACKOFF_ACTIVE", "RA_ACME_CIRCUIT_OPEN"}:
                # Blocked by pre-send env gate before issuing HTTP request: preserve existing env backoff/circuit untouched!
                raise
            live_now = self._now_utc(now)
            err_now = (
                max(acme_exc.occurred_at, live_now)
                if (now is None and acme_exc.occurred_at is not None)
                else live_now
            )
            terminal_order_err = (
                acme_exc.upstream_status_code in {404, 410}
                or (
                    acme_exc.status_code in {400, 403, 404, 410}
                    and acme_exc.code
                    in {
                        "RA_ACME_CAA_REJECTED",
                        "RA_ACME_POLICY_REJECTED",
                        "RA_ACME_ACCOUNT_REJECTED",
                        "RA_ACME_CERT_INVALID",
                        "RA_ACME_ORDER_FAILED",
                    }
                )
            )
            if terminal_order_err and order_finalized_persisted:
                self._retire_order_dir_best_effort(order_meta_path.parent)
            else:
                self._mark_order_failed_best_effort(
                    order_meta_path,
                    acme_exc.code,
                    err_now,
                    preserve_pending_key=bool(order_finalized_persisted and not terminal_order_err),
                )
            circuit_breaking = acme_exc.circuit_breaking or (acme_exc.code in _ACME_CIRCUIT_ERROR_CODES)
            next_iso = self._record_failure_state(
                environment,
                fqdn,
                code=acme_exc.code,
                message=acme_exc.detail,
                retry_after=acme_exc.retry_after,
                circuit_breaking=circuit_breaking,
                cred_fp=cred_fp,
                cred_digest=cred_digest,
                now=err_now,
            )
            acme_exc.next_allowed_at = next_iso
            raise
        except Exception as exc:
            err_now = self._now_utc(now)
            self._mark_order_failed_best_effort(
                order_meta_path,
                "RA_ACME_ORDER_FAILED",
                err_now,
                preserve_pending_key=order_finalized_persisted,
            )
            safe_msg = sanitize_sensitive_text(str(exc), self._store.collect_known_secrets())
            next_iso = self._record_failure_state(
                environment,
                fqdn,
                code="RA_ACME_ORDER_FAILED",
                message=safe_msg or ERROR_CODE_MESSAGES["RA_ACME_ORDER_FAILED"],
                retry_after=None,
                circuit_breaking=False,
                cred_fp=cred_fp,
                now=err_now,
            )
            raise ACMEError(
                "RA_ACME_ORDER_FAILED",
                safe_msg or ERROR_CODE_MESSAGES["RA_ACME_ORDER_FAILED"],
                status_code=500,
                next_allowed_at=next_iso,
            ) from exc

    def _reconcile_pending_and_gateway_delivery(
        self,
        fqdn: str,
        *,
        active_matches: bool,
        respect_delivery_backoff: bool,
        now: datetime | None,
    ) -> tuple[str, dict[str, Any] | None]:
        """Reconcile active Mode B `fqdn` against local production cert & live gateway leaf SHA-256.

        Returns `(decision, payload)` where `decision` is:
        - `"delivered"`: retried `install-managed` delivery without placing a new ACME order
        - `"skipped_not_due"`: valid cert is already installed & not in renewal window (or delivery backoff active)
        - `"renew_needed"`: cert missing, expired, or inside renewal window (stale pending markers cleared!)
        """
        ref_now = self._now_utc(now)
        ra_store = self._store.remote_access
        prod_state = self.load_env_state("production")
        cur_meta = self.load_current_cert_meta("production", fqdn=fqdn)

        # Inspect any pending delivery marker for `fqdn` and self-heal if expired or inside renewal window!
        pending_map = prod_state.get("pending_delivery_by_fqdn")
        pending_entry = pending_map.get(fqdn) if isinstance(pending_map, dict) else None
        pending_gen = ""
        if isinstance(pending_entry, dict) and pending_entry.get("generation"):
            pending_gen = str(pending_entry["generation"])
        else:
            top_gen = str(prod_state.get("pending_delivery_generation") or "").strip()
            top_fqdn = str(prod_state.get("pending_delivery_fqdn") or "").strip().lower().rstrip(".")
            if top_gen and (not top_fqdn or top_fqdn == fqdn):
                pending_gen = top_gen

        if pending_gen:
            p_meta = self._load_cert_meta_by_generation("production", pending_gen)
            p_fqdn = str((p_meta or {}).get("fqdn") or "").strip().lower().rstrip(".")
            if (
                not isinstance(p_meta, dict)
                or p_fqdn != fqdn
                or _is_cert_meta_expired_or_invalid(p_meta, now=ref_now)
                or is_cert_renewal_due(p_meta, now=ref_now)
            ):
                # Stale/expired/due pending cert MUST NEVER block normal ACME renewal!
                self._clear_pending_delivery_for_fqdn(fqdn, expected_generation=pending_gen, now=ref_now)
                pending_gen = ""

        # If current cert for `fqdn` is missing, expired, or inside renewal window -> proceed to renewal!
        if (
            not isinstance(cur_meta, dict)
            or str(cur_meta.get("fqdn") or "").strip().lower().rstrip(".") != fqdn
            or _is_cert_meta_expired_or_invalid(cur_meta, now=ref_now)
            or is_cert_renewal_due(cur_meta, now=ref_now)
        ):
            if pending_gen:
                self._clear_pending_delivery_for_fqdn(fqdn, expected_generation=pending_gen, now=ref_now)
            return "renew_needed", None

        # Current cert for `fqdn` is valid AND outside renewal window!
        cur_gen = str(cur_meta.get("generation") or "")
        cur_leaf_sha = str(cur_meta.get("leaf_sha256") or "")
        if not active_matches:
            return "skipped_not_due", {
                "ok": True,
                "action": "skipped_not_due",
                "environment": "production",
                "fqdn": fqdn,
                "generation": cur_gen,
                "leaf_sha256": cur_leaf_sha,
                "not_before": cur_meta.get("not_before"),
                "not_after": cur_meta.get("not_after"),
                "days_remaining": cur_meta.get("days_remaining"),
                "gateway_delivery": None,
                "acme_status": ra_store.get_acme_status_summary(target_fqdn=fqdn),
            }

        # Actively query gateway `/v1/remote-access/status` to detect crash-before-delivery, unready state, or disk/listener drift!
        gw_ok, gw_ready, gw_live_leaf, _gw_src_gen = self._query_gateway_live_managed_cert(fqdn)
        needs_delivery = False
        if gw_ok:
            if gw_ready and cur_leaf_sha and gw_live_leaf.lower() == cur_leaf_sha.lower():
                # Gateway is confirmed ready AND actively serves the exact latest leaf; sync local state if stale/pending!
                installed_sha = str(prod_state.get("gateway_installed_sha256") or "")
                if pending_gen or installed_sha.lower() != cur_leaf_sha.lower():
                    self.record_gateway_installed(
                        generation=cur_gen,
                        leaf_sha256=cur_leaf_sha,
                        fqdn=fqdn,
                        reload_mode="reconciled",
                        now=ref_now,
                    )
                needs_delivery = False
            else:
                # Gateway is NOT ready, reports cert drift/invalid, or serves a mismatched leaf: NEVER clear pending_delivery!
                needs_delivery = True
        else:
            installed_sha = str(prod_state.get("gateway_installed_sha256") or "")
            installed_fqdn = str(prod_state.get("gateway_installed_fqdn") or "").strip().lower().rstrip(".")
            if pending_gen or (cur_leaf_sha and (installed_sha.lower() != cur_leaf_sha.lower() or (installed_fqdn and installed_fqdn != fqdn))):
                needs_delivery = True

        if needs_delivery:
            if respect_delivery_backoff and int(prod_state.get("delivery_consecutive_failures") or 0) > 0:
                retry_dt = parse_utc_iso(prod_state.get("delivery_next_retry_at"))
                if retry_dt is not None and ref_now < retry_dt:
                    return "skipped_not_due", {
                        "ok": True,
                        "action": "delivery_backoff_active",
                        "environment": "production",
                        "fqdn": fqdn,
                        "generation": cur_gen,
                        "leaf_sha256": cur_leaf_sha,
                        "delivery_next_retry_at": retry_dt.isoformat(),
                    }
            delivery = self.deliver_production_cert_to_gateway(
                fqdn,
                generation=cur_gen,
                environment="production",
                now=now,
            )
            return "delivered", {
                "ok": bool(delivery.get("ok")),
                "action": "delivery_retried",
                "environment": "production",
                "fqdn": fqdn,
                "generation": str(delivery.get("generation") or cur_gen),
                "leaf_sha256": cur_leaf_sha,
                "gateway_delivery": delivery,
                "acme_status": ra_store.get_acme_status_summary(target_fqdn=fqdn),
            }

        return "skipped_not_due", {
            "ok": True,
            "action": "skipped_not_due",
            "environment": "production",
            "fqdn": fqdn,
            "generation": cur_gen,
            "leaf_sha256": cur_leaf_sha,
            "not_before": cur_meta.get("not_before"),
            "not_after": cur_meta.get("not_after"),
            "days_remaining": cur_meta.get("days_remaining"),
            "gateway_delivery": None,
            "acme_status": ra_store.get_acme_status_summary(target_fqdn=fqdn),
        }

    def renew_now(
        self,
        *,
        force_renew: bool = False,
        reset_circuit: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Production renewal check: first reconciles live gateway cert & retries any valid pending delivery
        WITHOUT wasting ACME quota, self-heals expired/due pending markers, then renews via ACME ONLY if
        missing, expired, within renewal window, or explicitly forced (subject to unbypassable backoff)."""
        ra_store = self._store.remote_access
        if self._shutdown_event.is_set():
            raise ACMEError("RA_ACME_ABORTED_SHUTDOWN", status_code=503)
        if ra_store.is_emergency_disabled():
            raise ACMEError("RA_EMERGENCY_DISABLED_LOCKED", status_code=409)

        active = ra_store.load_active()
        draft = ra_store.load_draft()
        if active.enabled and active.mode == "managed" and active.fqdn:
            fqdn = normalize_and_validate_fqdn(active.fqdn, allow_empty=False)
            active_matches = True
        elif draft.mode == "managed" and draft.fqdn:
            fqdn = normalize_and_validate_fqdn(draft.fqdn, allow_empty=False)
            active_matches = False
        else:
            raise ACMEError(
                "RA_VALIDATION_FAILED",
                "请先配置托管模式（Mode B）与有效域名 FQDN 后再执行续签检查",
                status_code=400,
            )

        # Best-effort cleanup of any leftover pending TXT records first (skips active in-flight challenges!)
        if self.has_pending_txt_cleanups() and ra_store.has_dns_credentials():
            self.cleanup_pending_txt_records()

        # Priority 1: Reconcile live gateway leaf SHA-256 + valid pending delivery WITHOUT touching ACME!
        if not force_renew:
            decision, payload = self._reconcile_pending_and_gateway_delivery(
                fqdn,
                active_matches=active_matches,
                respect_delivery_backoff=False,
                now=now,
            )
            if decision in {"delivered", "skipped_not_due"} and payload is not None:
                return payload

        # Priority 2: Production cert missing, expired, in renewal window, or force_renew -> require prior accepted ToS
        acct_doc = self._read_json_safe(self.env_dir("production") / "account.json")
        tos_ok = bool(isinstance(acct_doc, dict) and acct_doc.get("tos_accepted"))
        if not tos_ok:
            raise ACMEError(
                "RA_ACME_TOS_REQUIRED",
                "尚未完成 Production ACME 账户服务条款确认，请先使用 issue 接口显式传入 tos_accepted=true",
                status_code=400,
            )

        # Pass `now=now` (NOT a stale task-start `ref_now`) so 429/backoff is computed from error response time!
        return self.issue_certificate(
            environment="production",
            fqdn=fqdn,
            tos_accepted=True,
            contact_email=str(acct_doc.get("contact_email") or "") or None,
            force_renew=force_renew,
            reset_circuit=reset_circuit,
            deliver_if_active=True,
            require_active_managed=False,
            now=now,
        )

    # ---------------- Background Auto-Renewal & Cleanup Tick ----------------

    def should_run_background_renew(self) -> bool:
        """Zero-network gate for the 6-hour jittered background loop."""
        if self._shutdown_event.is_set():
            return False
        ra_store = self._store.remote_access
        if not ra_store.root.exists():
            return False
        if ra_store.is_emergency_disabled():
            return False
        if not ra_store.has_dns_credentials():
            return False
        try:
            active = ra_store.load_active()
        except Exception:
            return False
        return bool(active.enabled and active.mode == "managed" and active.fqdn)

    def renew_background_tick(self, *, now: datetime | None = None) -> dict[str, Any] | None:
        """Run one background tick (safe leftover TXT cleanup + gateway cert reconciliation + renewal-window check).

        Strictly NEVER places ACME orders when disabled, outside Mode B, missing credentials,
        in emergency-disable, outside renewal window, or missing accepted Production ToS.
        """
        with self._inflight_cond:
            if self._shutdown_event.is_set():
                return None
            self._inflight_count += 1
        try:
            ra_store = self._store.remote_access

            # Even if Mode B isn't active yet, clean up any crash-leftover pending TXT records when credentials exist
            cleanup_res: dict[str, Any] | None = None
            if (
                not self._shutdown_event.is_set()
                and ra_store.root.exists()
                and not ra_store.is_emergency_disabled()
                and ra_store.has_dns_credentials()
                and self.has_pending_txt_cleanups()
            ):
                cleanup_res = self.cleanup_pending_txt_records()

            if not self.should_run_background_renew():
                return {"action": "cleanup_only", "cleanup": cleanup_res} if cleanup_res is not None else None

            active = ra_store.load_active()
            fqdn = normalize_and_validate_fqdn(active.fqdn, allow_empty=False)
            cur_meta = self.load_current_cert_meta("production", fqdn=fqdn)

            # Never unsolicitedly create initial orders on background tick if no production cert was ever issued for `active.fqdn`!
            if not isinstance(cur_meta, dict) or str(cur_meta.get("fqdn") or "").strip().lower().rstrip(".") != fqdn:
                return {"ok": True, "action": "noop_no_production_cert", "cleanup": cleanup_res}

            # 1. Reconcile active gateway leaf SHA-256 & pending delivery (self-heals expired/due pending certs!)
            decision, payload = self._reconcile_pending_and_gateway_delivery(
                fqdn,
                active_matches=True,
                respect_delivery_backoff=True,
                now=now,
            )
            if decision in {"delivered", "skipped_not_due"} and payload is not None:
                payload["cleanup"] = cleanup_res
                return payload

            # 2. Cert for `active.fqdn` has entered renewal window (or expired) -> renew via ACME!
            acct_doc = self._read_json_safe(self.env_dir("production") / "account.json")
            if not (isinstance(acct_doc, dict) and acct_doc.get("tos_accepted")):
                return {"ok": False, "action": "skipped_tos_missing", "error_code": "RA_ACME_TOS_REQUIRED"}

            try:
                # Pass `now=now` (NOT a frozen task-start timestamp) so 429/Retry-After backoff uses response-received time!
                return self.issue_certificate(
                    environment="production",
                    fqdn=fqdn,
                    tos_accepted=True,
                    contact_email=str(acct_doc.get("contact_email") or "") or None,
                    force_renew=False,
                    reset_circuit=False,
                    deliver_if_active=True,
                    require_active_managed=True,
                    now=now,
                )
            except ACMEError as exc:
                logger.warning("Scheduled ACME renewal tick deferred/failed (code=%s)", exc.code)
                return {
                    "ok": False,
                    "action": "deferred",
                    "error_code": exc.code,
                    "retry_after": exc.retry_after,
                    "next_allowed_at": exc.next_allowed_at,
                }
        finally:
            with self._inflight_cond:
                self._inflight_count -= 1
                if self._inflight_count == 0:
                    self._inflight_cond.notify_all()
