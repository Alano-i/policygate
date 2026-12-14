"""Phase 2B-Core Remote Access comprehensive offline test suite.

Covers:
1. Full in-memory RFC 8555 ACME v2 server (real ES256 JWS signature verification via PyCA cryptography,
   Replay-Nonce + badNonce automatic single retry, POST-as-GET, Order -> DNS-01 Authorization ->
   Challenge -> CSR Finalize -> real test EC P-256 CA signing X.509 certificate chains).
2. Real Unix Domain Socket (UDS) gateway-ctl test harness verifying UDS+Bearer stage-managed,
   install-managed, /v1/validate, and /v1/apply contracts end-to-end.
3. End-to-end Mode B lifecycle:
   - Staging issuance (account persistence, fresh site key != account key, badNonce retry, sibling TXT
     untouched, owned TXT cleaned in finally, ZERO gateway calls, RA_ACME_STAGING_CERT_FORBIDDEN on
     production publish and direct staging gateway delivery!)
   - Production issuance across all 3 DNS providers (Cloudflare, AliDNS HMAC-SHA1, TencentCloud TC3)
   - PUT /api/remote-access allowing omitted external cert_source paths in Mode B
   - POST /api/remote-access/check (RA_ACME_PRODUCTION_CERT_REQUIRED -> stage-managed -> cert_binding)
   - POST /api/publish/preview (ZERO ACME orders!) -> POST /api/publish/apply (bound cert_binding) ->
     POST /api/publish/reapply (same-generation active cert_binding)
   - Renewal window `days_remaining <= min(30, total_lifetime_days / 3)` (90-day & 6-day short-lived),
     automatic UDS install-managed hot reload, ZERO device grant credential/token regeneration!
4. Production protections & failure modes:
   - DNS propagation timeout (no re-order storm, TXT still cleaned in finally, backoff persisted)
   - Crash-leftover `pending_txt_cleanups.json` recovery (API + startup lifespan, skips foreign mismatch)
   - HTTP 429 + Retry-After exponential backoff (15m -> 24h, manual button & force_renew CANNOT bypass)
   - CAA / DNS auth circuit breaker (RA_ACME_CIRCUIT_OPEN, DNS cred rotation auto-reset, explicit reset)
   - Gateway delivery failure retains local cert & retries install-managed WITHOUT wasting ACME quota
   - Strict DDNS decoupling: ACME DNS-01 succeeds normally when DDNS is `paused_unverified_wan`
   - Emergency disable, mid-flight credential change, shutdown wait_idle, concurrency lock, X.509 rejects,
     DoH TXT parser, auth/CSRF/Fail-Closed/UDS-only enforcement
5. Full-chain synthetic secret zero-leak scan across APIs, logs, 422s, DATA_DIR, manifest.json, and gateway requests.
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import logging
import os
import secrets
import shutil
import socketserver
import stat
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi.testclient import TestClient

from app.acme_manager import (
    ACMEError,
    ACMEManager,
    LETSENCRYPT_PRODUCTION_DIRECTORY,
    LETSENCRYPT_STAGING_DIRECTORY,
    b64url_encode,
    compute_dns01_txt_value,
    compute_jwk_thumbprint,
    generate_ec_p256_key,
    is_cert_renewal_due,
    resolve_txt_via_doh,
    serialize_private_key_pem,
    validate_issued_cert_chain,
)
from app.config import BACKEND_ROOT, Settings
from app.ddns_manager import DDNSManager
from app.dns_providers import create_dns_provider_adapter
from app.gateway_driver import NativeAgentDriver
from app.main import create_app
from app.remote_access import RemoteAccessConfigV1, parse_utc_iso
from app.store import PolicyStore
from app.validator import sync_live_gateway
from conftest import (
    SYNTHETIC_CLIENT_OVERLAY,
    SYNTHETIC_HOME_WG,
    SYNTHETIC_NODES,
    SYNTHETIC_POLICY_YAML,
    SYNTHETIC_SINGBOX_OVERLAY,
)

ADMIN_SECRET = "synth-admin-token-phase2b-xyz"
CTL_SECRET = "synth-gateway-ctl-token-phase2b-xyz"
SYNTH_DNS_SECRET = "SYNTH_DNS_SECRET_2B_99887766"
SYNTH_DNS_SECRET_ROTATED = "SYNTH_DNS_SECRET_2B_ROTATED_44"


def _b64url_decode(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(val + pad)


def _parse_sse(text: str) -> list[tuple[str, dict[str, Any]]]:
    events: list[tuple[str, dict[str, Any]]] = []
    cur_event = ""
    cur_data: list[str] = []
    for line in text.splitlines():
        if line.startswith("event: "):
            cur_event = line[7:].strip()
        elif line.startswith("data: "):
            cur_data.append(line[6:])
        elif line == "" and cur_event:
            events.append((cur_event, json.loads("\n".join(cur_data))))
            cur_event = ""
            cur_data = []
    return events


# ---------------- Real In-Memory EC P-256 CA ----------------


class _TestACMECA:
    """Real ECDSA P-256 Root + Intermediate CA issuing real X.509 chains for offline RFC 8555 tests."""

    def __init__(self, common_name: str, *, now: datetime) -> None:
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{common_name} Root")])
        self.root_cert = (
            x509.CertificateBuilder()
            .subject_name(root_name)
            .issuer_name(root_name)
            .public_key(self.root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=30))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(self.root_key, hashes.SHA256())
        )

        self.inter_key = ec.generate_private_key(ec.SECP256R1())
        inter_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{common_name} Intermediate")])
        self.inter_cert = (
            x509.CertificateBuilder()
            .subject_name(inter_name)
            .issuer_name(root_name)
            .public_key(self.inter_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=15))
            .not_valid_after(now + timedelta(days=1825))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(self.root_key, hashes.SHA256())
        )
        self.inter_pem = self.inter_cert.public_bytes(serialization.Encoding.PEM)

    def sign_csr(
        self,
        csr: x509.CertificateSigningRequest,
        *,
        now: datetime,
        lifetime_days: float = 90.0,
        backdate_days: float = 0.0,
        include_san: bool = True,
        include_server_auth_eku: bool = True,
        override_san: list[str] | None = None,
        leaf_is_ca: bool = False,
        reverse_chain: bool = False,
    ) -> bytes:
        assert csr.is_signature_valid
        san_ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = override_san if override_san is not None else list(san_ext.get_values_for_type(x509.DNSName))
        cn = dns_names[0] if dns_names else "unknown.example.com"

        nb = now - timedelta(days=backdate_days) - timedelta(minutes=5)
        na = nb + timedelta(days=lifetime_days)

        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(self.inter_cert.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(nb)
            .not_valid_after(na)
            .add_extension(x509.BasicConstraints(ca=leaf_is_ca, path_length=None), critical=True)
        )
        if include_san and dns_names:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(d) for d in dns_names]),
                critical=False,
            )
        if include_server_auth_eku:
            builder = builder.add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
        leaf = builder.sign(self.inter_key, hashes.SHA256())
        leaf_pem = leaf.public_bytes(serialization.Encoding.PEM)
        if reverse_chain:
            return self.inter_pem + leaf_pem
        return leaf_pem + self.inter_pem


# ---------------- Full In-Memory RFC 8555 ACME v2 Server ----------------


class _MockACMEServer:
    """Offline RFC 8555 ACME v2 server verifying ES256 JWS, nonces, DNS-01 TXT records, and CSRs."""

    def __init__(
        self,
        *,
        dns_txt_lookup: Any,
        clock: Any,
    ) -> None:
        self._dns_txt_lookup = dns_txt_lookup
        self._clock = clock
        self._lock = threading.Lock()
        self._cas = {
            "staging": _TestACMECA("Mock LE Staging", now=clock()),
            "production": _TestACMECA("Mock LE Production", now=clock()),
        }
        self._hosts = {
            "acme-staging-v02.api.letsencrypt.org": "staging",
            "acme-v02.api.letsencrypt.org": "production",
        }
        self._nonces: set[str] = set()
        self._accounts: dict[str, dict[str, Any]] = {}  # kid_url -> {jwk, thumbprint, pub_key, contact}
        self._orders: dict[str, dict[str, Any]] = {}
        self._authzs: dict[str, dict[str, Any]] = {}
        self._certs: dict[str, bytes] = {}

        # Observable counters & fault injection
        self.order_count_by_env: dict[str, int] = {"staging": 0, "production": 0}
        self.account_create_count_by_env: dict[str, int] = {"staging": 0, "production": 0}
        self.new_order_post_count = 0
        self.challenge_post_count = 0
        self.finalize_post_count = 0
        self.challenge_submit_count = 0
        self.finalize_count = 0
        self.bad_nonce_injections_remaining = 0
        self.bad_nonce_target_paths: set[str] | None = None
        self.on_bad_nonce_injected: Any = None
        self.bad_nonce_retry_observed = 0
        self.force_429_remaining = 0
        self.force_429_retry_after: str | None = None
        self.force_caa_error = False
        self.caa_error_fqdns: set[str] = set()
        self.custom_order_error_by_id: dict[str, tuple[int, str, str]] = {}
        self.custom_order_response_by_id: dict[str, tuple[dict[str, Any], dict[str, str]]] = {}
        self.finalize_processing_polls = 0
        self.processing_retry_after: str | None = None
        self.on_new_account: Any = None
        self.on_new_order: Any = None
        self.on_before_finalize: Any = None
        self.on_after_finalize: Any = None
        self.on_before_cert_download: Any = None
        self.cert_lifetime_days = 90.0
        self.cert_backdate_days = 0.0
        self.request_log: list[dict[str, Any]] = []

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _issue_nonce(self) -> str:
        n = f"nonce-{secrets.token_urlsafe(16)}"
        self._nonces.add(n)
        return n

    def _verify_jws(self, request: httpx.Request, *, allow_jwk: bool) -> tuple[dict[str, Any], dict[str, Any] | None, str | None, dict[str, Any]]:
        assert request.headers.get("content-type") == "application/jose+json"
        jws = json.loads(request.content.decode("utf-8"))
        protected_b64 = jws["protected"]
        payload_b64 = jws["payload"]
        sig_b64 = jws["signature"]

        protected = json.loads(_b64url_decode(protected_b64).decode("utf-8"))
        assert protected["alg"] == "ES256"
        assert protected["url"] == str(request.url)

        nonce = str(protected.get("nonce") or "")
        should_inject_bad_nonce = self.bad_nonce_injections_remaining > 0 and (
            self.bad_nonce_target_paths is None
            or any(request.url.path.startswith(p) for p in self.bad_nonce_target_paths)
        )
        if should_inject_bad_nonce:
            self.bad_nonce_injections_remaining -= 1
            self.bad_nonce_retry_observed += 1
            if callable(self.on_bad_nonce_injected):
                self._lock.release()
                try:
                    self.on_bad_nonce_injected(request.url.path)
                finally:
                    self._lock.acquire()
            raise _MockACMEProblem(400, "urn:ietf:params:acme:error:badNonce", "Simulated badNonce")
        if nonce not in self._nonces:
            raise _MockACMEProblem(400, "urn:ietf:params:acme:error:badNonce", "Unknown or already used nonce")
        self._nonces.remove(nonce)

        kid = protected.get("kid")
        jwk = protected.get("jwk")
        if allow_jwk and jwk is not None:
            assert kid is None
            x = int.from_bytes(_b64url_decode(jwk["x"]), "big")
            y = int.from_bytes(_b64url_decode(jwk["y"]), "big")
            pub_key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
            acct_info = {"jwk": jwk, "thumbprint": compute_jwk_thumbprint(jwk), "pub_key": pub_key}
        else:
            assert kid and kid in self._accounts
            acct_info = self._accounts[kid]
            pub_key = acct_info["pub_key"]

        raw_sig = _b64url_decode(sig_b64)
        assert len(raw_sig) == 64
        r = int.from_bytes(raw_sig[:32], "big")
        s = int.from_bytes(raw_sig[32:], "big")
        der_sig = asym_utils.encode_dss_signature(r, s)
        signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")
        pub_key.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))

        if payload_b64 == "":
            payload = None
        else:
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        return protected, payload, kid, acct_info

    def _handle(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            assert request.url.scheme == "https"
            host = request.url.host.lower()
            assert host in self._hosts, f"Unexpected ACME host: {host}"
            env = self._hosts[host]
            base = f"https://{host}"
            path = request.url.path
            self.request_log.append({"method": request.method, "url": str(request.url), "env": env})

            if path == "/directory" and request.method == "GET":
                return httpx.Response(
                    200,
                    json={
                        "newNonce": f"{base}/acme/new-nonce",
                        "newAccount": f"{base}/acme/new-acct",
                        "newOrder": f"{base}/acme/new-order",
                    },
                    headers={"Replay-Nonce": self._issue_nonce()},
                )

            if path == "/acme/new-nonce" and request.method in {"HEAD", "GET"}:
                return httpx.Response(200, headers={"Replay-Nonce": self._issue_nonce()})

            try:
                if path == "/acme/new-acct" and request.method == "POST":
                    _prot, payload, _kid, acct_info = self._verify_jws(request, allow_jwk=True)
                    assert isinstance(payload, dict) and payload.get("termsOfServiceAgreed") is True
                    acct_id = f"{env}-acct-{len(self._accounts) + 1}"
                    kid_url = f"{base}/acme/acct/{acct_id}"
                    self._accounts[kid_url] = {**acct_info, "contact": payload.get("contact", [])}
                    self.account_create_count_by_env[env] += 1
                    if callable(self.on_new_account):
                        self._lock.release()
                        try:
                            self.on_new_account(env, kid_url)
                        finally:
                            self._lock.acquire()
                    return httpx.Response(
                        201,
                        json={"status": "valid", "contact": payload.get("contact", [])},
                        headers={"Location": kid_url, "Replay-Nonce": self._issue_nonce()},
                    )

                if path == "/acme/new-order" and request.method == "POST":
                    self.new_order_post_count += 1
                    _prot, payload, kid, acct_info = self._verify_jws(request, allow_jwk=False)
                    assert isinstance(payload, dict)
                    idents = payload.get("identifiers") or []
                    assert len(idents) == 1 and idents[0]["type"] == "dns"
                    fqdn = str(idents[0]["value"]).lower()
                    assert "*" not in fqdn, "Wildcard identifiers are forbidden"
                    if callable(self.on_new_order):
                        self._lock.release()
                        try:
                            hook_resp = self.on_new_order(env, fqdn)
                        finally:
                            self._lock.acquire()
                        if isinstance(hook_resp, httpx.Response):
                            if "Replay-Nonce" not in hook_resp.headers:
                                hook_resp.headers["Replay-Nonce"] = self._issue_nonce()
                            return hook_resp
                    if self.force_429_remaining > 0:
                        self.force_429_remaining -= 1
                        hdrs = {"Replay-Nonce": self._issue_nonce()}
                        if self.force_429_retry_after:
                            hdrs["Retry-After"] = self.force_429_retry_after
                        return httpx.Response(
                            429,
                            json={"type": "urn:ietf:params:acme:error:rateLimited", "detail": "Too many orders"},
                            headers=hdrs,
                        )

                    self.order_count_by_env[env] += 1
                    oid = f"{env}-ord-{self.order_count_by_env[env]}"
                    aid = f"{env}-authz-{self.order_count_by_env[env]}"
                    token = f"tok_{secrets.token_urlsafe(24)}"
                    authz_url = f"{base}/acme/authz/{aid}"
                    chall_url = f"{base}/acme/chall/{aid}"
                    order_url = f"{base}/acme/order/{oid}"
                    fin_url = f"{base}/acme/finalize/{oid}"

                    self._authzs[aid] = {
                        "id": aid,
                        "env": env,
                        "fqdn": fqdn,
                        "token": token,
                        "thumbprint": acct_info["thumbprint"],
                        "status": "pending",
                        "challenge_url": chall_url,
                        "order_id": oid,
                        "error": None,
                    }
                    self._orders[oid] = {
                        "id": oid,
                        "env": env,
                        "fqdn": fqdn,
                        "status": "pending",
                        "authorizations": [authz_url],
                        "finalize": fin_url,
                        "certificate": None,
                        "expires": (self._clock() + timedelta(days=7)).isoformat(),
                    }
                    return httpx.Response(
                        201,
                        json={
                            "status": "pending",
                            "identifiers": [{"type": "dns", "value": fqdn}],
                            "authorizations": [authz_url],
                            "finalize": fin_url,
                            "expires": self._orders[oid]["expires"],
                        },
                        headers={"Location": order_url, "Replay-Nonce": self._issue_nonce()},
                    )

                if path.startswith("/acme/authz/") and request.method == "POST":
                    _prot, payload, _kid, _acct = self._verify_jws(request, allow_jwk=False)
                    assert payload is None, "Authorization fetch MUST use POST-as-GET (empty payload)"
                    aid = path.rsplit("/", 1)[-1]
                    authz = self._authzs[aid]
                    ch_obj: dict[str, Any] = {
                        "type": "dns-01",
                        "status": authz["status"],
                        "url": authz["challenge_url"],
                        "token": authz["token"],
                    }
                    if authz["error"] is not None:
                        ch_obj["error"] = authz["error"]
                    return httpx.Response(
                        200,
                        json={
                            "identifier": {"type": "dns", "value": authz["fqdn"]},
                            "status": authz["status"],
                            "challenges": [ch_obj],
                        },
                        headers={"Replay-Nonce": self._issue_nonce()},
                    )

                if path.startswith("/acme/chall/") and request.method == "POST":
                    self.challenge_post_count += 1
                    _prot, payload, _kid, _acct = self._verify_jws(request, allow_jwk=False)
                    assert payload == {}
                    self.challenge_submit_count += 1
                    aid = path.rsplit("/", 1)[-1]
                    authz = self._authzs[aid]
                    expected_txt = compute_dns01_txt_value(authz["token"], authz["thumbprint"])
                    live_txts = self._dns_txt_lookup(f"_acme-challenge.{authz['fqdn']}")
                    if self.force_caa_error or authz["fqdn"] in self.caa_error_fqdns:
                        authz["status"] = "invalid"
                        authz["error"] = {
                            "type": "urn:ietf:params:acme:error:caa",
                            "detail": f"CAA record forbids issuance for {authz['fqdn']}",
                        }
                        self._orders[authz["order_id"]]["status"] = "invalid"
                    elif expected_txt in live_txts:
                        authz["status"] = "valid"
                        self._orders[authz["order_id"]]["status"] = "ready"
                    else:
                        authz["status"] = "invalid"
                        authz["error"] = {
                            "type": "urn:ietf:params:acme:error:unauthorized",
                            "detail": "Incorrect TXT record found at _acme-challenge",
                        }
                        self._orders[authz["order_id"]]["status"] = "invalid"
                    return httpx.Response(
                        200,
                        json={"type": "dns-01", "status": authz["status"], "url": authz["challenge_url"], "token": authz["token"]},
                        headers={"Replay-Nonce": self._issue_nonce()},
                    )

                if path.startswith("/acme/order/") and request.method == "POST":
                    _prot, payload, _kid, _acct = self._verify_jws(request, allow_jwk=False)
                    assert payload is None, "Order poll MUST use POST-as-GET"
                    oid = path.rsplit("/", 1)[-1]
                    if oid in self.custom_order_error_by_id:
                        st_code, ptype, detail = self.custom_order_error_by_id[oid]
                        raise _MockACMEProblem(st_code, ptype, detail)
                    if oid in self.custom_order_response_by_id:
                        custom_body, custom_hdrs = self.custom_order_response_by_id[oid]
                        resp_hdrs = {"Replay-Nonce": self._issue_nonce(), **custom_hdrs}
                        return httpx.Response(200, json=custom_body, headers=resp_hdrs)
                    ord_doc = self._orders[oid]
                    if ord_doc["status"] == "processing":
                        rem = int(ord_doc.get("_processing_polls_remaining") or 0)
                        if rem > 0:
                            ord_doc["_processing_polls_remaining"] = rem - 1
                        if int(ord_doc.get("_processing_polls_remaining") or 0) <= 0 and ord_doc.get("_pending_cert_url"):
                            ord_doc["status"] = "valid"
                            ord_doc["certificate"] = ord_doc["_pending_cert_url"]
                    body: dict[str, Any] = {
                        "status": ord_doc["status"],
                        "identifiers": [{"type": "dns", "value": ord_doc["fqdn"]}],
                        "authorizations": ord_doc["authorizations"],
                        "finalize": ord_doc["finalize"],
                    }
                    if ord_doc["certificate"]:
                        body["certificate"] = ord_doc["certificate"]
                    hdrs = {"Replay-Nonce": self._issue_nonce()}
                    if ord_doc["status"] == "processing" and ord_doc.get("_retry_after"):
                        hdrs["Retry-After"] = str(ord_doc["_retry_after"])
                    return httpx.Response(200, json=body, headers=hdrs)

                if path.startswith("/acme/finalize/") and request.method == "POST":
                    self.finalize_post_count += 1
                    _prot, payload, _kid, _acct = self._verify_jws(request, allow_jwk=False)
                    assert isinstance(payload, dict) and payload.get("csr")
                    oid = path.rsplit("/", 1)[-1]
                    ord_doc = self._orders[oid]
                    assert ord_doc["status"] == "ready"
                    if callable(self.on_before_finalize):
                        self._lock.release()
                        try:
                            self.on_before_finalize(env, ord_doc["fqdn"])
                        finally:
                            self._lock.acquire()
                    self.finalize_count += 1
                    csr_der = _b64url_decode(payload["csr"])
                    csr = x509.load_der_x509_csr(csr_der)
                    chain_pem = self._cas[env].sign_csr(
                        csr,
                        now=self._clock(),
                        lifetime_days=self.cert_lifetime_days,
                        backdate_days=self.cert_backdate_days,
                    )
                    cid = f"{env}-cert-{oid}"
                    cert_url = f"{base}/acme/cert/{cid}"
                    self._certs[cid] = chain_pem
                    hdrs = {"Replay-Nonce": self._issue_nonce()}
                    if self.finalize_processing_polls > 0:
                        ord_doc["status"] = "processing"
                        ord_doc["_pending_cert_url"] = cert_url
                        ord_doc["_processing_polls_remaining"] = self.finalize_processing_polls
                        ord_doc["_retry_after"] = self.processing_retry_after
                        if self.processing_retry_after:
                            hdrs["Retry-After"] = str(self.processing_retry_after)
                        resp_body: dict[str, Any] = {
                            "status": "processing",
                            "identifiers": [{"type": "dns", "value": ord_doc["fqdn"]}],
                            "authorizations": ord_doc["authorizations"],
                            "finalize": ord_doc["finalize"],
                        }
                    else:
                        ord_doc["status"] = "valid"
                        ord_doc["certificate"] = cert_url
                        resp_body = {
                            "status": "valid",
                            "identifiers": [{"type": "dns", "value": ord_doc["fqdn"]}],
                            "authorizations": ord_doc["authorizations"],
                            "finalize": ord_doc["finalize"],
                            "certificate": cert_url,
                        }
                    if callable(self.on_after_finalize):
                        self._lock.release()
                        try:
                            self.on_after_finalize(env, ord_doc["fqdn"])
                        finally:
                            self._lock.acquire()
                    return httpx.Response(200, json=resp_body, headers=hdrs)

                if path.startswith("/acme/cert/") and request.method == "POST":
                    _prot, payload, _kid, _acct = self._verify_jws(request, allow_jwk=False)
                    if callable(self.on_before_cert_download):
                        self._lock.release()
                        try:
                            self.on_before_cert_download(env, path)
                        finally:
                            self._lock.acquire()
                    assert payload is None, "Certificate download MUST use POST-as-GET"
                    cid = path.rsplit("/", 1)[-1]
                    return httpx.Response(
                        200,
                        content=self._certs[cid],
                        headers={
                            "Content-Type": "application/pem-certificate-chain",
                            "Replay-Nonce": self._issue_nonce(),
                        },
                    )
            except _MockACMEProblem as prob:
                return httpx.Response(
                    prob.status,
                    json={"type": prob.ptype, "detail": prob.detail},
                    headers={"Replay-Nonce": self._issue_nonce()},
                )

            return httpx.Response(404, json={"type": "urn:ietf:params:acme:error:malformed", "detail": "Not found"})


class _MockACMEProblem(Exception):
    def __init__(self, status: int, ptype: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.ptype = ptype
        self.detail = detail


# ---------------- Stateful Offline DNS Provider Backends (CF / AliDNS / TencentCloud) ----------------


class _MockCloudflareDNS:
    def __init__(self, expected_token: str, zones: list[dict[str, Any]], initial_records: dict[str, list[dict[str, Any]]] | None = None) -> None:
        self.expected_token = expected_token
        self.zones = [dict(z) for z in zones]
        self.records: dict[str, list[dict[str, Any]]] = {
            zid: [dict(r) for r in recs] for zid, recs in (initial_records or {}).items()
        }
        self.next_id = 1000
        self.txt_create_count = 0
        self.txt_delete_count = 0
        self.present_hook: Any = None
        self.force_401 = False
        self._lock = threading.Lock()

    def live_txt_values(self, fqdn: str) -> list[str]:
        target = fqdn.strip().lower().rstrip(".")
        with self._lock:
            out: list[str] = []
            for recs in self.records.values():
                for r in recs:
                    if str(r.get("type") or "").upper() == "TXT" and str(r.get("name") or "").lower().rstrip(".") == target:
                        out.append(str(r.get("content") or "").strip('"'))
            return out

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            if self.force_401 or request.headers.get("Authorization") != f"Bearer {self.expected_token}":
                return httpx.Response(401, json={"success": False, "errors": [{"code": 9109, "message": "Invalid token"}]})
            path = request.url.path
            if path == "/client/v4/zones" and request.method == "GET":
                return httpx.Response(200, json={"success": True, "result": self.zones, "result_info": {"page": 1, "total_pages": 1, "total_count": len(self.zones)}})

            parts = path.strip("/").split("/")
            # client/v4/zones/<zid>/dns_records[/<rid>]
            if len(parts) >= 5 and parts[2] == "zones" and parts[4] == "dns_records":
                zid = parts[3]
                recs = self.records.setdefault(zid, [])
                if request.method == "GET" and len(parts) == 5:
                    rtype = request.url.params.get("type")
                    rname = request.url.params.get("name")
                    matched = [
                        r for r in recs
                        if (not rtype or r["type"].upper() == rtype.upper())
                        and (not rname or r["name"].lower() == rname.lower())
                    ]
                    return httpx.Response(200, json={"success": True, "result": matched, "result_info": {"page": 1, "total_pages": 1, "total_count": len(matched)}})
                if request.method == "GET" and len(parts) == 6:
                    rid = parts[5]
                    found = next((r for r in recs if r["id"] == rid), None)
                    if not found:
                        return httpx.Response(404, json={"success": False, "errors": [{"code": 81044}]})
                    return httpx.Response(200, json={"success": True, "result": found})
                if request.method == "POST" and len(parts) == 5:
                    body = json.loads(request.content.decode("utf-8"))
                    if self.present_hook:
                        self.present_hook(body)
                    self.next_id += 1
                    rec = {
                        "id": f"cf-{self.next_id}",
                        "name": str(body["name"]).lower(),
                        "type": str(body["type"]).upper(),
                        "content": str(body["content"]),
                        "ttl": int(body.get("ttl") or 600),
                        "proxied": bool(body.get("proxied", False)),
                    }
                    recs.append(rec)
                    if rec["type"] == "TXT":
                        self.txt_create_count += 1
                    return httpx.Response(200, json={"success": True, "result": rec})
                if request.method == "DELETE" and len(parts) == 6:
                    rid = parts[5]
                    before = len(recs)
                    removed = [r for r in recs if r["id"] == rid]
                    self.records[zid] = [r for r in recs if r["id"] != rid]
                    if len(self.records[zid]) == before:
                        return httpx.Response(404, json={"success": False, "errors": [{"code": 81044}]})
                    if any(r["type"] == "TXT" for r in removed):
                        self.txt_delete_count += 1
                    return httpx.Response(200, json={"success": True, "result": {"id": rid}})
            return httpx.Response(404, json={"success": False, "errors": [{"code": 7003}]})


class _MockAliDNS:
    def __init__(self, zone_name: str = "example.com") -> None:
        self.zone_name = zone_name
        self.records: list[dict[str, Any]] = []
        self.next_id = 2000
        self.txt_create_count = 0
        self.txt_delete_count = 0
        self._lock = threading.Lock()

    def live_txt_values(self, fqdn: str) -> list[str]:
        target = fqdn.strip().lower().rstrip(".")
        with self._lock:
            out: list[str] = []
            for r in self.records:
                full = self.zone_name if r["RR"] == "@" else f"{r['RR']}.{self.zone_name}"
                if r["Type"].upper() == "TXT" and full.lower() == target:
                    out.append(str(r["Value"]))
            return out

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            params = dict(urllib.parse.parse_qsl(request.content.decode("utf-8")))
            action = params.get("Action")
            if action == "DescribeDomains":
                return httpx.Response(200, json={"TotalCount": 1, "Domains": {"Domain": [{"DomainId": "ali-z1", "DomainName": self.zone_name}]}})
            if action == "DescribeDomainRecords":
                rtype = params.get("Type")
                rr_kw = params.get("RRKeyWord")
                matched = [
                    r for r in self.records
                    if (not rtype or r["Type"].upper() == rtype.upper())
                    and (not rr_kw or r["RR"] == rr_kw)
                ]
                return httpx.Response(200, json={"TotalCount": len(matched), "DomainRecords": {"Record": matched}})
            if action == "DescribeDomainRecordInfo":
                rid = params.get("RecordId")
                found = next((r for r in self.records if r["RecordId"] == rid), None)
                if not found:
                    return httpx.Response(400, json={"Code": "DomainRecordNotBelongToUser", "Message": "not found"})
                return httpx.Response(200, json=found)
            if action == "AddDomainRecord":
                self.next_id += 1
                rec = {
                    "RecordId": f"ali-{self.next_id}",
                    "DomainName": self.zone_name,
                    "RR": params["RR"],
                    "Type": params["Type"].upper(),
                    "Value": params["Value"],
                    "TTL": int(params.get("TTL", "600")),
                    "Line": "default",
                }
                self.records.append(rec)
                if rec["Type"] == "TXT":
                    self.txt_create_count += 1
                return httpx.Response(200, json={"RecordId": rec["RecordId"]})
            if action == "DeleteDomainRecord":
                rid = params.get("RecordId")
                removed = [r for r in self.records if r["RecordId"] == rid]
                self.records = [r for r in self.records if r["RecordId"] != rid]
                if any(r["Type"] == "TXT" for r in removed):
                    self.txt_delete_count += 1
                return httpx.Response(200, json={"RecordId": rid})
            return httpx.Response(400, json={"Code": "InvalidAction", "Message": str(action)})


class _MockTencentCloudDNS:
    def __init__(self, zone_name: str = "example.com") -> None:
        self.zone_name = zone_name
        self.records: list[dict[str, Any]] = []
        self.next_id = 3000
        self.txt_create_count = 0
        self.txt_delete_count = 0
        self._lock = threading.Lock()

    def live_txt_values(self, fqdn: str) -> list[str]:
        target = fqdn.strip().lower().rstrip(".")
        with self._lock:
            out: list[str] = []
            for r in self.records:
                full = self.zone_name if r["Name"] == "@" else f"{r['Name']}.{self.zone_name}"
                if r["Type"].upper() == "TXT" and full.lower() == target:
                    out.append(str(r["Value"]))
            return out

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            action = request.headers.get("X-TC-Action")
            body = json.loads(request.content.decode("utf-8"))
            if action == "DescribeDomainList":
                return httpx.Response(200, json={"Response": {"DomainCountInfo": {"AllTotal": 1}, "DomainList": [{"DomainId": 777, "Name": self.zone_name, "Status": "ENABLE"}]}})
            if action == "DescribeRecordList":
                rtype = body.get("RecordType")
                sub = body.get("Subdomain")
                matched = [
                    r for r in self.records
                    if (not rtype or r["Type"].upper() == rtype.upper())
                    and (not sub or r["Name"] == sub)
                ]
                return httpx.Response(200, json={"Response": {"RecordCountInfo": {"TotalCount": len(matched)}, "RecordList": matched}})
            if action == "DescribeRecord":
                rid = int(body["RecordId"])
                found = next((r for r in self.records if r["RecordId"] == rid), None)
                if not found:
                    return httpx.Response(200, json={"Response": {"Error": {"Code": "ResourceNotFound.NoDataOfRecord", "Message": "missing"}}})
                return httpx.Response(200, json={"Response": {"RecordInfo": {
                    "Id": found["RecordId"],
                    "SubDomain": found["Name"],
                    "RecordType": found["Type"],
                    "Value": found["Value"],
                    "TTL": found["TTL"],
                    "RecordLine": found["Line"],
                }}})
            if action == "CreateRecord":
                self.next_id += 1
                rec = {
                    "RecordId": self.next_id,
                    "Name": body["SubDomain"],
                    "Type": body["RecordType"].upper(),
                    "Value": body["Value"],
                    "TTL": int(body.get("TTL", 600)),
                    "Line": body.get("RecordLine", "默认"),
                }
                self.records.append(rec)
                if rec["Type"] == "TXT":
                    self.txt_create_count += 1
                return httpx.Response(200, json={"Response": {"RecordId": rec["RecordId"]}})
            if action == "DeleteRecord":
                rid = int(body["RecordId"])
                removed = [r for r in self.records if r["RecordId"] == rid]
                self.records = [r for r in self.records if r["RecordId"] != rid]
                if any(r["Type"] == "TXT" for r in removed):
                    self.txt_delete_count += 1
                return httpx.Response(200, json={"Response": {"RequestId": "tc-req-1"}})
            return httpx.Response(200, json={"Response": {"Error": {"Code": "UnsupportedOperation", "Message": str(action)}}})


# ---------------- Real Local Unix Domain Socket (UDS) Gateway-Ctl Harness ----------------


class _RealUDSGatewayServer:
    """Real AF_UNIX HTTP/UDS gateway-ctl harness validating Bearer auth, cert_binding, stage-managed & install-managed."""

    def __init__(self, token: str, *, clock: Any = None) -> None:
        self.token = token
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.sock_dir = Path(tempfile.mkdtemp(prefix="pg2b-", dir="/tmp"))
        self.sock_path = str(self.sock_dir / "ctl.sock")
        self.lock = threading.Lock()
        self.requests: list[dict[str, Any]] = []
        self.staged_certs: dict[str, dict[str, Any]] = {}
        self.active_generation = ""
        self.active_sha256 = ""
        self.active_cert_mode = ""
        self.active_cert_fqdn = ""
        self.active_leaf_sha256 = ""
        self.active_source_gen = ""
        self.stage_calls = 0
        self.install_calls = 0
        self.fail_install_managed = False
        self.status_ready_override: bool | None = None
        self.cert_status_state_override: str | None = None
        self.auto_clear_drift_on_install = True
        self.wan_probe_response: dict[str, Any] = {
            "ok": True,
            "probed_at": datetime.now(timezone.utc).isoformat(),
            "ipv4": {
                "candidate_ip": "198.51.100.10",
                "sources_succeeded": 3,
                "sources_agreed": 3,
                "sources_total": 3,
                "direct_interface_match": False,
                "evidence_level": "unverified_upstream",
                "reason": "no_direct_wan_interface_match",
            },
            "ipv6": {"evidence_level": "unavailable"},
        }

        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _send(self, code: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _auth_ok(self) -> bool:
                return self.headers.get("Authorization") == f"Bearer {parent.token}"

            def _read_json(self) -> dict[str, Any]:
                ln = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(ln) if ln > 0 else b"{}"
                return json.loads(raw.decode("utf-8"))

            def do_GET(self) -> None:
                if not self._auth_ok():
                    self._send(401, {"ok": False, "error_code": "GW_AUTH_FAILED"})
                    return
                with parent.lock:
                    parent.requests.append({"method": "GET", "path": self.path, "body": None})
                    if self.path == "/v1/remote-access/status":
                        self._send(
                            200,
                            {
                                "ok": True,
                                "contract_version": "phase1b",
                                "managed_remote_access_supported": True,
                                "managed_certs_supported": True,
                                "ready": True if parent.status_ready_override is None else bool(parent.status_ready_override),
                                "apply_in_progress": False,
                                "generation": parent.active_generation,
                                "active_sha256": parent.active_sha256,
                                "singbox_running": True,
                                "singbox_tags": ["with_quic", "with_utls"],
                                "installed_chain_path": "/secrets/tls/active/chain.pem",
                                "installed_key_path": "/secrets/tls/active/key.pem",
                                "cert_status": {
                                    "configured": bool(parent.active_leaf_sha256),
                                    "mode": parent.active_cert_mode,
                                    "fqdn": parent.active_cert_fqdn,
                                    "leaf_sha256": parent.active_leaf_sha256,
                                    "source_generation": parent.active_source_gen,
                                    "status": (
                                        parent.cert_status_state_override
                                        if parent.cert_status_state_override is not None
                                        else ("ok" if parent.active_leaf_sha256 else "unconfigured")
                                    ),
                                },
                            },
                        )
                        return
                    if self.path == "/v1/remote-access/wan-probe":
                        self._send(200, parent.wan_probe_response)
                        return
                    if self.path == "/v1/info":
                        self._send(
                            200,
                            {
                                "ok": True,
                                "singbox": {"version": "1.12.25", "tags": ["with_quic", "with_utls"]},
                                "active_config": {"path": "/var/lib/policygate-gateway/config.json"},
                            },
                        )
                        return
                    if self.path in {"/v1/healthz", "/v1/readyz"}:
                        self._send(200, {"ok": True, "status": "ready"})
                        return
                self._send(404, {"ok": False})

            def do_POST(self) -> None:
                if not self._auth_ok():
                    self._send(401, {"ok": False, "error_code": "GW_AUTH_FAILED"})
                    return
                body = self._read_json()
                with parent.lock:
                    parent.requests.append({"method": "POST", "path": self.path, "body": body})
                    if self.path == "/v1/remote-access/certs/stage-managed":
                        parent.stage_calls += 1
                        src_gen = str(body.get("source_generation") or "")
                        if src_gen.lower().startswith(("acme-stg-", "staging")):
                            self._send(422, {"ok": False, "error_code": "RA_ACME_STAGING_CERT_FORBIDDEN"})
                            return
                        fqdn = str(body.get("fqdn") or "").lower()
                        val = validate_issued_cert_chain(
                            str(body["chain_pem"]).encode("utf-8"),
                            str(body["key_pem"]).encode("utf-8"),
                            fqdn,
                            now=parent._clock(),
                        )
                        cand_gen = f"cert-20261214000000-{secrets.token_hex(4)}"
                        parent.staged_certs[cand_gen] = {
                            "fqdn": fqdn,
                            "leaf_sha256": val["leaf_sha256"],
                            "source_generation": src_gen,
                        }
                        self._send(
                            200,
                            {
                                "ok": True,
                                "staged": True,
                                "candidate_generation": cand_gen,
                                "cert_generation": cand_gen,
                                "source_generation": src_gen,
                                "leaf_sha256": val["leaf_sha256"],
                                "not_before": val["not_before"],
                                "not_after": val["not_after"],
                                "days_remaining": val["days_remaining"],
                                "status": "ok",
                                "cert": {
                                    "valid": True,
                                    "leaf_sha256": val["leaf_sha256"],
                                    "days_remaining": val["days_remaining"],
                                    "status": "ok",
                                },
                                "installed_chain_path": "/secrets/tls/active/chain.pem",
                                "installed_key_path": "/secrets/tls/active/key.pem",
                                "quic_supported": True,
                                "ports": [],
                            },
                        )
                        return

                    if self.path == "/v1/remote-access/certs/install-managed":
                        parent.install_calls += 1
                        if parent.fail_install_managed:
                            self._send(
                                500,
                                {
                                    "ok": False,
                                    "mode": "rolled_back",
                                    "rolled_back": True,
                                    "error_code": "RA_CERT_RELOAD_ROLLBACK",
                                    "error": "simulated gateway delivery failure",
                                },
                            )
                            return
                        src_gen = str(body.get("source_generation") or "")
                        if src_gen.lower().startswith(("acme-stg-", "staging")):
                            self._send(422, {"ok": False, "error_code": "RA_ACME_STAGING_CERT_FORBIDDEN"})
                            return
                        fqdn = str(body.get("fqdn") or "").lower()
                        if parent.active_cert_mode != "managed":
                            self._send(409, {"ok": False, "error_code": "RA_CERT_MODE_MISMATCH"})
                            return
                        if parent.active_cert_fqdn != fqdn:
                            self._send(409, {"ok": False, "error_code": "RA_CERT_FQDN_MISMATCH"})
                            return
                        val = validate_issued_cert_chain(
                            str(body["chain_pem"]).encode("utf-8"),
                            str(body["key_pem"]).encode("utf-8"),
                            fqdn,
                            now=parent._clock(),
                        )
                        if (
                            parent.active_leaf_sha256 == val["leaf_sha256"]
                            and parent.status_ready_override is None
                            and parent.cert_status_state_override is None
                        ):
                            self._send(
                                200,
                                {
                                    "ok": True,
                                    "changed": False,
                                    "mode": "unchanged",
                                    "restarted": False,
                                    "leaf_sha256": val["leaf_sha256"],
                                    "source_generation": src_gen,
                                },
                            )
                            return
                        parent.active_leaf_sha256 = val["leaf_sha256"]
                        parent.active_source_gen = src_gen
                        if parent.auto_clear_drift_on_install:
                            parent.status_ready_override = None
                            parent.cert_status_state_override = None
                        self._send(
                            200,
                            {
                                "ok": True,
                                "changed": True,
                                "mode": "hot_reload",
                                "restarted": False,
                                "leaf_sha256": val["leaf_sha256"],
                                "source_generation": src_gen,
                            },
                        )
                        return

                    if self.path == "/v1/validate":
                        binding = body.get("cert_binding")
                        if body.get("managed_remote_access"):
                            if not isinstance(binding, dict) or binding.get("generation") not in parent.staged_certs:
                                self._send(200, {"ok": False, "error_code": "RA_CERT_BINDING_REQUIRED", "error": "missing staged cert"})
                                return
                        self._send(200, {"ok": True, "singbox_version": "1.12.25", "warnings": []})
                        return

                    if self.path == "/v1/apply":
                        binding = body.get("cert_binding")
                        if body.get("managed_remote_access") and isinstance(binding, dict):
                            cand = parent.staged_certs.get(str(binding.get("generation") or ""))
                            if not cand:
                                self._send(422, {"ok": False, "error_code": "RA_CERT_STAGED_MISMATCH"})
                                return
                            parent.active_cert_mode = str(binding.get("mode") or "managed")
                            parent.active_cert_fqdn = cand["fqdn"]
                            parent.active_leaf_sha256 = cand["leaf_sha256"]
                            parent.active_source_gen = cand["source_generation"]
                        cfg_json = str(body.get("config_json") or "")
                        parent.active_sha256 = hashlib.sha256(cfg_json.encode("utf-8")).hexdigest()
                        parent.active_generation = str(body.get("generation") or "")
                        self._send(
                            200,
                            {
                                "ok": True,
                                "applied": True,
                                "rolled_back": False,
                                "active_sha256": parent.active_sha256,
                                "generation": parent.active_generation,
                                "applied_at": datetime.now(timezone.utc).isoformat(),
                                "pid": 4321,
                            },
                        )
                        return
                self._send(404, {"ok": False})

        class _UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True
            allow_reuse_address = True

        self._server = _UnixHTTPServer(self.sock_path, _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        shutil.rmtree(self.sock_dir, ignore_errors=True)


# ---------------- Test Environment Builder ----------------


def _build_phase2b_env(
    root: Path,
    *,
    uds_gateway: _RealUDSGatewayServer,
    acme_server: _MockACMEServer | None = None,
    dns_backend: Any = None,
    clock: Any = None,
    admin_token: str = ADMIN_SECRET,
) -> dict[str, Any]:
    data_dir = root / "data"
    secrets_dir = root / "secrets"
    data_dir.mkdir(parents=True, exist_ok=True)
    secrets_dir.mkdir(parents=True, exist_ok=True)

    (data_dir / "policy.yaml").write_text(SYNTHETIC_POLICY_YAML, encoding="utf-8")
    (secrets_dir / "nodes.json").write_text(json.dumps({"nodes": SYNTHETIC_NODES}), encoding="utf-8")
    (secrets_dir / "singbox-overlay.json").write_text(json.dumps(SYNTHETIC_SINGBOX_OVERLAY), encoding="utf-8")
    (secrets_dir / "client-overlay.json").write_text(json.dumps(SYNTHETIC_CLIENT_OVERLAY), encoding="utf-8")
    (secrets_dir / "home-wg.json").write_text(json.dumps(SYNTHETIC_HOME_WG), encoding="utf-8")
    (secrets_dir / "tokens.json").write_text(
        json.dumps({"tokens": [{"id": "default", "name": "default", "token": "gen-sub-tok-2b", "enabled": True}]}),
        encoding="utf-8",
    )

    settings = Settings(
        data_dir=data_dir,
        secrets_dir=secrets_dir,
        engine_dir=BACKEND_ROOT / "engine",
        frontend_dist_dir=root / "frontend_dist",
        node_bin="node",
        singbox_bin="",
        mihomo_bin="",
        router_ssh="",
        legacy_sub_prefix="",
        sub_base_url="",
        admin_auth_token=admin_token,
        auto_warmup_rulesets=False,
        ruleset_auto_refresh=False,
        vps_auto_refresh=False,
        sub_auto_refresh=False,
        traffic_collector_enabled=False,
        ddns_auto_sync=False,
        acme_auto_renew=False,
        gateway_driver="native_agent",
        gateway_ctl_socket=uds_gateway.sock_path,
        gateway_ctl_token=uds_gateway.token,
    )
    app = create_app(settings)
    if acme_server is not None:
        acme_mgr = ACMEManager(
            store=app.state.store,
            gateway_driver_getter=lambda: getattr(app.state, "gateway_driver", None),
            adapter_factory=(
                (lambda prov, creds: create_dns_provider_adapter(prov, creds, transport=dns_backend.transport()))
                if dns_backend is not None
                else None
            ),
            acme_transport=acme_server.transport(),
            txt_resolver=(dns_backend.live_txt_values if dns_backend is not None else (lambda _q: [])),
            clock=clock,
            sleep_fn=lambda _s: None,
            propagation_timeout_sec=0.15,
            propagation_poll_interval_sec=0.01,
            order_poll_interval_sec=0.005,
        )
        app.state.acme_manager = acme_mgr
    client = TestClient(app)
    headers = {
        "Authorization": f"Bearer {admin_token}",
        "Origin": "http://testserver",
    }
    return {
        "app": app,
        "client": client,
        "headers": headers,
        "store": app.state.store,
        "data_dir": data_dir,
        "secrets_dir": secrets_dir,
    }


def _configure_mode_b_draft(
    env: dict[str, Any],
    *,
    fqdn: str = "home.example.com",
    enabled: bool = True,
    provider: str = "cloudflare",
    cred_payload: dict[str, Any] | None = None,
    include_grants: bool = True,
) -> dict[str, Any]:
    client: TestClient = env["client"]
    headers: dict[str, str] = env["headers"]

    if cred_payload is None:
        cred_payload = {"provider": provider, "api_token": SYNTH_DNS_SECRET}
    r_cred = client.put("/api/remote-access/managed/credentials", headers=headers, json=cred_payload)
    assert r_cred.status_code == 200, r_cred.text

    rev = client.get("/api/remote-access", headers=headers).json()["draft"]["revision"]
    grants = (
        [{"device_id": "mbp", "targets": ["clash", "surge"], "endpoint_id": "main", "enabled": True}]
        if include_grants
        else []
    )
    # Intentionally OMIT external_chain_relpath / external_key_relpath in Mode B!
    r_put = client.put(
        "/api/remote-access",
        headers={**headers, "If-Match": f'"{rev}"'},
        json={
            "enabled": enabled,
            "mode": "managed",
            "fqdn": fqdn,
            "families": ["ipv4"],
            "ddns_enabled": True,
            "ddns_ttl": 600,
            "cert_source": {"provider": provider},
            "endpoints": [
                {
                    "id": "main",
                    "protocol": "trojan",
                    "bind_address": "10.99.0.2",
                    "listen_port": 18443,
                    "public_port": 443,
                    "family": "ipv4",
                    "scope": "lan_only",
                    "lan_cidrs": ["10.99.0.0/24"],
                }
            ],
            "grants": grants,
        },
    )
    assert r_put.status_code == 200, r_put.text
    return r_put.json()


# ---------------- Test 1: Complete E2E Staging -> Production -> Publish -> Reapply -> Auto-Renew ----------------


def test_e2e_staging_production_publish_reapply_and_auto_renew_hot_reload(tmp_path: Path):
    now_holder = [datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)]
    clock = lambda: now_holder[0]

    sibling_txt = {
        "id": "cf-sibling-999",
        "name": "_acme-challenge.home.example.com",
        "type": "TXT",
        "content": "foreign-sibling-verification-value",
        "ttl": 600,
        "proxied": False,
    }
    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
        initial_records={"z1": [sibling_txt]},
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    acme_srv.bad_nonce_injections_remaining = 1  # Verify automatic single badNonce retry!
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path / "e2e", uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        client: TestClient = env["client"]
        headers = env["headers"]
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        ra_store = env["store"].remote_access

        # 1. PUT /api/remote-access allows Mode B with omitted external cert_source paths
        draft_state = _configure_mode_b_draft(env, fqdn="home.example.com", enabled=True)
        assert draft_state["draft"]["mode"] == "managed"
        assert draft_state["draft"]["needs_cert_source"] is False

        # 2. Issue Staging without tos_accepted=True MUST be rejected (RA_ACME_TOS_REQUIRED)
        r_notos = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "staging", "tos_accepted": False},
        )
        assert r_notos.status_code == 400
        assert r_notos.json()["detail"]["code"] == "RA_ACME_TOS_REQUIRED"

        # 3. Issue Staging with tos_accepted=True (exercises badNonce retry, ES256 JWS, DNS-01, finally TXT cleanup)
        r_stg = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "staging", "tos_accepted": True, "contact_email": "ops@example.com"},
        )
        assert r_stg.status_code == 200, r_stg.text
        stg_body = r_stg.json()
        assert stg_body["ok"] is True
        assert stg_body["environment"] == "staging"
        assert stg_body["generation"].startswith("acme-stg-")
        assert acme_srv.bad_nonce_retry_observed == 1
        assert acme_srv.account_create_count_by_env["staging"] == 1
        assert acme_srv.order_count_by_env["staging"] == 1

        # Verify TXT created & cleaned up in finally, while foreign sibling TXT record stays untouched!
        assert cf.txt_create_count == 1
        assert cf.txt_delete_count == 1
        assert cf.live_txt_values("_acme-challenge.home.example.com") == ["foreign-sibling-verification-value"]
        assert acme_mgr.has_pending_txt_cleanups() is False

        # Verify 0700/0600 permissions & physical staging isolation & fresh site key != account key
        stg_dir = ra_store.acme_dir / "staging"
        assert stat.S_IMODE(ra_store.acme_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(stg_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE((stg_dir / "account_key.pem").stat().st_mode) == 0o600
        stg_gen_dir = stg_dir / "certs" / stg_body["generation"]
        assert stat.S_IMODE((stg_gen_dir / "key.pem").stat().st_mode) == 0o600
        assert (stg_dir / "account_key.pem").read_bytes() != (stg_gen_dir / "key.pem").read_bytes()

        # HARD REDLINE: Staging cert MUST NEVER be staged/installed on gateway or bound to production publish!
        assert uds_gw.stage_calls == 0
        assert uds_gw.install_calls == 0
        with pytest.raises(ACMEError) as exc_stg_load:
            acme_mgr.load_cert_for_gateway("home.example.com", environment="staging")
        assert exc_stg_load.value.code == "RA_ACME_STAGING_CERT_FORBIDDEN"
        with pytest.raises(ACMEError) as exc_stg_deliv:
            acme_mgr.deliver_production_cert_to_gateway("home.example.com", environment="staging")
        assert exc_stg_deliv.value.code == "RA_ACME_STAGING_CERT_FORBIDDEN"

        # POST /api/remote-access/check before Production cert -> MUST flag RA_ACME_PRODUCTION_CERT_REQUIRED
        r_chk_before = client.post("/api/remote-access/check", headers=headers, json={})
        assert r_chk_before.status_code == 200
        chk_before = r_chk_before.json()
        assert chk_before["ok"] is False
        assert chk_before["error_code"] == "RA_ACME_PRODUCTION_CERT_REQUIRED"

        # POST /api/publish/apply with ONLY Staging cert -> MUST reject with RA_ACME_STAGING_CERT_FORBIDDEN!
        r_pub_stg = client.post(
            "/api/publish/apply",
            headers=headers,
            json={"message": "Must reject staging cert", "check_remote": False, "check_router": True, "reload_gateway": True},
        )
        assert r_pub_stg.status_code == 200
        stg_events = _parse_sse(r_pub_stg.text)
        stg_result = next(d for ev, d in stg_events if ev == "result")
        assert stg_result["passed"] is False
        assert stg_result["applied"] is False
        assert stg_result["error_code"] == "RA_ACME_STAGING_CERT_FORBIDDEN"
        assert uds_gw.stage_calls == 0

        # 4. Issue Production cert -> separate production account & directory
        r_prod = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "production", "tos_accepted": True, "contact_email": "ops@example.com"},
        )
        assert r_prod.status_code == 200, r_prod.text
        prod_body = r_prod.json()
        assert prod_body["ok"] is True
        assert prod_body["environment"] == "production"
        assert prod_body["generation"].startswith("acme-prod-")
        prod_leaf_1 = prod_body["leaf_sha256"]
        assert acme_srv.account_create_count_by_env["production"] == 1
        assert acme_srv.order_count_by_env["production"] == 1
        assert (ra_store.acme_dir / "production" / "account_key.pem").read_bytes() != (stg_dir / "account_key.pem").read_bytes()

        # 5. POST /api/remote-access/check now discovers zone + validates production cert + calls stage-managed!
        r_chk = client.post("/api/remote-access/check", headers=headers, json={})
        assert r_chk.status_code == 200, r_chk.text
        chk = r_chk.json()
        assert chk["ok"] is True
        assert chk["dns_zone"]["zone_name"] == "example.com"
        assert chk["cert_binding"]["mode"] == "managed"
        assert chk["cert_binding"]["fqdn"] == "home.example.com"
        assert chk["cert_binding"]["source_generation"] == prod_body["generation"]
        assert chk["port_forwarding_guide"]["fqdn"] == "home.example.com"

        # 6. POST /api/publish/preview MUST create ZERO new ACME orders!
        orders_before_preview = dict(acme_srv.order_count_by_env)
        r_prev = client.post(
            "/api/publish/preview",
            headers=headers,
            json={"check_remote": False, "check_router": True},
        )
        assert r_prev.status_code == 200
        prev_result = next(d for ev, d in _parse_sse(r_prev.text) if ev == "result")
        assert prev_result["passed"] is True
        assert acme_srv.order_count_by_env == orders_before_preview

        # Issue a device token and snapshot grant credentials BEFORE publish & renewal
        grant_id = draft_state["draft"]["grants"][0]["id"]
        r_tok = client.post(
            f"/api/remote-access/grants/{grant_id}/tokens",
            headers=headers,
            json={"target": "clash", "expires_in_days": 90},
        )
        assert r_tok.status_code == 200
        cred_ref = ra_store.load_draft().grants[0].credential_ref
        cred_secret_before = ra_store.get_credential_secret(cred_ref)
        tokens_before = ra_store.list_tokens_sanitized()

        # 7. POST /api/publish/apply binds managed cert_binding to BOTH /v1/validate and /v1/apply!
        r_apply = client.post(
            "/api/publish/apply",
            headers=headers,
            json={"message": "Enable Mode B managed cert", "check_remote": False, "check_router": True, "reload_gateway": True},
        )
        assert r_apply.status_code == 200
        apply_result = next(d for ev, d in _parse_sse(r_apply.text) if ev == "result")
        assert apply_result["passed"] is True, apply_result
        assert apply_result["applied"] is True
        assert uds_gw.active_cert_mode == "managed"
        assert uds_gw.active_leaf_sha256 == prod_leaf_1
        assert acme_srv.order_count_by_env == orders_before_preview  # Publish never places ACME orders!

        # Verify /v1/validate and /v1/apply both carried managed cert_binding
        val_reqs = [r for r in uds_gw.requests if r["path"] == "/v1/validate"]
        apply_reqs = [r for r in uds_gw.requests if r["path"] == "/v1/apply"]
        assert val_reqs[-1]["body"]["cert_binding"]["mode"] == "managed"
        assert apply_reqs[-1]["body"]["cert_binding"]["mode"] == "managed"
        assert val_reqs[-1]["body"]["cert_binding"]["generation"] == apply_reqs[-1]["body"]["cert_binding"]["generation"]

        # 8. POST /api/publish/reapply stages same-generation active production cert & binds cert_binding!
        live_sha = env["store"].load_live_manifest()["commit_sha"]
        r_reapply = client.post(f"/api/publish/reapply?sha={live_sha}", headers=headers)
        assert r_reapply.status_code == 200, r_reapply.text
        assert r_reapply.json()["ok"] is True

        # 9. Outside renewal window (60 days remaining on 90-day cert): renew-now & bg tick skip (ZERO ACME orders!)
        now_holder[0] = now_holder[0] + timedelta(days=30)
        r_skip = client.post("/api/remote-access/managed/acme/renew-now", headers=headers, json={})
        assert r_skip.status_code == 200
        assert r_skip.json()["action"] == "skipped_not_due"
        assert acme_srv.order_count_by_env["production"] == 1

        bg_skip = acme_mgr.renew_background_tick()
        assert bg_skip is not None and bg_skip["action"] == "skipped_not_due"
        assert acme_srv.order_count_by_env["production"] == 1

        # 10. Advance into <=30 day renewal window (25 days remaining on 90-day cert) -> automatic renewal + UDS install-managed hot reload!
        now_holder[0] = now_holder[0] + timedelta(days=35)  # Day 65 -> 25 days left <= 30d window
        bg_renew = acme_mgr.renew_background_tick()
        assert bg_renew is not None and bg_renew["ok"] is True
        assert bg_renew["action"] == "issued"
        assert bg_renew["gateway_delivery"]["ok"] is True
        assert bg_renew["gateway_delivery"]["mode"] == "hot_reload"
        prod_leaf_2 = bg_renew["leaf_sha256"]
        assert prod_leaf_2 != prod_leaf_1
        assert uds_gw.active_leaf_sha256 == prod_leaf_2
        assert uds_gw.install_calls == 1
        assert acme_srv.account_create_count_by_env["production"] == 1  # Persisted account reused!
        assert acme_srv.order_count_by_env["production"] == 2

        # Verify fresh site key generated on renewal AND device credentials/tokens NEVER regenerated!
        gen1_key = (ra_store.acme_dir / "production" / "certs" / prod_body["generation"] / "key.pem").read_bytes()
        gen2_key = (ra_store.acme_dir / "production" / "certs" / bg_renew["generation"] / "key.pem").read_bytes()
        assert gen1_key != gen2_key
        assert ra_store.get_credential_secret(cred_ref) == cred_secret_before
        assert ra_store.list_tokens_sanitized() == tokens_before

        # 11. Short-lived 6-day cert renewal window: min(30, 6/3) = 2 days!
        t_base = datetime(2027, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
        short_meta = {
            "not_before": t_base.isoformat(),
            "not_after": (t_base + timedelta(days=6)).isoformat(),
        }
        assert is_cert_renewal_due(short_meta, now=t_base + timedelta(days=3)) is False  # 3d left > 2d
        assert is_cert_renewal_due(short_meta, now=t_base + timedelta(days=4.5)) is True  # 1.5d left <= 2d
    finally:
        uds_gw.close()


# ---------------- Test 2: All 3 DNS Providers (Cloudflare, AliDNS, TencentCloud DNSPod) ----------------


@pytest.mark.parametrize("provider", ["cloudflare", "alidns", "tencentcloud"])
def test_acme_works_across_all_three_dns_providers(tmp_path: Path, provider: str):
    now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
    clock = lambda: now

    if provider == "cloudflare":
        dns_backend: Any = _MockCloudflareDNS(
            expected_token=SYNTH_DNS_SECRET,
            zones=[{"id": "z1", "name": "example.com", "status": "active"}],
        )
        cred_payload = {"provider": "cloudflare", "api_token": SYNTH_DNS_SECRET}
    elif provider == "alidns":
        dns_backend = _MockAliDNS("example.com")
        cred_payload = {
            "provider": "alidns",
            "access_key_id": "SYNTH_ALI_AKID_1234",
            "access_key_secret": SYNTH_DNS_SECRET,
        }
    else:
        dns_backend = _MockTencentCloudDNS("example.com")
        cred_payload = {
            "provider": "tencentcloud",
            "secret_id": "SYNTH_TC_SID_1234",
            "secret_key": SYNTH_DNS_SECRET,
        }

    acme_srv = _MockACMEServer(dns_txt_lookup=dns_backend.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET)
    try:
        env = _build_phase2b_env(tmp_path / provider, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=dns_backend, clock=clock)
        _configure_mode_b_draft(env, fqdn="vpn.example.com", enabled=False, provider=provider, cred_payload=cred_payload, include_grants=False)

        r = env["client"].post(
            "/api/remote-access/managed/acme/issue",
            headers=env["headers"],
            json={"environment": "production", "tos_accepted": True},
        )
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["ok"] is True
        assert data["generation"].startswith("acme-prod-")
        assert dns_backend.txt_create_count == 1
        assert dns_backend.txt_delete_count == 1
        assert dns_backend.live_txt_values("_acme-challenge.vpn.example.com") == []
    finally:
        uds_gw.close()


# ---------------- Test 3: Propagation Timeout, Crash Recovery TXT Cleanup, DoH Parser ----------------


def test_acme_propagation_timeout_crash_recovery_txt_cleanup_and_doh_parser(tmp_path: Path):
    now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
    clock = lambda: now

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET)
    try:
        env = _build_phase2b_env(tmp_path / "timeout", uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        _configure_mode_b_draft(env, fqdn="timeout.example.com", enabled=False, include_grants=False)

        # Force propagation resolver to never return the TXT value -> timeout MUST NOT re-order and MUST clean TXT!
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        acme_mgr._txt_resolver = lambda _q: []
        acme_mgr.propagation_timeout_sec = 0.05
        acme_mgr.propagation_poll_interval_sec = 0.01

        r_to = env["client"].post(
            "/api/remote-access/managed/acme/issue",
            headers=env["headers"],
            json={"environment": "staging", "tos_accepted": True},
        )
        assert r_to.status_code == 504
        assert r_to.json()["detail"]["code"] == "RA_ACME_DNS_PROPAGATION_TIMEOUT"
        assert acme_srv.order_count_by_env["staging"] == 1  # ZERO duplicate orders!
        assert cf.txt_create_count == 1
        assert cf.txt_delete_count == 1  # Still cleaned up in finally!
        assert cf.live_txt_values("_acme-challenge.timeout.example.com") == []
        assert acme_mgr.has_pending_txt_cleanups() is False

        # Crash-leftover pending_txt_cleanups.json recovery: seed BOTH owned leftover & mismatched foreign TXT
        cf.records["z1"].append(
            {
                "id": "cf-leftover-owned",
                "name": "_acme-challenge.timeout.example.com",
                "type": "TXT",
                "content": "expected-crash-leftover-val",
                "ttl": 600,
                "proxied": False,
            }
        )
        cf.records["z1"].append(
            {
                "id": "cf-foreign-mismatch",
                "name": "_acme-challenge.timeout.example.com",
                "type": "TXT",
                "content": "totally-different-foreign-value",
                "ttl": 600,
                "proxied": False,
            }
        )
        acme_mgr._save_pending_txt_cleanups_unlocked(
            [
                {
                    "id": "txt-crash-1",
                    "provider": "cloudflare",
                    "zone_id": "z1",
                    "zone_name": "example.com",
                    "fqdn": "timeout.example.com",
                    "challenge_fqdn": "_acme-challenge.timeout.example.com",
                    "record_id": "cf-leftover-owned",
                    "expected_value": "expected-crash-leftover-val",
                    "environment": "staging",
                    "created_at": now.isoformat(),
                },
                {
                    "id": "txt-crash-2",
                    "provider": "cloudflare",
                    "zone_id": "z1",
                    "zone_name": "example.com",
                    "fqdn": "timeout.example.com",
                    "challenge_fqdn": "_acme-challenge.timeout.example.com",
                    "record_id": "cf-foreign-mismatch",
                    "expected_value": "old-expected-val-not-matching",
                    "environment": "staging",
                    "created_at": now.isoformat(),
                },
            ]
        )

        # GET /api/remote-access exposes pending_txt_cleanup_count == 2
        st = env["client"].get("/api/remote-access", headers=env["headers"]).json()
        assert st["acme_status"]["pending_txt_cleanup_count"] == 2

        # POST /api/remote-access/managed/acme/cleanup-txt deletes ONLY owned leftover, leaves foreign record untouched!
        r_clean = env["client"].post("/api/remote-access/managed/acme/cleanup-txt", headers=env["headers"], json={})
        assert r_clean.status_code == 200, r_clean.text
        clean_res = r_clean.json()
        assert clean_res["ok"] is True
        assert clean_res["cleaned"] == 1
        assert clean_res["skipped_mismatch"] == 1
        assert clean_res["remaining"] == 0
        assert cf.live_txt_values("_acme-challenge.timeout.example.com") == ["totally-different-foreign-value"]
    finally:
        uds_gw.close()

    # DoH JSON TXT resolver unit test (multi-chunk quoted TXT + fallback to second DoH endpoint)
    doh_calls: list[str] = []

    def _mock_doh(req: httpx.Request) -> httpx.Response:
        doh_calls.append(str(req.url.host))
        if req.url.host == "cloudflare-dns.com":
            return httpx.Response(503)
        return httpx.Response(
            200,
            json={
                "Status": 0,
                "Answer": [
                    {"name": "_acme-challenge.home.example.com.", "type": 16, "data": '"part1_" "part2_value"'},
                    {"name": "_acme-challenge.home.example.com.", "type": 1, "data": "198.51.100.1"},
                ],
            },
        )

    vals = resolve_txt_via_doh("home.example.com", transport=httpx.MockTransport(_mock_doh))
    assert vals == ["part1_part2_value"]
    assert doh_calls == ["cloudflare-dns.com", "dns.google"]


# ---------------- Test 4: 429 Retry-After Exponential Backoff (Unbypassable) & Circuit Breaker ----------------


def test_acme_rate_limit_backoff_unbypassable_and_circuit_breaker(tmp_path: Path):
    now_holder = [datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)]
    clock = lambda: now_holder[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET)
    try:
        env = _build_phase2b_env(tmp_path / "ratelimit", uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        client: TestClient = env["client"]
        headers = env["headers"]
        _configure_mode_b_draft(env, fqdn="rl.example.com", enabled=False, include_grants=False)

        # 1. HTTP 429 with Retry-After: 7200 (> 15m default exp backoff)
        acme_srv.force_429_remaining = 1
        acme_srv.force_429_retry_after = "7200"
        r_429 = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "production", "tos_accepted": True},
        )
        assert r_429.status_code == 429
        assert r_429.json()["detail"]["code"] == "RA_ACME_RATE_LIMITED"
        assert acme_srv.order_count_by_env["production"] == 0

        # Manual button EVEN with force_renew=True & reset_circuit=True MUST NOT bypass active rate-limit backoff!
        req_count_before = len(acme_srv.request_log)
        now_holder[0] = now_holder[0] + timedelta(seconds=1800)  # Only 30m elapsed, still < 7200s!
        r_bypass = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "production", "tos_accepted": True, "force_renew": True, "reset_circuit": True},
        )
        assert r_bypass.status_code == 429
        assert r_bypass.json()["detail"]["code"] == "RA_ACME_BACKOFF_ACTIVE"
        assert int(r_bypass.headers.get("Retry-After", "0")) >= 5000
        assert len(acme_srv.request_log) == req_count_before  # ZERO network requests sent to ACME!

        # 2. Advance past Retry-After, trigger CAA error -> opens circuit breaker (RA_ACME_CAA_REJECTED)
        now_holder[0] = now_holder[0] + timedelta(seconds=6000)
        acme_srv.force_caa_error = True
        r_caa = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "production", "tos_accepted": True},
        )
        assert r_caa.status_code == 400
        assert r_caa.json()["detail"]["code"] == "RA_ACME_CAA_REJECTED"

        # Subsequent call without reset_circuit MUST fail 409 RA_ACME_CIRCUIT_OPEN with ZERO ACME requests
        req_count_before_cb = len(acme_srv.request_log)
        r_cb = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "production", "tos_accepted": True},
        )
        assert r_cb.status_code == 409
        assert r_cb.json()["detail"]["code"] == "RA_ACME_CIRCUIT_OPEN"
        assert len(acme_srv.request_log) == req_count_before_cb

        # Fix CAA and explicitly pass reset_circuit=True -> succeeds!
        acme_srv.force_caa_error = False
        r_ok = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "production", "tos_accepted": True, "reset_circuit": True},
        )
        assert r_ok.status_code == 200, r_ok.text
        assert r_ok.json()["ok"] is True

        # 3. DNS auth failure on staging opens circuit breaker, and rotating DNS credentials auto-clears it!
        cf.force_401 = True
        r_dns_auth = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "staging", "tos_accepted": True},
        )
        assert r_dns_auth.status_code == 400
        assert r_dns_auth.json()["detail"]["code"] == "DNS_AUTH_FAILED"

        r_dns_cb = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "staging", "tos_accepted": True},
        )
        assert r_dns_cb.status_code == 409
        assert r_dns_cb.json()["detail"]["code"] == "RA_ACME_CIRCUIT_OPEN"

        # Rotate DNS credentials to fixed token -> circuit breaker auto-resets without needing reset_circuit=True!
        cf.force_401 = False
        cf.expected_token = SYNTH_DNS_SECRET_ROTATED
        r_rot = client.put(
            "/api/remote-access/managed/credentials",
            headers=headers,
            json={"provider": "cloudflare", "api_token": SYNTH_DNS_SECRET_ROTATED},
        )
        assert r_rot.status_code == 200
        r_after_rot = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "staging", "tos_accepted": True},
        )
        assert r_after_rot.status_code == 200, r_after_rot.text
    finally:
        uds_gw.close()


# ---------------- Test 5: Delivery Failure Retry Without Re-Ordering & DDNS Decoupling ----------------


def test_acme_delivery_failure_retries_without_reordering_and_ddns_decoupling(tmp_path: Path):
    now_holder = [datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)]
    clock = lambda: now_holder[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path / "deliv", uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        client: TestClient = env["client"]
        headers = env["headers"]
        _configure_mode_b_draft(env, fqdn="decoupled.example.com", enabled=True)

        # 1. Put DDNS into `paused_unverified_wan` (unverified upstream WAN probe) FIRST!
        ddns_mgr: DDNSManager = env["app"].state.ddns_manager
        ddns_mgr._adapter_factory = lambda prov, creds: create_dns_provider_adapter(prov, creds, transport=cf.transport())
        r_ddns = client.post("/api/remote-access/managed/ddns/sync", headers=headers, json={})
        assert r_ddns.status_code == 200
        assert r_ddns.json()["ddns_status"]["families"]["ipv4"]["status"] == "paused_unverified_wan"

        # 2. Verify ACME DNS-01 issuance STILL works 100% normally despite DDNS being paused_unverified_wan!
        r_prod1 = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "production", "tos_accepted": True},
        )
        assert r_prod1.status_code == 200, r_prod1.text
        leaf1 = r_prod1.json()["leaf_sha256"]

        # Publish Mode B so active.enabled && active.mode == "managed"
        r_apply = client.post(
            "/api/publish/apply",
            headers=headers,
            json={"message": "Activate decoupled Mode B", "check_remote": False, "check_router": True, "reload_gateway": True},
        )
        assert next(d for ev, d in _parse_sse(r_apply.text) if ev == "result")["applied"] is True
        assert uds_gw.active_leaf_sha256 == leaf1

        # 3. Advance into renewal window & simulate gateway delivery failure on install-managed!
        now_holder[0] = now_holder[0] + timedelta(days=65)
        uds_gw.fail_install_managed = True
        r_renew_fail = client.post("/api/remote-access/managed/acme/renew-now", headers=headers, json={})
        assert r_renew_fail.status_code == 200, r_renew_fail.text
        renew_body = r_renew_fail.json()
        assert renew_body["action"] == "issued"
        assert renew_body["gateway_delivery"]["ok"] is False
        assert renew_body["gateway_delivery"]["error_code"] == "RA_ACME_DELIVERY_FAILED"
        leaf2 = renew_body["leaf_sha256"]
        assert leaf2 != leaf1
        assert uds_gw.active_leaf_sha256 == leaf1  # Gateway rolled back and kept serving leaf1!
        orders_after_renew = acme_srv.order_count_by_env["production"]
        assert orders_after_renew == 2

        st_pending = client.get("/api/remote-access", headers=headers).json()["acme_status"]["production"]
        assert st_pending["status"] == "delivery_pending"
        assert st_pending["pending_delivery_generation"] == renew_body["generation"]

        # 4. Restore gateway -> renew-now retries ONLY install-managed WITHOUT creating any new ACME order!
        uds_gw.fail_install_managed = False
        r_retry = client.post("/api/remote-access/managed/acme/renew-now", headers=headers, json={})
        assert r_retry.status_code == 200, r_retry.text
        retry_body = r_retry.json()
        assert retry_body["ok"] is True
        assert retry_body["action"] == "delivery_retried"
        assert retry_body["gateway_delivery"]["ok"] is True
        assert uds_gw.active_leaf_sha256 == leaf2
        assert acme_srv.order_count_by_env["production"] == orders_after_renew  # ZERO wasted ACME orders!

        st_done = client.get("/api/remote-access", headers=headers).json()["acme_status"]["production"]
        assert st_done["pending_delivery_generation"] == ""
        assert st_done["gateway_installed_sha256"] == leaf2
    finally:
        uds_gw.close()


# ---------------- Test 6: Concurrency, X.509 Rejects, Guards, Auth/CSRF, & Zero-Leak Scan ----------------


def test_acme_guards_concurrency_x509_rejections_auth_csrf_and_zero_leak_scan(tmp_path: Path):
    now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
    clock = lambda: now

    # 1. X.509 strong validation rejections (CN-only, wrong SAN, missing EKU, CA in leaf, expired, key mismatch, reversed chain)
    ca = _TestACMECA("Unit Test CA", now=now)
    sk = generate_ec_p256_key()
    other_sk = generate_ec_p256_key()
    sk_pem = serialize_private_key_pem(sk)
    other_pem = serialize_private_key_pem(other_sk)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x509.example.com")]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("x509.example.com")]), critical=False)
        .sign(sk, hashes.SHA256())
    )
    bad_chains = [
        ("cn_only", ca.sign_csr(csr, now=now, include_san=False), sk_pem),
        ("wrong_san", ca.sign_csr(csr, now=now, override_san=["other.example.com"]), sk_pem),
        ("no_eku", ca.sign_csr(csr, now=now, include_server_auth_eku=False), sk_pem),
        ("leaf_is_ca", ca.sign_csr(csr, now=now, leaf_is_ca=True), sk_pem),
        ("expired", ca.sign_csr(csr, now=now, lifetime_days=10, backdate_days=20), sk_pem),
        ("reversed_chain", ca.sign_csr(csr, now=now, reverse_chain=True), sk_pem),
        ("key_mismatch", ca.sign_csr(csr, now=now), other_pem),
    ]
    for label, ch_pem, k_pem in bad_chains:
        with pytest.raises(ACMEError, match=".*") as exc_info:
            validate_issued_cert_chain(ch_pem, k_pem, "x509.example.com", now=now)
        assert exc_info.value.code == "RA_ACME_CERT_INVALID", label

    # 2. NativeAgentDriver UDS-only guard on stage_managed_cert & install_managed_cert
    http_driver = NativeAgentDriver(
        base_url="",
        control_socket="",
        control_url="http://127.0.0.1:19999",
        control_token=CTL_SECRET,
    )
    assert http_driver.stage_managed_cert({"fqdn": "a.example.com"})["error_code"] == "RA_UDS_TRANSPORT_REQUIRED"
    assert http_driver.install_managed_cert({"fqdn": "a.example.com"})["error_code"] == "RA_UDS_TRANSPORT_REQUIRED"

    # 3. Full environment for concurrency, mid-flight credential guard, emergency disable, auth/CSRF & zero-leak scan
    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET)
    try:
        env = _build_phase2b_env(tmp_path / "guards", uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        client: TestClient = env["client"]
        headers = env["headers"]
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        ra_store = env["store"].remote_access
        _configure_mode_b_draft(env, fqdn="guard.example.com", enabled=True)

        # Auth & CSRF enforcement on all 3 ACME endpoints
        for ep in (
            "/api/remote-access/managed/acme/issue",
            "/api/remote-access/managed/acme/renew-now",
            "/api/remote-access/managed/acme/cleanup-txt",
        ):
            assert client.post(ep, json={}).status_code == 401
            r_csrf = client.post(
                ep,
                headers={"Authorization": f"Bearer {ADMIN_SECRET}", "Origin": "https://evil.example.net"},
                json={},
            )
            assert r_csrf.status_code == 403
            assert r_csrf.json()["code"] == "RA_CSRF_REJECTED"

        # Capture logs across all loggers to verify zero secret leakage
        log_records: list[str] = []

        class _MemHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                log_records.append(record.getMessage())

        mem_h = _MemHandler()
        for lname in ("policy-panel", "policy-panel.remote-access", "policy-panel.dns", "policy-panel.acme", "httpx"):
            logging.getLogger(lname).addHandler(mem_h)

        # Concurrent issuance serialized per (environment, fqdn) -> ONLY ONE ACME order created!
        results: list[dict[str, Any]] = []
        errors: list[Exception] = []

        def _worker() -> None:
            try:
                results.append(
                    acme_mgr.issue_certificate(
                        environment="production",
                        fqdn="guard.example.com",
                        tos_accepted=True,
                        deliver_if_active=False,
                    )
                )
            except Exception as exc:
                errors.append(exc)

        t1 = threading.Thread(target=_worker)
        t2 = threading.Thread(target=_worker)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
        assert not errors
        assert len(results) == 2
        assert sorted(r["action"] for r in results) == ["issued", "skipped_not_due"]
        assert acme_srv.order_count_by_env["production"] == 1

        # Also issue staging so we have both staging and production account + site keys on disk
        r_stg = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "staging", "tos_accepted": True},
        )
        assert r_stg.status_code == 200

        # Publish so DATA_DIR & gateway requests are populated
        r_pub = client.post(
            "/api/publish/apply",
            headers=headers,
            json={"message": "Leak scan publish", "check_remote": False, "check_router": True, "reload_gateway": True},
        )
        assert next(d for ev, d in _parse_sse(r_pub.text) if ev == "result")["applied"] is True

        # Trigger a 422 validation error embedding a synthetic secret & verify redaction
        r_422 = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "invalid-env", "contact_email": f"{SYNTH_DNS_SECRET}@bad"},
        )
        assert r_422.status_code == 422

        # Collect ALL secret fragments (ACME account keys, site private keys, DNS secret)
        account_key_fragments: list[str] = []
        site_key_fragments: list[str] = []
        for env_name in ("staging", "production"):
            ak = (ra_store.acme_dir / env_name / "account_key.pem").read_text(encoding="utf-8")
            account_key_fragments.append(ak.strip())
            for ln in ak.splitlines():
                if len(ln.strip()) >= 16 and not ln.startswith("-----"):
                    account_key_fragments.append(ln.strip())
            for kp in (ra_store.acme_dir / env_name / "certs").glob("*/key.pem"):
                sk_text = kp.read_text(encoding="utf-8")
                site_key_fragments.append(sk_text.strip())
                for ln in sk_text.splitlines():
                    if len(ln.strip()) >= 16 and not ln.startswith("-----"):
                        site_key_fragments.append(ln.strip())

        assert account_key_fragments and site_key_fragments
        known_set = set(env["store"].collect_known_secrets())
        assert account_key_fragments[0] in known_set
        assert site_key_fragments[0] in known_set
        assert SYNTH_DNS_SECRET in known_set

        # Scan GET /api/remote-access, /check, 422 response, captured logs, ALL files in DATA_DIR
        ra_get_text = client.get("/api/remote-access", headers=headers).text
        chk_text = client.post("/api/remote-access/check", headers=headers, json={}).text
        data_texts = [
            p.read_bytes().decode("utf-8", errors="ignore")
            for p in env["data_dir"].rglob("*")
            if p.is_file()
        ]
        all_non_gw_surfaces = [ra_get_text, chk_text, r_422.text, "\n".join(log_records), *data_texts]
        for surface in all_non_gw_surfaces:
            assert SYNTH_DNS_SECRET not in surface
            assert "BEGIN PRIVATE KEY" not in surface
            for frag in account_key_fragments + site_key_fragments:
                assert frag not in surface

        # Scan ALL gateway requests: ZERO account keys & ZERO DNS secrets anywhere;
        # ZERO site private keys in /v1/validate or /v1/apply!
        for gw_req in uds_gw.requests:
            serialized = json.dumps(gw_req["body"]) if gw_req["body"] is not None else ""
            assert SYNTH_DNS_SECRET not in serialized
            for frag in account_key_fragments:
                assert frag not in serialized
            if gw_req["path"] in {"/v1/validate", "/v1/apply"}:
                for frag in site_key_fragments:
                    assert frag not in serialized

        # Mid-flight DNS credential change guard aborts before writing TXT!
        def _rotate_creds_midflight() -> None:
            ra_store.save_dns_credentials("cloudflare", {"api_token": SYNTH_DNS_SECRET_ROTATED})

        orig_order_handler = acme_srv._handle
        rotated_once = {"done": False}

        def _midflight_transport(req: httpx.Request) -> httpx.Response:
            resp = orig_order_handler(req)
            if req.url.path == "/acme/new-order" and not rotated_once["done"]:
                rotated_once["done"] = True
                _rotate_creds_midflight()
            return resp

        acme_mgr._acme_transport = httpx.MockTransport(_midflight_transport)
        with pytest.raises(ACMEError) as exc_cred_chg:
            acme_mgr.issue_certificate(
                environment="staging",
                fqdn="guard.example.com",
                tos_accepted=True,
                force_renew=True,
            )
        assert exc_cred_chg.value.code == "RA_ACME_CREDENTIALS_CHANGED"

        # Emergency disable guard blocks issue / renew-now / cleanup-txt
        ra_store.emergency_disable()
        r_em = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "production", "tos_accepted": True},
        )
        assert r_em.status_code == 409
        assert r_em.json()["detail"]["code"] == "RA_EMERGENCY_DISABLED_LOCKED"

        # Shutdown guard aborts cleanly and wait_idle returns True
        acme_mgr.request_shutdown()
        assert acme_mgr.is_shutting_down() is True
        assert acme_mgr.wait_idle(timeout=2.0) is True
        with pytest.raises(ACMEError) as exc_sd:
            acme_mgr.issue_certificate(environment="production", fqdn="guard.example.com", tos_accepted=True)
        assert exc_sd.value.code == "RA_ACME_ABORTED_SHUTDOWN"
    finally:
        uds_gw.close()


def test_acme_lifespan_startup_leftover_cleanup_zero_orders_and_fail_closed_lock(tmp_path: Path):
    now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
    clock = lambda: now

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
        initial_records={
            "z1": [
                {
                    "id": "cf-boot-leftover",
                    "name": "_acme-challenge.boot.example.com",
                    "type": "TXT",
                    "content": "boot-leftover-token",
                    "ttl": 600,
                    "proxied": False,
                }
            ]
        },
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        root = tmp_path / "lifespan"
        data_dir = root / "data"
        secrets_dir = root / "secrets"
        data_dir.mkdir(parents=True, exist_ok=True)
        secrets_dir.mkdir(parents=True, exist_ok=True)
        (data_dir / "policy.yaml").write_text(SYNTHETIC_POLICY_YAML, encoding="utf-8")
        (secrets_dir / "nodes.json").write_text(json.dumps({"nodes": SYNTHETIC_NODES}), encoding="utf-8")
        (secrets_dir / "singbox-overlay.json").write_text(json.dumps(SYNTHETIC_SINGBOX_OVERLAY), encoding="utf-8")
        (secrets_dir / "client-overlay.json").write_text(json.dumps(SYNTHETIC_CLIENT_OVERLAY), encoding="utf-8")
        (secrets_dir / "home-wg.json").write_text(json.dumps(SYNTHETIC_HOME_WG), encoding="utf-8")
        (secrets_dir / "tokens.json").write_text(json.dumps({"tokens": []}), encoding="utf-8")

        settings = Settings(
            data_dir=data_dir,
            secrets_dir=secrets_dir,
            engine_dir=BACKEND_ROOT / "engine",
            frontend_dist_dir=root / "frontend_dist",
            node_bin="node",
            singbox_bin="",
            mihomo_bin="",
            router_ssh="",
            legacy_sub_prefix="",
            sub_base_url="",
            admin_auth_token=ADMIN_SECRET,
            auto_warmup_rulesets=False,
            ruleset_auto_refresh=False,
            vps_auto_refresh=False,
            sub_auto_refresh=False,
            traffic_collector_enabled=False,
            ddns_auto_sync=False,
            acme_auto_renew=True,
            gateway_driver="native_agent",
            gateway_ctl_socket=uds_gw.sock_path,
            gateway_ctl_token=uds_gw.token,
        )
        app = create_app(settings)
        app.state.store.remote_access.save_dns_credentials("cloudflare", {"api_token": SYNTH_DNS_SECRET})
        app.state.acme_manager._adapter_factory = lambda prov, creds: create_dns_provider_adapter(
            prov, creds, transport=cf.transport()
        )
        app.state.acme_manager._acme_transport = acme_srv.transport()
        app.state.acme_manager._save_pending_txt_cleanups_unlocked(
            [
                {
                    "id": "txt-boot-1",
                    "provider": "cloudflare",
                    "zone_id": "z1",
                    "zone_name": "example.com",
                    "fqdn": "boot.example.com",
                    "challenge_fqdn": "_acme-challenge.boot.example.com",
                    "record_id": "cf-boot-leftover",
                    "expected_value": "boot-leftover-token",
                    "environment": "production",
                    "created_at": now.isoformat(),
                }
            ]
        )

        # Enter FastAPI lifespan -> startup recovers leftover TXT automatically with ZERO ACME orders!
        with TestClient(app):
            deadline = time.monotonic() + 3.0
            while cf.txt_delete_count == 0 and time.monotonic() < deadline:
                time.sleep(0.02)
            assert cf.txt_delete_count == 1
            assert cf.live_txt_values("_acme-challenge.boot.example.com") == []
            assert app.state.acme_manager.has_pending_txt_cleanups() is False
            assert acme_srv.order_count_by_env == {"staging": 0, "production": 0}
        assert app.state.acme_manager.is_shutting_down() is True

        # Fail-Closed lock: removing ADMIN_TOKEN while DNS credentials exist MUST lock all ACME endpoints (403 RA_ADMIN_AUTH_MISSING)
        locked_settings = Settings(
            data_dir=data_dir,
            secrets_dir=secrets_dir,
            engine_dir=BACKEND_ROOT / "engine",
            frontend_dist_dir=root / "frontend_dist",
            node_bin="node",
            singbox_bin="",
            mihomo_bin="",
            router_ssh="",
            legacy_sub_prefix="",
            sub_base_url="",
            admin_auth_token="",
            auto_warmup_rulesets=False,
            ruleset_auto_refresh=False,
            vps_auto_refresh=False,
            sub_auto_refresh=False,
            traffic_collector_enabled=False,
            ddns_auto_sync=False,
            acme_auto_renew=False,
            gateway_driver="native_agent",
            gateway_ctl_socket=uds_gw.sock_path,
            gateway_ctl_token=uds_gw.token,
        )
        locked_app = create_app(locked_settings)
        locked_client = TestClient(locked_app)
        for ep in (
            "/api/remote-access/managed/acme/issue",
            "/api/remote-access/managed/acme/renew-now",
            "/api/remote-access/managed/acme/cleanup-txt",
        ):
            r_lock = locked_client.post(ep, json={})
            assert r_lock.status_code == 403
            assert r_lock.json()["code"] == "RA_ADMIN_AUTH_MISSING"
    finally:
        uds_gw.close()


# ==============================================================================
# R1-Review P1 Regression Tests (Items 1 through 9: Concurrency, Fault Injection, Recovery)
# ==============================================================================


def _publish_via_sse(client: TestClient, headers: dict[str, str], *, message: str) -> dict[str, Any]:
    r_pub = client.post(
        "/api/publish/apply",
        headers=headers,
        json={"message": message, "check_remote": False, "check_router": True, "reload_gateway": True},
    )
    assert r_pub.status_code == 200, r_pub.text
    events = _parse_sse(r_pub.text)
    return next(d for ev, d in events if ev == "result")


def test_r1_p1_1_per_fqdn_current_index_preserves_active_cert_on_draft_issuance(tmp_path: Path):
    """P1-1: Issuing a cert for draft FQDN B NEVER overwrites or prunes active FQDN A's cert;
    reapply and background renewal strictly load `active.fqdn` from per-FQDN `current.json`."""
    cur_now = [datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)]
    clock = lambda: cur_now[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        client: TestClient = env["client"]
        headers: dict[str, str] = env["headers"]
        store: PolicyStore = env["store"]
        acme_mgr: ACMEManager = env["app"].state.acme_manager

        # 1. Configure & issue production cert for active domain A, then publish Mode B
        _configure_mode_b_draft(env, fqdn="alpha.example.com")
        r_a = client.post(
            "/api/remote-access/managed/acme/issue",
            headers=headers,
            json={"environment": "production", "tos_accepted": True, "fqdn": "alpha.example.com"},
        )
        assert r_a.status_code == 200, r_a.text
        gen_a = r_a.json()["generation"]
        leaf_a = r_a.json()["leaf_sha256"]

        pub_res = _publish_via_sse(client, headers, message="Publish active alpha")
        assert pub_res["passed"] is True and pub_res["applied"] is True
        assert uds_gw.active_cert_fqdn == "alpha.example.com"
        assert uds_gw.active_leaf_sha256 == leaf_a

        # 2. Switch draft to domain B and issue 8 production certs for B (exceeding DEFAULT_CERT_RETENTION=6!)
        _configure_mode_b_draft(env, fqdn="beta.example.com")
        gen_b = ""
        leaf_b = ""
        for idx in range(8):
            cur_now[0] = cur_now[0] + timedelta(seconds=2)
            r_b = acme_mgr.issue_certificate(
                environment="production",
                fqdn="beta.example.com",
                tos_accepted=True,
                force_renew=True,
                deliver_if_active=True,
            )
            assert r_b["ok"] is True
            gen_b = r_b["generation"]
            leaf_b = r_b["leaf_sha256"]
            assert r_b["gateway_delivery"] is None  # beta is draft only; never touches active alpha gateway!

        # 3. Verify `current.json` indexes BOTH alpha & beta, and alpha's cert dir was NEVER pruned!
        cur_doc = json.loads((store.remote_access.acme_dir / "production" / "current.json").read_text(encoding="utf-8"))
        assert cur_doc["schema_version"] == 2
        assert "alpha.example.com" in cur_doc["by_fqdn"]
        assert "beta.example.com" in cur_doc["by_fqdn"]
        assert cur_doc["by_fqdn"]["alpha.example.com"]["generation"] == gen_a
        assert cur_doc["by_fqdn"]["beta.example.com"]["generation"] == gen_b
        assert (store.remote_access.acme_dir / "production" / "certs" / gen_a / "chain.pem").is_file()

        # GET /api/remote-access (active=alpha) MUST still report alpha's cert as ready!
        st = client.get("/api/remote-access", headers=headers).json()
        assert st["acme_status"]["production"]["fqdn"] == "alpha.example.com"
        assert st["acme_status"]["production"]["active_generation"] == gen_a
        assert st["acme_status"]["production"]["leaf_sha256"] == leaf_a
        assert st["acme_status"]["production_ready_for_fqdn"] is True

        # Reapply MUST still load & bind active `alpha.example.com` cert (NOT draft `beta.example.com`)!
        manifest = store.load_live_manifest()
        assert manifest is not None
        with store.publish_lock:
            reapply_res = sync_live_gateway(store, manifest, env["app"].state.gateway_driver, None, preflight=True)
        assert reapply_res["ok"] is True
        assert uds_gw.active_cert_fqdn == "alpha.example.com"
        assert uds_gw.active_leaf_sha256 == leaf_a

        # Background renewal at +65d MUST renew active `alpha.example.com`, preserving `beta.example.com`!
        cur_now[0] = cur_now[0] + timedelta(days=65)
        tick = acme_mgr.renew_background_tick()
        assert tick is not None and tick["ok"] is True and tick["action"] == "issued"
        assert tick["fqdn"] == "alpha.example.com"
        assert tick["leaf_sha256"] != leaf_a
        assert uds_gw.active_leaf_sha256 == tick["leaf_sha256"]
        assert acme_mgr.load_current_cert_meta("production", fqdn="beta.example.com")["leaf_sha256"] == leaf_b
    finally:
        uds_gw.close()


def test_r1_p1_2_env_lock_shared_account_and_backoff_max_merge(tmp_path: Path):
    """P1-2: Env-level lock serializes shared account registration across concurrent FQDNs
    and merges `next_allowed_at` with `max(existing, new)` so a concurrent success never wipes a 429 backoff."""
    cur_now = [datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)]
    clock = lambda: cur_now[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        _configure_mode_b_draft(env, fqdn="alpha.example.com")
        acme_mgr: ACMEManager = env["app"].state.acme_manager

        # Part A: Two different FQDNs concurrently register the shared production account -> ONLY 1 newAccount!
        barrier = threading.Barrier(2, timeout=5.0)
        beta_429_written = threading.Event()
        alpha_ready_for_cert = threading.Event()

        def _on_new_order(env_name: str, fqdn: str):
            barrier.wait()
            if fqdn == "beta.example.com":
                # Wait until alpha is about to download cert, then return 429 Retry-After: 3600 to beta!
                assert alpha_ready_for_cert.wait(timeout=5.0)
                return httpx.Response(
                    429,
                    json={"type": "urn:ietf:params:acme:error:rateLimited", "detail": "Concurrent 429"},
                    headers={"Retry-After": "3600"},
                )
            return None

        def _on_before_cert_download(env_name: str, path: str):
            alpha_ready_for_cert.set()
            # Give beta thread time to record its 429 `next_allowed_at` into `state.json` BEFORE alpha finishes!
            assert beta_429_written.wait(timeout=5.0)

        acme_srv.on_new_order = _on_new_order
        acme_srv.on_before_cert_download = _on_before_cert_download

        results: dict[str, Any] = {}
        errors: dict[str, Any] = {}

        def _run_alpha() -> None:
            try:
                results["alpha"] = acme_mgr.issue_certificate(
                    environment="production",
                    fqdn="alpha.example.com",
                    tos_accepted=True,
                    deliver_if_active=False,
                )
            except Exception as exc:
                errors["alpha"] = exc

        def _run_beta() -> None:
            try:
                results["beta"] = acme_mgr.issue_certificate(
                    environment="production",
                    fqdn="beta.example.com",
                    tos_accepted=True,
                    deliver_if_active=False,
                )
            except ACMEError as exc:
                errors["beta"] = exc
                beta_429_written.set()
            except Exception as exc:
                errors["beta"] = exc
                beta_429_written.set()

        t1 = threading.Thread(target=_run_alpha)
        t2 = threading.Thread(target=_run_beta)
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)

        assert "alpha" in results and results["alpha"]["ok"] is True
        assert isinstance(errors.get("beta"), ACMEError) and errors["beta"].code == "RA_ACME_RATE_LIMITED"
        # Shared account registered EXACTLY ONCE despite concurrent FQDNs!
        assert acme_srv.account_create_count_by_env["production"] == 1

        # Alpha's concurrent success MUST NOT have wiped Beta's 3600s 429 backoff in `state.json`!
        prod_state = acme_mgr.load_env_state("production")
        expected_min_next = cur_now[0] + timedelta(seconds=3600)
        persisted_next = parse_utc_iso(prod_state["next_allowed_at"])
        assert persisted_next is not None and persisted_next >= expected_min_next

        # Subsequent manual attempt MUST be blocked by the preserved backoff!
        with pytest.raises(ACMEError) as exc_blk:
            acme_mgr.issue_certificate(
                environment="production",
                fqdn="gamma.example.com",
                tos_accepted=True,
                force_renew=True,
            )
        assert exc_blk.value.code == "RA_ACME_BACKOFF_ACTIVE"
    finally:
        uds_gw.close()


def test_r1_p1_3_txt_cleanup_skips_active_inflight_challenge_via_nonblocking_lock(tmp_path: Path):
    """P1-3: `cleanup_pending_txt_records` MUST skip any entry whose `(environment, fqdn)` order lock
    is held by an active in-flight issuance/propagation, while still cleaning genuinely stale entries."""
    now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
    clock = lambda: now

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
        initial_records={
            "z1": [
                {
                    "id": "cf-stale-leftover",
                    "name": "_acme-challenge.stale.example.com",
                    "type": "TXT",
                    "content": "stale-token-value",
                    "ttl": 600,
                    "proxied": False,
                }
            ]
        },
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        _configure_mode_b_draft(env, fqdn="inflight.example.com")
        acme_mgr: ACMEManager = env["app"].state.acme_manager

        # Pre-seed a genuinely crashed stale TXT cleanup entry for `stale.example.com`
        acme_mgr._save_pending_txt_cleanups_unlocked(
            [
                {
                    "id": "txt-stale-1",
                    "provider": "cloudflare",
                    "zone_id": "z1",
                    "zone_name": "example.com",
                    "fqdn": "stale.example.com",
                    "challenge_fqdn": "_acme-challenge.stale.example.com",
                    "record_id": "cf-stale-leftover",
                    "expected_value": "stale-token-value",
                    "environment": "production",
                    "created_at": now.isoformat(),
                }
            ]
        )

        # Pause `inflight.example.com` inside propagation wait right after `present_txt` & journal write!
        propagation_entered = threading.Event()
        release_propagation = threading.Event()

        def _blocking_txt_resolver(qname: str) -> list[str]:
            if qname == "_acme-challenge.inflight.example.com":
                propagation_entered.set()
                assert release_propagation.wait(timeout=5.0)
            return cf.live_txt_values(qname)

        acme_mgr._txt_resolver = _blocking_txt_resolver
        acme_mgr.propagation_timeout_sec = 5.0

        issue_out: dict[str, Any] = {}

        def _run_issue() -> None:
            issue_out["res"] = acme_mgr.issue_certificate(
                environment="production",
                fqdn="inflight.example.com",
                tos_accepted=True,
                deliver_if_active=False,
            )

        t = threading.Thread(target=_run_issue)
        t.start()
        assert propagation_entered.wait(timeout=5.0)

        # Active challenge TXT is live in DNS right now; trigger concurrent manual cleanup!
        active_txts_before = cf.live_txt_values("_acme-challenge.inflight.example.com")
        assert len(active_txts_before) == 1

        cl_res = acme_mgr.cleanup_pending_txt_records()
        assert cl_res["ok"] is True
        assert cl_res["cleaned"] == 1  # stale.example.com cleaned!
        assert cl_res["skipped_active"] == 1  # inflight.example.com SKIPPED!
        assert cl_res["remaining"] == 1
        assert cf.live_txt_values("_acme-challenge.stale.example.com") == []
        # CRITICAL: inflight challenge TXT MUST still be intact!
        assert cf.live_txt_values("_acme-challenge.inflight.example.com") == active_txts_before

        # Release propagation -> inflight issuance succeeds AND its `finally` cleans up its own TXT!
        release_propagation.set()
        t.join(timeout=10.0)
        assert issue_out["res"]["ok"] is True
        assert cf.live_txt_values("_acme-challenge.inflight.example.com") == []
        assert acme_mgr.has_pending_txt_cleanups() is False
    finally:
        uds_gw.close()


def test_r1_p1_4_pre_write_guards_before_present_txt_challenge_and_finalize(tmp_path: Path):
    """P1-4: Pre-write guard re-verifies shutdown/emergency/credentials before present_txt,
    before challenge submission (cleaning up TXT via `finally`), and before `finalize`."""
    now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
    clock = lambda: now

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        store: PolicyStore = env["store"]
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        _configure_mode_b_draft(env, fqdn="guard1.example.com")

        # Checkpoint A: Credentials rotated right after zone discovery (BEFORE `present_txt`) -> 0 TXT writes!
        orig_factory = acme_mgr._adapter_factory

        def _factory_rotate_before_present(prov: str, creds: dict[str, str]):
            ad = orig_factory(prov, creds)
            orig_discover = ad.verify_and_discover_zone

            def _discover_and_rotate(fqdn: str):
                z = orig_discover(fqdn)
                store.remote_access.save_dns_credentials("cloudflare", {"api_token": "SYNTH_ROTATED_TOKEN_P1_4_A"})
                return z

            ad.verify_and_discover_zone = _discover_and_rotate  # type: ignore[method-assign]
            return ad

        acme_mgr._adapter_factory = _factory_rotate_before_present
        with pytest.raises(ACMEError) as exc_a:
            acme_mgr.issue_certificate(environment="production", fqdn="guard1.example.com", tos_accepted=True)
        assert exc_a.value.code == "RA_ACME_CREDENTIALS_CHANGED"
        assert cf.txt_create_count == 0
        assert acme_srv.challenge_submit_count == 0

        # Restore original token & factory
        store.remote_access.save_dns_credentials("cloudflare", {"api_token": SYNTH_DNS_SECRET})
        acme_mgr._adapter_factory = orig_factory

        # Checkpoint B: Emergency disable triggered during propagation wait (BEFORE challenge submit)
        # -> aborts BEFORE submitting challenge AND `finally` deletes the created TXT record!
        def _resolver_trip_emergency(qname: str) -> list[str]:
            store.remote_access.emergency_disable()
            return cf.live_txt_values(qname)

        acme_mgr._txt_resolver = _resolver_trip_emergency
        with pytest.raises(ACMEError) as exc_b:
            acme_mgr.issue_certificate(environment="production", fqdn="guard2.example.com", tos_accepted=True)
        assert exc_b.value.code == "RA_EMERGENCY_DISABLED_LOCKED"
        assert cf.txt_create_count == 1
        assert cf.txt_delete_count == 1  # `finally` cleaned up TXT immediately!
        assert cf.live_txt_values("_acme-challenge.guard2.example.com") == []
        assert acme_srv.challenge_submit_count == 0
        assert acme_mgr.has_pending_txt_cleanups() is False

        # Reset emergency disable and resolver
        active_rec = store.remote_access.load_active_record()
        active_rec["emergency_disabled"] = False
        store.remote_access.active_path.write_text(json.dumps(active_rec, indent=2), encoding="utf-8")
        acme_mgr._txt_resolver = cf.live_txt_values

        # Checkpoint C: Credential change right AFTER challenge passes (BEFORE `finalize` POST) -> 0 finalize calls!
        orig_poll_order = acme_mgr._poll_order

        def _poll_order_rotate_before_finalize(*args, **kwargs):
            doc = orig_poll_order(*args, **kwargs)
            if kwargs.get("desired_statuses") == {"ready", "valid"}:
                store.remote_access.save_dns_credentials("cloudflare", {"api_token": "SYNTH_ROTATED_TOKEN_P1_4_C"})
            return doc

        acme_mgr._poll_order = _poll_order_rotate_before_finalize  # type: ignore[method-assign]
        with pytest.raises(ACMEError) as exc_c:
            acme_mgr.issue_certificate(environment="production", fqdn="guard3.example.com", tos_accepted=True)
        assert exc_c.value.code == "RA_ACME_CREDENTIALS_CHANGED"
        assert acme_srv.challenge_submit_count == 1
        assert acme_srv.finalize_count == 0
        assert cf.live_txt_values("_acme-challenge.guard3.example.com") == []
    finally:
        uds_gw.close()


def test_r1_p1_5_pre_finalize_key_persistence_and_crash_recovery_without_reorder(tmp_path: Path):
    """P1-5: Fresh site key & order URL are persisted to `orders/<id>/{order.json,pending_key.pem}` BEFORE
    `finalize`; a crash after `finalize` recovers the exact order & key on restart with ZERO duplicate orders."""
    cur_now = [datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)]
    clock = lambda: cur_now[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        store: PolicyStore = env["store"]
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        _configure_mode_b_draft(env, fqdn="recover.example.com")

        # Configure ACME server to return `processing` on finalize and crash right before order poll!
        acme_srv.finalize_processing_polls = 1
        crashed_once = [False]

        def _crash_after_finalize(env_name: str, fqdn: str):
            if not crashed_once[0]:
                crashed_once[0] = True
                # Verify `pending_key.pem` & `order.json` were ALREADY persisted BEFORE finalize reached the server!
                orders_dir = store.remote_access.acme_dir / "production" / "orders"
                order_dirs = [p for p in orders_dir.iterdir() if p.is_dir() and p.name.startswith("order-")]
                assert len(order_dirs) == 1
                pk = order_dirs[0] / "pending_key.pem"
                om = order_dirs[0] / "order.json"
                assert pk.is_file() and (pk.stat().st_mode & 0o777) == 0o600
                assert om.is_file() and (om.stat().st_mode & 0o777) == 0o600
                raise httpx.ReadTimeout("simulated process crash right after finalize")

        acme_srv.on_after_finalize = _crash_after_finalize
        with pytest.raises(ACMEError) as exc_crash:
            acme_mgr.issue_certificate(
                environment="production",
                fqdn="recover.example.com",
                tos_accepted=True,
                deliver_if_active=False,
            )
        assert exc_crash.value.code == "RA_ACME_NETWORK_ERROR"
        assert acme_srv.order_count_by_env["production"] == 1
        assert acme_srv.finalize_count == 1
        assert cf.txt_create_count == 1

        # Verify `pending_key.pem` survived the crash, is registered in `collect_all_secrets()`, and triggers `has_acme_keys()`!
        orders_dir = store.remote_access.acme_dir / "production" / "orders"
        order_dirs = [p for p in orders_dir.iterdir() if p.is_dir() and p.name.startswith("order-")]
        assert len(order_dirs) == 1
        saved_pending_key = (order_dirs[0] / "pending_key.pem").read_text(encoding="utf-8").strip()
        assert "BEGIN PRIVATE KEY" in saved_pending_key
        assert saved_pending_key in store.remote_access.collect_all_secrets()
        assert store.remote_access.has_acme_keys() is True

        # Simulate panel restart with a brand-new ACMEManager after backoff expires!
        cur_now[0] = cur_now[0] + timedelta(minutes=20)
        acme_srv.on_after_finalize = None
        fresh_mgr = ACMEManager(
            store=store,
            gateway_driver_getter=lambda: env["app"].state.gateway_driver,
            adapter_factory=lambda prov, creds: create_dns_provider_adapter(prov, creds, transport=cf.transport()),
            acme_transport=acme_srv.transport(),
            txt_resolver=cf.live_txt_values,
            clock=clock,
            sleep_fn=lambda _s: None,
            propagation_timeout_sec=0.15,
            propagation_poll_interval_sec=0.01,
            order_poll_interval_sec=0.005,
        )
        res = fresh_mgr.issue_certificate(
            environment="production",
            fqdn="recover.example.com",
            tos_accepted=True,
            deliver_if_active=False,
        )
        assert res["ok"] is True
        assert res["recovered_order"] is True
        # ZERO duplicate ACME orders, ZERO extra finalize calls, ZERO extra DNS TXT writes!
        assert acme_srv.order_count_by_env["production"] == 1
        assert acme_srv.finalize_count == 1
        assert cf.txt_create_count == 1
        # Persisted generation key matches the exact recovered `pending_key.pem`, and `pending_key.pem` is cleaned up!
        gen_key = (store.remote_access.acme_dir / "production" / "certs" / res["generation"] / "key.pem").read_text(encoding="utf-8").strip()
        assert gen_key == saved_pending_key
        assert not (order_dirs[0] / "pending_key.pem").exists()
    finally:
        uds_gw.close()


def test_r1_p1_6_honest_retry_after_and_response_time_backoff(tmp_path: Path):
    """P1-6: Polling never tight-polls initially, honestly honors `Retry-After` without 10s truncation
    (waiting in full within budget or exiting immediately with `retry_after` if over budget), and
    background/manual 429 backoff is computed from response receipt time (not task start time)."""
    cur_now = [datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)]
    clock = lambda: cur_now[0]
    sleeps: list[float] = []

    def _recording_sleep(sec: float) -> None:
        sleeps.append(sec)
        cur_now[0] = cur_now[0] + timedelta(seconds=sec)

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        store: PolicyStore = env["store"]
        _configure_mode_b_draft(env, fqdn="retry.example.com")

        mgr = ACMEManager(
            store=store,
            gateway_driver_getter=lambda: env["app"].state.gateway_driver,
            adapter_factory=lambda prov, creds: create_dns_provider_adapter(prov, creds, transport=cf.transport()),
            acme_transport=acme_srv.transport(),
            txt_resolver=cf.live_txt_values,
            clock=clock,
            sleep_fn=_recording_sleep,
            propagation_timeout_sec=1.0,
            propagation_poll_interval_sec=0.05,
            order_poll_interval_sec=0.5,
            order_poll_timeout_sec=120.0,
        )

        # Subtest A1: Server returns `Retry-After: 45` on finalize processing (within 120s budget) ->
        # MUST sleep full 45.0s BEFORE first order poll (never truncated to 10s)!
        acme_srv.finalize_processing_polls = 1
        acme_srv.processing_retry_after = "45"
        res_a = mgr.issue_certificate(
            environment="production",
            fqdn="retry.example.com",
            tos_accepted=True,
            deliver_if_active=False,
        )
        assert res_a["ok"] is True
        assert 45.0 in sleeps

        # Subtest A2: Server returns `Retry-After: 180` exceeding 120s poll budget ->
        # MUST exit immediately with `retry_after == 180` WITHOUT sleeping 10s & polling early!
        sleeps.clear()
        acme_srv.finalize_processing_polls = 2
        acme_srv.processing_retry_after = "180"
        with pytest.raises(ACMEError) as exc_over:
            mgr.issue_certificate(
                environment="production",
                fqdn="retry2.example.com",
                tos_accepted=True,
                deliver_if_active=False,
            )
        assert exc_over.value.retry_after == 180
        assert all(s != 10.0 for s in sleeps)

        # Subtest B: Background renewal tick encounters 429 AFTER 300s have elapsed since task start ->
        # persisted `next_allowed_at` MUST be computed from response time (`T0 + 300 + 2400`), NOT `T0 + 2400`!
        cur_now[0] = cur_now[0] + timedelta(hours=2)
        acme_srv.finalize_processing_polls = 0
        acme_srv.processing_retry_after = None

        # Publish retry.example.com as active Mode B, then jump +65d into renewal window
        pub_res = _publish_via_sse(env["client"], env["headers"], message="Publish retry.example.com")
        assert pub_res["passed"] is True and pub_res["applied"] is True
        cur_now[0] = cur_now[0] + timedelta(days=65)
        tick_start = cur_now[0]

        def _slow_429(env_name: str, fqdn: str):
            cur_now[0] = cur_now[0] + timedelta(seconds=300)  # +5 min elapsed before 429 response arrives!
            return httpx.Response(
                429,
                json={"type": "urn:ietf:params:acme:error:rateLimited", "detail": "Slow 429"},
                headers={"Retry-After": "2400"},
            )

        acme_srv.on_new_order = _slow_429
        tick_res = mgr.renew_background_tick()  # `now=None` uses live `clock`!
        assert tick_res is not None and tick_res["ok"] is False and tick_res["error_code"] == "RA_ACME_RATE_LIMITED"
        persisted_next = parse_utc_iso(mgr.load_env_state("production")["next_allowed_at"])
        assert persisted_next is not None
        expected_resp_based = tick_start + timedelta(seconds=300 + 2400)
        assert persisted_next == expected_resp_based
    finally:
        uds_gw.close()


def test_r1_p1_7_crash_before_delivery_active_reconcile_and_expired_pending_self_heal(tmp_path: Path):
    """P1-7: Cert write immediately persists pending delivery marker; background tick & renew-now actively
    query gateway `/v1/remote-access/status` to recover crash-before-delivery or gateway drift without ACME
    re-orders, and self-heal stale/expired pending certs so they never block renewal."""
    cur_now = [datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)]
    clock = lambda: cur_now[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        _configure_mode_b_draft(env, fqdn="heal.example.com")

        # 1. Issue cert v1 and publish active Mode B
        r1 = acme_mgr.issue_certificate(environment="production", fqdn="heal.example.com", tos_accepted=True)
        assert r1["ok"] is True
        leaf_v1 = r1["leaf_sha256"]
        pub_res = _publish_via_sse(env["client"], env["headers"], message="Publish heal v1")
        assert pub_res["passed"] is True and pub_res["applied"] is True
        assert uds_gw.active_leaf_sha256 == leaf_v1

        # 2. Simulate crash right AFTER persisting cert v2 BEFORE `install-managed` ran (`deliver_if_active=False`)
        cur_now[0] = cur_now[0] + timedelta(seconds=5)
        r2 = acme_mgr.issue_certificate(
            environment="production",
            fqdn="heal.example.com",
            tos_accepted=True,
            force_renew=True,
            deliver_if_active=False,
        )
        assert r2["ok"] is True
        gen_v2 = r2["generation"]
        leaf_v2 = r2["leaf_sha256"]
        assert leaf_v2 != leaf_v1
        assert uds_gw.active_leaf_sha256 == leaf_v1  # Gateway still on v1!
        # Pending marker MUST ALREADY be persisted on disk immediately after cert write!
        st_before = acme_mgr.load_env_state("production")
        assert st_before["pending_delivery_generation"] == gen_v2
        assert st_before["pending_delivery_by_fqdn"]["heal.example.com"]["leaf_sha256"] == leaf_v2

        orders_before_reconcile = acme_srv.order_count_by_env["production"]
        tick1 = acme_mgr.renew_background_tick()
        assert tick1 is not None and tick1["ok"] is True and tick1["action"] == "delivery_retried"
        assert uds_gw.active_leaf_sha256 == leaf_v2
        assert acme_srv.order_count_by_env["production"] == orders_before_reconcile  # ZERO ACME orders!

        # 3. Gateway drift (gateway rolled back to leaf_v1 while local panel state thinks leaf_v2 is installed)
        uds_gw.active_leaf_sha256 = leaf_v1
        rn = acme_mgr.renew_now()
        assert rn["ok"] is True and rn["action"] == "delivery_retried"
        assert uds_gw.active_leaf_sha256 == leaf_v2
        assert acme_srv.order_count_by_env["production"] == orders_before_reconcile  # ZERO ACME orders!

        # 4. Pending cert becomes stale/expired (+95 days): MUST self-heal & renew instead of retrying dead pending!
        cur_now[0] = cur_now[0] + timedelta(seconds=5)
        r3 = acme_mgr.issue_certificate(
            environment="production",
            fqdn="heal.example.com",
            tos_accepted=True,
            force_renew=True,
            deliver_if_active=False,
        )
        leaf_v3 = r3["leaf_sha256"]
        assert acme_mgr.load_env_state("production")["pending_delivery_generation"] == r3["generation"]

        cur_now[0] = cur_now[0] + timedelta(days=95)  # v3 is now EXPIRED!
        orders_before_heal = acme_srv.order_count_by_env["production"]
        tick_heal = acme_mgr.renew_background_tick()
        assert tick_heal is not None and tick_heal["ok"] is True and tick_heal["action"] == "issued"
        assert tick_heal["leaf_sha256"] not in {leaf_v1, leaf_v2, leaf_v3}
        assert acme_srv.order_count_by_env["production"] == orders_before_heal + 1
        assert uds_gw.active_leaf_sha256 == tick_heal["leaf_sha256"]
        assert acme_mgr.load_env_state("production")["pending_delivery_generation"] == ""
    finally:
        uds_gw.close()


def test_r1_p1_8_reapply_disconnect_reconcile_checks_gateway_leaf_sha256(tmp_path: Path):
    """P1-8: Mode B `reapply` transport-uncertain reconciliation MUST verify BOTH gateway `active_sha256`
    AND gateway live `cert_status.leaf_sha256`; stale gateway cert MUST NOT confirm or clear pending delivery."""
    now = datetime.now(timezone.utc).replace(microsecond=0)
    clock = lambda: now

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        store: PolicyStore = env["store"]
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        driver: NativeAgentDriver = env["app"].state.gateway_driver
        _configure_mode_b_draft(env, fqdn="reapply.example.com")

        # 1. Issue cert v1 & publish active Mode B
        r1 = acme_mgr.issue_certificate(environment="production", fqdn="reapply.example.com", tos_accepted=True)
        leaf_v1 = r1["leaf_sha256"]
        pub_res = _publish_via_sse(env["client"], env["headers"], message="Publish reapply v1")
        assert pub_res["passed"] is True and pub_res["applied"] is True
        assert uds_gw.active_leaf_sha256 == leaf_v1

        # 2. Issue newer cert v2 locally without delivering to gateway yet
        r2 = acme_mgr.issue_certificate(
            environment="production",
            fqdn="reapply.example.com",
            tos_accepted=True,
            force_renew=True,
            deliver_if_active=False,
        )
        gen_v2 = r2["generation"]
        leaf_v2 = r2["leaf_sha256"]
        assert leaf_v2 != leaf_v1
        assert uds_gw.active_leaf_sha256 == leaf_v1

        # 3. Fault-inject `apply_config_detailed` to simulate disconnect BEFORE gateway swaps cert!
        #    Gateway config SHA & generation ALREADY match, but `cert_status.leaf_sha256` is STILL `leaf_v1`!
        orig_apply = driver.apply_config_detailed
        driver.apply_config_detailed = lambda *a, **kw: {"ok": False, "applied": False, "transport_uncertain": True}  # type: ignore[method-assign]
        manifest = store.load_live_manifest()
        assert manifest is not None
        with store.publish_lock:
            res_mismatch = sync_live_gateway(store, manifest, driver, None, preflight=True)
        assert res_mismatch["ok"] is False
        st_after_mismatch = acme_mgr.load_env_state("production")
        assert st_after_mismatch["gateway_installed_sha256"] == leaf_v1
        assert st_after_mismatch["pending_delivery_generation"] == gen_v2

        # 4. Now simulate disconnect AFTER gateway DID swap to `leaf_v2` -> MUST reconcile & confirm!
        def _apply_then_disconnect(*args, **kwargs):
            orig_apply(*args, **kwargs)
            return {"ok": False, "applied": False, "transport_uncertain": True}

        driver.apply_config_detailed = _apply_then_disconnect  # type: ignore[method-assign]
        with store.publish_lock:
            res_match = sync_live_gateway(store, manifest, driver, None, preflight=True)
        assert res_match["ok"] is True
        st_after_match = acme_mgr.load_env_state("production")
        assert st_after_match["gateway_installed_sha256"] == leaf_v2
        assert st_after_match["pending_delivery_generation"] == ""
    finally:
        uds_gw.close()


def test_r1_p1_9_publish_lock_prevents_stale_publish_overwriting_renewed_cert(tmp_path: Path):
    """P1-9: If background ACME renewal issues & installs cert v2 while a publish that staged cert v1
    is still in-flight outside `publish_lock`, `publish_and_sync` MUST upgrade to cert v2 inside
    `publish_lock` and NEVER downgrade the gateway back to cert v1; delivery also shares `publish_lock`."""
    now = datetime.now(timezone.utc).replace(microsecond=0)
    clock = lambda: now

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        store: PolicyStore = env["store"]
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        driver: NativeAgentDriver = env["app"].state.gateway_driver
        _configure_mode_b_draft(env, fqdn="race.example.com")

        # 1. Issue cert v1 & publish active Mode B
        r1 = acme_mgr.issue_certificate(environment="production", fqdn="race.example.com", tos_accepted=True)
        leaf_v1 = r1["leaf_sha256"]
        pub1 = _publish_via_sse(env["client"], env["headers"], message="Publish race v1")
        assert pub1["passed"] is True and pub1["applied"] is True
        assert uds_gw.active_leaf_sha256 == leaf_v1

        # 2. Modify policy draft with a real rule change so Step 5 `publish_and_sync` executes
        #    (staging cert v1 in Step 2 outside `publish_lock`, then racing with renewal before Step 5!)
        draft_yaml = store.read_draft_yaml()
        store.write_draft_yaml(
            draft_yaml.replace("example.org", "example.org\n      - race-check.example.net")
            if "example.org" in draft_yaml
            else draft_yaml.replace("rules:", "rules:\n  - id: r_race_p1_9\n    action: DIRECT\n    match:\n      domain_suffix: [race-check.example.net]")
        )

        # Hook `driver.validate_remote_config`: on the FIRST call (Step 3, outside `publish_lock`),
        # trigger background renewal issuing cert v2 & installing cert v2 on gateway!
        orig_validate = driver.validate_remote_config
        renewed_v2: dict[str, Any] = {}

        def _validate_and_inject_renewal(*args, **kwargs):
            out = orig_validate(*args, **kwargs)
            if not renewed_v2:
                renewed_v2["res"] = acme_mgr.issue_certificate(
                    environment="production",
                    fqdn="race.example.com",
                    tos_accepted=True,
                    force_renew=True,
                    deliver_if_active=True,
                )
                assert uds_gw.active_leaf_sha256 == renewed_v2["res"]["leaf_sha256"]
            return out

        driver.validate_remote_config = _validate_and_inject_renewal  # type: ignore[method-assign]
        pub2 = _publish_via_sse(env["client"], env["headers"], message="Publish while v2 renewed")
        driver.validate_remote_config = orig_validate  # type: ignore[method-assign]

        assert pub2["passed"] is True and pub2["applied"] is True
        leaf_v2 = renewed_v2["res"]["leaf_sha256"]
        gen_v2 = renewed_v2["res"]["generation"]
        assert leaf_v2 != leaf_v1
        # CRITICAL: Gateway MUST remain on cert v2 (NEVER overwritten by stale cert v1!)
        assert uds_gw.active_leaf_sha256 == leaf_v2
        assert uds_gw.active_source_gen == gen_v2
        assert acme_mgr.load_env_state("production")["gateway_installed_sha256"] == leaf_v2

        # 3. Verify `deliver_production_cert_to_gateway` acquires `store.publish_lock` (strict mutual exclusion)
        delivery_done = threading.Event()
        delivery_out: dict[str, Any] = {}

        def _blocked_deliver() -> None:
            delivery_out["res"] = acme_mgr.deliver_production_cert_to_gateway("race.example.com")
            delivery_done.set()

        with store.publish_lock:
            td = threading.Thread(target=_blocked_deliver)
            td.start()
            # While publish_lock is held, delivery MUST wait and MUST NOT complete!
            assert delivery_done.wait(timeout=0.15) is False
        assert delivery_done.wait(timeout=5.0) is True
        td.join(timeout=5.0)
        assert delivery_out["res"]["ok"] is True
    finally:
        uds_gw.close()


# ---------------- Round 2 Review (R2-Review) 8 P1 Regression Tests (Python Side: P1-01 .. P1-05) ----------------


def test_r2_p1_01_presend_guard_on_every_write_post_badnonce_and_env_backoff(tmp_path: Path):
    """R2 P1-01: Re-verify pre-write guard AND env-level backoff/circuit right before EVERY actual write POST
    (newOrder, challenge trigger, finalize — INCLUDING `badNonce` attempt-1 retries)."""
    cur_now = [datetime.now(timezone.utc).replace(microsecond=0)]
    clock = lambda: cur_now[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        store: PolicyStore = env["store"]
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        _configure_mode_b_draft(env, fqdn="p101a.example.com")

        def _reset_emergency_flag() -> None:
            rec = store.remote_access.load_active_record()
            rec["emergency_disabled"] = False
            store.remote_access.active_path.write_text(json.dumps(rec, indent=2), encoding="utf-8")

        # Subcase A: Emergency disable triggered the instant `newAccount` responds -> ZERO `newOrder` POSTs!
        acme_srv.on_new_account = lambda _env, _kid: store.remote_access.emergency_disable()
        with pytest.raises(ACMEError) as exc_a:
            acme_mgr.issue_certificate(environment="production", fqdn="p101a.example.com", tos_accepted=True)
        assert exc_a.value.code == "RA_EMERGENCY_DISABLED_LOCKED"
        assert acme_srv.account_create_count_by_env["production"] == 1
        assert acme_srv.new_order_post_count == 0
        acme_srv.on_new_account = None
        _reset_emergency_flag()

        # Subcase B: Another domain writes `429` backoff right as `newAccount` finishes (after `.env.lock` releases) ->
        # ZERO `newOrder` POSTs, existing backoff window & failure count preserved untouched!
        backoff_until = (cur_now[0] + timedelta(seconds=1800)).isoformat()
        orig_ensure_acct = acme_mgr._ensure_account

        def _ensure_then_inject_env_backoff(*args: Any, **kwargs: Any):
            out = orig_ensure_acct(*args, **kwargs)
            if args and args[0] == "staging":
                def _mut(st: dict[str, Any]) -> None:
                    st["next_allowed_at"] = backoff_until
                    st["status"] = "backoff"
                    st["consecutive_failures"] = 3
                    st["last_error_code"] = "RA_ACME_RATE_LIMITED"

                acme_mgr._mutate_env_state("staging", _mut, now=cur_now[0])
            return out

        acme_mgr._ensure_account = _ensure_then_inject_env_backoff  # type: ignore[method-assign]
        try:
            with pytest.raises(ACMEError) as exc_b:
                acme_mgr.issue_certificate(environment="staging", fqdn="p101b.example.com", tos_accepted=True)
        finally:
            acme_mgr._ensure_account = orig_ensure_acct  # type: ignore[method-assign]
        assert exc_b.value.code == "RA_ACME_BACKOFF_ACTIVE"
        assert acme_srv.new_order_post_count == 0
        stg_st = acme_mgr.load_env_state("staging")
        assert stg_st["next_allowed_at"] == backoff_until
        assert stg_st["consecutive_failures"] == 3

        # Subcase C: `badNonce` retry on `newOrder` blocked by concurrent 429 backoff -> attempt-1 NEVER sent!
        acme_srv.bad_nonce_injections_remaining = 1
        acme_srv.bad_nonce_target_paths = {"/acme/new-order"}
        prod_backoff = (cur_now[0] + timedelta(seconds=1800)).isoformat()

        def _inject_prod_backoff_on_badnonce(_path: str) -> None:
            def _mut(st: dict[str, Any]) -> None:
                st["next_allowed_at"] = prod_backoff
                st["status"] = "backoff"
                st["consecutive_failures"] = 2

            acme_mgr._mutate_env_state("production", _mut, now=cur_now[0])

        acme_srv.on_bad_nonce_injected = _inject_prod_backoff_on_badnonce
        with pytest.raises(ACMEError) as exc_c:
            acme_mgr.issue_certificate(environment="production", fqdn="p101c.example.com", tos_accepted=True)
        assert exc_c.value.code == "RA_ACME_BACKOFF_ACTIVE"
        assert acme_srv.new_order_post_count == 1  # attempt-0 hit badNonce, attempt-1 BLOCKED before HTTP send!
        assert acme_srv.order_count_by_env["production"] == 0
        assert acme_mgr.load_env_state("production")["consecutive_failures"] == 2
        acme_srv.on_bad_nonce_injected = None

        # Clear prod backoff for Subcases D & E
        def _clear_backoff(st: dict[str, Any]) -> None:
            st["next_allowed_at"] = None
            st["status"] = "idle"
            st["consecutive_failures"] = 0

        acme_mgr._mutate_env_state("production", _clear_backoff, now=cur_now[0])

        # Subcase D: `badNonce` retry on challenge POST blocked by emergency disable -> attempt-1 NEVER sent + TXT cleaned!
        acme_srv.bad_nonce_injections_remaining = 1
        acme_srv.bad_nonce_target_paths = {"/acme/chall/"}
        acme_srv.on_bad_nonce_injected = lambda _path: store.remote_access.emergency_disable()
        with pytest.raises(ACMEError) as exc_d:
            acme_mgr.issue_certificate(environment="production", fqdn="p101d.example.com", tos_accepted=True)
        assert exc_d.value.code == "RA_EMERGENCY_DISABLED_LOCKED"
        assert acme_srv.challenge_post_count == 1  # attempt-0 only; attempt-1 NEVER sent!
        assert cf.live_txt_values("_acme-challenge.p101d.example.com") == []  # `finally` still cleaned TXT!
        assert acme_mgr.has_pending_txt_cleanups() is False
        acme_srv.on_bad_nonce_injected = None
        _reset_emergency_flag()

        # Subcase E: `badNonce` retry on `finalize` POST blocked by emergency disable -> attempt-1 NEVER sent!
        acme_srv.bad_nonce_injections_remaining = 1
        acme_srv.bad_nonce_target_paths = {"/acme/finalize/"}
        acme_srv.on_bad_nonce_injected = lambda _path: store.remote_access.emergency_disable()
        with pytest.raises(ACMEError) as exc_e:
            acme_mgr.issue_certificate(environment="production", fqdn="p101e.example.com", tos_accepted=True)
        assert exc_e.value.code == "RA_EMERGENCY_DISABLED_LOCKED"
        assert acme_srv.finalize_post_count == 1  # attempt-0 only; attempt-1 NEVER sent!
        assert acme_srv.finalize_count == 0
    finally:
        uds_gw.close()


def test_r2_p1_02_concurrent_domain_success_preserves_circuit_open(tmp_path: Path):
    """R2 P1-02: Concurrent issuance where Domain B trips CAA `circuit_open=True` before Domain A commits success
    MUST preserve `circuit_open=True` / `circuit_reason` in shared `state.json` (only explicit reset or DNS cred change clears)."""
    cur_now = [datetime.now(timezone.utc).replace(microsecond=0)]
    clock = lambda: cur_now[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        _configure_mode_b_draft(env, fqdn="a-circ.example.com")

        acme_srv.caa_error_fqdns = {"b-circ.example.com"}
        a_ready_for_download = threading.Event()
        b_tripped_circuit = threading.Event()

        def _pause_a_until_b_trips(_env: str, _path: str) -> None:
            a_ready_for_download.set()
            assert b_tripped_circuit.wait(timeout=5.0), "Domain B did not trip circuit in time"

        acme_srv.on_before_cert_download = _pause_a_until_b_trips

        res_a: dict[str, Any] = {}
        err_b: dict[str, Any] = {}

        def _run_a() -> None:
            res_a["out"] = acme_mgr.issue_certificate(
                environment="production",
                fqdn="a-circ.example.com",
                tos_accepted=True,
                deliver_if_active=False,
            )

        def _run_b() -> None:
            assert a_ready_for_download.wait(timeout=5.0), "Domain A did not reach cert download"
            try:
                acme_mgr.issue_certificate(
                    environment="production",
                    fqdn="b-circ.example.com",
                    tos_accepted=True,
                    deliver_if_active=False,
                )
            except ACMEError as exc:
                err_b["exc"] = exc
            finally:
                b_tripped_circuit.set()

        ta = threading.Thread(target=_run_a)
        tb = threading.Thread(target=_run_b)
        ta.start()
        tb.start()
        ta.join(timeout=10.0)
        tb.join(timeout=10.0)

        assert res_a.get("out", {}).get("ok") is True
        assert isinstance(err_b.get("exc"), ACMEError)
        assert err_b["exc"].code == "RA_ACME_CAA_REJECTED"

        # CRITICAL: Domain A's later success MUST NOT have cleared Domain B's `circuit_open=True`!
        st = acme_mgr.load_env_state("production")
        assert st["circuit_open"] is True
        assert st["circuit_reason"] == "RA_ACME_CAA_REJECTED"
        assert st["status"] == "circuit_open"

        # Subsequent issuance for Domain C MUST be blocked by `RA_ACME_CIRCUIT_OPEN` with 0 new orders!
        acme_srv.on_before_cert_download = None
        orders_before = acme_srv.order_count_by_env["production"]
        with pytest.raises(ACMEError) as exc_c:
            acme_mgr.issue_certificate(environment="production", fqdn="c-circ.example.com", tos_accepted=True)
        assert exc_c.value.code == "RA_ACME_CIRCUIT_OPEN"
        assert acme_srv.order_count_by_env["production"] == orders_before

        # Explicit `reset_circuit=True` clears circuit breaker and allows Domain C to issue cleanly!
        res_c = acme_mgr.issue_certificate(
            environment="production",
            fqdn="c-circ.example.com",
            tos_accepted=True,
            reset_circuit=True,
            deliver_if_active=False,
        )
        assert res_c["ok"] is True
        assert acme_mgr.load_env_state("production")["circuit_open"] is False
    finally:
        uds_gw.close()


def test_r2_p1_03_recovered_order_upstream_404_410_retires_stale_dir_and_reorders(tmp_path: Path):
    """R2 P1-03: Preserving upstream HTTP status code on ACMEError allows recovered-order lookup encountering
    HTTP 404 or HTTP 410 to immediately retire & delete stale `orders/<id>/` (incl. `pending_key.pem`)
    and transparently create a fresh order instead of getting permanently stuck."""
    cur_now = [datetime.now(timezone.utc).replace(microsecond=0)]
    clock = lambda: cur_now[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        _configure_mode_b_draft(env, fqdn="retire.example.com")

        orders_root = acme_mgr.env_dir("production") / "orders"

        for idx, (upstream_code, ptype, detail) in enumerate(
            [
                (404, "urn:ietf:params:acme:error:malformed", "No such order"),
                (410, "urn:ietf:params:acme:error:malformed", "Order permanently expired"),
            ],
            start=1,
        ):
            # 1. Crash right after finalize so `orders/<stale>/{order.json, pending_key.pem}` persists on disk!
            acme_srv.finalize_processing_polls = 1

            def _crash_after_finalize(_env: str, _fqdn: str) -> None:
                raise RuntimeError(f"simulated crash before poll #{idx}")

            acme_srv.on_after_finalize = _crash_after_finalize
            with pytest.raises(ACMEError):
                acme_mgr.issue_certificate(
                    environment="production",
                    fqdn="retire.example.com",
                    tos_accepted=True,
                    force_renew=(idx > 1),
                    deliver_if_active=False,
                )
            acme_srv.on_after_finalize = None
            acme_srv.finalize_processing_polls = 0

            # Clear backoff so immediate retry hits recovery path
            def _clear_backoff(st: dict[str, Any]) -> None:
                st["next_allowed_at"] = None
                st["status"] = "idle"
                st["consecutive_failures"] = 0

            acme_mgr._mutate_env_state("production", _clear_backoff, now=cur_now[0])

            # Locate persisted stale order dir & bind upstream 404/410 for that remote order ID
            stale_dirs = [d for d in orders_root.iterdir() if d.is_dir() and (d / "pending_key.pem").is_file()]
            assert len(stale_dirs) == 1
            stale_dir = stale_dirs[0]
            stale_doc = json.loads((stale_dir / "order.json").read_text(encoding="utf-8"))
            remote_oid = str(stale_doc["order_url"]).rsplit("/", 1)[-1]
            acme_srv.custom_order_error_by_id[remote_oid] = (upstream_code, ptype, detail)

            orders_before = acme_srv.order_count_by_env["production"]
            cur_now[0] = cur_now[0] + timedelta(seconds=2)

            # 2. Retry MUST detect upstream 404/410, retire & delete stale dir + pending_key.pem, and succeed with fresh order!
            res = acme_mgr.issue_certificate(
                environment="production",
                fqdn="retire.example.com",
                tos_accepted=True,
                force_renew=(idx > 1),
                deliver_if_active=False,
            )
            assert res["ok"] is True
            assert res["recovered_order"] is False
            assert acme_srv.order_count_by_env["production"] == orders_before + 1
            assert not stale_dir.exists(), f"Stale order dir {stale_dir} MUST be retired/deleted on HTTP {upstream_code}"
            assert not list(orders_root.glob("*/pending_key.pem"))
    finally:
        uds_gw.close()


def test_r2_p1_04_reconcile_and_reapply_reject_gateway_drift_or_unready_status(tmp_path: Path):
    """R2 P1-04 (Python side): Panel reconciliation (`renew_background_tick` / `renew_now`) and Mode B `reapply`
    MUST require BOTH `ready == True` AND clean `cert_status.status` (not `drift`/`invalid`) + matching `leaf_sha256`;
    unready/drifted gateway MUST NEVER clear `pending_delivery` and MUST trigger `install-managed` healing."""
    cur_now = [datetime.now(timezone.utc).replace(microsecond=0)]
    clock = lambda: cur_now[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        store: PolicyStore = env["store"]
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        driver: NativeAgentDriver = env["app"].state.gateway_driver
        _configure_mode_b_draft(env, fqdn="drift.example.com")

        # 1. Issue cert v1 & publish active Mode B
        r1 = acme_mgr.issue_certificate(environment="production", fqdn="drift.example.com", tos_accepted=True)
        leaf_v1 = r1["leaf_sha256"]
        pub = _publish_via_sse(env["client"], env["headers"], message="Publish drift v1")
        assert pub["passed"] is True and pub["applied"] is True
        assert uds_gw.active_leaf_sha256 == leaf_v1

        # 2. Issue cert v2 locally without delivering (`pending_delivery_generation == gen_v2`)
        cur_now[0] = cur_now[0] + timedelta(seconds=5)
        r2 = acme_mgr.issue_certificate(
            environment="production",
            fqdn="drift.example.com",
            tos_accepted=True,
            force_renew=True,
            deliver_if_active=False,
        )
        gen_v2 = r2["generation"]
        leaf_v2 = r2["leaf_sha256"]
        assert leaf_v2 != leaf_v1

        # 3. Case A: Gateway reports matching `leaf_sha256 == leaf_v2` (stale cache!) BUT `ready=False` & `status="drift"`,
        #    and `install-managed` fails -> `renew_now()` MUST NOT clear `pending_delivery`!
        uds_gw.active_leaf_sha256 = leaf_v2
        uds_gw.status_ready_override = False
        uds_gw.cert_status_state_override = "drift"
        uds_gw.fail_install_managed = True
        installs_before = uds_gw.install_calls
        rn_fail = acme_mgr.renew_now()
        assert rn_fail["ok"] is False
        assert uds_gw.install_calls == installs_before + 1  # Attempted healing delivery instead of skipping!
        st_still_pending = acme_mgr.load_env_state("production")
        assert st_still_pending["pending_delivery_generation"] == gen_v2

        # 4. Case B: `sync_live_gateway` (`reapply`) disconnect reconcile sees matching `active_sha256` & `leaf_sha256 == leaf_v2`
        #    BUT `ready=False` & `cert_status.status="drift"` -> MUST return `ok=False` and NOT clear `pending_delivery`!
        orig_apply = driver.apply_config_detailed
        driver.apply_config_detailed = lambda *a, **kw: {"ok": False, "applied": False, "transport_uncertain": True}  # type: ignore[method-assign]
        manifest = store.load_live_manifest()
        assert manifest is not None
        with store.publish_lock:
            reapply_drift = sync_live_gateway(store, manifest, driver, None, preflight=True)
        driver.apply_config_detailed = orig_apply  # type: ignore[method-assign]
        assert reapply_drift["ok"] is False
        assert acme_mgr.load_env_state("production")["pending_delivery_generation"] == gen_v2

        # 5. Case C: Gateway heals on next `install-managed` (clears drift & restores `ready=True`) ->
        #    `renew_background_tick()` heals gateway & clears `pending_delivery` with ZERO new ACME orders!
        uds_gw.fail_install_managed = False
        orders_before = acme_srv.order_count_by_env["production"]
        # Advance past delivery backoff
        cur_now[0] = cur_now[0] + timedelta(minutes=10)
        tick_heal = acme_mgr.renew_background_tick()
        assert tick_heal is not None and tick_heal["ok"] is True and tick_heal["action"] == "delivery_retried"
        assert acme_srv.order_count_by_env["production"] == orders_before
        assert uds_gw.status_ready_override is None
        assert uds_gw.cert_status_state_override is None
        assert acme_mgr.load_env_state("production")["pending_delivery_generation"] == ""
    finally:
        uds_gw.close()


def test_r2_p1_05_same_second_lower_hex_suffix_gen_not_overwritten_by_stale_delivery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """R2 P1-05: Two generations issued in the EXACT same second where newer gen has a lexicographically SMALLER
    random hex suffix (`...-00001111` < `...-ffff9999`): `deliver_production_cert_to_gateway` MUST follow
    `current.json[fqdn]` inside `publish_lock` (NEVER string lexicographical comparison) and NEVER downgrade!"""
    fixed_now = datetime(2026, 12, 14, 10, 20, 30, tzinfo=timezone.utc)
    clock = lambda: fixed_now

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        _configure_mode_b_draft(env, fqdn="samesec.example.com")

        # 1. Issue initial cert & publish active Mode B
        r0 = acme_mgr.issue_certificate(environment="production", fqdn="samesec.example.com", tos_accepted=True)
        leaf_0 = r0["leaf_sha256"]
        pub = _publish_via_sse(env["client"], env["headers"], message="Publish samesec v0")
        assert pub["passed"] is True and pub["applied"] is True
        assert uds_gw.active_leaf_sha256 == leaf_0

        # 2. Force SAME-SECOND generation IDs where gen2 < gen1 lexicographically!
        import app.acme_manager as acme_mod

        orig_token_hex = acme_mod.secrets.token_hex
        forced_hex_queue = iter(["ffff9999", "00001111"])

        def _controlled_token_hex(nbytes: int = 32) -> str:
            if nbytes == 4:
                # Only consume forced hex for cert gen (after order_id uses nbytes=4 too, check stack!)
                import inspect

                caller_lines = inspect.currentframe().f_back.f_code.co_name if inspect.currentframe() else ""
                if caller_lines == "_issue_certificate_locked":
                    # Peek line context to only override `gen_id = f"{env_prefix}-..."`
                    src_line = inspect.getframeinfo(inspect.currentframe().f_back).code_context or [""]
                    if "env_prefix" in src_line[0]:
                        return next(forced_hex_queue)
            return orig_token_hex(nbytes)

        monkeypatch.setattr(acme_mod.secrets, "token_hex", _controlled_token_hex)

        r1 = acme_mgr.issue_certificate(
            environment="production",
            fqdn="samesec.example.com",
            tos_accepted=True,
            force_renew=True,
            deliver_if_active=False,
        )
        r2 = acme_mgr.issue_certificate(
            environment="production",
            fqdn="samesec.example.com",
            tos_accepted=True,
            force_renew=True,
            deliver_if_active=True,
        )
        gen1, leaf1 = r1["generation"], r1["leaf_sha256"]
        gen2, leaf2 = r2["generation"], r2["leaf_sha256"]
        assert gen1.endswith("-ffff9999")
        assert gen2.endswith("-00001111")
        assert gen2 < gen1, f"Test precondition failed: expected {gen2} < {gen1} lexicographically"
        assert leaf2 != leaf1
        assert uds_gw.active_leaf_sha256 == leaf2
        assert uds_gw.active_source_gen == gen2

        # 3. Delayed stale delivery caller arrives holding older `gen1` (which is lexicographically > `gen2`!):
        #    MUST consult `current.json[fqdn]` -> see `gen2` is authoritative & already installed -> NEVER downgrade!
        stale_del = acme_mgr.deliver_production_cert_to_gateway("samesec.example.com", generation=gen1)
        assert stale_del["ok"] is True
        assert uds_gw.active_leaf_sha256 == leaf2
        assert uds_gw.active_source_gen == gen2

        # 4. Even if gateway had drifted back to `leaf_0`, delayed caller passing `gen1` MUST upgrade delivery to
        #    authoritative `current.json[fqdn]` (`gen2` / `leaf2`), NEVER installing stale `gen1`!
        uds_gw.active_leaf_sha256 = leaf_0
        uds_gw.active_source_gen = r0["generation"]
        upgrade_del = acme_mgr.deliver_production_cert_to_gateway("samesec.example.com", generation=gen1)
        assert upgrade_del["ok"] is True
        assert uds_gw.active_leaf_sha256 == leaf2
        assert uds_gw.active_source_gen == gen2
    finally:
        uds_gw.close()


# ---------------- Practical Core Edge-Case Fixes (Round 3 Closeout: Fixes 1..4 Python Side) ----------------


def test_r3_fix1_emergency_disable_during_env_lock_wait_aborts_before_new_order(tmp_path: Path):
    """Fix 1: Emergency disable triggered WHILE `_new_order_post_guard` waits for / holds `.env.lock`
    MUST be caught by the post-lock `_reverify_pre_write_guard` BEFORE sending any `newOrder` HTTP POST."""
    cur_now = [datetime.now(timezone.utc).replace(microsecond=0)]
    clock = lambda: cur_now[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        store: PolicyStore = env["store"]
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        _configure_mode_b_draft(env, fqdn="lockrace.example.com")

        orig_gate = acme_mgr._enforce_env_order_gate
        gate_calls = [0]

        def _gate_with_lock_wait_emergency(*args: Any, **kwargs: Any):
            gate_calls[0] += 1
            out = orig_gate(*args, **kwargs)
            # Call #1 is initial gate; Call #2 is inside `_new_order_post_guard` right before `newOrder` POST!
            # Trigger emergency_disable RIGHT as `.env.lock` is released (simulating trigger during lock wait).
            if gate_calls[0] == 2:
                store.remote_access.emergency_disable()
            return out

        acme_mgr._enforce_env_order_gate = _gate_with_lock_wait_emergency  # type: ignore[method-assign]
        try:
            with pytest.raises(ACMEError) as exc_info:
                acme_mgr.issue_certificate(environment="production", fqdn="lockrace.example.com", tos_accepted=True)
        finally:
            acme_mgr._enforce_env_order_gate = orig_gate  # type: ignore[method-assign]

        assert exc_info.value.code == "RA_EMERGENCY_DISABLED_LOCKED"
        assert gate_calls[0] == 2
        assert acme_srv.new_order_post_count == 0
        assert acme_srv.order_count_by_env["production"] == 0
    finally:
        uds_gw.close()


def test_r3_fix2_recovered_order_http200_invalid_caa_and_ratelimited_preserve_circuit_and_retry_after(tmp_path: Path):
    """Fix 2: Recovered order returning HTTP 200 `status='invalid'` with `caa` or `rateLimited` error
    MUST retire stale order dir, classify error + honor `Retry-After`, write `circuit_open` / `next_allowed_at`,
    and abort WITHOUT immediately placing a fresh order."""
    cur_now = [datetime.now(timezone.utc).replace(microsecond=0)]
    clock = lambda: cur_now[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        _configure_mode_b_draft(env, fqdn="invrec.example.com")
        orders_root = acme_mgr.env_dir("production") / "orders"

        def _clear_env_state() -> None:
            def _mut(st: dict[str, Any]) -> None:
                st["next_allowed_at"] = None
                st["circuit_open"] = False
                st["circuit_reason"] = ""
                st["status"] = "idle"
                st["consecutive_failures"] = 0

            acme_mgr._mutate_env_state("production", _mut, now=cur_now[0])

        def _create_persisted_finalized_order(label: str) -> tuple[Path, str]:
            acme_srv.finalize_processing_polls = 1
            acme_srv.on_after_finalize = lambda _e, _f: (_ for _ in ()).throw(RuntimeError(f"crash-{label}"))
            with pytest.raises(ACMEError):
                acme_mgr.issue_certificate(
                    environment="production",
                    fqdn="invrec.example.com",
                    tos_accepted=True,
                    deliver_if_active=False,
                )
            acme_srv.on_after_finalize = None
            acme_srv.finalize_processing_polls = 0
            _clear_env_state()
            stale_dirs = [d for d in orders_root.iterdir() if d.is_dir() and (d / "pending_key.pem").is_file()]
            assert len(stale_dirs) == 1
            doc = json.loads((stale_dirs[0] / "order.json").read_text(encoding="utf-8"))
            return stale_dirs[0], str(doc["order_url"]).rsplit("/", 1)[-1]

        # Subcase A: HTTP 200 `status='invalid'` carrying CAA problem -> circuit_open=True, 0 fresh orders!
        stale_dir_a, oid_a = _create_persisted_finalized_order("caa")
        acme_srv.custom_order_response_by_id[oid_a] = (
            {
                "status": "invalid",
                "error": {
                    "type": "urn:ietf:params:acme:error:caa",
                    "detail": "CAA record forbids issuance for invrec.example.com",
                },
            },
            {},
        )
        orders_before_a = acme_srv.order_count_by_env["production"]
        with pytest.raises(ACMEError) as exc_a:
            acme_mgr.issue_certificate(environment="production", fqdn="invrec.example.com", tos_accepted=True)
        assert exc_a.value.code == "RA_ACME_CAA_REJECTED"
        assert acme_srv.order_count_by_env["production"] == orders_before_a  # ZERO fresh orders placed!
        assert not stale_dir_a.exists()
        st_a = acme_mgr.load_env_state("production")
        assert st_a["circuit_open"] is True
        assert st_a["circuit_reason"] == "RA_ACME_CAA_REJECTED"

        # Subcase B: HTTP 200 `status='invalid'` carrying rateLimited + Retry-After: 3600 -> backoff >= 3600s, 0 fresh orders!
        _clear_env_state()
        cur_now[0] = cur_now[0] + timedelta(seconds=5)
        stale_dir_b, oid_b = _create_persisted_finalized_order("ratelimited")
        acme_srv.custom_order_response_by_id[oid_b] = (
            {
                "status": "invalid",
                "error": {
                    "type": "urn:ietf:params:acme:error:rateLimited",
                    "detail": "Too many certificates already issued",
                },
            },
            {"Retry-After": "3600"},
        )
        orders_before_b = acme_srv.order_count_by_env["production"]
        with pytest.raises(ACMEError) as exc_b:
            acme_mgr.issue_certificate(environment="production", fqdn="invrec.example.com", tos_accepted=True)
        assert exc_b.value.code == "RA_ACME_RATE_LIMITED"
        assert exc_b.value.retry_after == 3600
        assert acme_srv.order_count_by_env["production"] == orders_before_b  # ZERO fresh orders placed!
        assert not stale_dir_b.exists()
        st_b = acme_mgr.load_env_state("production")
        next_dt = parse_utc_iso(st_b.get("next_allowed_at"))
        assert next_dt is not None
        assert (next_dt - cur_now[0]).total_seconds() >= 3600
    finally:
        uds_gw.close()


def test_r3_fix3_delivery_post_checks_gateway_ready_and_leaf_before_clearing_pending(tmp_path: Path):
    """Fix 3 (Python side): Even when `install-managed` returns 200 ok, `deliver_production_cert_to_gateway`
    MUST re-query gateway status to verify `ready == True` AND `leaf_sha256 == target_leaf` before clearing `pending_delivery`."""
    cur_now = [datetime.now(timezone.utc).replace(microsecond=0)]
    clock = lambda: cur_now[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        _configure_mode_b_draft(env, fqdn="postcheck.example.com")

        r1 = acme_mgr.issue_certificate(environment="production", fqdn="postcheck.example.com", tos_accepted=True)
        leaf_v1 = r1["leaf_sha256"]
        pub = _publish_via_sse(env["client"], env["headers"], message="Publish postcheck v1")
        assert pub["passed"] is True and pub["applied"] is True

        cur_now[0] = cur_now[0] + timedelta(seconds=5)
        r2 = acme_mgr.issue_certificate(
            environment="production",
            fqdn="postcheck.example.com",
            tos_accepted=True,
            force_renew=True,
            deliver_if_active=False,
        )
        gen_v2, leaf_v2 = r2["generation"], r2["leaf_sha256"]

        # Case A: `install-managed` returns 200 ok, BUT follow-up `/v1/remote-access/status` still says `ready=False`!
        uds_gw.auto_clear_drift_on_install = False
        uds_gw.status_ready_override = False
        uds_gw.cert_status_state_override = "drift"
        out_unready = acme_mgr.deliver_production_cert_to_gateway("postcheck.example.com", generation=gen_v2)
        assert out_unready["ok"] is False
        assert out_unready["error_code"] == "RA_ACME_DELIVERY_FAILED"
        assert out_unready["gateway_error_code"] == "RA_ACME_DELIVERY_DRIFT"
        assert acme_mgr.load_env_state("production")["pending_delivery_generation"] == gen_v2

        # Case B: Status returns `ready=True` & `status="ok"`, BUT live leaf STILL mismatched (`leaf_v1 != leaf_v2`)!
        uds_gw.status_ready_override = True
        uds_gw.cert_status_state_override = "ok"
        orig_install = env["app"].state.gateway_driver.install_managed_cert

        def _fake_unchanged_leaving_old_leaf(payload: dict[str, Any]) -> dict[str, Any]:
            uds_gw.active_leaf_sha256 = leaf_v1  # listener/status still on old leaf!
            return {"ok": True, "mode": "unchanged", "changed": False, "restarted": False, "leaf_sha256": leaf_v2}

        env["app"].state.gateway_driver.install_managed_cert = _fake_unchanged_leaving_old_leaf  # type: ignore[method-assign]
        try:
            out_mismatch = acme_mgr.deliver_production_cert_to_gateway("postcheck.example.com", generation=gen_v2)
        finally:
            env["app"].state.gateway_driver.install_managed_cert = orig_install  # type: ignore[method-assign]
        assert out_mismatch["ok"] is False
        assert out_mismatch["error_code"] == "RA_ACME_DELIVERY_FAILED"
        assert out_mismatch["gateway_error_code"] == "RA_ACME_DELIVERY_DRIFT"
        assert acme_mgr.load_env_state("production")["pending_delivery_generation"] == gen_v2

        # Case C: Real gateway heals & reports `ready=True` + `leaf_v2` -> delivery succeeds & clears `pending_delivery`!
        uds_gw.auto_clear_drift_on_install = True
        uds_gw.status_ready_override = None
        uds_gw.cert_status_state_override = None
        out_ok = acme_mgr.deliver_production_cert_to_gateway("postcheck.example.com", generation=gen_v2)
        assert out_ok["ok"] is True and out_ok["delivered"] is True
        assert acme_mgr.load_env_state("production")["pending_delivery_generation"] == ""
    finally:
        uds_gw.close()


def test_r3_fix4_corrupted_or_missing_current_json_rejects_delivery_without_stale_fallback(tmp_path: Path):
    """Fix 4: When `production/current.json` is corrupted, missing, or lacks `by_fqdn[fqdn]`,
    `deliver_production_cert_to_gateway` MUST reject delivery with `RA_ACME_INDEX_CORRUPTED`/`RA_ACME_CERT_MISSING`
    and NEVER fall back to caller's stale `generation` parameter."""
    cur_now = [datetime.now(timezone.utc).replace(microsecond=0)]
    clock = lambda: cur_now[0]

    cf = _MockCloudflareDNS(
        expected_token=SYNTH_DNS_SECRET,
        zones=[{"id": "z1", "name": "example.com", "status": "active"}],
    )
    acme_srv = _MockACMEServer(dns_txt_lookup=cf.live_txt_values, clock=clock)
    uds_gw = _RealUDSGatewayServer(CTL_SECRET, clock=clock)
    try:
        env = _build_phase2b_env(tmp_path, uds_gateway=uds_gw, acme_server=acme_srv, dns_backend=cf, clock=clock)
        acme_mgr: ACMEManager = env["app"].state.acme_manager
        _configure_mode_b_draft(env, fqdn="idxguard.example.com")

        r1 = acme_mgr.issue_certificate(environment="production", fqdn="idxguard.example.com", tos_accepted=True)
        gen1, leaf1 = r1["generation"], r1["leaf_sha256"]
        pub = _publish_via_sse(env["client"], env["headers"], message="Publish idxguard v1")
        assert pub["passed"] is True and pub["applied"] is True

        cur_now[0] = cur_now[0] + timedelta(seconds=5)
        r2 = acme_mgr.issue_certificate(
            environment="production",
            fqdn="idxguard.example.com",
            tos_accepted=True,
            force_renew=True,
            deliver_if_active=True,
        )
        gen2, leaf2 = r2["generation"], r2["leaf_sha256"]
        assert leaf2 != leaf1 and uds_gw.active_leaf_sha256 == leaf2

        current_path = acme_mgr.env_dir("production") / "current.json"
        installs_before = uds_gw.install_calls

        # Subcase A: Corrupted JSON in `current.json` -> RA_ACME_INDEX_CORRUPTED, 0 gateway install calls!
        current_path.write_text("{corrupted-index-json", encoding="utf-8")
        with pytest.raises(ACMEError) as exc_corrupt:
            acme_mgr.deliver_production_cert_to_gateway("idxguard.example.com", generation=gen1)
        assert exc_corrupt.value.code == "RA_ACME_INDEX_CORRUPTED"
        assert uds_gw.install_calls == installs_before
        assert uds_gw.active_leaf_sha256 == leaf2

        # Subcase B: Missing `current.json` -> RA_ACME_INDEX_CORRUPTED, 0 gateway install calls!
        current_path.unlink()
        with pytest.raises(ACMEError) as exc_missing:
            acme_mgr.deliver_production_cert_to_gateway("idxguard.example.com", generation=gen1)
        assert exc_missing.value.code == "RA_ACME_INDEX_CORRUPTED"
        assert uds_gw.install_calls == installs_before
        assert uds_gw.active_leaf_sha256 == leaf2

        # Subcase C: Valid JSON `current.json` lacking target FQDN in `by_fqdn` -> RA_ACME_CERT_MISSING, 0 calls!
        current_path.write_text(json.dumps({"schema_version": 2, "by_fqdn": {}}), encoding="utf-8")
        with pytest.raises(ACMEError) as exc_no_fqdn:
            acme_mgr.deliver_production_cert_to_gateway("idxguard.example.com", generation=gen1)
        assert exc_no_fqdn.value.code == "RA_ACME_CERT_MISSING"
        assert uds_gw.install_calls == installs_before
        assert uds_gw.active_leaf_sha256 == leaf2
        assert uds_gw.active_source_gen == gen2
    finally:
        uds_gw.close()
