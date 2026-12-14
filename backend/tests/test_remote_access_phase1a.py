"""Phase 1A Remote Access security foundation test suite.

Covers:
1. Strict Pydantic config & input validation (FQDN IDNA, bind_address, ports, lan_cidrs, scope, extra=forbid)
2. Private 0700/0600 storage layout, If-Match/expected_revision optimistic locking, draft/active isolation, pruning
3. Mandatory ADMIN_TOKEN + same-host native_agent UDS precondition, Fail-Closed lock, emergency disable, CSRF/same-origin
4. Shared reserved ra- tag and port conflict validation across overlay and remote_access
5. Split-privilege /sub delivery, device-bound opaque tokens, /api/nodes/subscription-links hardening
6. Gateway-first publish transaction, failure safety, digest mismatch, crash intent reconciliation,
   irreversible revocation across rollback/reapply, and active-only auto-publish
7. Full-chain synthetic secret leak audit (SYNTH_RA_CRED_9f8e7d6c, SYNTH_RA_TOKEN_1a2b3c4d) across all media
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import stat
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.config import BACKEND_ROOT, Settings
from app.gateway_driver import NativeAgentDriver
from app.main import create_app
from app.remote_access import (
    RemoteAccessConfigV1,
    RemoteAccessEndpoint,
    RemoteAccessGrant,
    SecretRedactingLogFilter,
    reconcile_pending_intent,
    run_local_emergency_disable_cli,
)
from app.routers.subscriptions import _make_auto_publish_callback
from app.validator import _validate_clash, run_validation_pipeline
from conftest import (
    SYNTHETIC_CLIENT_OVERLAY,
    SYNTHETIC_HOME_WG,
    SYNTHETIC_NODES,
    SYNTHETIC_POLICY_YAML,
    SYNTHETIC_SINGBOX_OVERLAY,
)

SYNTH_CRED = "SYNTH_RA_CRED_9f8e7d6c"
SYNTH_TOKEN = "SYNTH_RA_TOKEN_1a2b3c4d"
ADMIN_SECRET = "synth-admin-token-phase1a-xyz"
CTL_SECRET = "synth-gateway-ctl-token-phase1a-xyz"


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


class _FakeUDSGateway:
    """In-memory mock of gateway-ctl over UDS implementing Phase 1A managed contract."""

    def __init__(self) -> None:
        self.supported = True
        self.reachable = True
        self.ready = True
        self.singbox_running = True
        self.apply_in_progress = False
        self.active_sha256 = ""
        self.generation = ""
        self.applied_at = ""
        self.revoked_users: set[str] = set()
        self.apply_mode = "ok"  # ok | fail_422 | fail_500 | mismatch_sha | transport_drop_after_apply | transport_drop_before_apply
        self.validate_mode = "ok"  # ok | fail_with_secret
        self.applied_configs: list[dict[str, Any]] = []
        self.all_apply_requests: list[dict[str, Any]] = []
        self.last_validate_kwargs: dict[str, Any] = {}
        self.status_calls = 0
        self.validate_calls = 0
        self.apply_calls = 0
        self.on_apply_hook: Any = None
        self.on_status_hook: Any = None

    def get_remote_access_status(self) -> dict[str, Any]:
        self.status_calls += 1
        if callable(self.on_status_hook):
            self.on_status_hook(call_num=self.status_calls)
        if not self.reachable:
            return {"ok": False, "managed_remote_access_supported": False, "error_code": "GW_UNREACHABLE"}
        if not self.supported:
            return {"ok": False, "managed_remote_access_supported": False, "error_code": "RA_GATEWAY_CAPABILITY_MISSING"}
        return {
            "ok": True,
            "contract_version": "phase1a",
            "managed_remote_access_supported": True,
            "ready": bool(self.ready and self.singbox_running and not self.apply_in_progress),
            "singbox_running": bool(self.singbox_running),
            "apply_in_progress": self.apply_in_progress,
            "generation": self.generation,
            "active_sha256": self.active_sha256,
            "applied_at": self.applied_at,
            "revoked_user_count": len(self.revoked_users),
            "error_code": "",
        }

    def validate_remote_config(
        self,
        singbox_json: str,
        *,
        managed_remote_access: bool = False,
        revoked_users: list[str] | None = None,
    ) -> tuple[str, str]:
        self.validate_calls += 1
        self.last_validate_kwargs = {
            "managed_remote_access": managed_remote_access,
            "revoked_users": list(revoked_users or []),
        }
        if self.validate_mode == "fail_with_secret":
            return "error", f"FATAL check failed near {SYNTH_CRED} token={SYNTH_TOKEN}"
        doc = json.loads(singbox_json)
        rev_all = set(self.revoked_users) | set(revoked_users or [])
        for ib in doc.get("inbounds") or []:
            if isinstance(ib, dict) and str(ib.get("tag") or "").lower().startswith("ra-"):
                for u in ib.get("users") or []:
                    if isinstance(u, dict) and u.get("name") in rev_all:
                        return "error", "[RA_REVOKED_USER_REJECTED] revoked user"
        return "ok", "原生网关 sing-box 1.14.9 校验通过"

    def apply_config_detailed(
        self,
        singbox_json: str,
        *,
        commit_sha: str = "",
        generation: str = "",
        expected_active_sha256: str = "",
        managed_remote_access: bool = False,
        revoked_users: list[str] | None = None,
    ) -> dict[str, Any]:
        self.apply_calls += 1
        cand_sha_pre = hashlib.sha256(singbox_json.encode("utf-8")).hexdigest()
        self.all_apply_requests.append(
            {
                "generation": generation,
                "sha": cand_sha_pre,
                "expected_active_sha256": expected_active_sha256,
                "managed_remote_access": managed_remote_access,
                "revoked_users": list(revoked_users or []),
                "config_json": singbox_json,
            }
        )
        if callable(self.on_apply_hook):
            self.on_apply_hook(singbox_json=singbox_json, generation=generation, revoked_users=revoked_users)
        if expected_active_sha256 and self.active_sha256 and expected_active_sha256.lower() != self.active_sha256.lower():
            return {
                "ok": False,
                "applied": False,
                "rolled_back": False,
                "status_code": 409,
                "active_sha256": self.active_sha256,
                "generation": self.generation,
                "applied_at": self.applied_at,
                "pid": 1001,
                "error_code": "RA_EXPECTED_SHA_MISMATCH",
                "detail": "active configuration SHA256 mismatch",
                "transport_uncertain": False,
            }
        for u in revoked_users or []:
            self.revoked_users.add(u)
        cand_sha = cand_sha_pre
        now_iso = datetime.now(timezone.utc).isoformat()
        self.applied_configs.append(
            {
                "generation": generation,
                "sha": cand_sha,
                "expected_active_sha256": expected_active_sha256,
                "managed_remote_access": managed_remote_access,
                "revoked_users": list(revoked_users or []),
                "config_json": singbox_json,
            }
        )
        if self.apply_mode in ("transport_drop_before_apply", "transport_drop_before_apply_offline"):
            if self.apply_mode == "transport_drop_before_apply_offline":
                self.reachable = False
            return {
                "ok": False,
                "applied": False,
                "rolled_back": False,
                "status_code": 0,
                "active_sha256": "",
                "generation": "",
                "applied_at": None,
                "pid": None,
                "error_code": "GW_TRANSPORT_UNCERTAIN",
                "detail": "connection reset before delivery",
                "transport_uncertain": True,
            }
        if self.apply_mode == "fail_422":
            return {
                "ok": False,
                "applied": False,
                "rolled_back": False,
                "status_code": 422,
                "active_sha256": self.active_sha256,
                "generation": self.generation,
                "applied_at": None,
                "pid": 1001,
                "error_code": "VAL_SINGBOX_FAILED",
                "detail": f"failed near {SYNTH_CRED}",
                "transport_uncertain": False,
            }
        if self.apply_mode == "fail_500":
            return {
                "ok": False,
                "applied": False,
                "rolled_back": True,
                "status_code": 500,
                "active_sha256": self.active_sha256,
                "generation": self.generation,
                "applied_at": None,
                "pid": 1001,
                "error_code": "RA_GATEWAY_APPLY_FAILED",
                "detail": f"crash near {SYNTH_CRED}",
                "transport_uncertain": False,
            }
        if self.apply_mode == "fail_500_no_rollback":
            self.ready = False
            self.singbox_running = False
            self.active_sha256 = ""
            self.generation = ""
            return {
                "ok": False,
                "applied": False,
                "rolled_back": False,
                "status_code": 500,
                "active_sha256": "",
                "generation": "",
                "applied_at": None,
                "pid": None,
                "error_code": "RA_GATEWAY_APPLY_FAILED",
                "detail": "apply crashed and rollback failed",
                "transport_uncertain": False,
            }
        if self.apply_mode == "mismatch_sha":
            return {
                "ok": True,
                "applied": True,
                "rolled_back": False,
                "status_code": 200,
                "active_sha256": "0" * 64,
                "generation": generation,
                "applied_at": now_iso,
                "pid": 1002,
                "error_code": "",
                "detail": "ok",
                "transport_uncertain": False,
            }
        if self.apply_mode in ("transport_drop_after_apply", "transport_drop_after_apply_offline"):
            self.active_sha256 = cand_sha
            self.generation = generation
            self.applied_at = now_iso
            if self.apply_mode == "transport_drop_after_apply_offline":
                self.reachable = False
            return {
                "ok": False,
                "applied": False,
                "rolled_back": False,
                "status_code": 0,
                "active_sha256": "",
                "generation": "",
                "applied_at": None,
                "pid": None,
                "error_code": "GW_TRANSPORT_UNCERTAIN",
                "detail": "timeout",
                "transport_uncertain": True,
            }
        self.active_sha256 = cand_sha
        self.generation = generation
        self.applied_at = now_iso
        return {
            "ok": True,
            "applied": True,
            "rolled_back": False,
            "status_code": 200,
            "active_sha256": cand_sha,
            "generation": generation,
            "applied_at": now_iso,
            "pid": 1002,
            "error_code": "",
            "detail": "ok",
            "transport_uncertain": False,
        }


def _build_managed_env(
    tmp_path: Path,
    *,
    admin_token: str = ADMIN_SECRET,
    gateway_driver: str = "native_agent",
    ctl_socket: str = "/run/policygate/gateway-ctl.sock",
    ctl_url: str = "",
    mihomo_bin: str = "nonexistent-mihomo-bin",
) -> dict[str, Any]:
    data_dir = tmp_path / "data"
    secrets_dir = tmp_path / "secrets"
    data_dir.mkdir(parents=True, exist_ok=True)
    secrets_dir.mkdir(parents=True, exist_ok=True)

    if not (data_dir / "policy.yaml").exists():
        (data_dir / "policy.yaml").write_text(SYNTHETIC_POLICY_YAML, encoding="utf-8")
    if not (secrets_dir / "nodes.json").exists():
        (secrets_dir / "nodes.json").write_text(
            json.dumps({"nodes": SYNTHETIC_NODES}, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    if not (secrets_dir / "singbox-overlay.json").exists():
        (secrets_dir / "singbox-overlay.json").write_text(json.dumps(SYNTHETIC_SINGBOX_OVERLAY), encoding="utf-8")
    if not (secrets_dir / "client-overlay.json").exists():
        (secrets_dir / "client-overlay.json").write_text(json.dumps(SYNTHETIC_CLIENT_OVERLAY), encoding="utf-8")
    if not (secrets_dir / "home-wg.json").exists():
        (secrets_dir / "home-wg.json").write_text(json.dumps(SYNTHETIC_HOME_WG), encoding="utf-8")
    if not (secrets_dir / "tokens.json").exists():
        (secrets_dir / "tokens.json").write_text(
            json.dumps(
                {
                    "tokens": [
                        {"id": "default", "name": "General Token", "token": "general-sub-token-001", "enabled": True},
                    ],
                    "legacy_prefix": "legacy-prefix-001",
                }
            ),
            encoding="utf-8",
        )

    settings = Settings(
        data_dir=data_dir,
        secrets_dir=secrets_dir,
        frontend_dist_dir=tmp_path / "nonexistent_dist",
        engine_dir=BACKEND_ROOT / "engine",
        router_ssh="",
        mihomo_bin=mihomo_bin,
        singbox_bin="nonexistent-singbox-bin",
        node_bin="node",
        legacy_sub_prefix="",
        admin_auth_token=admin_token,
        sub_base_url="https://panel.example.test",
        auto_warmup_rulesets=False,
        ruleset_auto_refresh=False,
        vps_auto_refresh=False,
        sub_auto_refresh=False,
        traffic_collector_enabled=False,
        gateway_driver=gateway_driver,
        gateway_ctl_socket=ctl_socket,
        gateway_ctl_url=ctl_url,
        gateway_ctl_token=CTL_SECRET,
        gateway_api_url="http://127.0.0.1:9095",
    )
    app = create_app(settings)
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {admin_token}"} if admin_token else {}
    return {
        "app": app,
        "client": client,
        "settings": settings,
        "data_dir": data_dir,
        "secrets_dir": secrets_dir,
        "headers": headers,
    }


def _sample_enabled_payload(*, revision: int = 0) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "expected_revision": revision,
        "enabled": True,
        "mode": "external",
        "fqdn": "home.example.test",
        "families": ["ipv4"],
        "cert_source": {
            "external_chain_relpath": "home/fullchain.pem",
            "external_key_relpath": "home/privkey.pem",
        },
        "endpoints": [
            {
                "id": "main",
                "protocol": "trojan",
                "bind_address": "192.0.2.10",
                "listen_port": 24443,
                "public_port": 34443,
                "family": "ipv4",
                "scope": "lan_only",
                "lan_cidrs": ["198.51.100.0/25"],
                "allowed_ports": [443, 8443],
            }
        ],
        "grants": [
            {
                "id": "grant-mbp",
                "device_id": "mbp",
                "targets": ["clash", "surge"],
                "endpoint_id": "main",
                "opaque_user_id": "ra-u-mbp",
                "enabled": True,
            },
            {
                "id": "grant-phone",
                "device_id": "phone",
                "targets": ["clash"],
                "endpoint_id": "main",
                "opaque_user_id": "ra-u-phone",
                "enabled": True,
            },
        ],
    }


def _bind_fake_gateway(app, gw: _FakeUDSGateway) -> list[Any]:
    patches = [
        patch.object(NativeAgentDriver, "get_remote_access_status", side_effect=gw.get_remote_access_status),
        patch.object(NativeAgentDriver, "validate_remote_config", side_effect=gw.validate_remote_config),
        patch.object(NativeAgentDriver, "apply_config_detailed", side_effect=gw.apply_config_detailed),
        patch.object(
            NativeAgentDriver,
            "get_gateway_info",
            return_value={
                "ok": True,
                "singbox": {"version": "1.14.9", "tags": ["with_quic", "with_utls"]},
                "network_mode": "pbr_return",
                "proxy_engine": "tproxy",
            },
        ),
    ]
    for p in patches:
        p.start()
    return patches


def _stop_patches(patches: list[Any]) -> None:
    for p in patches:
        p.stop()


# ---------------- 1. Strict Schema & Input Validation Tests ----------------


def test_strict_config_validation_rules():
    # Valid IDNA normalization + CIDR deduplication + scope choices
    cfg = RemoteAccessConfigV1(
        enabled=True,
        fqdn="München.example.test",
        families=["ipv4", "ipv6"],
        endpoints=[
            RemoteAccessEndpoint(
                id="ep-v4",
                protocol="trojan",
                bind_address="192.0.2.10",
                listen_port=24443,
                family="ipv4",
                scope="lan_only",
                lan_cidrs=["198.51.100.0/25", "198.51.100.0/25"],
            ),
            RemoteAccessEndpoint(
                id="ep-v4-udp",
                protocol="hysteria2",
                bind_address="192.0.2.10",
                listen_port=24443,  # Same port allowed on UDP vs TCP
                family="ipv4",
                scope="lan_direct_exit",
                lan_cidrs=["203.0.113.0/24"],
            ),
            RemoteAccessEndpoint(
                id="ep-v6",
                protocol="vmess",
                bind_address="2001:db8::10",
                listen_port=24444,
                family="ipv6",
                scope="lan_only",
                lan_cidrs=["2001:db8:1::/64"],
            ),
        ],
    )
    assert cfg.fqdn == "xn--mnchen-3ya.example.test"
    assert cfg.endpoints[0].lan_cidrs == ["198.51.100.0/25"]
    assert cfg.endpoints[0].public_port == 24443

    # Extra unknown fields forbidden everywhere
    with pytest.raises(ValueError):
        RemoteAccessConfigV1(enabled=False, unknown_field="nope")
    with pytest.raises(ValueError):
        RemoteAccessEndpoint(
            id="x",
            bind_address="192.0.2.10",
            listen_port=24443,
            lan_cidrs=["198.51.100.0/25"],
            raw_inbound={"type": "trojan"},
        )
    with pytest.raises(ValueError):
        RemoteAccessGrant(
            device_id="mbp",
            targets=["clash"],
            endpoint_id="x",
            password=SYNTH_CRED,
        )

    # Reject bad FQDNs (URL, bare IP, wildcard, control chars, whitespace, illegal sep)
    for bad_fqdn in [
        "https://home.example.test",
        "192.0.2.10",
        "2001:db8::1",
        "*.example.test",
        "home\n.example.test",
        "home .example.test",
        "home,example.test",
        ".home.example.test",
        "home..example.test",
        "localhost",
    ]:
        with pytest.raises(ValueError):
            RemoteAccessConfigV1(enabled=False, fqdn=bad_fqdn)

    # Reject bad bind_address (wildcard, loopback, link-local, multicast, family mismatch)
    for bad_bind, fam in [
        ("0.0.0.0", "ipv4"),
        ("::", "ipv6"),
        ("*", "ipv4"),
        ("127.0.0.1", "ipv4"),
        ("::1", "ipv6"),
        ("169.254.1.1", "ipv4"),
        ("fe80::1", "ipv6"),
        ("224.0.0.1", "ipv4"),
        ("2001:db8::1", "ipv4"),
        ("192.0.2.10", "ipv6"),
    ]:
        with pytest.raises(ValueError):
            RemoteAccessEndpoint(
                id="bad",
                bind_address=bad_bind,
                listen_port=24443,
                family=fam,
                lan_cidrs=["198.51.100.0/25"],
            )

    # Reject bad ports (53, 8080, 0, 70000) and duplicate TCP ports
    for bad_port in (0, 53, 8080, 65536):
        with pytest.raises(ValueError):
            RemoteAccessEndpoint(
                id="badp",
                bind_address="192.0.2.10",
                listen_port=bad_port,
                lan_cidrs=["198.51.100.0/25"],
            )

    with pytest.raises(ValueError):
        RemoteAccessConfigV1(
            enabled=True,
            fqdn="home.example.test",
            endpoints=[
                RemoteAccessEndpoint(id="a", protocol="trojan", bind_address="192.0.2.10", listen_port=24443, lan_cidrs=["198.51.100.0/25"]),
                RemoteAccessEndpoint(id="b", protocol="vmess", bind_address="192.0.2.11", listen_port=24443, lan_cidrs=["198.51.100.0/25"]),
            ],
        )

    # Reject bad lan_cidrs (default route, metadata, supernet of metadata, link-local, loopback, multicast, host bits, empty when enabled)
    for bad_cidr in [
        "0.0.0.0/0",
        "::/0",
        "127.0.0.0/8",
        "::1/128",
        "169.254.0.0/16",
        "169.254.169.254/32",
        "169.254.0.0/15",
        "fe80::/10",
        "224.0.0.0/4",
        "ff00::/8",
        "198.18.0.0/15",
        "198.51.100.5/25",
    ]:
        with pytest.raises(ValueError):
            RemoteAccessEndpoint(
                id="badc",
                bind_address="192.0.2.10",
                listen_port=24443,
                lan_cidrs=[bad_cidr],
            )

    with pytest.raises(ValueError):
        RemoteAccessConfigV1(
            enabled=True,
            fqdn="home.example.test",
            endpoints=[
                RemoteAccessEndpoint(id="emptycidr", bind_address="192.0.2.10", listen_port=24443, lan_cidrs=[]),
            ],
        )

    # Reject invalid scope
    with pytest.raises(ValueError):
        RemoteAccessEndpoint(
            id="bads",
            bind_address="192.0.2.10",
            listen_port=24443,
            scope="proxy_all",  # type: ignore[arg-type]
            lan_cidrs=["198.51.100.0/25"],
        )


# ---------------- 2. Preconditions, Fail-Closed Lock, CSRF & Optimistic Revision ----------------


def test_preconditions_fail_closed_lock_csrf_and_driver_switch(tmp_path: Path):
    # 2.1 Without ADMIN_TOKEN -> cannot enable remote access
    no_auth = _build_managed_env(tmp_path / "no_auth", admin_token="")
    r = no_auth["client"].put("/api/remote-access", json=_sample_enabled_payload(revision=0))
    assert r.status_code == 403
    assert r.json()["detail"]["code"] == "RA_ADMIN_AUTH_REQUIRED"

    # 2.2 Under legacy_ssh -> cannot enable
    ssh_env = _build_managed_env(tmp_path / "ssh", gateway_driver="legacy_ssh", ctl_socket="")
    r = ssh_env["client"].put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=ssh_env["headers"])
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "RA_NATIVE_DRIVER_REQUIRED"

    # 2.3 Under native_agent remote HTTP (no UDS) -> cannot enable
    http_env = _build_managed_env(
        tmp_path / "http_ctl",
        gateway_driver="native_agent",
        ctl_socket="",
        ctl_url="http://192.0.2.20:9099",
    )
    r = http_env["client"].put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=http_env["headers"])
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "RA_UDS_TRANSPORT_REQUIRED"

    # 2.4 Valid UDS + ADMIN_TOKEN -> If-Match / expected_revision, draft-only, CSRF, driver switch lock
    work = tmp_path / "work"
    env = _build_managed_env(work)
    client = env["client"]
    headers = env["headers"]

    # Missing both If-Match and expected_revision -> 428
    no_rev_payload = _sample_enabled_payload(revision=0)
    del no_rev_payload["expected_revision"]
    r_pre = client.put("/api/remote-access", json=no_rev_payload, headers=headers)
    assert r_pre.status_code == 428
    assert r_pre.json()["detail"]["code"] == "RA_PRECONDITION_REQUIRED"

    # Wrong If-Match -> 412
    r_bad_rev = client.put("/api/remote-access", json=no_rev_payload, headers={**headers, "If-Match": '"99"'})
    assert r_bad_rev.status_code == 412
    assert r_bad_rev.json()["detail"]["code"] == "RA_REVISION_CONFLICT"

    # Cross-origin Origin header rejected even with Bearer token
    r_csrf = client.put(
        "/api/remote-access",
        json=_sample_enabled_payload(revision=0),
        headers={**headers, "Origin": "https://evil.example.test"},
    )
    assert r_csrf.status_code == 403
    assert r_csrf.json()["code"] == "RA_CSRF_REJECTED"

    # Cookie-authenticated write without Origin/Referer/CSRF header rejected on /api/remote-access
    login = client.post("/api/auth/login", json={"token": ADMIN_SECRET})
    assert login.status_code == 200
    r_cookie_no_csrf = client.put("/api/remote-access", json=_sample_enabled_payload(revision=0))
    assert r_cookie_no_csrf.status_code == 403
    assert r_cookie_no_csrf.json()["code"] == "RA_CSRF_REJECTED"

    # Cookie write with same-origin Origin succeeds and edits draft ONLY (active stays disabled)
    r_ok = client.put(
        "/api/remote-access",
        json=_sample_enabled_payload(revision=0),
        headers={"Origin": "http://testserver"},
    )
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["draft"]["enabled"] is True
    assert body["draft"]["revision"] == 1
    assert body["active"]["enabled"] is False
    assert body["draft"]["grants"][0]["has_credential"] is True
    assert len(body["draft"]["grants"][0]["credential_fingerprint_short"]) == 12
    assert "secret" not in json.dumps(body["draft"]["grants"]).lower()

    # Check 0700 dirs and 0600 files under SECRETS_DIR/remote-access
    ra_root = env["secrets_dir"] / "remote-access"
    assert stat.S_IMODE(ra_root.stat().st_mode) == 0o700
    for item in ra_root.rglob("*"):
        expected_mode = 0o700 if item.is_dir() else 0o600
        assert stat.S_IMODE(item.stat().st_mode) == expected_mode, f"bad mode on {item}"

    # Driver switch away from native_agent UDS blocked while enabled
    assert client.put("/api/settings", json={"gateway_driver": "legacy_ssh"}, headers=headers).status_code == 409
    assert client.put("/api/settings", json={"deployment_mode": "client_only"}, headers=headers).status_code == 409

    # 2.5 Restart with ADMIN_TOKEN="" -> Fail-Closed Lock across remote-access, publish, and driver switch!
    locked_env = _build_managed_env(work, admin_token="")
    lc = locked_env["client"]
    assert lc.get("/api/remote-access").status_code == 403
    assert lc.get("/api/remote-access").json()["detail"]["code"] == "RA_ADMIN_AUTH_MISSING"
    assert lc.put("/api/remote-access", json=_sample_enabled_payload(revision=1)).status_code == 403
    assert lc.post("/api/publish/preview", json={"check_remote": False, "check_router": True}).status_code == 403
    assert lc.post("/api/publish/apply", json={"check_remote": False, "check_router": True}).status_code == 403
    assert lc.put("/api/settings", json={"gateway_driver": "legacy_ssh"}).status_code == 403

    # Local emergency disable works only with explicit confirm=true AND local one-time sentinel file
    assert lc.post("/api/remote-access/emergency-disable", json={"confirm": False}).status_code == 400
    assert lc.post("/api/remote-access/emergency-disable", json={"confirm": True}).status_code == 403
    sentinel_path = locked_env["secrets_dir"] / "remote-access" / "emergency_disable.token"
    sentinel_val = "synth-emergency-sentinel-token-0123456789"
    sentinel_path.write_text(sentinel_val, encoding="utf-8")
    sentinel_path.chmod(0o600)
    r_em = lc.post(
        "/api/remote-access/emergency-disable",
        json={"confirm": True, "sentinel_token": sentinel_val},
    )
    assert r_em.status_code == 200 and r_em.json()["enabled"] is False
    assert not sentinel_path.exists()
    # Because migrated=True persists after emergency-disable, ADMIN_TOKEN="" stays Fail-Closed locked!
    assert lc.get("/api/remote-access").status_code == 403
    assert lc.get("/api/remote-access").json()["code"] == "RA_ADMIN_AUTH_MISSING"
    # Restoring ADMIN_TOKEN restores admin API access cleanly
    restored_env = _build_managed_env(work, admin_token=ADMIN_SECRET)
    assert restored_env["client"].get("/api/remote-access", headers=restored_env["headers"]).status_code == 200


# ---------------- 3. Reserved Tags & Port Conflict Validator ----------------


def test_overlay_reserved_tags_and_port_conflicts(tmp_path: Path):
    env = _build_managed_env(tmp_path)
    client, headers = env["client"], env["headers"]
    store = env["app"].state.store

    # Save remote access draft on listen_port 24443
    assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200

    # Attempting to set overlay port to 24443 is blocked
    r_port = client.put("/api/settings/gateway/overlay", json={"mixed_port": 24443}, headers=headers)
    assert r_port.status_code == 422
    assert r_port.json()["detail"]["code"] == "RA_OVERLAY_CONFLICT"

    # Attempting to save overlay containing reserved ra- inbound tag is blocked
    ov = store.load_singbox_overlay()
    ov.setdefault("inbounds", []).append({"type": "direct", "tag": "ra-hijack", "listen": "127.0.0.1", "listen_port": 25000})
    store.singbox_overlay_path.write_text(json.dumps(ov), encoding="utf-8")
    r_tag = client.put("/api/settings/gateway/overlay", json={"mixed_port": 7890}, headers=headers)
    assert r_tag.status_code == 422
    assert r_tag.json()["detail"]["code"] == "RA_OVERLAY_CONFLICT"

    # Attempting to save overlay containing reserved ra-lan outbound is blocked
    ov2 = {"inbounds": [], "outbounds": [{"type": "direct", "tag": "ra-lan"}]}
    store.singbox_overlay_path.write_text(json.dumps(ov2), encoding="utf-8")
    r_ob = client.put("/api/settings/gateway/overlay", json={"mixed_port": 7890}, headers=headers)
    assert r_ob.status_code == 422
    assert r_ob.json()["detail"]["code"] == "RA_OVERLAY_CONFLICT"

    # Remote access draft conflicting with overlay's tproxy_port (7895) is blocked
    store.singbox_overlay_path.write_text(json.dumps(SYNTHETIC_SINGBOX_OVERLAY), encoding="utf-8")
    bad_ra = _sample_enabled_payload(revision=1)
    bad_ra["endpoints"][0]["listen_port"] = 7890
    r_ra_clash = client.put("/api/remote-access", json=bad_ra, headers=headers)
    assert r_ra_clash.status_code == 422
    assert r_ra_clash.json()["detail"]["code"] == "RA_OVERLAY_CONFLICT"


# ---------------- 4. Gateway-First Transaction, Split /sub, Reconciliation & Active-Only Auto-Publish ----------------


def test_gateway_first_publish_split_sub_reconciliation_and_revocation(tmp_path: Path):
    work = tmp_path / "gw_tx"
    env = _build_managed_env(work)
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        # Configure remote access draft
        r_put = client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers)
        assert r_put.status_code == 200

        # Cannot publish with check_router=false or reload_gateway=false when remote access enabled
        r_no_check = client.post(
            "/api/publish/apply",
            json={"check_remote": False, "check_router": False, "reload_gateway": True},
            headers=headers,
        )
        res_nc = next(d for ev, d in _parse_sse(r_no_check.text) if ev == "result")
        assert res_nc["passed"] is False and res_nc["applied"] is False
        assert res_nc["error_code"] == "RA_GATEWAY_CHECK_REQUIRED"

        r_no_reload = client.post(
            "/api/publish/apply",
            json={"check_remote": False, "check_router": True, "reload_gateway": False},
            headers=headers,
        )
        res_nr = next(d for ev, d in _parse_sse(r_no_reload.text) if ev == "result")
        assert res_nr["passed"] is False and res_nr["applied"] is False
        assert res_nr["error_code"] == "RA_GATEWAY_CHECK_REQUIRED"

        # Gateway lacking remote-access contract -> blocked
        gw.supported = False
        r_unsup = client.post(
            "/api/publish/apply",
            json={"check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_unsup = next(d for ev, d in _parse_sse(r_unsup.text) if ev == "result")
        assert res_unsup["applied"] is False and res_unsup["error_code"] == "RA_GATEWAY_CAPABILITY_MISSING"
        gw.supported = True

        # First managed publish succeeds: gateway applies FIRST, then active pointer switches!
        r_pub1 = client.post(
            "/api/publish/apply",
            json={"message": "Managed v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res1 = next(d for ev, d in _parse_sse(r_pub1.text) if ev == "result")
        assert res1["passed"] is True and res1["applied"] is True
        gen1 = store.remote_access.load_active_record()["active_generation"]
        assert gen1.startswith("gen-")
        assert gw.generation == gen1
        assert store.load_live_manifest()["artifact_storage"] == "private"
        assert not (store.live_dir / "rendered").exists()
        assert not (store.live_dir / "artifacts").exists()

        # Issue device token for (mbp, clash) and (phone, clash)
        r_tok_mbp = client.post(
            "/api/remote-access/grants/grant-mbp/tokens",
            json={"target": "clash", "expires_in_days": 30},
            headers=headers,
        )
        assert r_tok_mbp.status_code == 200
        assert "no-store" in r_tok_mbp.headers["cache-control"] and "private" in r_tok_mbp.headers["cache-control"]
        mbp_tok = r_tok_mbp.json()["token"]
        mbp_tok_id = r_tok_mbp.json()["token_id"]

        # GET /api/remote-access NEVER re-exposes issued plaintext token
        ra_state = client.get("/api/remote-access", headers=headers).json()
        assert mbp_tok not in json.dumps(ra_state)

        # /api/nodes/subscription-links hides general singbox link & never leaks device token even with reveal=true
        links_resp = client.get("/api/nodes/subscription-links?reveal=true", headers=headers).json()
        assert links_resp["remote_access_enabled"] is True
        assert all(item["target"] != "singbox" for item in links_resp["links"])
        assert mbp_tok not in json.dumps(links_resp)
        mbp_link = next(item for item in links_resp["links"] if item["device"] == "mbp" and item["target"] == "clash")
        assert mbp_link["requires_device_token"] is True and mbp_link["has_active_token"] is True
        assert "<DEVICE_TOKEN>" in mbp_link["url"]

        # Split-privilege /sub checks:
        # 1) General token cannot fetch singbox or implicit default UA
        assert client.get("/sub?token=general-sub-token-001&target=singbox").status_code == 403
        assert client.get("/sub?token=general-sub-token-001", headers={"User-Agent": "curl/8.0"}).status_code == 400
        # 2) Legacy prefix cannot fetch singbox, default UA, or device variant
        assert client.get("/legacy-prefix-001/share/file/proxy-config?target=singbox").status_code == 403
        assert client.get("/legacy-prefix-001/share/file/proxy-config", headers={"User-Agent": "curl/8.0"}).status_code == 400
        assert client.get("/legacy-prefix-001/share/file/proxy-config?target=clash&device=mbp").status_code == 403
        assert client.get("/legacy-prefix-001/share/file/proxy-config?target=clash").status_code == 200
        # 3) General token fetches base clash/surge only, NOT device variant
        r_base = client.get("/sub?token=general-sub-token-001&target=clash")
        assert r_base.status_code == 200 and "🏠 WG" not in r_base.text
        assert "no-store" in r_base.headers["cache-control"] and "private" in r_base.headers["cache-control"]
        assert client.get("/sub?token=general-sub-token-001&target=clash&device=mbp").status_code == 403
        # 4) Device token works via ?token= and Authorization: Bearer, rejects cross-device and cross-target!
        r_dev_q = client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp")
        assert r_dev_q.status_code == 200 and "🏠 WG" in r_dev_q.text
        assert "no-store" in r_dev_q.headers["cache-control"] and "private" in r_dev_q.headers["cache-control"]
        r_dev_b = client.get("/sub?target=clash&device=mbp", headers={"Authorization": f"Bearer {mbp_tok}"})
        assert r_dev_b.status_code == 200
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=phone").status_code == 403
        assert client.get(f"/sub?token={mbp_tok}&target=surge&device=mbp").status_code == 403

        # 5) Gateway /v1/apply failure leaves OLD active generation & live subscriptions 100% untouched!
        policy = store.read_draft_policy()
        policy["routes"].insert(0, {"tag": "v2-test", "domain": ["v2-only.example.test"], "to": "DIRECT"})
        store.write_draft_policy(policy)
        gw.apply_mode = "fail_500"
        r_fail = client.post(
            "/api/publish/apply",
            json={"message": "Failed v2", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_fail = next(d for ev, d in _parse_sse(r_fail.text) if ev == "result")
        assert res_fail["passed"] is False and res_fail["applied"] is False
        assert store.remote_access.load_active_record()["active_generation"] == gen1
        assert "v2-only.example.test" not in client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").text

        # 6) Gateway digest mismatch blocks active switch and locks uncertain device subscriptions!
        gw.apply_mode = "mismatch_sha"
        r_mm = client.post(
            "/api/publish/apply",
            json={"message": "Mismatch v2", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_mm = next(d for ev, d in _parse_sse(r_mm.text) if ev == "result")
        assert res_mm["applied"] is False and res_mm["error_code"] == "RA_GATEWAY_DIGEST_MISMATCH"
        assert store.remote_access.load_active_record()["active_generation"] == gen1
        # With gateway still returning old gen1 SHA, reconciling clears the mismatch back to aborted
        reconcile_res = reconcile_pending_intent(store, app.state.gateway_driver)
        assert reconcile_res["status"] == "aborted"

        # 7) Simulated panel crash AFTER gateway accepted new generation -> restart reconciles intent!
        gw.apply_mode = "ok"
        orig_activate = store.remote_access.activate_generation
        def _boom_before_switch(*args, **kwargs):
            raise RuntimeError("simulated panel crash before active pointer switch")
        with patch.object(store.remote_access, "activate_generation", side_effect=_boom_before_switch):
            with pytest.raises(RuntimeError):
                async def _run():
                    async for _ in run_validation_pipeline(
                        store, app.state.renderer, app.state.settings,
                        apply=True, check_remote=False, check_router=True,
                        reload_gateway=True, gateway_driver=app.state.gateway_driver,
                    ):
                        pass
                asyncio.run(_run())
        # Panel still points to gen1, but gateway has gen2 and intent.json is "gateway_applied"
        assert store.remote_access.load_active_record()["active_generation"] == gen1
        assert store.remote_access.load_intent()["status"] == "gateway_applied"
        # Reconcile queries gateway /v1/remote-access/status and completes atomic switch to gen2!
        rec2 = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec2["status"] == "committed" and rec2["reconciled"] is True
        gen2 = store.remote_access.load_active_record()["active_generation"]
        assert gen2 != gen1 and gen2 == gw.generation
        assert "v2-only.example.test" in client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").text

        # If gateway is unreachable while intent is pending -> uncertain locks device /sub with 503
        store.remote_access.save_intent({"status": "pending", "generation": "gen-20990101000000-deadbeef", "candidate_sha256": "a" * 64})
        gw.reachable = False
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 503
        gw.reachable = True
        store.remote_access.save_intent({"status": "clean"})

        # 8) Auto-publish callback uses ACTIVE remote access only (NEVER implicitly publishes draft!)
        draft_v2 = _sample_enabled_payload(revision=1)
        draft_v2["fqdn"] = "unpublished-draft.example.test"
        assert client.put("/api/remote-access", json=draft_v2, headers=headers).status_code == 200
        auto_cb = _make_auto_publish_callback(app.state)
        auto_res = asyncio.run(auto_cb({"id": "s1", "name": "AutoSub"}))
        assert auto_res is not None and auto_res["passed"] is True
        assert store.remote_access.load_active().fqdn == "home.example.test"
        assert store.remote_access.load_draft().fqdn == "unpublished-draft.example.test"

        # 9) Expired token -> 403
        tok_doc = json.loads(store.remote_access.tokens_path.read_text(encoding="utf-8"))
        tok_doc["tokens"].append(
            {
                "token_id": "rat-expired-1",
                "token_hash": hashlib.sha256(("policygate:ra:device-token:v1:" + "expired-device-tok-999").encode()).hexdigest(),
                "grant_id": "grant-mbp",
                "device_id": "mbp",
                "target": "clash",
                "generation_policy": "active",
                "created_at": (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(),
                "expires_at": (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat(),
                "revoked": False,
                "revoked_at": None,
            }
        )
        store.remote_access.tokens_path.write_text(json.dumps(tok_doc), encoding="utf-8")
        assert client.get("/sub?token=expired-device-tok-999&target=clash&device=mbp").status_code == 403

        # 10) Token delete & grant revoke are irreversible; reapply & re-enable blocked!
        r_del_tok = client.delete(f"/api/remote-access/tokens/{mbp_tok_id}", headers=headers)
        assert r_del_tok.status_code == 200 and r_del_tok.json()["revoked"] is True
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 403

        r_rev = client.post("/api/remote-access/grants/grant-mbp/revoke", json={"reason": "lost_device"}, headers=headers)
        assert r_rev.status_code == 200
        rev_data = store.remote_access.load_revocations()
        assert "ra-u-mbp" in rev_data["opaque_user_ids"]
        assert "grant-mbp" in rev_data["grant_ids"]

        # Reapply of live generation containing revoked grant is blocked!
        live_sha = store.load_live_manifest()["commit_sha"]
        r_reapply = client.post(f"/api/publish/reapply?sha={live_sha}", headers=headers)
        assert r_reapply.status_code == 409
        assert "RA_REVOKED_CREDENTIAL_IN_ARTIFACT" in r_reapply.text

        # Attempting to re-enable revoked grant in draft is blocked!
        cur_rev = store.remote_access.load_draft().revision
        resurrect = _sample_enabled_payload(revision=cur_rev)
        r_resurrect = client.put("/api/remote-access", json=resurrect, headers=headers)
        assert r_resurrect.status_code == 409
    finally:
        _stop_patches(patches)


# ---------------- 5. Full-Chain Synthetic Secret Leak Audit ----------------


def test_full_chain_synthetic_secret_zero_leak_audit(tmp_path: Path, caplog):
    """Plant SYNTH_RA_CRED_9f8e7d6c and SYNTH_RA_TOKEN_1a2b3c4d across the full lifecycle
    and assert ZERO occurrences across every storage, git, temp, log, HTTP, SSE, and /sub medium.
    """
    caplog.set_level(logging.DEBUG)

    # Create a fake mihomo binary that deliberately leaks config content on failure to test redaction & SECRETS_DIR/tmp!
    fake_mihomo = tmp_path / "fake-mihomo"
    mihomo_tmp_probe = tmp_path / "mihomo_seen_dir.txt"
    fake_mihomo.write_text(
        f"#!/bin/sh\n"
        f"dir=\"\"\n"
        f"while [ $# -gt 0 ]; do\n"
        f"  if [ \"$1\" = \"-d\" ]; then dir=\"$2\"; shift 2; continue; fi\n"
        f"  shift\n"
        f"done\n"
        f"printf '%s' \"$dir\" > {str(mihomo_tmp_probe)!r}\n"
        f"if grep -q 'TRIGGER_MIHOMO_FAIL' \"$dir/config.yaml\"; then\n"
        f"  echo \"ERR bad proxy password={SYNTH_CRED} token={SYNTH_TOKEN}\" >&2\n"
        f"  exit 1\n"
        f"fi\n"
        f"echo 'configuration file test is successful'\n"
        f"exit 0\n",
        encoding="utf-8",
    )
    fake_mihomo.chmod(0o755)

    env = _build_managed_env(tmp_path / "audit", mihomo_bin=str(fake_mihomo))
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    data_dir = env["data_dir"]
    secrets_dir = env["secrets_dir"]
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)

    sys_tmp = Path(tempfile.gettempdir())
    tmp_before = {p.name for p in sys_tmp.iterdir()} if sys_tmp.is_dir() else set()

    http_responses_to_scan: list[str] = []
    sse_streams_to_scan: list[str] = []

    try:
        # 1. Save enabled remote access draft and plant SYNTH_CRED into grant-mbp's private credential file
        r_put = client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers)
        assert r_put.status_code == 200
        http_responses_to_scan.append(r_put.text)
        mbp_grant = next(g for g in store.remote_access.load_draft().grants if g.id == "grant-mbp")
        store.remote_access.set_grant_credential(
            mbp_grant.credential_ref,
            SYNTH_CRED,
            grant_id=mbp_grant.id,
            opaque_user_id=mbp_grant.opaque_user_id,
            protocol="trojan",
        )

        # 2. Issue synthetic device tokens (SYNTH_TOKEN for mbp, separate token for phone)
        issued_mbp = store.remote_access.issue_device_token("grant-mbp", "clash", raw_token_override=SYNTH_TOKEN)
        assert issued_mbp["token"] == SYNTH_TOKEN
        issued_phone = store.remote_access.issue_device_token("grant-phone", "clash")
        phone_tok = issued_phone["token"]

        # Ensure tokens.json does NOT contain plaintext SYNTH_TOKEN
        assert SYNTH_TOKEN not in store.remote_access.tokens_path.read_text(encoding="utf-8")

        # Wrap renderer so rendered singbox + mbp device artifact carry SYNTH_CRED (simulating Phase 1B secret payload),
        # while base clash/surge and phone device artifact do NOT carry mbp's secret!
        orig_render = app.state.renderer.render_all_with_meta
        fail_clash_mode = {"trigger": False}

        def _render_with_synth(*args, **kwargs):
            rendered, meta = orig_render(*args, **kwargs)
            sbox_doc = json.loads(rendered["singbox"])
            sbox_doc.setdefault("inbounds", []).append(
                {
                    "type": "trojan",
                    "tag": "ra-main",
                    "listen": "192.0.2.10",
                    "listen_port": 24443,
                    "users": [{"name": "ra-u-mbp", "password": SYNTH_CRED}],
                }
            )
            rendered["singbox"] = json.dumps(sbox_doc, ensure_ascii=False, indent=2)
            rendered["device:mbp:clash"] = rendered["device:mbp:clash"] + f"\n# synth-marker-mbp: {SYNTH_CRED}\n"
            if fail_clash_mode["trigger"]:
                rendered["device:mbp:clash"] += "# TRIGGER_MIHOMO_FAIL\n"
            return rendered, meta

        with patch.object(app.state.renderer, "render_all_with_meta", side_effect=_render_with_synth):
            # 3. Preview SSE
            r_prev = client.post("/api/publish/preview", json={"check_remote": False, "check_router": True}, headers=headers)
            assert r_prev.status_code == 200
            sse_streams_to_scan.append(r_prev.text)

            # Verify fake mihomo ran inside SECRETS_DIR/tmp/ (NOT /tmp!) and temp dir was cleaned up
            seen_dir = Path(mihomo_tmp_probe.read_text(encoding="utf-8"))
            assert seen_dir.is_relative_to(secrets_dir / "tmp")
            assert not seen_dir.exists()
            assert stat.S_IMODE((secrets_dir / "tmp").stat().st_mode) == 0o700

            # 4. Managed Apply SSE
            r_pub = client.post(
                "/api/publish/apply",
                json={"message": "Audit v1", "check_remote": False, "check_router": True, "reload_gateway": True},
                headers=headers,
            )
            assert r_pub.status_code == 200
            sse_streams_to_scan.append(r_pub.text)
            res_pub = next(d for ev, d in _parse_sse(r_pub.text) if ev == "result")
            assert res_pub["passed"] is True and res_pub["applied"] is True
            sha_v1 = res_pub["commit_sha"]

            # 5. Forced mihomo -t validation failure echoing SYNTH_CRED + SYNTH_TOKEN -> must be scrubbed!
            fail_clash_mode["trigger"] = True
            r_mfail = client.post("/api/publish/preview", json={"check_remote": False, "check_router": True}, headers=headers)
            sse_streams_to_scan.append(r_mfail.text)
            fail_clash_mode["trigger"] = False

            # 6. Forced remote sing-box validation failure echoing secrets -> must be scrubbed!
            gw.validate_mode = "fail_with_secret"
            r_sfail = client.post("/api/publish/preview", json={"check_remote": False, "check_router": True}, headers=headers)
            sse_streams_to_scan.append(r_sfail.text)
            gw.validate_mode = "ok"

            # 7. Forced gateway /v1/apply failure echoing secrets -> must be scrubbed!
            gw.apply_mode = "fail_500"
            policy = store.read_draft_policy()
            policy["routes"].insert(0, {"tag": "audit-v2", "domain": ["audit2.example.test"], "to": "DIRECT"})
            store.write_draft_policy(policy)
            r_gfail = client.post(
                "/api/publish/apply",
                json={"message": "Audit fail", "check_remote": False, "check_router": True, "reload_gateway": True},
                headers=headers,
            )
            sse_streams_to_scan.append(r_gfail.text)
            gw.apply_mode = "ok"

            # 8. HTTP 422 validation error with SYNTH_CRED & SYNTH_TOKEN inside invalid payload -> zero echo!
            r_422 = client.put(
                "/api/remote-access",
                json={
                    "expected_revision": 1,
                    "enabled": True,
                    "fqdn": f"https://{SYNTH_CRED}.example.test/?token={SYNTH_TOKEN}",
                    "unknown_extra": SYNTH_CRED,
                },
                headers=headers,
            )
            assert r_422.status_code == 422
            http_responses_to_scan.append(r_422.text)

            # 9. Emit a synthetic log line containing query token & credential to verify log filter scrubbing
            logging.getLogger("policy-panel").warning(
                "request /sub?token=%s failed with password=%s", SYNTH_TOKEN, SYNTH_CRED
            )

            # 10. Health, Status, Remote-Access GET, Subscription-Links GET
            for ep in ("/health", "/api/status", "/api/remote-access", "/api/nodes/subscription-links?reveal=true"):
                resp = client.get(ep, headers=headers)
                assert resp.status_code == 200
                http_responses_to_scan.append(resp.text)

            # 11. General /sub responses (clash & surge), authorized mbp /sub with SYNTH_TOKEN, & cross-device /sub (phone)
            r_gen_clash = client.get("/sub?token=general-sub-token-001&target=clash")
            r_gen_surge = client.get("/sub?token=general-sub-token-001&target=surge")
            r_mbp_auth = client.get(f"/sub?token={SYNTH_TOKEN}&target=clash&device=mbp")
            r_phone = client.get(f"/sub?token={phone_tok}&target=clash&device=phone")
            assert r_gen_clash.status_code == 200
            assert r_gen_surge.status_code == 200
            assert r_mbp_auth.status_code == 200 and SYNTH_CRED in r_mbp_auth.text
            assert r_phone.status_code == 200
            http_responses_to_scan.extend([r_gen_clash.text, r_gen_surge.text, r_phone.text])

            # 12. Revoke grant-mbp + verify SYNTH_TOKEN denied + attempt Git rollback to sha_v1
            r_rev = client.post("/api/remote-access/grants/grant-mbp/revoke", json={"reason": "audit_revoke"}, headers=headers)
            assert r_rev.status_code == 200
            http_responses_to_scan.append(r_rev.text)

            r_mbp_after_rev = client.get(f"/sub?token={SYNTH_TOKEN}&target=clash&device=mbp")
            assert r_mbp_after_rev.status_code == 403
            http_responses_to_scan.append(r_mbp_after_rev.text)

            r_rb = client.post(
                f"/api/history/{sha_v1}/rollback",
                json={"auto_publish": True, "reload_gateway": True},
                headers=headers,
            )
            # Rollback must NOT resurrect revoked user (422) and must NOT leak SYNTH_CRED
            assert r_rb.status_code == 422
            http_responses_to_scan.append(r_rb.text)

        # ---- EXHAUSTIVE ZERO-LEAK ASSERTIONS ACROSS ALL MEDIA ----
        markers = (SYNTH_CRED, SYNTH_TOKEN)

        def _assert_clean(label: str, text: str) -> None:
            for marker in markers:
                assert marker not in text, f"LEAK DETECTED: {marker} found in {label}"

        # A. /data/policy.yaml, /data/rules.json, /data/live/**, /data/backups/**
        assert not (data_dir / "live" / "rendered").exists()
        assert not (data_dir / "live" / "artifacts").exists()
        for path in data_dir.rglob("*"):
            if not path.is_file():
                continue
            raw_bytes = path.read_bytes()
            for marker in markers:
                assert marker.encode("utf-8") not in raw_bytes, f"LEAK DETECTED in data file {path}"

        # B. ALL decompressed Git objects in /data/.git
        git_env = {**os.environ, "GIT_DIR": str(data_dir / ".git"), "GIT_WORK_TREE": str(data_dir)}
        obj_list = subprocess.run(
            ["git", "cat-file", "--batch-check", "--batch-all-objects"],
            cwd=str(data_dir),
            env=git_env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        assert len(obj_list) > 0
        for line in obj_list:
            oid = line.split()[0]
            obj_bytes = subprocess.run(
                ["git", "cat-file", "-p", oid],
                cwd=str(data_dir),
                env=git_env,
                capture_output=True,
                check=True,
            ).stdout
            for marker in markers:
                assert marker.encode("utf-8") not in obj_bytes, f"LEAK DETECTED in git object {oid}"

        # C. System /tmp residual check (zero new pp-mh-* or pp-singbox-* files)
        tmp_after = {p.name for p in sys_tmp.iterdir()} if sys_tmp.is_dir() else set()
        new_tmp = [n for n in (tmp_after - tmp_before) if n.startswith(("pp-mh-", "pp-singbox-"))]
        assert new_tmp == [], f"Unexpected temp files created in system /tmp: {new_tmp}"

        # D. Logs
        _assert_clean("captured_logs", caplog.text)

        # E. HTTP responses (422, health, status, remote-access, subscription-links, general /sub, cross-device /sub)
        for idx, body_text in enumerate(http_responses_to_scan):
            _assert_clean(f"http_response[{idx}]", body_text)

        # F. SSE streams
        for idx, sse_text in enumerate(sse_streams_to_scan):
            _assert_clean(f"sse_stream[{idx}]", sse_text)

        # G. Generation pruning retains bounded count (<= 10) while protecting active generation
        ra_store = store.remote_access
        active_gen = ra_store.load_active_record()["active_generation"]
        for i in range(12):
            gid = f"gen-202601010000{i:02d}-{i:08x}"
            ra_store.stage_generation(gid, {"singbox": "{}", "clash": "proxies: []", "surge": "[General]"}, config=ra_store.load_draft())
        ra_store.prune_generations(keep=10)
        remaining = [p.name for p in ra_store.generations_dir.iterdir() if p.is_dir()]
        assert active_gen in remaining
        assert len(remaining) <= 11  # keep=10 + active if outside tail
    finally:
        _stop_patches(patches)


def test_clash_validator_uses_private_secrets_tmp_and_cleans_up(tmp_path: Path):
    """Verify _validate_clash never writes to system /tmp and always cleans SECRETS_DIR/tmp/."""
    env = _build_managed_env(tmp_path)
    settings = env["settings"]
    seen_file = tmp_path / "seen.txt"
    fake_mh = tmp_path / "fake-mh"
    fake_mh.write_text(
        f"#!/bin/sh\n"
        f"d=\"\"\n"
        f"while [ $# -gt 0 ]; do if [ \"$1\" = \"-d\" ]; then d=\"$2\"; shift 2; continue; fi; shift; done\n"
        f"stat -f '%Lp' \"$d/config.yaml\" 2>/dev/null || stat -c '%a' \"$d/config.yaml\" > /dev/null\n"
        f"printf '%s' \"$d\" > {str(seen_file)!r}\n"
        f"echo 'test is successful'\n",
        encoding="utf-8",
    )
    fake_mh.chmod(0o755)
    settings_mh = Settings(**{**settings.__dict__, "mihomo_bin": str(fake_mh)})
    yaml_cfg = f"proxies:\n  - {{name: p1, type: trojan, server: a.example.test, port: 443, password: {SYNTH_CRED}}}\nproxy-groups: []\nrules: []\n"

    status, _ = _validate_clash(yaml_cfg, settings_mh)
    assert status == "ok"
    used_dir = Path(seen_file.read_text(encoding="utf-8"))
    assert used_dir.is_relative_to(settings.secrets_dir / "tmp")
    assert not used_dir.exists()
    assert list((settings.secrets_dir / "tmp").iterdir()) == []


def test_post_migration_disablement_keeps_private_isolation_and_revocations(tmp_path: Path):
    """Once migrated to private artifact isolation, disabling remote access never reverts to /data/live/rendered."""
    env = _build_managed_env(tmp_path)
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        r_pub1 = client.post(
            "/api/publish/apply",
            json={"message": "Enable RA", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_pub1.text) if ev == "result")["applied"] is True
        assert store.remote_access.is_migrated() is True

        # Disable remote access and publish clean transition
        dis_payload = _sample_enabled_payload(revision=1)
        dis_payload["enabled"] = False
        assert client.put("/api/remote-access", json=dis_payload, headers=headers).status_code == 200
        r_pub2 = client.post(
            "/api/publish/apply",
            json={"message": "Disable RA", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_pub2.text) if ev == "result")["applied"] is True
        assert store.is_remote_access_enabled() is False
        assert store.remote_access.is_migrated() is True

        # Subsequent normal publish while disabled MUST still keep artifacts strictly in SECRETS_DIR
        policy = store.read_draft_policy()
        policy["routes"].insert(0, {"tag": "post-disable", "domain": ["post-disable.example.test"], "to": "DIRECT"})
        store.write_draft_policy(policy)
        r_pub3 = client.post(
            "/api/publish/apply",
            json={"message": "Post-disable publish", "check_remote": False, "check_router": False, "reload_gateway": False},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_pub3.text) if ev == "result")["applied"] is True
        assert store.load_live_manifest()["artifact_storage"] == "private"
        assert not (store.live_dir / "rendered").exists()
        assert not (store.live_dir / "artifacts").exists()
        for bdir in store.backups_dir.iterdir():
            assert not (bdir / "rendered").exists()
            assert not (bdir / "artifacts").exists()
    finally:
        _stop_patches(patches)


def test_native_agent_driver_remote_access_uds_wire_contract(tmp_path: Path):
    """Verify NativeAgentDriver.get_remote_access_status & apply_config_detailed over a real UDS socket."""
    import http.server
    import socketserver
    import threading

    sock_dir = Path(tempfile.mkdtemp(prefix="pg-ra-uds-"))
    sock_path = sock_dir / "ctl.sock"
    received: list[dict[str, Any]] = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            if self.headers.get("Authorization") != f"Bearer {CTL_SECRET}":
                self.send_response(401)
                self.end_headers()
                return
            if self.path == "/v1/remote-access/status":
                body = json.dumps(
                    {
                        "ok": True,
                        "contract_version": "phase1a",
                        "managed_remote_access_supported": True,
                        "ready": True,
                        "generation": "gen-20261214010101-11223344",
                        "active_sha256": "a" * 64,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            if self.headers.get("Authorization") != f"Bearer {CTL_SECRET}":
                self.send_response(401)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            received.append({"path": self.path, "body": payload})
            cand_sha = hashlib.sha256(payload["config_json"].encode("utf-8")).hexdigest()
            resp = json.dumps(
                {
                    "ok": True,
                    "applied": True,
                    "rolled_back": False,
                    "active_sha256": cand_sha,
                    "generation": payload.get("generation", ""),
                    "applied_at": "2026-12-14T01:01:01Z",
                    "pid": 4242,
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(resp)

    class _UnixServer(socketserver.UnixStreamServer):
        pass

    server = _UnixServer(str(sock_path), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        drv = NativeAgentDriver(
            "http://127.0.0.1:9095",
            control_socket=str(sock_path),
            control_token=CTL_SECRET,
        )
        assert drv.is_uds_transport is True
        st = drv.get_remote_access_status()
        assert st["ok"] is True and st["managed_remote_access_supported"] is True

        res = drv.apply_config_detailed(
            '{"outbounds":[{"type":"direct"}],"route":{"final":"direct"}}',
            commit_sha="ra:gen-20261214010101-55667788",
            generation="gen-20261214010101-55667788",
            expected_active_sha256="a" * 64,
            managed_remote_access=True,
            revoked_users=["ra-u-revoked"],
        )
        assert res["ok"] is True and res["applied"] is True
        assert res["generation"] == "gen-20261214010101-55667788"
        assert received[-1]["body"]["managed_remote_access"] is True
        assert received[-1]["body"]["revoked_users"] == ["ra-u-revoked"]

        # HTTP-only NativeAgentDriver MUST refuse get_remote_access_status with RA_UDS_TRANSPORT_REQUIRED
        http_drv = NativeAgentDriver("http://127.0.0.1:9095", control_socket="", control_url="http://192.0.2.20:9099", control_token=CTL_SECRET)
        assert http_drv.is_uds_transport is False
        st_http = http_drv.get_remote_access_status()
        assert st_http["ok"] is False and st_http["error_code"] == "RA_UDS_TRANSPORT_REQUIRED"
    finally:
        server.shutdown()
        server.server_close()
        sock_path.unlink(missing_ok=True)
        sock_dir.rmdir()


# ---------------- 6. R1-Review Adversarial Regression Tests (Defects ①–⑦, ⑨) ----------------


def test_r1_defect1_fail_closed_lock_all_apis_ws_and_migration_history(tmp_path: Path):
    """Defect ① (P0): Clearing ADMIN_TOKEN locks ALL /api/* & WS (including subscription-links & settings)
    and stays locked whenever remote access was ever enabled, active, or migrated.
    """
    from starlette.websockets import WebSocketDisconnect

    work = tmp_path / "d1"
    env = _build_managed_env(work)
    app, client, headers = env["app"], env["client"], env["headers"]
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        # Activate remote access cleanly
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        r_pub = client.post(
            "/api/publish/apply",
            json={"message": "Activate RA", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_pub.text) if ev == "result")["applied"] is True

        # Scenario A: Restart with ADMIN_TOKEN="" while active -> ALL /api/* & WS must fail-closed 403 / 1008!
        locked = _build_managed_env(work, admin_token="")
        lc = locked["client"]
        assert lc.get("/health").status_code == 200
        for method, path, body in [
            ("GET", "/api/remote-access", None),
            ("GET", "/api/nodes/subscription-links?reveal=true", None),
            ("GET", "/api/settings", None),
            ("PUT", "/api/settings", {"gateway_driver": "legacy_ssh"}),
            ("GET", "/api/settings/gateway/overlay", None),
            ("PUT", "/api/settings/gateway/overlay", {"mixed_port": 7890}),
            ("GET", "/api/policy", None),
            ("GET", "/api/nodes", None),
            ("GET", "/api/auth/status", None),
            ("POST", "/api/publish/preview", {"check_remote": False, "check_router": True}),
            ("POST", "/api/publish/apply", {"check_remote": False, "check_router": True}),
        ]:
            resp = lc.request(method, path, json=body)
            assert resp.status_code == 403, f"expected 403 for {method} {path}, got {resp.status_code}: {resp.text}"
            assert resp.json()["code"] == "RA_ADMIN_AUTH_MISSING"
            assert "general-sub-token-001" not in resp.text

        # WebSocket /ws/connections MUST close with 1008 RA_ADMIN_AUTH_MISSING
        with pytest.raises(WebSocketDisconnect) as ws_exc:
            with lc.websocket_connect("/ws/connections"):
                pass
        assert ws_exc.value.code == 1008

        # Scenario B: Disable RA cleanly (draft.enabled=False, active.enabled=False, migrated=True),
        # then restart with ADMIN_TOKEN="" -> MUST STILL BE FAIL-CLOSED LOCKED due to migrated=True!
        dis = _sample_enabled_payload(revision=1)
        dis["enabled"] = False
        assert client.put("/api/remote-access", json=dis, headers=headers).status_code == 200
        r_dis = client.post(
            "/api/publish/apply",
            json={"message": "Disable RA cleanly", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_dis.text) if ev == "result")["applied"] is True
        assert app.state.store.remote_access.load_active().enabled is False
        assert app.state.store.remote_access.load_draft().enabled is False
        assert app.state.store.remote_access.is_migrated() is True

        locked_migrated = _build_managed_env(work, admin_token="")
        lmc = locked_migrated["client"]
        assert lmc.get("/api/remote-access").status_code == 403
        assert lmc.get("/api/nodes/subscription-links?reveal=true").status_code == 403
        assert lmc.get("/api/settings").status_code == 403
        assert lmc.get("/api/nodes/subscription-links?reveal=true").json()["code"] == "RA_ADMIN_AUTH_MISSING"
    finally:
        _stop_patches(patches)


def test_r1_defect2_emergency_disable_sentinel_proxy_sub_isolation_and_concurrent_switch(tmp_path: Path):
    """Defect ② (P0):
    - Emergency disable rejects proxy headers & requires host-local one-time sentinel file (consumed on use);
    - After emergency disable, general/legacy/device /sub CANNOT fall back to old managed gateway/device configs;
    - Concurrent first-time enablement switch never leaks managed credentials to general /sub readers;
    - Manifest/active generation mismatch fails closed with 503.
    """
    import threading

    work = tmp_path / "d2"
    env = _build_managed_env(work)
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        # Activate RA and issue device token
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        r_pub = client.post(
            "/api/publish/apply",
            json={"message": "Enable v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_pub.text) if ev == "result")["applied"] is True
        mbp_tok = client.post(
            "/api/remote-access/grants/grant-mbp/tokens",
            json={"target": "clash", "expires_in_days": 7},
            headers=headers,
        ).json()["token"]
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 200

        # Restart with ADMIN_TOKEN="" to enter Fail-Closed lock
        locked = _build_managed_env(work, admin_token="")
        lc = locked["client"]
        sentinel_path = locked["secrets_dir"] / "remote-access" / "emergency_disable.token"
        sentinel_val = "synth-local-sentinel-9876543210abcdef"

        # Without sentinel file -> 403
        assert lc.post("/api/remote-access/emergency-disable", json={"confirm": True, "sentinel_token": sentinel_val}).status_code == 403

        # Write host-local sentinel file (0600)
        sentinel_path.write_text(sentinel_val, encoding="utf-8")
        sentinel_path.chmod(0o600)

        # Any reverse-proxy header MUST be rejected 403 WITHOUT consuming sentinel!
        for hdr_name, hdr_val in [
            ("X-Forwarded-For", "127.0.0.1"),
            ("X-Real-IP", "127.0.0.1"),
            ("Forwarded", "for=127.0.0.1"),
            ("Via", "1.1 caddy"),
            ("X-Forwarded-Host", "panel.example.test"),
            ("X-Forwarded-Proto", "https"),
            ("X-Forwarded-For", ""),
        ]:
            r_px = lc.post(
                "/api/remote-access/emergency-disable",
                json={"confirm": True, "sentinel_token": sentinel_val},
                headers={hdr_name: hdr_val},
            )
            assert r_px.status_code == 403, f"expected 403 for proxy header {hdr_name}"
        assert sentinel_path.exists()

        # Wrong sentinel -> 403 without consuming file
        assert lc.post("/api/remote-access/emergency-disable", json={"confirm": True, "sentinel_token": "wrong-sentinel-value-0000"}).status_code == 403
        assert sentinel_path.exists()

        # Direct loopback + valid sentinel succeeds once and immediately deletes sentinel
        r_ok = lc.post(
            "/api/remote-access/emergency-disable",
            json={"confirm": True},
            headers={"X-Emergency-Disable-Token": sentinel_val},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["emergency_disabled"] is True
        assert r_ok.json()["revoked_token_count"] >= 1
        assert not sentinel_path.exists()

        # Replay of consumed sentinel -> 403
        assert lc.post(
            "/api/remote-access/emergency-disable",
            json={"confirm": True, "sentinel_token": sentinel_val},
        ).status_code == 403

        # Post-emergency-disable: general /sub, legacy /sub, AND old device token MUST ALL be blocked (403), NEVER 200!
        for path in [
            "/sub?token=general-sub-token-001&target=singbox",
            "/sub?token=general-sub-token-001&target=clash&device=mbp",
            "/sub?token=general-sub-token-001&target=clash",
            "/legacy-prefix-001/share/file/proxy-config?target=singbox",
            "/legacy-prefix-001/share/file/proxy-config?target=clash&device=mbp",
            "/legacy-prefix-001/share/file/proxy-config?target=clash",
            f"/sub?token={mbp_tok}&target=clash&device=mbp",
        ]:
            r_blk = lc.get(path)
            assert r_blk.status_code == 403, f"expected 403 after emergency-disable for {path}, got {r_blk.status_code}"

        # Direct store reads also refuse emergency-disabled private generation
        assert locked["app"].state.store.get_live_rendered("singbox") is None
        assert locked["app"].state.store.verified_artifact("singbox") is None

        # Restore ADMIN_TOKEN and publish clean disabled generation -> unlocks base clash (singbox & legacy device stay 403!)
        restored = _build_managed_env(work, admin_token=ADMIN_SECRET)
        rc, rh = restored["client"], restored["headers"]
        r_clean = rc.post(
            "/api/publish/apply",
            json={"message": "Clean post-emergency", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=rh,
        )
        assert next(d for ev, d in _parse_sse(r_clean.text) if ev == "result")["applied"] is True
        assert rc.get("/sub?token=general-sub-token-001&target=clash").status_code == 200
        assert rc.get("/sub?token=general-sub-token-001&target=singbox").status_code == 403
        assert rc.get("/legacy-prefix-001/share/file/proxy-config?target=singbox").status_code == 403
        assert rc.get("/legacy-prefix-001/share/file/proxy-config?target=clash&device=mbp").status_code == 403
        # Old revoked device token MUST remain rejected even after clean publish!
        assert rc.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 403

        # Local CLI helper smoke test
        cli_res = run_local_emergency_disable_cli(restored["secrets_dir"])
        assert cli_res["ok"] is True and cli_res["enabled"] is False and cli_res["emergency_disabled"] is True
        assert restored["app"].state.store.remote_access.load_active_record()["emergency_disabled"] is True
    finally:
        _stop_patches(patches)

    # Part C: Concurrent first-time enablement switch MUST NEVER leak SYNTH_CRED to general /sub readers!
    c_env = _build_managed_env(tmp_path / "d2_conc")
    c_app, c_client, c_headers = c_env["app"], c_env["client"], c_env["headers"]
    c_store = c_app.state.store
    # Publish initial unmigrated public live artifacts
    r_pub0 = c_client.post(
        "/api/publish/apply",
        json={"message": "Initial public", "check_remote": False, "check_router": False, "reload_gateway": False},
        headers=c_headers,
    )
    assert next(d for ev, d in _parse_sse(r_pub0.text) if ev == "result")["applied"] is True
    assert c_client.get("/sub?token=general-sub-token-001&target=singbox").status_code == 200

    # Stage a private managed generation containing SYNTH_CRED
    ra_cfg = RemoteAccessConfigV1(**{k: v for k, v in _sample_enabled_payload(revision=0).items() if k != "expected_revision"})
    gen_id = "gen-20261214090000-cafebabe"
    private_rendered = {
        "singbox": json.dumps({"inbounds": [{"tag": "ra-main", "users": [{"name": "ra-u-mbp", "password": SYNTH_CRED}]}]}),
        "clash": "proxies: []\nproxy-groups: []\nrules: []\n",
        "surge": "[General]\n",
        "device:mbp:clash": f"proxies:\n  - {{name: ra, password: {SYNTH_CRED}}}\n",
    }
    gen_index = c_store.remote_access.stage_generation(gen_id, private_rendered, config=ra_cfg)
    sbox_sha = hashlib.sha256(private_rendered["singbox"].encode("utf-8")).hexdigest()
    pol_yaml = c_store.read_draft_yaml()
    pol_rules = c_store.read_draft_policy()

    stop_evt = threading.Event()
    leaks: list[str] = []
    errors: list[str] = []

    def _reader_loop() -> None:
        with TestClient(c_app) as tc:
            while not stop_evt.is_set():
                for url in (
                    "/sub?token=general-sub-token-001&target=singbox",
                    "/sub?token=general-sub-token-001&target=clash&device=mbp",
                ):
                    resp = tc.get(url)
                    if SYNTH_CRED in resp.text:
                        leaks.append(f"{url} status={resp.status_code}")
                    if resp.status_code not in (200, 403):
                        errors.append(f"{url} unexpected status={resp.status_code}")

    threads = [threading.Thread(target=_reader_loop) for _ in range(4)]
    for t in threads:
        t.start()
    try:
        # Atomically switch under live_lock (matching validator.py commit path)
        with c_store.live_lock:
            c_store.remote_access.activate_generation(ra_cfg, generation=gen_id, active_sha256=sbox_sha)
            c_store.commit_private_live_atomic(
                pol_yaml,
                pol_rules,
                gen_index,
                "ra:concurrent-test",
                remote_access_meta={
                    "enabled": True,
                    "generation": gen_id,
                    "grant_count": len(ra_cfg.grants),
                },
            )
    finally:
        stop_evt.set()
        for t in threads:
            t.join(timeout=5)

    assert leaks == [], f"Secret leaked during concurrent enablement switch: {leaks}"
    assert errors == [], f"Unexpected statuses during concurrent switch: {errors}"
    assert c_client.get("/sub?token=general-sub-token-001&target=singbox").status_code == 403
    assert c_client.get("/sub?token=general-sub-token-001&target=clash&device=mbp").status_code == 403

    # Generation mismatch between live manifest and active.json -> fail-closed 503
    manifest = c_store.load_live_manifest()
    manifest["private_generation"] = "gen-20261214090000-00000000"
    (c_store.live_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    r_mm = c_client.get("/sub?token=general-sub-token-001&target=clash")
    assert r_mm.status_code == 503


def test_r1_defect3_readonly_sub_never_reconciles_and_apply_in_progress_guard(tmp_path: Path):
    """Defect ③ (P1 Python):
    - Unauthenticated and authenticated /sub NEVER invoke reconcile_pending_intent or query gateway status;
    - reconcile_pending_intent refuses to commit while gateway apply_in_progress=True or generation mismatches.
    """
    env = _build_managed_env(tmp_path / "d3")
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        r_pub = client.post(
            "/api/publish/apply",
            json={"message": "v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_pub.text) if ev == "result")["applied"] is True
        mbp_tok = client.post(
            "/api/remote-access/grants/grant-mbp/tokens",
            json={"target": "clash", "expires_in_days": 7},
            headers=headers,
        ).json()["token"]
        gen1 = store.remote_access.load_active_record()["active_generation"]

        # Plant a pending intent for a candidate generation
        cand_gen = "gen-20261214101010-deadbeef"
        cand_sha = "c" * 64
        store.remote_access.save_intent(
            {
                "intent_id": "int-test-readonly-1",
                "status": "pending",
                "generation": cand_gen,
                "candidate_sha256": cand_sha,
                "previous_generation": gen1,
                "previous_sha256": gw.active_sha256,
                "gateway_previous_generation": gen1,
                "gateway_previous_sha256": gw.active_sha256,
            }
        )

        # /sub reads (unauthenticated, general token, device token) MUST NEVER query gateway or mutate intent!
        gw.status_calls = 0
        assert client.get("/sub?target=clash").status_code == 401
        assert client.get("/sub?token=general-sub-token-001&target=clash").status_code == 200
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 503
        assert gw.status_calls == 0
        assert store.remote_access.load_intent()["status"] == "pending"
        assert store.remote_access.load_active_record()["active_generation"] == gen1

        # While gateway reports apply_in_progress=True, reconcile_pending_intent MUST stay uncertain (never commit!)
        gw.apply_in_progress = True
        gw.generation = cand_gen
        gw.active_sha256 = cand_sha
        rec_prog = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec_prog["status"] == "uncertain" and rec_prog["reconciled"] is False
        assert store.remote_access.load_active_record()["active_generation"] == gen1

        # Even when apply_in_progress=False, empty/mismatched generation with same SHA MUST NOT commit!
        gw.apply_in_progress = False
        gw.generation = ""
        rec_nog = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec_nog["status"] == "uncertain" and rec_nog["reconciled"] is False
        assert store.remote_access.load_active_record()["active_generation"] == gen1
    finally:
        _stop_patches(patches)


def test_r1_defect4_first_publish_undelivered_recovers_and_post_disable_reenable_no_409(tmp_path: Path):
    """Defect ④ (P1):
    - First managed publish dropped before reaching gateway cleanly reconciles to 'aborted' (not permanent uncertain);
    - Offline publish after disabling RA does NOT cause 409 expected_active_sha256 deadlock upon re-enabling.
    """
    env = _build_managed_env(tmp_path / "d4")
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    # Gateway initially runs non-RA bootstrap config (non-empty active_sha256, empty generation)
    bootstrap_sha = "b" * 64
    gw.active_sha256 = bootstrap_sha
    gw.generation = ""
    patches = _bind_fake_gateway(app, gw)
    try:
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200

        # Part A1: First publish drops BEFORE reaching gateway and gateway briefly goes offline -> enters uncertain,
        # then once gateway is reachable again at bootstrap_sha + generation=="", reconcile cleanly aborts & unlocks!
        gw.apply_mode = "transport_drop_before_apply_offline"
        r_drop = client.post(
            "/api/publish/apply",
            json={"message": "First drop offline", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_drop = next(d for ev, d in _parse_sse(r_drop.text) if ev == "result")
        assert res_drop["applied"] is False
        intent = store.remote_access.load_intent()
        assert intent["status"] == "uncertain"
        assert intent["gateway_previous_sha256"] == bootstrap_sha
        assert intent["gateway_first_managed"] is True

        # Gateway comes back online still at bootstrap_sha with generation=="" -> cleanly aborts & unlocks!
        gw.reachable = True
        rec = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec["status"] == "aborted" and rec["reconciled"] is True
        assert store.remote_access.load_intent()["status"] == "aborted"

        # Part A2: First publish drops while gateway stays reachable -> auto-aborts immediately without getting stuck!
        gw.apply_mode = "transport_drop_before_apply"
        r_drop2 = client.post(
            "/api/publish/apply",
            json={"message": "First drop reachable", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_drop2.text) if ev == "result")["applied"] is False
        assert store.remote_access.load_intent()["status"] == "aborted"

        # Now publish succeeds normally!
        gw.apply_mode = "ok"
        r_ok = client.post(
            "/api/publish/apply",
            json={"message": "First real apply", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_ok.text) if ev == "result")["applied"] is True
        assert gw.generation.startswith("gen-")

        # Part B: Disable RA cleanly -> do an OFFLINE publish -> re-enable RA -> NO 409 deadlock!
        dis = _sample_enabled_payload(revision=1)
        dis["enabled"] = False
        assert client.put("/api/remote-access", json=dis, headers=headers).status_code == 200
        r_dis = client.post(
            "/api/publish/apply",
            json={"message": "Disable", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_dis.text) if ev == "result")["applied"] is True
        gw_sha_at_disable = gw.active_sha256

        # Offline publish while disabled diverges local active_sha256 from gateway's real active_sha256!
        pol = store.read_draft_policy()
        pol["routes"].insert(0, {"tag": "offline-change", "domain": ["offline.example.test"], "to": "DIRECT"})
        store.write_draft_policy(pol)
        r_off = client.post(
            "/api/publish/apply",
            json={"message": "Offline while disabled", "check_remote": False, "check_router": False, "reload_gateway": False},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_off.text) if ev == "result")["applied"] is True
        assert gw.active_sha256 == gw_sha_at_disable
        assert store.remote_access.load_active_record()["active_sha256"] != gw_sha_at_disable

        # Re-enable RA and publish -> backend reads REAL gateway SHA (gw_sha_at_disable) for CAS -> succeeds (NO 409)!
        reen = _sample_enabled_payload(revision=2)
        assert client.put("/api/remote-access", json=reen, headers=headers).status_code == 200
        r_re = client.post(
            "/api/publish/apply",
            json={"message": "Re-enable after offline", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_re = next(d for ev, d in _parse_sse(r_re.text) if ev == "result")
        assert res_re["passed"] is True and res_re["applied"] is True
        assert gw.applied_configs[-1]["expected_active_sha256"] == gw_sha_at_disable
    finally:
        _stop_patches(patches)


def test_r1_defect5_uncertain_plus_revoke_convergent_recovery_breaks_deadlock(tmp_path: Path):
    """Defect ⑤ (P1): Dropping response after gateway applied -> uncertain -> revoking grant does NOT deadlock:
    reconciliation refuses to resurrect revoked candidate, while manual convergent publish pushes revoked_users
    + clean config and clears uncertain cleanly.
    """
    env = _build_managed_env(tmp_path / "d5")
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        r_v1 = client.post(
            "/api/publish/apply",
            json={"message": "v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_v1.text) if ev == "result")["applied"] is True
        phone_tok = client.post(
            "/api/remote-access/grants/grant-phone/tokens",
            json={"target": "clash", "expires_in_days": 7},
            headers=headers,
        ).json()["token"]
        mbp_tok = client.post(
            "/api/remote-access/grants/grant-mbp/tokens",
            json={"target": "clash", "expires_in_days": 7},
            headers=headers,
        ).json()["token"]

        # Trigger v2 where gateway actually applies v2 (still containing grant-mbp) but response drops & gateway is momentarily unreachable -> uncertain!
        pol = store.read_draft_policy()
        pol["routes"].insert(0, {"tag": "v2-drop", "domain": ["v2-drop.example.test"], "to": "DIRECT"})
        store.write_draft_policy(pol)
        gw.apply_mode = "transport_drop_after_apply_offline"
        r_v2 = client.post(
            "/api/publish/apply",
            json={"message": "v2 dropped", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_v2.text) if ev == "result")["applied"] is False
        assert store.remote_access.load_intent()["status"] == "uncertain"

        # Admin revokes grant-mbp while uncertain, then gateway comes back online!
        r_rev = client.post("/api/remote-access/grants/grant-mbp/revoke", json={"reason": "compromised"}, headers=headers)
        assert r_rev.status_code == 200
        gw.reachable = True

        # Reconcile MUST refuse to commit candidate v2 because it contains revoked grant-mbp!
        rec = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec["status"] == "uncertain" and rec["error_code"] == "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"

        # Auto-publish (use_active_remote_access=True) MUST still be blocked while uncertain
        auto_cb = _make_auto_publish_callback(app.state)
        auto_res = asyncio.run(auto_cb({"id": "s1", "name": "AutoSub"}))
        assert auto_res is not None and auto_res["applied"] is False
        assert auto_res["error_code"] == "RA_PUBLISH_UNCERTAIN_LOCKED"

        # Admin runs manual convergent recovery publish (draft already has grant-mbp disabled by revoke_grant!)
        gw.apply_mode = "ok"
        r_conv = client.post(
            "/api/publish/apply",
            json={"message": "Convergent recovery", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_conv = next(d for ev, d in _parse_sse(r_conv.text) if ev == "result")
        assert res_conv["passed"] is True and res_conv["applied"] is True
        assert store.remote_access.load_intent()["status"] == "committed"
        assert "ra-u-mbp" in gw.revoked_users
        # Phone works again; revoked mbp stays permanently blocked!
        assert client.get(f"/sub?token={phone_tok}&target=clash&device=phone").status_code == 200
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 403
    finally:
        _stop_patches(patches)


def test_r1_defect6_reapply_enforces_uds_uncertain_lock_and_exact_digest(tmp_path: Path):
    """Defect ⑥ (P1): reapply_live blocks HTTP transport and uncertain lock BEFORE sending any secret bytes,
    and rejects gateway SHA/generation mismatch instead of marking success.
    """
    work = tmp_path / "d6"
    env = _build_managed_env(work)
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        r_pub = client.post(
            "/api/publish/apply",
            json={"message": "v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_pub.text) if ev == "result")["applied"] is True
        live_sha = store.load_live_manifest()["commit_sha"]

        # Case A: Switch to HTTP driver -> reapply MUST block 409 RA_UDS_TRANSPORT_REQUIRED with ZERO validate/apply calls!
        http_env = _build_managed_env(
            work,
            gateway_driver="native_agent",
            ctl_socket="",
            ctl_url="http://192.0.2.20:9099",
        )
        gw.validate_calls = 0
        gw.apply_calls = 0
        r_http = http_env["client"].post(f"/api/publish/reapply?sha={live_sha}", headers=http_env["headers"])
        assert r_http.status_code == 409
        assert "RA_UDS_TRANSPORT_REQUIRED" in r_http.text
        assert gw.validate_calls == 0 and gw.apply_calls == 0

        # Case B: Under UDS with uncertain intent -> reapply MUST block 409 RA_PUBLISH_UNCERTAIN_LOCKED with ZERO calls!
        store.remote_access.save_intent({"status": "uncertain", "generation": "gen-20990101000000-11112222"})
        gw.validate_calls = 0
        gw.apply_calls = 0
        r_unc = client.post(f"/api/publish/reapply?sha={live_sha}", headers=headers)
        assert r_unc.status_code == 409
        assert "RA_PUBLISH_UNCERTAIN_LOCKED" in r_unc.text
        assert gw.validate_calls == 0 and gw.apply_calls == 0

        # Case C: Clean intent, but gateway returns wrong active_sha256 -> reapply MUST report ok=False + RA_GATEWAY_DIGEST_MISMATCH!
        store.remote_access.save_intent({"status": "clean"})
        gw.apply_mode = "mismatch_sha"
        r_mm = client.post(f"/api/publish/reapply?sha={live_sha}", headers=headers)
        assert r_mm.status_code == 200
        mm_body = r_mm.json()
        assert mm_body["ok"] is False
        assert mm_body["error_code"] == "RA_GATEWAY_DIGEST_MISMATCH"
        assert "RA_GATEWAY_DIGEST_MISMATCH" in str(mm_body.get("error") or "")
    finally:
        _stop_patches(patches)


def test_r1_defect7_history_rollback_never_activates_unpublished_ra_draft(tmp_path: Path):
    """Defect ⑦ (P1): History rollback with auto_publish=True MUST use active RA config and NEVER activate draft."""
    env = _build_managed_env(tmp_path / "d7")
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        # Case A: Publish v1 & v2 while RA active.enabled=False, then save an unpublished draft with enabled=True
        r1 = client.post(
            "/api/publish/apply",
            json={"message": "pub v1", "check_remote": False, "check_router": False, "reload_gateway": False},
            headers=headers,
        )
        sha_v1 = next(d for ev, d in _parse_sse(r1.text) if ev == "result")["commit_sha"]
        pol = store.read_draft_policy()
        pol["routes"].insert(0, {"tag": "v2", "domain": ["v2.example.test"], "to": "DIRECT"})
        store.write_draft_policy(pol)
        r2 = client.post(
            "/api/publish/apply",
            json={"message": "pub v2", "check_remote": False, "check_router": False, "reload_gateway": False},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r2.text) if ev == "result")["applied"] is True

        # Save unpublished RA draft (enabled=True)
        draft_payload = _sample_enabled_payload(revision=0)
        draft_payload["fqdn"] = "unpublished-draft.example.test"
        assert client.put("/api/remote-access", json=draft_payload, headers=headers).status_code == 200
        assert store.remote_access.load_draft().enabled is True
        assert store.remote_access.load_active().enabled is False

        # Rollback history to sha_v1 with auto_publish=True -> MUST NOT activate unpublished RA draft!
        r_rb = client.post(
            f"/api/history/{sha_v1}/rollback",
            json={"auto_publish": True, "reload_gateway": False},
            headers=headers,
        )
        assert r_rb.status_code == 200
        assert store.remote_access.load_active().enabled is False
        assert store.remote_access.load_draft().enabled is True
        assert store.remote_access.load_draft().fqdn == "unpublished-draft.example.test"

        # Case B: Activate RA (home.example.test), publish v3 & v4, save draft with new FQDN, rollback to v3 -> active FQDN unchanged!
        draft_enabled = _sample_enabled_payload(revision=1)
        assert client.put("/api/remote-access", json=draft_enabled, headers=headers).status_code == 200
        r3 = client.post(
            "/api/publish/apply",
            json={"message": "ra v3", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        sha_v3 = next(d for ev, d in _parse_sse(r3.text) if ev == "result")["commit_sha"]
        pol = store.read_draft_policy()
        pol["routes"].insert(0, {"tag": "v4", "domain": ["v4.example.test"], "to": "DIRECT"})
        store.write_draft_policy(pol)
        r4 = client.post(
            "/api/publish/apply",
            json={"message": "ra v4", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r4.text) if ev == "result")["applied"] is True

        draft_v5 = _sample_enabled_payload(revision=2)
        draft_v5["fqdn"] = "never-activate-me.example.test"
        assert client.put("/api/remote-access", json=draft_v5, headers=headers).status_code == 200

        r_rb2 = client.post(
            f"/api/history/{sha_v3}/rollback",
            json={"auto_publish": True, "reload_gateway": True},
            headers=headers,
        )
        assert r_rb2.status_code == 200
        assert store.remote_access.load_active().fqdn == "home.example.test"
        assert store.remote_access.load_draft().fqdn == "never-activate-me.example.test"
    finally:
        _stop_patches(patches)


def test_r1_defect9_uvicorn_access_formatter_preserves_5tuple_and_redacts_secrets():
    """Defect ⑨ (P1): SecretRedactingLogFilter preserves uvicorn.access 5-tuple record.args and dict args
    so uvicorn.logging.AccessFormatter never crashes while redacting query tokens and secrets.
    """
    from uvicorn.logging import AccessFormatter

    filt = SecretRedactingLogFilter(lambda: [SYNTH_CRED, SYNTH_TOKEN])

    # 1. Real uvicorn.access 5-tuple record
    rec = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname="uvicorn",
        lineno=1,
        msg='%s - "%s %s HTTP/%s" %d',
        args=("127.0.0.1:54321", "GET", f"/sub?token={SYNTH_TOKEN}&target=clash&device=mbp", "1.1", 200),
        exc_info=None,
    )
    assert filt.filter(rec) is True
    assert isinstance(rec.args, tuple) and len(rec.args) == 5
    assert rec.args[4] == 200

    fmt = AccessFormatter('%(client_addr)s - "%(request_line)s" %(status_code)s', use_colors=False)
    rendered = fmt.format(rec)
    assert SYNTH_TOKEN not in rendered
    assert "/sub?token=***&target=clash&device=mbp" in rendered
    assert "200" in rendered

    # 2. Dict-style printf record with sensitive & numeric placeholders
    rec_dict = logging.LogRecord(
        name="policy-panel",
        level=logging.WARNING,
        pathname="app",
        lineno=1,
        msg="path=%(url)s password=%(pw)s status=%(code)d raw=Bearer " + SYNTH_CRED,
        args={"url": f"/sub?token={SYNTH_TOKEN}", "pw": SYNTH_CRED, "code": 403},
        exc_info=None,
    )
    assert filt.filter(rec_dict) is True
    assert isinstance(rec_dict.args, dict) and set(rec_dict.args.keys()) == {"url", "pw", "code"}
    out = rec_dict.getMessage()
    assert SYNTH_TOKEN not in out and SYNTH_CRED not in out
    assert "path=/sub?token=***" in out
    assert "password=***" in out
    assert "status=403" in out
    assert "raw=Bearer ***" in out


# ---------------- 7. R2-Review Adversarial Closure Tests (Defects 1–6) ----------------


def test_r2_defect1_ever_enabled_lock_and_pre_branch_uncertain_reapply_guard(tmp_path: Path):
    """R2 Defect 1 (P0):
    First enablement drops into uncertain while migrated=False -> ever_enabled=True is ALREADY persisted.
    Disabling draft and clearing ADMIN_TOKEN MUST still Fail-Closed lock ALL /api/* endpoints;
    and reapply against historical public live MUST be rejected 409 RA_PUBLISH_UNCERTAIN_LOCKED!
    """
    work = tmp_path / "r2_d1"
    env = _build_managed_env(work)
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        # Step 1: Publish historical public live while unmigrated
        r_pub0 = client.post(
            "/api/publish/apply",
            json={"message": "Initial public", "check_remote": False, "check_router": False, "reload_gateway": False},
            headers=headers,
        )
        res0 = next(d for ev, d in _parse_sse(r_pub0.text) if ev == "result")
        assert res0["applied"] is True
        public_sha = res0["commit_sha"]
        assert store.load_live_manifest().get("artifact_storage", "public") != "private"

        # Step 2: Enable RA draft, trigger first publish where gateway applies then drops offline -> uncertain!
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        gw.apply_mode = "transport_drop_after_apply_offline"
        r_first = client.post(
            "/api/publish/apply",
            json={"message": "First enable dropped", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_first.text) if ev == "result")["applied"] is False
        assert store.remote_access.load_intent()["status"] == "uncertain"
        assert store.remote_access.is_migrated() is False
        assert store.remote_access.is_ever_enabled() is True

        # Step 3: Disable draft! Historical public live is still on disk and migrated is still False.
        dis_draft = _sample_enabled_payload(revision=1)
        dis_draft["enabled"] = False
        assert client.put("/api/remote-access", json=dis_draft, headers=headers).status_code == 200
        assert store.remote_access.is_draft_enabled() is False

        # Check A: reapply against historical public live MUST fail 409 RA_PUBLISH_UNCERTAIN_LOCKED with ZERO gateway calls!
        gw.validate_calls = 0
        gw.apply_calls = 0
        r_reapply = client.post(f"/api/publish/reapply?sha={public_sha}", headers=headers)
        assert r_reapply.status_code == 409
        assert "RA_PUBLISH_UNCERTAIN_LOCKED" in r_reapply.text
        assert gw.validate_calls == 0 and gw.apply_calls == 0

        # Check B: Restart with ADMIN_TOKEN="" while draft=False and migrated=False -> MUST STILL FAIL-CLOSED LOCK!
        locked = _build_managed_env(work, admin_token="")
        lc = locked["client"]
        r_links = lc.get("/api/nodes/subscription-links?reveal=true")
        assert r_links.status_code == 403 and r_links.json()["code"] == "RA_ADMIN_AUTH_MISSING"
        assert "general-sub-token-001" not in r_links.text
        r_set = lc.put("/api/settings", json={"gateway_driver": "legacy_ssh"})
        assert r_set.status_code == 403 and r_set.json()["code"] == "RA_ADMIN_AUTH_MISSING"
        assert lc.get("/api/remote-access").status_code == 403

        # Check C: Even if intent is aborted later, ever_enabled=True keeps ADMIN_TOKEN="" Fail-Closed locked!
        store.remote_access.save_intent({"status": "aborted"})
        locked2 = _build_managed_env(work, admin_token="")
        assert locked2["client"].get("/api/nodes/subscription-links?reveal=true").status_code == 403
        assert locked2["client"].put("/api/settings", json={"gateway_driver": "legacy_ssh"}).status_code == 403
    finally:
        _stop_patches(patches)


def test_r2_defect2_concurrent_legacy_publish_blocked_after_first_managed_migration(tmp_path: Path):
    """R2 Defect 2 (P0):
    A legacy non-managed auto-publish paused right before publish_lock MUST abort (never writing public
    live/rendered or live/artifacts) once first managed migration occurs, even when policy.yaml SHA is unchanged!
    And store.publish_live_atomic itself enforces a hard invariant under live_lock.
    """
    env = _build_managed_env(tmp_path / "r2_d2")
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        # Initial public publish
        r0 = client.post(
            "/api/publish/apply",
            json={"message": "Initial public", "check_remote": False, "check_router": False, "reload_gateway": False},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r0.text) if ev == "result")["applied"] is True

        # Modify a real outbound field so legacy auto-publish has diff["has_changes"] == True WITHOUT changing policy.yaml SHA!
        nodes_doc = json.loads((env["secrets_dir"] / "nodes.json").read_text(encoding="utf-8"))
        nodes_doc["nodes"][0]["outbound"]["server_port"] = 444
        (env["secrets_dir"] / "nodes.json").write_text(json.dumps(nodes_doc), encoding="utf-8")

        async def _drive_concurrent_race() -> dict[str, Any]:
            # Start legacy non-managed auto-publish BEFORE first managed migration
            legacy_gen = run_validation_pipeline(
                store,
                app.state.renderer,
                app.state.settings,
                apply=True,
                message="Legacy auto-publish",
                check_remote=False,
                check_router=False,
                reload_gateway=False,
                gateway_driver=app.state.gateway_driver,
                use_active_remote_access=True,
            )
            # Advance legacy publish until Step 5 "running" (right BEFORE publish_and_sync acquires publish_lock!)
            paused_at_step5 = False
            async for ev, data in legacy_gen:
                if ev == "step" and data.get("step") == 5 and data.get("status") == "running":
                    paused_at_step5 = True
                    break
            assert paused_at_step5 is True

            # While legacy publish is paused, complete the FIRST managed migration!
            assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
            r_mig = client.post(
                "/api/publish/apply",
                json={"message": "First managed migration", "check_remote": False, "check_router": True, "reload_gateway": True},
                headers=headers,
            )
            mig_res = next(d for ev, d in _parse_sse(r_mig.text) if ev == "result")
            assert mig_res["passed"] is True and mig_res["applied"] is True
            assert store.load_live_manifest()["artifact_storage"] == "private"
            assert not (store.live_dir / "rendered").exists()

            # Resume the paused legacy publish -> MUST abort without writing public live/rendered!
            legacy_result: dict[str, Any] = {}
            async for ev, data in legacy_gen:
                if ev == "result":
                    legacy_result = data
            return legacy_result

        legacy_res = asyncio.run(_drive_concurrent_race())
        assert legacy_res["passed"] is False and legacy_res["applied"] is False
        assert store.load_live_manifest()["artifact_storage"] == "private"
        assert not (store.live_dir / "rendered").exists()
        assert not (store.live_dir / "artifacts").exists()
        # Base /sub MUST still return 200 (NOT 503!)
        assert client.get("/sub?token=general-sub-token-001&target=clash").status_code == 200

        # Direct hard invariant check on store.publish_live_atomic under live_lock!
        with pytest.raises(ValueError, match="禁止通过公开路径写入"):
            store.publish_live_atomic(
                store.read_draft_yaml(),
                store.read_draft_policy(),
                {"singbox": "{}", "clash": "proxies: []", "surge": "[General]"},
                "illegal public overwrite",
            )
        assert not (store.live_dir / "rendered").exists()
    finally:
        _stop_patches(patches)


def test_r2_defect3_emergency_disable_supersedes_uncertain_and_offline_cannot_clear(tmp_path: Path):
    """R2 Defect 3 (P1):
    - Emergency disable after dropped response (uncertain) MUST supersede intent so GET /api/remote-access
      & startup reconciliation NEVER re-activate the stale candidate;
    - Offline publish (check_router=False / reload_gateway=False) & auto-publish MUST NOT clear emergency_disabled;
    - Only verified UDS gateway apply with ready=True clears emergency_disabled.
    """
    work = tmp_path / "r2_d3"
    env = _build_managed_env(work)
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        # Activate v1
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        r_v1 = client.post(
            "/api/publish/apply",
            json={"message": "v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_v1.text) if ev == "result")["applied"] is True

        # Trigger v2 dropped response (gateway actually applied v2!) -> uncertain
        pol = store.read_draft_policy()
        pol["routes"].insert(0, {"tag": "v2-em", "domain": ["v2-em.example.test"], "to": "DIRECT"})
        store.write_draft_policy(pol)
        gw.apply_mode = "transport_drop_after_apply_offline"
        r_v2 = client.post(
            "/api/publish/apply",
            json={"message": "v2 drop", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_v2.text) if ev == "result")["applied"] is False
        assert store.remote_access.load_intent()["status"] == "uncertain"

        # Execute local emergency disable
        sentinel_path = env["secrets_dir"] / "remote-access" / "emergency_disable.token"
        sentinel_val = "synth-r2-d3-sentinel-0123456789"
        sentinel_path.write_text(sentinel_val, encoding="utf-8")
        sentinel_path.chmod(0o600)
        r_em = client.post(
            "/api/remote-access/emergency-disable",
            json={"confirm": True, "sentinel_token": sentinel_val},
            headers=headers,
        )
        assert r_em.status_code == 200
        assert store.remote_access.load_intent()["status"] == "emergency_superseded"
        assert store.remote_access.is_emergency_disabled() is True

        # Gateway comes back online still holding v2 -> GET /api/remote-access & reconcile MUST NOT re-activate v2!
        gw.reachable = True
        gw.apply_mode = "ok"
        r_get = client.get("/api/remote-access", headers=headers)
        assert r_get.status_code == 200
        body = r_get.json()
        assert body["active"]["enabled"] is False
        assert body["emergency_disabled"] is True
        assert body["active_generation"] == ""
        assert body["intent"]["status"] == "emergency_superseded"

        rec = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec["status"] == "emergency_disabled" and rec["reconciled"] is False
        assert store.remote_access.load_active().enabled is False

        # Offline publish (check_router=False or reload_gateway=False) MUST fail & keep emergency_disabled=True!
        for payload in [
            {"message": "Offline 1", "check_remote": False, "check_router": False, "reload_gateway": False},
            {"message": "Offline 2", "check_remote": False, "check_router": True, "reload_gateway": False},
        ]:
            r_off = client.post("/api/publish/apply", json=payload, headers=headers)
            res_off = next(d for ev, d in _parse_sse(r_off.text) if ev == "result")
            assert res_off["applied"] is False and res_off["error_code"] == "RA_GATEWAY_CHECK_REQUIRED"
            assert store.remote_access.is_emergency_disabled() is True

        # Auto-publish MUST fail & keep emergency_disabled=True!
        auto_cb = _make_auto_publish_callback(app.state)
        auto_res = asyncio.run(auto_cb({"id": "s1", "name": "AutoSub"}))
        assert auto_res is not None and auto_res["applied"] is False
        assert auto_res["error_code"] == "RA_EMERGENCY_DISABLED_LOCKED"
        assert store.remote_access.is_emergency_disabled() is True

        # Gateway UDS publish with ready=False MUST NOT clear emergency_disabled!
        gw.ready = False
        r_not_ready = client.post(
            "/api/publish/apply",
            json={"message": "Not ready", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_not_ready.text) if ev == "result")["applied"] is False
        assert store.remote_access.is_emergency_disabled() is True

        # Gateway UDS publish with ready=True succeeds & clears emergency_disabled!
        gw.ready = True
        r_clean = client.post(
            "/api/publish/apply",
            json={"message": "Verified clean", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_clean.text) if ev == "result")["applied"] is True
        assert store.remote_access.is_emergency_disabled() is False
        assert store.remote_access.load_active().enabled is False
    finally:
        _stop_patches(patches)


def test_r2_defect4_inflight_revoke_during_apply_blocks_commit_and_evicts_gateway(tmp_path: Path):
    """R2 Defect 4 (P1):
    Revoking a grant while /v1/apply is in flight MUST increment revocation_version, prevent the old
    candidate from committing or resurrecting the revoked grant in active.json, lock uncertain,
    and push immediate eviction + revoked_users to the gateway.
    """
    env = _build_managed_env(tmp_path / "r2_d4")
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        r_v1 = client.post(
            "/api/publish/apply",
            json={"message": "v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_v1.text) if ev == "result")["applied"] is True
        gen1 = store.remote_access.load_active_record()["active_generation"]
        mbp_tok = client.post(
            "/api/remote-access/grants/grant-mbp/tokens",
            json={"target": "clash", "expires_in_days": 7},
            headers=headers,
        ).json()["token"]

        # Edit policy for v2 and fire concurrent revoke_grant("grant-mbp") RIGHT INSIDE gateway /v1/apply!
        pol = store.read_draft_policy()
        pol["routes"].insert(0, {"tag": "v2-race", "domain": ["v2-race.example.test"], "to": "DIRECT"})
        store.write_draft_policy(pol)

        revoked_during_apply = {"done": False}

        def _fire_inflight_revoke(**kwargs: Any) -> None:
            if not revoked_during_apply["done"]:
                revoked_during_apply["done"] = True
                res = store.remote_access.revoke_grant("grant-mbp", reason="inflight_concurrent_revoke")
                assert res["ok"] is True

        gw.on_apply_hook = _fire_inflight_revoke
        r_v2 = client.post(
            "/api/publish/apply",
            json={"message": "v2 raced", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        gw.on_apply_hook = None
        res_v2 = next(d for ev, d in _parse_sse(r_v2.text) if ev == "result")

        # 1. Old candidate MUST NOT be committed!
        assert res_v2["passed"] is False and res_v2["applied"] is False
        assert res_v2["error_code"] == "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"
        assert store.remote_access.load_active_record()["active_generation"] == gen1
        assert store.remote_access.load_intent()["status"] == "uncertain"

        # 2. Revoked grant MUST remain disabled in BOTH active and draft (NEVER resurrected!)
        active_mbp = next(g for g in store.remote_access.load_active().grants if g.id == "grant-mbp")
        draft_mbp = next(g for g in store.remote_access.load_draft().grants if g.id == "grant-mbp")
        assert active_mbp.enabled is False and draft_mbp.enabled is False
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 403

        # 3. Gateway MUST have received the best-effort eviction apply carrying ra-u-mbp in revoked_users!
        assert "ra-u-mbp" in gw.revoked_users
        assert len(gw.applied_configs) >= 3
        assert "ra-u-mbp" in gw.applied_configs[-1]["revoked_users"]
    finally:
        _stop_patches(patches)


def test_r2_defect5_failed_recovery_publish_preserves_original_uncertain_lock(tmp_path: Path):
    """R2 Defect 5 (P1):
    When recovering from an uncertain + revoke lock, any failed recovery attempt (422, pre-check error,
    or dropped apply) MUST preserve the original uncertain lock (NEVER overwrite intent to 'aborted')
    so unrevoked device subscriptions remain locked at 503 until a clean recovery actually succeeds!
    """
    env = _build_managed_env(tmp_path / "r2_d5")
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        r_v1 = client.post(
            "/api/publish/apply",
            json={"message": "v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_v1.text) if ev == "result")["applied"] is True
        phone_tok = client.post(
            "/api/remote-access/grants/grant-phone/tokens",
            json={"target": "clash", "expires_in_days": 7},
            headers=headers,
        ).json()["token"]
        assert client.get(f"/sub?token={phone_tok}&target=clash&device=phone").status_code == 200

        # Enter uncertain via dropped v2, then revoke grant-mbp
        pol = store.read_draft_policy()
        pol["routes"].insert(0, {"tag": "v2-lock", "domain": ["v2-lock.example.test"], "to": "DIRECT"})
        store.write_draft_policy(pol)
        gw.apply_mode = "transport_drop_after_apply_offline"
        r_v2 = client.post(
            "/api/publish/apply",
            json={"message": "v2 drop", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_v2.text) if ev == "result")["applied"] is False
        orig_intent = store.remote_access.load_intent()
        assert orig_intent["status"] == "uncertain"
        orig_intent_id = orig_intent["intent_id"]

        assert client.post("/api/remote-access/grants/grant-mbp/revoke", json={"reason": "lost"}, headers=headers).status_code == 200
        gw.reachable = True
        assert client.get(f"/sub?token={phone_tok}&target=clash&device=phone").status_code == 503

        # Case A: Recovery publish hits gateway 422 -> MUST preserve original uncertain lock & keep /sub 503!
        gw.apply_mode = "fail_422"
        r_rec_422 = client.post(
            "/api/publish/apply",
            json={"message": "Recovery 422", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_rec_422.text) if ev == "result")["applied"] is False
        after_422 = store.remote_access.load_intent()
        assert after_422["status"] == "uncertain"
        assert after_422["intent_id"] == orig_intent_id
        assert client.get(f"/sub?token={phone_tok}&target=clash&device=phone").status_code == 503

        # Case B: Recovery publish drops BEFORE reaching gateway -> MUST STILL preserve original uncertain lock!
        gw.apply_mode = "transport_drop_before_apply"
        r_rec_drop = client.post(
            "/api/publish/apply",
            json={"message": "Recovery drop", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_rec_drop.text) if ev == "result")["applied"] is False
        assert store.remote_access.load_intent()["status"] == "uncertain"
        assert client.get(f"/sub?token={phone_tok}&target=clash&device=phone").status_code == 503

        # Case C: Successful clean recovery finally commits & unlocks phone_tok!
        gw.apply_mode = "ok"
        r_rec_ok = client.post(
            "/api/publish/apply",
            json={"message": "Recovery ok", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_rec_ok.text) if ev == "result")["applied"] is True
        assert store.remote_access.load_intent()["status"] == "committed"
        assert client.get(f"/sub?token={phone_tok}&target=clash&device=phone").status_code == 200
    finally:
        _stop_patches(patches)


def test_r2_defect6_reconcile_and_commit_require_gateway_ready_true(tmp_path: Path):
    """R2 Defect 6 (P1):
    When gateway /v1/remote-access/status reports ready=False or singbox_running=False (even if generation
    and active_sha256 match!), BOTH reconcile_pending_intent and direct publish MUST refuse to commit active!
    """
    env = _build_managed_env(tmp_path / "r2_d6")
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        # Activate v1 cleanly
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        r_v1 = client.post(
            "/api/publish/apply",
            json={"message": "v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_v1.text) if ev == "result")["applied"] is True
        gen1 = store.remote_access.load_active_record()["active_generation"]

        # Trigger v2 where apply_config_detailed returns 200 ok, EXCEPT gateway status reports ready=False (sing-box stopped)!
        pol = store.read_draft_policy()
        pol["routes"].insert(0, {"tag": "v2-notready", "domain": ["v2-notready.example.test"], "to": "DIRECT"})
        store.write_draft_policy(pol)
        gw.ready = False
        gw.singbox_running = False
        r_v2 = client.post(
            "/api/publish/apply",
            json={"message": "v2 not ready", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_v2 = next(d for ev, d in _parse_sse(r_v2.text) if ev == "result")
        assert res_v2["applied"] is False and res_v2["error_code"] == "RA_PUBLISH_UNCERTAIN_LOCKED"
        assert store.remote_access.load_active_record()["active_generation"] == gen1
        assert store.remote_access.load_intent()["status"] == "uncertain"

        # reconcile_pending_intent MUST refuse to commit while ready=False or singbox_running=False even though gen+SHA match!
        rec_not_ready = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec_not_ready["status"] == "uncertain" and rec_not_ready["reconciled"] is False
        assert store.remote_access.load_active_record()["active_generation"] == gen1

        gw.ready = True
        gw.singbox_running = False
        rec_stopped = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec_stopped["status"] == "uncertain" and rec_stopped["reconciled"] is False
        assert store.remote_access.load_active_record()["active_generation"] == gen1

        # Once sing-box is running AND ready=True, reconcile commits cleanly!
        gw.singbox_running = True
        rec_ok = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec_ok["status"] == "committed" and rec_ok["reconciled"] is True
        assert store.remote_access.load_active_record()["active_generation"] == gw.generation
    finally:
        _stop_patches(patches)


# ---------------- 8. R3-Review Final Unification Tests (Unified Gate, Post-Guard, Ready-Abort, Base Fallback) ----------------


def test_r3_defect1_paused_auto_refresh_never_hijacks_uncertain_from_manual_disable(tmp_path: Path):
    """R3 Defect 1 (P1):
    Background auto-refresh (use_active_remote_access=True) paused right before publish_lock MUST NOT
    hijack or overwrite an 'uncertain' intent created by a concurrent manual disable publish,
    and device subscriptions MUST remain locked at 503.
    """
    env = _build_managed_env(tmp_path / "r3_d1")
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        # Activate RA v1 and issue device token
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        r_v1 = client.post(
            "/api/publish/apply",
            json={"message": "v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_v1.text) if ev == "result")["applied"] is True
        gen1 = store.remote_access.load_active_record()["active_generation"]
        mbp_tok = client.post(
            "/api/remote-access/grants/grant-mbp/tokens",
            json={"target": "clash", "expires_in_days": 7},
            headers=headers,
        ).json()["token"]
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 200

        # Mutate a node so background auto-refresh has real changes (without touching policy.yaml SHA)
        nodes_doc = json.loads((env["secrets_dir"] / "nodes.json").read_text(encoding="utf-8"))
        nodes_doc["nodes"][0]["outbound"]["server_port"] = 445
        (env["secrets_dir"] / "nodes.json").write_text(json.dumps(nodes_doc), encoding="utf-8")

        async def _drive_race() -> tuple[dict[str, Any], str]:
            auto_gen = run_validation_pipeline(
                store,
                app.state.renderer,
                app.state.settings,
                apply=True,
                message="Background auto-refresh",
                check_remote=False,
                check_router=True,
                reload_gateway=True,
                gateway_driver=app.state.gateway_driver,
                use_active_remote_access=True,
            )
            paused = False
            async for ev, data in auto_gen:
                if ev == "step" and data.get("step") == 5 and data.get("status") == "running":
                    paused = True
                    break
            assert paused is True

            # While background auto-refresh is paused before publish_lock, admin disables RA and gateway drops response -> uncertain!
            dis = _sample_enabled_payload(revision=1)
            dis["enabled"] = False
            assert client.put("/api/remote-access", json=dis, headers=headers).status_code == 200
            gw.apply_mode = "transport_drop_after_apply_offline"
            r_dis = client.post(
                "/api/publish/apply",
                json={"message": "Manual disable drop", "check_remote": False, "check_router": True, "reload_gateway": True},
                headers=headers,
            )
            assert next(d for ev, d in _parse_sse(r_dis.text) if ev == "result")["applied"] is False
            uncertain_intent = store.remote_access.load_intent()
            assert uncertain_intent["status"] == "uncertain"
            uncertain_id = uncertain_intent["intent_id"]
            assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 503

            # Resume paused background auto-refresh (even with gateway reachable again!) -> unified gate MUST block it!
            gw.reachable = True
            gw.apply_mode = "ok"
            auto_result: dict[str, Any] = {}
            async for ev, data in auto_gen:
                if ev == "result":
                    auto_result = data
            return auto_result, uncertain_id

        auto_res, uncertain_id = asyncio.run(_drive_race())
        assert auto_res["passed"] is False and auto_res["applied"] is False
        assert auto_res["error_code"] == "RA_PUBLISH_UNCERTAIN_LOCKED"
        # Intent and active generation MUST be completely untouched, and device /sub stays 503!
        after_intent = store.remote_access.load_intent()
        assert after_intent["status"] == "uncertain"
        assert after_intent["intent_id"] == uncertain_id
        assert store.remote_access.load_active_record()["active_generation"] == gen1
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 503
    finally:
        _stop_patches(patches)


def test_r3_defect2_unified_post_guard_reapply_not_ready_and_all_exit_inflight_revoke(tmp_path: Path):
    """R3 Defect 2 (P1):
    Unified managed dispatch post-guard verifies gateway_status_is_ready() AND re-checks revocation_version
    on ALL exits (including reapply_live not-ready and publish_and_sync not-ready early exits),
    pushing immediate eviction to gateway and NEVER reporting ok=True.
    """
    # Part A & B: reapply_live when gateway is not ready + in-flight revocation during not-ready reapply!
    env1 = _build_managed_env(tmp_path / "r3_d2_reapply")
    app1, client1, headers1 = env1["app"], env1["client"], env1["headers"]
    store1 = app1.state.store
    gw1 = _FakeUDSGateway()
    patches1 = _bind_fake_gateway(app1, gw1)
    try:
        assert client1.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers1).status_code == 200
        r_v1 = client1.post(
            "/api/publish/apply",
            json={"message": "v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers1,
        )
        assert next(d for ev, d in _parse_sse(r_v1.text) if ev == "result")["applied"] is True
        live_sha = store1.load_live_manifest()["commit_sha"]

        # Part A: Gateway returns 200 on apply, but status reports ready=False -> reapply MUST NOT mark ok=True!
        gw1.ready = False
        r_nr = client1.post(f"/api/publish/reapply?sha={live_sha}", headers=headers1)
        assert r_nr.status_code == 200
        body_nr = r_nr.json()
        assert body_nr["ok"] is False
        assert body_nr["error_code"] == "GW_NOT_READY"

        # Part B: Gateway is not ready AND a concurrent revoke fires mid-reapply -> MUST detect revocation & push eviction!
        rev_fired = {"done": False}

        def _revoke_in_reapply(**kwargs: Any) -> None:
            if not rev_fired["done"]:
                rev_fired["done"] = True
                assert store1.remote_access.revoke_grant("grant-mbp", reason="reapply_inflight")["ok"] is True

        gw1.on_apply_hook = _revoke_in_reapply
        r_rev = client1.post(f"/api/publish/reapply?sha={live_sha}", headers=headers1)
        gw1.on_apply_hook = None
        assert r_rev.status_code == 200
        body_rev = r_rev.json()
        assert body_rev["ok"] is False
        assert body_rev["error_code"] == "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"
        assert "ra-u-mbp" in gw1.revoked_users
        assert "ra-u-mbp" in gw1.applied_configs[-1]["revoked_users"]
    finally:
        _stop_patches(patches1)

    # Part C: Normal publish early-exiting on gw_post ready=False while an in-flight revoke happens!
    env2 = _build_managed_env(tmp_path / "r3_d2_publish")
    app2, client2, headers2 = env2["app"], env2["client"], env2["headers"]
    store2 = app2.state.store
    gw2 = _FakeUDSGateway()
    patches2 = _bind_fake_gateway(app2, gw2)
    try:
        assert client2.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers2).status_code == 200
        r_v1 = client2.post(
            "/api/publish/apply",
            json={"message": "v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers2,
        )
        assert next(d for ev, d in _parse_sse(r_v1.text) if ev == "result")["applied"] is True
        gen1 = store2.remote_access.load_active_record()["active_generation"]

        pol = store2.read_draft_policy()
        pol["routes"].insert(0, {"tag": "v2-nr-rev", "domain": ["v2-nr-rev.example.test"], "to": "DIRECT"})
        store2.write_draft_policy(pol)

        gw2.ready = False  # Forces early not-ready exit on post-apply status probe!
        rev_fired2 = {"done": False}

        def _revoke_in_not_ready_publish(**kwargs: Any) -> None:
            if not rev_fired2["done"]:
                rev_fired2["done"] = True
                assert store2.remote_access.revoke_grant("grant-mbp", reason="not_ready_inflight")["ok"] is True

        gw2.on_apply_hook = _revoke_in_not_ready_publish
        r_v2 = client2.post(
            "/api/publish/apply",
            json={"message": "v2 not ready + revoke", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers2,
        )
        gw2.on_apply_hook = None
        res_v2 = next(d for ev, d in _parse_sse(r_v2.text) if ev == "result")
        assert res_v2["passed"] is False and res_v2["applied"] is False
        assert res_v2["error_code"] == "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"
        assert store2.remote_access.load_active_record()["active_generation"] == gen1
        assert store2.remote_access.load_intent()["status"] == "uncertain"
        # Gateway MUST have received the immediate eviction push carrying ra-u-mbp despite not-ready early exit!
        assert "ra-u-mbp" in gw2.revoked_users
        assert "ra-u-mbp" in gw2.applied_configs[-1]["revoked_users"]
    finally:
        _stop_patches(patches2)


def test_r3_defect3_old_state_reconcile_requires_gateway_ready_true(tmp_path: Path):
    """R3 Defect 3 (P1):
    When gateway still reports the old generation/SHA BUT ready=False / singbox_running=False (stopped),
    BOTH reconcile_pending_intent and publish_and_sync MUST keep 'uncertain' locked (device /sub stays 503)
    and NEVER abort/unlock until gateway explicitly reports ready=True!
    """
    env = _build_managed_env(tmp_path / "r3_d3")
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        r_v1 = client.post(
            "/api/publish/apply",
            json={"message": "v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_v1.text) if ev == "result")["applied"] is True
        mbp_tok = client.post(
            "/api/remote-access/grants/grant-mbp/tokens",
            json={"target": "clash", "expires_in_days": 7},
            headers=headers,
        ).json()["token"]
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 200

        # Trigger v2 where request drops BEFORE reaching gateway AND gateway is stopped (ready=False) on old SHA/gen!
        pol = store.read_draft_policy()
        pol["routes"].insert(0, {"tag": "v2-stop", "domain": ["v2-stop.example.test"], "to": "DIRECT"})
        store.write_draft_policy(pol)
        gw.apply_mode = "transport_drop_before_apply"
        gw.ready = False
        gw.singbox_running = False
        r_v2 = client.post(
            "/api/publish/apply",
            json={"message": "v2 drop while stopped", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_v2 = next(d for ev, d in _parse_sse(r_v2.text) if ev == "result")
        assert res_v2["applied"] is False
        # Must stay uncertain (NOT aborted!) because gateway is ready=False / stopped!
        assert store.remote_access.load_intent()["status"] == "uncertain"
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 503

        # Reconcile while gateway reports old gen+SHA with ready=False -> MUST stay uncertain & /sub stays 503!
        rec1 = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec1["status"] == "uncertain" and rec1["reconciled"] is False
        assert store.remote_access.load_intent()["status"] == "uncertain"
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 503

        # Reconcile while ready=True but singbox_running=False -> STILL stays uncertain!
        gw.ready = True
        gw.singbox_running = False
        rec2 = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec2["status"] == "uncertain" and rec2["reconciled"] is False
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 503

        # Once gateway is actually running AND ready=True on old gen+SHA -> cleanly aborts & unlocks /sub!
        gw.singbox_running = True
        rec3 = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec3["status"] == "aborted" and rec3["reconciled"] is True
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 200
    finally:
        _stop_patches(patches)


def test_r3_defect4_first_enable_422_reject_preserves_private_base_fallback_with_strict_security(tmp_path: Path):
    """R3 Defect 4 (P1):
    When first enablement flips ever_enabled=True and is explicitly rejected with 422,
    general Clash/Surge base subscriptions MUST still return 200 via the verified private base_fallback copy
    (NEVER copying singbox or device variants), while ADMIN_TOKEN Fail-Closed lock, singbox 403,
    default-UA 400, and device variant 403 all remain 100% strictly enforced.
    """
    work = tmp_path / "r3_d4"
    env = _build_managed_env(work)
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        # 1. Publish initial unmigrated public live artifacts
        r_pub0 = client.post(
            "/api/publish/apply",
            json={"message": "Initial public", "check_remote": False, "check_router": False, "reload_gateway": False},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_pub0.text) if ev == "result")["applied"] is True
        assert client.get("/sub?token=general-sub-token-001&target=clash").status_code == 200
        assert client.get("/sub?token=general-sub-token-001&target=surge").status_code == 200

        # 2. First enablement attempt is explicitly rejected by gateway with 422!
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        gw.apply_mode = "fail_422"
        r_422 = client.post(
            "/api/publish/apply",
            json={"message": "First enable 422", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_422 = next(d for ev, d in _parse_sse(r_422.text) if ev == "result")
        assert res_422["passed"] is False and res_422["applied"] is False
        assert store.remote_access.is_ever_enabled() is True
        assert store.remote_access.is_migrated() is False
        assert store.remote_access.load_intent()["status"] == "aborted"

        # 3. Verify private base_fallback/ layout: 0700 dir, 0600 files, ONLY clash.yaml + surge.conf + index.json (ZERO singbox/devices!)
        fb_dir = env["secrets_dir"] / "remote-access" / "base_fallback"
        assert fb_dir.is_dir() and stat.S_IMODE(fb_dir.stat().st_mode) == 0o700
        fb_files = sorted(p.name for p in fb_dir.iterdir())
        assert fb_files == ["clash.yaml", "index.json", "surge.conf"]
        for p in fb_dir.iterdir():
            assert stat.S_IMODE(p.stat().st_mode) == 0o600

        # 4. General & legacy base Clash/Surge subscriptions STILL return 200 via verified private fallback!
        for url in [
            "/sub?token=general-sub-token-001&target=clash",
            "/sub?token=general-sub-token-001&target=surge",
            "/legacy-prefix-001/share/file/proxy-config?target=clash",
            "/legacy-prefix-001/share/file/proxy-config?target=surge",
        ]:
            resp = client.get(url)
            assert resp.status_code == 200, f"expected 200 for {url}, got {resp.status_code}: {resp.text}"
            assert "no-store" in resp.headers["cache-control"] and "private" in resp.headers["cache-control"]
            assert "🏠 WG" not in resp.text

        # 5. ALL security boundaries remain 100% strictly enforced!
        assert client.get("/sub?token=general-sub-token-001&target=singbox").status_code == 403
        assert client.get("/legacy-prefix-001/share/file/proxy-config?target=singbox").status_code == 403
        assert client.get("/sub?token=general-sub-token-001", headers={"User-Agent": "curl/8.0"}).status_code == 400
        assert client.get("/sub?token=general-sub-token-001&target=clash&device=mbp").status_code == 403
        assert client.get("/legacy-prefix-001/share/file/proxy-config?target=clash&device=mbp").status_code == 403
        assert client.get("/sub?token=invalid-token&target=clash").status_code == 403
        assert store.remote_access.read_base_fallback("singbox") is None

        # Restart with ADMIN_TOKEN="" -> Fail-Closed lock STILL blocks all /api/* endpoints!
        locked = _build_managed_env(work, admin_token="")
        assert locked["client"].get("/api/remote-access").status_code == 403
        assert locked["client"].get("/api/nodes/subscription-links?reveal=true").status_code == 403
        assert locked["client"].get("/api/settings").status_code == 403

        # Tampering base_fallback/clash.yaml breaks digest verification -> fail-closed 503!
        orig_fb_clash = (fb_dir / "clash.yaml").read_text(encoding="utf-8")
        (fb_dir / "clash.yaml").write_text(orig_fb_clash + "\n# tampered\n", encoding="utf-8")
        assert client.get("/sub?token=general-sub-token-001&target=clash").status_code == 503
        (fb_dir / "clash.yaml").write_text(orig_fb_clash, encoding="utf-8")
        assert client.get("/sub?token=general-sub-token-001&target=clash").status_code == 200

        # 6. Once first managed publish succeeds, base_fallback/ is cleared and private generation takes over!
        gw.apply_mode = "ok"
        r_ok = client.post(
            "/api/publish/apply",
            json={"message": "First enable ok", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_ok.text) if ev == "result")["applied"] is True
        assert not fb_dir.exists()
        assert client.get("/sub?token=general-sub-token-001&target=clash").status_code == 200
    finally:
        _stop_patches(patches)


# ==============================================================================
# R4-Review Regression Tests: Final 3 Surgical Validator P1 Fixes
# ==============================================================================


def test_r4_defect1_reapply_atomic_baseline_and_pre_record_recheck(tmp_path: Path):
    """R4 Defect 1 (P1):
    sync_live_gateway (reapply) MUST atomically capture (revoked_users, revocation_version,
    emergency_disabled, active_generation, live_sha, intent) under live_lock + ra_store.lock,
    AND atomically re-verify revocation_version & emergency_disabled right before recording ok=True.
    """
    from app import validator as val_mod

    # --- Part A: Concurrent revocation during baseline capture aborts reapply with 0 apply calls ---
    env_a = _build_managed_env(tmp_path / "r4_d1_a")
    app_a, client_a, headers_a = env_a["app"], env_a["client"], env_a["headers"]
    store_a = app_a.state.store
    gw_a = _FakeUDSGateway()
    patches_a = _bind_fake_gateway(app_a, gw_a)
    try:
        assert client_a.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers_a).status_code == 200
        r_pub = client_a.post(
            "/api/publish/apply",
            json={"message": "R4 D1A v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers_a,
        )
        assert next(d for ev, d in _parse_sse(r_pub.text) if ev == "result")["applied"] is True
        live_sha_a = store_a.load_live_manifest()["commit_sha"]
        applies_before = gw_a.apply_calls

        # Inject a revocation right when revoked_user_ids() runs inside the baseline snapshot
        orig_rev_ids = store_a.remote_access.revoked_user_ids
        injected = {"done": False}

        def _rev_ids_with_mid_revoke():
            res = orig_rev_ids()
            if not injected["done"]:
                injected["done"] = True
                store_a.remote_access.revoke_grant("grant-mbp", reason="r4_d1_baseline_race")
            return res

        with patch.object(store_a.remote_access, "revoked_user_ids", side_effect=_rev_ids_with_mid_revoke):
            r_reapply = client_a.post(f"/api/publish/reapply?sha={live_sha_a}", headers=headers_a)
        assert r_reapply.status_code == 409
        assert "RA_REVOKED_CREDENTIAL_IN_ARTIFACT" in r_reapply.text
        assert gw_a.apply_calls == applies_before
    finally:
        _stop_patches(patches_a)

    # --- Part B: Concurrent emergency_disable after gw_post ready=True & before record_gateway_sync ---
    env_b = _build_managed_env(tmp_path / "r4_d1_b")
    app_b, client_b, headers_b = env_b["app"], env_b["client"], env_b["headers"]
    store_b = app_b.state.store
    gw_b = _FakeUDSGateway()
    patches_b = _bind_fake_gateway(app_b, gw_b)
    try:
        assert client_b.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers_b).status_code == 200
        r_pub = client_b.post(
            "/api/publish/apply",
            json={"message": "R4 D1B v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers_b,
        )
        assert next(d for ev, d in _parse_sse(r_pub.text) if ev == "result")["applied"] is True
        live_sha_b = store_b.load_live_manifest()["commit_sha"]
        sha_v1_b = gw_b.active_sha256

        orig_verify = val_mod._verify_managed_dispatch_outcome
        fired_b = {"done": False}

        def _verify_then_emergency(*args, **kwargs):
            out = orig_verify(*args, **kwargs)
            if kwargs.get("is_reapply") and not fired_b["done"]:
                fired_b["done"] = True
                store_b.remote_access.emergency_disable()
            return out

        with patch.object(val_mod, "_verify_managed_dispatch_outcome", side_effect=_verify_then_emergency):
            r_reapply_b = client_b.post(f"/api/publish/reapply?sha={live_sha_b}", headers=headers_b)
        assert r_reapply_b.status_code == 200
        body_b = r_reapply_b.json()
        assert body_b["ok"] is False
        assert body_b["error_code"] == "RA_EMERGENCY_DISABLED_LOCKED"
        assert store_b.load_live_manifest()["gateway_sync"]["ok"] is False
        # Late eviction MUST have used non-empty CAS expected_active_sha256 == sha_v1_b
        last_req_b = gw_b.all_apply_requests[-1]
        assert last_req_b["expected_active_sha256"] == sha_v1_b
    finally:
        _stop_patches(patches_b)

    # --- Part C: Concurrent revoke_grant right after gw_post ready=True & before record_gateway_sync ---
    env_c = _build_managed_env(tmp_path / "r4_d1_c")
    app_c, client_c, headers_c = env_c["app"], env_c["client"], env_c["headers"]
    store_c = app_c.state.store
    gw_c = _FakeUDSGateway()
    patches_c = _bind_fake_gateway(app_c, gw_c)
    try:
        assert client_c.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers_c).status_code == 200
        r_pub = client_c.post(
            "/api/publish/apply",
            json={"message": "R4 D1C v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers_c,
        )
        assert next(d for ev, d in _parse_sse(r_pub.text) if ev == "result")["applied"] is True
        live_sha_c = store_c.load_live_manifest()["commit_sha"]
        sha_v1_c = gw_c.active_sha256

        orig_verify_c = val_mod._verify_managed_dispatch_outcome
        fired_c = {"done": False}

        def _verify_then_revoke(*args, **kwargs):
            out = orig_verify_c(*args, **kwargs)
            if kwargs.get("is_reapply") and not fired_c["done"]:
                fired_c["done"] = True
                store_c.remote_access.revoke_grant("grant-mbp", reason="r4_d1_late_revoke")
            return out

        with patch.object(val_mod, "_verify_managed_dispatch_outcome", side_effect=_verify_then_revoke):
            r_reapply_c = client_c.post(f"/api/publish/reapply?sha={live_sha_c}", headers=headers_c)
        assert r_reapply_c.status_code == 200
        body_c = r_reapply_c.json()
        assert body_c["ok"] is False
        assert body_c["error_code"] == "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"
        assert store_c.load_live_manifest()["gateway_sync"]["ok"] is False
        assert "ra-u-mbp" in gw_c.revoked_users
        assert gw_c.all_apply_requests[-1]["expected_active_sha256"] == sha_v1_c
    finally:
        _stop_patches(patches_c)


def test_r4_defect2_gateway_500_no_rollback_not_ready_stays_uncertain(tmp_path: Path):
    """R4 Defect 2 (P1):
    When gateway returns 500 with rolled_back=False and ready=False (process stopped), or ANY
    error without verified ready pre-state SHA match, intent MUST stay 'uncertain' (NEVER 'aborted'),
    device /sub MUST stay 503, and subsequent reconcile_pending_intent MUST keep 'uncertain'.
    """
    env = _build_managed_env(tmp_path / "r4_d2")
    app, client, headers = env["app"], env["client"], env["headers"]
    store = app.state.store
    gw = _FakeUDSGateway()
    patches = _bind_fake_gateway(app, gw)
    try:
        assert client.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers).status_code == 200
        r_v1 = client.post(
            "/api/publish/apply",
            json={"message": "R4 D2 v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_v1.text) if ev == "result")["applied"] is True
        gen1 = store.remote_access.load_active_record()["active_generation"]
        sha1 = gw.active_sha256
        mbp_tok = client.post(
            "/api/remote-access/grants/grant-mbp/tokens",
            json={"target": "clash", "expires_in_days": 30},
            headers=headers,
        ).json()["token"]
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 200

        # Case A: Gateway returns 500 + rolled_back=False + ready=False + process stopped!
        pol = store.read_draft_policy()
        pol["routes"].insert(0, {"tag": "r4-d2-v2", "domain": ["r4-d2-v2.example.test"], "to": "DIRECT"})
        store.write_draft_policy(pol)
        gw.apply_mode = "fail_500_no_rollback"

        r_500 = client.post(
            "/api/publish/apply",
            json={"message": "R4 D2 500 no rollback", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        res_500 = next(d for ev, d in _parse_sse(r_500.text) if ev == "result")
        assert res_500["passed"] is False and res_500["applied"] is False
        # MUST remain 'uncertain' (NEVER 'aborted'!), and device /sub MUST be 503!
        assert store.remote_access.load_intent()["status"] == "uncertain"
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 503

        # Subsequent reconcile_pending_intent MUST keep 'uncertain' (NEVER report 'clean' or 'aborted'!)
        rec_stopped = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec_stopped["status"] == "uncertain" and rec_stopped["reconciled"] is False
        assert store.remote_access.load_intent()["status"] == "uncertain"
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 503

        # Restore gateway to healthy ready gen1 -> reconcile safely unlocks to 'aborted'
        gw.ready = True
        gw.singbox_running = True
        gw.active_sha256 = sha1
        gw.generation = gen1
        rec_restored = reconcile_pending_intent(store, app.state.gateway_driver)
        assert rec_restored["status"] == "aborted" and rec_restored["reconciled"] is True
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 200

        # Case B: Even on 422, if gateway is NOT ready (stopped), intent MUST stay 'uncertain' & /sub 503!
        gw.apply_mode = "fail_422"
        def _stop_on_422(**_kwargs):
            gw.ready = False
            gw.singbox_running = False
        gw.on_apply_hook = _stop_on_422
        r_422_stopped = client.post(
            "/api/publish/apply",
            json={"message": "R4 D2 422 stopped", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_422_stopped.text) if ev == "result")["applied"] is False
        assert store.remote_access.load_intent()["status"] == "uncertain"
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 503

        # Case C: Restore ready=True on gen1, then test 422 with drifted SHA -> MUST stay 'uncertain'!
        gw.on_apply_hook = None
        gw.ready = True
        gw.singbox_running = True
        assert reconcile_pending_intent(store, app.state.gateway_driver)["status"] == "aborted"

        def _drift_on_422(**_kwargs):
            gw.active_sha256 = "c" * 64
        gw.on_apply_hook = _drift_on_422
        r_422_drift = client.post(
            "/api/publish/apply",
            json={"message": "R4 D2 422 drift", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_422_drift.text) if ev == "result")["applied"] is False
        assert store.remote_access.load_intent()["status"] == "uncertain"
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 503

        # Case D: Clean pre-mutation 422 with ready=True & exact pre-state SHA match unlocks cleanly to 'aborted'
        gw.on_apply_hook = None
        gw.active_sha256 = sha1
        gw.generation = gen1
        assert reconcile_pending_intent(store, app.state.gateway_driver)["status"] == "aborted"
        r_422_clean = client.post(
            "/api/publish/apply",
            json={"message": "R4 D2 422 clean", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers,
        )
        assert next(d for ev, d in _parse_sse(r_422_clean.text) if ev == "result")["applied"] is False
        assert store.remote_access.load_intent()["status"] == "aborted"
        assert client.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 200
    finally:
        _stop_patches(patches)


def test_r4_defect3_eviction_compensation_never_clears_cas_or_pushes_uncommitted_policy(tmp_path: Path):
    """R4 Defect 3 (P1):
    Eviction compensation MUST NEVER clear expected_active_sha256 or push an uncommitted new-policy candidate.
    - When gateway drifted (CAS 409) + concurrent revoke: ZERO compensation apply, gateway untouched,
      intent locked 'uncertain' with CAS_MISMATCH_NEEDS_RECONCILE.
    - Leftover uncommitted staged generation dirs MUST NOT be used as compensation targets.
    - When our own apply JUST put candidate on gateway + concurrent revoke: compensation sends strict
      non-empty expected_active_sha256=gw_sha with CONFIRMED stripped old policy (ZERO uncommitted policy!).
    """
    # --- Part A & B: CAS 409 drift + concurrent revoke (including leftover uncommitted staged gen dir) ---
    env_a = _build_managed_env(tmp_path / "r4_d3_a")
    app_a, client_a, headers_a = env_a["app"], env_a["client"], env_a["headers"]
    store_a = app_a.state.store
    gw_a = _FakeUDSGateway()
    patches_a = _bind_fake_gateway(app_a, gw_a)
    try:
        assert client_a.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers_a).status_code == 200
        r_v1 = client_a.post(
            "/api/publish/apply",
            json={"message": "R4 D3A v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers_a,
        )
        assert next(d for ev, d in _parse_sse(r_v1.text) if ev == "result")["applied"] is True
        gen1 = store_a.remote_access.load_active_record()["active_generation"]

        # Create a leftover uncommitted staged generation (simulating an earlier failed publish)
        pol_stale = store_a.read_draft_policy()
        pol_stale["routes"].insert(0, {"tag": "stale-fail", "domain": ["stale-uncommitted.example.test"], "to": "DIRECT"})
        store_a.write_draft_policy(pol_stale)
        gw_a.apply_mode = "fail_422"
        r_stale = client_a.post(
            "/api/publish/apply",
            json={"message": "R4 D3A stale 422", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers_a,
        )
        assert next(d for ev, d in _parse_sse(r_stale.text) if ev == "result")["applied"] is False
        stale_sha = gw_a.all_apply_requests[-1]["sha"]
        gw_a.apply_mode = "ok"

        # Now edit draft policy to uncommitted v2 with distinct domain marker
        pol_v2 = store_a.read_draft_policy()
        pol_v2["routes"].insert(0, {"tag": "v2-cas-drift", "domain": ["v2-cas-drift.example.test"], "to": "DIRECT"})
        store_a.write_draft_policy(pol_v2)

        # Simulate gateway drifting to unknown SHA right before /v1/apply CAS check + concurrent revoke!
        drifted_sha = "d" * 64
        drifted_gen = "gen-20261214999999-dddddddd"
        reqs_before_v2 = len(gw_a.all_apply_requests)
        fired_a = {"done": False}

        def _drift_and_revoke(**_kwargs):
            if not fired_a["done"]:
                fired_a["done"] = True
                gw_a.active_sha256 = drifted_sha
                gw_a.generation = drifted_gen
                store_a.remote_access.revoke_grant("grant-mbp", reason="r4_d3_cas_drift_revoke")

        gw_a.on_apply_hook = _drift_and_revoke
        r_v2 = client_a.post(
            "/api/publish/apply",
            json={"message": "R4 D3A v2 drift", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers_a,
        )
        res_v2 = next(d for ev, d in _parse_sse(r_v2.text) if ev == "result")
        assert res_v2["passed"] is False and res_v2["applied"] is False
        assert res_v2["error_code"] == "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"
        assert res_v2.get("compensation_code") == "CAS_MISMATCH_NEEDS_RECONCILE"
        assert store_a.remote_access.load_active_record()["active_generation"] == gen1
        intent_a = store_a.remote_access.load_intent()
        assert intent_a["status"] == "uncertain"
        assert intent_a["last_error_code"] == "CAS_MISMATCH_NEEDS_RECONCILE"

        # Exactly 1 apply request (the rejected 409 CAS attempt); ZERO cleared-CAS compensation apply!
        v2_reqs = gw_a.all_apply_requests[reqs_before_v2:]
        assert len(v2_reqs) == 1
        assert v2_reqs[0]["expected_active_sha256"] != ""
        assert gw_a.active_sha256 == drifted_sha
        assert all("v2-cas-drift.example.test" not in c["config_json"] for c in gw_a.applied_configs)

        # Part B: Even if gateway active_sha256 matches the leftover uncommitted staged generation (stale_sha),
        # _push_best_effort_gateway_revocation_eviction MUST refuse to treat it as confirmed!
        from app.validator import _push_best_effort_gateway_revocation_eviction

        gw_a.on_apply_hook = None
        gw_a.active_sha256 = stale_sha
        reqs_before_b = len(gw_a.all_apply_requests)
        ev_ok, ev_err = _push_best_effort_gateway_revocation_eviction(
            app_a.state.gateway_driver,
            store_a.remote_access,
            label="r4-d3-stale-check",
        )
        assert ev_ok is False
        assert ev_err == "CAS_MISMATCH_NEEDS_RECONCILE"
        assert len(gw_a.all_apply_requests) == reqs_before_b
    finally:
        _stop_patches(patches_a)

    # --- Part C: When our own apply JUST applied v2 + concurrent revoke -> rolls back to CONFIRMED stripped v1 with strict CAS ---
    env_c = _build_managed_env(tmp_path / "r4_d3_c")
    app_c, client_c, headers_c = env_c["app"], env_c["client"], env_c["headers"]
    store_c = app_c.state.store
    gw_c = _FakeUDSGateway()
    patches_c = _bind_fake_gateway(app_c, gw_c)
    try:
        orig_render = app_c.state.renderer.render_all_with_meta

        def _render_with_ra_inbound(*args, **kwargs):
            rendered, meta = orig_render(*args, **kwargs)
            doc = json.loads(rendered["singbox"])
            doc.setdefault("inbounds", []).append(
                {
                    "type": "trojan",
                    "tag": "ra-main",
                    "listen": "192.0.2.10",
                    "listen_port": 24443,
                    "users": [{"name": "ra-u-mbp", "password": "pw"}],
                }
            )
            rendered["singbox"] = json.dumps(doc, ensure_ascii=False, indent=2)
            return rendered, meta

        with patch.object(app_c.state.renderer, "render_all_with_meta", side_effect=_render_with_ra_inbound):
            assert client_c.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers_c).status_code == 200
            r_v1 = client_c.post(
                "/api/publish/apply",
                json={"message": "R4 D3C v1", "check_remote": False, "check_router": True, "reload_gateway": True},
                headers=headers_c,
            )
            assert next(d for ev, d in _parse_sse(r_v1.text) if ev == "result")["applied"] is True
            gen1 = store_c.remote_access.load_active_record()["active_generation"]

            pol_v2 = store_c.read_draft_policy()
            pol_v2["routes"].insert(0, {"tag": "v2-just-applied", "domain": ["v2-just-applied.example.test"], "to": "DIRECT"})
            store_c.write_draft_policy(pol_v2)

            fired_c = {"done": False}
            reqs_before_v2_c = len(gw_c.all_apply_requests)

            def _revoke_during_v2_apply(**kwargs):
                if kwargs.get("generation") and kwargs.get("generation") != gen1 and not fired_c["done"]:
                    fired_c["done"] = True
                    store_c.remote_access.revoke_grant("grant-mbp", reason="r4_d3_inflight_revoke")

            gw_c.on_apply_hook = _revoke_during_v2_apply
            r_v2 = client_c.post(
                "/api/publish/apply",
                json={"message": "R4 D3C v2 inflight", "check_remote": False, "check_router": True, "reload_gateway": True},
                headers=headers_c,
            )
            res_v2 = next(d for ev, d in _parse_sse(r_v2.text) if ev == "result")
            assert res_v2["passed"] is False and res_v2["applied"] is False
            assert res_v2["error_code"] == "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"
            assert store_c.remote_access.load_active_record()["active_generation"] == gen1
            assert store_c.remote_access.load_intent()["status"] == "uncertain"

            v2_reqs_c = gw_c.all_apply_requests[reqs_before_v2_c:]
            assert len(v2_reqs_c) == 2
            # 1st req: v2 apply; 2nd req: CAS-protected compensation pushing CONFIRMED stripped v1 (NEVER v2!)
            v2_cand_sha = v2_reqs_c[0]["sha"]
            comp_req = v2_reqs_c[1]
            assert comp_req["expected_active_sha256"] == v2_cand_sha
            assert "ra-u-mbp" in comp_req["revoked_users"]
            assert "v2-just-applied.example.test" not in comp_req["config_json"]
            comp_doc = json.loads(comp_req["config_json"])
            assert all(not str(ib.get("tag") or "").lower().startswith("ra-") for ib in comp_doc.get("inbounds") or [])
            assert "ra-u-mbp" in gw_c.revoked_users
    finally:
        _stop_patches(patches_c)


def test_r5_reapply_unconfirmed_eviction_persists_uncertain_and_preserves_emergency_priority(tmp_path: Path):
    """Final boundary regression:
    When reapply encounters concurrent revocation and eviction compensation is unconfirmed
    (e.g. 409 CAS_MISMATCH_NEEDS_RECONCILE or gateway unreachable / not ready), sync_live_gateway
    MUST atomically persist an independent 'uncertain' recovery intent recording revocation_version
    and reason so that:
      - reconcile_pending_intent NEVER misclassifies it as 'clean' or 'aborted';
      - device /sub is locked at 503;
      - subsequent background auto-refresh (use_active_remote_access=True) is blocked by the unified gate;
      - explicit convergent recovery publish cleanly confirms revocations on gateway and unlocks /sub;
      - if emergency_disabled / emergency_superseded is active, emergency priority is preserved (never downgraded).
    """
    # --- Part A: reapply + concurrent revoke + compensation 409 -> uncertain lock, reconcile != clean, /sub 503, auto-refresh blocked, convergent recovery unlocks ---
    env_a = _build_managed_env(tmp_path / "r5_a")
    app_a, client_a, headers_a = env_a["app"], env_a["client"], env_a["headers"]
    store_a = app_a.state.store
    gw_a = _FakeUDSGateway()
    patches_a = _bind_fake_gateway(app_a, gw_a)
    try:
        assert client_a.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers_a).status_code == 200
        r_v1 = client_a.post(
            "/api/publish/apply",
            json={"message": "R5A v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers_a,
        )
        assert next(d for ev, d in _parse_sse(r_v1.text) if ev == "result")["applied"] is True
        assert store_a.remote_access.load_intent()["status"] == "committed"
        live_sha_a = store_a.load_live_manifest()["commit_sha"]

        mbp_tok = client_a.post(
            "/api/remote-access/grants/grant-mbp/tokens",
            json={"target": "clash", "expires_in_days": 30},
            headers=headers_a,
        ).json()["token"]
        phone_tok = client_a.post(
            "/api/remote-access/grants/grant-phone/tokens",
            json={"target": "clash", "expires_in_days": 30},
            headers=headers_a,
        ).json()["token"]
        assert client_a.get(f"/sub?token={phone_tok}&target=clash&device=phone").status_code == 200

        # Hook reapply: 1st call (reapply) fires concurrent revoke; 2nd call (eviction compensation) drifts gateway SHA to trigger 409!
        drifted_sha = "e" * 64
        hook_state = {"calls": 0}

        def _reapply_revoke_then_409(**_kwargs):
            hook_state["calls"] += 1
            if hook_state["calls"] == 1:
                assert store_a.remote_access.revoke_grant("grant-mbp", reason="r5_reapply_inflight_revoke")["ok"] is True
            elif hook_state["calls"] == 2:
                # Gateway drifted out-of-band before eviction CAS check -> returns 409 RA_EXPECTED_SHA_MISMATCH!
                gw_a.active_sha256 = drifted_sha
                gw_a.generation = "gen-20261214999999-eeeeeeee"

        gw_a.on_apply_hook = _reapply_revoke_then_409
        r_reapply = client_a.post(f"/api/publish/reapply?sha={live_sha_a}", headers=headers_a)
        gw_a.on_apply_hook = None
        assert r_reapply.status_code == 200
        body = r_reapply.json()
        assert body["ok"] is False
        assert body["error_code"] == "RA_REVOKED_CREDENTIAL_IN_ARTIFACT"
        assert body["compensation_code"] == "CAS_MISMATCH_NEEDS_RECONCILE"
        assert store_a.load_live_manifest()["gateway_sync"]["ok"] is False

        # 1) intent.json MUST now be persisted as 'uncertain' (NOT 'committed'!) with revocation_version & reason
        intent_after = store_a.remote_access.load_intent()
        assert intent_after["status"] == "uncertain"
        assert intent_after["source"] == "reapply_eviction_unconfirmed"
        assert intent_after["revocation_version"] == store_a.remote_access.revocation_version()
        assert intent_after["reason"] == "CAS_MISMATCH_NEEDS_RECONCILE"
        assert intent_after["last_error_code"] == "CAS_MISMATCH_NEEDS_RECONCILE"
        assert intent_after["convergent_recovery"] is True

        # 2) reconcile_pending_intent MUST NOT misclassify as 'clean' or 'aborted' (even with gateway ready!)
        rec = reconcile_pending_intent(store_a, app_a.state.gateway_driver)
        assert rec["status"] == "uncertain" and rec["reconciled"] is False
        assert store_a.remote_access.load_intent()["status"] == "uncertain"

        # 3) Device subscriptions MUST be locked at 503 (even for non-revoked phone!)
        assert client_a.get(f"/sub?token={phone_tok}&target=clash&device=phone").status_code == 503

        # 4) Background auto-refresh (use_active_remote_access=True) MUST be blocked with ZERO gateway apply calls!
        applies_before_auto = gw_a.apply_calls
        async def _run_auto():
            out: dict[str, Any] = {}
            async for ev, data in run_validation_pipeline(
                store_a,
                app_a.state.renderer,
                app_a.state.settings,
                apply=True,
                message="Auto-refresh after reapply 409",
                check_remote=False,
                check_router=True,
                reload_gateway=True,
                gateway_driver=app_a.state.gateway_driver,
                use_active_remote_access=True,
            ):
                if ev == "result":
                    out = data
            return out

        auto_res = asyncio.run(_run_auto())
        assert auto_res["passed"] is False and auto_res["applied"] is False
        assert auto_res["error_code"] == "RA_PUBLISH_UNCERTAIN_LOCKED"
        assert gw_a.apply_calls == applies_before_auto
        assert gw_a.active_sha256 == drifted_sha

        # 5) Explicit convergent recovery publish (removing revoked grant-mbp) pushes latest revocations & unlocks phone!
        clean_draft = _sample_enabled_payload(revision=store_a.remote_access.load_draft().revision)
        clean_draft["grants"] = [g for g in clean_draft["grants"] if g["id"] != "grant-mbp"]
        assert client_a.put("/api/remote-access", json=clean_draft, headers=headers_a).status_code == 200
        r_recover = client_a.post(
            "/api/publish/apply",
            json={"message": "Convergent recovery after reapply 409", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers_a,
        )
        res_recover = next(d for ev, d in _parse_sse(r_recover.text) if ev == "result")
        assert res_recover["passed"] is True and res_recover["applied"] is True
        assert store_a.remote_access.load_intent()["status"] == "committed"
        assert "ra-u-mbp" in gw_a.revoked_users
        assert client_a.get(f"/sub?token={phone_tok}&target=clash&device=phone").status_code == 200
        assert client_a.get(f"/sub?token={mbp_tok}&target=clash&device=mbp").status_code == 403
    finally:
        _stop_patches(patches_a)

    # --- Part B: reapply + concurrent revoke + gateway not-ready after eviction -> ALSO locks uncertain ---
    env_b = _build_managed_env(tmp_path / "r5_b")
    app_b, client_b, headers_b = env_b["app"], env_b["client"], env_b["headers"]
    store_b = app_b.state.store
    gw_b = _FakeUDSGateway()
    patches_b = _bind_fake_gateway(app_b, gw_b)
    try:
        assert client_b.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers_b).status_code == 200
        r_v1_b = client_b.post(
            "/api/publish/apply",
            json={"message": "R5B v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers_b,
        )
        assert next(d for ev, d in _parse_sse(r_v1_b.text) if ev == "result")["applied"] is True
        live_sha_b = store_b.load_live_manifest()["commit_sha"]
        phone_tok_b = client_b.post(
            "/api/remote-access/grants/grant-phone/tokens",
            json={"target": "clash", "expires_in_days": 30},
            headers=headers_b,
        ).json()["token"]

        gw_b.ready = False
        rev_b = {"done": False}

        def _revoke_in_not_ready_reapply(**_kwargs):
            if not rev_b["done"]:
                rev_b["done"] = True
                store_b.remote_access.revoke_grant("grant-mbp", reason="r5_b_not_ready_revoke")

        gw_b.on_apply_hook = _revoke_in_not_ready_reapply
        r_reapply_b = client_b.post(f"/api/publish/reapply?sha={live_sha_b}", headers=headers_b)
        gw_b.on_apply_hook = None
        body_b = r_reapply_b.json()
        assert body_b["ok"] is False
        assert body_b["compensation_code"] == "GW_NOT_READY"
        assert store_b.remote_access.load_intent()["status"] == "uncertain"
        assert store_b.remote_access.load_intent()["reason"] == "GW_NOT_READY"
        assert client_b.get(f"/sub?token={phone_tok_b}&target=clash&device=phone").status_code == 503
        # Even once gateway flips back to ready=True, reconcile MUST NOT unlock to clean/aborted!
        gw_b.ready = True
        assert reconcile_pending_intent(store_b, app_b.state.gateway_driver)["status"] == "uncertain"
        assert client_b.get(f"/sub?token={phone_tok_b}&target=clash&device=phone").status_code == 503
    finally:
        _stop_patches(patches_b)

    # --- Part C: reapply + concurrent emergency_disable + compensation 409 -> preserves emergency priority (NEVER downgrades to uncertain!) ---
    env_c = _build_managed_env(tmp_path / "r5_c")
    app_c, client_c, headers_c = env_c["app"], env_c["client"], env_c["headers"]
    store_c = app_c.state.store
    gw_c = _FakeUDSGateway()
    patches_c = _bind_fake_gateway(app_c, gw_c)
    try:
        assert client_c.put("/api/remote-access", json=_sample_enabled_payload(revision=0), headers=headers_c).status_code == 200
        r_v1_c = client_c.post(
            "/api/publish/apply",
            json={"message": "R5C v1", "check_remote": False, "check_router": True, "reload_gateway": True},
            headers=headers_c,
        )
        assert next(d for ev, d in _parse_sse(r_v1_c.text) if ev == "result")["applied"] is True
        live_sha_c = store_c.load_live_manifest()["commit_sha"]

        hook_c = {"calls": 0}

        def _emergency_then_409(**_kwargs):
            hook_c["calls"] += 1
            if hook_c["calls"] == 1:
                store_c.remote_access.emergency_disable()
            elif hook_c["calls"] == 2:
                gw_c.active_sha256 = "f" * 64
                gw_c.generation = "gen-20261214999999-ffffffff"

        gw_c.on_apply_hook = _emergency_then_409
        r_reapply_c = client_c.post(f"/api/publish/reapply?sha={live_sha_c}", headers=headers_c)
        gw_c.on_apply_hook = None
        assert r_reapply_c.status_code == 200
        body_c = r_reapply_c.json()
        assert body_c["ok"] is False
        assert body_c["error_code"] == "RA_EMERGENCY_DISABLED_LOCKED"
        assert body_c["compensation_code"] == "CAS_MISMATCH_NEEDS_RECONCILE"
        # Emergency priority MUST remain intact and MUST NOT be downgraded to 'uncertain'!
        assert store_c.remote_access.is_emergency_disabled() is True
        assert store_c.remote_access.load_intent()["status"] != "uncertain"
        rec_c = reconcile_pending_intent(store_c, app_c.state.gateway_driver)
        assert rec_c["status"] == "emergency_disabled"
        assert rec_c["error_code"] == "RA_EMERGENCY_DISABLED_LOCKED"

        # Auto-refresh is blocked with RA_EMERGENCY_DISABLED_LOCKED (not downgraded!)
        async def _run_auto_c():
            out: dict[str, Any] = {}
            async for ev, data in run_validation_pipeline(
                store_c,
                app_c.state.renderer,
                app_c.state.settings,
                apply=True,
                message="Auto-refresh under emergency",
                check_remote=False,
                check_router=True,
                reload_gateway=True,
                gateway_driver=app_c.state.gateway_driver,
                use_active_remote_access=True,
            ):
                if ev == "result":
                    out = data
            return out

        auto_res_c = asyncio.run(_run_auto_c())
        assert auto_res_c["applied"] is False
        assert auto_res_c["error_code"] == "RA_EMERGENCY_DISABLED_LOCKED"
    finally:
        _stop_patches(patches_c)






