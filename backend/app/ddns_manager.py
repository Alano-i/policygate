"""Anti-pollution Mode B DDNS Manager.

Strict safety guarantees:
- NEVER writes proxy exit IPs: cross-excludes all enabled upstream proxy server literal IPs
  (`DDNS_PROXY_IP_DETECTED`), fails closed if proxy node list cannot be read
  (`DDNS_PROXY_LIST_UNAVAILABLE`), and independently rejects RFC1918, CGNAT, loopback,
  link-local, multicast, documentation, and reserved IP ranges.
- Strict WAN evidence gate:
  - IPv4 accepts `evidence_level in {"verified_direct", "consensus_public"}` (excluding local CGNAT
    for `consensus_public`) with >=2 consistent China HTTPS echo sources after `SO_MARK=0x0200`
    proxy bypass, supporting home deployments behind a main router NAT out of the box.
  - IPv6 is disabled by default (`families: ["ipv4"]`), and when explicitly enabled still requires
    `direct_interface_match == True`, non-temporary/non-deprecated interface, `verified_direct`,
    AND >=2 consistent echo sources.
  - Missing, inconsistent, private/CGNAT, or proxy-IP WAN results automatically pause DDNS
    (`paused_unverified_wan`) while keeping existing DNS records intact and NEVER blocking
    DNS-01 certificate flows.
- Strict pre-write re-verification under store lock: re-checks credential fingerprint/version,
  emergency-disable flag, live config enablement, and shutdown signal immediately before DNS write.
- Strict `(provider, fqdn, zone_id)` ownership triple binding for `owned_record_id`.
- Periodic remote DNS read-back (`last_remote_verified_at`, default every 30 minutes or on explicit
  manual sync) detects external deletion/modification even when the local WAN IP has not changed.
- 2-round debounce (>=60s) + post-write cooldown (300s) + provider-shared exponential backoff
  (60s -> 3600s, honoring HTTP `Retry-After`) computed from post-response timestamps.
- Disabling DDNS freezes existing DNS records without deleting them.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Literal

from .device_registry import (
    _parse_unifi_bool,
    _sanitize_unifi_error,
    _sanitize_unifi_text,
    fetch_unifi_wan_interfaces,
    parse_unifi_env_full,
)
from .dns_providers import (
    DNSProviderAdapter,
    DNSProviderError,
    DNSZone,
    _try_normalize_ip,
    create_dns_provider_adapter,
)
from .remote_access import (
    ERROR_CODE_MESSAGES,
    RemoteAccessConfigV1,
    parse_utc_iso,
    sanitize_sensitive_text,
)

logger = logging.getLogger("policy-panel.ddns")

DEFAULT_DEBOUNCE_MIN_INTERVAL_SEC = 60
DEFAULT_COOLDOWN_SEC = 300
DEFAULT_REMOTE_VERIFY_INTERVAL_SEC = 1800
DEFAULT_MIN_BACKOFF_SEC = 60
DEFAULT_MAX_BACKOFF_SEC = 3600
MAX_RETRY_AFTER_SEC = 86400

_EXCLUDED_V4_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmarking / FakeIP
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)

_GLOBAL_V6_ROOT = ipaddress.ip_network("2000::/3")
_EXCLUDED_V6_NETS = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("2001:2::/48"),
    ipaddress.ip_network("2001:10::/28"),
    ipaddress.ip_network("2001:20::/28"),
    ipaddress.ip_network("2001:db8::/32"),      # Documentation
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

_CONFLICT_ERROR_CODES = frozenset(
    {
        "DNS_RECORD_TAKEOVER_REQUIRED",
        "DNS_RECORD_CONFLICT_CNAME",
        "DNS_RECORD_CONFLICT_MULTIPLE",
        "DNS_RECORD_CONFLICT_PROXIED",
        "DNS_RECORD_CONFLICT_LINE",
        "DNS_RECORD_MODIFIED_EXTERNALLY",
    }
)

_PERMANENT_ERROR_CODES = frozenset(
    {
        "DNS_AUTH_FAILED",
        "DNS_PERMISSION_DENIED",
        "DNS_ZONE_NOT_FOUND",
        "DNS_ZONE_DELEGATED_UNOWNED",
        "DNS_CREDENTIALS_INVALID",
        "DNS_PAGINATION_TRUNCATED",
        "DNS_TTL_TOO_LOW",
    }
)


class ProxyNodeListUnavailableError(RuntimeError):
    """Raised when enabled proxy node server IPs cannot be reliably read (Fail-Closed)."""


class _DDNSPreWriteAbort(RuntimeError):
    """Internal control-flow abort raised by upsert_address pre_write_guard right before HTTP write."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def is_strict_public_ip(raw_ip: str, family: str) -> tuple[bool, str]:
    """Independently verify that `raw_ip` is a strict global unicast IP matching `family`."""
    text = str(raw_ip or "").strip()
    if not text:
        return False, ""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False, ""

    if family == "ipv4":
        if not isinstance(addr, ipaddress.IPv4Address):
            return False, ""
        if any(addr in net for net in _EXCLUDED_V4_NETS):
            return False, ""
        if not addr.is_global:
            return False, ""
        return True, addr.compressed

    if family == "ipv6":
        if not isinstance(addr, ipaddress.IPv6Address) or addr.ipv4_mapped is not None:
            return False, ""
        if addr not in _GLOBAL_V6_ROOT:
            return False, ""
        if any(addr in net for net in _EXCLUDED_V6_NETS):
            return False, ""
        if not addr.is_global:
            return False, ""
        return True, addr.compressed

    return False, ""


def _verify_subscription_files_readable(store: Any) -> None:
    """Ensure existing nodes.json, subscriptions.json, and enabled subscription caches match strict schema (Fail-Closed)."""
    nodes_path = getattr(store, "nodes_path", None)
    if isinstance(nodes_path, Path) and nodes_path.is_file():
        try:
            ndata = json.loads(nodes_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ProxyNodeListUnavailableError("nodes.json 无法读取或解析") from exc
        if isinstance(ndata, dict):
            if "nodes" in ndata and not isinstance(ndata["nodes"], list):
                raise ProxyNodeListUnavailableError("nodes.json 缺少合法 nodes 列表")
            nlist = ndata.get("nodes", [])
        elif isinstance(ndata, list):
            nlist = ndata
        else:
            raise ProxyNodeListUnavailableError("nodes.json 结构无效")
        if any(not isinstance(item, dict) for item in nlist):
            raise ProxyNodeListUnavailableError("nodes.json 包含非对象节点项")

    subs_path = getattr(store, "subscriptions_path", None)
    if not isinstance(subs_path, Path) or not subs_path.is_file():
        return
    try:
        sub_doc = json.loads(subs_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ProxyNodeListUnavailableError("subscriptions.json 无法读取或解析") from exc
    if not isinstance(sub_doc, dict):
        raise ProxyNodeListUnavailableError("subscriptions.json 格式异常")
    subs = sub_doc.get("subscriptions", [])
    if not isinstance(subs, list) or any(not isinstance(s, dict) for s in subs):
        raise ProxyNodeListUnavailableError("subscriptions.json 缺少合法 subscriptions 列表")
    cache_dir = getattr(store, "subscriptions_cache_dir", None)
    if not isinstance(cache_dir, Path):
        return
    for sub in subs:
        if not sub.get("id") or not sub.get("enabled", True):
            continue
        sub_id = str(sub["id"])
        safe_id = "".join(ch for ch in sub_id if ch.isalnum() or ch in {"_", "-"})
        cache_file = cache_dir / f"{safe_id}.json"
        if cache_file.is_file():
            try:
                cdata = json.loads(cache_file.read_text(encoding="utf-8"))
            except Exception as exc:
                raise ProxyNodeListUnavailableError(f"订阅缓存 {safe_id}.json 无法读取或解析") from exc
            if isinstance(cdata, dict):
                if "outbounds" not in cdata or not isinstance(cdata["outbounds"], list):
                    raise ProxyNodeListUnavailableError(f"订阅缓存 {safe_id}.json 缺少合法 outbounds 列表")
                obs = cdata["outbounds"]
            elif isinstance(cdata, list):
                obs = cdata
            else:
                raise ProxyNodeListUnavailableError(f"订阅缓存 {safe_id}.json 结构无效")
            if any(not isinstance(item, dict) for item in obs):
                raise ProxyNodeListUnavailableError(f"订阅缓存 {safe_id}.json 包含非对象 outbound 项")


def collect_known_proxy_node_ips(store: Any) -> set[str]:
    """Collect normalized literal IP addresses of all currently enabled upstream proxy nodes.

    Fail-Closed: raises `ProxyNodeListUnavailableError` on ANY read/parse/schema error instead of
    silently degrading to an empty exclusion set!
    """
    if store is None or not hasattr(store, "get_enabled_outbounds"):
        raise ProxyNodeListUnavailableError("存储实例缺少 get_enabled_outbounds 接口")

    _verify_subscription_files_readable(store)
    try:
        outbounds = store.get_enabled_outbounds()
    except ProxyNodeListUnavailableError:
        raise
    except Exception as exc:
        raise ProxyNodeListUnavailableError("读取启用代理节点列表失败") from exc

    if not isinstance(outbounds, list) or any(not isinstance(ob, dict) for ob in outbounds):
        raise ProxyNodeListUnavailableError("启用代理节点列表类型无效")

    ips: set[str] = set()
    for ob in outbounds:
        for key in ("server", "server_address"):
            raw = ob.get(key)
            if not isinstance(raw, str):
                continue
            host = raw.strip()
            if not host:
                continue
            if host.startswith("[") and host.endswith("]"):
                host = host[1:-1]
            try:
                addr = ipaddress.ip_address(host)
            except ValueError:
                continue
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                ips.add(addr.ipv4_mapped.compressed)
            else:
                ips.add(addr.compressed)
    return ips


def _map_unverified_error_code(fam_probe: dict[str, Any], family: str) -> str:
    ev = str(fam_probe.get("evidence_level") or "unavailable").strip().lower()
    if ev == "cgnat_or_private":
        return "DDNS_WAN_CGNAT_OR_PRIVATE"
    if ev == "inconsistent":
        return "DDNS_WAN_INCONSISTENT"
    if ev == "unavailable":
        return "DDNS_WAN_UNAVAILABLE"
    if family == "ipv6":
        if fam_probe.get("temporary_or_deprecated_only") or not fam_probe.get("direct_interface_match"):
            return "DDNS_IPV6_UNVERIFIED_INTERFACE"
    if fam_probe.get("local_cgnat_detected"):
        return "DDNS_WAN_CGNAT_OR_PRIVATE"
    src_succ = int(fam_probe.get("sources_succeeded") or 0)
    src_agreed = int(fam_probe.get("sources_agreed") or 0)
    if src_succ < 2:
        return "DDNS_WAN_UNAVAILABLE"
    if src_agreed < 2 or src_agreed != src_succ:
        return "DDNS_WAN_INCONSISTENT"
    return "DDNS_WAN_UNVERIFIED_UPSTREAM"


def _compute_backoff_seconds(consecutive_errors: int, retry_after: int | None) -> int:
    step = max(1, int(consecutive_errors))
    exp_delay = min(DEFAULT_MAX_BACKOFF_SEC, DEFAULT_MIN_BACKOFF_SEC * (2 ** min(step - 1, 10)))
    if retry_after is not None and retry_after > 0:
        return max(exp_delay, min(int(retry_after), MAX_RETRY_AFTER_SEC))
    return exp_delay


def _sanitize_wan_probe_summary(probe: dict[str, Any] | None) -> dict[str, Any] | None:
    if probe is None:
        return None
    if not isinstance(probe, dict):
        return {"ok": False, "error_code": "GW_UNREACHABLE"}
    out: dict[str, Any] = {
        "ok": bool(probe.get("ok", False)),
        "probed_at": probe.get("probed_at"),
    }
    if probe.get("source"):
        out["source"] = str(probe.get("source"))
    if probe.get("wan_key"):
        out["wan_key"] = str(probe.get("wan_key"))
    if not out["ok"]:
        out["error_code"] = str(probe.get("error_code") or "GW_UNREACHABLE")
        return out
    for fam in ("ipv4", "ipv6"):
        fp = probe.get(fam)
        if isinstance(fp, dict):
            out[fam] = {
                "candidate_ip": str(fp.get("candidate_ip") or ""),
                "sources_succeeded": int(fp.get("sources_succeeded") or 0),
                "sources_agreed": int(fp.get("sources_agreed") or 0),
                "sources_total": int(fp.get("sources_total") or 3),
                "direct_interface_match": bool(fp.get("direct_interface_match", False)),
                "matched_interface": str(fp.get("matched_interface") or ""),
                "temporary_or_deprecated_only": bool(fp.get("temporary_or_deprecated_only", False)),
                "local_cgnat_detected": bool(fp.get("local_cgnat_detected", False)),
                "explicit_direct_route_verified": bool(fp.get("explicit_direct_route_verified", False)),
                "evidence_level": str(fp.get("evidence_level") or "unavailable"),
                "reason": str(fp.get("reason") or ""),
            }
    return out


def _clear_family_ownership(fstate: dict[str, Any]) -> None:
    """Clear all record ownership metadata for a family whenever (provider, fqdn, zone_id) mismatches."""
    fstate["owned_record_id"] = ""
    fstate["owned_provider"] = ""
    fstate["owned_fqdn"] = ""
    fstate["zone_id"] = ""
    fstate["zone_name"] = ""
    fstate["current_ip"] = ""
    fstate["last_remote_verified_at"] = None


def _reset_family_for_target_change(fstate: dict[str, Any]) -> None:
    """Reset ownership, debounce candidates, cooldown anchor, and family-level retry backoff on target change."""
    _clear_family_ownership(fstate)
    fstate["pending_candidate_ip"] = ""
    fstate["consecutive_hits"] = 0
    fstate["first_seen_at"] = None
    fstate["last_updated_at"] = None
    fstate["next_retry_at"] = None
    fstate["consecutive_errors"] = 0
    fstate["last_error_code"] = ""
    fstate["last_error_message"] = ""
    fstate["source_reverify_required"] = False
    fstate["conflicts"] = []
    if fstate.get("status") != "disabled":
        fstate["status"] = "idle"


def _family_ownership_matches(
    fstate: dict[str, Any],
    *,
    provider: str,
    fqdn: str,
    zone_id: str | None = None,
) -> bool:
    if not str(fstate.get("owned_record_id") or "").strip():
        return False
    if str(fstate.get("owned_provider") or "").strip().lower() != provider:
        return False
    if str(fstate.get("owned_fqdn") or "").strip().lower() != fqdn:
        return False
    stored_zone_id = str(fstate.get("zone_id") or "").strip()
    if not stored_zone_id:
        return False
    if zone_id is not None and stored_zone_id != str(zone_id).strip():
        return False
    return True


class DDNSManager:
    """Serialized, anti-pollution Mode B DDNS controller backed by SECRETS_DIR/remote-access/ddns_state.json."""

    def __init__(
        self,
        store: Any,
        gateway_driver_getter: Callable[[], Any],
        *,
        adapter_factory: Callable[[str, dict[str, str]], DNSProviderAdapter] | None = None,
        unifi_env_path: Path | None = None,
        unifi_wan_fetcher: Callable[[Path], dict[str, Any]] | None = None,
        debounce_min_interval_sec: int = DEFAULT_DEBOUNCE_MIN_INTERVAL_SEC,
        cooldown_sec: int = DEFAULT_COOLDOWN_SEC,
        remote_verify_interval_sec: int = DEFAULT_REMOTE_VERIFY_INTERVAL_SEC,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._store = store
        self._gateway_driver_getter = gateway_driver_getter
        self._adapter_factory = adapter_factory or (
            lambda provider, creds: create_dns_provider_adapter(provider, creds)
        )
        if unifi_env_path is not None:
            self._unifi_env_path = Path(unifi_env_path).resolve()
        else:
            secrets_dir = getattr(store, "secrets_dir", None)
            self._unifi_env_path = (Path(secrets_dir).resolve() / "unifi.env") if secrets_dir is not None else Path("unifi.env")
        self._unifi_wan_fetcher = unifi_wan_fetcher
        self.debounce_min_interval_sec = max(0, int(debounce_min_interval_sec))
        self.cooldown_sec = max(0, int(cooldown_sec))
        self.remote_verify_interval_sec = max(0, int(remote_verify_interval_sec))
        self.shutdown_wait_poll_sec = 5.0
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._shutdown_event = threading.Event()
        self._inflight_cond = threading.Condition()
        self._inflight_count = 0

    def request_shutdown(self) -> None:
        """Signal any in-flight or queued DDNS sync to abort before issuing DNS writes."""
        with self._inflight_cond:
            self._shutdown_event.set()
            self._inflight_cond.notify_all()

    def is_shutting_down(self) -> bool:
        return self._shutdown_event.is_set()

    def wait_idle(self, timeout: float = 10.0) -> bool:
        """Wait for all in-flight DDNS sync threads to exit cleanly during lifespan teardown."""
        with self._inflight_cond:
            return self._inflight_cond.wait_for(lambda: self._inflight_count == 0, timeout=max(0.0, float(timeout)))

    def _now_utc(self, fixed_now: datetime | None) -> datetime:
        if fixed_now is not None:
            return fixed_now.astimezone(timezone.utc)
        return self._clock().astimezone(timezone.utc)

    def should_run_background_sync(self) -> bool:
        """Precondition check for the lifespan background loop (always invoked off event loop)."""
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
        return bool(
            active.enabled
            and active.mode == "managed"
            and active.ddns_enabled
            and active.fqdn
        )

    def sync_background_tick(self) -> dict[str, Any] | None:
        """Execute one background DDNS tick ONLY when active Mode B + DDNS + credentials are enabled."""
        with self._inflight_cond:
            if self._shutdown_event.is_set():
                return None
            self._inflight_count += 1
        try:
            if not self.should_run_background_sync():
                return None
            active = self._store.remote_access.load_active()
            return self.sync_once(
                active,
                allow_takeover=False,
                verify_remote=False,
                config_source="active",
            )
        finally:
            with self._inflight_cond:
                self._inflight_count -= 1
                if self._inflight_count == 0:
                    self._inflight_cond.notify_all()

    def _reverify_before_dns_write(
        self,
        *,
        expected_provider: str,
        expected_fp: str,
        expected_updated_at: Any,
        config_source: Literal["active", "draft"] | None,
        fallback_config: RemoteAccessConfigV1,
        expected_fqdn: str,
        family: str,
        candidate_ip: str = "",
        expected_ip_source: str = "public_probe",
        expected_unifi_wan: str = "",
    ) -> tuple[bool, str, str]:
        """Re-check proxy node IPs first, then hold ra_store.lock as the final pre-write gate for shutdown, emergency disable, credentials version, and live config."""
        if self._shutdown_event.is_set():
            return False, "DDNS_ABORTED_SHUTDOWN", ERROR_CODE_MESSAGES["DDNS_ABORTED_SHUTDOWN"]

        # 1. Re-scan live enabled proxy node server IPs FIRST (outside ra_store.lock, Fail-Closed)
        try:
            fresh_proxy_ips = collect_known_proxy_node_ips(self._store)
        except ProxyNodeListUnavailableError:
            return False, "DDNS_PROXY_LIST_UNAVAILABLE", ERROR_CODE_MESSAGES["DDNS_PROXY_LIST_UNAVAILABLE"]
        if candidate_ip and candidate_ip in fresh_proxy_ips:
            return False, "DDNS_PROXY_IP_DETECTED", ERROR_CODE_MESSAGES["DDNS_PROXY_IP_DETECTED"]

        # 2. Final serialized gate under ra_store.lock right before HTTP create/update:
        #    guarantees any emergency disable / credential clear or rotation / config change / shutdown
        #    that completed while blocked in get_enabled_outbounds() aborts the DNS write!
        ra_store = self._store.remote_access
        with ra_store.lock:
            if self._shutdown_event.is_set():
                return False, "DDNS_ABORTED_SHUTDOWN", ERROR_CODE_MESSAGES["DDNS_ABORTED_SHUTDOWN"]
            if ra_store.is_emergency_disabled():
                return False, "RA_EMERGENCY_DISABLED_LOCKED", ERROR_CODE_MESSAGES["RA_EMERGENCY_DISABLED_LOCKED"]

            latest_creds = ra_store.get_dns_credentials_raw()
            if not isinstance(latest_creds, dict):
                return False, "DNS_CREDENTIALS_MISSING", ERROR_CODE_MESSAGES["DNS_CREDENTIALS_MISSING"]
            if (
                str(latest_creds.get("provider") or "") != expected_provider
                or str(latest_creds.get("credential_fingerprint_short") or "") != expected_fp
                or latest_creds.get("updated_at") != expected_updated_at
            ):
                return False, "DDNS_CREDENTIALS_CHANGED", ERROR_CODE_MESSAGES["DDNS_CREDENTIALS_CHANGED"]

            source = config_source
            if source is None:
                if fallback_config.enabled and ra_store.active_path.exists():
                    source = "active"
                elif ra_store.draft_path.exists():
                    source = "draft"

            if source == "active":
                latest_cfg = ra_store.load_active()
                latest_ip_source = str(getattr(latest_cfg, "ddns_ip_source", "public_probe") or "public_probe").strip().lower()
                latest_unifi_wan = (
                    str(getattr(latest_cfg, "ddns_unifi_wan", "") or "").strip().lower()
                    if latest_ip_source == "unifi_wan"
                    else ""
                )
                if (
                    not latest_cfg.enabled
                    or latest_cfg.mode != "managed"
                    or not latest_cfg.ddns_enabled
                    or str(latest_cfg.fqdn or "").strip().lower() != expected_fqdn
                    or family not in set(latest_cfg.families or [])
                    or latest_ip_source != expected_ip_source
                    or (expected_ip_source == "unifi_wan" and latest_unifi_wan != expected_unifi_wan)
                ):
                    return False, "DDNS_CONFIG_CHANGED", ERROR_CODE_MESSAGES["DDNS_CONFIG_CHANGED"]
            elif source == "draft":
                latest_cfg = ra_store.load_draft()
                latest_ip_source = str(getattr(latest_cfg, "ddns_ip_source", "public_probe") or "public_probe").strip().lower()
                latest_unifi_wan = (
                    str(getattr(latest_cfg, "ddns_unifi_wan", "") or "").strip().lower()
                    if latest_ip_source == "unifi_wan"
                    else ""
                )
                if (
                    latest_cfg.mode != "managed"
                    or not latest_cfg.ddns_enabled
                    or str(latest_cfg.fqdn or "").strip().lower() != expected_fqdn
                    or family not in set(latest_cfg.families or [])
                    or latest_ip_source != expected_ip_source
                    or (expected_ip_source == "unifi_wan" and latest_unifi_wan != expected_unifi_wan)
                ):
                    return False, "DDNS_CONFIG_CHANGED", ERROR_CODE_MESSAGES["DDNS_CONFIG_CHANGED"]

        return True, "", ""

    def _probe_unifi_wan(
        self,
        config: RemoteAccessConfigV1,
        known_secrets: list[str],
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Read specified UniFi gateway WAN interface and normalize into the anti-pollution DDNS probe contract."""
        wan_key = str(getattr(config, "ddns_unifi_wan", "") or "").strip().lower()
        probed_at = self._now_utc(now).isoformat()
        unifi_cfg_raw = parse_unifi_env_full(self._unifi_env_path)
        unifi_api_key = str(unifi_cfg_raw.get("api_key") or "")
        extra_secrets = list(known_secrets)
        if unifi_api_key:
            extra_secrets.append(unifi_api_key)

        fetcher = self._unifi_wan_fetcher
        try:
            data = fetcher(self._unifi_env_path) if callable(fetcher) else fetch_unifi_wan_interfaces(self._unifi_env_path)
        except Exception as exc:
            safe_err = sanitize_sensitive_text(_sanitize_unifi_error(exc, unifi_api_key), extra_secrets)
            logger.warning("DDNS UniFi WAN probe failed (%s): %s", wan_key or "-", safe_err)
            return {
                "ok": False,
                "source": "unifi_wan",
                "wan_key": wan_key,
                "probed_at": probed_at,
                "error_code": "DDNS_UNIFI_API_ERROR",
                "error_message": (
                    f"{ERROR_CODE_MESSAGES['DDNS_UNIFI_API_ERROR']}（{safe_err}）"
                    if safe_err
                    else ERROR_CODE_MESSAGES["DDNS_UNIFI_API_ERROR"]
                ),
                "enter_backoff": True,
            }

        if not isinstance(data, dict) or not data.get("configured"):
            return {
                "ok": False,
                "source": "unifi_wan",
                "wan_key": wan_key,
                "probed_at": probed_at,
                "error_code": "DDNS_UNIFI_UNCONFIGURED",
                "error_message": ERROR_CODE_MESSAGES["DDNS_UNIFI_UNCONFIGURED"],
                "enter_backoff": False,
            }

        if not wan_key:
            return {
                "ok": False,
                "source": "unifi_wan",
                "wan_key": "",
                "probed_at": probed_at,
                "error_code": "DDNS_UNIFI_WAN_NOT_FOUND",
                "error_message": ERROR_CODE_MESSAGES["DDNS_UNIFI_WAN_NOT_FOUND"],
                "enter_backoff": False,
            }

        wans = data.get("wans") if isinstance(data.get("wans"), list) else []
        target_wan = next(
            (w for w in wans if isinstance(w, dict) and str(w.get("wan_key") or "").strip().lower() == wan_key),
            None,
        )
        if target_wan is None:
            return {
                "ok": False,
                "source": "unifi_wan",
                "wan_key": wan_key,
                "probed_at": probed_at,
                "error_code": "DDNS_UNIFI_WAN_NOT_FOUND",
                "error_message": f"在 UniFi 网关中未找到指定的 WAN 接口 {wan_key}，已暂停写入 DDNS",
                "enter_backoff": False,
            }

        if not _parse_unifi_bool(target_wan.get("enable"), default=True) or not _parse_unifi_bool(
            target_wan.get("up"), default=False
        ):
            return {
                "ok": False,
                "source": "unifi_wan",
                "wan_key": wan_key,
                "probed_at": probed_at,
                "error_code": "DDNS_UNIFI_WAN_DOWN",
                "error_message": f"所选 UniFi 网关接口 {wan_key} 当前处于离线或停用状态，已暂停写入 DDNS",
                "enter_backoff": False,
            }

        ifname = _sanitize_unifi_text(target_wan.get("ifname") or "", unifi_api_key)
        matched_label = f"{wan_key} ({ifname})" if ifname else wan_key

        raw_v4 = str(target_wan.get("ipv4") or "").strip()
        v4_cat = str(target_wan.get("ipv4_category") or ("none" if not raw_v4 else "")).strip().lower()
        is_pub_v4, norm_v4 = is_strict_public_ip(raw_v4, "ipv4")
        if is_pub_v4 and bool(target_wan.get("is_public_ipv4", True)):
            ipv4_probe: dict[str, Any] = {
                "candidate_ip": norm_v4,
                "sources_succeeded": 1,
                "sources_agreed": 1,
                "sources_total": 1,
                "direct_interface_match": True,
                "matched_interface": matched_label,
                "temporary_or_deprecated_only": False,
                "local_cgnat_detected": False,
                "explicit_direct_route_verified": True,
                "evidence_level": "unifi_gateway_api",
                "reason": f"unifi_{wan_key}",
            }
        else:
            cat_text_map = {
                "cgnat": "CGNAT 运营商内网",
                "private": "私网地址",
                "reserved": "保留/文档地址",
                "none": "未获取 IPv4",
            }
            cat_desc = cat_text_map.get(v4_cat, "非公网地址")
            ipv4_probe = {
                "candidate_ip": raw_v4,
                "sources_succeeded": 0,
                "sources_agreed": 0,
                "sources_total": 1,
                "direct_interface_match": False,
                "matched_interface": matched_label,
                "temporary_or_deprecated_only": False,
                "local_cgnat_detected": v4_cat == "cgnat",
                "explicit_direct_route_verified": False,
                "evidence_level": "cgnat_or_private" if raw_v4 else "unavailable",
                "reason": f"unifi_{wan_key}_not_public",
                "unifi_error_code": "DDNS_UNIFI_WAN_NOT_PUBLIC",
                "unifi_error_message": f"所选 UniFi WAN 口 {matched_label} 无公网 IPv4（{cat_desc}），已拒绝写入 DDNS",
            }

        raw_v6_list = target_wan.get("ipv6") if isinstance(target_wan.get("ipv6"), list) else []
        norm_v6 = ""
        for item in raw_v6_list:
            ok_v6, cand_v6 = is_strict_public_ip(str(item or ""), "ipv6")
            if ok_v6 and cand_v6:
                norm_v6 = cand_v6
                break
        if norm_v6 and bool(target_wan.get("is_public_ipv6", True)):
            ipv6_probe: dict[str, Any] = {
                "candidate_ip": norm_v6,
                "sources_succeeded": 1,
                "sources_agreed": 1,
                "sources_total": 1,
                "direct_interface_match": True,
                "matched_interface": matched_label,
                "temporary_or_deprecated_only": False,
                "local_cgnat_detected": False,
                "explicit_direct_route_verified": True,
                "evidence_level": "unifi_gateway_api",
                "reason": f"unifi_{wan_key}",
            }
        else:
            ipv6_probe = {
                "candidate_ip": "",
                "sources_succeeded": 0,
                "sources_agreed": 0,
                "sources_total": 1,
                "direct_interface_match": False,
                "matched_interface": matched_label,
                "temporary_or_deprecated_only": False,
                "local_cgnat_detected": False,
                "explicit_direct_route_verified": False,
                "evidence_level": "unavailable",
                "reason": f"unifi_{wan_key}_not_public",
                "unifi_error_code": "DDNS_UNIFI_WAN_NOT_PUBLIC",
                "unifi_error_message": f"所选 UniFi WAN 口 {matched_label} 无全局公网 IPv6，已拒绝写入 AAAA 记录",
            }

        return {
            "ok": True,
            "source": "unifi_wan",
            "wan_key": wan_key,
            "probed_at": data.get("fetched_at") or probed_at,
            "ipv4": ipv4_probe,
            "ipv6": ipv6_probe,
        }

    def _apply_provider_rate_limit(
        self,
        state: dict[str, Any],
        fstate: dict[str, Any],
        *,
        exc: DNSProviderError,
        resp_now: datetime,
        safe_msg: str,
    ) -> str:
        """Persist provider-wide shared 429 backoff computed strictly from post-response wall clock."""
        prov_errs = int(state.get("provider_consecutive_rate_limits") or 0) + 1
        delay = _compute_backoff_seconds(prov_errs, exc.retry_after)
        retry_until_iso = (resp_now + timedelta(seconds=delay)).isoformat()

        state["provider_consecutive_rate_limits"] = prov_errs
        state["provider_next_retry_at"] = retry_until_iso
        state["provider_last_rate_limit_code"] = exc.code

        fstate["status"] = "backoff"
        fstate["consecutive_errors"] = int(fstate.get("consecutive_errors") or 0) + 1
        fstate["next_retry_at"] = retry_until_iso
        fstate["last_error_code"] = exc.code
        fstate["last_error_message"] = safe_msg
        return retry_until_iso

    def _clear_provider_rate_limit(self, state: dict[str, Any]) -> None:
        state["provider_next_retry_at"] = None
        state["provider_consecutive_rate_limits"] = 0
        state["provider_last_rate_limit_code"] = ""

    def sync_once(
        self,
        config: RemoteAccessConfigV1,
        *,
        allow_takeover: bool = False,
        families_override: Iterable[str] | None = None,
        now: datetime | None = None,
        verify_remote: bool = False,
        config_source: Literal["active", "draft"] | None = None,
    ) -> dict[str, Any]:
        """Run one full anti-pollution DDNS probe & sync pass for IPv4 and/or IPv6."""
        with self._inflight_cond:
            if self._shutdown_event.is_set():
                return {
                    "ok": False,
                    "synced_any": False,
                    "wrote_any": False,
                    "error_code": "DDNS_ABORTED_SHUTDOWN",
                    "ddns_status": self._store.remote_access.get_ddns_status_summary(),
                    "wan_probe": None,
                }
            self._inflight_count += 1
        try:
            with self._lock:
                return self._sync_once_locked(
                    config,
                    allow_takeover=allow_takeover,
                    families_override=families_override,
                    now=now,
                    verify_remote=verify_remote,
                    config_source=config_source,
                )
        finally:
            with self._inflight_cond:
                self._inflight_count -= 1
                if self._inflight_count == 0:
                    self._inflight_cond.notify_all()

    def _sync_once_locked(
        self,
        config: RemoteAccessConfigV1,
        *,
        allow_takeover: bool,
        families_override: Iterable[str] | None,
        now: datetime | None,
        verify_remote: bool,
        config_source: Literal["active", "draft"] | None,
    ) -> dict[str, Any]:
        ra_store = self._store.remote_access
        ref_now = self._now_utc(now)
        now_iso = ref_now.isoformat()

        if self._shutdown_event.is_set():
            return {
                "ok": False,
                "synced_any": False,
                "wrote_any": False,
                "error_code": "DDNS_ABORTED_SHUTDOWN",
                "ddns_status": ra_store.get_ddns_status_summary(),
                "wan_probe": None,
            }

        known_secrets = self._store.collect_known_secrets()
        state = ra_store.load_ddns_state()
        creds_doc = ra_store.get_dns_credentials_raw()
        provider = str((creds_doc or {}).get("provider") or "").strip().lower()
        cred_fp = str((creds_doc or {}).get("credential_fingerprint_short") or "")
        cred_updated_at = (creds_doc or {}).get("updated_at")
        raw_creds = (creds_doc or {}).get("credentials") if isinstance(creds_doc, dict) else None
        fqdn = str(config.fqdn or "").strip().lower()

        # Detect target (provider, fqdn) changes before any backoff/debounce decision.
        # Only retain provider_next_retry_at when the active provider is non-empty AND identical to previous!
        prev_provider = str(state.get("provider") or "").strip().lower()
        prev_fqdn = str(state.get("fqdn") or "").strip().lower()
        provider_changed = bool(provider and prev_provider and prev_provider != provider)
        fqdn_changed = bool(fqdn and prev_fqdn and prev_fqdn != fqdn)

        if provider and prev_provider != provider:
            self._clear_provider_rate_limit(state)

        if fqdn:
            state["fqdn"] = fqdn
        if provider:
            state["provider"] = provider
        state["last_sync_at"] = now_iso

        # Detect IP source / UniFi WAN switch: preserve owned_record_id for the same (provider, fqdn, zone_id)
        # while resetting debounce candidates to prevent cross-source mis-confirmation.
        cur_ip_source = str(getattr(config, "ddns_ip_source", "public_probe") or "public_probe").strip().lower()
        if cur_ip_source not in {"public_probe", "unifi_wan"}:
            cur_ip_source = "public_probe"
        cur_unifi_wan = (
            str(getattr(config, "ddns_unifi_wan", "") or "").strip().lower()
            if cur_ip_source == "unifi_wan"
            else ""
        )
        prev_ip_source = str(state.get("ip_source") or "public_probe").strip().lower()
        prev_unifi_wan = str(state.get("unifi_wan") or "").strip().lower()
        ip_source_changed = bool(
            prev_ip_source != cur_ip_source
            or (cur_ip_source == "unifi_wan" and prev_unifi_wan != cur_unifi_wan)
        )
        state["ip_source"] = cur_ip_source
        state["unifi_wan"] = cur_unifi_wan

        # Reset family ownership, debounce candidate, and family-level retry backoff whenever
        # target (provider, fqdn) changes — REGARDLESS of whether owned_record_id is empty!
        for fam in ("ipv4", "ipv6"):
            fstate = state["families"][fam]
            fam_owned_prov = str(fstate.get("owned_provider") or "").strip().lower()
            fam_owned_fqdn = str(fstate.get("owned_fqdn") or "").strip().lower()
            target_changed = bool(
                provider_changed
                or fqdn_changed
                or (provider and fam_owned_prov and fam_owned_prov != provider)
                or (fqdn and fam_owned_fqdn and fam_owned_fqdn != fqdn)
            )
            if target_changed:
                _reset_family_for_target_change(fstate)
            elif ip_source_changed:
                # Preserve (provider, fqdn, zone_id) owned_record_id for smooth update, while
                # clearing debounce candidates & stale conflicts and forcing fresh 2-round debounce
                # so neither unchanged-IP fast path nor allow_takeover can bypass debounce across sources.
                fstate["pending_candidate_ip"] = ""
                fstate["consecutive_hits"] = 0
                fstate["first_seen_at"] = None
                fstate["conflicts"] = []
                fstate["source_reverify_required"] = True
                prev_err_code = str(fstate.get("last_error_code") or "")
                if prev_err_code.startswith("DDNS_UNIFI_"):
                    fstate["next_retry_at"] = None
                    fstate["consecutive_errors"] = 0
                    fstate["last_error_code"] = ""
                    fstate["last_error_message"] = ""
                    if fstate.get("status") in {"backoff", "paused_unverified_wan"}:
                        fstate["status"] = "idle"
                elif fstate.get("status") in {"paused_conflict", "paused_unverified_wan"}:
                    fstate["last_error_code"] = ""
                    fstate["last_error_message"] = ""
                    fstate["status"] = "idle"
                elif fstate.get("status") == "synced":
                    fstate["status"] = "idle"

        cfg_families = set(config.families or ["ipv4"])
        if families_override is not None:
            active_families = {f for f in families_override if f in {"ipv4", "ipv6"} and f in cfg_families}
        else:
            active_families = set(cfg_families)

        ddns_active = bool(config.ddns_enabled and config.mode == "managed" and fqdn)

        # Shared provider-level 429 backoff applies across BOTH IPv4 and IPv6 ONLY for the same provider
        prov_retry = parse_utc_iso(state.get("provider_next_retry_at"))
        same_provider = bool(provider and prev_provider == provider)
        provider_in_backoff = bool(same_provider and prov_retry is not None and prov_retry > ref_now)

        # Freeze disabled families immediately (NEVER delete existing DNS records);
        # families excluded only by families_override keep their existing state untouched.
        enabled_for_probe: list[str] = []
        for fam in ("ipv4", "ipv6"):
            fstate = state["families"][fam]
            if not ddns_active or fam not in cfg_families:
                fstate["status"] = "disabled"
                fstate["pending_candidate_ip"] = ""
                fstate["consecutive_hits"] = 0
                fstate["first_seen_at"] = None
                continue
            if fam not in active_families:
                continue

            if provider_in_backoff:
                fstate["status"] = "backoff"
                existing_retry = parse_utc_iso(fstate.get("next_retry_at"))
                if existing_retry is None or (prov_retry is not None and prov_retry > existing_retry):
                    fstate["next_retry_at"] = state["provider_next_retry_at"]
                fstate["last_error_code"] = state.get("provider_last_rate_limit_code") or "DNS_RATE_LIMITED"
                continue

            # Check per-family persisted backoff window before doing any work
            next_retry = parse_utc_iso(fstate.get("next_retry_at"))
            if next_retry is not None and next_retry > ref_now:
                fstate["status"] = "backoff"
                continue
            enabled_for_probe.append(fam)

        if not enabled_for_probe:
            ra_store.save_ddns_state(state)
            overall_ok = all(
                state["families"][fam]["status"] in {"disabled", "idle", "synced"}
                for fam in ("ipv4", "ipv6")
            )
            return {
                "ok": overall_ok,
                "synced_any": False,
                "wrote_any": False,
                "ddns_status": ra_store.get_ddns_status_summary(),
                "wan_probe": None,
            }

        if not creds_doc or not isinstance(raw_creds, dict):
            # Missing credentials: preserve old state["provider"] & owned_provider so a later switch
            # to a DIFFERENT provider still detects the mismatch and clears old owned_record_id!
            for fam in enabled_for_probe:
                fstate = state["families"][fam]
                fstate["status"] = "error"
                fstate["last_error_code"] = "DNS_CREDENTIALS_MISSING"
                fstate["last_error_message"] = ERROR_CODE_MESSAGES["DNS_CREDENTIALS_MISSING"]
            ra_store.save_ddns_state(state)
            return {
                "ok": False,
                "synced_any": False,
                "wrote_any": False,
                "error_code": "DNS_CREDENTIALS_MISSING",
                "ddns_status": ra_store.get_ddns_status_summary(),
                "wan_probe": None,
            }

        # Fail-Closed: read enabled upstream proxy node server IPs BEFORE accepting any WAN IP
        try:
            known_proxy_ips = collect_known_proxy_node_ips(self._store)
        except ProxyNodeListUnavailableError:
            for fam in enabled_for_probe:
                fstate = state["families"][fam]
                fstate["status"] = "paused_unverified_wan"
                fstate["last_error_code"] = "DDNS_PROXY_LIST_UNAVAILABLE"
                fstate["last_error_message"] = ERROR_CODE_MESSAGES["DDNS_PROXY_LIST_UNAVAILABLE"]
                fstate["pending_candidate_ip"] = ""
                fstate["consecutive_hits"] = 0
                fstate["first_seen_at"] = None
            ra_store.save_ddns_state(state)
            return {
                "ok": False,
                "synced_any": False,
                "wrote_any": False,
                "error_code": "DDNS_PROXY_LIST_UNAVAILABLE",
                "ddns_status": ra_store.get_ddns_status_summary(),
                "wan_probe": None,
            }

        # 1. Obtain WAN IP from configured source:
        #    - public_probe (default): host-direct domestic HTTPS WAN probe via gateway-ctl UDS+Bearer (unchanged)
        #    - unifi_wan (optional): read specified WAN interface from configured SECRETS_DIR/unifi.env
        use_unifi_wan = cur_ip_source == "unifi_wan"
        if use_unifi_wan:
            wan_probe = self._probe_unifi_wan(config, known_secrets, now=now)
        else:
            driver = self._gateway_driver_getter()
            if driver is None or not hasattr(driver, "probe_wan"):
                wan_probe = {"ok": False, "error_code": "RA_NATIVE_DRIVER_REQUIRED"}
            else:
                try:
                    wan_probe = driver.probe_wan()
                except Exception:
                    wan_probe = {"ok": False, "error_code": "GW_UNREACHABLE"}

        if self._shutdown_event.is_set():
            return {
                "ok": False,
                "synced_any": False,
                "wrote_any": False,
                "error_code": "DDNS_ABORTED_SHUTDOWN",
                "ddns_status": ra_store.get_ddns_status_summary(),
                "wan_probe": _sanitize_wan_probe_summary(wan_probe),
            }

        probe_ok = isinstance(wan_probe, dict) and bool(wan_probe.get("ok"))

        adapter: DNSProviderAdapter | None = None
        discovered_zone: DNSZone | None = None
        synced_any = False
        wrote_any = False
        provider_rate_limited_until: str | None = None
        provider_rate_limit_code = ""
        aborted_error_code = ""

        for fam in enabled_for_probe:
            fstate = state["families"][fam]
            record_type = "A" if fam == "ipv4" else "AAAA"

            # Shared provider-level 429 triggered earlier in this cycle (e.g. IPv4 hit 429 -> abort IPv6!)
            if provider_rate_limited_until is not None:
                fstate["status"] = "backoff"
                fstate["next_retry_at"] = provider_rate_limited_until
                fstate["last_error_code"] = provider_rate_limit_code or "DNS_RATE_LIMITED"
                fstate["last_error_message"] = ERROR_CODE_MESSAGES.get(
                    provider_rate_limit_code or "DNS_RATE_LIMITED",
                    ERROR_CODE_MESSAGES["DNS_RATE_LIMITED"],
                )
                continue

            if not probe_ok:
                err_code = str((wan_probe or {}).get("error_code") or "GW_UNREACHABLE")
                err_msg = str((wan_probe or {}).get("error_message") or "") or ERROR_CODE_MESSAGES.get(
                    err_code, "无法从同机网关获取公网 IP 探测结果，已暂停写入 DDNS"
                )
                fstate["evidence_level"] = "unavailable"
                fstate["last_error_code"] = err_code
                fstate["last_error_message"] = sanitize_sensitive_text(err_msg, known_secrets)
                fstate["pending_candidate_ip"] = ""
                fstate["consecutive_hits"] = 0
                fstate["first_seen_at"] = None
                if bool((wan_probe or {}).get("enter_backoff")):
                    resp_now = self._now_utc(now)
                    errs = int(fstate.get("consecutive_errors") or 0) + 1
                    delay = _compute_backoff_seconds(errs, None)
                    fstate["status"] = "backoff"
                    fstate["consecutive_errors"] = errs
                    fstate["next_retry_at"] = (resp_now + timedelta(seconds=delay)).isoformat()
                else:
                    fstate["status"] = "paused_unverified_wan"
                continue

            fam_probe = wan_probe.get(fam) if isinstance(wan_probe.get(fam), dict) else {}
            ev_level = str(fam_probe.get("evidence_level") or "unavailable").strip().lower()
            src_succ = int(fam_probe.get("sources_succeeded") or 0)
            src_agreed = int(fam_probe.get("sources_agreed") or 0)
            src_total = int(fam_probe.get("sources_total") or (1 if use_unifi_wan else 3))
            direct_if_match = bool(fam_probe.get("direct_interface_match", False))
            matched_if = str(fam_probe.get("matched_interface") or "")
            temp_or_dep = bool(fam_probe.get("temporary_or_deprecated_only", False))
            local_cgnat = bool(fam_probe.get("local_cgnat_detected", False))
            raw_candidate = str(fam_probe.get("candidate_ip") or "").strip()

            fstate["evidence_level"] = ev_level
            fstate["sources_succeeded"] = src_succ
            fstate["sources_agreed"] = src_agreed
            fstate["sources_total"] = src_total
            fstate["direct_interface_match"] = direct_if_match
            fstate["matched_interface"] = matched_if

            # Independent defense-in-depth validation of candidate IP
            if raw_candidate:
                is_pub, norm_ip = is_strict_public_ip(raw_candidate, fam)
                if not is_pub:
                    fstate["status"] = "paused_unverified_wan"
                    fstate["evidence_level"] = "cgnat_or_private"
                    if use_unifi_wan:
                        fstate["last_error_code"] = "DDNS_UNIFI_WAN_NOT_PUBLIC"
                        fstate["last_error_message"] = str(
                            fam_probe.get("unifi_error_message")
                            or ERROR_CODE_MESSAGES["DDNS_UNIFI_WAN_NOT_PUBLIC"]
                        )
                    else:
                        fstate["last_error_code"] = "DDNS_NON_PUBLIC_IP_REJECTED"
                        fstate["last_error_message"] = ERROR_CODE_MESSAGES["DDNS_NON_PUBLIC_IP_REJECTED"]
                    fstate["pending_candidate_ip"] = ""
                    fstate["consecutive_hits"] = 0
                    fstate["first_seen_at"] = None
                    continue
            else:
                norm_ip = ""

            # Cross-exclude ALL known enabled proxy node server IPs
            if norm_ip and norm_ip in known_proxy_ips:
                fstate["status"] = "paused_unverified_wan"
                fstate["last_error_code"] = "DDNS_PROXY_IP_DETECTED"
                fstate["last_error_message"] = ERROR_CODE_MESSAGES["DDNS_PROXY_IP_DETECTED"]
                fstate["pending_candidate_ip"] = ""
                fstate["consecutive_hits"] = 0
                fstate["first_seen_at"] = None
                continue

            # Strict anti-pollution WAN evidence gate
            if use_unifi_wan:
                evidence_verified = bool(norm_ip and ev_level == "unifi_gateway_api")
            else:
                consensus_ok = src_succ >= 2 and src_agreed >= 2 and src_agreed == src_succ
                if fam == "ipv4":
                    evidence_verified = bool(
                        norm_ip
                        and consensus_ok
                        and (
                            ev_level == "verified_direct"
                            or (ev_level == "consensus_public" and not local_cgnat)
                        )
                    )
                else:
                    evidence_verified = bool(
                        norm_ip
                        and consensus_ok
                        and ev_level == "verified_direct"
                        and direct_if_match
                        and not temp_or_dep
                    )

            if not evidence_verified:
                if use_unifi_wan:
                    err_code = str(fam_probe.get("unifi_error_code") or "DDNS_UNIFI_WAN_NOT_PUBLIC")
                    err_msg = str(
                        fam_probe.get("unifi_error_message")
                        or ERROR_CODE_MESSAGES.get(err_code, ERROR_CODE_MESSAGES["DDNS_UNIFI_WAN_NOT_PUBLIC"])
                    )
                else:
                    err_code = _map_unverified_error_code(fam_probe, fam)
                    err_msg = ERROR_CODE_MESSAGES.get(err_code, "未能确认有效公网出口地址，已暂停写入 DDNS")
                fstate["status"] = "paused_unverified_wan"
                fstate["last_error_code"] = err_code
                fstate["last_error_message"] = err_msg
                fstate["pending_candidate_ip"] = ""
                fstate["consecutive_hits"] = 0
                fstate["first_seen_at"] = None
                continue

            # Fast path when IP unchanged & owned record matches (provider, fqdn, zone_id),
            # WITH periodic remote DNS read-back (or explicit manual verify_remote=True)!
            post_probe_now = self._now_utc(now)
            post_probe_iso = post_probe_now.isoformat()
            skip_debounce_for_takeover = False

            if (
                not bool(fstate.get("source_reverify_required", False))
                and fstate.get("current_ip") == norm_ip
                and fstate.get("status") in {"synced", "paused_conflict"}
                and _family_ownership_matches(fstate, provider=provider, fqdn=fqdn, zone_id=None)
            ):
                was_paused_conflict = fstate.get("status") == "paused_conflict"
                if was_paused_conflict:
                    last_chk_dt = parse_utc_iso(fstate.get("last_seen_at"))
                    needs_remote_verify = (
                        bool(verify_remote)
                        or bool(allow_takeover)
                        or last_chk_dt is None
                        or (post_probe_now - last_chk_dt).total_seconds() >= self.remote_verify_interval_sec
                    )
                    if not needs_remote_verify:
                        # Keep paused_conflict intact without clearing conflict details or hammering DNS
                        continue
                else:
                    last_ver_dt = parse_utc_iso(fstate.get("last_remote_verified_at"))
                    needs_remote_verify = (
                        bool(verify_remote)
                        or last_ver_dt is None
                        or (post_probe_now - last_ver_dt).total_seconds() >= self.remote_verify_interval_sec
                    )
                    if not needs_remote_verify:
                        fstate["last_seen_at"] = post_probe_iso
                        fstate["pending_candidate_ip"] = ""
                        fstate["consecutive_hits"] = 0
                        fstate["first_seen_at"] = None
                        fstate["last_error_code"] = ""
                        fstate["last_error_message"] = ""
                        fstate["conflicts"] = []
                        synced_any = True
                        continue

                # Perform remote read-back verification so externally deleted/modified records are caught!
                try:
                    if adapter is None:
                        adapter = self._adapter_factory(provider, dict(raw_creds))
                    if discovered_zone is None:
                        discovered_zone = adapter.verify_and_discover_zone(fqdn)

                    stored_zone_id = str(fstate.get("zone_id") or "").strip()
                    if (stored_zone_id and stored_zone_id != discovered_zone.zone_id) or not _family_ownership_matches(
                        fstate, provider=provider, fqdn=fqdn, zone_id=discovered_zone.zone_id
                    ):
                        _reset_family_for_target_change(fstate)
                        fstate["zone_id"] = discovered_zone.zone_id
                        fstate["zone_name"] = discovered_zone.zone_name
                        # Fall through to normal 2-round debounce for the new zone!
                    else:
                        remote_recs = adapter.list_records(discovered_zone, fqdn, record_type=None)
                        verify_now = self._now_utc(now)
                        verify_iso = verify_now.isoformat()
                        self._clear_provider_rate_limit(state)

                        cname_recs = [r for r in remote_recs if r.record_type.upper() == "CNAME"]
                        proxied_recs = [
                            r for r in remote_recs
                            if r.record_type.upper() in {"A", "AAAA"} and r.proxied
                        ]
                        same_type = [r for r in remote_recs if r.record_type.upper() == record_type]

                        if cname_recs:
                            fstate["status"] = "paused_conflict"
                            fstate["last_seen_at"] = verify_iso
                            fstate["last_error_code"] = "DNS_RECORD_CONFLICT_CNAME"
                            fstate["last_error_message"] = ERROR_CODE_MESSAGES["DNS_RECORD_CONFLICT_CNAME"]
                            fstate["conflicts"] = [r.to_summary() for r in cname_recs]
                            continue
                        if proxied_recs:
                            fstate["status"] = "paused_conflict"
                            fstate["last_seen_at"] = verify_iso
                            fstate["last_error_code"] = "DNS_RECORD_CONFLICT_PROXIED"
                            fstate["last_error_message"] = ERROR_CODE_MESSAGES["DNS_RECORD_CONFLICT_PROXIED"]
                            fstate["conflicts"] = [r.to_summary() for r in proxied_recs]
                            continue
                        if len(same_type) > 1:
                            fstate["status"] = "paused_conflict"
                            fstate["last_seen_at"] = verify_iso
                            fstate["last_error_code"] = "DNS_RECORD_CONFLICT_MULTIPLE"
                            fstate["last_error_message"] = ERROR_CODE_MESSAGES["DNS_RECORD_CONFLICT_MULTIPLE"]
                            fstate["conflicts"] = [r.to_summary() for r in same_type]
                            continue
                        if not same_type:
                            # Record was deleted externally! Clear stale ownership and re-enter debounce.
                            _clear_family_ownership(fstate)
                            fstate["status"] = "idle"
                            fstate["last_error_code"] = "DNS_RECORD_MODIFIED_EXTERNALLY"
                            fstate["last_error_message"] = "远端受管 DNS 记录已被外部删除，将在防抖确认后重新同步"
                            fstate["pending_candidate_ip"] = norm_ip
                            fstate["consecutive_hits"] = 1
                            fstate["first_seen_at"] = verify_iso
                            fstate["last_seen_at"] = verify_iso
                            fstate["conflicts"] = []
                            continue

                        remote_rec = same_type[0]
                        if adapter._is_ambiguous_line(remote_rec.line):
                            fstate["status"] = "paused_conflict"
                            fstate["last_seen_at"] = verify_iso
                            fstate["last_error_code"] = "DNS_RECORD_CONFLICT_LINE"
                            fstate["last_error_message"] = ERROR_CODE_MESSAGES["DNS_RECORD_CONFLICT_LINE"]
                            fstate["conflicts"] = [remote_rec.to_summary()]
                            continue
                        if remote_rec.record_id != str(fstate.get("owned_record_id") or ""):
                            _clear_family_ownership(fstate)
                            fstate["conflicts"] = [remote_rec.to_summary()]
                            if allow_takeover:
                                skip_debounce_for_takeover = True
                            else:
                                fstate["status"] = "paused_conflict"
                                fstate["last_seen_at"] = verify_iso
                                fstate["last_error_code"] = "DNS_RECORD_TAKEOVER_REQUIRED"
                                fstate["last_error_message"] = ERROR_CODE_MESSAGES["DNS_RECORD_TAKEOVER_REQUIRED"]
                                continue
                        elif _try_normalize_ip(remote_rec.value) != norm_ip:
                            fstate["conflicts"] = [remote_rec.to_summary()]
                            if allow_takeover:
                                skip_debounce_for_takeover = True
                            else:
                                fstate["status"] = "paused_conflict"
                                fstate["last_seen_at"] = verify_iso
                                fstate["last_error_code"] = "DNS_RECORD_MODIFIED_EXTERNALLY"
                                fstate["last_error_message"] = ERROR_CODE_MESSAGES["DNS_RECORD_MODIFIED_EXTERNALLY"]
                                continue
                        else:
                            # Remote record matches exact owned_record_id and value!
                            fstate["status"] = "synced"
                            fstate["last_remote_verified_at"] = verify_iso
                            fstate["last_seen_at"] = verify_iso
                            fstate["pending_candidate_ip"] = ""
                            fstate["consecutive_hits"] = 0
                            fstate["first_seen_at"] = None
                            fstate["last_error_code"] = ""
                            fstate["last_error_message"] = ""
                            fstate["conflicts"] = []
                            synced_any = True
                            continue
                except DNSProviderError as exc:
                    resp_now = self._now_utc(now)
                    safe_msg = sanitize_sensitive_text(exc.message, known_secrets)
                    if exc.code == "DNS_RATE_LIMITED":
                        provider_rate_limited_until = self._apply_provider_rate_limit(
                            state, fstate, exc=exc, resp_now=resp_now, safe_msg=safe_msg
                        )
                        provider_rate_limit_code = exc.code
                    elif exc.code in _PERMANENT_ERROR_CODES:
                        errs = int(fstate.get("consecutive_errors") or 0) + 1
                        delay = _compute_backoff_seconds(errs, exc.retry_after)
                        fstate["status"] = "error"
                        fstate["consecutive_errors"] = errs
                        fstate["next_retry_at"] = (resp_now + timedelta(seconds=delay)).isoformat()
                        fstate["last_error_code"] = exc.code
                        fstate["last_error_message"] = safe_msg
                        fstate["conflicts"] = exc.conflicts or []
                    else:
                        errs = int(fstate.get("consecutive_errors") or 0) + 1
                        delay = _compute_backoff_seconds(errs, exc.retry_after)
                        fstate["status"] = "backoff"
                        fstate["consecutive_errors"] = errs
                        fstate["next_retry_at"] = (resp_now + timedelta(seconds=delay)).isoformat()
                        fstate["last_error_code"] = exc.code
                        fstate["last_error_message"] = safe_msg
                    continue
                except Exception:
                    resp_now = self._now_utc(now)
                    errs = int(fstate.get("consecutive_errors") or 0) + 1
                    delay = _compute_backoff_seconds(errs, None)
                    fstate["status"] = "backoff"
                    fstate["consecutive_errors"] = errs
                    fstate["next_retry_at"] = (resp_now + timedelta(seconds=delay)).isoformat()
                    fstate["last_error_code"] = "DNS_PROVIDER_ERROR"
                    fstate["last_error_message"] = ERROR_CODE_MESSAGES["DNS_PROVIDER_ERROR"]
                    continue

            # 2-round debounce (>=60s between first observation and confirming observation)
            if not skip_debounce_for_takeover:
                if fstate.get("pending_candidate_ip") != norm_ip:
                    fstate["pending_candidate_ip"] = norm_ip
                    fstate["consecutive_hits"] = 1
                    fstate["first_seen_at"] = post_probe_iso
                    fstate["last_seen_at"] = post_probe_iso
                    fstate["status"] = "idle"
                    fstate["next_retry_at"] = None
                    fstate["consecutive_errors"] = 0
                    fstate["last_error_code"] = ""
                    fstate["last_error_message"] = ""
                    fstate["conflicts"] = []
                    continue

                hits = int(fstate.get("consecutive_hits") or 0) + 1
                fstate["consecutive_hits"] = hits
                fstate["last_seen_at"] = post_probe_iso
                first_seen_dt = parse_utc_iso(fstate.get("first_seen_at"))
                elapsed_debounce = (
                    (post_probe_now - first_seen_dt).total_seconds() if first_seen_dt is not None else 0.0
                )
                if hits < 2 or elapsed_debounce < self.debounce_min_interval_sec:
                    fstate["status"] = "idle"
                    continue

            # Cooldown since last successful DNS write (default 300s, anchored to post-write timestamp);
            # strictly enforced for BOTH normal updates AND allow_takeover / skip-debounce flows!
            cooldown_now = self._now_utc(now)
            last_upd_dt = parse_utc_iso(fstate.get("last_updated_at"))
            if last_upd_dt is not None:
                elapsed_cooldown = (cooldown_now - last_upd_dt).total_seconds()
                if elapsed_cooldown < self.cooldown_sec:
                    if skip_debounce_for_takeover:
                        fstate["status"] = "paused_conflict"
                        fstate["last_seen_at"] = cooldown_now.isoformat()
                        if not fstate.get("owned_record_id"):
                            fstate["pending_candidate_ip"] = norm_ip
                            fstate["consecutive_hits"] = max(2, int(fstate.get("consecutive_hits") or 0))
                            if not fstate.get("first_seen_at"):
                                fstate["first_seen_at"] = (
                                    cooldown_now - timedelta(seconds=self.debounce_min_interval_sec)
                                ).isoformat()
                    else:
                        fstate["status"] = "idle"
                    fstate["last_error_code"] = "DDNS_COOLDOWN_ACTIVE"
                    fstate["last_error_message"] = ERROR_CODE_MESSAGES["DDNS_COOLDOWN_ACTIVE"]
                    continue

            # All safety gates passed -> lazily construct adapter, discover zone, re-verify state, and upsert!
            try:
                if adapter is None:
                    adapter = self._adapter_factory(provider, dict(raw_creds))
                if discovered_zone is None:
                    discovered_zone = adapter.verify_and_discover_zone(fqdn)

                # Zone ID change resets stale ownership, debounce, & backoff (EVEN if owned_record_id was empty!)
                stored_zone_id = str(fstate.get("zone_id") or "").strip()
                if stored_zone_id and stored_zone_id != discovered_zone.zone_id:
                    _reset_family_for_target_change(fstate)
                    fstate["zone_id"] = discovered_zone.zone_id
                    fstate["zone_name"] = discovered_zone.zone_name
                    fstate["pending_candidate_ip"] = norm_ip
                    fstate["consecutive_hits"] = 1
                    fstate["first_seen_at"] = post_probe_iso
                    fstate["last_seen_at"] = post_probe_iso
                    fstate["status"] = "idle"
                    continue

                # Strict (provider, fqdn, zone_id) ownership triple check BEFORE upsert
                if fstate.get("owned_record_id") and not _family_ownership_matches(
                    fstate,
                    provider=provider,
                    fqdn=fqdn,
                    zone_id=discovered_zone.zone_id,
                ):
                    _clear_family_ownership(fstate)

                def _pre_write_guard(
                    _fam: str = fam,
                    _norm_ip: str = norm_ip,
                ) -> None:
                    ok_w, a_code, a_msg = self._reverify_before_dns_write(
                        expected_provider=provider,
                        expected_fp=cred_fp,
                        expected_updated_at=cred_updated_at,
                        config_source=config_source,
                        fallback_config=config,
                        expected_fqdn=fqdn,
                        family=_fam,
                        candidate_ip=_norm_ip,
                        expected_ip_source=cur_ip_source,
                        expected_unifi_wan=cur_unifi_wan,
                    )
                    if not ok_w:
                        raise _DDNSPreWriteAbort(a_code, a_msg)

                # Early pre-write check (avoids unnecessary list_records if already shut down/disabled),
                # PLUS passed into upsert_address as pre_write_guard right before HTTP create/update!
                _pre_write_guard()

                owned_id = str(fstate.get("owned_record_id") or "")
                expected_prev = str(fstate.get("current_ip")) if (owned_id and fstate.get("current_ip")) else None

                result = adapter.upsert_address(
                    discovered_zone,
                    fqdn,
                    record_type,  # type: ignore[arg-type]
                    norm_ip,
                    owned_record_id=owned_id,
                    allow_takeover=bool(allow_takeover),
                    expected_previous_value=expected_prev,
                    ttl=int(config.ddns_ttl),
                    pre_write_guard=_pre_write_guard,
                )
                # Anchor cooldown & remote verification strictly to post-response completion time!
                post_write_now = self._now_utc(now)
                post_write_iso = post_write_now.isoformat()

                self._clear_provider_rate_limit(state)
                fstate["status"] = "synced"
                fstate["current_ip"] = result.record.value
                fstate["owned_record_id"] = result.record.record_id
                fstate["owned_provider"] = provider
                fstate["owned_fqdn"] = fqdn
                fstate["zone_id"] = discovered_zone.zone_id
                fstate["zone_name"] = discovered_zone.zone_name
                fstate["last_remote_verified_at"] = post_write_iso
                fstate["last_seen_at"] = post_write_iso
                fstate["pending_candidate_ip"] = ""
                fstate["consecutive_hits"] = 0
                fstate["first_seen_at"] = None
                if result.action in {"created", "updated"}:
                    fstate["last_updated_at"] = post_write_iso
                    wrote_any = True
                fstate["next_retry_at"] = None
                fstate["consecutive_errors"] = 0
                fstate["last_error_code"] = ""
                fstate["last_error_message"] = ""
                fstate["source_reverify_required"] = False
                fstate["conflicts"] = []
                synced_any = True
            except _DDNSPreWriteAbort as abort_exc:
                abort_code = abort_exc.code
                abort_msg = abort_exc.message
                if abort_code == "DDNS_PROXY_IP_DETECTED":
                    fstate["status"] = "paused_unverified_wan"
                    fstate["pending_candidate_ip"] = ""
                    fstate["consecutive_hits"] = 0
                    fstate["first_seen_at"] = None
                    fstate["last_error_code"] = abort_code
                    fstate["last_error_message"] = abort_msg
                    continue
                aborted_error_code = abort_code
                if abort_code == "DDNS_PROXY_LIST_UNAVAILABLE":
                    fstate["status"] = "paused_unverified_wan"
                    fstate["pending_candidate_ip"] = ""
                    fstate["consecutive_hits"] = 0
                    fstate["first_seen_at"] = None
                elif abort_code in {"RA_EMERGENCY_DISABLED_LOCKED", "DDNS_CONFIG_CHANGED"}:
                    fstate["status"] = "disabled"
                    fstate["pending_candidate_ip"] = ""
                    fstate["consecutive_hits"] = 0
                    fstate["first_seen_at"] = None
                elif abort_code in {"DNS_CREDENTIALS_MISSING", "DDNS_CREDENTIALS_CHANGED"}:
                    fstate["status"] = "error"
                fstate["last_error_code"] = abort_code
                fstate["last_error_message"] = abort_msg
                break
            except DNSProviderError as exc:
                resp_now = self._now_utc(now)
                safe_msg = sanitize_sensitive_text(exc.message, known_secrets)
                if discovered_zone is not None and not fstate.get("zone_id"):
                    fstate["zone_id"] = discovered_zone.zone_id
                    fstate["zone_name"] = discovered_zone.zone_name
                if exc.code == "DNS_RATE_LIMITED":
                    provider_rate_limited_until = self._apply_provider_rate_limit(
                        state, fstate, exc=exc, resp_now=resp_now, safe_msg=safe_msg
                    )
                    provider_rate_limit_code = exc.code
                elif exc.code in _CONFLICT_ERROR_CODES:
                    fstate["status"] = "paused_conflict"
                    fstate["source_reverify_required"] = False
                    fstate["last_error_code"] = exc.code
                    fstate["last_error_message"] = safe_msg
                    fstate["conflicts"] = exc.conflicts or []
                elif exc.code in _PERMANENT_ERROR_CODES:
                    errs = int(fstate.get("consecutive_errors") or 0) + 1
                    delay = _compute_backoff_seconds(errs, exc.retry_after)
                    fstate["status"] = "error"
                    fstate["consecutive_errors"] = errs
                    fstate["next_retry_at"] = (resp_now + timedelta(seconds=delay)).isoformat()
                    fstate["last_error_code"] = exc.code
                    fstate["last_error_message"] = safe_msg
                    fstate["conflicts"] = exc.conflicts or []
                else:
                    errs = int(fstate.get("consecutive_errors") or 0) + 1
                    delay = _compute_backoff_seconds(errs, exc.retry_after)
                    fstate["status"] = "backoff"
                    fstate["consecutive_errors"] = errs
                    fstate["next_retry_at"] = (resp_now + timedelta(seconds=delay)).isoformat()
                    fstate["last_error_code"] = exc.code
                    fstate["last_error_message"] = safe_msg
            except Exception:
                resp_now = self._now_utc(now)
                errs = int(fstate.get("consecutive_errors") or 0) + 1
                delay = _compute_backoff_seconds(errs, None)
                fstate["status"] = "backoff"
                fstate["consecutive_errors"] = errs
                fstate["next_retry_at"] = (resp_now + timedelta(seconds=delay)).isoformat()
                fstate["last_error_code"] = "DNS_PROVIDER_ERROR"
                fstate["last_error_message"] = ERROR_CODE_MESSAGES["DNS_PROVIDER_ERROR"]

        ra_store.save_ddns_state(state)
        overall_ok = (not aborted_error_code) and all(
            state["families"][fam]["status"] in {"disabled", "idle", "synced"}
            for fam in ("ipv4", "ipv6")
        )
        out: dict[str, Any] = {
            "ok": overall_ok,
            "synced_any": synced_any,
            "wrote_any": wrote_any,
            "ddns_status": ra_store.get_ddns_status_summary(),
            "wan_probe": _sanitize_wan_probe_summary(wan_probe),
        }
        if aborted_error_code:
            out["error_code"] = aborted_error_code
        return out
