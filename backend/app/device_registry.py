"""Device name registry: manual IP aliases, UniFi local API client sync, and WireGuard device mapping.

Resolution priority for an IP address:
1. Manual alias (DATA_DIR/device_aliases.json)
2. UniFi client name (name > hostname, synced from SECRETS_DIR/unifi.env, cached 10m in memory + DATA_DIR/cache/unifi_clients.json)
3. WireGuard device name (policy.yaml devices + SECRETS_DIR/home-wg.json)
4. Fallback: raw IP address

UNIFI_API_KEY is NEVER logged, printed, or exposed in API responses.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from .runtime_settings import reject_control_chars, validate_url_field
from .store import PolicyStore, _atomic_write_json

logger = logging.getLogger("policy-panel.devices")

UNIFI_CACHE_TTL_SEC = 600.0  # 10 minutes


def _clean_ip(raw: str | None) -> str:
    s = str(raw or "").strip()
    if "/" in s:
        s = s.split("/", 1)[0].strip()
    return s


def _sanitize_unifi_error(exc: Exception, api_key: str = "") -> str:
    msg = str(exc) or exc.__class__.__name__
    if api_key:
        msg = msg.replace(api_key, "***")
        encoded_key = quote(api_key, safe="")
        if encoded_key and encoded_key != api_key:
            msg = msg.replace(encoded_key, "***")
    return msg


def _sanitize_unifi_text(value: Any, api_key: str = "") -> str:
    """Sanitize UniFi text fields by redacting any echoed API key before and after control-char stripping."""
    text = str(value or "")
    if not text:
        return ""
    encoded_key = quote(api_key, safe="") if api_key else ""

    def _redact(s: str) -> str:
        if not api_key:
            return s
        out = s.replace(api_key, "***")
        if encoded_key and encoded_key != api_key:
            out = out.replace(encoded_key, "***")
        return out

    text = _redact(text)
    text = "".join(
        " " if ch in ("\r", "\n", "\t") else ("" if (ord(ch) < 0x20 or ord(ch) == 0x7F) else ch)
        for ch in text
    )
    text = re.sub(r"\s+", " ", text).strip()
    return _redact(text)


def _parse_unifi_bool(value: Any, *, default: bool = False) -> bool:
    """Strictly parse UniFi bool/int/str flags using an explicit Fail-Closed allowlist."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes", "on"}
    return False


_UNIFI_WAN_KEY_RE = re.compile(r"^wan([1-9][0-9]?)$")
_UNIFI_GATEWAY_TYPES = frozenset({"udm", "ugw", "uxg"})

_CGNAT_V4_NET = ipaddress.ip_network("100.64.0.0/10")
_PRIVATE_V4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_RESERVED_V4_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1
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


def classify_wan_ipv4(raw: Any) -> tuple[str, str]:
    """Normalize IPv4 and classify strictly as public / cgnat / private / reserved / none."""
    if raw is None:
        return "", "none"
    cleaned = _clean_ip(str(raw))
    if not cleaned:
        return "", "none"
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return "", "none"
    if not isinstance(addr, ipaddress.IPv4Address):
        return "", "none"
    norm = addr.compressed
    if addr in _CGNAT_V4_NET:
        return norm, "cgnat"
    if any(addr in net for net in _PRIVATE_V4_NETS):
        return norm, "private"
    if any(addr in net for net in _RESERVED_V4_NETS) or not addr.is_global:
        return norm, "reserved"
    return norm, "public"


def _extract_public_ipv6_list(wan_obj: dict[str, Any]) -> list[str]:
    """Extract normalized strict global unicast public IPv6 addresses from UniFi WAN dict."""
    raw_candidates: list[str] = []

    def _collect(val: Any) -> None:
        if val is None:
            return
        if isinstance(val, str):
            for tok in re.split(r"[\s,]+", val.strip()):
                if tok:
                    raw_candidates.append(tok)
            return
        if isinstance(val, (list, tuple)):
            for item in val:
                _collect(item)
            return
        if isinstance(val, dict):
            for key in ("ip", "address", "ipv6", "ip6"):
                if val.get(key):
                    _collect(val.get(key))

    for field in ("ipv6", "ip6", "ipv6_addresses"):
        if field in wan_obj:
            _collect(wan_obj.get(field))

    out: list[str] = []
    seen: set[str] = set()
    for raw in raw_candidates:
        cleaned = _clean_ip(raw)
        if "%" in cleaned:
            cleaned = cleaned.split("%", 1)[0].strip()
        if not cleaned:
            continue
        try:
            addr = ipaddress.ip_address(cleaned)
        except ValueError:
            continue
        if not isinstance(addr, ipaddress.IPv6Address) or addr.ipv4_mapped is not None:
            continue
        if addr not in _GLOBAL_V6_ROOT:
            continue
        if any(addr in net for net in _EXCLUDED_V6_NETS) or not addr.is_global:
            continue
        norm = addr.compressed
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def _device_has_wan_dict(dev: dict[str, Any]) -> bool:
    for k, v in dev.items():
        if isinstance(v, dict) and _UNIFI_WAN_KEY_RE.fullmatch(str(k).strip().lower()):
            return True
    return False


def _select_unifi_gateway_device(devices: list[Any]) -> dict[str, Any] | None:
    dict_devs = [d for d in devices if isinstance(d, dict)]
    for d in dict_devs:
        if str(d.get("type") or "").strip().lower() in _UNIFI_GATEWAY_TYPES and _device_has_wan_dict(d):
            return d
    for d in dict_devs:
        if _device_has_wan_dict(d):
            return d
    for d in dict_devs:
        if str(d.get("type") or "").strip().lower() in _UNIFI_GATEWAY_TYPES:
            return d
    return None


def fetch_unifi_wan_interfaces(
    unifi_env_path: Path,
    *,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Read sanitized WAN interfaces (wan1, wan2, ...) from the configured UniFi local gateway API.

    UNIFI_API_KEY is NEVER returned, logged, or leaked in error messages.
    """
    cfg = parse_unifi_env_full(Path(unifi_env_path))
    host = str(cfg.get("host") or "").strip().rstrip("/")
    api_key = str(cfg.get("api_key") or "").strip()
    site = str(cfg.get("site") or "default").strip() or "default"
    verify_ssl = bool(cfg.get("verify_ssl", False))
    if not host or not api_key:
        return {"configured": False, "wans": []}

    headers = {"X-API-KEY": api_key, "Accept": "application/json"}
    safe_site = quote(site, safe="")
    device_url = f"{host}/proxy/network/api/s/{safe_site}/stat/device"
    health_url = f"{host}/proxy/network/api/s/{safe_site}/stat/health"

    def _run_with_client(active_client: httpx.Client) -> dict[str, Any]:
        try:
            r_dev = active_client.get(device_url, headers=headers, follow_redirects=False)
            if r_dev.status_code != 200:
                raise RuntimeError(f"UniFi stat/device HTTP {r_dev.status_code}")
            payload = r_dev.json()
            if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
                raise RuntimeError("UniFi stat/device 响应格式异常")
        except Exception as exc:
            raise RuntimeError(_sanitize_unifi_error(exc, api_key)) from None

        gw_dev = _select_unifi_gateway_device(payload["data"])
        device_name = _sanitize_unifi_text(gw_dev.get("name") or gw_dev.get("model") or "", api_key) if gw_dev else ""

        health_isp_name = ""
        health_wan_ip = ""
        try:
            r_health = active_client.get(health_url, headers=headers, follow_redirects=False)
            if r_health.status_code == 200:
                h_payload = r_health.json()
                if isinstance(h_payload, dict) and isinstance(h_payload.get("data"), list):
                    for item in h_payload["data"]:
                        if isinstance(item, dict) and str(item.get("subsystem") or "").strip().lower() == "wan":
                            health_isp_name = _sanitize_unifi_text(
                                item.get("isp_name") or item.get("isp_organization") or "",
                                api_key,
                            )
                            health_wan_ip = _clean_ip(item.get("wan_ip"))
                            break
        except Exception:
            pass

        wan_entries: list[tuple[int, str, dict[str, Any]]] = []
        seen_keys: set[str] = set()
        if isinstance(gw_dev, dict):
            for raw_k, raw_v in gw_dev.items():
                if not isinstance(raw_v, dict):
                    continue
                k_lower = str(raw_k).strip().lower()
                m = _UNIFI_WAN_KEY_RE.fullmatch(k_lower)
                if not m or k_lower in seen_keys:
                    continue
                seen_keys.add(k_lower)
                wan_entries.append((int(m.group(1)), k_lower, raw_v))
        wan_entries.sort(key=lambda item: (item[0], item[1]))

        wans: list[dict[str, Any]] = []
        for _idx, wan_key, w in wan_entries:
            ifname = _sanitize_unifi_text(w.get("ifname") or w.get("name") or "", api_key)
            raw_port = w.get("port_idx")
            port_idx = raw_port if isinstance(raw_port, int) and not isinstance(raw_port, bool) else None
            up = _parse_unifi_bool(w.get("up"), default=False)
            enable = _parse_unifi_bool(w.get("enable"), default=True) if "enable" in w else True
            ipv4, ipv4_category = classify_wan_ipv4(w.get("ip") or w.get("ipv4"))
            ipv6_list = _extract_public_ipv6_list(w)
            wans.append(
                {
                    "wan_key": wan_key,
                    "ifname": ifname,
                    "port_idx": port_idx,
                    "up": up,
                    "enable": enable,
                    "ipv4": ipv4,
                    "ipv4_category": ipv4_category,
                    "is_public_ipv4": ipv4_category == "public",
                    "ipv6": ipv6_list,
                    "is_public_ipv6": bool(ipv6_list),
                    "device_name": device_name,
                    "isp_name": _sanitize_unifi_text(w.get("isp_name") or "", api_key),
                }
            )

        if health_isp_name and wans:
            matched_health = False
            if health_wan_ip:
                for item in wans:
                    if item["ipv4"] and item["ipv4"] == health_wan_ip:
                        if not item["isp_name"]:
                            item["isp_name"] = health_isp_name
                        matched_health = True
                        break
            if not matched_health:
                primary = next((item for item in wans if item["wan_key"] == "wan1"), wans[0])
                if not primary["isp_name"]:
                    primary["isp_name"] = health_isp_name

        return {
            "configured": True,
            "device_name": device_name,
            "wans": wans,
            "fetched_at": datetime.now(timezone.utc).isoformat(),
        }

    if client is not None:
        return _run_with_client(client)

    with httpx.Client(verify=verify_ssl, timeout=6.0, trust_env=False, follow_redirects=False) as own_client:
        return _run_with_client(own_client)


def parse_unifi_env_full(path: Path) -> dict[str, Any]:
    """Read UNIFI_HOST (or legacy UNIFI_URL), UNIFI_API_KEY, UNIFI_SITE, UNIFI_VERIFY_SSL from unifi.env."""
    if not path.is_file():
        return {"host": "", "api_key": "", "site": "default", "verify_ssl": False}
    env: dict[str, str] = {}
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k:
                env[k] = v
    except OSError:
        return {"host": "", "api_key": "", "site": "default", "verify_ssl": False}

    host = (env.get("UNIFI_HOST") or env.get("UNIFI_URL") or "").strip().rstrip("/")
    if host and not host.startswith(("http://", "https://")):
        host = f"https://{host}"
    key = (env.get("UNIFI_API_KEY") or "").strip()
    site = (env.get("UNIFI_SITE") or "default").strip() or "default"
    verify_ssl = (env.get("UNIFI_VERIFY_SSL") or "false").strip().lower() in {"1", "true", "yes"}
    return {"host": host, "api_key": key, "site": site, "verify_ssl": verify_ssl}


def parse_unifi_env(path: Path) -> tuple[str, str]:
    """Read UNIFI_HOST and UNIFI_API_KEY from an env file without logging secrets."""
    cfg = parse_unifi_env_full(path)
    return str(cfg["host"]), str(cfg["api_key"])


def save_unifi_env(
    path: Path,
    *,
    url: str,
    api_key: str | None = None,
    site: str = "default",
    verify_ssl: bool = False,
    preserve_existing_key: bool = True,
    clear_api_key: bool = False,
) -> dict[str, Any]:
    """Validate and atomically write SECRETS_DIR/unifi.env with 0600 permissions."""
    cleaned_url = validate_url_field(url, "UniFi 控制器地址", allow_empty=False)
    cleaned_site = reject_control_chars(str(site or "default"), "UniFi Site").strip() or "default"
    if any(ch.isspace() for ch in cleaned_site):
        raise ValueError("UniFi Site 不能包含空白字符")

    existing = parse_unifi_env_full(path)
    if clear_api_key:
        effective_key = ""
    elif api_key is not None and str(api_key).strip() != "":
        effective_key = reject_control_chars(str(api_key), "UniFi API Key").strip()
    elif preserve_existing_key:
        effective_key = str(existing.get("api_key") or "")
    else:
        effective_key = ""

    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass

    lines = [
        "# Managed by PolicyGate System Settings (mode 0600)",
        f"UNIFI_HOST={cleaned_url}",
        f"UNIFI_API_KEY={effective_key}",
        f"UNIFI_SITE={cleaned_site}",
        f"UNIFI_VERIFY_SSL={'true' if verify_ssl else 'false'}",
    ]
    tmp = path.with_suffix(path.suffix + f".tmp-{uuid.uuid4().hex[:8]}")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)

    return {
        "configured": bool(cleaned_url and effective_key),
        "url": cleaned_url,
        "site": cleaned_site,
        "verify_ssl": bool(verify_ssl),
        "has_api_key": bool(effective_key),
    }


def delete_unifi_env(path: Path) -> bool:
    if path.is_file():
        path.unlink()
        return True
    return False


def _merge_unifi_record(
    target: dict[str, dict[str, Any]],
    ip: str,
    *,
    name: str = "",
    hostname: str = "",
    mac: str = "",
    source: str = "",
    priority: int = 1,
) -> None:
    ip_c = _clean_ip(ip)
    if not ip_c:
        return
    name_c = str(name or "").strip()
    host_c = str(hostname or "").strip()
    mac_c = str(mac or "").strip().lower()
    if not name_c and not host_c:
        return

    existing = target.get(ip_c)
    if existing is None:
        target[ip_c] = {
            "name": name_c,
            "hostname": host_c,
            "mac": mac_c,
            "source": source,
            "_priority": priority,
        }
        return

    # Keep higher-priority active entry, while backfilling missing custom name/hostname/mac
    if priority > existing.get("_priority", 0):
        existing["name"] = name_c or existing.get("name", "")
        existing["hostname"] = host_c or existing.get("hostname", "")
        existing["mac"] = mac_c or existing.get("mac", "")
        existing["source"] = source or existing.get("source", "")
        existing["_priority"] = priority
    else:
        if name_c and not existing.get("name"):
            existing["name"] = name_c
        if host_c and not existing.get("hostname"):
            existing["hostname"] = host_c
        if mac_c and not existing.get("mac"):
            existing["mac"] = mac_c


async def fetch_unifi_clients(
    host: str,
    api_key: str,
    *,
    site: str = "default",
    verify_ssl: bool = False,
    timeout: float = 8.0,
) -> dict[str, dict[str, Any]]:
    """Fetch client IP->name mappings from UniFi local API (Integration API + classic stat/sta & rest/user)."""
    if not host or not api_key:
        raise ValueError("UniFi 未配置 UNIFI_HOST 或 UNIFI_API_KEY")

    headers = {"X-API-KEY": api_key, "Accept": "application/json"}
    merged: dict[str, dict[str, Any]] = {}
    any_ok = False
    errors: list[str] = []
    safe_site = quote((site or "default").strip() or "default", safe="")

    async with httpx.AsyncClient(verify=verify_ssl, timeout=timeout, trust_env=False, follow_redirects=True) as client:
        # 1. Integration API v1 (/proxy/network/integration/v1/sites -> /clients)
        try:
            r_sites = await client.get(f"{host}/proxy/network/integration/v1/sites", headers=headers)
            if r_sites.status_code == 200:
                sites = (r_sites.json() or {}).get("data") or []
                for site in sites[:3]:
                    site_id = str(site.get("id") or "").strip()
                    if not site_id:
                        continue
                    offset = 0
                    limit = 200
                    while offset < 1000:
                        r_cli = await client.get(
                            f"{host}/proxy/network/integration/v1/sites/{site_id}/clients",
                            params={"offset": offset, "limit": limit},
                            headers=headers,
                        )
                        if r_cli.status_code != 200:
                            break
                        any_ok = True
                        payload = r_cli.json() or {}
                        items = payload.get("data") or []
                        for c in items:
                            if not isinstance(c, dict):
                                continue
                            _merge_unifi_record(
                                merged,
                                str(c.get("ipAddress") or c.get("ip") or ""),
                                name=str(c.get("name") or ""),
                                hostname=str(c.get("hostname") or ""),
                                mac=str(c.get("macAddress") or c.get("mac") or ""),
                                source="unifi-integration",
                                priority=3,
                            )
                        total_count = int(payload.get("totalCount") or 0)
                        if not items or len(items) < limit or (total_count and offset + len(items) >= total_count):
                            break
                        offset += len(items)
            else:
                errors.append(f"integration/sites HTTP {r_sites.status_code}")
        except Exception as exc:
            errors.append(f"integration: {_sanitize_unifi_error(exc, api_key)}")

        # 2. Classic active clients (/proxy/network/api/s/<site>/stat/sta)
        try:
            r_sta = await client.get(f"{host}/proxy/network/api/s/{safe_site}/stat/sta", headers=headers)
            if r_sta.status_code == 200:
                any_ok = True
                for c in (r_sta.json() or {}).get("data") or []:
                    if not isinstance(c, dict):
                        continue
                    cname = str(c.get("name") or "")
                    chost = str(c.get("hostname") or "")
                    cmac = str(c.get("mac") or "")
                    for ip_field in ("ip", "fixed_ip"):
                        if c.get(ip_field):
                            _merge_unifi_record(
                                merged,
                                str(c[ip_field]),
                                name=cname,
                                hostname=chost,
                                mac=cmac,
                                source="unifi-sta",
                                priority=2,
                            )
            else:
                errors.append(f"stat/sta HTTP {r_sta.status_code}")
        except Exception as exc:
            errors.append(f"stat/sta: {_sanitize_unifi_error(exc, api_key)}")

        # 3. Classic known/historical clients (/proxy/network/api/s/<site>/rest/user)
        try:
            r_usr = await client.get(f"{host}/proxy/network/api/s/{safe_site}/rest/user", headers=headers)
            if r_usr.status_code == 200:
                any_ok = True
                for c in (r_usr.json() or {}).get("data") or []:
                    if not isinstance(c, dict):
                        continue
                    cname = str(c.get("name") or "")
                    chost = str(c.get("hostname") or "")
                    cmac = str(c.get("mac") or "")
                    for ip_field in ("fixed_ip", "last_ip", "ip"):
                        if c.get(ip_field):
                            _merge_unifi_record(
                                merged,
                                str(c[ip_field]),
                                name=cname,
                                hostname=chost,
                                mac=cmac,
                                source="unifi-user",
                                priority=1,
                            )
            else:
                errors.append(f"rest/user HTTP {r_usr.status_code}")
        except Exception as exc:
            errors.append(f"rest/user: {_sanitize_unifi_error(exc, api_key)}")

    if not any_ok:
        raise RuntimeError("; ".join(errors) or "UniFi API 请求失败")

    # Strip internal _priority before returning/persisting
    clean: dict[str, dict[str, Any]] = {}
    for ip, rec in merged.items():
        clean[ip] = {
            "name": rec.get("name", ""),
            "hostname": rec.get("hostname", ""),
            "mac": rec.get("mac", ""),
            "source": rec.get("source", "unifi"),
        }
    return clean


class DeviceRegistry:
    """Manages IP -> human-friendly device names across manual aliases, UniFi, and WireGuard."""

    def __init__(
        self,
        data_dir: Path,
        secrets_dir: Path,
        store: PolicyStore,
        unifi_env_path: Path | None = None,
    ) -> None:
        self.data_dir = Path(data_dir).resolve()
        self.secrets_dir = Path(secrets_dir).resolve()
        self.store = store
        self.unifi_env_path = Path(unifi_env_path).resolve() if unifi_env_path else (self.secrets_dir / "unifi.env")

        self.aliases_path = self.data_dir / "device_aliases.json"
        self.unifi_cache_path = self.data_dir / "cache" / "unifi_clients.json"

        self._aliases: dict[str, dict[str, str]] = {}
        self._unifi_clients: dict[str, dict[str, Any]] = {}
        self._unifi_updated_at: str | None = None
        self._unifi_updated_ts: float = 0.0
        self._unifi_last_error: str | None = None
        self._sync_lock = asyncio.Lock()

        self._load_aliases_from_disk()
        self._load_unifi_cache_from_disk()

    # ---------------- Manual Aliases ----------------

    def _load_aliases_from_disk(self) -> None:
        if not self.aliases_path.is_file():
            self._aliases = {}
            return
        try:
            raw = json.loads(self.aliases_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                out: dict[str, dict[str, str]] = {}
                for k, v in raw.items():
                    ip = _clean_ip(k)
                    if not ip:
                        continue
                    if isinstance(v, dict) and str(v.get("alias") or "").strip():
                        out[ip] = {
                            "alias": str(v["alias"]).strip(),
                            "note": str(v.get("note") or "").strip(),
                        }
                    elif isinstance(v, str) and v.strip():
                        out[ip] = {"alias": v.strip(), "note": ""}
                self._aliases = out
        except Exception as exc:
            logger.warning("Failed to load device_aliases.json: %s", exc)
            self._aliases = {}

    def _save_aliases_to_disk(self) -> None:
        _atomic_write_json(self.aliases_path, self._aliases)

    def get_aliases(self) -> dict[str, dict[str, str]]:
        return {k: dict(v) for k, v in self._aliases.items()}

    def set_alias(self, ip: str, alias: str, note: str = "") -> dict[str, Any]:
        ip_c = _clean_ip(ip)
        alias_c = str(alias or "").strip()
        if not ip_c or not alias_c:
            raise ValueError("IP 与设备别名不能为空")
        self._aliases[ip_c] = {"alias": alias_c, "note": str(note or "").strip()}
        self._save_aliases_to_disk()
        return self.resolve_ip(ip_c)

    def delete_alias(self, ip: str) -> bool:
        ip_c = _clean_ip(ip)
        if ip_c not in self._aliases:
            return False
        del self._aliases[ip_c]
        self._save_aliases_to_disk()
        return True

    # ---------------- WireGuard Devices ----------------

    def get_wireguard_devices(self) -> dict[str, str]:
        """Map WireGuard client IPs (e.g. 192.168.2.x) to device names from policy.yaml + home-wg.json."""
        result: dict[str, str] = {}
        try:
            policy = self.store.read_draft_policy() or {}
            policy_devs = policy.get("devices") if isinstance(policy.get("devices"), dict) else {}
        except Exception:
            policy_devs = {}

        try:
            wg = self.store.load_home_wg() or {}
            wg_devs = wg.get("devices") if isinstance(wg.get("devices"), dict) else {}
        except Exception:
            wg_devs = {}

        for dev_id, info in wg_devs.items():
            if not isinstance(info, dict):
                continue
            ip = _clean_ip(info.get("ip"))
            if not ip:
                continue
            meta = policy_devs.get(dev_id) if isinstance(policy_devs.get(dev_id), dict) else {}
            name = str(meta.get("name") or dev_id).strip()
            if name:
                result[ip] = f"{name} (WG)"
        return result

    # ---------------- UniFi Client Sync ----------------

    def is_unifi_configured(self) -> bool:
        host, key = parse_unifi_env(self.unifi_env_path)
        return bool(host and key)

    def get_unifi_sanitized_config(self) -> dict[str, Any]:
        cfg = parse_unifi_env_full(self.unifi_env_path)
        return {
            "configured": bool(cfg["host"] and cfg["api_key"]),
            "url": cfg["host"],
            "site": cfg["site"],
            "verify_ssl": bool(cfg["verify_ssl"]),
            "has_api_key": bool(cfg["api_key"]),
            "synced_count": len(self._unifi_clients),
            "synced_at": self._unifi_updated_at,
            "last_error": self._unifi_last_error,
        }

    def clear_unifi_cache(self) -> None:
        self._unifi_clients = {}
        self._unifi_updated_at = None
        self._unifi_updated_ts = 0.0
        self._unifi_last_error = None
        if self.unifi_cache_path.is_file():
            try:
                self.unifi_cache_path.unlink()
            except OSError:
                pass

    def _load_unifi_cache_from_disk(self) -> None:
        if not self.unifi_cache_path.is_file():
            return
        try:
            data = json.loads(self.unifi_cache_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("clients"), dict):
                self._unifi_clients = {
                    _clean_ip(k): v for k, v in data["clients"].items() if _clean_ip(k) and isinstance(v, dict)
                }
                self._unifi_updated_at = data.get("updated_at")
                self._unifi_updated_ts = float(data.get("updated_at_ts") or 0.0)
        except Exception as exc:
            logger.debug("Failed to read unifi_clients.json cache: %s", exc)

    def _save_unifi_cache_to_disk(self) -> None:
        _atomic_write_json(
            self.unifi_cache_path,
            {
                "updated_at": self._unifi_updated_at,
                "updated_at_ts": self._unifi_updated_ts,
                "clients": self._unifi_clients,
            },
        )

    def set_unifi_clients_for_test(self, clients: dict[str, dict[str, Any]]) -> None:
        self._unifi_clients = {_clean_ip(k): dict(v) for k, v in clients.items() if _clean_ip(k)}
        self._unifi_updated_at = datetime.now(timezone.utc).isoformat()
        self._unifi_updated_ts = time.time()

    async def sync_unifi(self, force: bool = True) -> dict[str, Any]:
        async with self._sync_lock:
            cfg = parse_unifi_env_full(self.unifi_env_path)
            host, key = str(cfg["host"]), str(cfg["api_key"])
            site = str(cfg["site"] or "default")
            verify_ssl = bool(cfg["verify_ssl"])
            if not host or not key:
                return {
                    "ok": False,
                    "configured": False,
                    "synced_count": len(self._unifi_clients),
                    "updated_at": self._unifi_updated_at,
                    "error": "未配置 SECRETS_DIR/unifi.env（UNIFI_HOST / UNIFI_API_KEY）",
                }
            if not force and self._unifi_updated_ts and (time.time() - self._unifi_updated_ts) < UNIFI_CACHE_TTL_SEC:
                return {
                    "ok": True,
                    "configured": True,
                    "cached": True,
                    "synced_count": len(self._unifi_clients),
                    "updated_at": self._unifi_updated_at,
                    "error": None,
                }
            try:
                clients = await fetch_unifi_clients(host, key, site=site, verify_ssl=verify_ssl)
                self._unifi_clients = clients
                self._unifi_updated_ts = time.time()
                self._unifi_updated_at = datetime.now(timezone.utc).isoformat()
                self._unifi_last_error = None
                self._save_unifi_cache_to_disk()
                return {
                    "ok": True,
                    "configured": True,
                    "cached": False,
                    "synced_count": len(clients),
                    "updated_at": self._unifi_updated_at,
                    "error": None,
                }
            except Exception as exc:
                err = _sanitize_unifi_error(exc, key)
                self._unifi_last_error = err
                logger.warning("UniFi client sync failed: %s", err)
                return {
                    "ok": False,
                    "configured": True,
                    "synced_count": len(self._unifi_clients),
                    "updated_at": self._unifi_updated_at,
                    "error": err,
                }

    # ---------------- Unified Resolution ----------------

    def resolve_ip(self, ip: str, *, wg_map: dict[str, str] | None = None) -> dict[str, Any]:
        """Resolve an IP address with priority: Manual Alias > UniFi > WireGuard > IP."""
        ip_c = _clean_ip(ip)
        if not ip_c:
            return {"ip": "", "display_name": "未知", "source": "ip", "note": ""}

        manual = self._aliases.get(ip_c)
        if manual and manual.get("alias"):
            return {
                "ip": ip_c,
                "display_name": manual["alias"],
                "source": "manual",
                "note": manual.get("note", ""),
            }

        unifi = self._unifi_clients.get(ip_c)
        if unifi:
            uname = str(unifi.get("name") or "").strip() or str(unifi.get("hostname") or "").strip()
            if uname:
                return {
                    "ip": ip_c,
                    "display_name": uname,
                    "source": "unifi",
                    "note": "",
                }

        wmap = wg_map if wg_map is not None else self.get_wireguard_devices()
        if ip_c in wmap:
            return {
                "ip": ip_c,
                "display_name": wmap[ip_c],
                "source": "wireguard",
                "note": "",
            }

        return {"ip": ip_c, "display_name": ip_c, "source": "ip", "note": ""}

    def list_devices(self, observed_ips: set[str] | None = None) -> dict[str, Any]:
        wg_map = self.get_wireguard_devices()
        all_ips: set[str] = set(self._aliases.keys()) | set(self._unifi_clients.keys()) | set(wg_map.keys())
        if observed_ips:
            all_ips |= {_clean_ip(x) for x in observed_ips if _clean_ip(x)}

        items: list[dict[str, Any]] = []
        for ip in sorted(all_ips):
            resolved = self.resolve_ip(ip, wg_map=wg_map)
            manual = self._aliases.get(ip) or {}
            unifi = self._unifi_clients.get(ip) or {}
            items.append({
                "ip": ip,
                "display_name": resolved["display_name"],
                "source": resolved["source"],
                "manual_alias": manual.get("alias", ""),
                "manual_note": manual.get("note", ""),
                "unifi_name": unifi.get("name", ""),
                "unifi_hostname": unifi.get("hostname", ""),
                "mac": unifi.get("mac", ""),
                "wg_name": wg_map.get(ip, ""),
            })

        return {
            "devices": items,
            "unifi_configured": self.is_unifi_configured(),
            "unifi_synced_at": self._unifi_updated_at,
            "unifi_count": len(self._unifi_clients),
            "unifi_last_error": self._unifi_last_error,
        }
