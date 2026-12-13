"""External Subscriptions (外部订阅) fetcher, multi-format parser, filter, and secret-isolated storage.

Security & Secrets Contract:
- Subscription URLs (which contain user tokens) are stored ONLY in SECRETS_DIR/subscriptions.json (0600).
- Parsed sing-box outbounds (which contain node passwords/UUIDs) are stored ONLY in
  SECRETS_DIR/subscriptions_cache/<sub_id>.json (0600).
- Non-secret metadata (userinfo, counts, protocol breakdown, sync status, redacted errors)
  is stored in DATA_DIR/cache/subscriptions_meta.json.
- Raw subscription URLs, tokens, and node credentials are NEVER returned by API views and NEVER logged.
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import certifi
import httpx
import yaml

from .node_parser import (
    SUPPORTED_SINGBOX_TYPES,
    UnsupportedProxyError,
    _b64decode_padded,
    clash_proxy_to_singbox,
    client_compat,
    normalize_detour,
    parse_uri,
)

logger = logging.getLogger("policy-panel.subscriptions")

DEFAULT_EXCLUDE_REGEX = (
    r"(剩余|流量|到期|过期|官网|群组|频道|通知|重置|维护|客服|套餐|失效|失联|地址|Expire|Traffic|Reset|Website)"
)

USER_AGENT_PRESETS: dict[str, str] = {
    "clash-verge": "ClashMeta/1.19.0 clash-verge",
    "mihomo": "mihomo/1.19.0",
    "sing-box": "sing-box/1.12.25",
}

MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap
DEFAULT_FETCH_TIMEOUT_SEC = 20.0

SINGBOX_BUILTIN_NON_PROXY_TYPES = frozenset({
    "direct",
    "block",
    "dns",
    "selector",
    "urltest",
})


def _atomic_write_json(path: Path, data: Any, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp-{uuid.uuid4().hex[:8]}")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if mode is not None:
        os.chmod(tmp, mode)
    os.replace(tmp, path)


def validate_subscription_url(url: str) -> str:
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("订阅 URL 不能为空")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("订阅 URL 不能包含空白字符")
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("订阅 URL 仅支持 http:// 或 https:// 协议")
    if not parsed.hostname:
        raise ValueError("订阅 URL 缺少有效主机名")
    return cleaned


class _OriginTLSContext(ssl.SSLContext):
    """CONNECT uses the pinned IP, but certificate verification must use the URL hostname."""
    hostname: str

    def wrap_bio(self, incoming, outgoing, server_side=False, server_hostname=None, session=None):
        return super().wrap_bio(incoming, outgoing, server_side=server_side,
                                server_hostname=self.hostname, session=session)


async def _public_subscription_target(
    url: str, allow_private_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
) -> tuple[httpx.URL, str, str]:
    """Pin the validated address for direct, CONNECT and SOCKS connections."""
    parsed = httpx.URL(validate_subscription_url(url))
    if not parsed.host or parsed.userinfo or "%" in parsed.host:
        raise ValueError("订阅目标主机无效")
    host = parsed.raw_host.decode("ascii")
    addresses = await asyncio.get_running_loop().getaddrinfo(
        host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM,
    )
    ips = []
    for record in addresses:
        addr = ipaddress.ip_address(record[4][0])
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        public = addr.is_global and not addr.is_multicast and not addr.is_reserved
        if not public and not any(addr in network for network in allow_private_cidrs):
            raise ValueError("订阅目标必须使用公网地址或已允许的网段")
        ips.append(addr)
    if not ips:
        raise ValueError("订阅目标无法解析")
    return parsed.copy_with(host=str(ips[0])), parsed.netloc.decode("ascii"), host


def mask_subscription_url(url: str) -> str:
    """Return a safe masked URL keeping only scheme + host[:port] + /***."""
    s = (url or "").strip()
    if not s:
        return ""
    try:
        parsed = urlparse(s)
        if parsed.scheme and parsed.hostname:
            host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
            port = f":{parsed.port}" if parsed.port else ""
            return f"{parsed.scheme.lower()}://{host}{port}/***"
    except Exception:
        pass
    return "***"


def redact_url_secrets(message: str, raw_url: str = "") -> str:
    """Remove raw subscription URL, query strings, and tokens from error strings."""
    text = str(message or "")
    if raw_url:
        masked = mask_subscription_url(raw_url)
        text = text.replace(raw_url, masked)
        parsed = urlparse(raw_url)
        if parsed.query:
            text = text.replace(parsed.query, "***")
        if parsed.path and len(parsed.path) > 4:
            text = text.replace(parsed.path, "/***")
    # Also redact any residual http(s) URLs with paths/queries
    text = re.sub(r"(https?://[^/\s]+)[^\s'\"]*", r"\1/***", text)
    return text


def slugify_subscription_name(name: str, fallback_id: str = "") -> str:
    s = re.sub(r"[^a-zA-Z0-9\u4e00-\u9fff_-]+", "-", (name or "").strip().lower()).strip("-")
    if not s:
        return (fallback_id or "sub")[:16]
    return s[:32]


def resolve_user_agent(ua_value: str | None) -> str:
    raw = (ua_value or "clash-verge").strip()
    if not raw:
        return USER_AGENT_PRESETS["clash-verge"]
    return USER_AGENT_PRESETS.get(raw.lower(), raw)


def parse_userinfo_header(header_value: str | None) -> dict[str, int] | None:
    """Parse Subscription-Userinfo header: upload=...; download=...; total=...; expire=..."""
    raw = (header_value or "").strip()
    if not raw:
        return None
    result: dict[str, int] = {}
    for part in raw.split(";"):
        chunk = part.strip()
        if not chunk or "=" not in chunk:
            continue
        k, v = chunk.split("=", 1)
        key = k.strip().lower()
        if key in {"upload", "download", "total", "expire"}:
            try:
                # Some providers return float or scientific notation
                num = int(float(v.strip()))
                if num >= 0:
                    result[key] = num
            except ValueError:
                continue
    return result or None


def deduplicate_outbounds(
    outbounds: list[dict[str, Any]],
    *,
    reserved_tags: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Deterministically deduplicate outbound tags while keeping intra-batch detour references aligned."""
    seen: set[str] = set(reserved_tags or ())
    original_to_final: dict[str, str] = {}
    result: list[dict[str, Any]] = []
    for ob in outbounds:
        item = copy.deepcopy(ob)
        base_tag = str(item.get("tag") or "").strip() or f"{item.get('type', 'node')}-{item.get('server', 'host')}"
        tag = base_tag
        if tag in seen:
            idx = 2
            while f"{base_tag} #{idx}" in seen:
                idx += 1
            tag = f"{base_tag} #{idx}"
        seen.add(tag)
        original_to_final.setdefault(base_tag, tag)
        item["tag"] = tag
        result.append(item)

    for item in result:
        if "detour" in item:
            detour = normalize_detour(item.get("detour"))
            if not detour:
                item.pop("detour", None)
            elif detour in original_to_final:
                item["detour"] = original_to_final[detour]
            else:
                item["detour"] = detour

    return result


def parse_subscription_content(raw_text: str) -> dict[str, Any]:
    """Auto-detect and parse Clash YAML, sing-box JSON, or Base64/plain URI list.

    Returns:
      {
        "format": "clash_yaml" | "singbox_json" | "uri_list",
        "outbounds": [...canonical sing-box outbounds...],
        "skipped_unsupported": int,
        "skipped_reasons": {reason: count},
      }
    """
    text = (raw_text or "").lstrip("\ufeff").strip()
    if not text:
        raise ValueError("订阅内容为空")

    outbounds: list[dict[str, Any]] = []
    skipped_reasons: dict[str, int] = {}

    def _record_skip(reason: str) -> None:
        skipped_reasons[reason] = skipped_reasons.get(reason, 0) + 1

    # 1. Try sing-box JSON
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict) and isinstance(obj.get("outbounds"), list):
                for entry in obj["outbounds"]:
                    if not isinstance(entry, dict):
                        continue
                    otype = str(entry.get("type") or "").strip().lower()
                    if not otype or otype in SINGBOX_BUILTIN_NON_PROXY_TYPES:
                        continue
                    if otype not in SUPPORTED_SINGBOX_TYPES:
                        _record_skip(f"不支持的 sing-box 类型: {otype}")
                        continue
                    if not entry.get("server") or not entry.get("server_port"):
                        _record_skip(f"缺少 server/server_port: {otype}")
                        continue
                    ob = copy.deepcopy(entry)
                    ob["type"] = otype
                    ob["tag"] = str(ob.get("tag") or f"{otype}-{ob['server']}:{ob['server_port']}").strip()
                    if "detour" in ob:
                        clean_detour = normalize_detour(ob.get("detour"))
                        if clean_detour:
                            ob["detour"] = clean_detour
                        else:
                            ob.pop("detour", None)
                    outbounds.append(ob)
                return {
                    "format": "singbox_json",
                    "outbounds": outbounds,
                    "skipped_unsupported": sum(skipped_reasons.values()),
                    "skipped_reasons": skipped_reasons,
                }
        except json.JSONDecodeError:
            pass

    # 2. Try Clash / Mihomo YAML
    looks_like_yaml = ("proxies:" in text) or ("\nproxies:" in text) or text.startswith("proxies:")
    if looks_like_yaml:
        try:
            doc = yaml.safe_load(text)
            if isinstance(doc, dict) and isinstance(doc.get("proxies"), list):
                for entry in doc["proxies"]:
                    if not isinstance(entry, dict):
                        continue
                    try:
                        ob = clash_proxy_to_singbox(entry)
                        outbounds.append(ob)
                    except UnsupportedProxyError as exc:
                        _record_skip(str(exc))
                    except ValueError as exc:
                        _record_skip(f"无效节点配置: {exc}")
                return {
                    "format": "clash_yaml",
                    "outbounds": outbounds,
                    "skipped_unsupported": sum(skipped_reasons.values()),
                    "skipped_reasons": skipped_reasons,
                }
        except yaml.YAMLError:
            pass

    # 3. Try Base64 or plain-text URI list
    uri_text = text
    if "://" not in text:
        try:
            decoded = _b64decode_padded(text)
            if "://" in decoded:
                uri_text = decoded
        except Exception:
            pass

    lines = [line.strip() for line in uri_text.splitlines() if line.strip() and not line.strip().startswith("#")]
    if not any("://" in line for line in lines):
        raise ValueError("无法识别订阅格式（支持 Clash/Mihomo YAML、sing-box JSON、Base64/明文 URI 列表）")

    for line in lines:
        if "://" not in line:
            continue
        try:
            ob = parse_uri(line)
            outbounds.append(ob)
        except UnsupportedProxyError as exc:
            _record_skip(str(exc))
        except ValueError as exc:
            _record_skip(f"无效 URI: {exc}")

    return {
        "format": "uri_list",
        "outbounds": outbounds,
        "skipped_unsupported": sum(skipped_reasons.values()),
        "skipped_reasons": skipped_reasons,
    }


def filter_and_prefix_outbounds(
    outbounds: list[dict[str, Any]],
    *,
    exclude_regex: str = "",
    include_regex: str = "",
    name_prefix: str = "",
) -> tuple[list[dict[str, Any]], int, dict[str, int]]:
    """Apply exclude/include regex filters and optional name prefix.

    Returns (kept_outbounds, filtered_out_count, protocol_counts).
    """
    ex_rx = None
    in_rx = None
    if exclude_regex and exclude_regex.strip():
        try:
            ex_rx = re.compile(exclude_regex.strip(), re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"排除正则语法无效: {exc}") from exc
    if include_regex and include_regex.strip():
        try:
            in_rx = re.compile(include_regex.strip(), re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"包含正则语法无效: {exc}") from exc

    prefix = name_prefix or ""
    candidates: list[tuple[str, dict[str, Any]]] = []
    dropped_tags: set[str] = set()
    filtered_out = 0

    for ob in outbounds:
        tag = str(ob.get("tag") or "").strip()
        if ex_rx is not None and ex_rx.search(tag):
            filtered_out += 1
            if tag:
                dropped_tags.add(tag)
            continue
        if in_rx is not None and not in_rx.search(tag):
            filtered_out += 1
            if tag:
                dropped_tags.add(tag)
            continue
        candidates.append((tag, copy.deepcopy(ob)))

    # Iteratively prune nodes whose detour targets a filtered-out node in the same subscription
    while True:
        kept_orig_tags = {orig_tag for orig_tag, _ in candidates if orig_tag}
        next_candidates: list[tuple[str, dict[str, Any]]] = []
        pruned_any = False
        for orig_tag, item in candidates:
            detour = normalize_detour(item.get("detour"))
            if detour and detour in dropped_tags and detour not in kept_orig_tags:
                filtered_out += 1
                if orig_tag:
                    dropped_tags.add(orig_tag)
                pruned_any = True
                continue
            next_candidates.append((orig_tag, item))
        candidates = next_candidates
        if not pruned_any:
            break

    seen: set[str] = set()
    orig_to_final: dict[str, str] = {}
    kept: list[dict[str, Any]] = []
    protocol_counts: dict[str, int] = {}

    for orig_tag, item in candidates:
        base_tag = (
            f"{prefix}{orig_tag}"
            if prefix
            else (orig_tag or f"{item.get('type', 'node')}-{item.get('server', 'host')}")
        )
        final_tag = base_tag
        if final_tag in seen:
            idx = 2
            while f"{base_tag} #{idx}" in seen:
                idx += 1
            final_tag = f"{base_tag} #{idx}"
        seen.add(final_tag)
        if orig_tag:
            orig_to_final.setdefault(orig_tag, final_tag)
        item["tag"] = final_tag
        kept.append(item)
        ptype = str(item.get("type") or "unknown")
        protocol_counts[ptype] = protocol_counts.get(ptype, 0) + 1

    # Rewrite intra-subscription detour targets to final prefixed/deduplicated tags;
    # leave policy group names (e.g. region or scene groups) untouched.
    for item in kept:
        if "detour" in item:
            detour = normalize_detour(item.get("detour"))
            if not detour:
                item.pop("detour", None)
            elif detour in orig_to_final:
                item["detour"] = orig_to_final[detour]
            else:
                item["detour"] = detour

    return kept, filtered_out, protocol_counts


def _outbounds_hash(outbounds: list[dict[str, Any]]) -> str:
    canonical = json.dumps(outbounds, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _clean_tags(raw: list[str] | None) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in raw or []:
        t = str(item or "").strip()
        if t and t not in seen:
            seen.add(t)
            out.append(t)
    return out


class SubscriptionService:
    """Manages external subscriptions, secret-isolated storage, fetching, caching, and metadata."""

    def __init__(
        self,
        data_dir: Path,
        secrets_dir: Path,
        *,
        store: Any = None,
        fetch_proxy: str = "",
        allow_private_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
        fetch_timeout_sec: float = DEFAULT_FETCH_TIMEOUT_SEC,
        runtime_settings: Any = None,
    ) -> None:
        self.data_dir = Path(data_dir).resolve()
        self.secrets_dir = Path(secrets_dir).resolve()
        self.store = store
        self.runtime_settings = runtime_settings
        self._fetch_proxy = (fetch_proxy or "").strip()
        self.allow_private_cidrs = allow_private_cidrs
        self.fetch_timeout_sec = float(fetch_timeout_sec)

        self.subs_path = self.secrets_dir / "subscriptions.json"
        self.cache_dir = self.secrets_dir / "subscriptions_cache"
        self.meta_path = self.data_dir / "cache" / "subscriptions_meta.json"
        self._sync_locks: dict[str, asyncio.Lock] = {}

        self._ensure_storage()

    @property
    def fetch_proxy(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.sub_fetch_proxy()
        return self._fetch_proxy

    @fetch_proxy.setter
    def fetch_proxy(self, value: str) -> None:
        self._fetch_proxy = (value or "").strip()

    def _ensure_storage(self) -> None:
        self.secrets_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.secrets_dir, 0o700)
            os.chmod(self.cache_dir, 0o700)
        except OSError:
            pass
        if not self.subs_path.exists():
            _atomic_write_json(self.subs_path, {"subscriptions": []}, mode=0o600)

    def _get_lock(self, sub_id: str) -> asyncio.Lock:
        lock = self._sync_locks.get(sub_id)
        if lock is None:
            lock = asyncio.Lock()
            self._sync_locks[sub_id] = lock
        return lock

    # ---------------- Raw Storage (Secret-side & Meta-side) ----------------

    def load_raw_subscriptions(self) -> list[dict[str, Any]]:
        if not self.subs_path.is_file():
            return []
        try:
            data = json.loads(self.subs_path.read_text(encoding="utf-8"))
        except Exception:
            return []
        items = data.get("subscriptions", []) if isinstance(data, dict) else []
        return [item for item in items if isinstance(item, dict) and item.get("id")]

    def save_raw_subscriptions(self, subs: list[dict[str, Any]]) -> None:
        if self.store is not None:
            self.store.ensure_live_nodes_fingerprint()
        _atomic_write_json(self.subs_path, {"subscriptions": subs}, mode=0o600)

    def _cache_file_for(self, sub_id: str) -> Path:
        safe_id = re.sub(r"[^a-zA-Z0-9_-]", "", sub_id)
        return self.cache_dir / f"{safe_id}.json"

    def load_cached_outbounds(self, sub_id: str) -> list[dict[str, Any]]:
        path = self._cache_file_for(sub_id)
        if not path.is_file():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("outbounds"), list):
                return [x for x in data["outbounds"] if isinstance(x, dict)]
            if isinstance(data, list):
                return [x for x in data if isinstance(x, dict)]
        except Exception:
            pass
        return []

    def save_cached_outbounds(self, sub_id: str, outbounds: list[dict[str, Any]]) -> None:
        if self.store is not None:
            self.store.ensure_live_nodes_fingerprint()
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        path = self._cache_file_for(sub_id)
        _atomic_write_json(path, {"outbounds": outbounds}, mode=0o600)

    def delete_cached_outbounds(self, sub_id: str) -> None:
        path = self._cache_file_for(sub_id)
        if path.is_file():
            try:
                path.unlink()
            except OSError:
                pass

    def load_all_meta(self) -> dict[str, dict[str, Any]]:
        if not self.meta_path.is_file():
            return {}
        try:
            data = json.loads(self.meta_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("items"), dict):
                return data["items"]
        except Exception:
            pass
        return {}

    def save_all_meta(self, items: dict[str, dict[str, Any]]) -> None:
        _atomic_write_json(self.meta_path, {"items": items})

    def update_meta(self, sub_id: str, meta_entry: dict[str, Any]) -> None:
        all_meta = self.load_all_meta()
        all_meta[sub_id] = meta_entry
        self.save_all_meta(all_meta)

    def delete_meta(self, sub_id: str) -> None:
        all_meta = self.load_all_meta()
        if sub_id in all_meta:
            del all_meta[sub_id]
            self.save_all_meta(all_meta)

    # ---------------- Sanitized Views ----------------

    def sanitize_subscription(self, sub: dict[str, Any], meta: dict[str, Any] | None = None) -> dict[str, Any]:
        m = meta or {}
        raw_url = str(sub.get("url") or "")
        tier = str(sub.get("tier") or "bulk").strip().lower()
        if tier not in {"standard", "premium", "bulk"}:
            tier = "bulk"
        slug = slugify_subscription_name(str(sub.get("name") or ""), str(sub.get("id") or ""))
        custom_tags = _clean_tags(sub.get("tags"))
        return {
            "id": sub["id"],
            "name": sub.get("name", ""),
            "slug": slug,
            "url_masked": mask_subscription_url(raw_url),
            "has_url": bool(raw_url),
            "enabled": bool(sub.get("enabled", True)),
            "user_agent": str(sub.get("user_agent") or "clash-verge"),
            "use_proxy": bool(sub.get("use_proxy", False)),
            "exclude_regex": str(sub.get("exclude_regex") or ""),
            "include_regex": str(sub.get("include_regex") or ""),
            "name_prefix": str(sub.get("name_prefix") or ""),
            "tier": tier,
            "tags": custom_tags,
            "refresh_interval_hours": int(sub.get("refresh_interval_hours", 12)),
            "auto_publish": bool(sub.get("auto_publish", False)),
            "created_at": sub.get("created_at"),
            "updated_at": sub.get("updated_at"),
            # Live non-secret metadata
            "userinfo": m.get("userinfo"),
            "format": m.get("format"),
            "total_parsed": int(m.get("total_parsed", 0)),
            "enabled_count": int(m.get("enabled_count", 0)),
            "filtered_out_count": int(m.get("filtered_out_count", 0)),
            "skipped_unsupported_count": int(m.get("skipped_unsupported_count", 0)),
            "skipped_reasons": dict(m.get("skipped_reasons") or {}),
            "protocol_counts": dict(m.get("protocol_counts") or {}),
            "last_sync_at": m.get("last_sync_at"),
            "last_status": m.get("last_status", "pending"),
            "last_error": m.get("last_error"),
        }

    def list_subscriptions(self) -> list[dict[str, Any]]:
        subs = self.load_raw_subscriptions()
        meta_map = self.load_all_meta()
        return [self.sanitize_subscription(s, meta_map.get(s["id"])) for s in subs]

    def get_subscription_raw(self, sub_id: str) -> dict[str, Any] | None:
        for s in self.load_raw_subscriptions():
            if s["id"] == sub_id:
                return s
        return None

    # ---------------- CRUD ----------------

    def create_subscription(self, payload: dict[str, Any]) -> dict[str, Any]:
        name = str(payload.get("name") or "").strip()
        if not name:
            raise ValueError("订阅名称不能为空")
        url = validate_subscription_url(str(payload.get("url") or ""))
        exclude_regex = (
            DEFAULT_EXCLUDE_REGEX
            if payload.get("exclude_regex") is None
            else str(payload.get("exclude_regex") or "")
        )
        include_regex = str(payload.get("include_regex") or "")
        # Validate regex syntax upfront
        if exclude_regex.strip():
            try:
                re.compile(exclude_regex.strip(), re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"排除正则语法无效: {exc}") from exc
        if include_regex.strip():
            try:
                re.compile(include_regex.strip(), re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"包含正则语法无效: {exc}") from exc

        tier = str(payload.get("tier") or "bulk").strip().lower()
        if tier not in {"standard", "premium", "bulk"}:
            tier = "bulk"

        now_iso = datetime.now(timezone.utc).isoformat()
        sub_id = uuid.uuid4().hex[:12]
        rec = {
            "id": sub_id,
            "name": name,
            "url": url,
            "enabled": bool(payload.get("enabled", True)),
            "user_agent": str(payload.get("user_agent") or "clash-verge").strip() or "clash-verge",
            "use_proxy": bool(payload.get("use_proxy", False)),
            "exclude_regex": exclude_regex,
            "include_regex": include_regex,
            "name_prefix": str(payload.get("name_prefix") or ""),
            "tier": tier,
            "tags": _clean_tags(payload.get("tags")),
            "refresh_interval_hours": max(0, int(payload.get("refresh_interval_hours", 12))),
            "auto_publish": bool(payload.get("auto_publish", False)),
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        subs = self.load_raw_subscriptions()
        subs.append(rec)
        self.save_raw_subscriptions(subs)
        return self.sanitize_subscription(rec, None)

    def update_subscription(self, sub_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        subs = self.load_raw_subscriptions()
        target: dict[str, Any] | None = None
        for s in subs:
            if s["id"] == sub_id:
                target = s
                break
        if target is None:
            raise KeyError("订阅不存在")

        if payload.get("name") is not None:
            name = str(payload["name"]).strip()
            if not name:
                raise ValueError("订阅名称不能为空")
            target["name"] = name
        # Leaving url empty/None preserves existing secret URL!
        if payload.get("url") is not None and str(payload["url"]).strip() != "":
            target["url"] = validate_subscription_url(str(payload["url"]))
        if payload.get("enabled") is not None:
            target["enabled"] = bool(payload["enabled"])
        if payload.get("user_agent") is not None:
            target["user_agent"] = str(payload["user_agent"]).strip() or "clash-verge"
        if payload.get("use_proxy") is not None:
            target["use_proxy"] = bool(payload["use_proxy"])
        if payload.get("exclude_regex") is not None:
            ex = str(payload["exclude_regex"])
            if ex.strip():
                try:
                    re.compile(ex.strip(), re.IGNORECASE)
                except re.error as exc:
                    raise ValueError(f"排除正则语法无效: {exc}") from exc
            target["exclude_regex"] = ex
        if payload.get("include_regex") is not None:
            inc = str(payload["include_regex"])
            if inc.strip():
                try:
                    re.compile(inc.strip(), re.IGNORECASE)
                except re.error as exc:
                    raise ValueError(f"包含正则语法无效: {exc}") from exc
            target["include_regex"] = inc
        if payload.get("name_prefix") is not None:
            target["name_prefix"] = str(payload["name_prefix"])
        if payload.get("tier") is not None:
            tier = str(payload["tier"]).strip().lower()
            if tier in {"standard", "premium", "bulk"}:
                target["tier"] = tier
        if payload.get("tags") is not None:
            target["tags"] = _clean_tags(payload["tags"])
        if payload.get("refresh_interval_hours") is not None:
            target["refresh_interval_hours"] = max(0, int(payload["refresh_interval_hours"]))
        if payload.get("auto_publish") is not None:
            target["auto_publish"] = bool(payload["auto_publish"])

        target["updated_at"] = datetime.now(timezone.utc).isoformat()
        self.save_raw_subscriptions(subs)
        meta = self.load_all_meta().get(sub_id)
        return self.sanitize_subscription(target, meta)

    def delete_subscription(self, sub_id: str) -> bool:
        subs = self.load_raw_subscriptions()
        remaining = [s for s in subs if s["id"] != sub_id]
        if len(remaining) == len(subs):
            return False
        self.save_raw_subscriptions(remaining)
        self.delete_cached_outbounds(sub_id)
        self.delete_meta(sub_id)
        return True

    # ---------------- Fetching & Syncing ----------------

    async def _fetch_remote(self, url: str, *, user_agent: str, use_proxy: bool) -> tuple[str, dict[str, str]]:
        """Fetch remote subscription body with bounded timeout & 10 MiB max size."""
        proxy_arg: str | None = None
        if use_proxy:
            eff_proxy = self.fetch_proxy
            if not eff_proxy:
                raise RuntimeError("已开启代理拉取，但尚未配置外部订阅拉取代理（可在「系统设置」或环境变量 SUB_FETCH_PROXY 中配置）")
            proxy_arg = eff_proxy

        headers = {
            "User-Agent": resolve_user_agent(user_agent),
            "Accept": "*/*",
        }
        client_kwargs: dict[str, Any] = {
            "follow_redirects": False,
            "timeout": httpx.Timeout(self.fetch_timeout_sec),
            "trust_env": False,
        }
        if proxy_arg:
            client_kwargs["proxy"] = proxy_arg

        # Separate clients prevent TLS session and cookie reuse across hosts sharing an IP.
        for hop in range(6):
            target, authority, hostname = await asyncio.wait_for(
                _public_subscription_target(url, self.allow_private_cidrs), timeout=self.fetch_timeout_sec,
            )
            hop_kwargs = dict(client_kwargs)
            http_proxy = proxy_arg and urlparse(proxy_arg).scheme in ("http", "https")
            if http_proxy and target.scheme == "https":
                # CONNECT dials a pinned IP. Bind origin SNI only inside the tunnel,
                # leaving the proxy's own TLS handshake on its original hostname.
                context = _OriginTLSContext(ssl.PROTOCOL_TLS_CLIENT)
                context.load_verify_locations(cafile=os.environ.get("SSL_CERT_FILE") or certifi.where())
                context.hostname = hostname
                hop_kwargs["verify"] = context
            async with httpx.AsyncClient(**hop_kwargs) as client:
                async with client.stream(
                    "GET", target, headers={**headers, "Host": authority},
                    extensions=None if http_proxy else {"sni_hostname": hostname},
                ) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        location = resp.headers.get("location")
                        if not location or hop == 5:
                            raise RuntimeError("订阅重定向缺少地址或超过 5 次")
                        url = str(httpx.URL(url).join(location))
                        continue
                    if resp.status_code != 200:
                        raise RuntimeError(f"订阅源返回 HTTP {resp.status_code}")
                    buf = bytearray()
                    async for chunk in resp.aiter_bytes():
                        buf.extend(chunk)
                        if len(buf) > MAX_RESPONSE_BYTES:
                            raise RuntimeError(f"订阅响应超过上限（{MAX_RESPONSE_BYTES // (1024 * 1024)} MiB）")
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    return buf.decode("utf-8", errors="replace"), resp_headers

    async def sync_subscription(
        self,
        sub_id: str,
        *,
        raw_content_override: str | None = None,
        response_headers_override: dict[str, str] | None = None,
        auto_publish_callback: Any | None = None,
    ) -> dict[str, Any]:
        """Fetch, parse, filter, and cache a subscription. Never leaks URLs or node secrets."""
        sub = self.get_subscription_raw(sub_id)
        if sub is None:
            raise KeyError("订阅不存在")

        lock = self._get_lock(sub_id)
        async with lock:
            # Re-read latest config under lock
            sub = self.get_subscription_raw(sub_id)
            if sub is None:
                raise KeyError("订阅不存在")

            raw_url = str(sub.get("url") or "")
            masked_url = mask_subscription_url(raw_url)
            now_iso = datetime.now(timezone.utc).isoformat()
            prev_outbounds = self.load_cached_outbounds(sub_id)
            prev_hash = _outbounds_hash(prev_outbounds)
            prev_meta = self.load_all_meta().get(sub_id) or {}

            try:
                if raw_content_override is not None:
                    body = raw_content_override
                    resp_headers = {k.lower(): v for k, v in (response_headers_override or {}).items()}
                else:
                    body, resp_headers = await self._fetch_remote(
                        raw_url,
                        user_agent=str(sub.get("user_agent") or "clash-verge"),
                        use_proxy=bool(sub.get("use_proxy", False)),
                    )

                userinfo = parse_userinfo_header(resp_headers.get("subscription-userinfo"))
                parsed = parse_subscription_content(body)
                raw_outbounds = parsed["outbounds"]
                kept, filtered_out, proto_counts = filter_and_prefix_outbounds(
                    raw_outbounds,
                    exclude_regex=str(sub.get("exclude_regex") or ""),
                    include_regex=str(sub.get("include_regex") or ""),
                    name_prefix=str(sub.get("name_prefix") or ""),
                )

                new_hash = _outbounds_hash(kept)
                changed = new_hash != prev_hash
                self.save_cached_outbounds(sub_id, kept)

                meta_entry = {
                    "userinfo": userinfo if userinfo is not None else prev_meta.get("userinfo"),
                    "format": parsed["format"],
                    "total_parsed": len(raw_outbounds),
                    "enabled_count": len(kept),
                    "filtered_out_count": filtered_out,
                    "skipped_unsupported_count": parsed["skipped_unsupported"],
                    "skipped_reasons": parsed["skipped_reasons"],
                    "protocol_counts": proto_counts,
                    "last_sync_at": now_iso,
                    "last_status": "ok",
                    "last_error": None,
                }
                self.update_meta(sub_id, meta_entry)
                logger.info(
                    "Synced subscription %s (%s): format=%s kept=%d filtered=%d skipped=%d changed=%s",
                    sub.get("name"),
                    masked_url,
                    parsed["format"],
                    len(kept),
                    filtered_out,
                    parsed["skipped_unsupported"],
                    changed,
                )

                auto_published = False
                auto_publish_error: str | None = None
                if changed and bool(sub.get("auto_publish")) and bool(sub.get("enabled", True)) and auto_publish_callback:
                    try:
                        res = await auto_publish_callback(sub)
                        auto_published = bool(res and res.get("applied"))
                        if res and not res.get("passed"):
                            auto_publish_error = "; ".join(res.get("errors") or ["自动发布校验未通过"])
                    except Exception as pub_exc:
                        auto_publish_error = redact_url_secrets(str(pub_exc), raw_url)

                return {
                    "ok": True,
                    "changed": changed,
                    "auto_published": auto_published,
                    "auto_publish_error": auto_publish_error,
                    "subscription": self.sanitize_subscription(sub, meta_entry),
                }
            except Exception as exc:
                safe_err = redact_url_secrets(str(exc), raw_url)
                logger.warning("Subscription sync failed for %s (%s): %s", sub.get("name"), masked_url, safe_err)
                failed_meta = dict(prev_meta)
                failed_meta["last_sync_at"] = now_iso
                failed_meta["last_status"] = "error"
                failed_meta["last_error"] = safe_err
                self.update_meta(sub_id, failed_meta)
                return {
                    "ok": False,
                    "changed": False,
                    "auto_published": False,
                    "error": safe_err,
                    "subscription": self.sanitize_subscription(sub, failed_meta),
                }

    async def sync_all_enabled(self, *, auto_publish_callback: Any | None = None) -> list[dict[str, Any]]:
        subs = [s for s in self.load_raw_subscriptions() if s.get("enabled", True)]
        results: list[dict[str, Any]] = []
        for s in subs:
            res = await self.sync_subscription(s["id"], auto_publish_callback=auto_publish_callback)
            results.append(res)
        return results

    def is_due_for_refresh(self, sub: dict[str, Any], meta: dict[str, Any] | None, now: datetime | None = None) -> bool:
        if not sub.get("enabled", True):
            return False
        interval_h = int(sub.get("refresh_interval_hours", 12) or 0)
        if interval_h <= 0:
            return False
        last_sync = (meta or {}).get("last_sync_at")
        if not last_sync:
            return True
        try:
            ts = datetime.fromisoformat(str(last_sync).replace("Z", "+00:00"))
            cur = now or datetime.now(timezone.utc)
            return (cur - ts).total_seconds() >= interval_h * 3600
        except Exception:
            return True

    def preview_nodes(self, sub_id: str, policy: dict[str, Any]) -> list[dict[str, Any]]:
        """Return sanitized node preview for a subscription with compat badges & matched regions."""
        from .compiler import match_nodes_for_region

        sub = self.get_subscription_raw(sub_id)
        if sub is None:
            raise KeyError("订阅不存在")

        outbounds = self.load_cached_outbounds(sub_id)
        regions = (policy.get("regions") or {}).get("list") or []
        wrapped = [{"enabled": True, "outbound": ob} for ob in outbounds]

        tag_to_regions: dict[str, list[str]] = {}
        for r in regions:
            if not isinstance(r, dict) or not r.get("name"):
                continue
            for m in match_nodes_for_region(r, wrapped, client="singbox"):
                tag_to_regions.setdefault(m["tag"], []).append(r["name"])

        preview: list[dict[str, Any]] = []
        for ob in outbounds:
            tls = ob.get("tls") or {}
            reality = tls.get("reality") or {}
            tr = ob.get("transport") or {}
            proto_label = (
                "vless-reality"
                if ob.get("type") == "vless" and reality.get("enabled")
                else str(ob.get("type") or "unknown")
            )
            tag = str(ob.get("tag") or "")
            preview.append({
                "tag": tag,
                "type": str(ob.get("type") or ""),
                "proto_label": proto_label,
                "server": str(ob.get("server") or ""),
                "server_port": int(ob.get("server_port") or 0),
                "transport_type": str(tr.get("type") or ""),
                "has_obfs": bool((ob.get("obfs") or {}).get("type") or ob.get("plugin")),
                "client_compat": client_compat(ob),
                "matched_regions": tag_to_regions.get(tag, []),
            })
        return preview
