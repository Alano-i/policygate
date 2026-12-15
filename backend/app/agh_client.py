"""AdGuard Home (v0.107.x / v0.107.75) REST API client for connecting an existing AdGuard Home instance.

Config loading priority:
1. `SECRETS_DIR/agh.env` (KEY=VALUE lines, mode 0600, manageable via Web UI or manually)
2. Process environment variables (`AGH_URL`, `AGH_USERNAME`, `AGH_PASSWORD`, `AGH_TIMEOUT_SECONDS`)

AGH_PASSWORD is NEVER logged, printed, or returned in API responses or error messages.
"""
from __future__ import annotations

import asyncio
import base64
import logging
import os
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx

logger = logging.getLogger("policy-panel.agh")

_BASIC_AUTH_RE = re.compile(r"(Basic\s+)[A-Za-z0-9+/=]+", re.IGNORECASE)


class AGHNotConfiguredError(RuntimeError):
    """Raised when an AdGuard Home action is requested without AGH_URL configured."""


class AGHUpstreamError(RuntimeError):
    """Raised when AdGuard Home upstream returns an error or is unreachable."""


@dataclass(frozen=True)
class AGHConfig:
    url: str
    username: str
    password: str
    timeout_seconds: float = 5.0

    @property
    def configured(self) -> bool:
        return bool(self.url)

    def __repr__(self) -> str:
        return (
            f"AGHConfig(url={self.url!r}, username={self.username!r}, "
            f"password={'***' if self.password else ''!r}, timeout_seconds={self.timeout_seconds!r})"
        )


def redact_agh_secret(text: str | Exception, password: str = "", username: str = "") -> str:
    """Strictly redact password, URL-encoded password, and Basic Auth tokens from any string."""
    msg = str(text) if isinstance(text, Exception) else str(text or "")
    if not msg and isinstance(text, Exception):
        msg = text.__class__.__name__
    if password:
        msg = msg.replace(password, "***")
        encoded = quote(password, safe="")
        if encoded and encoded != password:
            msg = msg.replace(encoded, "***")
        if username:
            b64 = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
            msg = msg.replace(b64, "***")
    msg = _BASIC_AUTH_RE.sub(r"\1***", msg)
    return msg


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def validate_agh_url(raw_url: str) -> str:
    """Validate AdGuard Home URL (http:// or https://, valid host, no control chars or whitespace)."""
    if raw_url is None:
        raise ValueError("AdGuard Home 地址不能为空")
    text = str(raw_url)
    if _has_control_chars(text):
        raise ValueError("AdGuard Home 地址包含非法控制字符")
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("AdGuard Home 地址不能为空")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("AdGuard Home 地址不能包含空白字符")
    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError("AdGuard Home 地址必须以 http:// 或 https:// 开头")
    if not parsed.hostname:
        raise ValueError("AdGuard Home 地址缺少有效主机名或 IP")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("AdGuard Home 地址端口号无效") from exc
    return cleaned.rstrip("/")


def validate_agh_credential(value: str | None, field_label: str) -> str:
    if value is None:
        return ""
    text = str(value)
    if _has_control_chars(text):
        raise ValueError(f"{field_label}包含非法换行或控制字符")
    return text


def validate_agh_timeout(value: float | int | None) -> float:
    if value is None:
        return 5.0
    try:
        t = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("超时时间必须是 1 到 60 之间的数字") from exc
    if not (1.0 <= t <= 60.0):
        raise ValueError("超时时间必须在 1 到 60 秒之间")
    return round(t, 2)


def parse_agh_env_file(path: Path) -> dict[str, str]:
    """Parse KEY=VALUE lines from SECRETS_DIR/agh.env without logging secrets."""
    if not path.is_file():
        return {}
    env: dict[str, str] = {}
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in {'"', "'"}:
                v = v[1:-1]
            if k:
                env[k] = v
    except OSError:
        return {}
    return env


def get_agh_config_source(agh_env_path: Path) -> str:
    """Return config source: 'file', 'env', or 'none'."""
    file_env = parse_agh_env_file(agh_env_path)
    if (file_env.get("AGH_URL") or "").strip():
        return "file"
    if (os.environ.get("AGH_URL") or "").strip():
        return "env"
    return "none"


def load_agh_config(agh_env_path: Path) -> AGHConfig:
    """Load AdGuard Home config from agh.env with environment variable fallback."""
    file_env = parse_agh_env_file(agh_env_path)
    has_file_url = bool((file_env.get("AGH_URL") or "").strip())

    def _get(key: str, default: str = "") -> str:
        if has_file_url and key in file_env:
            return (file_env.get(key) or "").strip()
        val = (file_env.get(key) or "").strip()
        if val:
            return val
        return (os.environ.get(key) or default).strip()

    url = _get("AGH_URL", "").rstrip("/")
    if url and not url.startswith(("http://", "https://")):
        url = f"http://{url}"
    username = _get("AGH_USERNAME", "")
    password = _get("AGH_PASSWORD", "")

    raw_timeout = _get("AGH_TIMEOUT_SECONDS", "5")
    try:
        timeout = float(raw_timeout)
        if timeout <= 0 or timeout > 60:
            timeout = 5.0
    except ValueError:
        timeout = 5.0

    return AGHConfig(
        url=url,
        username=username,
        password=password,
        timeout_seconds=timeout,
    )


def get_sanitized_agh_config(agh_env_path: Path) -> dict[str, Any]:
    """Return frontend-safe AdGuard Home connection config (NEVER returns password)."""
    cfg = load_agh_config(agh_env_path)
    source = get_agh_config_source(agh_env_path)
    return {
        "configured": cfg.configured,
        "source": source,
        "url": cfg.url,
        "username": cfg.username,
        "password_set": bool(cfg.password),
        "timeout_seconds": cfg.timeout_seconds,
    }


def save_agh_config(
    agh_env_path: Path,
    *,
    url: str,
    username: str = "",
    password: str | None = None,
    timeout_seconds: float = 5.0,
    preserve_existing_password: bool = True,
    clear_password: bool = False,
) -> dict[str, Any]:
    """Validate and atomically write SECRETS_DIR/agh.env with strict 0600 permissions."""
    target = Path(agh_env_path).resolve()
    clean_url = validate_agh_url(url)
    clean_user = validate_agh_credential(username, "用户名").strip()
    clean_timeout = validate_agh_timeout(timeout_seconds)

    if clear_password:
        effective_pw = ""
    elif password is not None and password != "":
        effective_pw = validate_agh_credential(password, "密码")
    elif preserve_existing_password:
        existing_cfg = load_agh_config(target)
        effective_pw = existing_cfg.password
    else:
        effective_pw = ""

    parent = target.parent
    if not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass

    timeout_str = str(int(clean_timeout)) if clean_timeout.is_integer() else str(clean_timeout)
    lines = [
        "# AdGuard Home connection config (managed by PolicyGate, mode 0600)",
        f"AGH_URL={clean_url}",
        f"AGH_USERNAME={clean_user}",
        f"AGH_PASSWORD={effective_pw}",
        f"AGH_TIMEOUT_SECONDS={timeout_str}",
        "",
    ]
    content = "\n".join(lines)

    tmp_path = target.with_name(f".{target.name}.tmp-{uuid.uuid4().hex[:8]}")
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
        os.chmod(target, 0o600)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return get_sanitized_agh_config(target)


def delete_agh_config(agh_env_path: Path) -> dict[str, Any]:
    """Remove SECRETS_DIR/agh.env cleanly if present and return updated status."""
    target = Path(agh_env_path).resolve()
    try:
        target.unlink(missing_ok=True)
    except OSError:
        pass
    sanitized = get_sanitized_agh_config(target)
    return {
        "ok": True,
        "configured": sanitized["configured"],
        "source": sanitized["source"],
    }


async def test_agh_connection(cfg: AGHConfig) -> dict[str, Any]:
    """Probe /control/status with a transient client without touching saved agh.env."""
    started = time.monotonic()
    auth = httpx.BasicAuth(cfg.username, cfg.password) if (cfg.username or cfg.password) else None
    url = f"{cfg.url.rstrip('/')}/control/status"
    try:
        async with httpx.AsyncClient(
            timeout=cfg.timeout_seconds,
            trust_env=False,
            auth=auth,
            follow_redirects=False,
        ) as client:
            resp = await client.request("GET", url)
    except httpx.TimeoutException as exc:
        latency_ms = round((time.monotonic() - started) * 1000.0, 1)
        return {
            "ok": False,
            "version": None,
            "running": False,
            "protection_enabled": False,
            "latency_ms": latency_ms,
            "error": f"连接超时（{cfg.timeout_seconds:g}s）：{redact_agh_secret(exc, cfg.password, cfg.username)}",
        }
    except httpx.RequestError as exc:
        latency_ms = round((time.monotonic() - started) * 1000.0, 1)
        return {
            "ok": False,
            "version": None,
            "running": False,
            "protection_enabled": False,
            "latency_ms": latency_ms,
            "error": f"无法连接到 AdGuard Home：{redact_agh_secret(exc, cfg.password, cfg.username)}",
        }

    latency_ms = round((time.monotonic() - started) * 1000.0, 1)
    if resp.status_code in (401, 403):
        return {
            "ok": False,
            "version": None,
            "running": False,
            "protection_enabled": False,
            "latency_ms": latency_ms,
            "error": "认证失败，请检查用户名与密码",
        }
    if resp.status_code >= 400:
        preview = redact_agh_secret(resp.text.strip()[:160], cfg.password, cfg.username)
        return {
            "ok": False,
            "version": None,
            "running": False,
            "protection_enabled": False,
            "latency_ms": latency_ms,
            "error": f"接口返回异常 HTTP {resp.status_code}" + (f"：{preview}" if preview else ""),
        }
    try:
        data = resp.json()
        if not isinstance(data, dict) or ("version" not in data and "running" not in data):
            raise ValueError("非 AdGuard Home /control/status 响应格式")
    except Exception as exc:
        return {
            "ok": False,
            "version": None,
            "running": False,
            "protection_enabled": False,
            "latency_ms": latency_ms,
            "error": f"响应解析失败（请确认地址指向 AdGuard Home Web 管理端口）：{redact_agh_secret(exc, cfg.password, cfg.username)}",
        }

    return {
        "ok": True,
        "version": str(data.get("version") or ""),
        "running": bool(data.get("running", False)),
        "protection_enabled": bool(data.get("protection_enabled", False)),
        "latency_ms": latency_ms,
        "error": None,
    }


def _normalize_top_kv_list(raw: Any, key_name: str) -> list[dict[str, Any]]:
    """AGH /control/stats returns top_queried_domains / top_clients as [{key: count}, ...]."""
    out: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return out
    for item in raw:
        if isinstance(item, dict):
            for k, v in item.items():
                try:
                    cnt = int(v)
                except (TypeError, ValueError):
                    cnt = 0
                out.append({key_name: str(k), "count": cnt})
    return out


def _parse_elapsed_ms(raw: Any) -> float:
    try:
        return round(float(raw), 2)
    except (TypeError, ValueError):
        return 0.0


def is_blocked_reason(reason: str | None) -> bool:
    """Return True only when an AdGuard Home querylog reason represents an actual block.

    Explicitly excludes `NotFiltered*` (e.g. `NotFilteredNotFound`, `NotFilteredWhiteList`,
    `NotFilteredError`) and `Rewrite*` which are NOT blocked queries.
    """
    r = str(reason or "").strip().lower()
    if not r or r.startswith("notfiltered") or r.startswith("rewrite"):
        return False
    return r.startswith("filtered") or ("blocked" in r)


def _extract_answers(raw_answers: Any) -> list[str]:
    if not isinstance(raw_answers, list):
        return []
    values: list[str] = []
    for ans in raw_answers:
        if isinstance(ans, dict):
            val = str(ans.get("value") or "").strip()
            if val:
                values.append(val)
        elif isinstance(ans, str) and ans.strip():
            values.append(ans.strip())
    return values


def empty_dns_status() -> dict[str, Any]:
    return {
        "configured": False,
        "reachable": False,
        "version": None,
        "running": False,
        "protection_enabled": False,
        "filtering_enabled": False,
        "upstream_dns": [],
        "fallback_dns": [],
        "cache_enabled": False,
        "cache_optimistic": False,
        "aaaa_disabled": False,
        "num_dns_queries": 0,
        "num_blocked_filtering": 0,
        "avg_processing_time_ms": 0.0,
        "cache_hit_ratio": None,
        "cache_hit_sample_size": 0,
        "cache_hit_source": None,
        "top_queried_domains": [],
        "top_clients": [],
        "error": None,
    }


class AGHClient:
    """Async client for AdGuard Home REST API (v0.107.75 compatible)."""

    def __init__(self, agh_env_path: Path) -> None:
        self.agh_env_path = Path(agh_env_path).resolve()

    def get_config(self) -> AGHConfig:
        return load_agh_config(self.agh_env_path)

    def get_sanitized_config(self) -> dict[str, Any]:
        return get_sanitized_agh_config(self.agh_env_path)

    def save_config(
        self,
        *,
        url: str,
        username: str = "",
        password: str | None = None,
        timeout_seconds: float = 5.0,
        preserve_existing_password: bool = True,
        clear_password: bool = False,
    ) -> dict[str, Any]:
        return save_agh_config(
            self.agh_env_path,
            url=url,
            username=username,
            password=password,
            timeout_seconds=timeout_seconds,
            preserve_existing_password=preserve_existing_password,
            clear_password=clear_password,
        )

    def delete_config(self) -> dict[str, Any]:
        return delete_agh_config(self.agh_env_path)

    async def test_connection(
        self,
        *,
        url: str,
        username: str = "",
        password: str | None = None,
        timeout_seconds: float = 5.0,
        use_saved_password: bool = False,
    ) -> dict[str, Any]:
        clean_url = validate_agh_url(url)
        clean_user = validate_agh_credential(username, "用户名").strip()
        clean_timeout = validate_agh_timeout(timeout_seconds)
        if password is not None and password != "":
            effective_pw = validate_agh_credential(password, "密码")
        elif use_saved_password:
            effective_pw = self.get_config().password
        else:
            effective_pw = ""
        cfg = AGHConfig(
            url=clean_url,
            username=clean_user,
            password=effective_pw,
            timeout_seconds=clean_timeout,
        )
        return await test_agh_connection(cfg)

    def is_configured(self) -> bool:
        return self.get_config().configured

    def _require_config(self) -> AGHConfig:
        cfg = self.get_config()
        if not cfg.configured:
            raise AGHNotConfiguredError(
                "AdGuard Home 尚未配置，请在「DNS 管理」页面填写连接信息，或在 SECRETS_DIR/agh.env 中设置 AGH_URL"
            )
        return cfg

    def _build_client(self, cfg: AGHConfig, timeout: float | None = None) -> httpx.AsyncClient:
        auth = httpx.BasicAuth(cfg.username, cfg.password) if (cfg.username or cfg.password) else None
        return httpx.AsyncClient(
            timeout=timeout if timeout is not None else cfg.timeout_seconds,
            trust_env=False,
            auth=auth,
            follow_redirects=False,
        )

    async def _request(
        self,
        method: str,
        path: str,
        *,
        cfg: AGHConfig,
        client: httpx.AsyncClient | None = None,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        allow_status: set[int] | None = None,
    ) -> httpx.Response:
        url = f"{cfg.url}/{path.lstrip('/')}"
        try:
            if client is not None:
                resp = await client.request(method, url, params=params, json=json_body)
            else:
                async with self._build_client(cfg) as owned:
                    resp = await owned.request(method, url, params=params, json=json_body)
        except httpx.TimeoutException as exc:
            raise AGHUpstreamError(
                f"AdGuard Home 请求超时（{cfg.timeout_seconds:g}s）：{redact_agh_secret(exc, cfg.password, cfg.username)}"
            ) from exc
        except httpx.RequestError as exc:
            raise AGHUpstreamError(
                f"无法连接到 AdGuard Home：{redact_agh_secret(exc, cfg.password, cfg.username)}"
            ) from exc

        if resp.status_code in (401, 403):
            raise AGHUpstreamError("AdGuard Home 认证失败，请检查 AGH_USERNAME 与 AGH_PASSWORD")

        if allow_status and resp.status_code in allow_status:
            return resp

        if resp.status_code >= 400:
            body_preview = redact_agh_secret(resp.text.strip()[:200], cfg.password, cfg.username)
            detail = f"HTTP {resp.status_code}" + (f": {body_preview}" if body_preview else "")
            raise AGHUpstreamError(f"AdGuard Home 接口返回异常（{detail}）")
        return resp

    # ---------------- Status Aggregation ----------------

    async def get_status(self, device_registry: Any = None, *, timeout: float | None = None) -> dict[str, Any]:
        cfg = self.get_config()
        if not cfg.configured:
            return empty_dns_status()

        try:
            async with self._build_client(cfg, timeout=timeout) as client:
                res_status, res_stats, res_dns, res_filt, res_qlog = await asyncio.gather(
                    self._request("GET", "/control/status", cfg=cfg, client=client),
                    self._request("GET", "/control/stats", cfg=cfg, client=client),
                    self._request("GET", "/control/dns_info", cfg=cfg, client=client),
                    self._request("GET", "/control/filtering/status", cfg=cfg, client=client),
                    self._request(
                        "GET",
                        "/control/querylog",
                        cfg=cfg,
                        client=client,
                        params={"limit": 200},
                    ),
                    return_exceptions=True,
                )
        except Exception as exc:
            return {
                "configured": True,
                "reachable": False,
                "version": None,
                "running": False,
                "protection_enabled": False,
                "filtering_enabled": False,
                "upstream_dns": [],
                "fallback_dns": [],
                "cache_enabled": False,
                "cache_optimistic": False,
                "aaaa_disabled": False,
                "num_dns_queries": 0,
                "num_blocked_filtering": 0,
                "avg_processing_time_ms": 0.0,
                "cache_hit_ratio": None,
                "cache_hit_sample_size": 0,
                "cache_hit_source": None,
                "top_queried_domains": [],
                "top_clients": [],
                "error": redact_agh_secret(exc, cfg.password, cfg.username),
            }

        if isinstance(res_status, Exception):
            return {
                "configured": True,
                "reachable": False,
                "version": None,
                "running": False,
                "protection_enabled": False,
                "filtering_enabled": False,
                "upstream_dns": [],
                "fallback_dns": [],
                "cache_enabled": False,
                "cache_optimistic": False,
                "aaaa_disabled": False,
                "num_dns_queries": 0,
                "num_blocked_filtering": 0,
                "avg_processing_time_ms": 0.0,
                "cache_hit_ratio": None,
                "cache_hit_sample_size": 0,
                "cache_hit_source": None,
                "top_queried_domains": [],
                "top_clients": [],
                "error": redact_agh_secret(res_status, cfg.password, cfg.username),
            }

        status_data = res_status.json() if isinstance(res_status, httpx.Response) else {}
        stats_data = (
            res_stats.json()
            if isinstance(res_stats, httpx.Response)
            else {}
        )
        dns_data = (
            res_dns.json()
            if isinstance(res_dns, httpx.Response)
            else {}
        )
        filt_data = (
            res_filt.json()
            if isinstance(res_filt, httpx.Response)
            else {}
        )
        qlog_data = (
            res_qlog.json()
            if isinstance(res_qlog, httpx.Response)
            else {}
        )

        # avg_processing_time in AGH /control/stats is in seconds (float)
        raw_avg_sec = stats_data.get("avg_processing_time")
        try:
            avg_ms = round(float(raw_avg_sec) * 1000.0, 2) if raw_avg_sec is not None else 0.0
        except (TypeError, ValueError):
            avg_ms = 0.0

        # Compute cache_hit_ratio accurately from recent querylog sample (never fabricated)
        cache_hit_ratio: float | None = None
        cache_hit_sample_size = 0
        cache_hit_source: str | None = None
        qlog_rows = qlog_data.get("data") if isinstance(qlog_data, dict) else None
        if isinstance(qlog_rows, list) and len(qlog_rows) > 0:
            cache_hit_sample_size = len(qlog_rows)
            cached_count = sum(1 for row in qlog_rows if isinstance(row, dict) and bool(row.get("cached")))
            cache_hit_ratio = round((cached_count / cache_hit_sample_size) * 100.0, 1)
            cache_hit_source = "recent_querylog_sample"

        # Cache enabled flag: AGH /control/dns_info exposes `cache_enabled` (newer) and/or `cache_size` (>0)
        if "cache_enabled" in dns_data:
            cache_enabled = bool(dns_data.get("cache_enabled"))
        else:
            try:
                cache_enabled = int(dns_data.get("cache_size") or 0) > 0
            except (TypeError, ValueError):
                cache_enabled = False

        # Enrich top_clients with device names
        wg_map = device_registry.get_wireguard_devices() if device_registry is not None else {}
        raw_top_clients = _normalize_top_kv_list(stats_data.get("top_clients"), "client")
        top_clients: list[dict[str, Any]] = []
        for item in raw_top_clients:
            ip = item["client"]
            if device_registry is not None:
                resolved = device_registry.resolve_ip(ip, wg_map=wg_map)
                dev_name = resolved["display_name"]
                dev_source = resolved["source"]
            else:
                dev_name = ip
                dev_source = "ip"
            top_clients.append(
                {
                    "client": ip,
                    "count": item["count"],
                    "device_name": dev_name,
                    "device_source": dev_source,
                }
            )

        return {
            "configured": True,
            "reachable": True,
            "version": str(status_data.get("version") or ""),
            "running": bool(status_data.get("running", False)),
            "protection_enabled": bool(status_data.get("protection_enabled", False)),
            "filtering_enabled": bool(filt_data.get("enabled", False)),
            "upstream_dns": [str(u) for u in (dns_data.get("upstream_dns") or []) if str(u).strip()],
            "fallback_dns": [str(u) for u in (dns_data.get("fallback_dns") or []) if str(u).strip()],
            "cache_enabled": cache_enabled,
            "cache_optimistic": bool(dns_data.get("cache_optimistic", False)),
            "aaaa_disabled": bool(
                dns_data.get("disable_ipv6")
                if "disable_ipv6" in dns_data
                else dns_data.get("aaaa_disabled", False)
            ),
            "num_dns_queries": int(stats_data.get("num_dns_queries") or 0),
            "num_blocked_filtering": int(stats_data.get("num_blocked_filtering") or 0),
            "avg_processing_time_ms": avg_ms,
            "cache_hit_ratio": cache_hit_ratio,
            "cache_hit_sample_size": cache_hit_sample_size,
            "cache_hit_source": cache_hit_source,
            "top_queried_domains": _normalize_top_kv_list(stats_data.get("top_queried_domains"), "domain"),
            "top_clients": top_clients,
            "error": None,
        }

    # ---------------- Querylog ----------------

    async def get_querylog(
        self,
        device_registry: Any = None,
        *,
        search: str = "",
        response_status: str = "",
        limit: int = 100,
        older_than: str = "",
        client_filter: str = "",
        mode: str = "fast",
    ) -> dict[str, Any]:
        effective_mode = "deep" if str(mode or "").strip().lower() == "deep" else "fast"
        cfg = self.get_config()
        if not cfg.configured:
            return {
                "configured": False,
                "mode": effective_mode,
                "scanned_count": 0,
                "items": [],
                "oldest": "",
            }

        effective_limit = max(1, min(int(limit or 100), 500))
        search_clean = (search or "").strip()
        client_clean = (client_filter or "").strip()
        status_clean = (response_status or "").strip().lower()
        older_than_clean = (older_than or "").strip()

        if effective_mode == "fast":
            has_local_filter = bool(
                search_clean or client_clean or (status_clean and status_clean != "all")
            )
            fetch_limit = (
                min(max(effective_limit * 5, 500), 1000)
                if has_local_filter
                else effective_limit
            )
            params: dict[str, Any] = {"limit": fetch_limit}
            if older_than_clean:
                params["older_than"] = older_than_clean
            resp = await self._request("GET", "/control/querylog", cfg=cfg, params=params)
        else:
            params = {"limit": effective_limit}
            if search_clean:
                params["search"] = search_clean
            elif client_clean:
                params["search"] = client_clean
            if status_clean and status_clean not in {"all", "cached"}:
                params["response_status"] = status_clean
            if older_than_clean:
                params["older_than"] = older_than_clean
            deep_timeout = max(cfg.timeout_seconds, 25.0)
            try:
                async with self._build_client(cfg, timeout=deep_timeout) as client:
                    resp = await self._request(
                        "GET",
                        "/control/querylog",
                        cfg=cfg,
                        client=client,
                        params=params,
                    )
            except AGHUpstreamError as exc:
                if isinstance(exc.__cause__, httpx.TimeoutException):
                    raise AGHUpstreamError(
                        f"AdGuard Home 历史日志文件较大，服务端全量扫描超时（{deep_timeout:g}s）；"
                        "建议切换为「快速筛选（最近日志）」，或在 AdGuard Home 中适当调短查询日志保留时长"
                    ) from exc.__cause__
                raise

        payload = resp.json() if resp.content else {}
        raw_items = payload.get("data") if isinstance(payload, dict) else []
        if not isinstance(raw_items, list):
            raw_items = []
        scanned_count = len(raw_items)
        oldest = str(payload.get("oldest") or "") if isinstance(payload, dict) else ""

        wg_map = device_registry.get_wireguard_devices() if device_registry is not None else {}
        items: list[dict[str, Any]] = []
        client_filter_lower = client_clean.lower()
        search_lower = search_clean.lower()

        for row in raw_items:
            if not isinstance(row, dict):
                continue
            client_ip = str(row.get("client") or "").strip()
            if device_registry is not None and client_ip:
                resolved = device_registry.resolve_ip(client_ip, wg_map=wg_map)
                device_name = resolved["display_name"]
                device_source = resolved["source"]
            else:
                device_name = client_ip
                device_source = "ip"

            if client_filter_lower:
                if (
                    client_filter_lower not in client_ip.lower()
                    and client_filter_lower not in device_name.lower()
                ):
                    continue

            q = row.get("question") if isinstance(row.get("question"), dict) else {}
            domain = str(q.get("name") or "").strip().rstrip(".")
            query_type = str(q.get("type") or "").strip()
            answers = _extract_answers(row.get("answer"))
            reason_str = str(row.get("reason") or "")
            reason_lower = reason_str.lower()
            cached_flag = bool(row.get("cached", False))
            blocked_flag = is_blocked_reason(reason_str)
            upstream_str = str(row.get("upstream") or "")
            rule_str = str(row.get("rule") or "")

            if effective_mode == "fast" or status_clean in {"processed", "cached"}:
                if status_clean and status_clean != "all":
                    if status_clean in {"blocked", "filtered"}:
                        if not blocked_flag:
                            continue
                    elif status_clean == "rewritten":
                        if not reason_lower.startswith("rewrite"):
                            continue
                    elif status_clean == "whitelisted":
                        if not (reason_lower.startswith("notfiltered") and "whitelist" in reason_lower):
                            continue
                    elif status_clean == "processed":
                        is_whitelist_or_error = reason_lower.startswith("notfiltered") and (
                            "whitelist" in reason_lower or "error" in reason_lower
                        )
                        if (
                            blocked_flag
                            or reason_lower.startswith("rewrite")
                            or is_whitelist_or_error
                            or cached_flag
                        ):
                            continue
                    elif status_clean == "cached":
                        if not cached_flag:
                            continue

            if effective_mode == "fast" and search_lower:
                haystack_hit = (
                    search_lower in domain.lower()
                    or search_lower in client_ip.lower()
                    or search_lower in device_name.lower()
                    or search_lower in upstream_str.lower()
                    or search_lower in rule_str.lower()
                    or any(search_lower in ans.lower() for ans in answers)
                )
                if not haystack_hit:
                    continue

            items.append(
                {
                    "time": str(row.get("time") or ""),
                    "client": client_ip,
                    "device_name": device_name,
                    "device_source": device_source,
                    "domain": domain,
                    "query_type": query_type,
                    "answers": answers,
                    "elapsed_ms": _parse_elapsed_ms(row.get("elapsedMs")),
                    "upstream": upstream_str,
                    "cached": cached_flag,
                    "status": str(row.get("status") or ""),
                    "reason": reason_str,
                    "blocked": blocked_flag,
                    "rule": rule_str,
                }
            )
            if len(items) >= effective_limit:
                break

        return {
            "configured": True,
            "mode": effective_mode,
            "scanned_count": scanned_count,
            "items": items,
            "oldest": oldest,
        }

    # ---------------- Rewrites CRUD ----------------

    async def list_rewrites(self) -> dict[str, Any]:
        cfg = self.get_config()
        if not cfg.configured:
            return {"configured": False, "items": []}

        resp = await self._request("GET", "/control/rewrite/list", cfg=cfg)
        raw = resp.json() if resp.content else []
        items: list[dict[str, Any]] = []
        if isinstance(raw, list):
            for entry in raw:
                if not isinstance(entry, dict):
                    continue
                domain = str(entry.get("domain") or "").strip()
                answer = str(entry.get("answer") or "").strip()
                if not domain:
                    continue
                items.append(
                    {
                        "domain": domain,
                        "answer": answer,
                        "enabled": bool(entry.get("enabled", True)),
                    }
                )
        return {"configured": True, "items": items}

    async def add_rewrite(self, domain: str, answer: str, enabled: bool = True) -> dict[str, Any]:
        cfg = self._require_config()
        d = str(domain or "").strip()
        a = str(answer or "").strip()
        if not d or not a:
            raise ValueError("域名与目标地址均不能为空")
        body = {"domain": d, "answer": a, "enabled": bool(enabled)}
        await self._request("POST", "/control/rewrite/add", cfg=cfg, json_body=body)
        return {"ok": True, "item": body}

    async def update_rewrite(
        self,
        target: dict[str, Any],
        update: dict[str, Any],
    ) -> dict[str, Any]:
        cfg = self._require_config()
        t_domain = str(target.get("domain") or "").strip()
        t_answer = str(target.get("answer") or "").strip()
        u_domain = str(update.get("domain") or "").strip()
        u_answer = str(update.get("answer") or "").strip()
        if not t_domain or not t_answer or not u_domain or not u_answer:
            raise ValueError("原记录与新记录的域名及目标地址均不能为空")

        target_payload: dict[str, Any] = {
            "domain": t_domain,
            "answer": t_answer,
        }
        if "enabled" in target and target["enabled"] is not None:
            target_payload["enabled"] = bool(target["enabled"])

        update_payload: dict[str, Any] = {
            "domain": u_domain,
            "answer": u_answer,
            "enabled": bool(update.get("enabled", True)),
        }

        async with self._build_client(cfg) as client:
            resp = await self._request(
                "PUT",
                "/control/rewrite/update",
                cfg=cfg,
                client=client,
                json_body={"target": target_payload, "update": update_payload},
                allow_status={404, 405},
            )
            if resp.status_code in (404, 405):
                # Fallback for older AGH versions without PUT /control/rewrite/update
                await self._request(
                    "POST",
                    "/control/rewrite/delete",
                    cfg=cfg,
                    client=client,
                    json_body={"domain": t_domain, "answer": t_answer},
                )
                await self._request(
                    "POST",
                    "/control/rewrite/add",
                    cfg=cfg,
                    client=client,
                    json_body=update_payload,
                )
                return {"ok": True, "fallback_used": True, "item": update_payload}

        return {"ok": True, "fallback_used": False, "item": update_payload}

    async def delete_rewrite(self, domain: str, answer: str) -> dict[str, Any]:
        cfg = self._require_config()
        d = str(domain or "").strip()
        a = str(answer or "").strip()
        if not d or not a:
            raise ValueError("域名与目标地址均不能为空")
        await self._request(
            "POST",
            "/control/rewrite/delete",
            cfg=cfg,
            json_body={"domain": d, "answer": a},
        )
        return {"ok": True}

    # ---------------- Actions ----------------

    async def clear_cache(self) -> dict[str, Any]:
        cfg = self._require_config()
        await self._request("POST", "/control/cache_clear", cfg=cfg)
        return {"ok": True, "message": "已清空 AdGuard Home DNS 缓存"}

    async def set_protection(self, enabled: bool) -> dict[str, Any]:
        cfg = self._require_config()
        flag = bool(enabled)
        await self._request(
            "POST",
            "/control/protection",
            cfg=cfg,
            json_body={"enabled": flag},
        )
        return {
            "ok": True,
            "enabled": flag,
            "message": "已开启 AdGuard Home 过滤保护" if flag else "已关闭 AdGuard Home 过滤保护",
        }
