"""Hot-reloadable runtime settings store backed by SECRETS_DIR/runtime_settings.json (0600).

Precedence & Explicit-Clear Semantics:
- If a key is present in `runtime_settings.json` (even if set to `""` or `[]`), the saved panel
  value takes precedence over environment variables (allowing users to clear env-provided values).
- If a key is absent (or `null` for tri-state booleans like `diag_pbr_probe_enabled`), fall back
  to the corresponding environment variable in `Settings`, then to the built-in default.
- Secrets (`gateway_api_secret`) are stored strictly in 0600 files and NEVER returned by GET APIs.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
import uuid
from copy import copy
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlsplit

from .config import DEFAULT_DELAY_TEST_URL, DNSProvider, Settings, parse_dns_provider

VALID_DEPLOYMENT_MODES = ("pbr_router", "side_router", "client_only")
DEFAULT_DEPLOYMENT_MODE = "pbr_router"
VALID_GATEWAY_DRIVERS = ("native_agent", "legacy_ssh")
VALID_TARGET_SINGBOX_VERSIONS = ("auto", "1.12", "1.13", "1.14")
DEFAULT_TARGET_SINGBOX_VERSION = "auto"
DEFAULT_KERNEL_FEATURE_TOGGLES: dict[str, bool] = {
    "dns_optimistic": False,
    "ruleset_initial_path": False,
}
DEFAULT_GATEWAY_CTL_SOCKET = "/run/policygate/gateway-ctl.sock"
DEFAULT_GATEWAY_CTL_TOKEN_FILE = "/run/secrets/gateway-ctl/token"
DEFAULT_GATEWAY_RELOAD_CMD = "/etc/init.d/momo restart"
DEFAULT_GATEWAY_LOCAL_CHECK_URL = "http://127.0.0.1:9095/version"
DEFAULT_DIAG_DOMESTIC_DOMAIN = "www.baidu.com"
DEFAULT_DIAG_OVERSEAS_DOMAIN = "www.google.com"
MAX_DELAY_TEST_URL_LENGTH = 256
_DELAY_URL_FORBIDDEN_CHARS = frozenset({'"', "'", "`", ",", "\\"})

_SSH_TARGET_RE = re.compile(
    r"^(?:(?P<user>[A-Za-z0-9_][A-Za-z0-9._-]{0,63})@)?"
    r"(?P<host>(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9][A-Za-z0-9.-]{0,252}))"
    r"(?::(?P<port>[0-9]{1,5}))?$"
)
_DANGEROUS_SHELL_CHARS = frozenset({";", "|", "&", "$", "`", "<", ">", "(", ")", "{", "}", "'", '"', "\\"})
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_AGENT_NAME_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def reject_control_chars(value: str, field_label: str) -> str:
    if has_control_chars(value):
        raise ValueError(f"{field_label}包含非法控制字符或换行符")
    return value


def validate_deployment_mode(value: str) -> str:
    text = reject_control_chars(str(value or ""), "运行模式").strip().lower()
    if text not in VALID_DEPLOYMENT_MODES:
        raise ValueError(f"运行模式无效：{text!r}（仅支持 pbr_router / side_router / client_only）")
    return text


def validate_gateway_driver(value: str) -> str:
    text = reject_control_chars(str(value or ""), "网关驱动类型").strip().lower()
    if text == "":
        return ""
    if text not in VALID_GATEWAY_DRIVERS:
        raise ValueError(f"网关驱动类型无效：{text!r}（仅支持 native_agent / legacy_ssh 或留空自动推断）")
    return text


def validate_target_singbox_version(value: str) -> str:
    text = reject_control_chars(str(value or ""), "目标 sing-box 版本策略").strip().lower()
    if text == "":
        return DEFAULT_TARGET_SINGBOX_VERSION
    if text.startswith("v"):
        text = text[1:]
    if text not in VALID_TARGET_SINGBOX_VERSIONS:
        raise ValueError(
            f"目标 sing-box 版本策略无效：{text!r}（仅支持 auto / 1.12 / 1.13 / 1.14）"
        )
    return text


def validate_kernel_feature_toggles(value: Any) -> dict[str, bool]:
    if not isinstance(value, dict):
        raise ValueError("内核特性开关配置必须是键值对对象")
    allowed = set(DEFAULT_KERNEL_FEATURE_TOGGLES.keys())
    cleaned: dict[str, bool] = {}
    for k, v in value.items():
        key = reject_control_chars(str(k or ""), "内核特性标识").strip()
        if key not in allowed:
            raise ValueError(f"未知的内核优化开关项：{key!r}")
        if not isinstance(v, bool):
            raise ValueError(f"内核特性开关 {key} 必须为布尔值")
        cleaned[key] = v
    return cleaned


def validate_unix_socket_path(value: str, field_label: str = "原生网关 Unix Socket 路径") -> str:
    raw = reject_control_chars(str(value or ""), field_label)
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if any(ch.isspace() for ch in cleaned) or any(ch in _DANGEROUS_SHELL_CHARS for ch in cleaned):
        raise ValueError(f"{field_label}包含空白或非法字符")
    if not cleaned.startswith("/"):
        raise ValueError(f"{field_label}必须为绝对路径（例如 {DEFAULT_GATEWAY_CTL_SOCKET}）")
    return cleaned


def validate_url_field(
    value: str,
    field_label: str,
    *,
    allow_empty: bool = True,
    allow_socks: bool = False,
    strip_trailing_slash: bool = True,
) -> str:
    raw = reject_control_chars(str(value or ""), field_label)
    cleaned = raw.strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise ValueError(f"{field_label}不能为空")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"{field_label}不能包含空白字符")
    if "'" in cleaned or "`" in cleaned or not raw.isprintable():
        raise ValueError(f"{field_label}不能包含单引号、反引号或控制字符")
    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    allowed = {"http", "https"} | ({"socks5", "socks5h"} if allow_socks else set())
    if scheme not in allowed:
        hint = "http://、https://、socks5:// 或 socks5h://" if allow_socks else "http:// 或 https://"
        raise ValueError(f"{field_label}仅支持 {hint} 协议")
    if not parsed.hostname:
        raise ValueError(f"{field_label}缺少有效主机名或 IP")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field_label}端口号无效") from exc
    return cleaned.rstrip("/") if strip_trailing_slash else cleaned


class DelayTestUrlError(ValueError):
    """Invalid URL in a delay probe or generated policy group."""


def validate_delay_test_url(value: str) -> str:
    """Preserve the exact URL, including query and trailing slash, across all clients."""
    if value == "":
        return DEFAULT_DELAY_TEST_URL
    if not isinstance(value, str) or len(value) > MAX_DELAY_TEST_URL_LENGTH:
        raise DelayTestUrlError(f"节点测速 URL 必须是最多 {MAX_DELAY_TEST_URL_LENGTH} 个字符的字符串")
    if not value.isprintable() or any(ch.isspace() or ch in _DELAY_URL_FORBIDDEN_CHARS for ch in value):
        raise DelayTestUrlError("节点测速 URL 不能包含空白、引号、逗号、反斜杠或控制字符")
    if re.search(r"%(?![0-9a-fA-F]{2})|[<>{}|^]", value):
        raise DelayTestUrlError("节点测速 URL 包含无效字符或错误的百分号编码")
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise DelayTestUrlError("节点测速 URL 格式或端口号无效") from exc
    if parsed.scheme not in {"http", "https"}:
        raise DelayTestUrlError("节点测速 URL 仅支持 http:// 或 https:// 协议")
    if not host or "@" in parsed.netloc or parsed.netloc.endswith(":") or port == 0:
        raise DelayTestUrlError("节点测速 URL 需包含有效主机和端口，不能携带登录信息")
    try:
        if ":" in host:
            if not re.fullmatch(r"\[[0-9A-Fa-f:.]+\](?::[0-9]+)?", parsed.netloc):
                raise ValueError
            ipaddress.IPv6Address(host)
        elif "[" in parsed.netloc or "]" in parsed.netloc:
            raise ValueError
        elif re.fullmatch(r"[0-9.]+", host):
            ipaddress.IPv4Address(host)
        else:
            labels = host.removesuffix(".").encode("idna").decode("ascii").split(".")
            if labels[-1].isdigit() or not all(
                re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in labels
            ):
                raise ValueError
    except ValueError as exc:
        raise DelayTestUrlError("节点测速 URL 主机名或 IP 无效") from exc
    return value


def validate_router_ssh(value: str) -> str:
    raw = reject_control_chars(str(value or ""), "网关 SSH 地址")
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("网关 SSH 地址不能包含空白字符")
    if any(ch in _DANGEROUS_SHELL_CHARS for ch in cleaned):
        raise ValueError("网关 SSH 地址包含非法字符")
    m = _SSH_TARGET_RE.match(cleaned)
    if not m:
        raise ValueError("网关 SSH 地址格式无效（示例：root@192.168.1.2 或 root@192.168.1.2:2222）")
    port_str = m.group("port")
    if port_str is not None:
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError("网关 SSH 端口必须在 1 到 65535 之间")
    host = m.group("host")
    if host.startswith("[") and host.endswith("]"):
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError as exc:
            raise ValueError("网关 SSH IPv6 地址格式无效") from exc
    return cleaned


def parse_router_ssh(target: str) -> tuple[str, int | None]:
    """Parse validated `user@host[:port]` into `(user@host, port)` suitable for `ssh [-p port] user@host`."""
    cleaned = (target or "").strip()
    if not cleaned:
        return "", None
    m = _SSH_TARGET_RE.match(cleaned)
    if not m:
        return cleaned, None
    user = m.group("user")
    host = m.group("host")
    port_str = m.group("port")
    bare_host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    dest = f"{user}@{bare_host}" if user else bare_host
    return dest, (int(port_str) if port_str else None)


def extract_ssh_host_and_port(target: str) -> tuple[str, int]:
    """Extract `(host, port)` from a validated SSH target for `ssh-keyscan` and `known_hosts` matching."""
    cleaned = validate_router_ssh(target)
    if not cleaned:
        raise ValueError("网关 SSH 地址不能为空")
    m = _SSH_TARGET_RE.match(cleaned)
    assert m is not None
    host = m.group("host")
    bare_host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    port = int(m.group("port")) if m.group("port") else 22
    return bare_host, port


def validate_gateway_reload_cmd(value: str) -> str:
    raw = reject_control_chars(str(value or ""), "网关重载命令")
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("网关重载命令不能为空")
    if len(cleaned) > 256:
        raise ValueError("网关重载命令长度不能超过 256 字符")
    if any(ch in _DANGEROUS_SHELL_CHARS for ch in cleaned):
        raise ValueError("网关重载命令包含不安全的 Shell 元字符")
    tokens = cleaned.split()
    if not re.fullmatch(
        r"(?:/etc/init[.]d/(?:momo|sing-box|mihomo) (?:reload|restart)"
        r"|systemctl (?:reload|restart) (?:sing-box|mihomo)(?:[.]service)?"
        r"|/usr/local/bin/gateway-reload)", " ".join(tokens),
    ):
        raise ValueError("仅允许预设服务的 reload/restart 或 /usr/local/bin/gateway-reload")
    return " ".join(tokens)


def validate_conn_agents(items: Any) -> list[dict[str, str]]:
    if not isinstance(items, list):
        raise ValueError("容器探针列表必须是数组格式")
    normalized: list[dict[str, str]] = []
    seen_index: dict[str, int] = {}
    for idx, entry in enumerate(items):
        if not isinstance(entry, dict):
            raise ValueError(f"第 {idx + 1} 项容器探针格式无效")
        raw_name = entry.get("name") if entry.get("name") is not None else entry.get("ip", "")
        name = reject_control_chars(str(raw_name or ""), "探针主机标识").strip()
        if not name or not _AGENT_NAME_RE.match(name):
            raise ValueError(f"第 {idx + 1} 项探针主机标识无效（示例：192.168.1.50）")
        url = validate_url_field(str(entry.get("url") or ""), f"探针 {name} 地址", allow_empty=False)
        item = {"name": name, "url": url}
        if name in seen_index:
            normalized[seen_index[name]] = item
        else:
            seen_index[name] = len(normalized)
            normalized.append(item)
    return normalized


def validate_domain_field(value: str, field_label: str) -> str:
    raw = reject_control_chars(str(value or ""), field_label)
    cleaned = raw.strip().rstrip(".")
    if not cleaned:
        raise ValueError(f"{field_label}不能为空")
    if any(ch.isspace() for ch in cleaned) or not _DOMAIN_RE.match(cleaned):
        raise ValueError(f"{field_label}域名格式无效：{cleaned}")
    return cleaned


def validate_dns_server_field(value: str) -> str:
    raw = reject_control_chars(str(value or ""), "DNS 探针地址")
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("DNS 探针地址不能包含空白字符")
    host = cleaned
    if ":" in cleaned and not cleaned.startswith("["):
        h_part, p_part = cleaned.rsplit(":", 1)
        if not p_part.isdigit() or not (1 <= int(p_part) <= 65535):
            raise ValueError("DNS 探针端口必须在 1 到 65535 之间")
        host = h_part.strip()
    if not host:
        raise ValueError("DNS 探针主机地址无效")
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        if not _DOMAIN_RE.match(host):
            raise ValueError(f"DNS 探针地址格式无效：{cleaned}")
    return cleaned


def _atomic_write_json_secret(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_suffix(path.suffix + f".tmp-{uuid.uuid4().hex[:8]}")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _extract_overlay_clash_secret(store: Any, overlay: dict[str, Any] | None = None) -> str:
    try:
        if overlay is None:
            overlay = store.load_singbox_overlay() or {}
        if isinstance(overlay, dict):
            exp = overlay.get("experimental") or {}
            if isinstance(exp, dict):
                capi = exp.get("clash_api") or {}
                if isinstance(capi, dict):
                    return str(capi.get("secret") or "").strip()
    except Exception:
        pass
    return ""


class RuntimeSettingsStore:
    """Dynamic hot-reloadable runtime settings store with env fallback & explicit-clear semantics."""

    def __init__(self, base_settings: Settings, store: Any = None) -> None:
        self.lock = threading.RLock()
        self._generation = 0
        self._snapshot: dict[str, Any] | None = None
        self.base_settings = base_settings
        self.store = store
        self.secrets_dir = Path(base_settings.secrets_dir).resolve()
        self.path = self.secrets_dir / "runtime_settings.json"

    @property
    def generation(self) -> int:
        with self.lock:
            return self._generation

    def snapshot(self, overlay: dict[str, Any] | None = None) -> RuntimeSettingsStore:
        """Read-only driver view. Resolve mounted secrets once before any network I/O."""
        with self.lock:
            frozen = copy(self)
            frozen._snapshot = self.load_panel_data()
            if "gateway_api_secret" not in frozen._snapshot:
                frozen._snapshot["gateway_api_secret"] = _extract_overlay_clash_secret(self.store, overlay)
            frozen._snapshot["gateway_driver"] = frozen.effective_gateway_driver()
            frozen._snapshot["gateway_ctl_token"] = frozen.gateway_ctl_token()
            return frozen

    def load_panel_data(self) -> dict[str, Any]:
        if self._snapshot is not None:
            return self._snapshot.copy()
        if not self.path.is_file():
            return {}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except Exception:
            return {}

    def save_panel_data(self, data: dict[str, Any]) -> None:
        with self.lock:
            if self._snapshot is not None:
                raise RuntimeError("设置快照只读")
            _atomic_write_json_secret(self.path, data)
            self._generation += 1

    def _has_env_override(self, env_key: str) -> bool:
        return env_key in self.base_settings.env_overrides

    # ---------------- Dynamic Field Resolvers ----------------

    def setup_completed_raw(self) -> bool | None:
        panel = self.load_panel_data()
        if "setup_completed" in panel and isinstance(panel["setup_completed"], bool):
            return panel["setup_completed"]
        return None

    def deployment_mode(self) -> str:
        panel = self.load_panel_data()
        if "deployment_mode" in panel:
            val = str(panel["deployment_mode"] or "").strip().lower()
            if val in VALID_DEPLOYMENT_MODES:
                return val
        return DEFAULT_DEPLOYMENT_MODE

    def gateway_ctl_socket(self) -> str:
        panel = self.load_panel_data()
        if "gateway_ctl_socket" in panel:
            return str(panel["gateway_ctl_socket"] or "").strip()
        env_val = (self.base_settings.gateway_ctl_socket or "").strip()
        if env_val:
            return env_val
        return "" if self.gateway_ctl_url() else DEFAULT_GATEWAY_CTL_SOCKET

    def _has_explicit_ctl_socket(self, panel: dict[str, Any]) -> bool:
        if "gateway_ctl_socket" in panel:
            return bool(str(panel["gateway_ctl_socket"] or "").strip())
        return bool((self.base_settings.gateway_ctl_socket or "").strip())

    def gateway_ctl_url(self) -> str:
        panel = self.load_panel_data()
        if "gateway_ctl_url" in panel:
            return str(panel["gateway_ctl_url"] or "").strip().rstrip("/")
        return (self.base_settings.gateway_ctl_url or "").strip().rstrip("/")

    def gateway_ctl_token(self) -> str:
        """Return explicitly configured gateway-ctl token (panel > env, respecting explicit clear '')."""
        panel = self.load_panel_data()
        if "gateway_ctl_token" in panel:
            return str(panel["gateway_ctl_token"] or "")
        return (self.base_settings.gateway_ctl_token or "").strip()

    def gateway_ctl_token_from_file(self) -> str:
        """Read mounted same-host token file fallback (`/run/secrets/gateway-ctl/token` or `SECRETS_DIR/gateway-ctl.token`)."""
        candidates: list[Path] = []
        tok_file = (self.base_settings.gateway_ctl_token_file or DEFAULT_GATEWAY_CTL_TOKEN_FILE).strip()
        if tok_file:
            candidates.append(Path(tok_file))
        candidates.append(self.secrets_dir / "gateway-ctl.token")
        for path in candidates:
            try:
                if path.is_file():
                    tok = path.read_text(encoding="utf-8").strip()
                    if tok:
                        return tok
            except OSError:
                continue
        return ""

    def effective_gateway_ctl_token(self) -> str:
        tok = self.gateway_ctl_token()
        if tok:
            return tok
        return self.gateway_ctl_token_from_file()

    def dns_provider(self) -> DNSProvider:
        return parse_dns_provider(self.load_panel_data().get("dns_provider", self.base_settings.dns_provider))

    def gateway_driver_setting(self) -> str:
        """Raw configured driver setting (`native_agent`, `legacy_ssh`, or `''` for auto-infer)."""
        panel = self.load_panel_data()
        if "gateway_driver" in panel:
            val = str(panel["gateway_driver"] or "").strip().lower()
            if val in VALID_GATEWAY_DRIVERS or val == "":
                return val
        return (self.base_settings.gateway_driver or "").strip().lower()

    def _default_ctl_socket_exists(self) -> bool:
        try:
            return Path(DEFAULT_GATEWAY_CTL_SOCKET).exists()
        except OSError:
            return False

    def effective_gateway_driver(self) -> str:
        """Resolve effective gateway driver (`native_agent` or `legacy_ssh`) with auto-inference."""
        raw = self.gateway_driver_setting()
        if raw in VALID_GATEWAY_DRIVERS:
            return raw
        if raw != "":
            # Preserve invalid explicit env value so create_gateway_driver can fail fast
            return raw
        panel = self.load_panel_data()
        if self.gateway_ctl_url() or self._has_explicit_ctl_socket(panel) or self._default_ctl_socket_exists():
            return "native_agent"
        return "legacy_ssh"

    def gateway_driver(self) -> str:
        return self.effective_gateway_driver()

    def sub_base_url(self) -> str:
        panel = self.load_panel_data()
        if "sub_base_url" in panel:
            return str(panel["sub_base_url"] or "").strip().rstrip("/")
        return (self.base_settings.sub_base_url or "").strip().rstrip("/")

    def gateway_api_url(self) -> str:
        panel = self.load_panel_data()
        if "gateway_api_url" in panel:
            return str(panel["gateway_api_url"] or "").strip().rstrip("/")
        return self.base_settings.effective_gateway_api_url()

    def gateway_api_secret(self) -> str:
        panel = self.load_panel_data()
        if "gateway_api_secret" in panel:
            return str(panel["gateway_api_secret"] or "")
        return _extract_overlay_clash_secret(self.store)

    def router_ssh(self) -> str:
        panel = self.load_panel_data()
        if "router_ssh" in panel:
            return str(panel["router_ssh"] or "").strip()
        return (self.base_settings.router_ssh or "").strip()

    def gateway_reload_cmd(self) -> str:
        panel = self.load_panel_data()
        if "gateway_reload_cmd" in panel:
            val = str(panel["gateway_reload_cmd"] or "").strip()
            if val:
                return val
        env_val = (self.base_settings.gateway_reload_cmd or "").strip()
        return env_val or DEFAULT_GATEWAY_RELOAD_CMD

    def gateway_local_check_url(self) -> str:
        panel = self.load_panel_data()
        if "gateway_local_check_url" in panel:
            val = str(panel["gateway_local_check_url"] or "").strip()
            if val:
                return val
        env_val = (self.base_settings.gateway_local_check_url or "").strip()
        return env_val or DEFAULT_GATEWAY_LOCAL_CHECK_URL

    def sub_fetch_proxy(self) -> str:
        panel = self.load_panel_data()
        if "sub_fetch_proxy" in panel:
            return str(panel["sub_fetch_proxy"] or "").strip()
        return (self.base_settings.sub_fetch_proxy or "").strip()

    def conn_agents(self) -> list[dict[str, str]]:
        panel = self.load_panel_data()
        if "conn_agents" in panel and isinstance(panel["conn_agents"], list):
            out: list[dict[str, str]] = []
            for item in panel["conn_agents"]:
                if isinstance(item, dict):
                    name = str(item.get("name") or item.get("ip") or "").strip()
                    url = str(item.get("url") or "").strip().rstrip("/")
                    if name and url:
                        out.append({"name": name, "url": url})
            return out
        return [{"name": ip, "url": url} for ip, url in self.base_settings.conn_agents if ip and url]

    def conn_agents_dict(self) -> dict[str, str]:
        return {item["name"]: item["url"] for item in self.conn_agents()}

    def diag_domestic_domain(self) -> str:
        panel = self.load_panel_data()
        if "diag_domestic_domain" in panel:
            val = str(panel["diag_domestic_domain"] or "").strip()
            if val:
                return val
        return (self.base_settings.diag_domestic_domain or DEFAULT_DIAG_DOMESTIC_DOMAIN).strip()

    def diag_overseas_domain(self) -> str:
        panel = self.load_panel_data()
        if "diag_overseas_domain" in panel:
            val = str(panel["diag_overseas_domain"] or "").strip()
            if val:
                return val
        return (self.base_settings.diag_overseas_domain or DEFAULT_DIAG_OVERSEAS_DOMAIN).strip()

    def diag_dns_server(self) -> str:
        panel = self.load_panel_data()
        if "diag_dns_server" in panel:
            return str(panel["diag_dns_server"] or "").strip()
        return (self.base_settings.diag_dns_server or "").strip()

    def _resolve_delay_test_url(self, panel: dict[str, Any]) -> tuple[str, str]:
        if "delay_test_url" in panel:
            try:
                return validate_delay_test_url(panel["delay_test_url"]), "panel"
            except DelayTestUrlError:
                pass  # Ignore an invalid manual edit and try the environment.
        base = self.base_settings.delay_test_url
        if self._has_env_override("DELAY_TEST_URL") or base != DEFAULT_DELAY_TEST_URL:
            try:
                return validate_delay_test_url(base), "env"
            except DelayTestUrlError:
                pass
        return DEFAULT_DELAY_TEST_URL, "default"

    def delay_test_url(self) -> str:
        return self._resolve_delay_test_url(self.load_panel_data())[0]

    def diag_pbr_probe_setting(self) -> bool | None:
        """Tri-state value: True (force on), False (force off), None (auto based on deployment_mode & env)."""
        panel = self.load_panel_data()
        if "diag_pbr_probe_enabled" in panel:
            val = panel["diag_pbr_probe_enabled"]
            if isinstance(val, bool):
                return val
        return None

    def effective_diag_pbr_probe_enabled(self) -> bool:
        tri = self.diag_pbr_probe_setting()
        if tri is not None:
            return tri
        return self.deployment_mode() == "pbr_router" and bool(self.base_settings.diag_pbr_probe_enabled)

    def target_singbox_version(self) -> str:
        panel = self.load_panel_data()
        if "target_singbox_version" in panel:
            val = str(panel["target_singbox_version"] or "").strip().lower()
            if val.startswith("v"):
                val = val[1:]
            if val in VALID_TARGET_SINGBOX_VERSIONS:
                return val
        return DEFAULT_TARGET_SINGBOX_VERSION

    def kernel_feature_toggles(self) -> dict[str, bool]:
        toggles = dict(DEFAULT_KERNEL_FEATURE_TOGGLES)
        panel = self.load_panel_data()
        raw = panel.get("kernel_feature_toggles")
        if isinstance(raw, dict):
            for k in toggles:
                if isinstance(raw.get(k), bool):
                    toggles[k] = raw[k]
        return toggles

    # ---------------- Setup Detection & Sanitized Views ----------------

    def get_setup_status(
        self,
        *,
        store: Any | None = None,
        subscriptions_svc: Any | None = None,
        agh_client: Any | None = None,
    ) -> dict[str, Any]:
        st = store if store is not None else self.store
        has_live_policy = (self.base_settings.data_dir / "live" / "policy.yaml").is_file()

        enabled_nodes = 0
        if st is not None:
            try:
                enabled_nodes = sum(1 for n in st.load_nodes() if n.get("enabled", True))
            except Exception:
                enabled_nodes = 0

        subs_count = 0
        if subscriptions_svc is not None:
            try:
                subs_count = len(subscriptions_svc.load_raw_subscriptions())
            except Exception:
                subs_count = 0
        elif st is not None and getattr(st, "subscriptions_path", None) and st.subscriptions_path.is_file():
            try:
                sub_doc = json.loads(st.subscriptions_path.read_text(encoding="utf-8"))
                subs = sub_doc.get("subscriptions", []) if isinstance(sub_doc, dict) else []
                subs_count = len([x for x in subs if isinstance(x, dict) and x.get("id")])
            except Exception:
                subs_count = 0

        has_nodes_or_subs = (enabled_nodes > 0) or (subs_count > 0)
        has_gateway_env = bool(self.base_settings.effective_gateway_api_url())

        raw_completed = self.setup_completed_raw()
        auto_detected_existing = (raw_completed is not False) and (
            has_live_policy or has_gateway_env or has_nodes_or_subs
        )
        setup_completed = bool(raw_completed is True)
        needs_setup = (not setup_completed) and (not auto_detected_existing)

        return {
            "setup_completed": setup_completed,
            "auto_detected_existing": auto_detected_existing,
            "needs_setup": needs_setup,
            "deployment_mode": self.deployment_mode(),
            "gateway_driver": self.effective_gateway_driver(),
            "has_live_policy": has_live_policy,
            "has_nodes_or_subs": has_nodes_or_subs,
            "gateway_configured": bool(self.gateway_api_url()) or self.effective_gateway_driver() == "native_agent",
            "agh_configured": bool(agh_client and agh_client.is_configured()),
            "ssh_configured": bool(self.router_ssh()),
        }

    def get_sanitized_settings(self) -> dict[str, Any]:
        panel = self.load_panel_data()

        delay_test_url, delay_source = self._resolve_delay_test_url(panel)

        def _src(key: str, has_env_val: bool) -> str:
            if key in panel:
                return "panel"
            return "env" if has_env_val else "default"

        secret_val = self.gateway_api_secret()
        if "gateway_api_secret" in panel:
            secret_source = "panel"
        elif _extract_overlay_clash_secret(self.store):
            secret_source = "overlay"
        else:
            secret_source = "default"

        ctl_token_val = self.gateway_ctl_token()
        ctl_token_file_val = self.gateway_ctl_token_from_file()
        if "gateway_ctl_token" in panel:
            ctl_token_source = "panel"
        elif self.base_settings.gateway_ctl_token:
            ctl_token_source = "env"
        else:
            ctl_token_source = "default"

        driver_raw = self.gateway_driver_setting()
        if "gateway_driver" in panel and str(panel.get("gateway_driver") or "").strip():
            driver_source = "panel"
        elif "gateway_driver" not in panel and (
            self._has_env_override("GATEWAY_DRIVER") or bool((self.base_settings.gateway_driver or "").strip())
        ):
            driver_source = "env"
        else:
            driver_source = "default"

        tri_pbr = self.diag_pbr_probe_setting()
        if tri_pbr is not None:
            pbr_source = "panel"
        elif self._has_env_override("DIAG_PBR_PROBE_ENABLED") or (self.base_settings.diag_pbr_probe_enabled is False):
            pbr_source = "env"
        else:
            pbr_source = "default"

        sources = {
            "deployment_mode": "panel" if "deployment_mode" in panel else "default",
            "gateway_driver": driver_source,
            "dns_provider": _src("dns_provider", self._has_env_override("DNS_PROVIDER") or self.base_settings.dns_provider != "auto"),
            "gateway_ctl_socket": _src("gateway_ctl_socket", bool(self.base_settings.gateway_ctl_socket)),
            "gateway_ctl_url": _src("gateway_ctl_url", bool(self.base_settings.gateway_ctl_url)),
            "gateway_ctl_token": ctl_token_source,
            "sub_base_url": _src("sub_base_url", bool(self.base_settings.sub_base_url)),
            "gateway_api_url": _src("gateway_api_url", bool(self.base_settings.effective_gateway_api_url())),
            "gateway_api_secret": secret_source,
            "router_ssh": _src("router_ssh", bool(self.base_settings.router_ssh)),
            "gateway_reload_cmd": _src(
                "gateway_reload_cmd",
                self._has_env_override("GATEWAY_RELOAD_CMD")
                or (
                    bool(self.base_settings.gateway_reload_cmd)
                    and self.base_settings.gateway_reload_cmd != DEFAULT_GATEWAY_RELOAD_CMD
                ),
            ),
            "gateway_local_check_url": _src(
                "gateway_local_check_url",
                self._has_env_override("GATEWAY_LOCAL_CHECK_URL")
                or (
                    bool(self.base_settings.gateway_local_check_url)
                    and self.base_settings.gateway_local_check_url != DEFAULT_GATEWAY_LOCAL_CHECK_URL
                ),
            ),
            "sub_fetch_proxy": _src("sub_fetch_proxy", bool(self.base_settings.sub_fetch_proxy)),
            "conn_agents": _src("conn_agents", bool(self.base_settings.conn_agents)),
            "diag_domestic_domain": _src(
                "diag_domestic_domain",
                self._has_env_override("DIAG_DOMESTIC_DOMAIN")
                or (self.base_settings.diag_domestic_domain != DEFAULT_DIAG_DOMESTIC_DOMAIN),
            ),
            "diag_overseas_domain": _src(
                "diag_overseas_domain",
                self._has_env_override("DIAG_OVERSEAS_DOMAIN")
                or (self.base_settings.diag_overseas_domain != DEFAULT_DIAG_OVERSEAS_DOMAIN),
            ),
            "diag_dns_server": _src("diag_dns_server", bool(self.base_settings.diag_dns_server)),
            "diag_pbr_probe_enabled": pbr_source,
            "delay_test_url": delay_source,
            "target_singbox_version": "panel" if "target_singbox_version" in panel else "default",
            "kernel_feature_toggles": "panel" if "kernel_feature_toggles" in panel else "default",
        }

        gw_api_url = self.gateway_api_url()
        return {
            "setup_completed": bool(self.setup_completed_raw() is True),
            "deployment_mode": self.deployment_mode(),
            "gateway_driver": self.effective_gateway_driver(),
            "gateway_driver_setting": driver_raw,
            "dns_provider": self.dns_provider(),
            "gateway_ctl_socket": self.gateway_ctl_socket(),
            "gateway_ctl_url": self.gateway_ctl_url(),
            "gateway_ctl_token_set": bool(ctl_token_val),
            "gateway_ctl_token_file_available": bool(ctl_token_file_val),
            "sub_base_url": self.sub_base_url(),
            "gateway_api_url": gw_api_url,
            "momo_api_url": gw_api_url,
            "gateway_api_secret_set": bool(secret_val),
            "router_ssh": self.router_ssh(),
            "gateway_reload_cmd": self.gateway_reload_cmd(),
            "gateway_local_check_url": self.gateway_local_check_url(),
            "sub_fetch_proxy": self.sub_fetch_proxy(),
            "conn_agents": self.conn_agents(),
            "diag_domestic_domain": self.diag_domestic_domain(),
            "diag_overseas_domain": self.diag_overseas_domain(),
            "diag_dns_server": self.diag_dns_server(),
            "diag_pbr_probe_enabled": tri_pbr,
            "effective_diag_pbr_probe_enabled": self.effective_diag_pbr_probe_enabled(),
            "delay_test_url": delay_test_url,
            "target_singbox_version": self.target_singbox_version(),
            "kernel_feature_toggles": self.kernel_feature_toggles(),
            "sources": sources,
        }

    def update(self, patch: dict[str, Any]) -> dict[str, Any]:
        """Validate and atomically merge a partial settings update into runtime_settings.json."""
        with self.lock:
            return self._update_locked(patch)

    def _update_locked(self, patch: dict[str, Any]) -> dict[str, Any]:
        panel = self.load_panel_data()

        if "setup_completed" in patch and patch["setup_completed"] is not None:
            panel["setup_completed"] = bool(patch["setup_completed"])

        if "deployment_mode" in patch and patch["deployment_mode"] is not None:
            panel["deployment_mode"] = validate_deployment_mode(patch["deployment_mode"])

        if patch.get("dns_provider") is not None:
            panel["dns_provider"] = parse_dns_provider(patch["dns_provider"])

        if "gateway_driver" in patch and patch["gateway_driver"] is not None:
            panel["gateway_driver"] = validate_gateway_driver(patch["gateway_driver"])

        prior_socket, prior_url = self.gateway_ctl_socket(), self.gateway_ctl_url()
        if "gateway_ctl_socket" in patch and patch["gateway_ctl_socket"] is not None:
            panel["gateway_ctl_socket"] = validate_unix_socket_path(patch["gateway_ctl_socket"])

        if "gateway_ctl_url" in patch and patch["gateway_ctl_url"] is not None:
            panel["gateway_ctl_url"] = validate_url_field(
                patch["gateway_ctl_url"],
                "原生网关控制口地址 (GATEWAY_CTL_URL)",
            )

        next_url = panel.get("gateway_ctl_url", prior_url)
        next_socket = panel.get("gateway_ctl_socket", self.base_settings.gateway_ctl_socket or
                                ("" if next_url else DEFAULT_GATEWAY_CTL_SOCKET))
        if (next_socket or next_url) != (prior_socket or prior_url):
            panel["gateway_ctl_token"] = ""
        if patch.get("clear_gateway_ctl_token"):
            panel["gateway_ctl_token"] = ""
        elif "gateway_ctl_token" in patch and patch["gateway_ctl_token"] is not None:
            ctl_tok = reject_control_chars(str(patch["gateway_ctl_token"]), "原生网关控制口密钥")
            if ctl_tok != "":
                panel["gateway_ctl_token"] = ctl_tok

        if "sub_base_url" in patch and patch["sub_base_url"] is not None:
            panel["sub_base_url"] = validate_url_field(patch["sub_base_url"], "面板对外访问地址 (SUB_BASE_URL)")

        raw_gw_api = (
            patch["gateway_api_url"]
            if ("gateway_api_url" in patch and patch["gateway_api_url"] is not None)
            else patch.get("momo_api_url")
        )
        if raw_gw_api is not None:
            panel["gateway_api_url"] = validate_url_field(raw_gw_api, "网关 Clash API 地址")
            if panel["gateway_api_url"] != self.gateway_api_url():
                panel["gateway_api_secret"] = ""

        if patch.get("clear_gateway_api_secret"):
            panel["gateway_api_secret"] = ""
        elif "gateway_api_secret" in patch and patch["gateway_api_secret"] is not None:
            sec = reject_control_chars(str(patch["gateway_api_secret"]), "网关 Clash API 密钥")
            # Non-empty sets secret; explicit empty string preserves unless clear_gateway_api_secret=True
            if sec != "":
                panel["gateway_api_secret"] = sec

        if "router_ssh" in patch and patch["router_ssh"] is not None:
            panel["router_ssh"] = validate_router_ssh(patch["router_ssh"])

        if "gateway_reload_cmd" in patch and patch["gateway_reload_cmd"] is not None:
            panel["gateway_reload_cmd"] = validate_gateway_reload_cmd(patch["gateway_reload_cmd"])

        if "gateway_local_check_url" in patch and patch["gateway_local_check_url"] is not None:
            panel["gateway_local_check_url"] = validate_url_field(
                patch["gateway_local_check_url"],
                "网关本地健康检查地址",
                allow_empty=False,
                strip_trailing_slash=False,
            )

        if "sub_fetch_proxy" in patch and patch["sub_fetch_proxy"] is not None:
            panel["sub_fetch_proxy"] = validate_url_field(
                patch["sub_fetch_proxy"],
                "外部订阅拉取代理",
                allow_empty=True,
                allow_socks=True,
                strip_trailing_slash=False,
            )

        if "conn_agents" in patch and patch["conn_agents"] is not None:
            panel["conn_agents"] = validate_conn_agents(patch["conn_agents"])

        if "diag_domestic_domain" in patch and patch["diag_domestic_domain"] is not None:
            panel["diag_domestic_domain"] = validate_domain_field(patch["diag_domestic_domain"], "国内对照域名")

        if "diag_overseas_domain" in patch and patch["diag_overseas_domain"] is not None:
            panel["diag_overseas_domain"] = validate_domain_field(patch["diag_overseas_domain"], "海外对照域名")

        if "diag_dns_server" in patch and patch["diag_dns_server"] is not None:
            panel["diag_dns_server"] = validate_dns_server_field(patch["diag_dns_server"])

        if "diag_pbr_probe_enabled" in patch:
            val = patch["diag_pbr_probe_enabled"]
            if val is None:
                panel["diag_pbr_probe_enabled"] = None
            else:
                panel["diag_pbr_probe_enabled"] = bool(val)

        if "delay_test_url" in patch and patch["delay_test_url"] is not None:
            # Clearing explicitly restores Cloudflare even when the environment sets a URL.
            if patch["delay_test_url"] == "" and self.base_settings.delay_test_url == DEFAULT_DELAY_TEST_URL:
                panel.pop("delay_test_url", None)
            else:
                panel["delay_test_url"] = validate_delay_test_url(patch["delay_test_url"])

        if "target_singbox_version" in patch and patch["target_singbox_version"] is not None:
            panel["target_singbox_version"] = validate_target_singbox_version(patch["target_singbox_version"])

        if "kernel_feature_toggles" in patch and patch["kernel_feature_toggles"] is not None:
            merged_toggles = dict(DEFAULT_KERNEL_FEATURE_TOGGLES)
            existing_toggles = panel.get("kernel_feature_toggles")
            if isinstance(existing_toggles, dict):
                for k in merged_toggles:
                    if isinstance(existing_toggles.get(k), bool):
                        merged_toggles[k] = existing_toggles[k]
            validated_toggles = validate_kernel_feature_toggles(patch["kernel_feature_toggles"])
            merged_toggles.update(validated_toggles)
            panel["kernel_feature_toggles"] = merged_toggles

        self.save_panel_data(panel)
        return self.get_sanitized_settings()

    def set_gateway_api_secret_direct(self, secret: str) -> None:
        """Directly persist gateway_api_secret (including explicit empty string '') when syncing from overlay."""
        sec = reject_control_chars(str(secret or ""), "网关 Clash API 密钥")
        with self.lock:
            panel = self.load_panel_data()
            panel["gateway_api_secret"] = sec
            self.save_panel_data(panel)
