"""Proxy URI & Clash proxy parser/serializer producing canonical sing-box 1.12.x outbounds.

Supports:
- trojan://    (password, host, port, sni, alpn, allowInsecure/skip-cert-verify, fp/utls, ws/grpc, fragment tag)
- vless://     (uuid, host, port, flow, security=tls/reality, sni, fp/utls, pbk, sid, alpn, ws/grpc, fragment tag)
- ss://        (SIP002 & legacy base64 userinfo, SS2022 ciphers, ?plugin= obfs-local/simple-obfs/v2ray-plugin)
- vmess://     (V2RayN JSON base64 format, tls/sni/alpn/insecure/utls, ws/grpc)
- hysteria2:// & hy2:// (password/auth, host, port, sni, insecure, obfs/obfs-password, alpn, pinSHA256, mport/ports)
- tuic://      (uuid, password, host, port, sni, alpn, congestion_control, udp_relay_mode, insecure, disable_sni)
- anytls://    (password, host, port, sni, insecure, alpn, fp/utls)
- Clash/Mihomo YAML proxy dict -> canonical sing-box outbound conversion

Never leaks raw secrets in masked views returned to the frontend.
"""
from __future__ import annotations

import base64
import json
import math
import re
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse


SUPPORTED_SINGBOX_TYPES = frozenset({
    "trojan",
    "vless",
    "shadowsocks",
    "vmess",
    "hysteria2",
    "tuic",
    "anytls",
})

SUPPORTED_CLASH_TYPES = SUPPORTED_SINGBOX_TYPES
SURGE_ALLOWED_TYPES = frozenset({"trojan", "vmess", "shadowsocks", "hysteria2", "anytls"})
SURGE_SUPPORTED_SS_PLUGINS = frozenset({"", "obfs-local", "simple-obfs", "obfs"})
SURGE_SUPPORTED_SS2022_METHODS = frozenset({
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
})
DETOUR_BUILTIN_OMIT = frozenset({
    "direct",
    "🎯 全球直连",
    "reject",
    "reject-drop",
    "reject-tinygif",
    "reject-no-drop",
    "block",
})


def normalize_detour(raw: Any) -> str:
    """Normalize and sanitize a proxy detour / dialer-proxy target name.

    Returns an empty string when raw is non-string, blank, contains INI/control
    characters (comma, equals, CR/LF, ord < 32), or targets a built-in
    direct/reject policy (sing-box 1.12+ forbids detouring to an empty direct
    outbound).
    """
    if not isinstance(raw, str):
        return ""
    val = raw.strip()
    if not val:
        return ""
    for ch in val:
        if ch in {",", "\r", "\n", "="} or ord(ch) < 32:
            return ""
    if val.lower() in DETOUR_BUILTIN_OMIT:
        return ""
    return val


class UnsupportedProxyError(ValueError):
    """Raised when a proxy URI or Clash proxy entry uses an unsupported protocol."""


def _b64decode_padded(raw: str) -> str:
    s = re.sub(r"\s+", "", raw.strip()).replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    return base64.b64decode(s + ("=" * pad)).decode("utf-8")


def _parse_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return False
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


def _first(qs: dict[str, list[str]], *keys: str) -> str:
    for k in keys:
        vals = qs.get(k)
        if vals and vals[0] != "":
            return vals[0]
    return ""


def _parse_mbps(val: Any) -> int | None:
    if val is None or val == "":
        return None
    if isinstance(val, (int, float)):
        v = int(val)
        return v if v > 0 else None
    s = str(val).strip().lower()
    m = re.match(r"^(\d+(?:\.\d+)?)\s*(mbps|m|gbps|g|kbps|k)?$", s)
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2) or "mbps"
    if unit.startswith("g"):
        num *= 1000
    elif unit.startswith("k"):
        num = max(1.0, num / 1000.0)
    res = int(round(num))
    return res if res > 0 else None


def _normalize_server_ports(raw: Any) -> list[str]:
    """Normalize mport/ports like '20000-30000,40000' -> sing-box 1.12 server_ports ['20000:30000', '40000:40000']."""
    if raw is None or raw == "":
        return []
    tokens: list[str] = []
    if isinstance(raw, list):
        for item in raw:
            tokens.extend(re.split(r"[,\s/]+", str(item).strip()))
    else:
        tokens.extend(re.split(r"[,\s/]+", str(raw).strip()))

    out: list[str] = []
    for tok in tokens:
        t = tok.strip()
        if not t:
            continue
        m_range = re.match(r"^(\d+)[:-](\d+)$", t)
        if m_range:
            lo, hi = int(m_range.group(1)), int(m_range.group(2))
            if 1 <= lo <= 65535 and 1 <= hi <= 65535:
                out.append(f"{min(lo, hi)}:{max(lo, hi)}")
            continue
        if t.isdigit():
            p = int(t)
            if 1 <= p <= 65535:
                out.append(f"{p}:{p}")
    return out


def _normalize_duration_str(val: Any) -> str:
    if val is None or val == "":
        return ""
    if isinstance(val, (int, float)):
        n = int(val)
        return f"{n}s" if n > 0 else ""
    s = str(val).strip()
    if s.isdigit():
        return f"{s}s"
    return s


def _normalize_ss_plugin_name(name: str) -> str:
    low = name.strip().lower()
    if low in {"simple-obfs", "obfs"}:
        return "obfs-local"
    return low


def _parse_ss_plugin_param(raw_plugin: str) -> tuple[str, str]:
    decoded = unquote(raw_plugin).strip()
    if not decoded:
        return "", ""
    if ";" in decoded:
        name, opts = decoded.split(";", 1)
    else:
        name, opts = decoded, ""
    return _normalize_ss_plugin_name(name), opts.strip()


def _clash_ss_plugin_to_singbox(plugin: str, opts: Any) -> tuple[str, str]:
    pname = _normalize_ss_plugin_name(plugin)
    if not pname:
        return "", ""
    if isinstance(opts, str):
        return pname, opts.strip()
    if not isinstance(opts, dict):
        return pname, ""

    parts: list[str] = []
    if pname == "obfs-local":
        mode = str(opts.get("mode") or opts.get("obfs") or "").strip()
        host = str(opts.get("host") or opts.get("obfs-host") or "").strip()
        if mode:
            parts.append(f"obfs={mode}")
        if host:
            parts.append(f"obfs-host={host}")
    elif pname == "v2ray-plugin":
        mode = str(opts.get("mode") or "websocket").strip()
        parts.append(f"mode={mode}")
        if _parse_bool(opts.get("tls")):
            parts.append("tls")
        if opts.get("host"):
            parts.append(f"host={opts['host']}")
        if opts.get("path"):
            parts.append(f"path={opts['path']}")
        if _parse_bool(opts.get("mux")) is False and "mux" in opts:
            parts.append("mux=0")
        if _parse_bool(opts.get("skip-cert-verify")):
            parts.append("skip-cert-verify=true")
    else:
        for k, v in opts.items():
            if v is None or v == "":
                continue
            if isinstance(v, bool):
                if v:
                    parts.append(str(k))
            else:
                parts.append(f"{k}={v}")
    return pname, ";".join(parts)


def _parse_transport(qs: dict[str, list[str]]) -> dict[str, Any] | None:
    net = _first(qs, "type", "net").lower()
    if net == "ws":
        tr: dict[str, Any] = {"type": "ws"}
        path = _first(qs, "path")
        if path:
            tr["path"] = unquote(path)
        host = _first(qs, "host")
        if host:
            tr["headers"] = {"Host": host}
        return tr
    if net == "grpc":
        tr = {"type": "grpc"}
        svc = _first(qs, "serviceName", "service_name", "path")
        if svc:
            tr["service_name"] = unquote(svc)
        return tr
    return None


def _parse_clash_transport(proxy: dict[str, Any]) -> dict[str, Any] | None:
    net = str(proxy.get("network") or "").strip().lower()
    if net == "ws":
        tr: dict[str, Any] = {"type": "ws"}
        ws_opts = proxy.get("ws-opts") or proxy.get("ws_opts") or {}
        if isinstance(ws_opts, dict):
            path = str(ws_opts.get("path") or "").strip()
            if path:
                tr["path"] = path
            headers = ws_opts.get("headers")
            if isinstance(headers, dict):
                cleaned = {str(k): str(v) for k, v in headers.items() if k and v is not None and str(v) != ""}
                if cleaned:
                    tr["headers"] = cleaned
            if ws_opts.get("max-early-data"):
                try:
                    tr["max_early_data"] = int(ws_opts["max-early-data"])
                except (TypeError, ValueError):
                    pass
            if ws_opts.get("early-data-header-name"):
                tr["early_data_header_name"] = str(ws_opts["early-data-header-name"])
        return tr
    if net == "grpc":
        tr = {"type": "grpc"}
        grpc_opts = proxy.get("grpc-opts") or proxy.get("grpc_opts") or {}
        if isinstance(grpc_opts, dict):
            svc = str(grpc_opts.get("grpc-service-name") or grpc_opts.get("service-name") or "").strip()
            if svc:
                tr["service_name"] = svc
        return tr
    return None


def _extract_alpn(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    if isinstance(raw, str) and raw.strip():
        return [x.strip() for x in unquote(raw).split(",") if x.strip()]
    return []


def _parse_trojan(uri: str) -> dict[str, Any]:
    parsed = urlparse(uri)
    if not parsed.hostname or not parsed.port:
        raise ValueError("Invalid trojan URI: missing host or port")
    password = unquote(parsed.username or "")
    if not password:
        raise ValueError("Invalid trojan URI: missing password")
    qs = parse_qs(parsed.query, keep_blank_values=False)
    tag = unquote(parsed.fragment) if parsed.fragment else f"trojan-{parsed.hostname}:{parsed.port}"

    tls: dict[str, Any] = {"enabled": True}
    sni = _first(qs, "sni", "peer", "servername")
    if sni:
        tls["server_name"] = sni
    if _parse_bool(_first(qs, "allowInsecure", "skip-cert-verify", "insecure")):
        tls["insecure"] = True
    alpn = _extract_alpn(_first(qs, "alpn"))
    if alpn:
        tls["alpn"] = alpn
    fp = _first(qs, "fp", "client-fingerprint")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}

    out: dict[str, Any] = {
        "tag": tag,
        "type": "trojan",
        "server": parsed.hostname,
        "server_port": int(parsed.port),
        "password": password,
        "tls": tls,
    }
    tr = _parse_transport(qs)
    if tr:
        out["transport"] = tr
    return out


def _parse_vless(uri: str) -> dict[str, Any]:
    parsed = urlparse(uri)
    if not parsed.hostname or not parsed.port:
        raise ValueError("Invalid vless URI: missing host or port")
    uuid = unquote(parsed.username or "")
    if not uuid:
        raise ValueError("Invalid vless URI: missing uuid")
    qs = parse_qs(parsed.query, keep_blank_values=False)
    tag = unquote(parsed.fragment) if parsed.fragment else f"vless-{parsed.hostname}:{parsed.port}"

    out: dict[str, Any] = {
        "tag": tag,
        "type": "vless",
        "server": parsed.hostname,
        "server_port": int(parsed.port),
        "uuid": uuid,
    }

    flow = _first(qs, "flow")
    if flow:
        out["flow"] = flow

    security = _first(qs, "security").lower()
    if security in {"tls", "reality"}:
        tls: dict[str, Any] = {"enabled": True}
        sni = _first(qs, "sni", "servername")
        if sni:
            tls["server_name"] = sni
        if _parse_bool(_first(qs, "allowInsecure", "skip-cert-verify", "insecure")):
            tls["insecure"] = True
        alpn = _extract_alpn(_first(qs, "alpn"))
        if alpn:
            tls["alpn"] = alpn
        fp = _first(qs, "fp", "client-fingerprint")
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        if security == "reality":
            pbk = _first(qs, "pbk", "public_key", "publicKey")
            sid = _first(qs, "sid", "short_id", "shortId")
            reality: dict[str, Any] = {"enabled": True}
            if pbk:
                reality["public_key"] = pbk
            if sid:
                reality["short_id"] = sid
            tls["reality"] = reality
            # Reality in sing-box requires uTLS fingerprint; default to chrome if absent
            if "utls" not in tls:
                tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
        out["tls"] = tls

    tr = _parse_transport(qs)
    if tr:
        out["transport"] = tr
    return out


def _parse_ss(uri: str) -> dict[str, Any]:
    raw = uri[len("ss://"):]
    tag = ""
    query_str = ""
    if "#" in raw:
        raw, frag = raw.split("#", 1)
        tag = unquote(frag)
    if "?" in raw:
        raw, query_str = raw.split("?", 1)

    if "@" in raw:
        userinfo, hostport = raw.rsplit("@", 1)
        if ":" in userinfo:
            method, password = userinfo.split(":", 1)
            method = unquote(method)
            password = unquote(password)
        else:
            decoded = _b64decode_padded(userinfo)
            method, password = decoded.split(":", 1)
    else:
        decoded = _b64decode_padded(raw)
        if "?" in decoded and not query_str:
            decoded, query_str = decoded.split("?", 1)
        userinfo, hostport = decoded.rsplit("@", 1)
        method, password = userinfo.split(":", 1)

    # Strip trailing slash before query (e.g. ss://...@host:8388/?plugin=...)
    hostport = hostport.rstrip("/")

    # Handle IPv6 [host]:port or host:port
    if hostport.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+)$", hostport)
        if not m:
            raise ValueError("Invalid ss URI host/port")
        host, port = m.group(1), int(m.group(2))
    else:
        host, port_s = hostport.rsplit(":", 1)
        port = int(port_s)

    out: dict[str, Any] = {
        "tag": tag or f"ss-{host}:{port}",
        "type": "shadowsocks",
        "server": host,
        "server_port": port,
        "method": method.strip(),
        "password": password,
    }

    if query_str:
        qs = parse_qs(query_str, keep_blank_values=False)
        raw_plugin = _first(qs, "plugin")
        if raw_plugin:
            pname, popts = _parse_ss_plugin_param(raw_plugin)
            if pname:
                out["plugin"] = pname
                if popts:
                    out["plugin_opts"] = popts

    return out


def _parse_vmess(uri: str) -> dict[str, Any]:
    payload_b64 = uri[len("vmess://"):].strip()
    data = json.loads(_b64decode_padded(payload_b64))
    host = str(data.get("add", "")).strip()
    port = int(data.get("port", 0))
    uuid = str(data.get("id", "")).strip()
    if not host or not port or not uuid:
        raise ValueError("Invalid vmess URI: missing add/port/id")
    tag = str(data.get("ps") or f"vmess-{host}:{port}")
    out: dict[str, Any] = {
        "tag": tag,
        "type": "vmess",
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "alter_id": int(data.get("aid", 0) or 0),
        "security": str(data.get("scy") or "auto"),
    }
    if str(data.get("tls", "")).lower() in {"tls", "1", "true"}:
        tls: dict[str, Any] = {"enabled": True}
        sni = data.get("sni") or data.get("host")
        if sni:
            tls["server_name"] = str(sni)
        if _parse_bool(data.get("skip-cert-verify") or data.get("allowInsecure") or data.get("insecure")):
            tls["insecure"] = True
        alpn = _extract_alpn(data.get("alpn"))
        if alpn:
            tls["alpn"] = alpn
        fp = str(data.get("fp") or data.get("fingerprint") or "").strip()
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        out["tls"] = tls

    net = str(data.get("net", "")).lower()
    if net == "ws":
        tr: dict[str, Any] = {"type": "ws"}
        if data.get("path"):
            tr["path"] = str(data["path"])
        if data.get("host"):
            tr["headers"] = {"Host": str(data["host"])}
        out["transport"] = tr
    elif net == "grpc":
        tr = {"type": "grpc"}
        svc = data.get("serviceName") or data.get("path")
        if svc:
            tr["service_name"] = str(svc)
        out["transport"] = tr
    return out


def _parse_hysteria2(uri: str) -> dict[str, Any]:
    normalized = "hysteria2://" + uri.split("://", 1)[1]
    parsed = urlparse(normalized)
    if not parsed.hostname:
        raise ValueError("Invalid hysteria2 URI: missing host")
    port = int(parsed.port) if parsed.port else 443
    qs = parse_qs(parsed.query, keep_blank_values=False)

    # Support password in userinfo (including user:pass) or ?auth=
    if parsed.username is not None and parsed.password is not None:
        password = unquote(f"{parsed.username}:{parsed.password}")
    elif parsed.username is not None:
        password = unquote(parsed.username)
    else:
        password = unquote(_first(qs, "auth", "password"))
    if not password:
        raise ValueError("Invalid hysteria2 URI: missing password")

    tag = unquote(parsed.fragment) if parsed.fragment else f"hysteria2-{parsed.hostname}:{port}"

    tls: dict[str, Any] = {"enabled": True}
    sni = _first(qs, "sni", "peer", "servername")
    if sni:
        tls["server_name"] = sni
    insecure = _parse_bool(_first(qs, "insecure", "allowInsecure", "skip-cert-verify"))
    pin_sha256 = _first(qs, "pinSHA256", "pinsha256")
    if insecure:
        tls["insecure"] = True
    alpn = _extract_alpn(_first(qs, "alpn"))
    if alpn:
        tls["alpn"] = alpn

    out: dict[str, Any] = {
        "tag": tag,
        "type": "hysteria2",
        "server": parsed.hostname,
        "server_port": port,
        "password": password,
        "tls": tls,
    }

    if pin_sha256:
        out["_tls_pin_sha256"] = pin_sha256

    mport = _first(qs, "mport", "ports")
    if mport:
        server_ports = _normalize_server_ports(mport)
        if server_ports:
            out["server_ports"] = server_ports

    obfs_type = _first(qs, "obfs").lower()
    obfs_pwd = unquote(_first(qs, "obfs-password", "obfs_password"))
    if obfs_type and obfs_type != "none":
        obfs_obj: dict[str, Any] = {"type": obfs_type}
        if obfs_pwd:
            obfs_obj["password"] = obfs_pwd
        out["obfs"] = obfs_obj

    up_mbps = _parse_mbps(_first(qs, "up", "upmbps", "up_mbps"))
    down_mbps = _parse_mbps(_first(qs, "down", "downmbps", "down_mbps"))
    if up_mbps:
        out["up_mbps"] = up_mbps
    if down_mbps:
        out["down_mbps"] = down_mbps

    return out


def _parse_tuic(uri: str) -> dict[str, Any]:
    parsed = urlparse(uri)
    if not parsed.hostname or not parsed.port:
        raise ValueError("Invalid tuic URI: missing host or port")
    uuid = unquote(parsed.username or "")
    password = unquote(parsed.password or "")
    if not uuid:
        raise ValueError("Invalid tuic URI: missing uuid")
    qs = parse_qs(parsed.query, keep_blank_values=False)
    tag = unquote(parsed.fragment) if parsed.fragment else f"tuic-{parsed.hostname}:{parsed.port}"

    tls: dict[str, Any] = {"enabled": True}
    sni = _first(qs, "sni", "servername")
    if sni:
        tls["server_name"] = sni
    if _parse_bool(_first(qs, "allow_insecure", "allowInsecure", "insecure", "skip-cert-verify")):
        tls["insecure"] = True
    if _parse_bool(_first(qs, "disable_sni", "disable-sni")):
        tls["disable_sni"] = True
    alpn = _extract_alpn(_first(qs, "alpn"))
    if alpn:
        tls["alpn"] = alpn

    out: dict[str, Any] = {
        "tag": tag,
        "type": "tuic",
        "server": parsed.hostname,
        "server_port": int(parsed.port),
        "uuid": uuid,
        "tls": tls,
    }
    if password:
        out["password"] = password

    cc = _first(qs, "congestion_control", "congestion-controller", "congestion_controller").lower().replace("-", "_")
    if cc in {"cubic", "new_reno", "bbr"}:
        out["congestion_control"] = cc

    udp_mode = _first(qs, "udp_relay_mode", "udp-relay-mode").lower()
    if udp_mode in {"native", "quic"}:
        out["udp_relay_mode"] = udp_mode

    return out


def _parse_anytls(uri: str) -> dict[str, Any]:
    parsed = urlparse(uri)
    if not parsed.hostname or not parsed.port:
        raise ValueError("Invalid anytls URI: missing host or port")
    if parsed.username is not None and parsed.password is not None:
        password = unquote(f"{parsed.username}:{parsed.password}")
    else:
        password = unquote(parsed.username or "")
    if not password:
        raise ValueError("Invalid anytls URI: missing password")
    qs = parse_qs(parsed.query, keep_blank_values=False)
    tag = unquote(parsed.fragment) if parsed.fragment else f"anytls-{parsed.hostname}:{parsed.port}"

    tls: dict[str, Any] = {"enabled": True}
    sni = _first(qs, "sni", "servername")
    if sni:
        tls["server_name"] = sni
    if _parse_bool(_first(qs, "insecure", "allowInsecure", "skip-cert-verify")):
        tls["insecure"] = True
    alpn = _extract_alpn(_first(qs, "alpn"))
    if alpn:
        tls["alpn"] = alpn
    fp = _first(qs, "fp", "client-fingerprint")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}

    out: dict[str, Any] = {
        "tag": tag,
        "type": "anytls",
        "server": parsed.hostname,
        "server_port": int(parsed.port),
        "password": password,
        "tls": tls,
    }

    idle_chk = _normalize_duration_str(_first(qs, "idle_session_check_interval", "idle-session-check-interval"))
    idle_to = _normalize_duration_str(_first(qs, "idle_session_timeout", "idle-session-timeout"))
    min_idle = _first(qs, "min_idle_session", "min-idle-session")
    if idle_chk:
        out["idle_session_check_interval"] = idle_chk
    if idle_to:
        out["idle_session_timeout"] = idle_to
    if min_idle and min_idle.isdigit():
        out["min_idle_session"] = int(min_idle)

    return out


def parse_uri(uri: str) -> dict[str, Any]:
    s = uri.strip()
    if not s:
        raise ValueError("Empty proxy URI")
    low = s.lower()
    if low.startswith("trojan://"):
        return _parse_trojan(s)
    if low.startswith("vless://"):
        return _parse_vless(s)
    if low.startswith("ss://"):
        return _parse_ss(s)
    if low.startswith("vmess://"):
        return _parse_vmess(s)
    if low.startswith("hysteria2://") or low.startswith("hy2://"):
        return _parse_hysteria2(s)
    if low.startswith("tuic://"):
        return _parse_tuic(s)
    if low.startswith("anytls://"):
        return _parse_anytls(s)
    raise UnsupportedProxyError(f"Unsupported URI scheme: {s.split('://', 1)[0]}")


def parse_uris(text: str) -> list[dict[str, Any]]:
    """Parse newline-separated proxy URIs (or a base64-encoded subscription blob)."""
    cleaned = text.strip()
    if not cleaned:
        return []
    lines = [l.strip() for l in cleaned.splitlines() if l.strip() and not l.strip().startswith("#")]
    if len(lines) == 1 and "://" not in lines[0]:
        try:
            decoded = _b64decode_padded(lines[0])
            if "://" in decoded:
                lines = [l.strip() for l in decoded.splitlines() if l.strip() and not l.strip().startswith("#")]
        except Exception:
            pass
    return [parse_uri(line) for line in lines]


def clash_proxy_to_singbox(proxy: dict[str, Any]) -> dict[str, Any]:
    """Convert a Clash/Mihomo YAML proxy dict into a canonical sing-box 1.12.x outbound.

    Raises UnsupportedProxyError for unsupported proxy types, ValueError for malformed entries.
    """
    if not isinstance(proxy, dict):
        raise ValueError("Clash proxy entry must be a mapping")

    ptype = str(proxy.get("type") or "").strip().lower()
    name = str(proxy.get("name") or "").strip()
    server = str(proxy.get("server") or "").strip()
    raw_port = proxy.get("port")
    try:
        port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid port for proxy {name or ptype}: {raw_port!r}") from exc

    if not server or not (1 <= port <= 65535):
        raise ValueError(f"Invalid server/port for proxy {name or ptype}")
    tag = name or f"{ptype}-{server}:{port}"
    raw_detour = proxy.get("dialer-proxy")
    if raw_detour in (None, ""):
        raw_detour = proxy.get("dialer_proxy")
    dialer_proxy = normalize_detour(raw_detour)

    def _finalize(outbound: dict[str, Any]) -> dict[str, Any]:
        if dialer_proxy:
            outbound["detour"] = dialer_proxy
        return outbound

    if ptype in {"ss", "shadowsocks"}:
        method = str(proxy.get("cipher") or proxy.get("method") or "").strip()
        password = str(proxy.get("password") or "")
        if not method or not password:
            raise ValueError(f"Shadowsocks proxy {tag} missing cipher/password")
        out: dict[str, Any] = {
            "tag": tag,
            "type": "shadowsocks",
            "server": server,
            "server_port": port,
            "method": method,
            "password": password,
        }
        plugin = str(proxy.get("plugin") or "").strip()
        if plugin:
            pname, popts = _clash_ss_plugin_to_singbox(plugin, proxy.get("plugin-opts") or proxy.get("plugin_opts"))
            if pname:
                out["plugin"] = pname
                if popts:
                    out["plugin_opts"] = popts
        return _finalize(out)

    if ptype == "vmess":
        uid = str(proxy.get("uuid") or "").strip()
        if not uid:
            raise ValueError(f"VMess proxy {tag} missing uuid")
        out = {
            "tag": tag,
            "type": "vmess",
            "server": server,
            "server_port": port,
            "uuid": uid,
            "alter_id": int(proxy.get("alterId") or proxy.get("alter_id") or 0),
            "security": str(proxy.get("cipher") or proxy.get("security") or "auto"),
        }
        if _parse_bool(proxy.get("tls")):
            tls: dict[str, Any] = {"enabled": True}
            sni = str(proxy.get("servername") or proxy.get("sni") or "").strip()
            if sni:
                tls["server_name"] = sni
            if _parse_bool(proxy.get("skip-cert-verify")):
                tls["insecure"] = True
            alpn = _extract_alpn(proxy.get("alpn"))
            if alpn:
                tls["alpn"] = alpn
            fp = str(proxy.get("client-fingerprint") or proxy.get("fingerprint") or "").strip()
            if fp:
                tls["utls"] = {"enabled": True, "fingerprint": fp}
            out["tls"] = tls
        tr = _parse_clash_transport(proxy)
        if tr:
            out["transport"] = tr
        return _finalize(out)

    if ptype == "vless":
        uid = str(proxy.get("uuid") or "").strip()
        if not uid:
            raise ValueError(f"VLESS proxy {tag} missing uuid")
        out = {
            "tag": tag,
            "type": "vless",
            "server": server,
            "server_port": port,
            "uuid": uid,
        }
        flow = str(proxy.get("flow") or "").strip()
        if flow:
            out["flow"] = flow
        reality_opts = proxy.get("reality-opts") or proxy.get("reality_opts")
        has_reality = isinstance(reality_opts, dict) and bool(reality_opts.get("public-key") or reality_opts.get("public_key"))
        if _parse_bool(proxy.get("tls")) or has_reality:
            tls = {"enabled": True}
            sni = str(proxy.get("servername") or proxy.get("sni") or "").strip()
            if sni:
                tls["server_name"] = sni
            if _parse_bool(proxy.get("skip-cert-verify")):
                tls["insecure"] = True
            alpn = _extract_alpn(proxy.get("alpn"))
            if alpn:
                tls["alpn"] = alpn
            fp = str(proxy.get("client-fingerprint") or proxy.get("fingerprint") or "").strip()
            if fp:
                tls["utls"] = {"enabled": True, "fingerprint": fp}
            if has_reality and isinstance(reality_opts, dict):
                pbk = str(reality_opts.get("public-key") or reality_opts.get("public_key") or "").strip()
                sid = str(reality_opts.get("short-id") or reality_opts.get("short_id") or "").strip()
                reality: dict[str, Any] = {"enabled": True}
                if pbk:
                    reality["public_key"] = pbk
                if sid:
                    reality["short_id"] = sid
                tls["reality"] = reality
                if "utls" not in tls:
                    tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
            out["tls"] = tls
        tr = _parse_clash_transport(proxy)
        if tr:
            out["transport"] = tr
        return _finalize(out)

    if ptype == "trojan":
        password = str(proxy.get("password") or "")
        if not password:
            raise ValueError(f"Trojan proxy {tag} missing password")
        tls = {"enabled": True}
        sni = str(proxy.get("sni") or proxy.get("servername") or "").strip()
        if sni:
            tls["server_name"] = sni
        if _parse_bool(proxy.get("skip-cert-verify")):
            tls["insecure"] = True
        alpn = _extract_alpn(proxy.get("alpn"))
        if alpn:
            tls["alpn"] = alpn
        fp = str(proxy.get("client-fingerprint") or proxy.get("fingerprint") or "").strip()
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        out = {
            "tag": tag,
            "type": "trojan",
            "server": server,
            "server_port": port,
            "password": password,
            "tls": tls,
        }
        tr = _parse_clash_transport(proxy)
        if tr:
            out["transport"] = tr
        return _finalize(out)

    if ptype in {"hysteria2", "hy2"}:
        password = str(proxy.get("password") or proxy.get("auth") or "")
        if not password:
            raise ValueError(f"Hysteria2 proxy {tag} missing password")
        tls = {"enabled": True}
        sni = str(proxy.get("sni") or proxy.get("servername") or "").strip()
        if sni:
            tls["server_name"] = sni
        if _parse_bool(proxy.get("skip-cert-verify")):
            tls["insecure"] = True
        alpn = _extract_alpn(proxy.get("alpn"))
        if alpn:
            tls["alpn"] = alpn
        out = {
            "tag": tag,
            "type": "hysteria2",
            "server": server,
            "server_port": port,
            "password": password,
            "tls": tls,
        }
        fingerprint = str(proxy.get("fingerprint") or "").strip()
        if fingerprint:
            out["_tls_pin_sha256"] = fingerprint
        obfs = str(proxy.get("obfs") or "").strip().lower()
        if obfs and obfs != "none":
            obfs_obj: dict[str, Any] = {"type": obfs}
            obfs_pwd = str(proxy.get("obfs-password") or proxy.get("obfs_password") or "")
            if obfs_pwd:
                obfs_obj["password"] = obfs_pwd
            out["obfs"] = obfs_obj
        server_ports = _normalize_server_ports(proxy.get("ports") or proxy.get("mport"))
        if server_ports:
            out["server_ports"] = server_ports
        up_mbps = _parse_mbps(proxy.get("up") or proxy.get("up_mbps"))
        down_mbps = _parse_mbps(proxy.get("down") or proxy.get("down_mbps"))
        if up_mbps:
            out["up_mbps"] = up_mbps
        if down_mbps:
            out["down_mbps"] = down_mbps
        return _finalize(out)

    if ptype == "tuic":
        uid = str(proxy.get("uuid") or "").strip()
        password = str(proxy.get("password") or "")
        if not uid:
            raise ValueError(f"TUIC proxy {tag} missing uuid")
        tls = {"enabled": True}
        sni = str(proxy.get("sni") or proxy.get("servername") or "").strip()
        if sni:
            tls["server_name"] = sni
        if _parse_bool(proxy.get("skip-cert-verify")):
            tls["insecure"] = True
        if _parse_bool(proxy.get("disable-sni") or proxy.get("disable_sni")):
            tls["disable_sni"] = True
        alpn = _extract_alpn(proxy.get("alpn"))
        if alpn:
            tls["alpn"] = alpn
        out = {
            "tag": tag,
            "type": "tuic",
            "server": server,
            "server_port": port,
            "uuid": uid,
            "tls": tls,
        }
        if password:
            out["password"] = password
        cc = str(proxy.get("congestion-controller") or proxy.get("congestion_control") or "").strip().lower().replace("-", "_")
        if cc in {"cubic", "new_reno", "bbr"}:
            out["congestion_control"] = cc
        udp_mode = str(proxy.get("udp-relay-mode") or proxy.get("udp_relay_mode") or "").strip().lower()
        if udp_mode in {"native", "quic"}:
            out["udp_relay_mode"] = udp_mode
        return _finalize(out)

    if ptype == "anytls":
        password = str(proxy.get("password") or "")
        if not password:
            raise ValueError(f"AnyTLS proxy {tag} missing password")
        tls = {"enabled": True}
        sni = str(proxy.get("sni") or proxy.get("servername") or "").strip()
        if sni:
            tls["server_name"] = sni
        if _parse_bool(proxy.get("skip-cert-verify")):
            tls["insecure"] = True
        alpn = _extract_alpn(proxy.get("alpn"))
        if alpn:
            tls["alpn"] = alpn
        fp = str(proxy.get("client-fingerprint") or proxy.get("fingerprint") or "").strip()
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        out = {
            "tag": tag,
            "type": "anytls",
            "server": server,
            "server_port": port,
            "password": password,
            "tls": tls,
        }
        idle_chk = _normalize_duration_str(proxy.get("idle-session-check-interval") or proxy.get("idle_session_check_interval"))
        idle_to = _normalize_duration_str(proxy.get("idle-session-timeout") or proxy.get("idle_session_timeout"))
        min_idle = proxy.get("min-idle-session") if proxy.get("min-idle-session") is not None else proxy.get("min_idle_session")
        if idle_chk:
            out["idle_session_check_interval"] = idle_chk
        if idle_to:
            out["idle_session_timeout"] = idle_to
        if min_idle is not None and str(min_idle).isdigit():
            out["min_idle_session"] = int(min_idle)
        return _finalize(out)

    raise UnsupportedProxyError(f"Unsupported Clash proxy type: {ptype or 'unknown'}")


def serialize_uri(outbound: dict[str, Any]) -> str:
    """Serialize a sing-box outbound back to a shareable URI."""
    t = outbound.get("type", "")
    tag = quote(str(outbound.get("tag", "")), safe="")
    server = outbound.get("server", "")
    port = outbound.get("server_port", 443)
    host_fmt = f"[{server}]" if ":" in str(server) else str(server)

    if t == "trojan":
        pwd = quote(str(outbound.get("password", "")), safe="")
        params: list[str] = []
        tls = outbound.get("tls") or {}
        if tls.get("server_name"):
            params.append(f"sni={quote(str(tls['server_name']), safe='')}")
        if tls.get("insecure"):
            params.append("allowInsecure=1")
        if tls.get("alpn"):
            params.append(f"alpn={quote(','.join(tls['alpn']), safe='')}")
        if (tls.get("utls") or {}).get("fingerprint"):
            params.append(f"fp={quote(str(tls['utls']['fingerprint']), safe='')}")
        tr = outbound.get("transport") or {}
        if tr.get("type") == "ws":
            params.append("type=ws")
            if tr.get("path"):
                params.append(f"path={quote(str(tr['path']), safe='')}")
            host_hdr = (tr.get("headers") or {}).get("Host")
            if host_hdr:
                params.append(f"host={quote(str(host_hdr), safe='')}")
        elif tr.get("type") == "grpc":
            params.append("type=grpc")
            if tr.get("service_name"):
                params.append(f"serviceName={quote(str(tr['service_name']), safe='')}")
        q = ("?" + "&".join(params)) if params else ""
        return f"trojan://{pwd}@{host_fmt}:{port}{q}#{tag}"

    if t == "vless":
        uid = quote(str(outbound.get("uuid", "")), safe="")
        params = ["encryption=none"]
        if outbound.get("flow"):
            params.append(f"flow={quote(str(outbound['flow']), safe='')}")
        tls = outbound.get("tls") or {}
        if tls.get("enabled"):
            reality = tls.get("reality") or {}
            if reality.get("enabled"):
                params.append("security=reality")
                if reality.get("public_key"):
                    params.append(f"pbk={quote(str(reality['public_key']), safe='')}")
                if reality.get("short_id"):
                    params.append(f"sid={quote(str(reality['short_id']), safe='')}")
            else:
                params.append("security=tls")
            if tls.get("server_name"):
                params.append(f"sni={quote(str(tls['server_name']), safe='')}")
            if tls.get("insecure"):
                params.append("allowInsecure=1")
            if tls.get("alpn"):
                params.append(f"alpn={quote(','.join(tls['alpn']), safe='')}")
            if (tls.get("utls") or {}).get("fingerprint"):
                params.append(f"fp={quote(str(tls['utls']['fingerprint']), safe='')}")
        tr = outbound.get("transport") or {}
        if tr.get("type") == "ws":
            params.append("type=ws")
            if tr.get("path"):
                params.append(f"path={quote(str(tr['path']), safe='')}")
            host_hdr = (tr.get("headers") or {}).get("Host")
            if host_hdr:
                params.append(f"host={quote(str(host_hdr), safe='')}")
        elif tr.get("type") == "grpc":
            params.append("type=grpc")
            if tr.get("service_name"):
                params.append(f"serviceName={quote(str(tr['service_name']), safe='')}")
        return f"vless://{uid}@{host_fmt}:{port}?{'&'.join(params)}#{tag}"

    if t == "shadowsocks":
        userinfo = base64.urlsafe_b64encode(
            f"{outbound.get('method', 'aes-256-gcm')}:{outbound.get('password', '')}".encode("utf-8")
        ).decode("ascii").rstrip("=")
        q = ""
        if outbound.get("plugin"):
            p_val = str(outbound["plugin"])
            if outbound.get("plugin_opts"):
                p_val += ";" + str(outbound["plugin_opts"])
            q = f"/?plugin={quote(p_val, safe='')}"
        return f"ss://{userinfo}@{host_fmt}:{port}{q}#{tag}"

    if t == "vmess":
        tls = outbound.get("tls") or {}
        tr = outbound.get("transport") or {}
        payload: dict[str, Any] = {
            "v": "2",
            "ps": outbound.get("tag", ""),
            "add": server,
            "port": str(port),
            "id": outbound.get("uuid", ""),
            "aid": str(outbound.get("alter_id", 0)),
            "scy": outbound.get("security", "auto"),
            "net": tr.get("type", "tcp"),
            "type": "none",
            "host": (tr.get("headers") or {}).get("Host", ""),
            "path": tr.get("path") or tr.get("service_name") or "",
            "tls": "tls" if tls.get("enabled") else "",
            "sni": tls.get("server_name", ""),
        }
        if tls.get("insecure"):
            payload["skip-cert-verify"] = True
        if tls.get("alpn"):
            payload["alpn"] = ",".join(tls["alpn"])
        if (tls.get("utls") or {}).get("fingerprint"):
            payload["fp"] = tls["utls"]["fingerprint"]
        b64 = base64.b64encode(json.dumps(payload, ensure_ascii=False).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"

    if t == "hysteria2":
        pwd = quote(str(outbound.get("password", "")), safe="")
        params = []
        tls = outbound.get("tls") or {}
        if tls.get("server_name"):
            params.append(f"sni={quote(str(tls['server_name']), safe='')}")
        if tls.get("insecure"):
            params.append("insecure=1")
        if tls.get("alpn"):
            params.append(f"alpn={quote(','.join(tls['alpn']), safe='')}")
        if outbound.get("_tls_pin_sha256"):
            params.append("pinSHA256=" + quote(outbound["_tls_pin_sha256"], safe=""))
        obfs = outbound.get("obfs") or {}
        if obfs.get("type"):
            params.append(f"obfs={quote(str(obfs['type']), safe='')}")
            if obfs.get("password"):
                params.append(f"obfs-password={quote(str(obfs['password']), safe='')}")
        if outbound.get("server_ports"):
            mport = ",".join(str(p).replace(":", "-") for p in outbound["server_ports"])
            params.append(f"mport={quote(mport, safe='')}")
        q = ("?" + "&".join(params)) if params else ""
        return f"hysteria2://{pwd}@{host_fmt}:{port}{q}#{tag}"

    if t == "tuic":
        uid = quote(str(outbound.get("uuid", "")), safe="")
        pwd = quote(str(outbound.get("password", "")), safe="")
        userinfo = f"{uid}:{pwd}" if pwd else uid
        params = []
        tls = outbound.get("tls") or {}
        if tls.get("server_name"):
            params.append(f"sni={quote(str(tls['server_name']), safe='')}")
        if tls.get("insecure"):
            params.append("allow_insecure=1")
        if tls.get("disable_sni"):
            params.append("disable_sni=1")
        if tls.get("alpn"):
            params.append(f"alpn={quote(','.join(tls['alpn']), safe='')}")
        if outbound.get("congestion_control"):
            params.append(f"congestion_control={quote(str(outbound['congestion_control']), safe='')}")
        if outbound.get("udp_relay_mode"):
            params.append(f"udp_relay_mode={quote(str(outbound['udp_relay_mode']), safe='')}")
        q = ("?" + "&".join(params)) if params else ""
        return f"tuic://{userinfo}@{host_fmt}:{port}{q}#{tag}"

    if t == "anytls":
        pwd = quote(str(outbound.get("password", "")), safe="")
        params = []
        tls = outbound.get("tls") or {}
        if tls.get("server_name"):
            params.append(f"sni={quote(str(tls['server_name']), safe='')}")
        if tls.get("insecure"):
            params.append("insecure=1")
        if tls.get("alpn"):
            params.append(f"alpn={quote(','.join(tls['alpn']), safe='')}")
        if (tls.get("utls") or {}).get("fingerprint"):
            params.append(f"fp={quote(str(tls['utls']['fingerprint']), safe='')}")
        q = ("?" + "&".join(params)) if params else ""
        return f"anytls://{pwd}@{host_fmt}:{port}{q}#{tag}"

    raise ValueError(f"Unsupported outbound type for serialization: {t}")


def build_outbound_from_structured(req: dict[str, Any], existing_outbound: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build exact sing-box outbound dict from structured form fields.
    Preserves existing secret if password/uuid is omitted on update.
    """
    existing = existing_outbound or {}
    t = req["type"]
    out: dict[str, Any] = {
        "tag": req["tag"].strip(),
        "type": t,
        "server": req["server"].strip(),
        "server_port": int(req["server_port"]),
    }

    if t == "trojan":
        pwd = req.get("password") if req.get("password") not in (None, "") else existing.get("password", "")
        if not pwd:
            raise ValueError("Trojan node requires password")
        out["password"] = pwd
    elif t == "vless":
        uid = req.get("uuid") if req.get("uuid") not in (None, "") else existing.get("uuid", "")
        if not uid:
            raise ValueError("VLESS node requires uuid")
        out["uuid"] = uid
        if req.get("flow"):
            out["flow"] = req["flow"].strip()
    elif t == "shadowsocks":
        pwd = req.get("password") if req.get("password") not in (None, "") else existing.get("password", "")
        if not pwd:
            raise ValueError("Shadowsocks node requires password")
        out["method"] = (req.get("method") or existing.get("method") or "aes-256-gcm").strip()
        out["password"] = pwd
        if existing.get("plugin"):
            out["plugin"] = existing["plugin"]
        if existing.get("plugin_opts"):
            out["plugin_opts"] = existing["plugin_opts"]
    elif t == "vmess":
        uid = req.get("uuid") if req.get("uuid") not in (None, "") else existing.get("uuid", "")
        if not uid:
            raise ValueError("VMess node requires uuid")
        out["uuid"] = uid
        out["alter_id"] = int(req.get("alter_id") if req.get("alter_id") is not None else existing.get("alter_id", 0))
        out["security"] = (req.get("security") or existing.get("security") or "auto").strip()
    elif t in {"hysteria2", "anytls"}:
        pwd = req.get("password") if req.get("password") not in (None, "") else existing.get("password", "")
        if not pwd:
            raise ValueError(f"{t} node requires password")
        out["password"] = pwd
        if t == "hysteria2":
            if existing.get("_tls_pin_sha256"):
                out["_tls_pin_sha256"] = existing["_tls_pin_sha256"]
            if existing.get("obfs"):
                out["obfs"] = existing["obfs"]
            if existing.get("server_ports"):
                out["server_ports"] = existing["server_ports"]
            if existing.get("up_mbps"):
                out["up_mbps"] = existing["up_mbps"]
            if existing.get("down_mbps"):
                out["down_mbps"] = existing["down_mbps"]
        elif t == "anytls":
            if existing.get("idle_session_check_interval"):
                out["idle_session_check_interval"] = existing["idle_session_check_interval"]
            if existing.get("idle_session_timeout"):
                out["idle_session_timeout"] = existing["idle_session_timeout"]
            if existing.get("min_idle_session") is not None:
                out["min_idle_session"] = existing["min_idle_session"]
    elif t == "tuic":
        uid = req.get("uuid") if req.get("uuid") not in (None, "") else existing.get("uuid", "")
        if not uid:
            raise ValueError("TUIC node requires uuid")
        out["uuid"] = uid
        pwd = req.get("password") if req.get("password") not in (None, "") else existing.get("password", "")
        if pwd:
            out["password"] = pwd
        if existing.get("congestion_control"):
            out["congestion_control"] = existing["congestion_control"]
        if existing.get("udp_relay_mode"):
            out["udp_relay_mode"] = existing["udp_relay_mode"]

    if t in {"trojan", "vless", "vmess", "hysteria2", "tuic", "anytls"} and (
        req.get("tls_enabled", True) or req.get("reality_enabled") or t in {"trojan", "hysteria2", "tuic", "anytls"}
    ):
        tls: dict[str, Any] = {"enabled": True}
        if req.get("sni"):
            tls["server_name"] = req["sni"].strip()
        if req.get("insecure"):
            tls["insecure"] = True
        if req.get("alpn"):
            alpn = [a.strip() for a in req["alpn"] if a and a.strip()]
            if alpn:
                tls["alpn"] = alpn
        if req.get("fingerprint") and t not in {"hysteria2", "tuic"}:
            tls["utls"] = {"enabled": True, "fingerprint": req["fingerprint"].strip()}
        if t == "vless" and req.get("reality_enabled"):
            existing_reality = (existing.get("tls") or {}).get("reality") or {}
            pbk = req.get("reality_public_key") or existing_reality.get("public_key", "")
            sid = req.get("reality_short_id") if req.get("reality_short_id") is not None else existing_reality.get("short_id", "")
            reality: dict[str, Any] = {"enabled": True}
            if pbk:
                reality["public_key"] = pbk.strip()
            if sid:
                reality["short_id"] = sid.strip()
            tls["reality"] = reality
            if "utls" not in tls:
                tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
        out["tls"] = tls

    tr_type = (req.get("transport_type") or "").strip().lower()
    if t in {"trojan", "vless", "vmess"}:
        if tr_type == "ws":
            tr: dict[str, Any] = {"type": "ws"}
            if req.get("ws_path"):
                tr["path"] = req["ws_path"].strip()
            if req.get("ws_host"):
                tr["headers"] = {"Host": req["ws_host"].strip()}
            out["transport"] = tr
        elif tr_type == "grpc":
            tr = {"type": "grpc"}
            if req.get("grpc_service_name"):
                tr["service_name"] = req["grpc_service_name"].strip()
            out["transport"] = tr

    if "detour" in req and req.get("detour") is not None:
        detour = normalize_detour(req.get("detour"))
    else:
        detour = normalize_detour(existing.get("detour"))
    if detour:
        out["detour"] = detour

    return out


def is_surge_compatible(outbound: dict[str, Any]) -> bool:
    """Explicit Surge capability allowlist (kept 1:1 with policygate-render)."""
    if not isinstance(outbound, dict):
        return False
    t = str(outbound.get("type") or "").strip().lower()
    server = str(outbound.get("server") or "").strip()
    raw_port = outbound.get("server_port")
    if isinstance(raw_port, bool) or raw_port is None:
        return False
    if isinstance(raw_port, int):
        port = raw_port
    elif isinstance(raw_port, float):
        if not math.isfinite(raw_port) or not raw_port.is_integer():
            return False
        port = int(raw_port)
    elif isinstance(raw_port, str):
        raw_port_s = raw_port.strip()
        if not re.fullmatch(r"[0-9]+", raw_port_s):
            return False
        normalized = raw_port_s.lstrip("0") or "0"
        if len(normalized) > 5:
            return False
        port = int(normalized)
    else:
        return False
    if not t or not server or not (1 <= port <= 65535):
        return False
    if outbound.get("_tls_pin_sha256"):
        return False
    if t not in SURGE_ALLOWED_TYPES:
        return False
    tr = outbound.get("transport")
    tr_type = str((tr if isinstance(tr, dict) else {}).get("type") or "").strip().lower()
    if t == "trojan":
        return tr_type in {"", "ws"}
    if t == "vmess":
        return tr_type in {"", "ws"}
    if t == "shadowsocks":
        method = str(outbound.get("method") or "").strip().lower()
        if method.startswith("2022-") and method not in SURGE_SUPPORTED_SS2022_METHODS:
            return False
        plugin = str(outbound.get("plugin") or "").strip().lower()
        return plugin in SURGE_SUPPORTED_SS_PLUGINS
    if t == "hysteria2":
        obfs = outbound.get("obfs") or {}
        if isinstance(obfs, dict) and str(obfs.get("type") or "").strip():
            return False
        return True
    if t == "anytls":
        return True
    return False


def client_compat(outbound: dict[str, Any]) -> dict[str, bool]:
    t = str(outbound.get("type") or "").strip().lower()
    return {
        "singbox": t in SUPPORTED_SINGBOX_TYPES and (
            not outbound.get("_tls_pin_sha256") or (outbound.get("tls") or {}).get("insecure") is True
        ),
        "clash": t in SUPPORTED_CLASH_TYPES,
        "surge": is_surge_compatible(outbound),
    }


def mask_node_record(record: dict[str, Any], matched_regions: list[str] | None = None) -> dict[str, Any]:
    """Return a frontend-safe masked view of a stored node record.
    NEVER includes raw password, uuid, or private keys.
    """
    ob = record.get("outbound") or {}
    tls = ob.get("tls") or {}
    reality = tls.get("reality") or {}
    utls = tls.get("utls") or {}
    tr = ob.get("transport") or {}

    if reality.get("enabled"):
        security_mode = "reality"
    elif tls.get("enabled"):
        security_mode = "tls"
    else:
        security_mode = "none"

    proto_label = "vless-reality" if ob.get("type") == "vless" and reality.get("enabled") else ob.get("type", "unknown")

    raw_tier = str(record.get("tier") or "standard").strip().lower()
    tier = raw_tier if raw_tier in {"standard", "premium", "bulk"} else "standard"
    raw_tags = record.get("tags") or []
    tags = [str(t).strip() for t in raw_tags if str(t).strip()] if isinstance(raw_tags, list) else []

    return {
        "id": record["id"],
        "tag": ob.get("tag", ""),
        "type": ob.get("type", ""),
        "proto_label": proto_label,
        "server": ob.get("server", ""),
        "server_port": ob.get("server_port", 0),
        "enabled": bool(record.get("enabled", True)),
        "note": record.get("note", ""),
        "tier": tier,
        "tags": tags,
        "security_mode": security_mode,
        "tls_enabled": bool(tls.get("enabled", False)),
        "sni": tls.get("server_name", ""),
        "insecure": bool(tls.get("insecure", False)),
        "alpn": list(tls.get("alpn") or []),
        "fingerprint": utls.get("fingerprint", ""),
        "reality_enabled": bool(reality.get("enabled", False)),
        "reality_public_key_preview": (
            (str(reality["public_key"])[:6] + "••••") if reality.get("public_key") else ""
        ),
        "reality_short_id": reality.get("short_id", ""),
        "flow": ob.get("flow", ""),
        "method": ob.get("method", ""),
        "alter_id": ob.get("alter_id", 0),
        "security": ob.get("security", ""),
        "transport_type": tr.get("type", ""),
        "ws_path": tr.get("path", ""),
        "ws_host": (tr.get("headers") or {}).get("Host", ""),
        "grpc_service_name": tr.get("service_name", ""),
        "has_secret": bool(ob.get("password") or ob.get("uuid")),
        "secret_masked": "••••••••" if (ob.get("password") or ob.get("uuid")) else "",
        "client_compat": client_compat(ob),
        "matched_regions": matched_regions if matched_regions is not None else [],
    }
