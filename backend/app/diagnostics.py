"""Read-only, non-destructive One-Click Chain Diagnostics (`POST /api/diagnostics/run`).

Runs 5 concurrent checks with strict per-probe timeouts:
1. `agh`: AdGuard Home reachability, running state, upstream/fallback configuration.
2. `dns_realip`: RealIP DNS purity check (flags FakeIP `198.18.0.0/15` and `28.0.0.0/8`).
3. `gateway_proxy`: Gateway Clash API reachability, core version (`sing-box` / `Mihomo`),
   and non-destructive delay probes of active primary proxy groups.
4. `pbr_return`: Read-only symmetric PBR return (`nftables pbr_return` / `ip rule`) probe via GatewayDriver.
5. `conn_agents`: Probes configured `conn-agent` hosts (`/health`) for online status and latency.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import struct
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from .agh_client import AGHClient
from .config import DEFAULT_DELAY_TEST_URL, Settings
from .gateway_driver import GatewayDriver, sanitize_secret

FAKEIP_NETWORKS = (
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("28.0.0.0/8"),
)

_DIRECT_OR_BLOCK_NAMES = frozenset({"DIRECT", "REJECT", "BLOCK", "GLOBAL", "DNS", "🎯 全球直连"})


def is_fakeip(ip_str: str) -> bool:
    """Return True if IPv4 address falls into common FakeIP ranges (198.18.0.0/15 or 28.0.0.0/8)."""
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except ValueError:
        return False
    return any(addr in net for net in FAKEIP_NETWORKS)


def _encode_dns_name(domain: str) -> bytes:
    parts = [p for p in domain.strip().rstrip(".").split(".") if p]
    out = bytearray()
    for part in parts:
        encoded = part.encode("idna")
        if len(encoded) > 63:
            raise ValueError(f"Invalid DNS label length: {part}")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def _skip_dns_name(buf: bytes, offset: int) -> int:
    n = len(buf)
    while offset < n:
        length = buf[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return n


def _parse_dns_a_records(packet: bytes, expected_txid: int) -> list[str]:
    if len(packet) < 12:
        return []
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        return []
    rcode = flags & 0x000F
    if rcode != 0 or ancount == 0:
        return []

    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset)
        offset += 4  # QTYPE + QCLASS

    ips: list[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        if rtype == 1 and rclass == 1 and rdlength == 4:
            ips.append(socket.inet_ntoa(rdata))
    return ips


def _query_dns_a_udp_sync(domain: str, server_host: str, port: int = 53, timeout: float = 3.0) -> list[str]:
    """Perform a minimal read-only UDP DNS A query against a specific resolver."""
    txid = int.from_bytes(os.urandom(2), "big")
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(domain) + struct.pack("!HH", 1, 1)  # A, IN
    query = header + question

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (server_host, port))
        data, _ = sock.recvfrom(2048)
    finally:
        sock.close()
    return _parse_dns_a_records(data, txid)


async def resolve_domain_ipv4(
    domain: str,
    *,
    dns_server: str = "",
    timeout: float = 3.0,
) -> list[str]:
    """Resolve IPv4 A records using a specific DNS server (if provided) or system resolver."""
    if dns_server:
        host = dns_server.strip()
        port = 53
        if ":" in host and not host.startswith("["):
            h_part, p_part = host.rsplit(":", 1)
            if p_part.isdigit():
                host = h_part.strip()
                port = int(p_part)
        return await asyncio.wait_for(
            asyncio.to_thread(_query_dns_a_udp_sync, domain, host, port, timeout),
            timeout=timeout + 0.5,
        )

    loop = asyncio.get_running_loop()
    infos = await asyncio.wait_for(
        loop.getaddrinfo(domain, None, family=socket.AF_INET, type=socket.SOCK_STREAM),
        timeout=timeout,
    )
    seen: list[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip not in seen:
            seen.append(ip)
    return seen


def _infer_dns_server(settings: Settings, agh_client: AGHClient, runtime_settings: Any = None) -> str:
    explicit = runtime_settings.diag_dns_server() if runtime_settings is not None else settings.diag_dns_server
    if explicit:
        return explicit
    cfg = agh_client.get_config()
    if cfg.configured and cfg.url:
        try:
            parsed = urlparse(cfg.url)
            if parsed.hostname:
                ipaddress.IPv4Address(parsed.hostname)
                return parsed.hostname
        except ValueError:
            pass
    return ""


def _pick_primary_proxy_targets(
    proxies_map: dict[str, Any],
    policy: dict[str, Any],
    *,
    max_targets: int = 3,
) -> list[tuple[str, str]]:
    """Select up to `max_targets` active primary proxy (group_name, leaf_target) pairs without mutating state."""
    scene_names = [
        str(s.get("name") or "")
        for s in (policy.get("scenes") or [])
        if isinstance(s, dict) and s.get("name")
    ]
    region_names = [
        str(r.get("name") or "")
        for r in ((policy.get("regions") or {}).get("list") or [])
        if isinstance(r, dict) and r.get("name")
    ]

    candidate_groups: list[str] = []
    for name in scene_names + region_names:
        if name in proxies_map and name not in candidate_groups:
            candidate_groups.append(name)

    if not candidate_groups:
        for name, obj in proxies_map.items():
            if not isinstance(obj, dict):
                continue
            if name in _DIRECT_OR_BLOCK_NAMES:
                continue
            if isinstance(obj.get("all"), list) and obj.get("all"):
                candidate_groups.append(name)

    def _follow_now(start: str) -> str:
        visited: set[str] = set()
        curr = start
        while curr and curr not in visited and len(visited) < 10:
            visited.add(curr)
            obj = proxies_map.get(curr)
            if not isinstance(obj, dict):
                break
            nxt = obj.get("now")
            if nxt and nxt != curr and nxt in proxies_map:
                curr = str(nxt)
                continue
            break
        return curr

    picked: list[tuple[str, str]] = []
    seen_targets: set[str] = set()
    for gname in candidate_groups:
        leaf = _follow_now(gname)
        leaf_obj = proxies_map.get(leaf) if isinstance(proxies_map.get(leaf), dict) else {}
        leaf_type = str(leaf_obj.get("type") or "").lower()
        if not leaf or leaf.upper() in _DIRECT_OR_BLOCK_NAMES or leaf_type in {"direct", "reject", "block"}:
            continue
        if leaf in seen_targets:
            continue
        seen_targets.add(leaf)
        picked.append((gname, leaf))
        if len(picked) >= max_targets:
            break
    return picked


async def _check_agh(agh_client: AGHClient, device_registry: Any) -> dict[str, Any]:
    t0 = time.monotonic()
    if not agh_client.is_configured():
        return {
            "id": "agh",
            "title": "AdGuard Home DNS 服务",
            "status": "skipped",
            "latency_ms": 0,
            "summary": "尚未配置 AdGuard Home（SECRETS_DIR/agh.env），已跳过",
            "details": {"configured": False},
        }
    try:
        status = await asyncio.wait_for(
            agh_client.get_status(device_registry=device_registry, timeout=4.0),
            timeout=5.0,
        )
        latency_ms = int((time.monotonic() - t0) * 1000)
        if not status.get("reachable"):
            return {
                "id": "agh",
                "title": "AdGuard Home DNS 服务",
                "status": "error",
                "latency_ms": latency_ms,
                "summary": f"AdGuard Home 不可达：{status.get('error') or '连接失败'}",
                "details": {"configured": True, "reachable": False, "error": status.get("error")},
            }
        running = bool(status.get("running"))
        upstreams = status.get("upstream_dns") or []
        fallbacks = status.get("fallback_dns") or []
        details = {
            "configured": True,
            "reachable": True,
            "version": status.get("version"),
            "running": running,
            "protection_enabled": status.get("protection_enabled"),
            "filtering_enabled": status.get("filtering_enabled"),
            "cache_enabled": status.get("cache_enabled"),
            "cache_optimistic": status.get("cache_optimistic"),
            "upstream_count": len(upstreams),
            "fallback_count": len(fallbacks),
            "upstream_dns": upstreams,
            "fallback_dns": fallbacks,
        }
        if not running:
            return {
                "id": "agh",
                "title": "AdGuard Home DNS 服务",
                "status": "error",
                "latency_ms": latency_ms,
                "summary": f"AdGuard Home ({status.get('version') or '未知版本'}) 当前未处于运行状态",
                "details": details,
            }
        if not upstreams:
            return {
                "id": "agh",
                "title": "AdGuard Home DNS 服务",
                "status": "warn",
                "latency_ms": latency_ms,
                "summary": f"AdGuard Home ({status.get('version') or '未知版本'}) 运行中，但未配置上游 DNS",
                "details": details,
            }
        fb_note = f"，备用 {len(fallbacks)} 组" if fallbacks else "（未配置备用上游）"
        return {
            "id": "agh",
            "title": "AdGuard Home DNS 服务",
            "status": "ok",
            "latency_ms": latency_ms,
            "summary": f"AdGuard Home {status.get('version') or ''} 运行正常，上游 {len(upstreams)} 组{fb_note}",
            "details": details,
        }
    except asyncio.TimeoutError:
        latency_ms = int((time.monotonic() - t0) * 1000)
        return {
            "id": "agh",
            "title": "AdGuard Home DNS 服务",
            "status": "error",
            "latency_ms": latency_ms,
            "summary": "AdGuard Home 健康检查超时",
            "details": {"configured": True, "reachable": False, "error": "timeout"},
        }
    except Exception as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        return {
            "id": "agh",
            "title": "AdGuard Home DNS 服务",
            "status": "error",
            "latency_ms": latency_ms,
            "summary": f"AdGuard Home 检查异常：{exc}",
            "details": {"configured": True, "reachable": False, "error": str(exc)},
        }


async def _check_dns_realip(
    settings: Settings,
    agh_client: AGHClient,
    runtime_settings: Any = None,
) -> dict[str, Any]:
    t0 = time.monotonic()
    deployment_mode = runtime_settings.deployment_mode() if runtime_settings is not None else "pbr_router"
    dns_server = _infer_dns_server(settings, agh_client, runtime_settings=runtime_settings)
    if deployment_mode == "client_only" and not agh_client.is_configured() and not dns_server:
        return {
            "id": "dns_realip",
            "title": "RealIP DNS 纯净度校验",
            "status": "skipped",
            "latency_ms": 0,
            "summary": "当前为纯客户端订阅模式且未配置 AdGuard Home / 自定义 DNS 探针，已跳过",
            "details": {"deployment_mode": deployment_mode, "dns_server": ""},
        }
    domestic_domain = (
        runtime_settings.diag_domestic_domain() if runtime_settings is not None else settings.diag_domestic_domain
    )
    overseas_domain = (
        runtime_settings.diag_overseas_domain() if runtime_settings is not None else settings.diag_overseas_domain
    )
    samples = [
        ("domestic", domestic_domain),
        ("overseas", overseas_domain),
    ]

    async def _probe_domain(kind: str, domain: str) -> dict[str, Any]:
        p0 = time.monotonic()
        try:
            ips = await resolve_domain_ipv4(domain, dns_server=dns_server, timeout=3.0)
            p_ms = int((time.monotonic() - p0) * 1000)
            fake_ips = [ip for ip in ips if is_fakeip(ip)]
            real_ips = [ip for ip in ips if not is_fakeip(ip)]
            return {
                "kind": kind,
                "domain": domain,
                "ips": ips,
                "real_ips": real_ips,
                "fake_ips": fake_ips,
                "latency_ms": p_ms,
                "error": None if ips else "未返回 A 记录",
            }
        except Exception as exc:
            p_ms = int((time.monotonic() - p0) * 1000)
            return {
                "kind": kind,
                "domain": domain,
                "ips": [],
                "real_ips": [],
                "fake_ips": [],
                "latency_ms": p_ms,
                "error": str(exc) or exc.__class__.__name__,
            }

    results = list(await asyncio.gather(*(_probe_domain(k, d) for k, d in samples)))
    latency_ms = int((time.monotonic() - t0) * 1000)

    all_fake: list[str] = []
    ok_real = 0
    for item in results:
        all_fake.extend(item["fake_ips"])
        if item["real_ips"] and not item["fake_ips"]:
            ok_real += 1

    details = {
        "dns_server": dns_server or "system-resolver",
        "results": results,
    }

    if all_fake:
        return {
            "id": "dns_realip",
            "title": "RealIP DNS 纯净度校验",
            "status": "error",
            "latency_ms": latency_ms,
            "summary": f"检测到 FakeIP 地址（{', '.join(all_fake[:4])}），不符合 RealIP-first 架构预期",
            "details": details,
        }
    if ok_real == len(samples):
        return {
            "id": "dns_realip",
            "title": "RealIP DNS 纯净度校验",
            "status": "ok",
            "latency_ms": latency_ms,
            "summary": f"国内与海外样本域名均返回真实 IPv4 地址（{ok_real}/{len(samples)} 通过，无 FakeIP 污染）",
            "details": details,
        }
    if ok_real > 0:
        failed = [r["domain"] for r in results if not r["real_ips"]]
        return {
            "id": "dns_realip",
            "title": "RealIP DNS 纯净度校验",
            "status": "warn",
            "latency_ms": latency_ms,
            "summary": f"部分样本解析失败（{', '.join(failed)}），已解析样本均为真实 IPv4",
            "details": details,
        }
    return {
        "id": "dns_realip",
        "title": "RealIP DNS 纯净度校验",
        "status": "error",
        "latency_ms": latency_ms,
        "summary": "国内与海外样本域名均无法解析出 IPv4 地址",
        "details": details,
    }


async def _check_gateway_proxy(
    driver: GatewayDriver,
    store: Any,
    runtime_settings: Any = None,
    delay_test_url: str = DEFAULT_DELAY_TEST_URL,
) -> dict[str, Any]:
    t0 = time.monotonic()
    deployment_mode = runtime_settings.deployment_mode() if runtime_settings is not None else driver.deployment_mode
    if deployment_mode == "client_only":
        return {
            "id": "gateway_proxy",
            "title": "网关代理核心与链路延迟",
            "status": "skipped",
            "latency_ms": 0,
            "summary": "当前为纯客户端订阅模式，已跳过代理网关检测（可在「系统设置」中随时切换模式）",
            "details": {"driver": driver.driver_name, "deployment_mode": deployment_mode},
        }
    if not driver.base_url:
        return {
            "id": "gateway_proxy",
            "title": "网关代理核心与链路延迟",
            "status": "skipped",
            "latency_ms": 0,
            "summary": "尚未配置代理网关 Clash API 地址（可在「系统设置」中配置），已跳过",
            "details": {"driver": driver.driver_name, "deployment_mode": deployment_mode, "configured": False},
        }
    secret = driver.get_clash_secret()
    try:
        async with httpx.AsyncClient(timeout=4.5, trust_env=False) as client:
            ver_data, prx_data = await asyncio.gather(
                driver.get_version(client=client),
                driver.get_proxies(client=client),
            )
    except Exception as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        err = sanitize_secret(exc, secret)
        return {
            "id": "gateway_proxy",
            "title": "网关代理核心与链路延迟",
            "status": "error",
            "latency_ms": latency_ms,
            "summary": f"无法连接网关 Clash API：{err}",
            "details": {"driver": driver.driver_name, "error": err},
        }

    version_str = str(ver_data.get("version") or "").strip()
    lower_ver = version_str.lower()
    if "sing-box" in lower_ver:
        core_name = "sing-box"
    elif "mihomo" in lower_ver or bool(ver_data.get("meta")):
        core_name = "Mihomo"
    else:
        core_name = "sing-box / Mihomo"

    proxies_map = prx_data.get("proxies") if isinstance(prx_data.get("proxies"), dict) else {}
    try:
        policy = store.read_draft_policy() if store is not None else {}
    except Exception:
        policy = {}

    targets = _pick_primary_proxy_targets(proxies_map, policy, max_targets=3)
    probes: list[dict[str, Any]] = []
    if targets:
        async with httpx.AsyncClient(timeout=4.5, trust_env=False) as client:
            async def _probe_target(group_name: str, leaf: str) -> dict[str, Any]:
                res = await driver.test_proxy_delay(leaf, url=delay_test_url, timeout_ms=3500, client=client)
                return {
                    "group": group_name,
                    "target": leaf,
                    "delay_ms": res.get("delay_ms"),
                    "error": res.get("error"),
                }

            probes = list(await asyncio.gather(*(_probe_target(g, l) for g, l in targets)))

    latency_ms = int((time.monotonic() - t0) * 1000)
    ok_probes = [p for p in probes if p.get("delay_ms") is not None]
    details = {
        "driver": driver.driver_name,
        "core": core_name,
        "version": version_str or "未知",
        "groups_checked": len(probes),
        "probes": probes,
    }

    if not probes:
        return {
            "id": "gateway_proxy",
            "title": "网关代理核心与链路延迟",
            "status": "warn",
            "latency_ms": latency_ms,
            "summary": f"{core_name} ({version_str or '在线'}) API 可达，但未发现可测速的活动代理节点",
            "details": details,
        }
    if len(ok_probes) == len(probes):
        avg_d = int(sum(int(p["delay_ms"]) for p in ok_probes) / len(ok_probes))
        return {
            "id": "gateway_proxy",
            "title": "网关代理核心与链路延迟",
            "status": "ok",
            "latency_ms": latency_ms,
            "summary": f"{core_name} ({version_str or '在线'}) 运行正常，{len(ok_probes)}/{len(probes)} 主代理组可达（均值 {avg_d}ms）",
            "details": details,
        }
    if ok_probes:
        return {
            "id": "gateway_proxy",
            "title": "网关代理核心与链路延迟",
            "status": "warn",
            "latency_ms": latency_ms,
            "summary": f"{core_name} ({version_str or '在线'}) 在线，但仅 {len(ok_probes)}/{len(probes)} 个主代理组测速成功",
            "details": details,
        }
    return {
        "id": "gateway_proxy",
        "title": "网关代理核心与链路延迟",
        "status": "error",
        "latency_ms": latency_ms,
        "summary": f"{core_name} ({version_str or '在线'}) API 可达，但全部 {len(probes)} 个主代理组测速均超时失败",
        "details": details,
    }


def _eval_send_redirects_disabled(dataplane: dict[str, Any], sysctls: dict[str, Any]) -> bool | None:
    explicit = dataplane.get("send_redirects_disabled")
    if isinstance(explicit, bool):
        return explicit
    sr_all = sysctls.get("send_redirects_all")
    sr_lan = sysctls.get("send_redirects_lan")
    if sr_all is None and sr_lan is None:
        return None
    return (sr_all is None or sr_all == 0) and (sr_lan is None or sr_lan == 0)


def _describe_native_dataplane(
    proxy_engine: str,
    dataplane: dict[str, Any],
    send_redirects_disabled: bool | None,
) -> str:
    parts: list[str] = []
    if proxy_engine == "tun":
        tun_ok = bool(dataplane.get("tun_iface_up"))
        parts.append("TUN 接口已就绪" if tun_ok else "TUN 接口未就绪")
        if dataplane.get("tun_table_present") and dataplane.get("tun_rule_present"):
            parts.append("policygate_tun/table 101 规则正常")
    else:
        tp_tbl = bool(dataplane.get("tproxy_table_present"))
        tp_rule = bool(dataplane.get("tproxy_rule_present"))
        if tp_tbl and tp_rule:
            pkts = dataplane.get("tproxy_packets")
            pkt_note = f"（命中 {pkts} 包）" if isinstance(pkts, int) and pkts > 0 else ""
            parts.append(f"TProxy 规则正常{pkt_note}")
        else:
            parts.append(f"TProxy 规则缺失（table={tp_tbl}, rule={tp_rule}）")
    if send_redirects_disabled is True:
        parts.append("send_redirects=0")
    elif send_redirects_disabled is False:
        parts.append("send_redirects 未关闭")
    return "，".join(parts)


def _normalize_native_pbr_result(res: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    raw_status = str(res.get("status") or "warn").lower()
    raw_summary = str(res.get("summary") or "")
    details = dict(res.get("details") or {})

    if raw_status == "error":
        return "error", raw_summary or "原生网关数据面诊断探测失败", details

    network_mode = str(details.get("network_mode") or "").strip().lower()
    proxy_engine = str(details.get("proxy_engine") or "tproxy").strip().lower()
    dataplane = details.get("dataplane") if isinstance(details.get("dataplane"), dict) else {}
    sysctls = details.get("sysctls") if isinstance(details.get("sysctls"), dict) else {}

    # Unconfigured / client_only skip without dataplane payload
    if not network_mode and not dataplane:
        return raw_status, raw_summary, details

    dp_status = str(dataplane.get("status") or "").strip().lower()
    dp_summary = str(dataplane.get("summary") or "").strip()
    pbr_status = str(details.get("pbr_return_status") or raw_status).strip().lower()
    send_redir_disabled = _eval_send_redirects_disabled(dataplane, sysctls)
    details["send_redirects_disabled"] = send_redir_disabled
    details["pbr_return_status"] = pbr_status
    dp_desc = _describe_native_dataplane(proxy_engine, dataplane, send_redir_disabled)

    if network_mode == "none":
        return (
            "skipped",
            "原生网关处于 none 模式，已跳过 PBR 对称回程与透明代理数据面检查",
            details,
        )

    if network_mode == "side_router":
        if dp_status == "error":
            return (
                "error",
                f"当前为旁路由模式（side_router），已跳过 PBR 对称回程；但数据面异常（{dp_summary or dp_desc}）",
                details,
            )
        if dp_status == "warn" or send_redir_disabled is False:
            reason = dp_summary or dp_desc
            return (
                "warn",
                f"当前为旁路由模式（side_router），已跳过 PBR 对称回程；但数据面告警：{dp_desc}"
                + (f"（{reason}）" if reason and reason != dp_desc else ""),
                details,
            )
        return (
            "skipped",
            f"当前为旁路由模式（side_router），已跳过 PBR 对称回程检查；数据面状态：{dp_desc}",
            details,
        )

    # Default: pbr_return mode (evaluates both PBR symmetric return and dataplane TProxy/TUN)
    if pbr_status == "error" or dp_status == "error":
        return (
            "error",
            f"原生网关 PBR/数据面异常：{raw_summary or dp_summary or dp_desc}",
            details,
        )
    if pbr_status == "warn" and dp_status == "warn":
        return (
            "warn",
            f"PBR 回程与数据面均存在告警：{raw_summary}；{dp_desc}",
            details,
        )
    if pbr_status == "warn":
        return (
            "warn",
            f"PBR 对称回程告警（{raw_summary}）；数据面：{dp_desc}",
            details,
        )
    if dp_status == "warn":
        return (
            "warn",
            f"PBR 对称回程正常，但透明代理数据面告警：{dp_desc}" + (f"（{dp_summary}）" if dp_summary else ""),
            details,
        )
    if pbr_status == "ok":
        return (
            "ok",
            f"原生网关 PBR 对称回程与数据面正常（{dp_desc}）",
            details,
        )
    return pbr_status or raw_status, raw_summary, details


async def _check_pbr_return(driver: GatewayDriver) -> dict[str, Any]:
    t0 = time.monotonic()
    is_native = driver.driver_name == "native_agent"
    title = "网关数据面与对称回程 (PBR / TProxy)" if is_native else "对称回程 (PBR Return) 状态"
    try:
        res = await asyncio.wait_for(asyncio.to_thread(driver.probe_pbr_return), timeout=7.0)
        latency_ms = int((time.monotonic() - t0) * 1000)
        if is_native:
            status, summary, details = _normalize_native_pbr_result(res)
        else:
            status = res.get("status", "warn")
            summary = res.get("summary", "")
            details = res.get("details") or {}
        return {
            "id": "pbr_return",
            "title": title,
            "status": status,
            "latency_ms": latency_ms,
            "summary": summary,
            "details": details,
        }
    except asyncio.TimeoutError:
        latency_ms = int((time.monotonic() - t0) * 1000)
        return {
            "id": "pbr_return",
            "title": title,
            "status": "error",
            "latency_ms": latency_ms,
            "summary": "对称回程状态探测超时",
            "details": {"driver": driver.driver_name, "error": "timeout"},
        }
    except Exception as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        return {
            "id": "pbr_return",
            "title": title,
            "status": "error",
            "latency_ms": latency_ms,
            "summary": f"对称回程探测异常：{exc}",
            "details": {"driver": driver.driver_name, "error": str(exc)},
        }


async def _check_conn_agents(settings: Settings, runtime_settings: Any = None) -> dict[str, Any]:
    t0 = time.monotonic()
    agents = runtime_settings.conn_agents_dict() if runtime_settings is not None else settings.conn_agents_dict()
    if not agents:
        return {
            "id": "conn_agents",
            "title": "容器归因代理 (conn-agent)",
            "status": "skipped",
            "latency_ms": 0,
            "summary": "未配置 conn-agent 容器归因节点，已跳过",
            "details": {"configured": 0, "hosts": []},
        }

    async with httpx.AsyncClient(timeout=4.0, trust_env=False) as client:
        async def _probe_one(ip: str, url: str) -> dict[str, Any]:
            p0 = time.monotonic()
            try:
                resp = await client.get(f"{url.rstrip('/')}/health")
                p_ms = int((time.monotonic() - p0) * 1000)
                if resp.status_code == 200:
                    data = resp.json() if resp.content else {}
                    return {
                        "ip": ip,
                        "url": url,
                        "online": True,
                        "latency_ms": p_ms,
                        "host_label": str(data.get("host_label") or ip) if isinstance(data, dict) else ip,
                        "containers_count": int(data.get("containers_count") or 0) if isinstance(data, dict) else 0,
                        "ctnetlink_ok": bool(data.get("ctnetlink_ok", False)) if isinstance(data, dict) else False,
                        "error": None,
                    }
                return {
                    "ip": ip,
                    "url": url,
                    "online": False,
                    "latency_ms": p_ms,
                    "host_label": ip,
                    "containers_count": 0,
                    "ctnetlink_ok": False,
                    "error": f"HTTP {resp.status_code}",
                }
            except Exception as exc:
                p_ms = int((time.monotonic() - p0) * 1000)
                return {
                    "ip": ip,
                    "url": url,
                    "online": False,
                    "latency_ms": p_ms,
                    "host_label": ip,
                    "containers_count": 0,
                    "ctnetlink_ok": False,
                    "error": str(exc) or exc.__class__.__name__,
                }

        hosts = list(await asyncio.gather(*(_probe_one(ip, url) for ip, url in agents.items())))

    latency_ms = int((time.monotonic() - t0) * 1000)
    online_count = sum(1 for h in hosts if h["online"])
    details = {"configured": len(hosts), "online": online_count, "hosts": hosts}

    if online_count == len(hosts):
        return {
            "id": "conn_agents",
            "title": "容器归因代理 (conn-agent)",
            "status": "ok",
            "latency_ms": latency_ms,
            "summary": f"全部 {online_count}/{len(hosts)} 台 conn-agent 节点在线",
            "details": details,
        }
    if online_count > 0:
        return {
            "id": "conn_agents",
            "title": "容器归因代理 (conn-agent)",
            "status": "warn",
            "latency_ms": latency_ms,
            "summary": f"仅 {online_count}/{len(hosts)} 台 conn-agent 节点在线",
            "details": details,
        }
    return {
        "id": "conn_agents",
        "title": "容器归因代理 (conn-agent)",
        "status": "error",
        "latency_ms": latency_ms,
        "summary": f"全部 {len(hosts)} 台 conn-agent 节点均不可达",
        "details": details,
    }


async def run_chain_diagnostics(
    *,
    settings: Settings,
    store: Any,
    gateway_driver: GatewayDriver,
    agh_client: AGHClient,
    device_registry: Any,
    runtime_settings: Any = None,
) -> dict[str, Any]:
    """Execute all 5 read-only diagnostic probes concurrently and aggregate overall verdict."""
    t0 = time.monotonic()
    deployment_mode = (
        runtime_settings.deployment_mode()
        if runtime_settings is not None
        else getattr(gateway_driver, "deployment_mode", "pbr_router")
    )
    checks = list(
        await asyncio.gather(
            _check_agh(agh_client, device_registry),
            _check_dns_realip(settings, agh_client, runtime_settings=runtime_settings),
            _check_gateway_proxy(
                gateway_driver, store, runtime_settings=runtime_settings, delay_test_url=settings.delay_test_url
            ),
            _check_pbr_return(gateway_driver),
            _check_conn_agents(settings, runtime_settings=runtime_settings),
        )
    )
    total_latency_ms = int((time.monotonic() - t0) * 1000)

    statuses = {c["status"] for c in checks}
    if "error" in statuses:
        overall = "error"
    elif "warn" in statuses:
        overall = "warn"
    else:
        overall = "ok"

    cached_ra: dict[str, Any] | None = None
    if store is not None and hasattr(store, "remote_access"):
        try:
            cached_ra = store.remote_access.build_cached_diagnostics_summary()
        except Exception:
            cached_ra = None

    return {
        "status": overall,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "total_latency_ms": total_latency_ms,
        "driver": gateway_driver.driver_name,
        "deployment_mode": deployment_mode,
        "checks": checks,
        "remote_access": cached_ra,
    }
