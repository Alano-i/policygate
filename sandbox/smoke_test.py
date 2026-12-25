#!/usr/bin/env python3
"""Automated End-to-End Smoke Suite for PolicyGate Four-Matrix Isolated Sandbox.

Supports:
  - --mode lite|full|side-router
  - --driver native_agent|legacy_ssh

Uses pure Python 3 stdlib (zero host pip dependencies required) so it runs identically
on macOS, Linux, and minimal container hosts.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SANDBOX_SUB_TOKEN = "sandbox-local-sub-token"
FAKEIP_NETS = (
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("28.0.0.0/8"),
)
SENSITIVE_MOCK_SECRETS = (
    "sandbox-trojan-pass",
    "sandbox-ss-pass",
    "sandbox-hy2-pass",
    "sandbox-tuic-pass",
    "sandbox-anytls-pass",
    "11111111-2222-3333-4444-555555555555",
    "22222222-3333-4444-5555-666666666666",
    "33333333-4444-5555-6666-777777777777",
)

_UDS_HELPER_SCRIPT = r"""
import http.client
import json
import socket
import sys

req = json.loads(sys.stdin.read())
sock_path = req["socket"]
method = req["method"]
path = req["path"]
headers = req.get("headers") or {}
body = req.get("body")
timeout = float(req.get("timeout", 15.0))
sse_max_events = int(req.get("sse_max_events", 0))

class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, unix_socket, timeout=15.0):
        super().__init__("gateway-ctl.local", timeout=timeout)
        self.unix_socket = unix_socket

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.unix_socket)

conn = UnixHTTPConnection(sock_path, timeout=timeout)
try:
    payload = None
    if body is not None:
        payload = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=payload, headers=headers)
    resp = conn.getresponse()
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    if sse_max_events > 0:
        lines = []
        events_seen = 0
        while events_seen < sse_max_events:
            line = resp.readline()
            if not line:
                break
            decoded = line.decode("utf-8", errors="replace").rstrip("\r\n")
            lines.append(decoded)
            if decoded.startswith("data:"):
                events_seen += 1
        out_body = "\n".join(lines)
    else:
        out_body = resp.read().decode("utf-8", errors="replace")
    print(json.dumps({"status": resp.status, "headers": resp_headers, "body": out_body}))
finally:
    conn.close()
"""


def is_fakeip(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except ValueError:
        return False
    return any(addr in net for net in FAKEIP_NETS)


class SmokeRunner:
    def __init__(self, base_url: str, mode: str, driver: str, runtime_dir: Path) -> None:
        self.base_url = base_url.rstrip("/")
        self.mode = mode
        self.driver = driver
        self.runtime_dir = runtime_dir
        self.repo_root = Path(__file__).resolve().parent.parent
        self.results: list[tuple[str, bool, str]] = []
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def check(self, name: str, fn) -> None:
        t0 = time.monotonic()
        try:
            detail = fn() or "ok"
            ms = int((time.monotonic() - t0) * 1000)
            self.results.append((name, True, f"{detail} ({ms}ms)"))
            print(f"[PASS] {name}: {detail} ({ms}ms)")
        except Exception as exc:
            ms = int((time.monotonic() - t0) * 1000)
            self.results.append((name, False, f"{exc} ({ms}ms)"))
            print(f"[FAIL] {name}: {exc} ({ms}ms)")

    def http_request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any | None = None,
        timeout: float = 20.0,
    ) -> tuple[int, dict[str, str], bytes]:
        url = f"{self.base_url}{path}"
        data = None
        headers = {"Accept": "*/*"}
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, hdrs, resp.read()
        except urllib.error.HTTPError as err:
            hdrs = {k.lower(): v for k, v in err.headers.items()}
            return err.code, hdrs, err.read()

    def http_json(
        self,
        method: str,
        path: str,
        *,
        json_body: Any | None = None,
        timeout: float = 20.0,
        expect_status: int = 200,
    ) -> Any:
        status, _, raw = self.http_request(method, path, json_body=json_body, timeout=timeout)
        if status != expect_status:
            raise AssertionError(
                f"{method} {path} expected HTTP {expect_status}, got {status}: {raw.decode('utf-8', errors='replace')[:300]}"
            )
        return json.loads(raw.decode("utf-8"))

    def http_sse_result(
        self,
        path: str,
        payload: dict[str, Any],
        *,
        timeout: float = 90.0,
    ) -> dict[str, Any]:
        status, _, raw = self.http_request("POST", path, json_body=payload, timeout=timeout)
        if status != 200:
            raise AssertionError(f"POST {path} returned HTTP {status}: {raw.decode('utf-8', errors='replace')[:300]}")
        text = raw.decode("utf-8", errors="replace")
        current_event = ""
        final_result: dict[str, Any] | None = None
        for line in text.splitlines():
            if line.startswith("event:"):
                current_event = line.split(":", 1)[1].strip()
            elif line.startswith("data:") and current_event == "result":
                final_result = json.loads(line.split(":", 1)[1].strip())
        if final_result is None:
            raise AssertionError(f"SSE stream from {path} did not emit a 'result' event")
        return final_result

    def docker_exec(
        self,
        container: str,
        cmd: list[str],
        *,
        timeout: float = 15.0,
        stdin_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["docker", "exec", "-i" if stdin_text is not None else "-t" if False else "", container, *cmd]
            if stdin_text is not None
            else ["docker", "exec", container, *cmd],
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def docker_inspect(self, container: str) -> dict[str, Any]:
        proc = subprocess.run(
            ["docker", "inspect", container],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(f"docker inspect {container} failed: {proc.stderr.strip()}")
        data = json.loads(proc.stdout)
        return data[0] if data else {}

    def read_ctl_token(self) -> str:
        tok_path = self.runtime_dir / "policygate" / "secrets" / "gateway-ctl.token"
        if not tok_path.is_file():
            raise AssertionError(f"gateway-ctl token file not found at {tok_path}")
        tok = tok_path.read_text(encoding="utf-8").strip()
        if not tok:
            raise AssertionError("gateway-ctl token file is empty")
        return tok

    def uds_request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        json_body: Any | None = None,
        timeout: float = 20.0,
        sse_max_events: int = 0,
    ) -> tuple[int, dict[str, str], str]:
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        req_payload = {
            "socket": "/run/policygate/gateway-ctl.sock",
            "method": method,
            "path": path,
            "headers": headers,
            "body": json_body,
            "timeout": timeout,
            "sse_max_events": sse_max_events,
        }
        # Use the existing fixture image with only the panel's socket volume.
        mounts = self.docker_inspect("sandbox-policygate")["Mounts"]
        volume = next(m["Name"] for m in mounts if m["Destination"] == "/run/policygate")
        proc = subprocess.run(
            ["docker", "run", "--rm", "-i", "--network", "none", "--cap-drop", "ALL",
             "-v", f"{volume}:/run/policygate:ro", "policygate-sandbox-mock-services:local",
             "python3", "-c", _UDS_HELPER_SCRIPT],
            input=json.dumps(req_payload),
            capture_output=True,
            text=True,
            timeout=timeout + 5.0,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"UDS helper failed ({method} {path}): rc={proc.returncode}, stderr={proc.stderr.strip()[:300]}"
            )
        parsed = json.loads(proc.stdout)
        return int(parsed["status"]), parsed.get("headers") or {}, str(parsed.get("body") or "")

    def uds_json(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        json_body: Any | None = None,
        timeout: float = 20.0,
    ) -> tuple[int, Any]:
        status, _, body = self.uds_request(
            method,
            path,
            token=token,
            json_body=json_body,
            timeout=timeout,
        )
        try:
            data = json.loads(body) if body else {}
        except json.JSONDecodeError:
            data = {"raw": body}
        return status, data

    # ---------------- 1. Core HTTP & UI Endpoints ----------------

    def test_core_endpoints(self) -> str:
        for path in ("/health", "/", "/api/features"):
            status, _, body = self.http_request("GET", path)
            if status != 200:
                raise AssertionError(f"GET {path} returned HTTP {status}")
            if not body:
                raise AssertionError(f"GET {path} returned empty body")
        feats = self.http_json("GET", "/api/features")
        if not feats.get("gateway_configured") or not feats.get("conn_agents_configured"):
            raise AssertionError(f"Unexpected features flags: {feats}")
        if feats.get("gateway_driver") != self.driver:
            raise AssertionError(
                f"Expected features.gateway_driver={self.driver!r}, got {feats.get('gateway_driver')!r}"
            )
        return f"/health, /, /api/features HTTP 200 (driver={feats.get('gateway_driver')})"

    # ---------------- 2. AdGuard Home Setup & Live API ----------------

    def test_agh_in_panel_and_api(self) -> str:
        test_res = self.http_json(
            "POST",
            "/api/dns/config/test",
            json_body={
                "url": "http://172.28.10.3",
                "username": "admin",
                "password": "sandbox-pass",
                "timeout_seconds": 5.0,
            },
        )
        if not test_res.get("ok"):
            raise AssertionError(f"AGH config test failed: {test_res}")

        save_res = self.http_json(
            "PUT",
            "/api/dns/config",
            json_body={
                "url": "http://172.28.10.3",
                "username": "admin",
                "password": "sandbox-pass",
                "timeout_seconds": 5.0,
            },
        )
        if not save_res.get("configured"):
            raise AssertionError(f"AGH config save did not mark configured: {save_res}")

        agh_env = self.runtime_dir / "policygate" / "secrets" / "agh.env"
        if agh_env.exists():
            mode = stat.S_IMODE(agh_env.stat().st_mode)
            if mode != 0o600:
                raise AssertionError(f"Expected agh.env mode 0600, got {oct(mode)}")

        status_data = self.http_json("GET", "/api/dns/status")
        for key in ("configured", "reachable", "aaaa_disabled", "cache_optimistic"):
            if not status_data.get(key):
                raise AssertionError(f"AGH status missing/false {key}: {status_data}")

        rewrites = self.http_json("GET", "/api/dns/rewrites")
        items = rewrites.get("items") or []
        if not any(r.get("domain") == "sandbox.local" and r.get("answer") == "172.28.10.50" for r in items):
            raise AssertionError(f"Seeded rewrite sandbox.local -> 172.28.10.50 not found: {items}")

        tmp_domain = "temp-smoke.sandbox.local"
        self.http_json(
            "POST",
            "/api/dns/rewrites",
            json_body={"domain": tmp_domain, "answer": "172.28.10.50", "enabled": True},
        )
        after_add = self.http_json("GET", "/api/dns/rewrites").get("items") or []
        if not any(r.get("domain") == tmp_domain for r in after_add):
            raise AssertionError("Temporary rewrite was not added")
        self.http_json(
            "DELETE",
            "/api/dns/rewrites",
            json_body={"domain": tmp_domain, "answer": "172.28.10.50"},
        )
        after_del = self.http_json("GET", "/api/dns/rewrites").get("items") or []
        if any(r.get("domain") == tmp_domain for r in after_del):
            raise AssertionError("Temporary rewrite was not deleted")

        t0 = time.monotonic()
        qlog = self.http_json("GET", "/api/dns/querylog?response_status=blocked&mode=fast")
        elapsed = time.monotonic() - t0
        if elapsed >= 1.0:
            raise AssertionError(f"AGH fast querylog took {elapsed:.2f}s (>= 1.0s)")
        if "items" not in qlog:
            raise AssertionError(f"Unexpected querylog payload: {qlog}")

        return f"AGH {status_data.get('version')} configured (0600), rewrites CRUD ok, querylog {int(elapsed * 1000)}ms"

    # ---------------- 3. External Subscription + 3-Target Compile & Publish ----------------

    def test_subscription_compile_publish_and_sub_endpoints(self) -> str:
        existing = self.http_json("GET", "/api/subscriptions").get("subscriptions") or []
        for item in existing:
            if item.get("name") == "Sandbox Mock Provider" and item.get("id"):
                self.http_json("DELETE", f"/api/subscriptions/{item['id']}")

        raw_sub_url = "http://172.28.10.60:8090/sub/clash.yaml"
        created_resp = self.http_json(
            "POST",
            "/api/subscriptions",
            json_body={
                "name": "Sandbox Mock Provider",
                "url": raw_sub_url,
                "enabled": True,
                "user_agent": "clash-verge",
                "use_proxy": False,
                "sync_now": True,
            },
            timeout=30.0,
        )
        raw_json = json.dumps(created_resp, ensure_ascii=False)
        if "/sub/clash.yaml" in raw_json:
            raise AssertionError("Raw subscription URL leaked in POST /api/subscriptions response")

        sub = created_resp.get("subscription") or {}
        sub_id = sub.get("id")
        if not sub_id:
            raise AssertionError(f"Missing subscription id: {sub}")
        if not sub.get("url_masked", "").startswith("http://172.28.10.60:8090/"):
            raise AssertionError(f"Unexpected url_masked: {sub.get('url_masked')}")

        userinfo = sub.get("userinfo") or {}
        if userinfo.get("total") != 214748364800 or userinfo.get("download") != 42949672960:
            raise AssertionError(f"Subscription-Userinfo mismatch: {userinfo}")
        if int(sub.get("filtered_out_count") or 0) < 2:
            raise AssertionError(f"Expected >=2 banner info nodes filtered out, got: {sub}")

        nodes_resp = self.http_json("GET", f"/api/subscriptions/{sub_id}/nodes")
        nodes_text = json.dumps(nodes_resp, ensure_ascii=False)
        for secret in SENSITIVE_MOCK_SECRETS:
            if secret in nodes_text:
                raise AssertionError(f"Credential leaked in /api/subscriptions/{sub_id}/nodes!")
        if "剩余流量" in nodes_text or "官网：" in nodes_text:
            raise AssertionError("Banner info node was not filtered out!")

        nodes = nodes_resp.get("nodes") or []
        if len(nodes) != 9:
            raise AssertionError(f"Expected 9 kept multi-protocol nodes, got {len(nodes)}")
        by_type = {n.get("type"): n for n in nodes}
        for proto in ("trojan", "shadowsocks", "vmess", "hysteria2", "vless", "tuic", "anytls"):
            if proto not in by_type:
                raise AssertionError(f"Missing expected protocol '{proto}' in parsed nodes")
        for proto in ("trojan", "shadowsocks", "vmess", "hysteria2", "vless", "anytls"):
            compat = by_type[proto].get("client_compat") or {}
            if not (compat.get("singbox") and compat.get("clash") and compat.get("surge")):
                raise AssertionError(f"Expected 3-target client_compat for {proto}, got {compat}")
        for proto in ("tuic",):
            compat = by_type[proto].get("client_compat") or {}
            if not (compat.get("singbox") and compat.get("clash") and compat.get("surge") is False):
                raise AssertionError(f"Expected Surge-incompatible client_compat for {proto}, got {compat}")

        preview_res = self.http_sse_result(
            "/api/publish/preview",
            {"check_remote": False, "check_router": True},
        )
        if not preview_res.get("passed"):
            raise AssertionError(f"Publish preview failed: {preview_res.get('errors')}")

        apply_payload: dict[str, Any] = {
            "message": "Sandbox smoke publish",
            "check_remote": False,
            "check_router": True,
        }
        if self.driver == "native_agent":
            apply_payload["reload_gateway"] = True
        else:
            apply_payload["reload_momo"] = True

        apply_res = self.http_sse_result("/api/publish/apply", apply_payload)
        if not apply_res.get("passed") or not apply_res.get("applied") or not apply_res.get("gateway_reloaded"):
            raise AssertionError(f"Publish apply/reload failed: {apply_res}")
        if not apply_res.get("momo_reloaded"):
            raise AssertionError(f"Expected backward-compatible momo_reloaded=True: {apply_res}")

        st_sb, _, raw_sb = self.http_request("GET", f"/sub?token={SANDBOX_SUB_TOKEN}&target=singbox")
        if st_sb != 200:
            raise AssertionError(f"/sub target=singbox returned HTTP {st_sb}")
        sb_cfg = json.loads(raw_sb.decode("utf-8"))
        sb_tags = {o.get("tag") for o in sb_cfg.get("outbounds") or [] if isinstance(o, dict)}
        for expected_tag in ("🇭🇰 HK-01 Trojan", "🇯🇵 JP-02 VLESS", "🇸🇬 SG-02 AnyTLS"):
            if expected_tag not in sb_tags:
                raise AssertionError(f"sing-box /sub missing node {expected_tag}")
        if self.driver == "native_agent":
            if (sb_cfg.get("route") or {}).get("default_mark") != 512:
                raise AssertionError(f"Expected route.default_mark=512 in native mode, got {sb_cfg.get('route')}")

        st_cl, _, raw_cl = self.http_request("GET", f"/sub?token={SANDBOX_SUB_TOKEN}&target=clash")
        if st_cl != 200:
            raise AssertionError(f"/sub target=clash returned HTTP {st_cl}")
        cl_text = raw_cl.decode("utf-8")
        for marker in ("proxies:", "proxy-groups:", "rules:", "HK-01 Trojan", "SG-02 AnyTLS"):
            if marker not in cl_text:
                raise AssertionError(f"Mihomo /sub missing expected marker '{marker}'")

        st_sg, _, raw_sg = self.http_request("GET", f"/sub?token={SANDBOX_SUB_TOKEN}&target=surge")
        if st_sg != 200:
            raise AssertionError(f"/sub target=surge returned HTTP {st_sg}")
        sg_text = raw_sg.decode("utf-8")
        for sec in ("[General]", "[Proxy]", "[Proxy Group]", "[Rule]"):
            if sec not in sg_text:
                raise AssertionError(f"Surge /sub missing section {sec}")

        proxy_lines: list[str] = []
        in_proxy = False
        for line in sg_text.splitlines():
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                in_proxy = stripped == "[Proxy]"
                continue
            if in_proxy and stripped and not stripped.startswith("#"):
                proxy_lines.append(stripped)
        bad_direct = [
            l for l in proxy_lines
            if "= direct" in l.lower()
            and not l.startswith("DIRECT ")
            and not l.startswith("DIRECT=")
            and not l.startswith("COMPATIBLE ")
            and not l.startswith("COMPATIBLE=")
        ]
        if bad_direct:
            raise AssertionError(f"Surge [Proxy] has forbidden '= direct' fallback: {bad_direct}")
        for unsupported in ("US-02 TUIC",):
            if any(unsupported in l for l in proxy_lines):
                raise AssertionError(f"Surge [Proxy] leaked unsupported protocol node: {unsupported}")
        if not any("JP-02 VLESS" in l and "= vless," in l and "username=" in l for l in proxy_lines):
            raise AssertionError(f"Surge [Proxy] missing expected VLESS node 'JP-02 VLESS': {proxy_lines}")
        if not any("SG-02 AnyTLS" in l and "= anytls," in l for l in proxy_lines):
            raise AssertionError(f"Surge [Proxy] missing expected AnyTLS node 'SG-02 AnyTLS': {proxy_lines}")

        for _ in range(20):
            try:
                prx = self.http_json("GET", "/api/clash/proxies", timeout=3.0)
                if "🇭🇰 HK-01 Trojan" in (prx.get("proxies") or {}):
                    break
            except Exception:
                pass
            time.sleep(0.5)
        else:
            raise AssertionError("Gateway did not load published sing-box config within 10s")

        reload_label = "UDS /v1/apply" if self.driver == "native_agent" else "SSH reload"
        return f"9 nodes (7 protocols), filtered {sub.get('filtered_out_count')} banners, 3-target + {reload_label} verified"

    # ---------------- 4. WebSocket Real-Time Logs ----------------

    def test_websocket_logs(self) -> str:
        parsed = urllib.parse.urlparse(self.base_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")

        req = (
            f"GET /api/runtime/logs/ws?level=info HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        ).encode("ascii")

        sock = socket.create_connection((host, port), timeout=5.0)
        try:
            sock.settimeout(5.0)
            sock.sendall(req)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            header_block = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            lines = header_block.splitlines()
            if not lines or "101" not in lines[0]:
                raise AssertionError(f"Expected HTTP 101 Switching Protocols, got: {lines[0] if lines else '<empty>'}")
            hdr_map = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    hdr_map[k.strip().lower()] = v.strip()
            if hdr_map.get("sec-websocket-accept") != expected_accept:
                raise AssertionError("Invalid Sec-WebSocket-Accept header")
        finally:
            sock.close()
        return "HTTP 101 Switching Protocols verified"

    # ---------------- 5. One-Click Chain Diagnostics ----------------

    def test_chain_diagnostics(self) -> str:
        res = self.http_json("POST", "/api/diagnostics/run", timeout=25.0)
        checks = {c["id"]: c for c in res.get("checks") or []}
        required_ok = ["agh", "dns_realip", "gateway_proxy", "conn_agents"]
        if self.mode == "full":
            required_ok.append("pbr_return")

        bad = []
        for cid in required_ok:
            c = checks.get(cid)
            if not c or c.get("status") != "ok":
                bad.append(f"{cid}={(c or {}).get('status')}: {(c or {}).get('summary')}")
        if bad:
            raise AssertionError("Diagnostics not all green: " + "; ".join(bad))

        if self.mode == "lite" and (checks.get("pbr_return") or {}).get("status") != "skipped":
            raise AssertionError(f"Expected pbr_return=skipped in lite mode, got {checks.get('pbr_return')}")

        if self.mode == "side-router":
            pbr_check = checks.get("pbr_return") or {}
            if pbr_check.get("status") != "skipped":
                raise AssertionError(f"Expected pbr_return=skipped in side-router mode, got {pbr_check}")
            details = pbr_check.get("details") or {}
            dp = details.get("dataplane") or {}
            if details.get("network_mode") != "side_router":
                raise AssertionError(f"Expected details.network_mode='side_router', got {details}")
            if dp.get("status") != "ok" or not dp.get("tproxy_table_present"):
                raise AssertionError(f"Expected healthy side_router TProxy dataplane, got {dp}")
            if details.get("send_redirects_disabled") is not True:
                raise AssertionError(f"Expected send_redirects_disabled=True in side-router mode, got {details}")

        if res.get("status") != "ok":
            raise AssertionError(f"Expected overall diagnostics status='ok', got {res.get('status')}: {checks}")

        dns_results = ((checks["dns_realip"].get("details") or {}).get("results")) or []
        for item in dns_results:
            if item.get("fake_ips") or not item.get("real_ips"):
                raise AssertionError(f"Unexpected dns_realip probe item: {item}")

        summary_str = ", ".join(
            f"{cid}={checks[cid]['status']}"
            for cid in ("agh", "dns_realip", "gateway_proxy", "pbr_return", "conn_agents")
        )
        return f"overall={res.get('status')} ({summary_str})"

    # ---------------- 6. Data-Plane Network-Layer Proofs (full + side-router) ----------------

    def test_dataplane_agh_rewrite_and_realip_dns(self) -> str:
        p1 = self.docker_exec("sandbox-client", ["dig", "+time=3", "+tries=1", "@172.28.10.3", "sandbox.local", "+short"])
        ans1 = [l.strip() for l in p1.stdout.splitlines() if l.strip()]
        if "172.28.10.50" not in ans1:
            raise AssertionError(f"AGH rewrite sandbox.local failed: rc={p1.returncode}, out={p1.stdout!r}, err={p1.stderr!r}")

        p2 = self.docker_exec("sandbox-client", ["dig", "+time=3", "+tries=1", "@172.28.10.3", "overseas.sandbox.test", "+short"])
        ans2 = [l.strip() for l in p2.stdout.splitlines() if l.strip()]
        if not ans2 or any(is_fakeip(ip) for ip in ans2):
            raise AssertionError(f"RealIP DNS overseas.sandbox.test failed: out={ans2}, err={p2.stderr!r}")

        return f"sandbox.local->{ans1[0]}, overseas.sandbox.test->{ans2[0]} (RealIP)"

    def test_dataplane_external_udp53_dstnat(self) -> str:
        proc = self.docker_exec(
            "sandbox-client",
            ["dig", "+time=4", "+tries=1", "@198.51.100.53", "overseas.sandbox.test"],
        )
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        if proc.returncode != 0:
            raise AssertionError(f"External UDP/53 dig failed (rc={proc.returncode}): {combined[:300]}")
        if "unexpected source" in combined.lower():
            raise AssertionError(f"Source-IP mismatch detected in external UDP/53 reply: {combined[:300]}")
        if "198.51.100.20" not in proc.stdout:
            raise AssertionError(f"Expected 198.51.100.20 in external UDP/53 reply: {proc.stdout[:300]}")
        table_label = "pbr_return dstnat" if self.mode == "full" else "side_router dstnat"
        return f"dig @198.51.100.53 -> 198.51.100.20 via {table_label} (0 source mismatch)"

    def test_dataplane_e2e_tproxy_and_attribution(self) -> str:
        curl_holder: dict[str, Any] = {}

        def _run_curl() -> None:
            proc = self.docker_exec(
                "sandbox-client",
                ["curl", "-fsS", "--max-time", "10", "http://echo.sandbox.test:8090/echo?delay_ms=2000"],
                timeout=15.0,
            )
            curl_holder["proc"] = proc

        t = threading.Thread(target=_run_curl, daemon=True)
        t.start()

        observed_conn: dict[str, Any] | None = None
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline and t.is_alive():
            try:
                data = self.http_json("GET", "/api/clash/connections", timeout=2.0)
                for conn in data.get("connections") or []:
                    meta = conn.get("metadata") or {}
                    src_ip = str(meta.get("sourceIP") or "")
                    host = str(meta.get("host") or "")
                    dst_ip = str(meta.get("destinationIP") or "")
                    if src_ip == "172.28.10.88" and (host == "echo.sandbox.test" or dst_ip == "198.51.100.60"):
                        observed_conn = conn
                        break
                if observed_conn is not None:
                    break
            except Exception:
                pass
            time.sleep(0.15)

        t.join(timeout=12.0)
        proc: subprocess.CompletedProcess[str] | None = curl_holder.get("proc")
        if proc is None or proc.returncode != 0:
            err_msg = "" if proc is None else f"rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}"
            raise AssertionError(f"End-to-end TProxy curl failed: {err_msg}")

        echo_json = json.loads(proc.stdout)
        if not echo_json.get("ok") or echo_json.get("remote_ip") != "172.28.10.61":
            raise AssertionError(
                f"Expected echo traffic to exit through sandbox-mock-proxy (172.28.10.61), got: {echo_json}"
            )

        if observed_conn is None:
            raise AssertionError(
                "Did not observe real client sourceIP 172.28.10.88 in /api/clash/connections during active TProxy flow"
            )
        chains = observed_conn.get("chains") or []
        if not chains or any(c in ("DIRECT", "全球直连", "🎯 全球直连") for c in chains):
            raise AssertionError(f"Expected encrypted proxy chain, got chains={chains}")

        return f"sourceIP=172.28.10.88 (no NAT), exit={echo_json['remote_ip']}, chains={chains}"

    def test_dataplane_agh_fallback_resilience(self) -> str:
        if self.driver == "native_agent":
            stop_proc = subprocess.run(
                ["docker", "stop", "-t", "10", "sandbox-gateway"],
                capture_output=True,
                text=True,
                timeout=20.0,
                check=False,
            )
            if stop_proc.returncode != 0:
                raise AssertionError(f"Failed to stop sandbox-gateway: {stop_proc.stderr}")
        else:
            stop_proc = self.docker_exec("sandbox-gateway", ["/usr/local/bin/gateway-reload", "stop"])
            if stop_proc.returncode != 0:
                raise AssertionError(f"Failed to stop sing-box in gateway: {stop_proc.stderr}")

        try:
            for _ in range(25):
                try:
                    st, _, _ = self.http_request("GET", "/api/clash/version", timeout=1.5)
                    if st >= 500:
                        break
                except Exception:
                    break
                time.sleep(0.2)

            uncached_domain = f"fallback-{int(time.time())}.sandbox.test"
            dig_proc = self.docker_exec(
                "sandbox-client",
                ["dig", "+time=6", "+tries=1", "@172.28.10.3", uncached_domain, "+short"],
            )
            ans = [l.strip() for l in dig_proc.stdout.splitlines() if l.strip()]
            if dig_proc.returncode != 0 or not ans or is_fakeip(ans[0]):
                raise AssertionError(
                    f"AGH fallback DNS failed for {uncached_domain}: rc={dig_proc.returncode}, out={dig_proc.stdout!r}, err={dig_proc.stderr!r}"
                )
        finally:
            if self.driver == "native_agent":
                subprocess.run(
                    ["docker", "start", "sandbox-gateway"],
                    capture_output=True,
                    text=True,
                    timeout=20.0,
                    check=False,
                )
            else:
                self.docker_exec("sandbox-gateway", ["/usr/local/bin/gateway-reload", "start"])

        recovered = False
        for _ in range(40):
            try:
                ver = self.http_json("GET", "/api/clash/version", timeout=2.0)
                if ver.get("version"):
                    if self.driver == "native_agent":
                        prx = self.http_json("GET", "/api/clash/proxies", timeout=2.0)
                        if "🇭🇰 HK-01 Trojan" in (prx.get("proxies") or {}):
                            recovered = True
                            break
                    else:
                        recovered = True
                        break
            except Exception:
                pass
            time.sleep(0.3)
        if not recovered:
            raise AssertionError("Gateway sing-box did not recover after restart")

        return f"uncached {uncached_domain}->{ans[0]} via fallback_dns while gateway down, then gateway recovered"

    # ---------------- 7. NativeAgentDriver Full Control Plane ----------------

    def test_native_control_plane(self) -> str:
        status = self.http_json("GET", "/api/status")
        gw = status.get("gateway") or {}
        caps = status.get("capabilities") or {}
        if gw.get("driver_name") != "native_agent":
            raise AssertionError(f"Expected gateway.driver_name='native_agent', got {gw}")
        if gw.get("ssh_available") is not False:
            raise AssertionError(f"Expected gateway.ssh_available=False, got {gw}")
        if gw.get("control_available") is not True:
            raise AssertionError(f"Expected gateway.control_available=True, got {gw}")
        if caps.get("gateway_control_available") is not True or caps.get("router_ssh_configured") is not False:
            raise AssertionError(f"Unexpected capabilities flags: {caps}")

        # Zero-SSH overlay detect via /v1/info
        detect = self.http_json("POST", "/api/settings/gateway/overlay/detect", json_body={})
        if not detect.get("ok") or detect.get("driver") != "native_agent":
            raise AssertionError(f"Zero-SSH overlay detect failed: {detect}")
        sb_ver = detect.get("singbox_version")
        sb_caps = detect.get("capabilities") or {}
        if not sb_ver or not isinstance(sb_caps, dict) or not sb_caps:
            raise AssertionError(f"Expected singbox_version and capabilities from /v1/info, got {detect}")
        if (
            detect.get("tproxy_port") != 7895
            or detect.get("dns_port") != 1053
            or detect.get("mixed_port") != 7890
            or detect.get("cache_file_path") != "/var/lib/policygate-gateway/cache.db"
        ):
            raise AssertionError(f"Detected overlay ports/cache mismatch: {detect}")

        # UDS Bearer authentication enforcement
        valid_token = self.read_ctl_token()
        st_no_auth, _ = self.uds_json("GET", "/v1/info", token=None)
        if st_no_auth != 401:
            raise AssertionError(f"Expected HTTP 401 for missing Bearer token on /v1/info, got {st_no_auth}")
        st_bad_auth, _ = self.uds_json("GET", "/v1/info", token="invalid-sandbox-token-0000")
        if st_bad_auth != 401:
            raise AssertionError(f"Expected HTTP 401 for wrong Bearer token on /v1/info, got {st_bad_auth}")
        st_ok, info_data = self.uds_json("GET", "/v1/info", token=valid_token)
        if st_ok != 200 or not (info_data.get("singbox") or {}).get("version"):
            raise AssertionError(f"Expected HTTP 200 with singbox.version for valid Bearer token, got {st_ok}: {info_data}")

        # /v1/logs snapshot & SSE streaming
        st_logs, logs_data = self.uds_json("GET", "/v1/logs?tail=20", token=valid_token)
        if st_logs != 200 or not logs_data.get("ok") or not (logs_data.get("entries") or []):
            raise AssertionError(f"Unexpected /v1/logs snapshot response ({st_logs}): {logs_data}")

        st_sse, sse_hdrs, sse_body = self.uds_request(
            "GET",
            "/v1/logs?tail=3&stream=sse",
            token=valid_token,
            timeout=10.0,
            sse_max_events=2,
        )
        if st_sse != 200 or "text/event-stream" not in (sse_hdrs.get("content-type") or ""):
            raise AssertionError(f"Unexpected /v1/logs SSE response: status={st_sse}, headers={sse_hdrs}")
        if "event: log" not in sse_body or "data:" not in sse_body:
            raise AssertionError(f"/v1/logs SSE did not emit log events: {sse_body[:250]}")

        return (
            f"driver=native_agent, ssh=False, detect=sing-box {sb_ver} "
            f"(ports 7895/1053/7890), UDS 401/200 auth & /v1/logs snapshot+SSE ok"
        )

    # ---------------- 8. Invalid Pre-Check Rejection + Runtime LKG Auto-Rollback ----------------

    def test_native_precheck_and_lkg_rollback(self) -> str:
        token = self.read_ctl_token()
        st_h0, h0 = self.uds_json("GET", "/v1/healthz", token=token)
        if st_h0 != 200 or not h0.get("ok"):
            raise AssertionError(f"Gateway not healthy before Case 8: {st_h0} {h0}")
        pid_before = int(((h0.get("singbox") or {}).get("pid")) or 0)
        if pid_before <= 0:
            raise AssertionError(f"Invalid sing-box PID before Case 8: {h0}")

        # 8a. Static syntax error -> 422 and running sing-box PID must remain unchanged
        st_bad, res_bad = self.uds_json(
            "POST",
            "/v1/apply",
            token=token,
            json_body={"config_json": "{ invalid json !!!", "commit_sha": "smoke-bad-json"},
        )
        if st_bad != 422 or res_bad.get("ok") is not False or res_bad.get("rolled_back") is not False:
            raise AssertionError(f"Expected 422 rejection for invalid JSON, got {st_bad}: {res_bad}")

        st_h1, h1 = self.uds_json("GET", "/v1/healthz", token=token)
        pid_after_422 = int(((h1.get("singbox") or {}).get("pid")) or 0)
        if st_h1 != 200 or pid_after_422 != pid_before:
            raise AssertionError(f"Running sing-box PID changed after 422 precheck: before={pid_before}, after={pid_after_422}")

        # 8b. Syntactically valid config that passes `sing-box check` but fails at runtime
        # (two inbounds binding the exact same port 127.0.0.1:17899 -> bind address already in use)
        crash_cfg = {
            "log": {"level": "info"},
            "inbounds": [
                {"type": "mixed", "tag": "conflict-a", "listen": "127.0.0.1", "listen_port": 17899},
                {"type": "mixed", "tag": "conflict-b", "listen": "127.0.0.1", "listen_port": 17899},
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "experimental": {
                "clash_api": {"external_controller": "0.0.0.0:9095", "secret": "sandbox-clash-secret"}
            },
        }
        st_crash, res_crash = self.uds_json(
            "POST",
            "/v1/apply",
            token=token,
            json_body={
                "config_json": json.dumps(crash_cfg),
                "commit_sha": "smoke-port-conflict",
                "verify_timeout_sec": 5,
            },
            timeout=25.0,
        )
        if res_crash.get("ok") is not False or res_crash.get("rolled_back") is not True:
            raise AssertionError(
                f"Expected runtime failure with ok=False and rolled_back=True, got HTTP {st_crash}: {res_crash}"
            )

        # Verify gateway automatically recovered to LKG and serves previously published proxy nodes within 5s
        recovered_proxies = False
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                prx = self.http_json("GET", "/api/clash/proxies", timeout=2.0)
                proxies_map = prx.get("proxies") or {}
                if "🇭🇰 HK-01 Trojan" in proxies_map and "🇸🇬 SG-02 AnyTLS" in proxies_map:
                    recovered_proxies = True
                    break
            except Exception:
                pass
            time.sleep(0.25)
        if not recovered_proxies:
            raise AssertionError("Gateway did not restore published LKG proxy nodes within 5s after rollback")

        st_h2, h2 = self.uds_json("GET", "/v1/healthz", token=token)
        if st_h2 != 200 or not h2.get("ok") or not (h2.get("singbox") or {}).get("clash_api_ready"):
            raise AssertionError(f"Gateway healthz not ready after LKG rollback: {st_h2} {h2}")
        pid_after_rb = int(((h2.get("singbox") or {}).get("pid")) or 0)

        return (
            f"invalid JSON -> 422 (PID {pid_before} unchanged); "
            f"port conflict -> HTTP {st_crash} ok=False rolled_back=True, LKG proxies restored (PID {pid_after_rb})"
        )

    # ---------------- 9. Zero-Downtime HTTP & DNS Stress Test While Panel Stops/Restarts ----------------

    def test_native_panel_restart_zero_downtime(self) -> str:
        token = self.read_ctl_token()
        gw_info_before = self.docker_inspect("sandbox-gateway")
        gw_container_pid_before = int(((gw_info_before.get("State") or {}).get("Pid")) or 0)
        st_h0, h0 = self.uds_json("GET", "/v1/healthz", token=token)
        if st_h0 != 200:
            raise AssertionError(f"Gateway healthz failed before panel stop test: {st_h0} {h0}")
        sb_pid_before = int(((h0.get("singbox") or {}).get("pid")) or 0)

        stop_event = threading.Event()
        lock = threading.Lock()
        stats: dict[str, Any] = {
            "http_total": 0,
            "http_ok": 0,
            "http_errors": [],
            "dns_total": 0,
            "dns_ok": 0,
            "dns_errors": [],
            "dns_fakeips": 0,
        }

        def _http_worker() -> None:
            while not stop_event.is_set():
                t0 = time.monotonic()
                proc = self.docker_exec(
                    "sandbox-client",
                    ["curl", "-fsS", "--max-time", "4", "http://echo.sandbox.test:8090/echo"],
                    timeout=6.0,
                )
                ok = False
                err_msg = ""
                if proc.returncode == 0:
                    try:
                        payload = json.loads(proc.stdout)
                        if payload.get("ok") and payload.get("remote_ip") == "172.28.10.61":
                            ok = True
                        else:
                            err_msg = f"unexpected echo payload: {payload}"
                    except Exception as exc:
                        err_msg = f"invalid json: {exc}"
                else:
                    err_msg = f"rc={proc.returncode} err={proc.stderr.strip()[:120]}"
                with lock:
                    stats["http_total"] += 1
                    if ok:
                        stats["http_ok"] += 1
                    else:
                        stats["http_errors"].append(err_msg)
                elapsed = time.monotonic() - t0
                if elapsed < 0.2:
                    stop_event.wait(0.2 - elapsed)

        def _dns_worker() -> None:
            seq = 0
            ts = int(time.time())
            while not stop_event.is_set():
                seq += 1
                t0 = time.monotonic()
                domain = f"panel-down-{seq}-{ts}.sandbox.test"
                proc = self.docker_exec(
                    "sandbox-client",
                    ["dig", "+time=3", "+tries=1", "@172.28.10.3", domain, "+short"],
                    timeout=6.0,
                )
                ans = [l.strip() for l in proc.stdout.splitlines() if l.strip()]
                ok = False
                fake = False
                err_msg = ""
                if proc.returncode == 0 and ans:
                    if any(is_fakeip(ip) for ip in ans):
                        fake = True
                        err_msg = f"FakeIP returned for {domain}: {ans}"
                    else:
                        try:
                            ipaddress.IPv4Address(ans[0])
                            ok = True
                        except ValueError:
                            err_msg = f"non-IPv4 answer for {domain}: {ans}"
                else:
                    err_msg = f"dig failed for {domain}: rc={proc.returncode} out={proc.stdout!r} err={proc.stderr.strip()[:120]}"
                with lock:
                    stats["dns_total"] += 1
                    if ok:
                        stats["dns_ok"] += 1
                    else:
                        stats["dns_errors"].append(err_msg)
                    if fake:
                        stats["dns_fakeips"] += 1
                elapsed = time.monotonic() - t0
                if elapsed < 0.2:
                    stop_event.wait(0.2 - elapsed)

        t_http = threading.Thread(target=_http_worker, daemon=True)
        t_dns = threading.Thread(target=_dns_worker, daemon=True)
        t_http.start()
        t_dns.start()

        try:
            time.sleep(1.0)
            # Stop panel completely for 6 seconds while dataplane stays under continuous load
            stop_p = subprocess.run(
                ["docker", "stop", "-t", "10", "sandbox-policygate"],
                capture_output=True,
                text=True,
                timeout=20.0,
                check=False,
            )
            if stop_p.returncode != 0:
                raise AssertionError(f"Failed to stop sandbox-policygate: {stop_p.stderr}")

            # Confirm panel is actually unreachable
            panel_down = False
            try:
                st_down, _, _ = self.http_request("GET", "/health", timeout=1.5)
                panel_down = st_down != 200
            except Exception:
                panel_down = True
            if not panel_down:
                raise AssertionError("Expected sandbox-policygate /health to be unreachable after docker stop")

            time.sleep(6.0)

            start_p = subprocess.run(
                ["docker", "start", "sandbox-policygate"],
                capture_output=True,
                text=True,
                timeout=20.0,
                check=False,
            )
            if start_p.returncode != 0:
                raise AssertionError(f"Failed to start sandbox-policygate: {start_p.stderr}")

            # Wait for panel /health & /api/status to recover
            panel_ready = False
            for _ in range(40):
                try:
                    st_up, _, _ = self.http_request("GET", "/health", timeout=2.0)
                    if st_up == 200:
                        panel_ready = True
                        break
                except Exception:
                    pass
                time.sleep(0.5)
            if not panel_ready:
                raise AssertionError("sandbox-policygate did not recover /health HTTP 200 within 20s")

            time.sleep(1.0)
        finally:
            stop_event.set()
            t_http.join(timeout=8.0)
            t_dns.join(timeout=8.0)
            # Safety net: ensure panel is running even if an earlier assertion raised
            subprocess.run(["docker", "start", "sandbox-policygate"], capture_output=True, text=True, check=False)

        gw_info_after = self.docker_inspect("sandbox-gateway")
        gw_container_pid_after = int(((gw_info_after.get("State") or {}).get("Pid")) or 0)
        st_h1, h1 = self.uds_json("GET", "/v1/healthz", token=token)
        sb_pid_after = int(((h1.get("singbox") or {}).get("pid")) or 0)

        if stats["http_total"] < 10:
            raise AssertionError(f"Too few HTTP probes executed during window: {stats['http_total']}")
        if stats["dns_total"] < 10:
            raise AssertionError(f"Too few DNS probes executed during window: {stats['dns_total']}")
        if stats["http_errors"]:
            raise AssertionError(
                f"HTTP failures during panel downtime ({len(stats['http_errors'])}/{stats['http_total']}): {stats['http_errors'][:3]}"
            )
        if stats["dns_errors"] or stats["dns_fakeips"] > 0:
            raise AssertionError(
                f"DNS failures during panel downtime ({len(stats['dns_errors'])}/{stats['dns_total']}, fakeips={stats['dns_fakeips']}): {stats['dns_errors'][:3]}"
            )
        if gw_container_pid_after != gw_container_pid_before:
            raise AssertionError(
                f"sandbox-gateway container PID changed during panel restart: {gw_container_pid_before} -> {gw_container_pid_after}"
            )
        if st_h1 != 200 or sb_pid_after != sb_pid_before:
            raise AssertionError(
                f"sing-box PID changed during panel restart: {sb_pid_before} -> {sb_pid_after}"
            )

        return (
            f"panel stopped 6s & restarted: HTTP {stats['http_ok']}/{stats['http_total']} (0 fail), "
            f"DNS {stats['dns_ok']}/{stats['dns_total']} (0 fail, 0 FakeIP), gateway PID {sb_pid_after} unchanged"
        )

    # ---------------- 10. Hot-Switch Gateway Driver Without Restarting Panel ----------------

    def test_native_hot_switch_driver(self) -> str:
        pg_before = self.docker_inspect("sandbox-policygate")
        pg_pid_before = int(((pg_before.get("State") or {}).get("Pid")) or 0)
        pg_started_before = str((pg_before.get("State") or {}).get("StartedAt") or "")

        orig_status = self.http_json("GET", "/api/status")
        orig_mode = str((orig_status.get("features") or {}).get("deployment_mode") or "pbr_router")
        if (orig_status.get("gateway") or {}).get("driver_name") != "native_agent":
            raise AssertionError(f"Expected initial driver native_agent, got {orig_status.get('gateway')}")

        try:
            # Hot switch native_agent -> legacy_ssh + side_router
            self.http_json(
                "PUT",
                "/api/settings",
                json_body={"gateway_driver": "legacy_ssh", "deployment_mode": "side_router"},
            )
            st_legacy = self.http_json("GET", "/api/status")
            if (st_legacy.get("gateway") or {}).get("driver_name") != "legacy_ssh":
                raise AssertionError(f"Driver did not hot-switch to legacy_ssh: {st_legacy.get('gateway')}")
            if (st_legacy.get("features") or {}).get("deployment_mode") != "side_router":
                raise AssertionError(f"deployment_mode did not hot-switch to side_router: {st_legacy.get('features')}")

            # Hot switch to client_only
            self.http_json("PUT", "/api/settings", json_body={"deployment_mode": "client_only"})
            st_client = self.http_json("GET", "/api/status")
            if (st_client.get("features") or {}).get("deployment_mode") != "client_only":
                raise AssertionError(f"deployment_mode did not hot-switch to client_only: {st_client.get('features')}")
            if (st_client.get("gateway") or {}).get("control_available") is not False:
                raise AssertionError(f"Expected control_available=False in client_only mode: {st_client.get('gateway')}")
            diag_client = self.http_json("POST", "/api/diagnostics/run", timeout=15.0)
            c_map = {c["id"]: c["status"] for c in diag_client.get("checks") or []}
            if c_map.get("gateway_proxy") != "skipped" or c_map.get("pbr_return") != "skipped":
                raise AssertionError(f"Expected gateway_proxy & pbr_return skipped in client_only: {c_map}")
        finally:
            # Restore native_agent + original deployment_mode
            self.http_json(
                "PUT",
                "/api/settings",
                json_body={"gateway_driver": "native_agent", "deployment_mode": orig_mode},
            )

        st_restored = self.http_json("GET", "/api/status")
        if (st_restored.get("gateway") or {}).get("driver_name") != "native_agent":
            raise AssertionError(f"Driver did not hot-switch back to native_agent: {st_restored.get('gateway')}")
        if (st_restored.get("gateway") or {}).get("control_available") is not True:
            raise AssertionError(f"Expected control_available=True after restore: {st_restored.get('gateway')}")

        pg_after = self.docker_inspect("sandbox-policygate")
        pg_pid_after = int(((pg_after.get("State") or {}).get("Pid")) or 0)
        pg_started_after = str((pg_after.get("State") or {}).get("StartedAt") or "")
        if pg_pid_after != pg_pid_before or pg_started_after != pg_started_before:
            raise AssertionError(
                f"panel container restarted during hot driver switch: pid {pg_pid_before}->{pg_pid_after}"
            )

        return f"native_agent -> legacy_ssh (side_router/client_only) -> native_agent ({orig_mode}), 0 restarts (PID {pg_pid_after})"

    # ---------------- 11. Kernel Upgrade Preflight + Dataplane Rules + Graceful Shutdown ----------------

    def test_native_upgrade_preflight_and_graceful_shutdown(self) -> str:
        # 11a. Verify panel least-privilege security boundary (`cap_drop: [ALL]`, no CapAdd)
        pg_inspect = self.docker_inspect("sandbox-policygate")
        hc = pg_inspect.get("HostConfig") or {}
        cap_drop = hc.get("CapDrop") or []
        cap_add = hc.get("CapAdd") or []
        if "ALL" not in [c.upper() for c in cap_drop] or cap_add:
            raise AssertionError(f"Expected panel cap_drop=[ALL] and empty CapAdd, got drop={cap_drop}, add={cap_add}")

        # 11b. Read-only kernel upgrade preflight via scripts/upgrade-gateway.sh --dry-run --skip-pull
        gw_inspect = self.docker_inspect("sandbox-gateway")
        state_vol = ""
        for m in gw_inspect.get("Mounts") or []:
            if m.get("Destination") == "/var/lib/policygate-gateway":
                state_vol = str(m.get("Name") or m.get("Source") or "")
                break
        if not state_vol:
            raise AssertionError("Could not locate /var/lib/policygate-gateway mount on sandbox-gateway")

        full_img = str(((gw_inspect.get("Config") or {}).get("Image")) or "policygate-sandbox-gateway-native:local")
        if ":" in full_img:
            img_repo, img_tag = full_img.rsplit(":", 1)
        else:
            img_repo, img_tag = full_img, "local"

        upgrade_script = self.repo_root / "scripts" / "upgrade-gateway.sh"
        preflight = subprocess.run(
            [
                str(upgrade_script),
                "--image",
                img_repo,
                "--target-tag",
                img_tag,
                "--state-volume",
                state_vol,
                "--dry-run",
                "--skip-pull",
            ],
            cwd=str(self.repo_root),
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
        if preflight.returncode != 0 or "Preflight sing-box check PASSED" not in (preflight.stdout + preflight.stderr):
            raise AssertionError(
                f"upgrade-gateway.sh --dry-run failed (rc={preflight.returncode}): "
                f"out={preflight.stdout[-300:]!r} err={preflight.stderr[-300:]!r}"
            )

        # 11c. Mode-specific nftables / ip rule / sysctl verification
        dp_summary = "mode=none"
        if self.mode in ("full", "side-router"):
            nft_proc = self.docker_exec("sandbox-gateway", ["nft", "list", "tables"])
            if nft_proc.returncode != 0:
                raise AssertionError(f"nft list tables failed: {nft_proc.stderr}")
            tables_out = nft_proc.stdout
            rule_proc = self.docker_exec("sandbox-gateway", ["ip", "-4", "rule", "show"])
            rules_out = rule_proc.stdout

            if self.mode == "full":
                if "policygate_pbr" not in tables_out or "policygate_tproxy" not in tables_out:
                    raise AssertionError(f"Expected policygate_pbr + policygate_tproxy in full mode, got:\n{tables_out}")
                if "lookup 100" not in rules_out or "lookup 90" not in rules_out:
                    raise AssertionError(f"Expected ip rules for table 100 & 90 in full mode, got:\n{rules_out}")
                dp_summary = "nft[policygate_pbr+policygate_tproxy], rules[90+100]"
            else:
                if "policygate_tproxy" not in tables_out:
                    raise AssertionError(f"Expected policygate_tproxy in side-router mode, got:\n{tables_out}")
                if "policygate_pbr" in tables_out:
                    raise AssertionError(f"Unexpected policygate_pbr in side-router mode:\n{tables_out}")
                if "lookup 100" not in rules_out or "lookup 90" in rules_out:
                    raise AssertionError(f"Expected table 100 only (no table 90) in side-router mode, got:\n{rules_out}")
                sr_all = self.docker_exec("sandbox-gateway", ["cat", "/proc/sys/net/ipv4/conf/all/send_redirects"]).stdout.strip()
                sr_eth0 = self.docker_exec("sandbox-gateway", ["cat", "/proc/sys/net/ipv4/conf/eth0/send_redirects"]).stdout.strip()
                if sr_all != "0" or sr_eth0 != "0":
                    raise AssertionError(f"Expected send_redirects=0 in side-router mode, got all={sr_all}, eth0={sr_eth0}")
                dp_summary = "nft[policygate_tproxy only], rule[100 only], send_redirects=0"

        # 11d. Graceful shutdown verification (SIGTERM -> exit 0 + UDS socket cleaned up)
        stop_proc = subprocess.run(
            ["docker", "stop", "-t", "15", "sandbox-gateway"],
            capture_output=True,
            text=True,
            timeout=25.0,
            check=False,
        )
        if stop_proc.returncode != 0:
            raise AssertionError(f"docker stop sandbox-gateway failed: {stop_proc.stderr}")

        try:
            stopped_info = self.docker_inspect("sandbox-gateway")
            state = stopped_info.get("State") or {}
            exit_code = int(state.get("ExitCode", -1))
            oom_killed = bool(state.get("OOMKilled", False))
            if exit_code != 0 or oom_killed:
                raise AssertionError(
                    f"Expected graceful exit code 0 (oom=False) for sandbox-gateway, got exit={exit_code}, oom={oom_killed}"
                )
            sock_chk = self.docker_exec("sandbox-policygate", ["sh", "-c", "test ! -e /run/policygate/gateway-ctl.sock"])
            if sock_chk.returncode != 0:
                raise AssertionError("Stale /run/policygate/gateway-ctl.sock was not removed on graceful gateway shutdown")
        finally:
            # Restart sandbox-gateway so sandbox returns to healthy state if left running
            subprocess.run(["docker", "start", "sandbox-gateway"], capture_output=True, text=True, check=False)

        # Wait for gateway recovery after graceful shutdown test
        for _ in range(30):
            try:
                ver = self.http_json("GET", "/api/clash/version", timeout=2.0)
                if ver.get("version"):
                    break
            except Exception:
                pass
            time.sleep(0.3)
        else:
            raise AssertionError("sandbox-gateway failed to come back up cleanly after graceful shutdown test")

        return f"preflight=0, panel cap_drop=ALL, {dp_summary}, graceful SIGTERM exit=0 & UDS cleaned"

    def run_all(self) -> int:
        print(f"=== PolicyGate Sandbox Smoke Suite (mode={self.mode}, driver={self.driver}, url={self.base_url}) ===")
        self.check("1. Core HTTP & UI endpoints", self.test_core_endpoints)
        self.check("2. AdGuard Home setup & live API", self.test_agh_in_panel_and_api)
        self.check("3. External subscription, 3-target compile, publish & /sub", self.test_subscription_compile_publish_and_sub_endpoints)
        self.check("4. WebSocket real-time logs (/api/runtime/logs/ws)", self.test_websocket_logs)
        self.check("5. One-Click Chain Diagnostics (/api/diagnostics/run)", self.test_chain_diagnostics)

        if self.mode in ("full", "side-router"):
            tag = self.mode
            self.check(f"6a. [{tag}] AGH rewrite & RealIP DNS from sandbox-client", self.test_dataplane_agh_rewrite_and_realip_dns)
            self.check(f"6b. [{tag}] External UDP/53 intercept via dstnat", self.test_dataplane_external_udp53_dstnat)
            self.check(f"6c. [{tag}] TProxy + Encrypted Tunnel + Real Client IP", self.test_dataplane_e2e_tproxy_and_attribution)
            self.check(f"6d. [{tag}] AGH fallback_dns resilience & gateway recovery", self.test_dataplane_agh_fallback_resilience)

        if self.driver == "native_agent":
            self.check("7. [native] NativeAgentDriver control plane, zero-SSH detect, UDS auth & logs", self.test_native_control_plane)
            self.check("8. [native] Invalid config 422 pre-check & runtime crash LKG auto-rollback", self.test_native_precheck_and_lkg_rollback)
            if self.mode in ("full", "side-router"):
                self.check(
                    f"9. [native/{self.mode}] Zero-downtime HTTP & DNS stress test during panel stop/start",
                    self.test_native_panel_restart_zero_downtime,
                )
            self.check("10. [native] Hot-switch gateway_driver & deployment_mode without restart", self.test_native_hot_switch_driver)
            self.check("11. [native] Kernel upgrade preflight, dataplane rules & graceful shutdown", self.test_native_upgrade_preflight_and_graceful_shutdown)

        passed = sum(1 for _, ok, _ in self.results if ok)
        total = len(self.results)
        print(f"=== Summary: {passed}/{total} PASSED ===")
        return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="PolicyGate Sandbox E2E Smoke Suite")
    parser.add_argument("--mode", choices=("lite", "full", "side-router"), default="lite")
    parser.add_argument("--driver", choices=("native_agent", "legacy_ssh"), default="native_agent")
    parser.add_argument("--base-url", default="http://127.0.0.1:18080")
    parser.add_argument("--runtime-dir", default=str(Path(__file__).resolve().parent / ".runtime"))
    args = parser.parse_args()

    runner = SmokeRunner(
        base_url=args.base_url,
        mode=args.mode,
        driver=args.driver,
        runtime_dir=Path(args.runtime_dir),
    )
    return runner.run_all()


if __name__ == "__main__":
    sys.exit(main())
