#!/usr/bin/env python3
"""Destructive HA tests confined to a freshly created local Compose sandbox."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from smoke_test import SmokeRunner

A, B = "sandbox-gateway-a", "sandbox-gateway-b"
CLIENT, ROUTER = "sandbox-client", "sandbox-router"
PANEL = "http://172.28.10.50:8080"
PRIMARY = "gw-primary"
LAN, TRANSIT = "172.28.10.250", "172.28.90.250"
DOMAIN, ANSWER = "ha-verify.example.test", "203.0.113.77"
RUNTIME = Path(__file__).resolve().parent / ".runtime"

# No published ports or Docker socket in the containers. Send credentials on
# stdin only. The existing SmokeRunner handles JSON status checks and SSE.
PANEL_REQUEST = """
import http.client, json, sys
method, path, body, token, timeout = json.load(sys.stdin)
conn = http.client.HTTPConnection("172.28.10.50", 8080, timeout=timeout)
conn.request(method, path, None if body is None else json.dumps(body),
             {"Content-Type": "application/json", "Authorization": "Bearer " + token})
res = conn.getresponse()
print(res.status)
print(res.read().decode())
"""

# An unconnected socket makes a wrong source visible instead of timing out.
DNS_PROBE = r"""
import os, select, socket, struct, sys
server, name, answer = sys.argv[1:4]
question = b"".join(bytes([len(s)]) + s.encode() for s in name.split(".")) + b"\0\0\1\0\1"
count = 0
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(.6)
    while True:
        txid = os.urandom(2)
        sock.sendto(txid + struct.pack("!5H", 256, 1, 0, 0, 0) + question, (server, 53))
        packet, source = sock.recvfrom(4096)
        assert source == (server, 53), source
        flags, qd, an, ns, ar = struct.unpack("!5H", packet[2:12])
        assert packet[:2] == txid and flags & 0x820f == 0x8000 and (qd, an) == (1, 1)
        assert packet[12:12+len(question)] == question
        rr = packet[12+len(question):]
        offset = 2 if rr.startswith(b"\xc0\x0c") else len(question) - 4
        typ, cls, ttl, size = struct.unpack_from("!HHIH", rr, offset)
        assert (typ, cls, size) == (1, 1, 4) and socket.inet_ntoa(rr[offset+10:offset+14]) == answer
        count += 1
        if count == 1:
            print(source[0], flush=True)
        if len(sys.argv) == 4 or select.select([sys.stdin], [], [], .04)[0]:
            break
print(count)
"""


def run(container, *args, data=None, timeout=20):
    p = subprocess.run(["docker", "exec", "-i", container, *args], input=data or "",
                       capture_output=True, text=True, timeout=timeout)
    if p.returncode:
        raise AssertionError(f"{container} {args[0]} exited {p.returncode}: {p.stderr[:400]}")
    return p.stdout.strip()


def status(node):
    return json.loads(run(node, "policygate", "ha-status", "--json"))


def kernel(node):
    return json.loads(run(node, "ip", "-j", "-4", "addr", "show"))


def vips(interfaces):
    return {(i["ifname"], a["local"], a["prefixlen"]) for i in interfaces
            for a in i["addr_info"] if a["local"] in (LAN, TRANSIT)}


def dns(server=LAN):
    return run(CLIENT, "python3", "-c", DNS_PROBE, server, DOMAIN, ANSWER).splitlines()[0]


def config_identity(node):
    return run(node, "sh", "-ec", "pidof sing-box && sha256sum /var/lib/policygate-gateway/config.json")


def wait_for(description, check, timeout=10):
    deadline = time.monotonic() + timeout
    while True:
        try:
            result = check()
            if result:
                return result
            last = result
        except AssertionError as exc:
            last = exc
        if time.monotonic() >= deadline:
            raise AssertionError(f"Timeout waiting for {description}: {last}")
        time.sleep(.08)


class HA(SmokeRunner):
    def __init__(self, mode):
        super().__init__(PANEL, mode, "native_agent", RUNTIME)
        self.standby = None
        self.admin = (RUNTIME / "gateway/admin.token").read_text().strip()
        self.bindings = [{"role": "lan", "iface": "eth0", "vip_cidr": LAN + "/24"}]
        if mode == "ha-pbr":
            self.bindings.append({"role": "transit", "iface": "eth1", "vip_cidr": TRANSIT + "/24"})
        self.expected = {(v["iface"], v["vip_cidr"].split("/")[0], 24) for v in self.bindings}

    def http_request(self, method, path, *, json_body=None, timeout=40):
        data = json.dumps([method, path, json_body, self.admin, timeout])
        text = run(CLIENT, "python3", "-c", PANEL_REQUEST, data=data, timeout=timeout+5)
        code, _, body = text.partition("\n")
        return int(code), {}, body.encode()

    def post(self, path, body=None, code=200):
        return self.http_json("POST", "/api/" + path, json_body=body or {}, expect_status=code, timeout=45)

    def publish(self, message, reject=False):
        res = self.http_sse_result("/api/publish/apply", {
            "message": message, "check_router": True, "check_remote": False, "reload_gateway": True,
        })
        peers = res.get("gateway_syncs", {})
        if reject:
            assert not res["passed"] and not res.get("applied") and not res.get("gateway_reloaded")
            assert peers[self.standby]["status"] == "out_of_sync", peers
            return
        assert res["passed"] and res["applied"] and res["gateway_reloaded"], res.get("errors")
        if self.standby:
            a, b = peers[PRIMARY], peers[self.standby]
            assert a["ok"] and b["ok"] and b["status"] == "synced", peers
            assert a["sha"] == b["sha"] == res["commit_sha"]
            assert a["config_sha256"] == b["config_sha256"]
            assert b["applied_at"] < a["applied_at"], "standby must apply first"
            for node in A, B:
                assert config_identity(node).split()[1] == a["config_sha256"]

    def edit(self, suffix):
        policy = self.http_json("GET", "/api/policy")["policy"]
        policy["routes"][0]["domain_suffix"].append(suffix + ".sandbox.test")
        self.http_json("PUT", "/api/policy", json_body={"policy": policy})

    def join(self):
        self.post("subscriptions", {"name": "HA fixture", "url": "http://172.28.10.60:8090/sub/clash.yaml",
                                    "enabled": True, "sync_now": True, "use_proxy": False})
        self.publish("Initial primary policy")
        invite = self.post("gateways/join-token", {"name": "Standby B"})
        joined = json.loads(run(B, "policygate", "gateway", "join", "--panel", PANEL, "--token-stdin",
                                "--ctl-url", "http://172.28.10.4:9096", "--api-url", "http://172.28.10.4:9095",
                                "--json", data=invite["join_token"], timeout=75))
        self.standby = joined["gateway_id"]
        assert self.standby.startswith("gw-") and self.standby != PRIMARY
        assert joined["initial_config_synced"] and joined["initial_dns_synced"], joined
        assert status(B)["state"] == "disabled" and not vips(kernel(B))
        diag = self.post("diagnostics/run?gateway_id=" + self.standby)
        checks = {c["id"]: c["status"] for c in diag["checks"]}
        assert diag["gateway_id"] == self.standby and diag["status"] == "ok", [
            (c["id"], c["status"], c["summary"]) for c in diag["checks"]]
        assert set(checks) == {"agh", "dns_realip", "gateway_proxy", "pbr_return", "conn_agents"}, checks
        assert all(s == "ok" or s == "skipped" and k in ("conn_agents", "pbr_return")
                   for k, s in checks.items()), checks
        assert checks["pbr_return"] == ("ok" if self.mode == "ha-pbr" else "skipped")
        return f"{self.standby}, initial_config_synced=true initial_dns_synced=true VIPs=0 {checks}"

    def parity(self):
        self.post("dns/rewrites", {"domain": DOMAIN, "answer": ANSWER})
        for ip in ("172.28.10.2", "172.28.10.4"):
            assert dns(ip) == ip
        self.edit("standby-check")
        before = config_identity(A)
        # The running B process stays healthy. Only new 'sing-box check'
        # processes fail, triggering a real standby validation rejection.
        binary = "/usr/local/bin/sing-box"
        run(B, "chmod", "-x", binary)
        try:
            self.publish("Rejected by B", reject=True)
            assert config_identity(A) == before and dns("172.28.10.2") == "172.28.10.2"
        finally:
            run(B, "chmod", "+x", binary)
        self.publish("Both validators available")
        assert config_identity(A).split()[1] != before.split()[1]
        return f"both :53 -> {ANSWER}, B rejection preserved A PID/hash/DNS, gateway_syncs A+B synced"

    def owner(self, active):
        other = B if active == A else A
        for node, state, expected in ((active, "active", self.expected), (other, "standby", set())):
            s = status(node)
            assert s["state"] == state and s["local_healthy"] and s["witness_ok"], s
            assert len(s["vip_bindings"]) == len(self.bindings)
            assert all(v["bound"] == (node == active) for v in s["vip_bindings"]), s
            found = vips(kernel(node))
            assert found == expected, (node, found, expected)
        return True

    def activate(self):
        cfg = {"standby_gateway_id": self.standby, "vip_bindings": self.bindings,
               "witness_ips": ["172.28.10.254"], "preempt": False}
        saved = self.http_json("PUT", "/api/ha/config", json_body=cfg)["status"]["config"]
        assert saved["dead_interval_ms"] == 3000 and not saved["preempt"]
        for node in A, B:
            wait_for("authenticated shadow heartbeat", lambda: status(node)["peer_state"] == "shadow_standby")
            assert not vips(kernel(node))
        mac = run(CLIENT, "cat", "/sys/class/net/eth0/address")
        run(CLIENT, "ip", "addr", "add", LAN+"/24", "dev", "eth0")
        try:
            report = self.post("ha/preflight")
            assert not report["ok"] and not report["ready_to_activate"]
            conflicts = [c for c in report["checks"] if c["status"] == "fail"
                         and c["code"] == "HA_VIP_ARP_CONFLICT" and mac in c["summary"]]
            assert {c["gateway_id"] for c in conflicts} == {PRIMARY, self.standby}, report
            refused = self.post("ha/activate", code=409)
            assert not refused["ok"] and not refused["preflight"]["ready_to_activate"]
            for node in A, B:
                assert status(node)["state"] == "shadow_standby" and not vips(kernel(node))
        finally:
            run(CLIENT, "ip", "addr", "del", LAN+"/24", "dev", "eth0")
        report = self.post("ha/preflight")
        assert report["ok"] and report["ready_to_activate"] and report["summary"]["fail"] == 0, [
            c for c in report["checks"] if c["status"] == "fail"]
        for node in A, B:
            assert not vips(kernel(node))
        macs = {v["vip_cidr"].split("/")[0]: v["mac"] for v in status(A)["vip_bindings"]}
        # Capture the broadcasts on a third machine, on both bridges.
        with subprocess.Popen(["docker", "exec", ROUTER, "python3", "-c", GARP_PROBE, json.dumps(macs)],
                              text=True, stdout=subprocess.PIPE) as capture:
            assert capture.stdout.readline().strip() == "ready"
            result = self.post("ha/activate")
            assert result["ok"] and result["status"]["active_gateway_id"] == PRIMARY
            frames = json.loads(capture.communicate(timeout=12)[0])
            assert capture.returncode == 0
        for iface, ip, _ in self.expected:
            assert frames[ip] == [[iface, op] for op in [1, 2] * 3], frames
        self.owner(A)
        return (f"shadow VIPs=0, HA_VIP_ARP_CONFLICT MAC={mac}, HTTP 409, preflight={report['summary']}, "
                f"A={sorted(macs)} B=[], GARP 3 x request+reply per VIP")

    def client(self):
        path = "/api/dns/querylog?gateway_id=gw-primary&client=172.28.10.88"
        times = {row["time"] for row in self.http_json("GET", path)["items"]}
        assert dns() == LAN
        log = self.http_json("GET", path)
        assert any(row["client"] == "172.28.10.88" and row["domain"] == DOMAIN
                   and row["time"] not in times and ANSWER in row["answers"]
                   for row in log["items"]), log["items"][:1]
        route = ["ip", "-j", "route", "get", "198.51.100.60"]
        via = json.loads(run(CLIENT, *route))[0]["gateway"]
        if self.mode == "ha-pbr":
            assert via == "172.28.10.254"
            pbr = json.loads(run(ROUTER, *route, "from", "172.28.10.88", "iif", "eth0"))[0]
            assert pbr["gateway"] == TRANSIT and pbr["dev"] == "eth1", pbr
            via += " -> " + TRANSIT
        else:
            assert via == LAN
        self.echo()
        return f"UDP {DOMAIN} -> {ANSWER}, recvfrom={LAN}:53, querylog client=172.28.10.88, TProxy echo via {via}"

    def echo(self):
        # This address is outside the LAN and is reachable only through
        # TProxy + the mock encrypted proxy. A direct LAN echo proves less.
        result = run(CLIENT, "python3", "-c", """
import http.client
conn = http.client.HTTPConnection("echo.sandbox.test", 8090, timeout=5)
conn.request("GET", "/echo")
print(conn.getresponse().read().decode())
""")
        response = json.loads(result)
        assert response["ok"] and response["remote_ip"] == "172.28.10.61", response

    def reload(self):
        self.edit("hot-reload")
        before = config_identity(A)
        stamp = status(A)["last_transition_at"]
        samples = 0
        held = False
        with subprocess.Popen(["docker", "exec", "-i", CLIENT, "python3", "-c", DNS_PROBE,
                               LAN, DOMAIN, ANSWER, "continuous"], text=True, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as probe, ThreadPoolExecutor(1) as pool:
            assert probe.stdout.readline().strip() == LAN
            pending = pool.submit(self.publish, "Live hot reload")
            while not pending.done():
                s = status(A)
                assert s["state"] == "active" and s["last_transition_at"] == stamp, s
                held |= s["reload_hold"]
                samples += 1
                time.sleep(.04)
            pending.result()
            count = int(probe.communicate(timeout=3)[0])
            assert probe.returncode == 0 and count >= 2 and samples > 0
        self.owner(A)
        assert held and status(A)["last_transition_at"] == stamp, "no hold observed or transition changed"
        assert config_identity(A).split()[1] != before.split()[1], "policy hash unchanged"
        return f"DNS {count}/{count}, reload hold seen, A active across {samples} samples, last_transition_at={stamp} unchanged"

    def drill(self):
        result = self.post("ha/failover-test", {"revert_after_verify": True})
        assert result["ok"] and result["drill_passed"] and result["reverted"], result
        assert result["failover_ms"] > 0 and result["switchback_ms"] > 0, result
        self.owner(A)
        # After a yield the old owner defers elections for one dead interval.
        time.sleep(3.1)
        run(B, "nft", "-f", "-", data=f"""
table inet drill {{
  chain input {{
    type filter hook input priority -10; policy accept;
    ip saddr 172.28.10.50 ip daddr {LAN} udp dport 53 counter drop
  }}
}}
""")
        try:
            failed = self.post("ha/failover-test", {"revert_after_verify": True, "verify_timeout_sec": 2})
            assert not failed["ok"] and not failed["drill_passed"] and failed["reverted"], failed
            assert failed["failover_ms"] > 0 and "DNS" in failed["error"], failed
        finally:
            run(B, "nft", "delete", "table", "inet", "drill")
        self.owner(A)
        assert dns() == LAN
        return f"{result}, forced DNS failure auto-reverted={failed['reverted']}, A active"

    def switchback(self):
        # The supervisor also requires a stable core for one second after
        # startup, even if the HA health probe is already succeeding.
        wait_for("A /v1/readyz", lambda: self.docker_exec(A, ["gateway-ctl", "-healthcheck"]).returncode == 0)
        result = self.post("ha/switchback")
        assert result["ok"] and result["status"]["active_gateway_id"] == PRIMARY
        self.owner(A)
        assert dns() == LAN

    def stop_primary(self, hard):
        # Wait out B's post-yield cooldown before simulating a new fault.
        time.sleep(3.1)
        self.owner(A)
        assert dns() == LAN
        args = ["kill", "-s", "SIGKILL"] if hard else ["stop"]
        budget = 5000 if hard else 1500
        start = time.monotonic()
        with subprocess.Popen(["docker", *args, A], stdout=subprocess.DEVNULL) as stopped:
            # Do not wait for Docker's namespace teardown or the panel's
            # one-second cache. Require all addresses on B before probing.
            def served():
                if vips(kernel(B)) != self.expected:
                    return False
                return dns() == LAN
            wait_for("B kernel VIPs + client UDP :53", served, timeout=6)
            ms = (time.monotonic() - start) * 1000
            assert stopped.wait(timeout=15) == 0
        code = subprocess.check_output(["docker", "inspect", "-f", "{{.State.ExitCode}}", A], text=True)
        assert int(code) == (137 if hard else 0), code
        after = status(B)
        assert after["state"] == "active" and ms < budget, (args, ms, after)
        if hard:
            # The 3s timeout runs from the last received heartbeat, which
            # may precede docker kill by most of one advertisement period.
            activated = datetime.fromisoformat(after["last_transition_at"])
            last = datetime.fromisoformat(after["peer_seen_at"])
            self.dead_ms = (activated - last).total_seconds() * 1000
            assert self.dead_ms >= 3000, after
        self.echo()
        return ms, after["last_transition_at"]

    def failures(self):
        graceful, stamp = self.stop_primary(False)
        subprocess.run(["docker", "start", A], check=True, stdout=subprocess.DEVNULL)
        time.sleep(5)
        self.owner(B)
        assert status(B)["last_transition_at"] == stamp and dns() == LAN
        self.switchback()
        run(A, "touch", "/tmp/seed-stale")
        hard, stamp = self.stop_primary(True)
        # Docker discards a killed PID 1's netns. Recreate its retained
        # addresses before exec on the next boot with ARP disabled on A.
        subprocess.run(["docker", "start", A], check=True, stdout=subprocess.DEVNULL)
        seeded = json.loads(run(A, "cat", "/tmp/before-restart.json"))
        assert vips(seeded) == self.expected, seeded
        assert all("NOARP" in i["flags"] for i in seeded if i["ifname"] in ("eth0", "eth1"))
        wait_for("startup cleanup on A", lambda: status(A)["state"] == "standby" and not vips(kernel(A)))
        assert status(B)["last_transition_at"] == stamp and dns() == LAN
        for nic in "eth0", "eth1":
            run(A, "ip", "link", "set", nic, "arp", "on")
        wait_for("healthy A without preemption", lambda: self.owner(B))
        assert status(B)["last_transition_at"] == stamp
        self.switchback()
        return (f"SIGTERM {graceful:.1f} ms, no-preempt 5s, SIGKILL {hard:.1f} ms, "
                f"last heartbeat to active {self.dead_ms:.1f} ms, B kernel VIPs + UDP src={LAN} + echo OK, stale VIPs {len(self.expected)} -> 0, "
                "B uninterrupted, both switchbacks OK")

    def isolate(self):
        # AF_PACKET precedes ordinary IP input filters. Drop outbound ARP
        # requests at netdev egress, along with both heartbeat directions.
        before = status(B)
        assert before["witness_ok"] and before["peer_seen_at"]
        run(B, "nft", "-f", "-", data="""
table netdev isolate {
  chain tx {
    type filter hook egress device "eth0" priority -100; policy accept;
    ether type arp arp daddr ip 172.28.10.254 counter drop
    ip daddr 172.28.10.2 udp dport 5394 counter drop
  }
  chain rx {
    type filter hook ingress device "eth0" priority -100; policy accept;
    ip saddr 172.28.10.2 udp dport 5394 counter drop
  }
}
""")
        try:
            seen = status(B)["peer_seen_at"]
            end = time.monotonic() + 5.3
            while time.monotonic() < end:
                node = status(B)
                assert node["state"] == "standby" and node["peer_seen_at"] == seen, node
                assert node["last_transition_at"] == before["last_transition_at"] and not vips(kernel(B))
                time.sleep(.2)
            node = status(B)
            assert not node["witness_ok"] and node["local_healthy"] and node["state"] == "standby", node
            assert not vips(kernel(B)) and vips(kernel(A)) == self.expected and dns() == LAN
            rules = json.loads(run(B, "nft", "-j", "list", "table", "netdev", "isolate"))
            drops = [item["counter"]["packets"] for entry in rules["nftables"]
                     for item in entry.get("rule", {}).get("expr", []) if "counter" in item]
            assert len(drops) == 3 and min(drops) > 0, drops
        finally:
            run(B, "nft", "delete", "table", "netdev", "isolate")
        wait_for("witness and heartbeat recovery", lambda: status(B)["peer_seen_at"] != seen and self.owner(A))
        recovered = status(B)
        assert recovered["last_transition_at"] == before["last_transition_at"] and not recovered["last_error"], recovered
        return (f"5.3s isolated, drops ARP/heartbeat tx/rx={drops}, witness_ok false -> true, "
                "B remained standby with 0 VIPs, A served DNS")

    def run_all(self):
        for node in A, B, ROUTER, CLIENT, "sandbox-policygate":
            labels = self.docker_inspect(node)["Config"]["Labels"]
            if labels.get("com.docker.compose.project") != "pg-ha-sandbox":
                raise RuntimeError(f"{node} does not belong to the HA sandbox")
        tests = (self.join, self.parity, self.activate, self.client, self.reload, self.drill,
                 self.failures, self.isolate)
        for i, test in enumerate(tests, 1):
            start = time.monotonic()
            try:
                detail = test()
            except Exception:
                print(f"[FAIL] {i}. {test.__name__} ({self.mode}: {i-1}/{len(tests)} passed)")
                raise
            print(f"[PASS] {i}. {test.__name__}: {detail} ({(time.monotonic()-start)*1000:.0f}ms)")
        print(f"=== {self.mode}: {len(tests)}/{len(tests)} PASSED ===")
        return 0


GARP_PROBE = """
import json, socket, sys, time
macs = json.loads(sys.argv[1])
frames = {ip: [] for ip in macs}
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
sock.settimeout(.25)
end = time.monotonic() + 10
print("ready", flush=True)
while time.monotonic() < end:
    try:
        packet, addr = sock.recvfrom(2048)
    except TimeoutError:
        continue
    if len(packet) < 42 or packet[:6] != b'\\xff'*6 or packet[28:32] != packet[38:42]:
        continue
    ip = socket.inet_ntoa(packet[28:32])
    if ip in frames and packet[6:12] == packet[22:28] and packet[6:12].hex(":") == macs[ip]:
        end = min(end, time.monotonic() + 1)
        frames[ip].append([addr[0], int.from_bytes(packet[20:22])])
print(json.dumps(frames))
"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["ha-pbr", "ha-side-router"], required=True)
    args = parser.parse_args()
    if not __debug__ or (RUNTIME / "mode").read_text().strip() != args.mode:
        sys.exit("Run sandbox.sh smoke with assertions enabled and a fresh HA project.")
    sys.exit(HA(args.mode).run_all())
