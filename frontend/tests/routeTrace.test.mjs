import assert from "node:assert/strict";
import test from "node:test";
import { formatRTT, latencyBar, hopNetwork, maskTraceText, traceHopAddress, traceSummary } from "../src/utils/routeTrace.ts";

test("RTT distinguishes missing hops from very fast replies", () => {
  assert.equal(formatRTT(undefined), "—");
  assert.equal(formatRTT(NaN), "—");
  assert.equal(formatRTT(0), "< 0.01 ms");
  assert.equal(formatRTT(0.068792), "0.07 ms");
  assert.equal(formatRTT(87.16), "87.2 ms");
});

test("latency bars stay visible, proportional and bounded", () => {
  assert.deepEqual(latencyBar(0, 0), { tone: "good", width: 3 });
  assert.deepEqual(latencyBar(80, 200), { tone: "warning", width: 40 });
  assert.deepEqual(latencyBar(180, 120), { tone: "critical", width: 100 });
});

test("network labels deduplicate regions and fall back to owner", () => {
  assert.equal(hopNetwork({}), "");
  assert.equal(hopNetwork({ country: "中国", province: "北京", city: "北京", owner: "电信" }), "中国 · 北京 · 电信");
  assert.equal(hopNetwork({ isp: "移动", owner: "其他" }), "移动");
});

test("summary uses the final hop even when earlier hops answered", () => {
  const hops = [{ ip: "203.0.113.1", rtt_ms: 20 }, { ttl: 2 }];
  assert.deepEqual(traceSummary({ protocol: "icmp", hops }), { peak: 20, protocol: "ICMP", latency: "—" });
  hops.push({ ip: "203.0.113.2", rtt_ms: 12.8 });
  assert.deepEqual(traceSummary({ protocol: "tcp", port: 443, hops }), { peak: 20, protocol: "TCP · 443", latency: "12.8 ms" });
});

test("masked trace normalizes PTR names and hides embedded targets", () => {
  const result = { target: "Node.Example.ORG", resolved_ip: "203.0.113.50" };
  const ip = "192.0.2.1";
  for (const hostname of ["node.example.org", " NODE.EXAMPLE.ORG. "]) {
    const masked = traceHopAddress({ ip, hostname }, result, true);
    assert.notEqual(masked.ip, ip);
    assert.doesNotMatch(masked.hostname, /node\.example\.org/i);
    assert.deepEqual(traceHopAddress({ ip, hostname }, result, false), { ip, hostname });
  }
  for (const hostname of ["edge.NODE.example.org.test.", "ptr-203.0.113.50.example.org"]) {
    const masked = traceHopAddress({ ip, hostname }, result, true);
    assert.equal(masked.ip, ip);
    assert.doesNotMatch(masked.hostname, /node\.example\.org|203\.0\.113\.50/i);
  }
});

test("maskTraceText redacts target IPs and domains embedded in abnormal ASN or network labels", () => {
  const target = "Node.Example.ORG.";
  const resolvedIp = "203.0.113.88";

  // Normal numeric ASN stays intact
  assert.equal(maskTraceText("AS4809", target, resolvedIp, true), "AS4809");

  // Abnormal upstream ASN containing resolved IP or target domain is masked
  const maskedIpAsn = maskTraceText("AS203.0.113.88", target, resolvedIp, true);
  assert.doesNotMatch(maskedIpAsn, /203\.0\.113\.88/);
  assert.match(maskedIpAsn, /^AS203\..*\.88$/);

  const maskedHostAsn = maskTraceText("ASnode.example.org", target, resolvedIp, true);
  assert.doesNotMatch(maskedHostAsn, /node\.example\.org/i);

  // Network metadata containing resolved IP or target domain is masked when maskTarget is enabled
  const rawNetwork = hopNetwork({
    country: "美国",
    city: "洛杉矶",
    isp: "edge-203.0.113.88 (NODE.EXAMPLE.ORG)",
  });
  const maskedNetwork = maskTraceText(rawNetwork, target, resolvedIp, true);
  assert.doesNotMatch(maskedNetwork, /203\.0\.113\.88|node\.example\.org/i);
  assert.match(maskedNetwork, /美国 · 洛杉矶/);

  // Unmasked mode returns text verbatim
  assert.equal(maskTraceText("AS203.0.113.88", target, resolvedIp, false), "AS203.0.113.88");
  assert.equal(maskTraceText(rawNetwork, target, resolvedIp, false), rawNetwork);
});
