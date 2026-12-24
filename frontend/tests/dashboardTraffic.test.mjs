import test from "node:test";
import assert from "node:assert/strict";
import {
  computeArcTelemetry,
  emptyTraffic,
  indexExits,
  rateLabel,
  sampleTraffic,
} from "../src/utils/dashboardTraffic.ts";

const leaf = "🇺🇸 North";
const exits = indexExits([
  {
    id: "west",
    nodes: [leaf, "South", "DIRECT", "block", "REJECT", "REJECT-DROP"].map((name) => ({ name })),
  },
  { id: "east", nodes: [{ name: "East" }] },
]);
const conn = (id, download, upload = 0, host = "media.example", node = leaf) => ({
  id,
  download,
  upload,
  metadata: { host },
  chains: [node, "East"],
  rule: "DomainSuffix",
  rulePayload: "example",
});
const sample = (prev, rows, at) => sampleTraffic(prev, rows, exits, at);

test("frames arriving 1 ms apart use a 250 ms minimum interval for both rates", () => {
  const first = sample(emptyTraffic(), [conn("1", 100, 50)], 1000);
  const entry = sample(first, [conn("1", 2100, 550)], 1001).pops.get("west");
  assert.equal(entry.downBps, 8000);
  assert.equal(entry.upBps, 2000);
  assert.equal(entry.totalBps, 10000);
});

test("first sight is a baseline, subsequent deltas use elapsed time and smooth each direction", () => {
  const base = 10 * 1024 ** 3;
  const first = sample(emptyTraffic(), [conn("1", base)], 100);
  assert.equal(first.pops.get("west").totalBps, 0);
  const second = sample(first, [conn("1", base + 2000, 500), conn("2", base)], 600);
  const entry = second.pops.get("west");
  assert.equal(entry.activeConns, 2);
  assert.equal(entry.downBps, 4000);
  assert.equal(entry.upBps, 1000);
  assert.equal(entry.totalBps, 5000);
  assert.deepEqual(entry.smooth, { downBps: 1400, upBps: 350, totalBps: 1750 });
  const reset = sample(second, [conn("1", 0)], 1600);
  assert.equal(reset.pops.get("west").totalBps, 0);
  assert.equal(reset.pops.get("west").smooth.totalBps, 1750 * 0.65);
  assert.equal(reset.counters.size, 1);
  assert.equal(second.counters.size, 2);
  assert.equal(sample(reset, [conn("2", base)], 2200).pops.get("west").totalBps, 0);
  assert.equal(sample(reset, [conn("1", base)], 1600).pops.get("west").totalBps, 0);
});

test("match only exact outbound leaves, excluding direct, rejected and unknown names", () => {
  const rows = ["DIRECT", "block", "REJECT", "REJECT-DROP", "missing", "North", leaf, "South"].map((node) =>
    conn(node, 1, 0, "a.example", node),
  );
  const frame = sample(
    emptyTraffic(),
    [...rows, rows[6], null, { id: "no-chain" }, conn("", 0), conn("bad", NaN)],
    200,
  );
  assert.equal(frame.counters.size, 2);
  assert.equal(frame.pops.size, 1);
  assert.equal(frame.pops.get("west").activeConns, 2);
  assert.equal(frame.nodes.get(leaf).activeConns, 1);
  assert.equal(frame.nodes.get("South").activeConns, 1);
  assert.equal(frame.nodes.has("East"), false);
});

test("host ranking uses aggregate rate then concurrency, connection ranking uses rate then bytes", () => {
  const rows = Array.from({ length: 18 }, (_, i) =>
    conn(
      String(i),
      i,
      0,
      i === 0
        ? "ONE.example."
        : i === 1
          ? "one.example"
          : i === 2
            ? "two.example"
            : i < 6
              ? "three.example"
              : "other.example",
    ),
  );
  const prev = sample(emptyTraffic(), rows, 0);
  const items = rows.map((row, i) => ({ ...row, upload: [21, 21, 30, 10, 10, 10][i] ?? 0 }));
  const entry = sample(prev, items, 1000).pops.get("west");
  assert.equal(entry.activeConns, 18);
  assert.deepEqual(entry.topHosts, ["one.example", "three.example", "two.example"]);
  assert.equal(entry.connections.length, 12);
  assert.deepEqual(
    entry.connections.slice(0, 3).map((r) => r.id),
    ["2", "1", "0"],
  );
  assert.equal(entry.connections[0].rule, "DomainSuffix · example");
});

test("empty hosts and literal addresses use only protocol and port", () => {
  const rows = ["", "192.0.2.9", "2001:db8::1", " "].map((host, i) => ({
    ...conn(String(i), 0),
    metadata: i ? { host, destinationIP: "198.51.100.4", network: "tcp", destinationPort: "443" } : {},
  }));
  assert.deepEqual(sample(emptyTraffic(), rows, 0).pops.get("west").topHosts, ["TCP · 443", "连接"]);
});

test("empty and null snapshots evict every id and disconnect starts a fresh baseline", () => {
  const frame = sample(emptyTraffic(), [conn("1", 100)], 500);
  for (const rows of [null, []]) {
    const cleared = sample(frame, rows, 1000);
    assert.equal(cleared.counters.size + cleared.pops.size + cleared.nodes.size, 0);
  }
  const restarted = sample(emptyTraffic(), [conn("1", 2000000)], 2000);
  assert.equal(restarted.pops.get("west").downBps, 0);
});

const live = (activeConns, downBps, upBps = 0) => ({
  activeConns,
  downBps,
  upBps,
  totalBps: downBps + upBps,
  smooth: { totalBps: downBps + upBps },
});
const beam = (...values) => computeArcTelemetry(live(...values));
test("idle has no motion, keepalive gets a single soft particle independent of ring tier", () => {
  const idle = computeArcTelemetry();
  assert.equal(idle.width, 1.6);
  assert.equal(idle.opacity, 0.6);
  assert.equal(idle.glow, 0.24);
  assert.equal(idle.tier + idle.up + idle.down + idle.core, 0);
  assert.equal(beam(0, 15, 20).up, 0);
  const quiet = beam(52, 45, 20);
  assert.equal(quiet.down, 1);
  assert.equal(quiet.up, 0);
  assert.equal(quiet.tier, 3);
  assert.ok(quiet.keepAlive);
  assert.ok(quiet.speed < beam(1, 1024).speed);
  assert.equal(rateLabel(live(3, 0)), "3 连接");
});

test("concurrency controls formation and rings, uplink follows absolute or relative rate", () => {
  for (const [n, tier] of [
    [1, 1],
    [5, 1],
    [6, 2],
    [20, 2],
    [21, 3],
    [800, 3],
  ]) {
    assert.equal(beam(n, 2048).tier, tier);
    assert.equal(beam(n, 2048).down, tier);
    assert.equal(beam(n, 2048).up, 0);
  }
  assert.equal(beam(2, 1e6, 8191).up, 0);
  assert.equal(beam(2, 1e6, 8192).up, 1);
  assert.equal(beam(2, 4096, 1024).up, 1);
  assert.equal(beam(1, 0, 4096).down, 0);
  assert.equal(beam(1, 0, 4096).up, 1);
  assert.equal(rateLabel(live(2, 0, 4096), true), "↑ 4 KB/s · 2 连接");
});

test("logarithmic visual channels increase smoothly within bounded ranges", () => {
  let before = beam(1, 1024);
  for (const rate of [1025, 10000, 1e6, 2e7, 1e10]) {
    const next = beam(1, rate);
    for (const key of ["width", "opacity", "glow", "speed"]) assert.ok(next[key] > before[key]);
    assert.ok(next.width <= 3.4 && next.opacity <= 1);
    before = next;
  }
});

test("keepalive and light traffic stay bright while heavy transfers gain a white core", () => {
  for (const arc of [beam(5, 0), beam(1, 50.2 * 1024)]) {
    assert.ok(arc.width >= 1.9 && arc.width <= 2.25);
    assert.ok(arc.opacity >= 0.78 && arc.opacity <= 0.86);
    assert.ok(arc.glow >= 0.38 && arc.glow <= 0.46);
    assert.equal(arc.core, 0);
  }
  const medium = beam(1, 1024 ** 2);
  assert.ok(medium.width >= 2.6 && medium.opacity >= 0.94 && medium.core > 0);
  const heavy = beam(1, 24 * 1024 ** 2);
  assert.ok(heavy.width >= 3 && heavy.opacity >= 0.98 && heavy.glow >= 0.65 && heavy.core > 0.5);
});
