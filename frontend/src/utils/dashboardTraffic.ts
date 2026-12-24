import type { ClashConnectionItem } from "../types";
import type { Pop } from "./dashboardGeo";
import { bytes } from "./dashboardFormat.ts";

type Rates = { downBps: number; upBps: number; totalBps: number };
type Connection = {
  id: string;
  host: string;
  node: string;
  rule: string;
  totalBps: number;
  totalBytes: number;
};
export type ExitTraffic = Rates & {
  smooth: Rates;
  activeConns: number;
  topHosts: string[];
  connections: Connection[];
};
type TrafficState = {
  at: number;
  counters: Map<string, { up: number; down: number }>;
  pops: Map<string, ExitTraffic>;
  nodes: Map<string, ExitTraffic>;
};

export function emptyTraffic(): TrafficState {
  return { at: 0, counters: new Map(), pops: new Map(), nodes: new Map() };
}

// Keep the exact leaf identifier, including flags, for matching the wire format.
export function indexExits(pops: Pop[]) {
  const index = new Map<string, string>();
  for (const pop of pops) {
    for (const { name } of pop.nodes) {
      if (/^(BLOCK|DNS(-OUT)?)$|DIRECT|REJECT|直连|拦截|屏蔽/i.test(name.trim())) continue;
      index.set(name, pop.id);
    }
  }
  return index;
}

function target(meta: ClashConnectionItem["metadata"]) {
  const host = typeof meta?.host === "string" ? meta.host.trim().toLowerCase().replace(/\.+$/, "") : "";
  if (host && !host.includes(":") && !/^\d+(\.\d+){3}$/.test(host)) return host;
  const network = typeof meta?.network === "string" && meta.network.trim().toUpperCase();
  return [network || "连接", meta?.destinationPort].filter(Boolean).join(" · ");
}

function rates(downBps = 0, upBps = 0): Rates {
  return { downBps, upBps, totalBps: downBps + upBps };
}
type Bucket = ExitTraffic & { hosts: Map<string, { speed: number; count: number }> };
function add(groups: Map<string, Bucket>, key: string, row: Connection, down: number, up: number) {
  let group = groups.get(key);
  if (!group) {
    group = { ...rates(), smooth: rates(), activeConns: 0, connections: [], topHosts: [], hosts: new Map() };
    groups.set(key, group);
  }
  group.downBps += down;
  group.upBps += up;
  group.totalBps += row.totalBps;
  group.activeConns++;
  group.connections.push(row);
  const host = group.hosts.get(row.host) ?? { speed: 0, count: 0 };
  host.speed += row.totalBps;
  host.count++;
  group.hosts.set(row.host, host);
}

function summarize(groups: Map<string, Bucket>, prev: Map<string, ExitTraffic>) {
  const result = new Map<string, ExitTraffic>();
  for (const [key, { hosts, ...entry }] of groups) {
    const last = prev.get(key)?.smooth ?? rates();
    const ema = (a: number, b: number) => a + 0.35 * (b - a);
    entry.smooth = rates(ema(last.downBps, entry.downBps), ema(last.upBps, entry.upBps));
    entry.topHosts = [...hosts]
      .sort(([, a], [, b]) => b.speed - a.speed || b.count - a.count)
      .slice(0, 3)
      .map(([host]) => host);
    entry.connections.sort((a, b) => b.totalBps - a.totalBps || b.totalBytes - a.totalBytes);
    entry.connections = entry.connections.slice(0, 12);
    result.set(key, entry);
  }
  return result;
}

// One monotonic timestamp per complete snapshot. A closed id or its last exit
// falls out immediately. Only the stroke eases back to idle, never stale traffic.
export function sampleTraffic(
  previous: TrafficState,
  connections: ClashConnectionItem[] | null,
  exits: ReadonlyMap<string, string>,
  now: number,
): TrafficState {
  const elapsed = (now - previous.at) / 1000;
  const dt = elapsed > 0 ? Math.max(0.25, elapsed) : 0;
  const counters: TrafficState["counters"] = new Map();
  const pops = new Map<string, Bucket>(),
    nodes = new Map<string, Bucket>();
  for (const conn of connections ?? []) {
    if (!Array.isArray(conn?.chains)) continue;
    const node = conn.chains[0]; // outbound leaf first, policy group last
    const pop = exits.get(node);
    if (!pop || !conn.id || counters.has(conn.id)) continue;
    const { id, upload: up, download: down } = conn;
    if (!Number.isFinite(up) || !Number.isFinite(down) || up < 0 || down < 0) continue;
    const old = previous.counters.get(id);
    counters.set(id, { up, down });
    const download = old && dt > 0 ? Math.max(0, down - old.down) / dt : 0;
    const upload = old && dt > 0 ? Math.max(0, up - old.up) / dt : 0;
    const row = {
      id,
      node,
      host: target(conn.metadata),
      rule: [conn.rule, conn.rulePayload].filter(Boolean).join(" · ") || "—",
      totalBps: download + upload,
      totalBytes: up + down,
    };
    add(pops, pop, row, download, upload);
    add(nodes, node, row, download, upload);
  }
  return { at: now, counters, pops: summarize(pops, previous.pops), nodes: summarize(nodes, previous.nodes) };
}

export function rateLabel(exit: ExitTraffic, includeCount = false) {
  const count = exit.activeConns + " 连接";
  if (exit.totalBps < 1024) return count;
  const { downBps, upBps } = exit;
  const speed = (downBps >= upBps ? "↓ " : "↑ ") + bytes(Math.max(downBps, upBps), true);
  return includeCount ? speed + " · " + count : speed;
}

export function energy(bps: number) {
  return Math.min(1, Math.log1p(bps / 1024) / Math.log1p(64 * 1024));
}

export function computeArcTelemetry(exit?: Rates & { activeConns: number; smooth?: Rates }) {
  const { activeConns: n = 0, totalBps: total = 0, downBps: down = 0, upBps: up = 0 } = exit ?? {};
  const rate = exit?.smooth?.totalBps ?? total;
  const level = energy(rate);
  // Reserve most of the stroke contrast for sustained transfers above 500 KiB/s.
  const load = Math.min(1, Math.log1p(rate / (500 * 1024)) / Math.log1p(64 * 1024 / 500));
  const ramp = rate / (rate + 700 * 1024);
  const intensity = 0.2 * level + 0.3 * load + 0.5 * ramp;
  const idle = !n && total < 64;
  const keepAlive = n > 0 && total < 1024;
  const tier = !n ? 0 : n <= 5 ? 1 : n <= 20 ? 2 : 3;
  return {
    tier,
    keepAlive,
    width: idle ? 1.6 : 1.95 + 1.45 * intensity,
    opacity: idle ? 0.6 : 0.8 + 0.2 * (2 - intensity) * intensity,
    glow: idle ? 0.24 : 0.4 + 0.38 * intensity,
    core: idle ? 0 : Math.max(0, intensity - 0.25),
    speed: keepAlive ? 0.38 : 0.64 + 1.12 * level,
    down: keepAlive ? 1 : down > 0 ? tier : 0,
    up: n > 0 && !keepAlive && up > 0 && (up >= 8192 || up >= total * 0.2) ? (down ? 1 : tier) : 0,
  };
}
