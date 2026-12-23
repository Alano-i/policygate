import { maskNodeLabel, maskServerHost } from "./serverMask.ts";
import type { RouteHop, RouteTraceResult } from "../types";

export function formatRTT(ms?: number) {
  if (ms == null || !Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 0.01) return "< 0.01 ms";
  return `${Number(ms.toFixed(ms < 1 ? 2 : 1))} ms`;
}

export function latencyBar(ms: number, peak: number) {
  return {
    tone: ms < 80 ? "good" : ms < 180 ? "warning" : "critical",
    width: Math.min(100, Math.max(3, ms * 100 / Math.max(1, peak))),
  };
}

export function hopNetwork(hop: RouteHop) {
  return [...new Set([hop.country, hop.province, hop.city, hop.isp || hop.owner].filter(Boolean))].join(" · ");
}

export function traceSummary(result: RouteTraceResult) {
  const last = result.hops[result.hops.length - 1];
  return {
    peak: Math.max(1, ...result.hops.map((hop) => hop.rtt_ms ?? 0)),
    protocol: result.protocol.toUpperCase() + (result.port ? ` · ${result.port}` : ""),
    latency: last?.ip ? formatRTT(last.rtt_ms) : "—",
  };
}

function normalizeHost(value: string) {
  return value.trim().replace(/\.$/, "").toLowerCase();
}

export function maskTraceText(
  text: string,
  target?: string,
  resolvedIp?: string,
  maskTarget = false,
) {
  if (!maskTarget || !text) return text;
  const normalizedTarget = target ? normalizeHost(target) : undefined;
  return maskNodeLabel(text, normalizedTarget, resolvedIp);
}

export function traceHopAddress(hop: RouteHop, result: RouteTraceResult, maskTarget: boolean) {
  const { ip, hostname } = hop;
  if (!maskTarget) return { ip, hostname };
  const target = normalizeHost(result.target);
  const hide = ip === result.resolved_ip || (hostname && normalizeHost(hostname) === target);
  const label = hostname && maskNodeLabel(hostname, target, result.resolved_ip);
  return {
    ip: hide && ip ? maskServerHost(ip) : ip,
    hostname: hide && label === hostname && hostname ? maskServerHost(hostname) : label,
  };
}
