import type { RouteRule } from "../types";

export function classifyLatencyBucket(delay: number | null) {
  if (delay === null || delay <= 0) return "untested";
  if (delay < 150) return "good";
  if (delay < 350) return "warn";
  return "bad";
}

export function summarizeLatencyBuckets(delays: readonly (number | null)[]) {
  const counts = { good: 0, warn: 0, bad: 0, untested: 0 };
  for (const delay of delays) counts[classifyLatencyBucket(delay)]++;
  return counts;
}

export function reorderList<T>(items: readonly T[], fromIndex: number, toIndex: number): T[] {
  const next = [...items];
  if (
    fromIndex === toIndex ||
    fromIndex < 0 ||
    toIndex < 0 ||
    fromIndex >= next.length ||
    toIndex >= next.length
  ) {
    return next;
  }
  const [moved] = next.splice(fromIndex, 1);
  next.splice(toIndex, 0, moved);
  return next;
}

export const TOUCH_OR_COMPACT_MEDIA_QUERY =
  "(hover: none), (pointer: coarse), (max-width: 767px)";

export const FINE_HOVER_MEDIA_QUERY = "(hover: hover) and (pointer: fine)";

export const REDUCED_MOTION_MEDIA_QUERY = "(prefers-reduced-motion: reduce)";

export function moveItemByStep<T>(
  items: readonly T[],
  index: number,
  delta: -1 | 1
): { next: T[]; moved: boolean; targetIndex: number } {
  const targetIndex = index + delta;
  if (
    index < 0 ||
    index >= items.length ||
    targetIndex < 0 ||
    targetIndex >= items.length
  ) {
    return { next: [...items], moved: false, targetIndex: index };
  }
  return {
    next: reorderList(items, index, targetIndex),
    moved: true,
    targetIndex,
  };
}

export function computeSpotlightCoords(
  clientX: number,
  clientY: number,
  rect: { left: number; top: number; width: number; height: number }
): { x: number; y: number } | null {
  if (!Number.isFinite(rect.width) || !Number.isFinite(rect.height) || rect.width <= 0 || rect.height <= 0) {
    return null;
  }
  const x = Math.max(0, Math.min(rect.width, clientX - rect.left));
  const y = Math.max(0, Math.min(rect.height, clientY - rect.top));
  return { x, y };
}

function canonicalSerialize(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map(canonicalSerialize).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalSerialize(obj[k])}`).join(",")}}`;
}

/**
 * Deterministic content fingerprint for a RouteRule (which has no persistent ID).
 * Paired with buildStableItemKeys to disambiguate even duplicate rules cleanly.
 */
export function getRouteRuleFingerprint(rule: RouteRule): string {
  return canonicalSerialize({
    tag: rule.tag || "",
    geosite: rule.geosite || "",
    geoip: rule.geoip || "",
    geoipLite: rule["geoip-lite"] || "",
    domain: rule.domain || [],
    domain_suffix: rule.domain_suffix || [],
    domain_keyword: rule.domain_keyword || [],
    ip_cidr: rule.ip_cidr || [],
    port: rule.port || [],
    port_range: rule.port_range || [],
    protocol: rule.protocol || [],
    network: rule.network || "",
    custom: rule.custom || null,
    surge: rule.surge || null,
    to: rule.to || "",
    why: rule.why || "",
  });
}

/**
 * Assigns a stable, strictly unique key to each item in a list by combining its
 * content fingerprint with a per-fingerprint occurrence counter.
 */
export function buildStableItemKeys<T>(
  items: readonly T[],
  getFingerprint: (item: T) => string
): string[] {
  const seen = new Map<string, number>();
  return items.map((item) => {
    const base = getFingerprint(item);
    const count = seen.get(base) ?? 0;
    seen.set(base, count + 1);
    return `${base}#${count}`;
  });
}

/**
 * Reorders items according to a target key order without mutating the source array.
 * Any items missing from orderedKeys are preserved in their original relative order.
 */
export function reorderItemsByKeyOrder<T>(
  items: readonly T[],
  itemKeys: readonly string[],
  orderedKeys: readonly string[]
): T[] {
  const byKey = new Map<string, T>();
  for (let i = 0; i < items.length; i += 1) {
    byKey.set(itemKeys[i], items[i]);
  }
  const ordered: T[] = [];
  for (const key of orderedKeys) {
    const item = byKey.get(key);
    if (item !== undefined) {
      ordered.push(item);
      byKey.delete(key);
    }
  }
  for (const leftover of byKey.values()) {
    ordered.push(leftover);
  }
  return ordered;
}

export function hasOrderChanged<T>(initial: readonly T[], current: readonly T[]): boolean {
  if (initial.length !== current.length) return true;
  for (let i = 0; i < initial.length; i += 1) {
    if (initial[i] !== current[i]) return true;
  }
  return false;
}

/**
 * Direction-aware live drag preview reorder helper.
 * Moving forward (right/down) only swaps once pointer passes the target's midpoint;
 * moving backward (left/up) only swaps once pointer passes before the target's midpoint.
 * This prevents ping-pong oscillation when swapping unequal-width pills or unequal-height rows.
 */
export function computeDragPreviewOrder<T>(
  currentOrder: readonly T[],
  draggedItem: T,
  overItem: T,
  pointerPos: number,
  overMidpoint: number,
  skipMidpointCheck = false
): T[] {
  const dragIdx = currentOrder.indexOf(draggedItem);
  const overIdx = currentOrder.indexOf(overItem);
  if (dragIdx === -1 || overIdx === -1 || dragIdx === overIdx) {
    return currentOrder as T[];
  }
  if (!skipMidpointCheck) {
    if (dragIdx < overIdx && pointerPos <= overMidpoint) {
      return currentOrder as T[];
    }
    if (dragIdx > overIdx && pointerPos >= overMidpoint) {
      return currentOrder as T[];
    }
  }
  return reorderList(currentOrder, dragIdx, overIdx);
}

export function sliceWithPinnedItem<T>(
  items: readonly T[],
  limit: number,
  isPinned: (item: T) => boolean
): { visible: T[]; hiddenCount: number } {
  if (limit <= 0 || items.length <= limit) {
    return { visible: [...items], hiddenCount: 0 };
  }
  const visible = items.slice(0, limit);
  const pinnedIndex = items.findIndex(isPinned);
  if (pinnedIndex >= limit) {
    visible[limit - 1] = items[pinnedIndex];
  }
  return {
    visible,
    hiddenCount: items.length - visible.length,
  };
}

export function formatRenderTargetName(key: string): string {
  const normalized = (key || "").trim().toLowerCase();
  if (normalized === "singbox" || normalized === "sing-box") return "sing-box";
  if (normalized === "clash" || normalized === "mihomo") return "Clash";
  if (normalized === "surge") return "Surge";
  return key;
}

export function formatArtifactBytes(bytes: number): string {
  const n = Number.isFinite(bytes) ? Math.max(0, bytes) : 0;
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatArtifactDeltaBytes(delta: number): string {
  if (!Number.isFinite(delta) || delta === 0) return "未变化";
  const sign = delta > 0 ? "+" : "-";
  const abs = Math.abs(delta);
  if (abs < 1024) return `${sign}${Math.round(abs)} B`;
  if (abs < 1024 * 1024) return `${sign}${(abs / 1024).toFixed(1)} KB`;
  return `${sign}${(abs / (1024 * 1024)).toFixed(2)} MB`;
}

const EMBEDDED_TS_RE =
  /^(?:[+-]\d{4}\s+)?(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+/;

const WARN_OR_ERROR_RE = /\b(WARN|WARNING|ERROR|FATAL|PANIC)\b/i;

export function isGatewayWarnOrError(message: string, level?: string): boolean {
  const lv = (level || "").trim().toLowerCase();
  if (lv === "down" || lv === "warn" || lv === "warning" || lv === "error" || lv === "fatal") {
    return true;
  }
  return WARN_OR_ERROR_RE.test(message || "");
}

function formatLocalTimestamp(raw: string): string {
  const s = raw.trim();
  if (!s) return "";
  // If already clean local wall-clock "YYYY-MM-DD HH:MM:SS" (no trailing Z), show as-is.
  const localMatch = /^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})/.exec(s);
  if (localMatch && !s.endsWith("Z")) {
    return `${localMatch[1]} ${localMatch[2]}`;
  }
  const dt = new Date(s);
  if (!Number.isNaN(dt.getTime())) {
    const pad = (v: number) => String(v).padStart(2, "0");
    return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())} ${pad(dt.getHours())}:${pad(dt.getMinutes())}:${pad(dt.getSeconds())}`;
  }
  return s;
}

export function formatGatewayLogDisplay(
  rawMessage: string,
  rawTimestamp?: string
): { time: string; message: string; isWarnOrError: boolean } {
  const trimmed = (rawMessage || "").trim();
  const match = EMBEDDED_TS_RE.exec(trimmed);
  let time = "";
  let message = trimmed;

  if (match) {
    time = formatLocalTimestamp(match[1]);
    message = trimmed.slice(match[0].length).trim() || trimmed;
  } else if (rawTimestamp) {
    time = formatLocalTimestamp(rawTimestamp);
  }

  return {
    time,
    message,
    isWarnOrError: isGatewayWarnOrError(message),
  };
}

export interface TrendBucketLike {
  total_bytes?: number;
  metered_bytes?: number;
  other_proxy_bytes?: number;
  direct_bytes?: number;
}

/**
 * Returns true when a traffic trend bucket contains any non-zero traffic.
 * Used to suppress ghost hover columns/glows on empty (0 B) buckets.
 */
export function hasTrendPointTraffic(point: TrendBucketLike | null | undefined): boolean {
  if (!point) return false;
  const total = Number(point.total_bytes);
  if (Number.isFinite(total) && total > 0) return true;
  const metered = Number(point.metered_bytes);
  const otherProxy = Number(point.other_proxy_bytes);
  const direct = Number(point.direct_bytes);
  const breakdownSum =
    (Number.isFinite(metered) && metered > 0 ? metered : 0) +
    (Number.isFinite(otherProxy) && otherProxy > 0 ? otherProxy : 0) +
    (Number.isFinite(direct) && direct > 0 ? direct : 0);
  return breakdownSum > 0;
}

export function hasAnyTrendTraffic(points: readonly TrendBucketLike[]): boolean {
  return points.some((point) => hasTrendPointTraffic(point));
}

/**
 * Resolves the effective hovered bucket index for the stacked traffic trend chart.
 * Always returns null when the chart has zero traffic overall or the candidate bucket is empty.
 */
export function resolveTrendHoverIndex(
  points: readonly TrendBucketLike[],
  candidateIdx: number | null
): number | null {
  if (
    candidateIdx === null ||
    !Number.isInteger(candidateIdx) ||
    candidateIdx < 0 ||
    candidateIdx >= points.length
  ) {
    return null;
  }
  if (!hasAnyTrendTraffic(points)) {
    return null;
  }
  return hasTrendPointTraffic(points[candidateIdx]) ? candidateIdx : null;
}

export function formatRuntimeGroupTypeLabel(runtimeType: string, configuredType?: string): string {
  const rt = (runtimeType || "").trim().toLowerCase();
  const pt = (configuredType || "").trim().toLowerCase();
  if (rt === "urltest" || rt === "url-test") {
    if (pt === "smart") return "智能选路";
    return "自动测速";
  }
  if (rt === "smart") return "智能选路";
  if (rt === "fallback") return "故障转移";
  if (rt === "selector" || rt === "select") {
    if (pt === "fallback") return "故障转移";
    if (pt === "urltest" || pt === "url-test") return "自动测速";
    if (pt === "smart") return "智能选路";
    return "手动选择";
  }
  if (rt === "loadbalance" || rt === "load-balance") return "负载均衡";
  if (rt === "relay") return "链式代理";
  if (rt === "direct") return "直连";
  if (rt === "reject" || rt === "rejectdrop" || rt === "reject-drop" || rt === "block") return "拦截";
  if (rt === "pass") return "跳过";
  return runtimeType;
}

export interface GatewayBridgeInfo {
  label: string;
  forwarded: boolean;
}

function isValidPort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

/**
 * Extracts protocol and effective port (defaulting to 80/443) from an HTTP(S) URL.
 */
export function parseEffectiveUrlPort(rawUrl?: string | null): {
  protocol: "http" | "https" | null;
  port: number | null;
} {
  const trimmed = (rawUrl || "").trim();
  if (!trimmed) return { protocol: null, port: null };
  try {
    const parsed = new URL(trimmed);
    const proto = parsed.protocol.toLowerCase();
    if (proto !== "http:" && proto !== "https:") {
      return { protocol: null, port: null };
    }
    const protocol = proto === "https:" ? "https" : "http";
    if (parsed.port) {
      const n = Number(parsed.port);
      return { protocol, port: isValidPort(n) ? n : null };
    }
    return { protocol, port: protocol === "https" ? 443 : 80 };
  } catch {
    const lower = trimmed.toLowerCase();
    if (lower.startsWith("https://")) return { protocol: "https", port: null };
    if (lower.startsWith("http://")) return { protocol: "http", port: null };
    return { protocol: null, port: null };
  }
}

/**
 * Extracts a valid port from a host:port listen address (supports IPv4, hostname, IPv6 [::1]:9095, and :9095).
 */
export function parseListenPort(listenAddr?: string | null): number | null {
  const trimmed = (listenAddr || "").trim();
  if (!trimmed) return null;
  let portStr = "";
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx === -1 || trimmed[closeIdx + 1] !== ":") return null;
    portStr = trimmed.slice(closeIdx + 2);
  } else {
    const colonIdx = trimmed.lastIndexOf(":");
    if (colonIdx === -1) return null;
    // Reject bare IPv6 literals without brackets
    if (trimmed.indexOf(":") !== colonIdx) return null;
    portStr = trimmed.slice(colonIdx + 1);
  }
  if (!/^\d+$/.test(portStr)) return null;
  const n = Number(portStr);
  return isValidPort(n) ? n : null;
}

/**
 * Deterministic transport bridge label for Row 1 (control / publish channel).
 * Never fabricates speculative tunnel labels.
 */
export function deriveControlChannelBridge(opts: {
  gatewayDriver: string;
  httpControl: boolean;
  gatewayCtlUrl?: string | null;
}): GatewayBridgeInfo {
  if (opts.gatewayDriver !== "native_agent") {
    return { label: "SSH", forwarded: false };
  }
  if (!opts.httpControl) {
    return { label: "Unix Socket", forwarded: false };
  }
  const { protocol } = parseEffectiveUrlPort(opts.gatewayCtlUrl);
  if (!protocol) {
    return { label: "未配置", forwarded: false };
  }
  return { label: protocol === "https" ? "HTTPS" : "HTTP", forwarded: false };
}

/**
 * Deterministic transport bridge label for Row 2 (real-time monitor / Clash-compatible API).
 * Marks "端口转发" only when both effective ports parse cleanly and differ.
 */
export function deriveMonitorChannelBridge(opts: {
  gatewayApiUrl?: string | null;
  clashApiListen?: string | null;
}): GatewayBridgeInfo {
  const rawApiUrl = (opts.gatewayApiUrl || "").trim();
  if (!rawApiUrl) {
    return { label: "未配置", forwarded: false };
  }
  const { protocol, port: apiPort } = parseEffectiveUrlPort(rawApiUrl);
  const listenPort = parseListenPort(opts.clashApiListen);
  if (apiPort !== null && listenPort !== null && apiPort !== listenPort) {
    return { label: "端口转发", forwarded: true };
  }
  return { label: protocol === "https" ? "HTTPS" : "HTTP", forwarded: false };
}
