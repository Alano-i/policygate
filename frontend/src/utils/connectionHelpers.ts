import type {
  ClashConnectionMetadata,
  ConnectionEnrichmentItem,
  TrafficDeviceItem,
} from "../types";

export const ENRICH_BATCH_LIMIT = 300;
export const ENRICH_DEBOUNCE_MS = 250;
export const ENRICH_POLL_MS = 3000;
export const DEVICES_REFRESH_MS = 60_000;
export const MAX_VISIBLE_SOURCE_CHIPS = 8;

export interface CachedIpDevice {
  displayName: string;
  source: string;
}

export type IpDeviceMap = Record<string, CachedIpDevice>;

export interface ResolvedConnectionSource {
  sourceKey: string;
  sourceLabel: string;
  deviceName: string;
  deviceSource: string;
  isContainer: boolean;
  containerHost: string;
  containerName: string;
  containerMode: string;
}

export type ExitKind = "direct" | "proxy" | "reject";
export type TrafficTypeFilter = "all" | "proxy" | "direct";

export interface SplitChain {
  exitNode: string;
  breadcrumbs: string[];
  fullPath: string[];
  exitKind: ExitKind;
}

export interface ParsedRule {
  kind: string;
  value: string;
  isFinal: boolean;
}

export interface ProtocolBadge {
  label: string;
  kind: "tcp" | "udp" | "other";
}

export interface SourcePillItem {
  key: string;
  label: string;
  isContainer: boolean;
  count: number;
}

/**
 * Strips whitespace and any trailing CIDR prefix (matches backend clean(ip)).
 */
export function normalizeIp(ip: string | null | undefined): string {
  const raw = (ip || "").trim();
  if (!raw) return "";
  const slashIdx = raw.indexOf("/");
  return (slashIdx >= 0 ? raw.slice(0, slashIdx) : raw).trim();
}

/**
 * Returns true only when `name` represents a genuine device label rather than
 * an empty string, "未知", a bare-IP self-entry, or a raw `source === "ip"` entry.
 */
export function isMeaningfulDeviceName(
  name: string | null | undefined,
  ip: string | null | undefined,
  source?: string | null
): boolean {
  const cleanName = (name || "").trim();
  if (!cleanName || cleanName === "未知") return false;
  const cleanSource = (source || "").trim().toLowerCase();
  if (cleanSource === "ip") return false;
  const cleanIp = normalizeIp(ip);
  if (cleanIp && cleanName === cleanIp) return false;
  return true;
}

/**
 * Builds an IP -> Device cache from `/api/traffic/devices`, filtering out
 * bare-IP self-entries so they never mask better device labels.
 */
export function buildIpDeviceMapFromDevices(
  devices: readonly TrafficDeviceItem[] | null | undefined
): IpDeviceMap {
  const map: IpDeviceMap = {};
  if (!Array.isArray(devices)) return map;
  for (const item of devices) {
    if (!item) continue;
    const ip = normalizeIp(item.ip);
    if (!ip) continue;
    if (!isMeaningfulDeviceName(item.display_name, ip, item.source)) continue;
    map[ip] = {
      displayName: item.display_name.trim(),
      source: (item.source || "").trim() || "device",
    };
  }
  return map;
}

/**
 * Replaces the cached map with the authoritative `/api/traffic/devices` directory
 * while keeping referential stability when nothing changed.
 */
export function reconcileIpDeviceMapFromDevices(
  prev: IpDeviceMap,
  devices: readonly TrafficDeviceItem[] | null | undefined
): IpDeviceMap {
  const next = buildIpDeviceMapFromDevices(devices);
  const prevKeys = Object.keys(prev);
  const nextKeys = Object.keys(next);
  if (prevKeys.length !== nextKeys.length) return next;
  for (const key of nextKeys) {
    const a = prev[key];
    const b = next[key];
    if (!a || a.displayName !== b.displayName || a.source !== b.source) {
      return next;
    }
  }
  return prev;
}

/**
 * Learns non-container device names returned by `/api/traffic/enrich-connections`
 * so subsequent brand-new connections from the same IP render their real name on frame 1.
 */
export function learnIpDevicesFromEnrichment(
  prev: IpDeviceMap,
  results: Readonly<Record<string, ConnectionEnrichmentItem>> | null | undefined
): IpDeviceMap {
  if (!results) return prev;
  let next: IpDeviceMap | null = null;
  for (const item of Object.values(results)) {
    if (!item) continue;
    const hasContainer = Boolean(item.container_host?.trim() && item.container_name?.trim());
    if (hasContainer) continue;
    const ip = normalizeIp(item.source_ip);
    if (!ip) continue;
    if (!isMeaningfulDeviceName(item.device_name, ip, item.device_source)) continue;
    const displayName = item.device_name.trim();
    const source = (item.device_source || "").trim() || "enriched";
    const current = (next ?? prev)[ip];
    if (current && current.displayName === displayName && current.source === source) {
      continue;
    }
    if (!next) next = { ...prev };
    next[ip] = { displayName, source };
  }
  return next ?? prev;
}

/**
 * Resolves a connection's display source with deterministic priority:
 * 1. Container attribution (`container_host · container_name`)
 * 2. Direct enrichment device name (when meaningful)
 * 3. Instant local IP -> Device cache
 * 4. Fallback to bare source IP or "未知"
 */
export function resolveConnectionSource(
  srcIp: string | null | undefined,
  metaEnr: ConnectionEnrichmentItem | null | undefined,
  ipDeviceMap: Readonly<IpDeviceMap>
): ResolvedConnectionSource {
  const cleanIp = normalizeIp(srcIp);
  const containerHost = (metaEnr?.container_host || "").trim();
  const containerName = (metaEnr?.container_name || "").trim();
  const containerMode = (metaEnr?.container_mode || "").trim();
  const isContainer = Boolean(containerHost && containerName);

  let deviceName: string;
  let deviceSource: string;

  if (isMeaningfulDeviceName(metaEnr?.device_name, cleanIp, metaEnr?.device_source)) {
    deviceName = metaEnr!.device_name.trim();
    deviceSource = (metaEnr!.device_source || "").trim() || "enriched";
  } else {
    const cached = cleanIp ? ipDeviceMap[cleanIp] : undefined;
    if (cached && isMeaningfulDeviceName(cached.displayName, cleanIp, cached.source)) {
      deviceName = cached.displayName.trim();
      deviceSource = cached.source || "cached";
    } else {
      deviceName = cleanIp || "未知";
      deviceSource = "ip";
    }
  }

  return {
    sourceKey: isContainer ? `container:${containerHost}:${containerName}` : cleanIp || "未知",
    sourceLabel: isContainer ? `${containerHost} · ${containerName}` : deviceName,
    deviceName,
    deviceSource: isContainer ? "container" : deviceSource,
    isContainer,
    containerHost,
    containerName,
    containerMode,
  };
}

/**
 * Finds connection IDs within the enrichment batch window that have neither been
 * enriched yet nor are currently in-flight.
 */
export function findUnenrichedConnectionIds(
  conns: readonly { id?: string | null }[] | null | undefined,
  enrichmentMap: Readonly<Record<string, unknown>>,
  inFlightIds?: ReadonlySet<string>,
  limit = ENRICH_BATCH_LIMIT
): string[] {
  if (!Array.isArray(conns) || conns.length === 0 || limit <= 0) return [];
  const missing: string[] = [];
  const seen = new Set<string>();
  const sliceEnd = Math.min(conns.length, limit);
  for (let i = 0; i < sliceEnd; i += 1) {
    const id = (conns[i]?.id || "").trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    if (Object.prototype.hasOwnProperty.call(enrichmentMap, id)) continue;
    if (inFlightIds && inFlightIds.has(id)) continue;
    missing.push(id);
  }
  return missing;
}

/**
 * Merges incoming enrichment items while pruning closed connection IDs so memory
 * stays bounded across long sessions.
 */
export function pruneAndMergeEnrichment(
  prev: Readonly<Record<string, ConnectionEnrichmentItem>>,
  incoming: Readonly<Record<string, ConnectionEnrichmentItem>>,
  activeIds: ReadonlySet<string>
): Record<string, ConnectionEnrichmentItem> {
  const next: Record<string, ConnectionEnrichmentItem> = {};
  for (const [k, v] of Object.entries(prev)) {
    if (activeIds.has(k)) next[k] = v;
  }
  for (const [k, v] of Object.entries(incoming)) {
    if (activeIds.has(k)) next[k] = v;
  }
  return next;
}

/**
 * Classifies a final outbound exit node as direct, proxy, or reject.
 * Mirrors backend TrafficCollector rules for consistent proxy vs direct slicing.
 */
export function classifyExitNode(exitNode: string | null | undefined): ExitKind {
  const raw = (exitNode || "").trim();
  if (!raw) return "direct";
  const upper = raw.toUpperCase();
  if (
    upper === "BLOCK" ||
    upper.includes("REJECT") ||
    raw.includes("拦截") ||
    raw.includes("屏蔽")
  ) {
    return "reject";
  }
  if (
    upper === "DNS" ||
    upper === "DNS-OUT" ||
    upper.includes("DIRECT") ||
    raw.includes("直连")
  ) {
    return "direct";
  }
  return "proxy";
}

/**
 * Reverses sing-box inner-to-outer `chains` into intuitive outer-to-inner reading
 * order and splits out the final exit pill plus intermediate breadcrumb hops.
 */
export function splitConnectionChain(
  chains: readonly string[] | null | undefined
): SplitChain {
  if (!Array.isArray(chains) || chains.length === 0) {
    return { exitNode: "", breadcrumbs: [], fullPath: [], exitKind: "direct" };
  }
  const fullPath = chains
    .map((hop) => (typeof hop === "string" ? hop.trim() : ""))
    .filter(Boolean)
    .reverse();
  if (fullPath.length === 0) {
    return { exitNode: "", breadcrumbs: [], fullPath: [], exitKind: "direct" };
  }
  const exitNode = fullPath[fullPath.length - 1];
  const breadcrumbs = fullPath.slice(0, -1);
  return {
    exitNode,
    breadcrumbs,
    fullPath,
    exitKind: classifyExitNode(exitNode),
  };
}

export function matchesTrafficTypeFilter(
  exitKind: ExitKind,
  filter: TrafficTypeFilter
): boolean {
  if (filter === "all") return true;
  if (filter === "proxy") return exitKind === "proxy";
  return exitKind === "direct";
}

export function computeAggregateSpeeds(
  speeds: Iterable<{ down: number; up: number }>
): { down: number; up: number; total: number } {
  let down = 0;
  let up = 0;
  for (const s of speeds) {
    if (Number.isFinite(s.down) && s.down > 0) down += s.down;
    if (Number.isFinite(s.up) && s.up > 0) up += s.up;
  }
  return { down, up, total: down + up };
}

export function classifyProtocol(network: string | null | undefined): ProtocolBadge {
  const norm = (network || "tcp").trim().toLowerCase();
  if (norm === "tcp") return { label: "TCP", kind: "tcp" };
  if (norm === "udp") return { label: "UDP", kind: "udp" };
  return { label: norm.toUpperCase() || "TCP", kind: "other" };
}

export function formatDeviceSourceLabel(source: string | null | undefined): string {
  const norm = (source || "").trim().toLowerCase();
  if (norm === "manual") return "手动别名";
  if (norm === "unifi") return "UniFi";
  if (norm === "wireguard") return "WireGuard";
  if (norm === "container") return "容器归因";
  return "";
}

export function formatRuleDisplay(rule?: string, rulePayload?: string): string {
  const raw = (rule || "").trim();
  const payload = (rulePayload || "").trim();
  if (!raw && !payload) return "final";
  let cleaned = raw.replace(/\s*=>\s*route\(.*\)\s*$/i, "").trim();
  if (cleaned.startsWith("rule_set=")) {
    cleaned = cleaned.slice("rule_set=".length).trim();
  }
  if (!cleaned) cleaned = raw || "final";
  return payload ? `${cleaned}:${payload}` : cleaned;
}

export function parseRuleDisplay(display: string): ParsedRule {
  const trimmed = display.trim();
  if (!trimmed || trimmed.toLowerCase() === "final") {
    return { kind: "FINAL", value: "", isFinal: true };
  }

  const geositeMatch = /^geosite[-:=](.+)$/i.exec(trimmed);
  if (geositeMatch && geositeMatch[1].trim()) {
    return { kind: "GEOSITE", value: geositeMatch[1].trim(), isFinal: false };
  }

  const geoipMatch = /^geoip[-:=](.+)$/i.exec(trimmed);
  if (geoipMatch && geoipMatch[1].trim()) {
    return { kind: "GEOIP", value: geoipMatch[1].trim(), isFinal: false };
  }

  const suffixMatch = /^domain[_-]suffix[=:](.+)$/i.exec(trimmed);
  if (suffixMatch && suffixMatch[1].trim()) {
    return { kind: "SUFFIX", value: suffixMatch[1].trim(), isFinal: false };
  }

  const keywordMatch = /^domain[_-]keyword[=:](.+)$/i.exec(trimmed);
  if (keywordMatch && keywordMatch[1].trim()) {
    return { kind: "KEYWORD", value: keywordMatch[1].trim(), isFinal: false };
  }

  const domainMatch = /^domain[=:](.+)$/i.exec(trimmed);
  if (domainMatch && domainMatch[1].trim()) {
    return { kind: "DOMAIN", value: domainMatch[1].trim(), isFinal: false };
  }

  const cidrMatch = /^(?:source[_-])?ip[_-]cidr[=:](.+)$/i.exec(trimmed);
  if (cidrMatch && cidrMatch[1].trim()) {
    return { kind: "CIDR", value: cidrMatch[1].trim(), isFinal: false };
  }

  const genericMatch = /^([a-zA-Z][a-zA-Z0-9_-]*)[=:](.+)$/.exec(trimmed);
  if (genericMatch && genericMatch[2].trim()) {
    return {
      kind: genericMatch[1].toUpperCase(),
      value: genericMatch[2].trim(),
      isFinal: false,
    };
  }

  return { kind: "", value: trimmed, isFinal: false };
}

function formatHostPort(host: string, port: string): string {
  if (!port) return host;
  if (host.includes(":") && !host.startsWith("[")) {
    return `[${host}]:${port}`;
  }
  return `${host}:${port}`;
}

export function formatFiveTuple(meta: ClashConnectionMetadata | null | undefined): string {
  const srcIp = (meta?.sourceIP || "-").trim() || "-";
  const srcPort = (meta?.sourcePort || "").toString().trim();
  const dstIp = (meta?.destinationIP || "-").trim() || "-";
  const dstPort = (meta?.destinationPort || "").toString().trim();
  return `${formatHostPort(srcIp, srcPort)} → ${formatHostPort(dstIp, dstPort)}`;
}

export function formatExactTimestamp(iso?: string): string {
  if (!iso) return "-";
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  const pad = (v: number) => String(v).padStart(2, "0");
  return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())} ${pad(
    dt.getHours()
  )}:${pad(dt.getMinutes())}:${pad(dt.getSeconds())}`;
}

export function aggregateSourcePills(
  items: readonly {
    sourceKey: string;
    sourceLabel: string;
    isContainer: boolean;
    sourceIp: string;
  }[]
): SourcePillItem[] {
  const map = new Map<string, SourcePillItem>();
  for (const item of items) {
    const existing = map.get(item.sourceKey);
    if (existing) {
      existing.count += 1;
      // If an earlier item for the same IP had a bare IP label, upgrade to resolved label
      if (
        !existing.isContainer &&
        existing.label === item.sourceIp &&
        item.sourceLabel &&
        item.sourceLabel !== item.sourceIp
      ) {
        existing.label = item.sourceLabel;
      }
    } else {
      map.set(item.sourceKey, {
        key: item.sourceKey,
        label: item.sourceLabel,
        isContainer: item.isContainer,
        count: 1,
      });
    }
  }
  return [...map.values()].sort(
    (a, b) => b.count - a.count || a.label.localeCompare(b.label)
  );
}
