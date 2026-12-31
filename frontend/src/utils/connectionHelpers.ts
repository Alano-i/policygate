import type {
  ClashConnectionItem,
  ClosedConnection,
  ClashConnectionMetadata,
  ConnectionEnrichmentItem,
  TrafficDeviceItem,
} from "../types";

export const ENRICH_BATCH_LIMIT = 300;
export const ENRICH_DEBOUNCE_MS = 250;
export const ENRICH_POLL_MS = 3000;
export const DEVICES_REFRESH_MS = 60_000;
export const MAX_VISIBLE_SOURCE_CHIPS = 8;
export const CONNECTIONS_DETAIL_MODE_KEY = "pg_connections_detail_mode";
export const LEGACY_CONNECTIONS_DETAIL_MODE_KEY = "pg_connections_detail_preview_mode";

export type ConnectionDetailMode = "drawer" | "inline-freeze";

export type ConnectionSortKey =
  | "closed"
  | "duration"
  | "host"
  | "source"
  | "rule"
  | "exit"
  | "traffic"
  | "speed"
  | "download"
  | "upload";

export type SortDirection = "asc" | "desc";

export interface ConnectionSortState {
  key: ConnectionSortKey;
  dir: SortDirection;
}

export const DEFAULT_CONNECTION_SORT: ConnectionSortState = {
  key: "duration",
  dir: "asc",
};

export interface StorageLike {
  getItem: (key: string) => string | null;
  setItem?: (key: string, value: string) => void;
  removeItem?: (key: string) => void;
}

export const DRAWER_ELEMENT_SELECTOR = '[data-pg-conn-drawer="true"]';
export const CONN_ROW_SELECTOR = '[data-conn-row="true"]';
export const MODAL_SURFACE_SELECTOR =
  '[role="dialog"], [aria-modal="true"], .pg-modal-panel, .pg-modal-backdrop:not([data-pg-drawer-backdrop="true"])';

export interface ClosestCapable {
  closest: (selector: string) => unknown;
}

export interface DrawerOutsideClickContext {
  isInsideDrawer: boolean;
  isInsideModal: boolean;
  isInsideConnRow: boolean;
  isModalOpen: boolean;
  isPrimaryButton?: boolean;
}

export interface SortableConnectionLike {
  closedAt?: number;
  id: string;
  start?: string;
  targetHost: string;
  sourceLabel: string;
  sourceIp?: string;
  ruleDisplay: string;
  rawRuleTitle?: string;
  chainSplit: {
    exitNode: string;
    fullPath?: readonly string[];
  };
  download: number;
  upload: number;
  totalSpeed: number;
  metadata?: {
    destinationPort?: string;
  };
}

export interface CachedIpDevice {
  displayName: string;
  source: string;
  iconUrl?: string;
}

export type IpDeviceMap = Record<string, CachedIpDevice>;

export interface ResolvedConnectionSource {
  sourceKey: string;
  sourceLabel: string;
  deviceName: string;
  deviceSource: string;
  deviceIconUrl?: string;
  containerIconUrl?: string;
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
  iconUrl?: string;
}

export interface EnrichedConn extends ClashConnectionItem {
  closedAt?: number;
  targetHost: string;
  downSpeed: number;
  upSpeed: number;
  totalSpeed: number;
  protocol: ProtocolBadge;
  chainSplit: SplitChain;
  ruleDisplay: string;
  parsedRule: ParsedRule;
  rawRuleTitle: string;
  sourceIp: string;
  sourceKey: string;
  sourceLabel: string;
  isContainer: boolean;
  containerHost: string;
  containerName: string;
  containerMode: string;
  deviceName: string;
  deviceSource: string;
  deviceIconUrl?: string;
  containerIconUrl?: string;
}

export interface HistoryConnection extends ClashConnectionItem {
  closedAt: number;
  attribution?: ConnectionEnrichmentItem;
}

export function fromClosedConnection(row: ClosedConnection): HistoryConnection {
  return {
    id: row.id,
    start: row.start,
    closedAt: Date.parse(row.closed_at),
    upload: row.upload,
    download: row.download,
    rule: row.rule,
    rulePayload: row.rule_payload,
    chains: row.chains,
    metadata: {
      network: row.network,
      type: [row.inbound_type, row.inbound_name].filter(Boolean).join("/"),
      host: row.host,
      destinationIP: row.destination_ip,
      destinationPort: row.destination_port,
      sourceIP: row.source_ip,
      sourcePort: row.source_port,
      dnsMode: row.dns_mode,
      processPath: row.process_path,
    },
    attribution: row,
  };
}

export function captureDisconnected(
  previous: readonly ClashConnectionItem[],
  current: readonly ClashConnectionItem[],
  attribution: Readonly<Record<string, ConnectionEnrichmentItem>>,
  now: number
): HistoryConnection[] {
  const active = new Set(current.map((c) => c.id));
  return previous
    .filter((c) => c.id && !active.has(c.id))
    .map((c) => ({ ...c, closedAt: now, attribution: attribution[c.id] }));
}

function mergeAttribution(
  prev?: ConnectionEnrichmentItem,
  next?: ConnectionEnrichmentItem
): ConnectionEnrichmentItem | undefined {
  if (!prev || !next) return next ?? prev;
  const device = isMeaningfulDeviceName(next.device_name, next.source_ip, next.device_source) ? next : prev;
  const container = next.container_host && next.container_name ? next : prev;
  const iconUrl = (next.device_icon_url || prev.device_icon_url || "").trim();
  const containerIconUrl = (next.container_icon_url || prev.container_icon_url || "").trim();
  return {
    source_ip: next.source_ip || prev.source_ip,
    device_name: device.device_name,
    device_source: device.device_source,
    ...(iconUrl ? { device_icon_url: iconUrl } : {}),
    ...(containerIconUrl ? { container_icon_url: containerIconUrl } : {}),
    container_host: container.container_host,
    container_name: container.container_name,
    container_mode: container.container_mode,
    display_label: container.container_name ? container.display_label : device.display_label,
  };
}

export function mergeHistory(
  previous: readonly HistoryConnection[],
  incoming: readonly HistoryConnection[]
): HistoryConnection[] {
  const rows = new Map(previous.map((row) => [row.id, row]));
  for (const row of incoming) {
    if (!row.id || !Number.isFinite(row.closedAt)) continue;
    const old = rows.get(row.id);
    if (!old) {
      rows.set(row.id, row);
      continue;
    }
    const metadata = { ...old.metadata };
    for (const [key, value] of Object.entries(row.metadata ?? {})) {
      if (value) metadata[key as keyof ClashConnectionMetadata] = value;
    }
    rows.set(row.id, {
      ...row,
      metadata,
      start: row.start || old.start,
      chains: row.chains?.length ? row.chains : old.chains,
      rule: row.rule || old.rule,
      rulePayload: row.rulePayload || old.rulePayload,
      closedAt: Math.max(row.closedAt, old.closedAt),
      download: Math.max(row.download, old.download),
      upload: Math.max(row.upload, old.upload),
      attribution: mergeAttribution(old.attribution, row.attribution),
    });
  }
  return [...rows.values()].sort((a, b) => b.closedAt - a.closedAt).slice(0, 500);
}

export function enrichHistory(
  history: HistoryConnection[],
  results: Readonly<Record<string, ConnectionEnrichmentItem>>
): HistoryConnection[] {
  if (!history.some((row) => results[row.id])) return history;
  return history.map((row) => results[row.id]
    ? { ...row, attribution: mergeAttribution(row.attribution, results[row.id]) }
    : row);
}

export function describeConnection(
  c: ClashConnectionItem & { closedAt?: number },
  attribution: ConnectionEnrichmentItem | undefined,
  devices: IpDeviceMap,
  speed = { down: 0, up: 0 }
): EnrichedConn {
  const sourceIp = (c.metadata?.sourceIP || "").trim();
  const ruleDisplay = formatRuleDisplay(c.rule, c.rulePayload);
  return {
    ...c,
    targetHost: c.metadata?.host?.trim() || c.metadata?.destinationIP?.trim() || "-",
    downSpeed: speed.down,
    upSpeed: speed.up,
    totalSpeed: speed.down + speed.up,
    protocol: classifyProtocol(c.metadata?.network),
    chainSplit: splitConnectionChain(c.chains),
    ruleDisplay,
    parsedRule: parseRuleDisplay(ruleDisplay),
    rawRuleTitle: `${c.rule || "final"}${c.rulePayload ? ` (${c.rulePayload})` : ""}`,
    sourceIp,
    ...resolveConnectionSource(sourceIp, attribution, devices),
  };
}

export function filterConnections(
  items: readonly EnrichedConn[],
  search: string,
  sourceFilter: string,
  trafficType: TrafficTypeFilter
): EnrichedConn[] {
  const q = search.trim().toLowerCase();
  return items.filter((c) => {
    if (sourceFilter !== "ALL" && c.sourceKey !== sourceFilter) return false;
    if (!matchesTrafficTypeFilter(c.chainSplit.exitKind, trafficType)) return false;
    if (!q) return true;
    return [
      c.metadata?.host, c.metadata?.destinationIP, c.metadata?.destinationPort, c.metadata?.sourceIP,
      c.metadata?.sourcePort, c.metadata?.network, c.metadata?.type, c.sourceLabel, c.containerHost,
      c.containerName, c.deviceName, c.rule, c.rulePayload, c.ruleDisplay, c.parsedRule.kind,
      c.parsedRule.value, ...(c.chains || []),
    ].filter(Boolean).join(" ").toLowerCase().includes(q);
  });
}

export interface DrawerSnapshotLike {
  closedAt?: number;
  id: string;
  downSpeed: number;
  upSpeed: number;
  totalSpeed: number;
}

export interface DrawerSelectionState<T extends DrawerSnapshotLike> {
  selectedId: string | null;
  snapshot: T | null;
  closedAt: number | null;
  isLive: boolean;
}

export interface InlineFreezeState<T> {
  expandedId: string | null;
  frozenRows: readonly T[] | null;
}

export type InlineFreezeAction<T> =
  | { type: "toggle"; id: string; currentLiveRows: readonly T[] }
  | { type: "collapse" }
  | { type: "mode-change"; mode: ConnectionDetailMode }
  | { type: "disconnect"; id: string };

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
    const iconUrl = (item.device_icon_url || "").trim();
    if (!isMeaningfulDeviceName(item.display_name, ip, item.source)) continue;
    map[ip] = {
      displayName: item.display_name.trim(),
      source: (item.source || "").trim() || "device",
      ...(iconUrl ? { iconUrl } : {}),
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
    if (!a || a.displayName !== b.displayName || a.source !== b.source || (a.iconUrl || "") !== (b.iconUrl || "")) {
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
    const iconUrl = (item.device_icon_url || current?.iconUrl || "").trim();
    if (current && current.displayName === displayName && current.source === source && (current.iconUrl || "") === iconUrl) {
      continue;
    }
    if (!next) next = { ...prev };
    next[ip] = { displayName, source, ...(iconUrl ? { iconUrl } : {}) };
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
  const cached = cleanIp ? ipDeviceMap[cleanIp] : undefined;
  const deviceIconUrl = (metaEnr?.device_icon_url || cached?.iconUrl || "").trim();
  const containerIconUrl = isContainer ? (metaEnr?.container_icon_url || "").trim() : "";

  let deviceName: string;
  let deviceSource: string;

  if (isMeaningfulDeviceName(metaEnr?.device_name, cleanIp, metaEnr?.device_source)) {
    deviceName = metaEnr!.device_name.trim();
    deviceSource = (metaEnr!.device_source || "").trim() || "enriched";
  } else {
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
    ...(deviceIconUrl ? { deviceIconUrl } : {}),
    ...(containerIconUrl ? { containerIconUrl } : {}),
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
  if (norm === "ikuai") return "爱快";
  if (norm === "openwrt") return "OpenWrt";
  if (norm === "asus") return "华硕";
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

export function formatExactTimestamp(iso?: string | number): string {
  if (iso == null || iso === "") return "-";
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return String(iso);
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
    deviceIconUrl?: string;
    containerIconUrl?: string;
  }[]
): SourcePillItem[] {
  const map = new Map<string, SourcePillItem>();
  for (const item of items) {
    const pillIcon = item.isContainer ? item.containerIconUrl : item.deviceIconUrl;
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
      if (!existing.iconUrl && pillIcon) {
        existing.iconUrl = pillIcon;
      }
    } else {
      map.set(item.sourceKey, {
        key: item.sourceKey,
        label: item.sourceLabel,
        isContainer: item.isContainer,
        count: 1,
        ...(pillIcon ? { iconUrl: pillIcon } : {}),
      });
    }
  }
  return [...map.values()].sort(
    (a, b) => b.count - a.count || a.label.localeCompare(b.label)
  );
}

/**
 * Parses a persisted detail mode preference value, safely falling back to
 * "drawer" (right-side inspector drawer) on null, empty, or unknown input.
 */
export function parseDetailMode(
  raw: string | null | undefined
): ConnectionDetailMode {
  return raw === "inline-freeze" ? "inline-freeze" : "drawer";
}

/**
 * Loads the persisted connection detail view preference from storage,
 * gracefully migrating the legacy key (`pg_connections_detail_preview_mode`)
 * to `pg_connections_detail_mode` when present.
 */
export function loadDetailModePreference(
  storage: StorageLike | null | undefined
): ConnectionDetailMode {
  if (!storage) return "drawer";
  try {
    const primary = storage.getItem(CONNECTIONS_DETAIL_MODE_KEY);
    if (primary === "drawer" || primary === "inline-freeze") {
      return primary;
    }
    const legacy = storage.getItem(LEGACY_CONNECTIONS_DETAIL_MODE_KEY);
    if (legacy === "drawer" || legacy === "inline-freeze") {
      storage.setItem?.(CONNECTIONS_DETAIL_MODE_KEY, legacy);
      storage.removeItem?.(LEGACY_CONNECTIONS_DETAIL_MODE_KEY);
      return legacy;
    }
    return "drawer";
  } catch {
    return "drawer";
  }
}

/**
 * Persists the connection detail view preference under `pg_connections_detail_mode`
 * and cleans up any legacy key.
 */
export function saveDetailModePreference(
  storage: StorageLike | null | undefined,
  mode: ConnectionDetailMode
): void {
  if (!storage) return;
  try {
    storage.setItem?.(CONNECTIONS_DETAIL_MODE_KEY, mode);
    storage.removeItem?.(LEGACY_CONNECTIONS_DETAIL_MODE_KEY);
  } catch {
    // ignore storage write failures in restricted environments
  }
}

/**
 * Reconciles right-side inspector drawer state against the latest live
 * connection list:
 * - A history entry keeps its own close time and frozen counters.
 * - While `selectedId` exists in `liveList`, refreshes `snapshot` live and clears
 *   `closedAt` (also resumes live updates if a matching ID reappears or switches
 *   cleanly to a different row).
 * - When `selectedId` leaves `liveList`, keeps the drawer open with the last known
 *   snapshot frozen at zero speed and records `closedAt` once.
 */
export function reconcileDrawerSelection<T extends DrawerSnapshotLike>(
  selectedId: string | null | undefined,
  prevSnapshot: T | null | undefined,
  prevClosedAt: number | null | undefined,
  liveList: readonly T[] | null | undefined,
  now: number
): DrawerSelectionState<T> {
  const cleanId = (selectedId || "").trim();
  if (!cleanId) {
    return {
      selectedId: null,
      snapshot: null,
      closedAt: null,
      isLive: false,
    };
  }

  const liveMatch = Array.isArray(liveList)
    ? liveList.find((item) => item.id === cleanId)
    : undefined;
  if (liveMatch) {
    return {
      selectedId: cleanId,
      snapshot: liveMatch,
      closedAt: liveMatch.closedAt ?? null,
      isLive: liveMatch.closedAt == null,
    };
  }

  if (prevSnapshot && prevSnapshot.id === cleanId) {
    const alreadyZeroed =
      prevSnapshot.downSpeed === 0 &&
      prevSnapshot.upSpeed === 0 &&
      prevSnapshot.totalSpeed === 0;
    const frozenSnapshot: T = alreadyZeroed
      ? prevSnapshot
      : {
          ...prevSnapshot,
          downSpeed: 0,
          upSpeed: 0,
          totalSpeed: 0,
        };
    return {
      selectedId: cleanId,
      snapshot: frozenSnapshot,
      closedAt:
        typeof prevClosedAt === "number" && Number.isFinite(prevClosedAt)
          ? prevClosedAt
          : now,
      isLive: false,
    };
  }

  return {
    selectedId: null,
    snapshot: null,
    closedAt: null,
    isLive: false,
  };
}

/**
 * Pure decision helper for right-side inspector drawer click-outside-to-close.
 * Returns true only when an outside interaction should close the drawer, and
 * false for interactions inside the drawer, inside an open modal/ConfirmDialog,
 * or on another connection row/card (which switches or toggles directly).
 */
export function shouldCloseDrawerOnOutsideInteraction(
  ctx: DrawerOutsideClickContext
): boolean {
  if (ctx.isPrimaryButton === false) return false;
  if (ctx.isModalOpen || ctx.isInsideModal) return false;
  if (ctx.isInsideDrawer) return false;
  if (ctx.isInsideConnRow) return false;
  return true;
}

/**
 * Classifies a DOM-like event target to decide whether clicking it should close
 * an open right-side inspector drawer.
 */
export function classifyDrawerOutsideTarget(
  target: ClosestCapable | null | undefined,
  options: {
    insideDrawerRef?: boolean;
    modalOpen?: boolean;
    primaryButton?: boolean;
  } = {}
): boolean {
  const isInsideDrawer =
    Boolean(options.insideDrawerRef) ||
    Boolean(target?.closest?.(DRAWER_ELEMENT_SELECTOR));
  const isInsideModal = Boolean(target?.closest?.(MODAL_SURFACE_SELECTOR));
  const isInsideConnRow = Boolean(target?.closest?.(CONN_ROW_SELECTOR));
  return shouldCloseDrawerOnOutsideInteraction({
    isInsideDrawer,
    isInsideModal,
    isInsideConnRow,
    isModalOpen: Boolean(options.modalOpen),
    isPrimaryButton: options.primaryButton,
  });
}

/**
 * Returns true when inline detail mode ("inline-freeze") currently has an
 * expanded row and must lock the rendered table snapshot.
 */
export function shouldAutoFreezeInline(
  mode: ConnectionDetailMode,
  expandedId: string | null | undefined
): boolean {
  return mode === "inline-freeze" && Boolean((expandedId || "").trim());
}

/**
 * Pure state reducer for inline detail row expansion and table snapshot freeze
 * lifecycle. Never alters the user's manual Pause toggle.
 */
export function transitionInlineFreezeState<T extends { id: string }>(
  prev: InlineFreezeState<T>,
  action: InlineFreezeAction<T>
): InlineFreezeState<T> {
  if (action.type === "collapse" || action.type === "mode-change") {
    if (prev.expandedId === null && prev.frozenRows === null) return prev;
    return { expandedId: null, frozenRows: null };
  }

  if (action.type === "disconnect") {
    if (prev.expandedId === action.id) {
      return { expandedId: null, frozenRows: null };
    }
    if (prev.frozenRows) {
      const remaining = prev.frozenRows.filter((row) => row.id !== action.id);
      if (remaining.length !== prev.frozenRows.length) {
        return { expandedId: prev.expandedId, frozenRows: remaining };
      }
    }
    return prev;
  }

  const cleanId = (action.id || "").trim();
  if (!cleanId) {
    if (prev.expandedId === null && prev.frozenRows === null) return prev;
    return { expandedId: null, frozenRows: null };
  }

  if (prev.expandedId === cleanId) {
    return { expandedId: null, frozenRows: null };
  }

  // Keep existing frozen list intact when switching directly to another row while frozen
  const lockedRows = prev.frozenRows ?? [...action.currentLiveRows];
  return {
    expandedId: cleanId,
    frozenRows: lockedRows,
  };
}

/**
 * Chooses the active row list to render: frozen snapshot while inline detail
 * mode is inspecting an expanded row, otherwise the live (or manually paused) rows.
 */
export function resolveRenderedConnections<T>(
  mode: ConnectionDetailMode,
  inlineState: InlineFreezeState<T>,
  liveRows: readonly T[]
): readonly T[] {
  if (shouldAutoFreezeInline(mode, inlineState.expandedId) && inlineState.frozenRows) {
    return inlineState.frozenRows;
  }
  return liveRows;
}

/**
 * Default sort direction for each connection column/key:
 * - Numeric throughput/volume keys (`traffic`, `speed`, `download`, `upload`) start `desc`.
 * - Text keys (`host`, `source`, `rule`, `exit`) and `duration` (newest / shortest first) start `asc`.
 */
export function getDefaultSortDirection(key: ConnectionSortKey): SortDirection {
  if (
    key === "closed" ||
    key === "traffic" ||
    key === "speed" ||
    key === "download" ||
    key === "upload"
  ) {
    return "desc";
  }
  return "asc";
}

/**
 * Toggles direction when clicking the active sort key, or switches to a new key
 * using its natural default direction.
 */
export function toggleConnectionSort(
  current: ConnectionSortState,
  clickedKey: ConnectionSortKey
): ConnectionSortState {
  if (current.key === clickedKey) {
    return {
      key: clickedKey,
      dir: current.dir === "asc" ? "desc" : "asc",
    };
  }
  return {
    key: clickedKey,
    dir: getDefaultSortDirection(clickedKey),
  };
}

/**
 * Click handler helper for the "流量" header sub-button: preserves `download` or
 * `upload` when already active from the dropdown so clicking flips its direction
 * cleanly without a dead click; otherwise activates/toggles total `traffic`.
 */
export function toggleTrafficColumnSort(
  current: ConnectionSortState
): ConnectionSortState {
  if (current.key === "download" || current.key === "upload") {
    return toggleConnectionSort(current, current.key);
  }
  return toggleConnectionSort(current, "traffic");
}

/**
 * Computes WAI-ARIA `aria-sort` value for a table column header.
 */
export function getColumnAriaSort(
  current: ConnectionSortState,
  columnKeys: ConnectionSortKey | readonly ConnectionSortKey[]
): "ascending" | "descending" | "none" {
  const keys = Array.isArray(columnKeys) ? columnKeys : [columnKeys];
  if (!keys.includes(current.key)) return "none";
  return current.dir === "asc" ? "ascending" : "descending";
}

const VALID_SORT_KEYS: readonly ConnectionSortKey[] = [
  "closed",
  "duration",
  "host",
  "source",
  "rule",
  "exit",
  "traffic",
  "speed",
  "download",
  "upload",
];

export function encodeSortOption(sort: ConnectionSortState): string {
  return `${sort.key}:${sort.dir}`;
}

export function parseSortOption(raw: string | null | undefined): ConnectionSortState {
  const trimmed = (raw || "").trim();
  const [keyPart, dirPart] = trimmed.split(":");
  if (!VALID_SORT_KEYS.includes(keyPart as ConnectionSortKey)) {
    return DEFAULT_CONNECTION_SORT;
  }
  const key = keyPart as ConnectionSortKey;
  const dir: SortDirection =
    dirPart === "asc" || dirPart === "desc" ? dirPart : getDefaultSortDirection(key);
  return { key, dir };
}

function parseStartTimestamp(iso?: string): number | null {
  if (!iso) return null;
  const ts = Date.parse(iso);
  return Number.isFinite(ts) ? ts : null;
}

function compareStartNewestFirst(a: SortableConnectionLike, b: SortableConnectionLike): number {
  const ta = parseStartTimestamp(a.start);
  const tb = parseStartTimestamp(b.start);
  if (ta === null && tb === null) return 0;
  if (ta === null) return 1;
  if (tb === null) return -1;
  return tb - ta;
}

function normalizeSortText(raw: string | null | undefined): string {
  const s = (raw || "").trim();
  return s === "-" ? "" : s;
}

function compareNullableText(
  a: string | null | undefined,
  b: string | null | undefined,
  dir: SortDirection
): number {
  const textA = normalizeSortText(a);
  const textB = normalizeSortText(b);
  if (!textA && !textB) return 0;
  if (!textA) return 1;
  if (!textB) return -1;
  const cmp = textA.localeCompare(textB, undefined, { numeric: true, sensitivity: "base" });
  return dir === "asc" ? cmp : -cmp;
}

function compareNumbers(a: number, b: number, dir: SortDirection): number {
  const na = Number.isFinite(a) ? a : 0;
  const nb = Number.isFinite(b) ? b : 0;
  const diff = na - nb;
  return dir === "asc" ? diff : -diff;
}

/**
 * Pure, deterministic connection sorter synced 1:1 between clickable desktop
 * table headers and the sort dropdown.
 */
export function sortConnections<T extends SortableConnectionLike>(
  items: readonly T[],
  sort: ConnectionSortState
): T[] {
  const list = [...items];
  const { key, dir } = sort;

  list.sort((a, b) => {
    let diff = 0;

    if (key === "closed") {
      diff = compareNumbers(a.closedAt ?? 0, b.closedAt ?? 0, dir);
    } else if (key === "duration" && a.closedAt != null && b.closedAt != null) {
      const elapsed = (c: SortableConnectionLike) =>
        Math.max(0, (c.closedAt ?? 0) - (parseStartTimestamp(c.start) ?? c.closedAt ?? 0));
      diff = compareNumbers(elapsed(a), elapsed(b), dir);
    } else if (key === "duration") {
      // duration asc = shortest duration = newest start first; desc = longest-lived first
      const ta = parseStartTimestamp(a.start);
      const tb = parseStartTimestamp(b.start);
      if (ta === null && tb === null) {
        diff = 0;
      } else if (ta === null) {
        diff = 1;
      } else if (tb === null) {
        diff = -1;
      } else {
        diff = dir === "asc" ? tb - ta : ta - tb;
      }
    } else if (key === "host") {
      diff = compareNullableText(a.targetHost, b.targetHost, dir);
      if (diff === 0) {
        const pa = Number(a.metadata?.destinationPort || 0);
        const pb = Number(b.metadata?.destinationPort || 0);
        diff = compareNumbers(pa, pb, dir);
      }
    } else if (key === "source") {
      diff = compareNullableText(a.sourceLabel, b.sourceLabel, dir);
      if (diff === 0) {
        diff = compareNullableText(a.sourceIp, b.sourceIp, dir);
      }
    } else if (key === "rule") {
      diff = compareNullableText(a.ruleDisplay, b.ruleDisplay, dir);
      if (diff === 0) {
        diff = compareNullableText(a.rawRuleTitle, b.rawRuleTitle, dir);
      }
    } else if (key === "exit") {
      diff = compareNullableText(a.chainSplit.exitNode, b.chainSplit.exitNode, dir);
      if (diff === 0) {
        diff = compareNullableText(
          (a.chainSplit.fullPath || []).join(" > "),
          (b.chainSplit.fullPath || []).join(" > "),
          dir
        );
      }
    } else if (key === "traffic") {
      const totalA = (a.download || 0) + (a.upload || 0);
      const totalB = (b.download || 0) + (b.upload || 0);
      diff = compareNumbers(totalA, totalB, dir);
      if (diff === 0) diff = compareNumbers(a.download || 0, b.download || 0, dir);
      if (diff === 0) diff = compareNumbers(a.totalSpeed || 0, b.totalSpeed || 0, dir);
    } else if (key === "speed") {
      diff = compareNumbers(a.totalSpeed || 0, b.totalSpeed || 0, dir);
      if (diff === 0) {
        const totalA = (a.download || 0) + (a.upload || 0);
        const totalB = (b.download || 0) + (b.upload || 0);
        diff = compareNumbers(totalA, totalB, "desc");
      }
    } else if (key === "download") {
      diff = compareNumbers(a.download || 0, b.download || 0, dir);
      if (diff === 0) diff = compareNumbers(a.upload || 0, b.upload || 0, dir);
    } else if (key === "upload") {
      diff = compareNumbers(a.upload || 0, b.upload || 0, dir);
      if (diff === 0) diff = compareNumbers(a.download || 0, b.download || 0, dir);
    }

    if (diff !== 0) return diff;
    const newestTie = compareStartNewestFirst(a, b);
    if (newestTie !== 0) return newestTie;
    return a.id.localeCompare(b.id);
  });

  return list;
}

/**
 * Formats connection duration between `isoStart` and `endTimestampMs` (defaults
 * to `Date.now()`). Passing `closedAt` keeps closed drawer snapshots frozen.
 */
export function formatConnectionDuration(
  isoStart?: string,
  endTimestampMs?: number | null
): string {
  if (!isoStart) return "-";
  const ts = Date.parse(isoStart);
  if (Number.isNaN(ts)) return "-";
  const refNow =
    typeof endTimestampMs === "number" && Number.isFinite(endTimestampMs)
      ? endTimestampMs
      : Date.now();
  const sec = Math.max(0, Math.floor((refNow - ts) / 1000));
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ${sec % 60}s`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ${min % 60}m`;
  return `${Math.floor(hr / 24)}d ${hr % 24}h`;
}

/**
 * Formats a Unix epoch timestamp (ms) into local `HH:MM:SS` clock string.
 */
export function formatClockTime(timestampMs: number | null | undefined): string {
  if (typeof timestampMs !== "number" || !Number.isFinite(timestampMs)) return "";
  const dt = new Date(timestampMs);
  if (Number.isNaN(dt.getTime())) return "";
  const pad = (v: number) => String(v).padStart(2, "0");
  return `${pad(dt.getHours())}:${pad(dt.getMinutes())}:${pad(dt.getSeconds())}`;
}
