import type {
  DeploymentMode,
  DnsSyncDelivery,
  EffectiveDnsProvider,
  GatewayDriverKind,
  GatewayPeerSync,
  GatewayPoolEntry,
  GatewayPoolResponse,
  GatewayPoolRole,
  GatewayPoolSyncState,
  GatewayPoolTransport,
  GatewaySync,
  GatewaySyncMap,
} from "../types";

export const PRIMARY_GATEWAY_ID = "gw-primary";
export const REMOTE_ACCESS_OMITTED_TOOLTIP = "远端备用网关已自动剥离本地远程接入入站";

export type GatewayBadgeTone = "good" | "warning" | "critical" | "muted";

export interface GatewaySyncBadgeMeta {
  state: GatewayPoolSyncState | "disabled";
  label: string;
  tone: GatewayBadgeTone;
  bg: string;
  fg: string;
  dotClass: string;
}

export interface OrderedPublishSyncItem {
  id: string;
  name: string;
  role: GatewayPoolRole;
  ok: boolean;
  status: "synced" | "pending_sync" | "out_of_sync" | "failed";
  label: string;
  tone: GatewayBadgeTone;
  bg: string;
  fg: string;
  error: string;
  appliedAt: string | null;
  remoteAccessOmittedNonUds: boolean;
  canReapply: boolean;
}

export interface PreviewValidationSyncItem {
  id: string;
  name: string;
  role: GatewayPoolRole;
  ok: boolean;
  label: string;
  tone: GatewayBadgeTone;
  bg: string;
  fg: string;
  error: string;
  remoteAccessOmittedNonUds: boolean;
}

export interface ResolveStep5SyncInput {
  pool?: GatewayPoolResponse | null;
  liveCommitSha?: string | null;
  liveSyncs?: GatewaySyncMap | null;
  overrideSyncs?: GatewaySyncMap | null;
  overrideSha?: string | null;
}

export interface DnsGatewaySyncItem {
  id: string;
  name: string;
  role: GatewayPoolRole;
  status: "synced" | "pending_sync" | "disabled";
  label: string;
  tone: GatewayBadgeTone;
  error: string;
}

export interface DnsPoolSyncSummary {
  multiGateway: boolean;
  allSynced: boolean;
  totalEnabled: number;
  syncedCount: number;
  pendingCount: number;
  disabledCount: number;
  badgeLabel: string;
  tone: GatewayBadgeTone;
  bg: string;
  fg: string;
  items: DnsGatewaySyncItem[];
}

export interface DnsOperationFailureItem {
  id: string;
  name: string;
  error: string;
}

export function isMultiGatewayPool(pool?: GatewayPoolResponse | null): boolean {
  return Boolean(pool && Array.isArray(pool.gateways) && pool.gateways.length > 1);
}

export function canManageGatewayPool(
  runtimeMode?: DeploymentMode | string | null,
  driver?: GatewayDriverKind | string | null
): boolean {
  if (runtimeMode === "client_only") return false;
  return driver === "native_agent";
}

export function formatGatewayRoleLabel(role: GatewayPoolRole): string {
  return role === "primary" ? "主网关" : "备用网关";
}

function toneColors(tone: GatewayBadgeTone): { bg: string; fg: string; dotClass: string } {
  switch (tone) {
    case "good":
      return { bg: "var(--good-soft)", fg: "var(--good-ink)", dotClass: "pg-status-dot-good" };
    case "warning":
      return { bg: "var(--warning-soft)", fg: "var(--warning-ink)", dotClass: "pg-status-dot-warn" };
    case "critical":
      return { bg: "var(--critical-soft)", fg: "var(--critical-ink)", dotClass: "pg-status-dot-error" };
    default:
      return { bg: "var(--chip)", fg: "var(--text-secondary)", dotClass: "pg-status-dot-muted" };
  }
}

export function formatGatewaySyncBadge(
  entryOrState:
    | Pick<GatewayPoolEntry, "enabled" | "maintenance" | "status">
    | GatewayPoolSyncState
): GatewaySyncBadgeMeta {
  if (typeof entryOrState !== "string") {
    if (!entryOrState.enabled) {
      return { state: "disabled", label: "已停用", tone: "muted", ...toneColors("muted") };
    }
    if (entryOrState.maintenance) {
      return { state: "maintenance", label: "维护中", tone: "muted", ...toneColors("muted") };
    }
    return formatGatewaySyncBadge(entryOrState.status.sync_state);
  }

  switch (entryOrState) {
    case "synced":
      return { state: "synced", label: "已同步", tone: "good", ...toneColors("good") };
    case "pending_sync":
      return { state: "pending_sync", label: "待同步", tone: "warning", ...toneColors("warning") };
    case "out_of_sync":
      return { state: "out_of_sync", label: "需补发", tone: "warning", ...toneColors("warning") };
    case "maintenance":
      return { state: "maintenance", label: "维护中", tone: "muted", ...toneColors("muted") };
    case "unreachable":
    default:
      return { state: "unreachable", label: "离线", tone: "critical", ...toneColors("critical") };
  }
}

export function needsGatewayReapply(entry: GatewayPoolEntry): boolean {
  if (entry.role !== "standby" || !entry.enabled || entry.maintenance) return false;
  return (
    entry.status.sync_state === "pending_sync" ||
    entry.status.sync_state === "out_of_sync"
  );
}

export function isGatewaySyncEntry(
  rec: GatewaySync | GatewayPeerSync | null | undefined
): rec is GatewaySync | GatewayPeerSync {
  return Boolean(rec && typeof rec === "object");
}

export function isPeerSyncRecord(
  rec: GatewaySync | GatewayPeerSync | null | undefined
): rec is GatewayPeerSync {
  return isGatewaySyncEntry(rec) && typeof (rec as GatewayPeerSync).status === "string";
}

/**
 * Returns true only for an actual applied/attempted live delivery record matching the
 * current live generation. Rejects dry-run preview validation entries (empty sha or
 * synced standby without applied_at) and stale generations.
 */
export function isAppliedDeliveryRecord(
  rec: GatewaySync | GatewayPeerSync | null | undefined,
  liveCommitSha?: string | null
): rec is GatewaySync | GatewayPeerSync {
  if (!isGatewaySyncEntry(rec)) return false;
  const sha = typeof rec.sha === "string" ? rec.sha.trim() : "";
  if (!sha) return false;
  const expectedSha = (liveCommitSha || "").trim();
  if (expectedSha && sha !== expectedSha) return false;
  if (isPeerSyncRecord(rec) && rec.status === "synced" && !rec.applied_at) {
    return false;
  }
  return true;
}

function buildItemFromDeliveryRecord(
  id: string,
  rec: GatewaySync | GatewayPeerSync,
  gw: GatewayPoolEntry | undefined,
  role: GatewayPoolRole
): OrderedPublishSyncItem {
  const name = gw?.name || (role === "primary" ? "主网关" : id);
  const error = typeof rec.error === "string" ? rec.error : "";
  const appliedAt = rec.applied_at ?? null;

  if (isPeerSyncRecord(rec)) {
    const remoteAccessOmittedNonUds = Boolean(rec.remote_access_omitted_non_uds);
    const editableStandby = gw ? gw.enabled && !gw.maintenance : true;
    if (rec.status === "synced" && rec.ok) {
      const colors = toneColors("good");
      return {
        id,
        name,
        role,
        ok: true,
        status: "synced",
        label: "已同步",
        tone: "good",
        bg: colors.bg,
        fg: colors.fg,
        error,
        appliedAt,
        remoteAccessOmittedNonUds,
        canReapply: false,
      };
    }
    if (rec.status === "pending_sync") {
      const colors = toneColors("warning");
      return {
        id,
        name,
        role,
        ok: false,
        status: "pending_sync",
        label: "待同步",
        tone: "warning",
        bg: colors.bg,
        fg: colors.fg,
        error,
        appliedAt,
        remoteAccessOmittedNonUds,
        canReapply: role === "standby" && editableStandby,
      };
    }
    const colors = toneColors("critical");
    return {
      id,
      name,
      role,
      ok: false,
      status: "out_of_sync",
      label: "同步失败",
      tone: "critical",
      bg: colors.bg,
      fg: colors.fg,
      error,
      appliedAt,
      remoteAccessOmittedNonUds,
      canReapply: role === "standby" && editableStandby,
    };
  }

  if (rec.ok) {
    const colors = toneColors("good");
    return {
      id,
      name,
      role,
      ok: true,
      status: "synced",
      label: "已同步",
      tone: "good",
      bg: colors.bg,
      fg: colors.fg,
      error,
      appliedAt,
      remoteAccessOmittedNonUds: false,
      canReapply: false,
    };
  }
  const colors = toneColors("critical");
  return {
    id,
    name,
    role,
    ok: false,
    status: "failed",
    label: "同步失败",
    tone: "critical",
    bg: colors.bg,
    fg: colors.fg,
    error,
    appliedAt,
    remoteAccessOmittedNonUds: false,
    canReapply: false,
  };
}

function buildItemFromPoolEntry(gw: GatewayPoolEntry): OrderedPublishSyncItem {
  const badge = formatGatewaySyncBadge(gw);
  const status: OrderedPublishSyncItem["status"] =
    badge.state === "synced"
      ? "synced"
      : badge.state === "pending_sync" || badge.state === "maintenance"
      ? "pending_sync"
      : badge.state === "out_of_sync"
      ? "out_of_sync"
      : "failed";
  return {
    id: gw.id,
    name: gw.name,
    role: gw.role,
    ok: badge.state === "synced",
    status,
    label: badge.label,
    tone: badge.tone,
    bg: badge.bg,
    fg: badge.fg,
    error: gw.status.last_error || "",
    appliedAt: gw.status.last_checked_at,
    remoteAccessOmittedNonUds: false,
    canReapply: needsGatewayReapply(gw),
  };
}

export function orderPublishSyncEntries(
  syncs?: GatewaySyncMap | null,
  gateways?: GatewayPoolEntry[] | null
): OrderedPublishSyncItem[] {
  if (!syncs) return [];
  const entries = Object.entries(syncs).filter(
    (pair): pair is [string, GatewaySync | GatewayPeerSync] => isGatewaySyncEntry(pair[1])
  );
  if (entries.length === 0) return [];

  const gwById = new Map<string, GatewayPoolEntry>();
  const orderIndex = new Map<string, number>();
  (gateways || []).forEach((gw, idx) => {
    gwById.set(gw.id, gw);
    orderIndex.set(gw.id, idx);
  });

  const isPrimaryId = (id: string) => {
    const gw = gwById.get(id);
    if (gw) return gw.role === "primary";
    return id === PRIMARY_GATEWAY_ID;
  };

  // Always place standbys BEFORE primary to mirror Standby-First execution order.
  const sorted = [...entries].sort(([idA], [idB]) => {
    const primaryA = isPrimaryId(idA);
    const primaryB = isPrimaryId(idB);
    if (primaryA !== primaryB) return primaryA ? 1 : -1;
    const idxA = orderIndex.has(idA) ? orderIndex.get(idA)! : Number.MAX_SAFE_INTEGER;
    const idxB = orderIndex.has(idB) ? orderIndex.get(idB)! : Number.MAX_SAFE_INTEGER;
    if (idxA !== idxB) return idxA - idxB;
    return idA.localeCompare(idB);
  });

  return sorted.map(([id, rec]) =>
    buildItemFromDeliveryRecord(id, rec, gwById.get(id), isPrimaryId(id) ? "primary" : "standby")
  );
}

/**
 * Drives Step 5 multi-gateway pills strictly from current pool inventory.
 * - Returns [] whenever pool has <= 1 gateway (even if legacy manifest holds deleted standbys).
 * - Overlays actual applied delivery records only when they match liveCommitSha.
 * - Never renders empty-SHA / unapplied dry-run validation records as 已同步.
 */
export function resolveStep5GatewaySyncEntries(
  input: ResolveStep5SyncInput
): OrderedPublishSyncItem[] {
  const { pool, liveCommitSha, liveSyncs, overrideSyncs, overrideSha } = input;
  if (!isMultiGatewayPool(pool) || !pool) return [];

  const activeMembers = pool.gateways.filter((g) => g.enabled);
  const orderedMembers = [...activeMembers].sort((a, b) => {
    if (a.role !== b.role) return a.role === "primary" ? 1 : -1;
    return 0;
  });

  const expectedSha = (liveCommitSha || "").trim();
  const canUseOverride =
    Boolean(overrideSyncs) &&
    Boolean(overrideSha && overrideSha.trim()) &&
    (!expectedSha || overrideSha!.trim() === expectedSha);

  return orderedMembers.map((gw) => {
    const overrideRec = canUseOverride ? overrideSyncs?.[gw.id] : undefined;
    if (isAppliedDeliveryRecord(overrideRec, expectedSha || overrideSha)) {
      return buildItemFromDeliveryRecord(gw.id, overrideRec, gw, gw.role);
    }
    const liveRec = liveSyncs?.[gw.id];
    if (isAppliedDeliveryRecord(liveRec, expectedSha)) {
      return buildItemFromDeliveryRecord(gw.id, liveRec, gw, gw.role);
    }
    return buildItemFromPoolEntry(gw);
  });
}

/**
 * Formats dry-run preview validation records (Step 3) separately from live Step 5 delivery.
 * Never labels unapplied validation checks as 已同步.
 */
export function formatPreviewValidationEntries(
  syncs?: GatewaySyncMap | null,
  pool?: GatewayPoolResponse | null
): PreviewValidationSyncItem[] {
  if (!isMultiGatewayPool(pool) || !pool || !syncs) return [];
  const standbys = pool.gateways.filter((g) => g.enabled && g.role === "standby");
  const out: PreviewValidationSyncItem[] = [];
  for (const gw of standbys) {
    const rec = syncs[gw.id];
    if (!isGatewaySyncEntry(rec)) continue;
    const error = typeof rec.error === "string" ? rec.error : "";
    const remoteAccessOmittedNonUds = isPeerSyncRecord(rec) && Boolean(rec.remote_access_omitted_non_uds);
    if (rec.ok) {
      const colors = toneColors("good");
      out.push({
        id: gw.id,
        name: gw.name,
        role: gw.role,
        ok: true,
        label: "校验通过",
        tone: "good",
        bg: colors.bg,
        fg: colors.fg,
        error,
        remoteAccessOmittedNonUds,
      });
    } else if (isPeerSyncRecord(rec) && rec.status === "pending_sync") {
      const colors = toneColors("warning");
      out.push({
        id: gw.id,
        name: gw.name,
        role: gw.role,
        ok: false,
        label: gw.maintenance ? "维护跳过" : "预演时离线",
        tone: "warning",
        bg: colors.bg,
        fg: colors.fg,
        error,
        remoteAccessOmittedNonUds,
      });
    } else {
      const colors = toneColors("critical");
      out.push({
        id: gw.id,
        name: gw.name,
        role: gw.role,
        ok: false,
        label: "校验未通过",
        tone: "critical",
        bg: colors.bg,
        fg: colors.fg,
        error,
        remoteAccessOmittedNonUds,
      });
    }
  }
  return out;
}

export function buildFallbackPublishSyncEntries(
  gateways?: GatewayPoolEntry[] | null
): OrderedPublishSyncItem[] {
  if (!gateways || gateways.length <= 1) return [];
  const enabled = gateways.filter((g) => g.enabled);
  const sorted = [...enabled].sort((a, b) => {
    if (a.role !== b.role) return a.role === "primary" ? 1 : -1;
    return 0;
  });
  return sorted.map((gw) => buildItemFromPoolEntry(gw));
}

export function extractPendingDnsDeliveries(
  deliveryMap?: Record<string, DnsSyncDelivery> | null
): Record<string, DnsSyncDelivery> {
  const pending: Record<string, DnsSyncDelivery> = {};
  if (!deliveryMap) return pending;
  for (const [id, d] of Object.entries(deliveryMap)) {
    if (!d) continue;
    if (!d.ok || d.status === "pending_sync") {
      pending[id] = d;
    }
  }
  return pending;
}

export function extractDnsOperationFailures(
  deliveryMap?: Record<string, DnsSyncDelivery> | null,
  gateways?: GatewayPoolEntry[] | null
): DnsOperationFailureItem[] {
  if (!deliveryMap) return [];
  const nameById = new Map<string, string>();
  (gateways || []).forEach((gw) => nameById.set(gw.id, gw.name));
  const out: DnsOperationFailureItem[] = [];
  for (const [id, d] of Object.entries(deliveryMap)) {
    if (!d || (d.ok && d.status !== "pending_sync")) continue;
    out.push({
      id,
      name: nameById.get(id) || id,
      error: d.error || "操作未在备用网关确认",
    });
  }
  return out;
}

export function summarizeDnsSyncState(
  pool?: GatewayPoolResponse | null,
  fullSyncDelivery?: Record<string, DnsSyncDelivery> | null,
  partialConfigFailures?: Record<string, DnsSyncDelivery> | null
): DnsPoolSyncSummary {
  const emptyColors = toneColors("good");
  if (!isMultiGatewayPool(pool)) {
    return {
      multiGateway: false,
      allSynced: true,
      totalEnabled: pool?.gateways?.filter((g) => g.enabled).length ?? 0,
      syncedCount: 0,
      pendingCount: 0,
      disabledCount: 0,
      badgeLabel: "",
      tone: "good",
      bg: emptyColors.bg,
      fg: emptyColors.fg,
      items: [],
    };
  }

  const enabledNative = pool!.gateways.filter((g) => g.enabled && g.driver === "native_agent");
  const primary = enabledNative.find((g) => g.role === "primary" || g.id === PRIMARY_GATEWAY_ID);
  const primaryRewritesHash = primary?.status.dns_rewrites_sha256 || "";
  const primaryUpstreamsHash = primary?.status.dns_upstreams_sha256 || "";

  let syncedCount = 0;
  let pendingCount = 0;
  let disabledCount = 0;

  const items: DnsGatewaySyncItem[] = enabledNative.map((gw) => {
    const partialFail = partialConfigFailures?.[gw.id];
    if (partialFail && (!partialFail.ok || partialFail.status === "pending_sync")) {
      pendingCount += 1;
      return {
        id: gw.id,
        name: gw.name,
        role: gw.role,
        status: "pending_sync",
        label: "待同步",
        tone: "warning",
        error: partialFail.error || "内置 DNS 待同步，请检查网络后重试",
      };
    }

    const delivered = fullSyncDelivery?.[gw.id];
    if (delivered) {
      if (delivered.status === "disabled") {
        disabledCount += 1;
        return {
          id: gw.id,
          name: gw.name,
          role: gw.role,
          status: "disabled",
          label: "未开启内置 DNS",
          tone: "muted",
          error: delivered.error || "",
        };
      }
      if (delivered.ok && delivered.status === "synced") {
        syncedCount += 1;
        return {
          id: gw.id,
          name: gw.name,
          role: gw.role,
          status: "synced",
          label: "已同步",
          tone: "good",
          error: "",
        };
      }
      pendingCount += 1;
      return {
        id: gw.id,
        name: gw.name,
        role: gw.role,
        status: "pending_sync",
        label: "待同步",
        tone: "warning",
        error: delivered.error || "内置 DNS 待同步，请检查网络后重试",
      };
    }

    if (gw.maintenance) {
      pendingCount += 1;
      return {
        id: gw.id,
        name: gw.name,
        role: gw.role,
        status: "pending_sync",
        label: "维护中",
        tone: "warning",
        error: "维护中，退出维护后请同步 DNS",
      };
    }

    if (!gw.status.reachable) {
      pendingCount += 1;
      return {
        id: gw.id,
        name: gw.name,
        role: gw.role,
        status: "pending_sync",
        label: "待同步",
        tone: "warning",
        error: gw.status.last_error || "网关离线，恢复在线后请重新同步",
      };
    }

    if (!gw.status.dns_enabled) {
      disabledCount += 1;
      return {
        id: gw.id,
        name: gw.name,
        role: gw.role,
        status: "disabled",
        label: "未开启内置 DNS",
        tone: "muted",
        error: "",
      };
    }

    const rewriteMismatch =
      Boolean(primaryRewritesHash) &&
      gw.status.dns_rewrites_sha256 !== primaryRewritesHash;
    const upstreamMismatch =
      Boolean(primaryUpstreamsHash) &&
      gw.status.dns_upstreams_sha256 !== primaryUpstreamsHash;

    if (rewriteMismatch || upstreamMismatch) {
      pendingCount += 1;
      return {
        id: gw.id,
        name: gw.name,
        role: gw.role,
        status: "pending_sync",
        label: "待同步",
        tone: "warning",
        error: "重写规则或上游配置与主网关不一致",
      };
    }

    syncedCount += 1;
    return {
      id: gw.id,
      name: gw.name,
      role: gw.role,
      status: "synced",
      label: "已同步",
      tone: "good",
      error: "",
    };
  });

  const allSynced = pendingCount === 0;
  const tone: GatewayBadgeTone = allSynced ? "good" : "warning";
  const colors = toneColors(tone);

  return {
    multiGateway: true,
    allSynced,
    totalEnabled: enabledNative.length,
    syncedCount,
    pendingCount,
    disabledCount,
    badgeLabel: allSynced ? "多网关已同步" : "部分网关待同步",
    tone,
    bg: colors.bg,
    fg: colors.fg,
    items,
  };
}

export function sanitizeDnsGatewayScope(
  scope: string,
  effectiveProvider?: EffectiveDnsProvider | string | null,
  pool?: GatewayPoolResponse | null
): string {
  const trimmed = (scope || "").trim();
  if (!trimmed) return "";
  if (effectiveProvider !== "builtin" || !isMultiGatewayPool(pool) || !pool) {
    return "";
  }
  if (trimmed === "all") return "all";
  const valid = pool.gateways.some(
    (g) => g.id === trimmed && g.enabled && g.driver === "native_agent"
  );
  return valid ? trimmed : "";
}

export function isGatewayRuntimeWsEligible(params: {
  isClientOnly: boolean;
  multiGateway: boolean;
  selectedGateway?: GatewayPoolEntry | null;
  fallbackGatewayConfigured: boolean;
}): boolean {
  if (params.isClientOnly) return false;
  if (params.multiGateway && params.selectedGateway) {
    if (!params.selectedGateway.enabled || params.selectedGateway.maintenance) return false;
    return Boolean(params.selectedGateway.api_url.trim());
  }
  return params.fallbackGatewayConfigured;
}

export function shouldAcceptPoolSnapshot(params: {
  requestSeq: number;
  latestSeq: number;
  incomingRevision: number;
  currentRevision: number;
  hasError?: boolean;
}): boolean {
  if (params.requestSeq !== params.latestSeq) return false;
  if (!params.hasError && params.incomingRevision < params.currentRevision) return false;
  return true;
}

export function maskGatewayControlEndpoint(
  url?: string | null,
  transport?: GatewayPoolTransport | string | null
): string {
  const raw = (url || "").trim();
  if (transport === "uds" || !raw) {
    return "本机控制通道";
  }
  try {
    const parsed = new URL(raw);
    if (parsed.host) {
      return parsed.host;
    }
  } catch {
    // Fallback below for non-standard host:port input
  }
  const stripped = raw
    .replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "")
    .replace(/^[^@/]+@/, "")
    .split("/")[0]
    .trim();
  return stripped || "远端控制地址";
}

export function formatJoinTokenCountdown(
  expiresAtIso: string,
  nowMs = Date.now()
): { remainingSec: number; expired: boolean; label: string } {
  const expiresMs = Date.parse(expiresAtIso);
  if (Number.isNaN(expiresMs)) {
    return { remainingSec: 0, expired: true, label: "已过期" };
  }
  const remainingSec = Math.max(0, Math.floor((expiresMs - nowMs) / 1000));
  if (remainingSec <= 0) {
    return { remainingSec: 0, expired: true, label: "已过期" };
  }
  const mins = String(Math.floor(remainingSec / 60)).padStart(2, "0");
  const secs = String(remainingSec % 60).padStart(2, "0");
  return {
    remainingSec,
    expired: false,
    label: `剩余 ${mins}:${secs}`,
  };
}
