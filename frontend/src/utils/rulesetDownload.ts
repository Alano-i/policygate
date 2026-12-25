import type {
  DownloadDetourOptions,
  GatewayRulesetsStatus,
  PolicyDocument,
  PolicyResponse,
  RulesetEvent,
  RulesetIndexStatus,
} from "../types";

export const DIRECT_DETOUR_TAG = "全球直连";
export const LEGACY_DIRECT_DETOUR_TAG = "🎯 全球直连";
export const AUTO_GROUP_TAG = "自动选择";
export const DEFAULT_PROXY_GROUP_TAG = "🚀 默认代理";
export const MANUAL_GROUP_TAG = "手动选择";
export const GLOBAL_GROUP_TAG = "GLOBAL";
export const HELPER_GROUP_TAG = "延迟辅助";

export const DIRECT_DETOUR_OPTION_LABEL = "直连（默认 · 如已配置 gh_proxy 则走加速）";
export const GATEWAY_LEGACY_SSH_HINT =
  "当前网关驱动（SSH 模式）未提供规则集日志接口，可在概览页实时日志中查看";
export const GATEWAY_UNAVAILABLE_HINT =
  "暂时无法读取网关规则集日志接口（控制口暂不可达或读取超时），可在概览页实时日志中查看";
export const DETOUR_RECOMMENDATION_HINT =
  "建议选带故障转移的策略组（如 🚀 默认代理）；指定代理时跳过 gh_proxy 加速。";
export const DIRTY_YAML_BLOCK_MESSAGE =
  "YAML 编辑器存在未保存修改，请先保存或撤销 YAML 改动后再切换规则集下载出口";
export const POLICY_BUSY_BLOCK_MESSAGE =
  "正在保存其他策略改动，请等待完成后再试";
export const DRAFT_STALE_BLOCK_MESSAGE =
  "策略草稿状态已过期，请先重新同步策略后再保存";
export const OPTIONS_STALE_BLOCK_MESSAGE =
  "可选规则集下载出口正在同步，请等待同步完成或重试后再切换";

const RESERVED_TARGETS = new Set(["", "DIRECT", "REJECT", DIRECT_DETOUR_TAG]);
const SAFE_FALLBACK_GROUPS = [
  AUTO_GROUP_TAG,
  MANUAL_GROUP_TAG,
  GLOBAL_GROUP_TAG,
  HELPER_GROUP_TAG,
];

export interface DetourOption {
  value: string;
  label: string;
  disabled?: boolean;
}

export interface DownloadDetourOptionGroups {
  directOption: DetourOption;
  groupOptions: DetourOption[];
  nodeOptions: DetourOption[];
  unavailableDraftOption: DetourOption | null;
  selectedValue: string;
  hasAuthoritativeOptions: boolean;
}

export interface DetourMutationGuardResult {
  allowed: boolean;
  reason: "ok" | "dirty_yaml" | "policy_busy" | "draft_stale" | "options_stale";
  message: string;
}

export interface PolicyReadToken {
  readonly eligible: boolean;
  readonly writeEpoch: number;
  readonly readSeq: number;
}

export interface PolicyMutationFinishOptions {
  accept?: () => void;
  clearStale?: boolean;
  markDraftStale?: boolean;
}

export interface PolicyMutationFinishResult {
  accepted: boolean;
  needsDeferredRefresh: boolean;
}

export interface PolicyMutationCoordinator {
  isBusy: () => boolean;
  isSyncingRead: () => boolean;
  isDraftStale: () => boolean;
  isOptionsStale: () => boolean;
  markDraftStale: () => void;
  markOptionsStale: () => void;
  beginMutation: (opts?: { allowWhileDraftStale?: boolean }) => number | null;
  finishMutation: (
    token: number,
    opts?: PolicyMutationFinishOptions
  ) => PolicyMutationFinishResult;
  beginRead: () => PolicyReadToken;
  shouldAcceptRead: (token: PolicyReadToken) => boolean;
  isLatestRead: (token: PolicyReadToken) => boolean;
  acceptRead: (token: PolicyReadToken, accept?: () => void) => boolean;
  settleRead: (token: PolicyReadToken) => void;
  requestDeferredRefresh: () => void;
}

export interface SaveWithSecondaryReloadResult<T = unknown> {
  saved: boolean;
  value?: T;
  reloadOk: boolean;
  reloadError?: unknown;
}

/**
 * Persists a primary mutation and runs a secondary reload independently so a
 * failed secondary reload never marks an already-accepted write as unsaved.
 */
export async function runSaveWithSecondaryReload<T>(params: {
  saveFn: () => Promise<{ saved: boolean; value?: T }>;
  reloadFn: () => Promise<void>;
}): Promise<SaveWithSecondaryReloadResult<T>> {
  const primary = await params.saveFn();
  if (!primary.saved) {
    return { saved: false, reloadOk: false };
  }
  try {
    await params.reloadFn();
    return { saved: true, value: primary.value, reloadOk: true };
  } catch (reloadError) {
    return { saved: true, value: primary.value, reloadOk: false, reloadError };
  }
}

export function canAuthorizePublish(params: {
  previewPassed: boolean;
  hasChanges: boolean;
  running: boolean;
  policyBusy: boolean;
  draftStale: boolean;
}): boolean {
  return (
    params.previewPassed &&
    params.hasChanges &&
    !params.running &&
    !params.policyBusy &&
    !params.draftStale
  );
}

export type PolicyMutationRunResult<T> =
  | { started: true; value: T; needsDeferredRefresh: boolean }
  | { started: false; busy?: true; draftStale?: true };

export type RunPolicyMutation = <T>(
  fn: () => Promise<T>,
  onSuccess?: (value: T) => void
) => Promise<PolicyMutationRunResult<T>>;

export interface RollbackExecutionResult<T = unknown> {
  started: boolean;
  busy?: boolean;
  rollbackResult?: T;
  rollbackError?: unknown;
  synced: boolean;
  syncError?: unknown;
}

export type RunRollbackMutation = <T>(
  rollbackFn: () => Promise<T>,
  opts?: {
    onRollbackSynced?: (result: T | undefined, rollbackError: unknown) => void;
  }
) => Promise<RollbackExecutionResult<T>>;

export interface RulesetIndexSummary {
  loaded: boolean;
  loadFailed: boolean;
  recheckStalled: boolean;
  state: "loading" | "refreshing" | "ready" | "warn" | "error" | "empty";
  badgeLabel: string;
  countsText: string;
  geositeCategories: number;
  surgeLists: number;
  geositeUpdatedAt: string | null;
  surgeUpdatedAt: string | null;
  lastUpdatedAt: string | null;
  lastUpdatedText: string;
  autoRefreshEnabled: boolean;
  autoRefreshTime: string;
  nextAutoRefreshAt: string | null;
  nextRefreshText: string;
  fetchProxyConfigured: boolean;
  lastRefreshViaProxy: boolean;
  proxyBadge: { tone: "accent" | "neutral"; label: string; title: string } | null;
  hasError: boolean;
  errorMessage: string | null;
}

export interface GatewayRulesetsSummary {
  loaded: boolean;
  loadFailed: boolean;
  hasLive: boolean;
  available: boolean;
  source: "native_agent" | "legacy_ssh" | "unavailable";
  totalRemoteRulesets: number;
  liveDetourNormalized: string;
  liveDetourLabel: string;
  isDirectDetour: boolean;
  recentUpdates: RulesetEvent[];
  recentErrors: RulesetEvent[];
  updateCount: number;
  errorCount: number;
  hasLogs: boolean;
  hasErrors: boolean;
  lastActivityAt: string;
  lastActivityText: string;
  activitySummaryText: string;
  statusTone: "ok" | "warn" | "neutral";
  statusLabel: string;
  unavailableMessage: string | null;
  emptyLogMessage: string | null;
}

export interface DetourSaveFeedback {
  kind: "ok" | "warn" | "error";
  message: string;
}

function cleanText(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

/**
 * Normalizes a ruleset download detour value.
 * Empty string, DIRECT, and 🎯 全球直连 all normalize to "" (direct mode).
 */
export function normalizeDownloadDetour(value: string | null | undefined): string {
  const trimmed = cleanText(value);
  if (
    !trimmed ||
    trimmed === "DIRECT" ||
    trimmed === DIRECT_DETOUR_TAG ||
    trimmed === LEGACY_DIRECT_DETOUR_TAG
  ) {
    return "";
  }
  if (trimmed === "♻️ 自动选择") return AUTO_GROUP_TAG;
  if (trimmed === "🐸 手动选择") return MANUAL_GROUP_TAG;
  if (trimmed === "🍃 延迟辅助") return HELPER_GROUP_TAG;
  return trimmed;
}

export function isDirectDownloadDetour(value: string | null | undefined): boolean {
  return normalizeDownloadDetour(value) === "";
}

export function formatDownloadDetourLabel(value: string | null | undefined): string {
  const normalized = normalizeDownloadDetour(value);
  return normalized || DIRECT_DETOUR_TAG;
}

/**
 * Compares draft detour against live gateway detour only when a live generation
 * exists (`hasLive === true`) and the gateway ruleset status has loaded.
 */
export function hasPendingDetourChange(
  draftDetour: string | null | undefined,
  gateway: GatewayRulesetsStatus | null | undefined,
  hasLive = true
): boolean {
  if (!hasLive || !gateway) return false;
  return normalizeDownloadDetour(draftDetour) !== normalizeDownloadDetour(gateway.download_detour);
}

/**
 * Guard checked before issuing a detour mutation so unsaved YAML edits,
 * concurrent policy writes, or stale draft/options are never silently clobbered.
 */
export function evaluateDetourMutationGuard(params: {
  yamlDirty: boolean;
  policyBusy: boolean;
  draftStale?: boolean;
  optionsStale?: boolean;
}): DetourMutationGuardResult {
  if (params.policyBusy) {
    return {
      allowed: false,
      reason: "policy_busy",
      message: POLICY_BUSY_BLOCK_MESSAGE,
    };
  }
  if (params.draftStale) {
    return {
      allowed: false,
      reason: "draft_stale",
      message: DRAFT_STALE_BLOCK_MESSAGE,
    };
  }
  if (params.optionsStale) {
    return {
      allowed: false,
      reason: "options_stale",
      message: OPTIONS_STALE_BLOCK_MESSAGE,
    };
  }
  if (params.yamlDirty) {
    return {
      allowed: false,
      reason: "dirty_yaml",
      message: DIRTY_YAML_BLOCK_MESSAGE,
    };
  }
  return { allowed: true, reason: "ok", message: "" };
}

/**
 * Synchronous coordinator ensuring:
 * 1. At most one full-policy write (including history rollback + post-sync) runs at a time.
 * 2. Reads are invalidated across BOTH write start and write settlement (and reads started
 *    while a write is in flight are permanently ineligible and coalesced into a single
 *    post-settlement refresh).
 * 3. Competing GETs use a monotonic `readSeq` so reversed/out-of-order responses never
 *    overwrite newer state or prematurely clear stale flags.
 * 4. Inventory/sync staleness flags gate writes until fresh policy synchronization succeeds.
 */
export function createPolicyMutationCoordinator(): PolicyMutationCoordinator {
  let inFlight = false;
  let activeToken = 0;
  let writeEpoch = 0;
  let latestReadSeq = 0;
  let activeEligibleReadSeq: number | null = null;
  let draftStale = false;
  let optionsStale = false;
  let deferredRefreshQueued = false;

  const isTokenCurrentRead = (token: PolicyReadToken): boolean =>
    token.eligible &&
    !inFlight &&
    token.writeEpoch === writeEpoch &&
    token.readSeq === latestReadSeq;

  return {
    isBusy: () => inFlight,
    isSyncingRead: () => activeEligibleReadSeq !== null && !inFlight,
    isDraftStale: () => draftStale,
    isOptionsStale: () => optionsStale,
    markDraftStale: () => {
      draftStale = true;
      optionsStale = true;
    },
    markOptionsStale: () => {
      optionsStale = true;
    },
    beginMutation: (opts) => {
      if (inFlight) return null;
      if (draftStale && !opts?.allowWhileDraftStale) return null;
      inFlight = true;
      activeEligibleReadSeq = null;
      writeEpoch += 1;
      activeToken = writeEpoch;
      return activeToken;
    },
    finishMutation: (token, opts) => {
      if (!inFlight || token !== activeToken) {
        return { accepted: false, needsDeferredRefresh: false };
      }
      inFlight = false;
      activeToken = 0;
      activeEligibleReadSeq = null;
      // Advance epoch on write settlement as well so any read begun before or
      // during this write can never match after settlement.
      writeEpoch += 1;

      let needsDeferredRefresh = deferredRefreshQueued;
      deferredRefreshQueued = false;

      if (opts?.markDraftStale) {
        draftStale = true;
        optionsStale = true;
      } else if (opts?.clearStale) {
        draftStale = false;
        if (!needsDeferredRefresh) {
          optionsStale = false;
        }
      } else if (optionsStale) {
        needsDeferredRefresh = true;
      }

      if (opts?.accept) {
        opts.accept();
      }
      return { accepted: true, needsDeferredRefresh };
    },
    beginRead: () => {
      if (inFlight) {
        deferredRefreshQueued = true;
        return { eligible: false, writeEpoch, readSeq: 0 };
      }
      latestReadSeq += 1;
      activeEligibleReadSeq = latestReadSeq;
      return { eligible: true, writeEpoch, readSeq: latestReadSeq };
    },
    shouldAcceptRead: (token) => isTokenCurrentRead(token),
    isLatestRead: (token) => isTokenCurrentRead(token),
    acceptRead: (token, accept) => {
      if (!isTokenCurrentRead(token)) return false;
      if (activeEligibleReadSeq === token.readSeq) {
        activeEligibleReadSeq = null;
      }
      draftStale = false;
      optionsStale = false;
      accept?.();
      return true;
    },
    settleRead: (token) => {
      if (token.eligible && activeEligibleReadSeq === token.readSeq) {
        activeEligibleReadSeq = null;
      }
    },
    requestDeferredRefresh: () => {
      if (inFlight) {
        deferredRefreshQueued = true;
      }
    },
  };
}

export async function executeCoordinatedPolicyMutation<T>(
  coordinator: PolicyMutationCoordinator,
  fn: () => Promise<T>,
  onSuccess?: (value: T) => void,
  onDeferredRefresh?: () => void
): Promise<PolicyMutationRunResult<T>> {
  if (coordinator.isBusy()) {
    return { started: false, busy: true };
  }
  if (coordinator.isDraftStale()) {
    return { started: false, draftStale: true };
  }
  const token = coordinator.beginMutation();
  if (token === null) {
    return coordinator.isBusy() ? { started: false, busy: true } : { started: false, draftStale: true };
  }
  try {
    const value = await fn();
    const settled = coordinator.finishMutation(token, {
      clearStale: true,
      accept: () => {
        onSuccess?.(value);
      },
    });
    if (settled.needsDeferredRefresh) {
      onDeferredRefresh?.();
    }
    return { started: true, value, needsDeferredRefresh: settled.needsDeferredRefresh };
  } catch (ex) {
    const settled = coordinator.finishMutation(token);
    if (settled.needsDeferredRefresh) {
      onDeferredRefresh?.();
    }
    throw ex;
  }
}

/**
 * Determines whether a failed rollback request may still have mutated the draft on the server.
 * HTTP 422 explicitly occurs after the backend restores the historical draft and auto-publish
 * validation fails; 5xx or unknown transport errors are also treated conservatively.
 */
export function rollbackErrorMayHaveMutatedDraft(err: unknown): boolean {
  if (!err || typeof err !== "object") return true;
  const status = (err as { status?: unknown }).status;
  if (typeof status !== "number") return true;
  if (status === 422 || status >= 500) return true;
  return false;
}

/**
 * Executes a history rollback (draft restore or auto-publish rollback) under the
 * shared policy mutation coordinator, holding the lock until post-rollback policy
 * synchronization completes (including on HTTP 422 after draft restore).
 * If post-rollback synchronization fails, marks draft/options stale so subsequent
 * full-policy writes are blocked until a retry sync succeeds.
 */
export async function executeCoordinatedRollback<T, P>(
  coordinator: PolicyMutationCoordinator,
  params: {
    rollbackFn: () => Promise<T>;
    syncPolicyFn: () => Promise<P>;
    applyPolicy: (policyRes: P) => void;
    onDeferredRefresh?: () => void;
  }
): Promise<RollbackExecutionResult<T> & { needsDeferredRefresh?: boolean }> {
  if (coordinator.isBusy()) {
    return { started: false, busy: true, synced: false };
  }
  const token = coordinator.beginMutation({ allowWhileDraftStale: true });
  if (token === null) {
    return { started: false, busy: true, synced: false };
  }

  let rollbackResult: T | undefined;
  let rollbackError: unknown;
  let shouldSync = false;

  try {
    rollbackResult = await params.rollbackFn();
    shouldSync = true;
  } catch (err) {
    rollbackError = err;
    shouldSync = rollbackErrorMayHaveMutatedDraft(err);
  }

  if (!shouldSync) {
    const settled = coordinator.finishMutation(token);
    if (settled.needsDeferredRefresh) {
      params.onDeferredRefresh?.();
    }
    return {
      started: true,
      rollbackError,
      synced: false,
      needsDeferredRefresh: settled.needsDeferredRefresh,
    };
  }

  try {
    const freshPolicy = await params.syncPolicyFn();
    const settled = coordinator.finishMutation(token, {
      clearStale: true,
      accept: () => {
        params.applyPolicy(freshPolicy);
      },
    });
    if (settled.needsDeferredRefresh) {
      params.onDeferredRefresh?.();
    }
    return {
      started: true,
      rollbackResult,
      rollbackError,
      synced: true,
      needsDeferredRefresh: settled.needsDeferredRefresh,
    };
  } catch (syncError) {
    const settled = coordinator.finishMutation(token, { markDraftStale: true });
    return {
      started: true,
      rollbackResult,
      rollbackError,
      synced: false,
      syncError,
      needsDeferredRefresh: settled.needsDeferredRefresh,
    };
  }
}

/**
 * Builds dropdown options from the authoritative backend `download_detour_options`
 * payload (exact backend order, groups then nodes). If the current non-direct
 * draft value is absent from the returned lists, retains it as a disabled
 * unavailable option until the user switches to a valid target.
 */
export function buildDownloadDetourOptions(
  policy: PolicyDocument,
  authoritativeOptions?: DownloadDetourOptions | null
): DownloadDetourOptionGroups {
  const hasAuthoritativeOptions = Boolean(
    authoritativeOptions &&
      Array.isArray(authoritativeOptions.groups) &&
      Array.isArray(authoritativeOptions.nodes)
  );

  const groupOptions: DetourOption[] = [];
  const seenGroups = new Set<string>();
  const rawGroups = hasAuthoritativeOptions ? authoritativeOptions!.groups : SAFE_FALLBACK_GROUPS;
  for (const raw of rawGroups) {
    const tag = cleanText(raw);
    if (!tag || RESERVED_TARGETS.has(tag) || seenGroups.has(tag)) continue;
    seenGroups.add(tag);
    groupOptions.push({ value: tag, label: tag });
  }

  const nodeOptions: DetourOption[] = [];
  const seenNodes = new Set<string>();
  const rawNodes = hasAuthoritativeOptions ? authoritativeOptions!.nodes : [];
  for (const raw of rawNodes) {
    const tag = cleanText(raw);
    if (!tag || RESERVED_TARGETS.has(tag) || seenGroups.has(tag) || seenNodes.has(tag)) continue;
    seenNodes.add(tag);
    nodeOptions.push({ value: tag, label: tag });
  }

  const selectedValue = normalizeDownloadDetour(policy.settings?.ruleset_download_detour);
  const isAvailable =
    selectedValue === "" || seenGroups.has(selectedValue) || seenNodes.has(selectedValue);

  const unavailableDraftOption: DetourOption | null = isAvailable
    ? null
    : {
        value: selectedValue,
        label: `${selectedValue}（当前草稿值 · 不可用）`,
        disabled: true,
      };

  return {
    directOption: { value: "", label: DIRECT_DETOUR_OPTION_LABEL },
    groupOptions,
    nodeOptions,
    unavailableDraftOption,
    selectedValue,
    hasAuthoritativeOptions,
  };
}

/**
 * Returns a new PolicyDocument with settings.ruleset_download_detour updated
 * while preserving all other settings fields untouched.
 */
export function buildPolicyWithDownloadDetour(
  policy: PolicyDocument,
  nextDetour: string
): PolicyDocument {
  const normalized = normalizeDownloadDetour(nextDetour);
  return {
    ...policy,
    settings: {
      ...(policy.settings || {}),
      ruleset_download_detour: normalized,
    },
  };
}

export function summarizeDetourSaveResult(
  res: PolicyResponse,
  selectedDetour: string
): DetourSaveFeedback {
  if (res.compile && !res.compile.ok) {
    const errors = (res.compile.errors || []).filter(Boolean);
    return {
      kind: "error",
      message:
        errors.length > 0
          ? `草稿已保存，但存在编译错误：${errors.join("；")}`
          : "草稿已保存，但存在编译错误，请修正后再发布",
    };
  }

  const warnings = (res.compile?.warnings || []).filter(Boolean);
  if (warnings.length > 0) {
    const detourWarnings = warnings.filter((w) =>
      /ruleset_download_detour|冷启动|下载出口/.test(w)
    );
    if (detourWarnings.length > 0) {
      return {
        kind: "warn",
        message: `已保存规则集下载出口至草稿（待发布），注意：${detourWarnings.join("；")}`,
      };
    }
    return {
      kind: "warn",
      message: `已保存规则集下载出口至草稿（编译提示：${warnings[0]}${
        warnings.length > 1 ? ` 等 ${warnings.length} 项` : ""
      }）`,
    };
  }

  const normalized = normalizeDownloadDetour(selectedDetour);
  if (!normalized) {
    return {
      kind: "ok",
      message: "规则集下载出口已设为直连（如已配置 gh_proxy 则走加速），已保存至草稿，发布后生效",
    };
  }
  return {
    kind: "ok",
    message: `规则集下载出口已设为「${normalized}」（sing-box 及支持的 Clash 规则集将跳过 gh_proxy），已保存至草稿，发布后生效`,
  };
}

export function formatShortDateTime(
  iso: string | null | undefined,
  includeSeconds = false
): string {
  if (!iso || typeof iso !== "string") return "";
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return "";
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  const base = `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(
    d.getMinutes()
  )}`;
  return includeSeconds ? `${base}:${pad(d.getSeconds())}` : base;
}

export function formatEventTimestamp(iso: string | null | undefined): string {
  return formatShortDateTime(iso, true) || "时间未知";
}

export function pickLatestValidTimestamp(
  ...candidates: Array<string | null | undefined>
): string | null {
  let latestIso: string | null = null;
  let latestMs = -Infinity;
  for (const raw of candidates) {
    if (!raw || typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const ms = Date.parse(trimmed);
    if (Number.isNaN(ms)) continue;
    if (ms > latestMs) {
      latestMs = ms;
      latestIso = trimmed;
    }
  }
  return latestIso;
}

export function formatRulesetIndexSummary(
  status: RulesetIndexStatus | null | undefined,
  loadError?: string | null,
  opts?: { recheckStalled?: boolean }
): RulesetIndexSummary {
  const errMsg = cleanText(loadError) || null;
  const recheckStalled = Boolean(opts?.recheckStalled);

  if (!status) {
    if (errMsg) {
      return {
        loaded: false,
        loadFailed: true,
        recheckStalled: false,
        state: "error",
        badgeLabel: "读取失败",
        countsText: "无法读取规则库索引状态",
        geositeCategories: 0,
        surgeLists: 0,
        geositeUpdatedAt: null,
        surgeUpdatedAt: null,
        lastUpdatedAt: null,
        lastUpdatedText: "—",
        autoRefreshEnabled: true,
        autoRefreshTime: "04:30",
        nextAutoRefreshAt: null,
        nextRefreshText: "—",
        fetchProxyConfigured: false,
        lastRefreshViaProxy: false,
        proxyBadge: null,
        hasError: true,
        errorMessage: errMsg,
      };
    }
    return {
      loaded: false,
      loadFailed: false,
      recheckStalled: false,
      state: "loading",
      badgeLabel: "加载中",
      countsText: "正在读取规则库状态...",
      geositeCategories: 0,
      surgeLists: 0,
      geositeUpdatedAt: null,
      surgeUpdatedAt: null,
      lastUpdatedAt: null,
      lastUpdatedText: "—",
      autoRefreshEnabled: true,
      autoRefreshTime: "04:30",
      nextAutoRefreshAt: null,
      nextRefreshText: "每天 04:30",
      fetchProxyConfigured: false,
      lastRefreshViaProxy: false,
      proxyBadge: null,
      hasError: false,
      errorMessage: null,
    };
  }

  const geositeCategories = Math.max(0, Number(status.geosite_categories || 0));
  const surgeLists = Math.max(0, Number(status.surge_lists || 0));
  const errorMessage = cleanText(status.last_error) || null;
  const hasError = Boolean(errorMessage);
  const geositeUpdatedAt = status.geosite_updated_at || null;
  const surgeUpdatedAt = status.surge_updated_at || null;
  const lastUpdatedAt = pickLatestValidTimestamp(geositeUpdatedAt, surgeUpdatedAt);
  const lastUpdatedText = formatShortDateTime(lastUpdatedAt) || "未更新";

  const autoRefreshEnabled = status.auto_refresh_enabled !== false;
  const autoRefreshTime = cleanText(status.auto_refresh_time) || "04:30";
  const nextAutoRefreshAt = status.next_auto_refresh_at || null;
  const formattedNext = formatShortDateTime(nextAutoRefreshAt);
  const nextRefreshText = !autoRefreshEnabled
    ? "自动刷新已关闭"
    : formattedNext
    ? `${formattedNext}（每天 ${autoRefreshTime}）`
    : `每天 ${autoRefreshTime}`;

  const fetchProxyConfigured = Boolean(status.fetch_proxy_configured);
  const lastRefreshViaProxy = Boolean(status.last_refresh_via_proxy);
  const hasBothIndexTimestamps = Boolean(
    pickLatestValidTimestamp(geositeUpdatedAt) && pickLatestValidTimestamp(surgeUpdatedAt)
  );
  let proxyBadge: { tone: "accent" | "neutral"; label: string; title: string } | null = null;
  if (fetchProxyConfigured) {
    if (lastRefreshViaProxy) {
      proxyBadge = {
        tone: "accent",
        label: "拉取代理 · 上次成功经代理",
        title: "已配置上游拉取代理，最近一次完整成功的索引刷新经代理完成",
      };
    } else if (hasBothIndexTimestamps && !hasError) {
      proxyBadge = {
        tone: "neutral",
        label: "已配置拉取代理 · 上次直连刷新",
        title: "已配置上游拉取代理，最近一次完整成功的索引刷新经直连或镜像完成",
      };
    } else {
      proxyBadge = {
        tone: "neutral",
        label: "已配置拉取代理",
        title: "已配置上游拉取代理，刷新规则库索引时将优先经代理访问",
      };
    }
  } else if (lastRefreshViaProxy) {
    proxyBadge = {
      tone: "neutral",
      label: "上次成功经代理",
      title: "最近一次完整成功的索引刷新经代理完成（当前未配置拉取代理）",
    };
  }

  let state: RulesetIndexSummary["state"];
  let badgeLabel: string;
  if (status.refreshing) {
    if (recheckStalled) {
      state = "warn";
      badgeLabel = "刷新状态待同步";
    } else {
      state = "refreshing";
      badgeLabel = "刷新中";
    }
  } else if (hasError) {
    state = status.geosite_ready ? "warn" : "error";
    badgeLabel = status.geosite_ready ? "有告警" : "刷新失败";
  } else if (status.geosite_ready) {
    state = "ready";
    badgeLabel = "已就绪";
  } else {
    state = "empty";
    badgeLabel = "未加载";
  }

  const countsText = status.geosite_ready
    ? `${geositeCategories} 个 Geosite 合集 · ${surgeLists} 个 Surge 列表`
    : status.refreshing
    ? recheckStalled
      ? "后台刷新仍在进行或状态检查中断"
      : "正在同步规则库索引..."
    : "本地规则库尚未就绪";

  return {
    loaded: true,
    loadFailed: false,
    recheckStalled: Boolean(status.refreshing && recheckStalled),
    state,
    badgeLabel,
    countsText,
    geositeCategories,
    surgeLists,
    geositeUpdatedAt,
    surgeUpdatedAt,
    lastUpdatedAt,
    lastUpdatedText,
    autoRefreshEnabled,
    autoRefreshTime,
    nextAutoRefreshAt,
    nextRefreshText,
    fetchProxyConfigured,
    lastRefreshViaProxy,
    proxyBadge,
    hasError,
    errorMessage,
  };
}

export function formatGatewayRulesetsSummary(
  gateway: GatewayRulesetsStatus | null | undefined,
  options?: { hasLive?: boolean; loadError?: string | null }
): GatewayRulesetsSummary {
  const hasLive = options?.hasLive ?? true;
  const loadError = cleanText(options?.loadError) || null;

  if (!gateway) {
    const failed = Boolean(loadError);
    return {
      loaded: false,
      loadFailed: failed,
      hasLive,
      available: false,
      source: "unavailable",
      totalRemoteRulesets: 0,
      liveDetourNormalized: "",
      liveDetourLabel: !hasLive ? "尚未发布" : failed ? "读取失败" : "读取中...",
      isDirectDetour: false,
      recentUpdates: [],
      recentErrors: [],
      updateCount: 0,
      errorCount: 0,
      hasLogs: false,
      hasErrors: false,
      lastActivityAt: "",
      lastActivityText: "",
      activitySummaryText: failed ? "规则集状态读取失败" : "等待网关响应",
      statusTone: failed ? "warn" : "neutral",
      statusLabel: failed ? "读取失败" : "加载中",
      unavailableMessage: null,
      emptyLogMessage: null,
    };
  }

  const recentUpdates = Array.isArray(gateway.recent_updates) ? gateway.recent_updates : [];
  const recentErrors = Array.isArray(gateway.recent_errors) ? gateway.recent_errors : [];
  const totalRemoteRulesets = Math.max(0, Number(gateway.total_remote_rulesets || 0));
  const liveDetourNormalized = hasLive ? normalizeDownloadDetour(gateway.download_detour) : "";
  const liveDetourLabel = hasLive ? formatDownloadDetourLabel(gateway.download_detour) : "尚未发布";
  const lastActivityAt = cleanText(gateway.last_activity_at);
  const lastActivityText = formatShortDateTime(lastActivityAt, true);
  const source = gateway.source || "unavailable";

  if (!gateway.available) {
    const isLegacySsh = source === "legacy_ssh";
    return {
      loaded: true,
      loadFailed: false,
      hasLive,
      available: false,
      source,
      totalRemoteRulesets,
      liveDetourNormalized,
      liveDetourLabel,
      isDirectDetour: hasLive && liveDetourNormalized === "",
      recentUpdates: [],
      recentErrors: [],
      updateCount: 0,
      errorCount: 0,
      hasLogs: false,
      hasErrors: false,
      lastActivityAt: "",
      lastActivityText: "",
      activitySummaryText: isLegacySsh ? "SSH 模式无规则集日志接口" : "网关日志接口读取失败",
      statusTone: isLegacySsh ? "neutral" : "warn",
      statusLabel: isLegacySsh ? "SSH 模式" : "日志读取失败",
      unavailableMessage: isLegacySsh ? GATEWAY_LEGACY_SSH_HINT : GATEWAY_UNAVAILABLE_HINT,
      emptyLogMessage: null,
    };
  }

  const updateCount = recentUpdates.length;
  const errorCount = recentErrors.length;
  const hasLogs = updateCount + errorCount > 0;
  const hasErrors = errorCount > 0;

  let statusTone: GatewayRulesetsSummary["statusTone"] = "neutral";
  let statusLabel = "暂无近期日志";
  let emptyLogMessage: string | null = null;
  let activitySummaryText = "近期暂无 .srs 更新日志";

  if (hasLogs) {
    activitySummaryText = lastActivityText ? `最近活动：${lastActivityText}` : "最近活动时间未知";
  }

  if (hasErrors) {
    statusTone = "warn";
    statusLabel =
      updateCount > 0 ? `更新 ${updateCount} · 失败 ${errorCount}` : `${errorCount} 条失败告警`;
  } else if (updateCount > 0) {
    statusTone = "ok";
    statusLabel = `近期更新 ${updateCount} 次`;
  } else {
    emptyLogMessage = "网关近期日志缓冲中暂无远程 .srs 规则集更新或失败记录";
  }

  return {
    loaded: true,
    loadFailed: false,
    hasLive,
    available: true,
    source,
    totalRemoteRulesets,
    liveDetourNormalized,
    liveDetourLabel,
    isDirectDetour: hasLive && liveDetourNormalized === "",
    recentUpdates,
    recentErrors,
    updateCount,
    errorCount,
    hasLogs,
    hasErrors,
    lastActivityAt,
    lastActivityText,
    activitySummaryText,
    statusTone,
    statusLabel,
    unavailableMessage: null,
    emptyLogMessage,
  };
}
