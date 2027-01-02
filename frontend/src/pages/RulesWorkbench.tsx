import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Code2,
  Database,
  Download,
  ExternalLink,
  Eye,
  GripVertical,
  Laptop,
  Layers,
  Pencil,
  Plus,
  Radar,
  Search,
  SlidersHorizontal,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { DomainDiagnosticsCard } from "../components/DomainDiagnosticsCard";
import { ProtocolShortcuts, RouteConditions } from "../components/RouteConditions";
import { applyConditions, conditionDraft, conditionLabels } from "../utils/routeConditions";
import { ClientRoutesPanel } from "../components/ClientRoutesPanel";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { Modal } from "../components/Modal";
import { RulesetStatusCard } from "../components/RulesetStatusCard";
import { StatusBadge } from "../components/StatusBadge";
import { useToast } from "../components/ToastProvider";
import { StatusBanner, SubSection } from "../components/ui";
import { useMoveFlash, useTouchOrCompact } from "../hooks/useUiMotion";
import {
  formatMatchScopePreview,
  getDomainHierarchyCandidates,
  isDomainAncestorOrEqual,
  normalizeDomainCandidateInput,
} from "../utils/domainHierarchy";
import {
  VISUAL_WRITE_DIRTY_YAML_MESSAGE,
  areClientsConsistent,
  canAdjustPanelRouting,
  countInlineDomainEntries,
  countNativeRouteRules,
  evaluateOverrideDomainGuard,
  formatMatchEvidenceLabel,
  formatPrecedingSummary,
  formatRuleSourceBadge,
  getClientsMap,
  getDecisionMeta,
  getDisplayChain,
  getGuardedSourceGuidance,
  hasNonDomainMatchers,
  isClientRouteMatch,
  isClientRoutePrecedingCondition,
  isEditablePanelRuleMatch,
  normalizeDomainHost,
  normalizeMatchDetailText,
  normalizePanelRoutes,
  removeDomainEntryFromPanelRoute,
  resolveDomainDecision,
  resolveGeositeSuggestionAction,
  verifyMatchedPanelRoute,
} from "../utils/domainTest";
import {
  buildStableItemKeys,
  computeDragPreviewOrder,
  getRouteRuleFingerprint,
  hasOrderChanged,
  moveItemByStep,
  reorderItemsByKeyOrder,
} from "../utils/uiHelpers";
import {
  DRAFT_STALE_BLOCK_MESSAGE,
  POLICY_BUSY_BLOCK_MESSAGE,
  buildPolicyWithDownloadDetour,
  createPolicyMutationCoordinator,
  evaluateDetourMutationGuard,
  executeCoordinatedPolicyMutation,
  summarizeDetourSaveResult,
  type RunPolicyMutation,
} from "../utils/rulesetDownload";
import {
  deriveClashUrlFromSingbox,
  formatCustomRuleSearchText,
  formatCustomRuleTooltip,
  getSafeExternalHref,
  suggestCustomRuleTag,
  summarizeCustomRuleUrls,
  validateAndBuildCustomConfig,
  type CustomRuleUrlsDraft,
} from "../utils/customRuleset";
import {
  POLICY_YAML_ACCEPT,
  POLICY_YAML_IMPORT_TOAST,
  bumpYamlDraftToken,
  exportPolicyYamlText,
  loadLatestPolicyYamlImport,
} from "../utils/policyYamlFile";
import {
  extractClientRouteSourceOptions,
  isValidSingleIp,
  resolveSourceSelectionTransition,
} from "../utils/clientRoutes";
import type {
  ConflictFinding,
  DomainTestResponse,
  GeositePreviewResponse,
  MatchingRulesetItem,
  PolicyDocument,
  PolicyResponse,
  ProbeRulesetResponse,
  RouteRule,
  RulesetIndexStatus,
  RulesetSearchResponse,
  SurgeVerifyResponse,
} from "../types";

const MAX_REFRESH_RECHECKS = 12;
const REFRESH_RECHECK_DELAY_MS = 2500;
const CUSTOM_SOURCE_IP_VALUE = "__custom__";

interface RulesWorkbenchProps {
  data: PolicyResponse;
  onUpdated: (next: PolicyResponse) => void;
  policyBusy?: boolean;
  draftStale?: boolean;
  detourOptionsStale?: boolean;
  syncingPolicy?: boolean;
  policySyncError?: string | null;
  onRetryPolicySync?: () => void;
  runPolicyMutation?: RunPolicyMutation;
  initialDomain?: string;
  prefillDomain?: string;
  onClearPrefill?: () => void;
  targetFilter?: string;
  onClearTargetFilter?: () => void;
  viewMode?: "visual" | "devices" | "yaml";
  onViewModeChange?: (mode: "visual" | "devices" | "yaml") => void;
}

type MatchSituation =
  | "specific_ruleset"
  | "catch_all_or_final"
  | "inline_group"
  | "non_panel_or_uncertain";
type OverrideScope = "edit_matched_rule" | "override_domain" | "add_geosite" | "migrate_inline";
type MatchType = "domain_suffix" | "domain" | "domain_keyword";
type WriteMode = "auto" | "new_inline";

const CATCH_ALL_GEOSITES = new Set(["geolocation-!cn", "cn", "private"]);
const CATCH_ALL_GEOIPS = new Set(["cn", "private"]);

const CLIENT_LABELS: Record<"singbox" | "clash" | "surge", string> = {
  singbox: "sing-box",
  clash: "Clash",
  surge: "Surge",
};

function getRuleKind(r: RouteRule): string {
  if (r.custom) return "custom";
  if (r.domain || r.domain_suffix || r.domain_keyword) return "inline";
  if (r.geosite) return "geosite";
  if (r.geoip) return "geoip";
  if (r["geoip-lite"]) return "geoip-lite";
  if (conditionLabels(r).length) return "advanced";
  return "unknown";
}

function getRuleLabel(r: RouteRule): string {
  if (r.tag) return r.tag;
  if (r.geosite) return `geosite:${r.geosite}`;
  if (r.geoip) return `geoip:${r.geoip}`;
  if (r["geoip-lite"]) return `geoip-lite:${r["geoip-lite"]}`;
  if (conditionLabels(r).length) return "高级匹配";
  return "未命名规则";
}

function getRuleDetail(r: RouteRule): string {
  const parts: string[] = [];
  if (r.domain_suffix?.length) parts.push(`suffix: ${r.domain_suffix.join(", ")}`);
  if (r.domain?.length) parts.push(`domain: ${r.domain.join(", ")}`);
  if (r.domain_keyword?.length) parts.push(`kw: ${r.domain_keyword.join(", ")}`);
  if (conditionLabels(r).length) {
    const draft = conditionDraft(r);
    parts.push(...[draft.addresses, draft.ports, draft.protocols.join(", "), draft.network.toUpperCase()].filter(Boolean));
  }
  if (r.custom) {
    const summary = summarizeCustomRuleUrls(r.custom);
    if (summary) parts.push(summary);
  }
  if (r.surge?.list) {
    const l = Array.isArray(r.surge.list) ? r.surge.list.join(",") : r.surge.list;
    parts.push(`surge: ${l}`);
  } else if (r.surge?.domain_suffix?.length) {
    parts.push(`surge inline (${r.surge.domain_suffix.length})`);
  }
  return parts.join(" · ");
}

function isCatchAllRule(rule: RouteRule | undefined, matched: DomainTestResponse["matched_rule"]): boolean {
  if (!matched) return true;
  if (matched.kind === "geosite") {
    const cat = (rule?.geosite || matched.ident.replace(/^geosite:/, "")).trim().toLowerCase();
    return CATCH_ALL_GEOSITES.has(cat);
  }
  if (matched.kind === "geoip" || matched.kind === "geoip-lite") {
    const cat = (rule?.geoip || rule?.["geoip-lite"] || matched.ident.replace(/^geoip(?:-lite)?:/, ""))
      .trim()
      .toLowerCase();
    return CATCH_ALL_GEOIPS.has(cat);
  }
  const identLow = matched.ident.trim().toLowerCase();
  return identLow === "geoip:cn" || identLow === "geoip-lite:cn" || identLow === "geoip:private";
}

function findInlineGroupWithIndex(
  routes: RouteRule[],
  targetExit: string,
  excludeIndex?: number | null
): { index: number; rule: RouteRule } | null {
  for (let i = 0; i < routes.length; i++) {
    if (excludeIndex !== undefined && excludeIndex !== null && i === excludeIndex) continue;
    const r = routes[i];
    if (getRuleKind(r) === "inline" && !conditionLabels(r).length && r.tag && r.to === targetExit) {
      return { index: i, rule: r };
    }
  }
  return null;
}

function formatExitLabel(exit: string): string {
  if (exit === "DIRECT") return "🎯 直连 (DIRECT)";
  if (exit === "REJECT") return "🚫 拦截 (REJECT)";
  return exit;
}

function matchTypeLabel(mt: MatchType): string {
  if (mt === "domain") return "精确域名";
  if (mt === "domain_keyword") return "关键词";
  return "含子域名";
}

function getChainStepLabel(
  step: string,
  idx: number,
  total: number,
  isFinal: boolean,
  sceneNames: Set<string>,
  regionNames: Set<string>,
  isConditional = false
): string {
  if (idx === total - 1) return isConditional ? "预计出口（条件候选）" : "预计出口";
  if (idx === 0) {
    if (isFinal) return "兜底场景";
    if (regionNames.has(step)) return "固定地区";
    if (sceneNames.has(step)) return "命中场景";
    return "路由起点";
  }
  if (regionNames.has(step)) return "默认地区";
  if (sceneNames.has(step)) return "转发场景";
  return "中转分组";
}

function pickSmartDefaultExit(policy: PolicyDocument, currentTo?: string, appCategory?: string): string {
  const nonFinalScenes = (policy.scenes || [])
    .filter((s) => s.name !== policy.final)
    .map((s) => s.name);
  const cat = (appCategory || "").toLowerCase();

  if (cat) {
    const aiScene = nonFinalScenes.find((n) => /ai/i.test(n));
    if (aiScene && /(ai|openai|claude|cursor|anthropic|gemini|perplexity|copilot|chatgpt)/.test(cat)) {
      return aiScene;
    }
    const streamScene = nonFinalScenes.find((n) => n.includes("流媒体") || n.includes("📺"));
    if (streamScene && /(spotify|netflix|youtube|disney|tiktok|twitch|bilibili|hbo|hulu|prime|vimeo|bahamut)/.test(cat)) {
      return streamScene;
    }
    const dlScene = nonFinalScenes.find((n) => n.includes("下载") || n.includes("⬇️"));
    if (dlScene && /(steam|download|epic|playstation|xbox|nintendo|onedrive)/.test(cat)) {
      return dlScene;
    }
    const appleScene = nonFinalScenes.find((n) => /apple/i.test(n));
    if (appleScene && /apple|icloud/.test(cat)) {
      return appleScene;
    }
  }

  const primaryScene = nonFinalScenes.find(
    (n) => n === "默认代理" || n === "🚀 默认代理" || n === "节点选择"
  );
  const fallbackRegion = (policy.regions?.list || [])[0]?.name;
  const preferredGeneric = primaryScene || nonFinalScenes[0] || fallbackRegion || "DIRECT";

  if (currentTo === "DIRECT" && (primaryScene || nonFinalScenes.length > 0)) {
    return primaryScene || nonFinalScenes[0];
  }
  return preferredGeneric;
}

function makeUniqueInlineTag(routes: RouteRule[], preferred: string, fallbackDomain: string): string {
  const existing = new Set(routes.map((r) => r.tag).filter(Boolean) as string[]);
  let base = preferred.trim();
  if (!base) {
    const slug = fallbackDomain
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/^-+|-+$/g, "");
    base = `user-${slug.slice(0, 32) || "custom"}`;
  }
  let tag = base;
  let n = 2;
  while (existing.has(tag)) {
    tag = `${base}-${n}`;
    n += 1;
  }
  return tag;
}

export function RulesWorkbench({
  data,
  onUpdated,
  policyBusy = false,
  draftStale = false,
  detourOptionsStale = false,
  syncingPolicy = false,
  policySyncError = null,
  onRetryPolicySync,
  runPolicyMutation,
  initialDomain,
  prefillDomain,
  onClearPrefill,
  targetFilter,
  onClearTargetFilter,
  viewMode: viewModeProp,
  onViewModeChange,
}: RulesWorkbenchProps) {
  const [localViewMode, setLocalViewMode] = useState<"visual" | "devices" | "yaml">("visual");
  const viewMode = onViewModeChange ? (viewModeProp ?? "visual") : localViewMode;
  const setViewMode = useCallback(
    (next: "visual" | "devices" | "yaml") => {
      if (onViewModeChange) {
        if (next !== viewMode) onViewModeChange(next);
      } else {
        setLocalViewMode(next);
      }
    },
    [onViewModeChange, viewMode]
  );
  const [yamlText, setYamlText] = useState(data.raw_yaml);
  const yamlEditorRef = useRef<HTMLDivElement | null>(null);
  const pendingYamlScrollRef = useRef(false);
  const yamlEditGenRef = useRef(0);
  const yamlFileInputRef = useRef<HTMLInputElement | null>(null);
  const localCoordinatorRef = useRef(createPolicyMutationCoordinator());
  const [localPolicyBusy, setLocalPolicyBusy] = useState(false);
  const saving = Boolean(policyBusy || localPolicyBusy || draftStale);
  const yamlDirty = yamlText !== data.raw_yaml;
  const { flash } = useToast();

  // Route Diagnostics state
  const [domainInput, setDomainInput] = useState("");
  const [sourceDeviceSelection, setSourceDeviceSelection] = useState("");
  const [customSourceIp, setCustomSourceIp] = useState("");
  const [sourceIpError, setSourceIpError] = useState("");
  const [lastTestedSourceIp, setLastTestedSourceIp] = useState("");
  const [testing, setTesting] = useState(false);
  const domainTestSeqRef = useRef(0);
  const overrideHintSeqRef = useRef(0);
  const [testResult, setTestResult] = useState<DomainTestResponse | null>(null);
  const [showBroadMatches, setShowBroadMatches] = useState(false);

  // Progressive "调整分流" panel state
  const [overrideOpen, setOverrideOpen] = useState(false);
  const [overrideScope, setOverrideScope] = useState<OverrideScope>("override_domain");
  const [overrideDomain, setOverrideDomain] = useState("");
  const [overrideDomainHint, setOverrideDomainHint] = useState<DomainTestResponse | null>(null);
  const [overrideHintLoading, setOverrideHintLoading] = useState(false);
  const [overrideTarget, setOverrideTarget] = useState(() => pickSmartDefaultExit(data.policy));
  const [overrideAppCat, setOverrideAppCat] = useState("");
  const [overrideSurgeList, setOverrideSurgeList] = useState("");
  const [overrideMatchType, setOverrideMatchType] = useState<MatchType>("domain_suffix");
  const [overrideWriteMode, setOverrideWriteMode] = useState<WriteMode>("auto");
  const [overrideNewTag, setOverrideNewTag] = useState("");
  const [overrideWhy, setOverrideWhy] = useState("");
  const [overrideAdvOpen, setOverrideAdvOpen] = useState(false);
  const [overrideProbing, setOverrideProbing] = useState(false);
  const [overrideProbeResult, setOverrideProbeResult] = useState<ProbeRulesetResponse | null>(null);
  const [overrideVerifyingSurge, setOverrideVerifyingSurge] = useState(false);
  const [overrideSurgeVerifyRes, setOverrideSurgeVerifyRes] = useState<SurgeVerifyResponse | null>(null);

  // Standalone "+ 新增规则" panel state
  const [standaloneOpen, setStandaloneOpen] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [advancedTo, setAdvancedTo] = useState("DIRECT");
  const [advancedWhy, setAdvancedWhy] = useState("");
  const [newConditions, setNewConditions] = useState(conditionDraft());
  const [editConditions, setEditConditions] = useState(conditionDraft());
  const [saMode, setSaMode] = useState<"geosite" | "domain" | "custom">("geosite");
  const [saGeosite, setSaGeosite] = useState("");
  const [saSurgeList, setSaSurgeList] = useState("");
  const [saCustomDraft, setSaCustomDraft] = useState<CustomRuleUrlsDraft>({
    tag: "",
    singbox: "",
    clash: "",
    surge: "",
  });
  const [saTarget, setSaTarget] = useState(() => pickSmartDefaultExit(data.policy));
  const [saWhy, setSaWhy] = useState("");
  const [saDomainInput, setSaDomainInput] = useState("");
  const [saDomainAnchor, setSaDomainAnchor] = useState("");
  const [saMatchType, setSaMatchType] = useState<MatchType>("domain_suffix");
  const [saWriteMode, setSaWriteMode] = useState<WriteMode>("auto");
  const [saNewTag, setSaNewTag] = useState("");
  const [saAdvOpen, setSaAdvOpen] = useState(false);
  const [saProbing, setSaProbing] = useState(false);
  const [saProbeResult, setSaProbeResult] = useState<ProbeRulesetResponse | null>(null);
  const [saVerifyingSurge, setSaVerifyingSurge] = useState(false);
  const [saSurgeVerifyRes, setSaSurgeVerifyRes] = useState<SurgeVerifyResponse | null>(null);

  // Ruleset Index, Autocomplete & Preview Modal
  const [indexStatus, setIndexStatus] = useState<RulesetIndexStatus | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [recheckExhausted, setRecheckExhausted] = useState(false);
  const [recheckError, setRecheckError] = useState<string | null>(null);
  const [refreshingIndex, setRefreshingIndex] = useState(false);
  const [refreshingStatus, setRefreshingStatus] = useState(false);
  const mountedRef = useRef(true);
  const statusReqSeqRef = useRef(0);
  const refreshRecheckCountRef = useRef(0);
  const refreshRecheckTimerRef = useRef<number | null>(null);
  const [searchResults, setSearchResults] = useState<RulesetSearchResponse | null>(null);
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [searchingCatalog, setSearchingCatalog] = useState(false);
  const dropdownRef = useRef<HTMLDivElement | null>(null);

  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewCategory, setPreviewCategory] = useState("");
  const [previewFilter, setPreviewFilter] = useState("");
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewData, setPreviewData] = useState<GeositePreviewResponse | null>(null);

  // Filter, search, reorder & jump highlight for rules table
  const [search, setSearch] = useState("");
  const [filterKind, setFilterKind] = useState<"all" | "inline" | "geosite" | "geoip" | "advanced" | "constraint" | "conflict">("all");
  const isTouchOrCompact = useTouchOrCompact();
  const { triggerFlash, getFlashClass } = useMoveFlash();
  const [routeDrag, setRouteDrag] = useState<{
    draggedKey: string;
    previewOrder: string[];
  } | null>(null);
  const routeDragRef = useRef<{
    draggedKey: string;
    initialOrder: string[];
    previewOrder: string[];
    rafId: number | null;
  } | null>(null);
  const [highlightedTarget, setHighlightedTarget] = useState<number | "final" | null>(null);
  const [deleteRouteTarget, setDeleteRouteTarget] = useState<{ idx: number; label: string; target: string } | null>(null);
  const highlightTimerRef = useRef<number | null>(null);
  const rowRefs = useRef<Map<number, HTMLTableRowElement>>(new Map());
  const finalRowRef = useRef<HTMLDivElement | null>(null);

  // Inline edit modal
  const [editIdx, setEditIdx] = useState<number | null>(null);
  const [editDraft, setEditDraft] = useState<{
    to: string;
    why: string;
    tag: string;
    domain_suffix: string;
    domain: string;
    domain_keyword: string;
    surge_list: string;
    custom_singbox: string;
    custom_clash: string;
    custom_surge: string;
  } | null>(null);

  const policy = data.policy;
  const safeRoutes = useMemo(() => normalizePanelRoutes(policy), [policy]);
  const draftSnapshot = useMemo(
    () =>
      `${data.raw_yaml}\u0000${JSON.stringify(safeRoutes)}\u0000${JSON.stringify(
        policy.client_routes ?? null
      )}`,
    [data.raw_yaml, safeRoutes, policy.client_routes]
  );
  const lastDraftSnapshotRef = useRef(draftSnapshot);

  const invalidateDomainTest = useCallback(() => {
    domainTestSeqRef.current += 1;
    overrideHintSeqRef.current += 1;
    setTesting(false);
    setTestResult(null);
    setLastTestedSourceIp("");
    setOverrideOpen(false);
    setOverrideDomainHint(null);
    setOverrideHintLoading(false);
  }, []);

  const sourceSimInfo = useMemo(
    () => extractClientRouteSourceOptions(policy.client_routes),
    [policy.client_routes]
  );

  const activeSourceIp = useMemo(() => {
    if (!sourceSimInfo.hasEnabledIpRules) return "";
    if (sourceDeviceSelection === CUSTOM_SOURCE_IP_VALUE) {
      return customSourceIp.trim();
    }
    return sourceDeviceSelection.trim();
  }, [sourceSimInfo.hasEnabledIpRules, sourceDeviceSelection, customSourceIp]);

  useEffect(() => {
    if (!sourceSimInfo.hasEnabledIpRules) {
      setSourceDeviceSelection("");
      setCustomSourceIp("");
      setSourceIpError("");
      return;
    }
    if (
      sourceDeviceSelection &&
      sourceDeviceSelection !== CUSTOM_SOURCE_IP_VALUE &&
      !sourceSimInfo.options.some((o) => o.ip === sourceDeviceSelection)
    ) {
      setSourceDeviceSelection("");
    }
  }, [sourceSimInfo, sourceDeviceSelection]);

  const openYamlEditor = useCallback(() => {
    if (viewMode === "yaml") {
      yamlEditorRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }
    pendingYamlScrollRef.current = true;
    setViewMode("yaml");
  }, [viewMode, setViewMode]);

  useEffect(() => {
    if (viewMode !== "yaml" || !pendingYamlScrollRef.current) return;
    pendingYamlScrollRef.current = false;
    const raf = window.requestAnimationFrame(() => {
      yamlEditorRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
    return () => window.cancelAnimationFrame(raf);
  }, [viewMode]);

  useEffect(() => {
    if (draftSnapshot === lastDraftSnapshotRef.current) return;
    lastDraftSnapshotRef.current = draftSnapshot;
    invalidateDomainTest();
  }, [draftSnapshot, invalidateDomainTest]);

  const regionNames = useMemo(() => new Set((policy.regions?.list || []).map((r) => r.name)), [policy]);
  const sceneNames = useMemo(() => new Set((policy.scenes || []).map((s) => s.name)), [policy]);

  const allTargets = useMemo(() => {
    const scenes = (policy.scenes || []).map((s) => s.name);
    const regions = (policy.regions?.list || []).map((r) => r.name);
    return [...scenes, ...regions, "DIRECT", "REJECT"];
  }, [policy]);

  // Result-oriented target pills: DIRECT -> scenes (excluding final fallback) -> regions -> REJECT
  const exitOptions = useMemo(() => {
    const items: { value: string; label: string; kind: "direct" | "scene" | "region" | "danger" }[] = [
      { value: "DIRECT", label: "🎯 直连 (DIRECT)", kind: "direct" },
    ];
    for (const s of policy.scenes || []) {
      if (s.name === policy.final) continue;
      items.push({ value: s.name, label: s.name, kind: "scene" });
    }
    for (const r of policy.regions?.list || []) {
      items.push({ value: r.name, label: r.name, kind: "region" });
    }
    items.push({ value: "REJECT", label: "🚫 拦截 (REJECT)", kind: "danger" });
    return items;
  }, [policy]);

  const clearRefreshRecheckTimer = useCallback(() => {
    if (refreshRecheckTimerRef.current !== null) {
      window.clearTimeout(refreshRecheckTimerRef.current);
      refreshRecheckTimerRef.current = null;
    }
  }, []);

  const fetchRulesetsStatus = useCallback(
    async (opts?: { manual?: boolean; isRecheck?: boolean }) => {
      const seq = ++statusReqSeqRef.current;
      if (opts?.manual) {
        refreshRecheckCountRef.current = 0;
        setRecheckExhausted(false);
        setRecheckError(null);
        setRefreshingStatus(true);
      }
      try {
        const st = await api.getRulesetsStatus();
        if (!mountedRef.current || seq !== statusReqSeqRef.current) return null;
        setIndexStatus(st);
        setStatusError(null);
        setRecheckError(null);
        if (!st.refreshing) {
          refreshRecheckCountRef.current = 0;
          setRecheckExhausted(false);
        } else if (opts?.isRecheck && refreshRecheckCountRef.current >= MAX_REFRESH_RECHECKS) {
          setRecheckExhausted(true);
        }
        if (opts?.manual) {
          const gw = st.gateway_rulesets;
          if (gw && !gw.available) {
            flash(
              "info",
              gw.source === "legacy_ssh"
                ? "当前网关驱动（SSH 模式）未提供规则集日志接口，已同步最新规则库状态"
                : "网关规则集日志接口暂不可达，已同步最新规则库状态"
            );
          } else if (gw && gw.recent_errors.length > 0) {
            flash("warn", `已刷新网关日志：发现 ${gw.recent_errors.length} 条规则集更新失败记录`);
          } else {
            flash("ok", "已刷新网关远程规则集日志");
          }
        }
        return st;
      } catch (ex) {
        if (!mountedRef.current || seq !== statusReqSeqRef.current) return null;
        const msg = ex instanceof Error ? ex.message : String(ex);
        setStatusError(msg);
        if (opts?.isRecheck || opts?.manual) {
          setRecheckError(msg);
        }
        if (opts?.manual) {
          flash("error", msg);
        }
        return null;
      } finally {
        if (mountedRef.current && opts?.manual) {
          setRefreshingStatus(false);
        }
      }
    },
    [flash]
  );

  useEffect(() => {
    bumpYamlDraftToken(yamlEditGenRef);
    setYamlText(data.raw_yaml);
  }, [data.raw_yaml]);

  useEffect(() => {
    mountedRef.current = true;
    void fetchRulesetsStatus();
    return () => {
      mountedRef.current = false;
      clearRefreshRecheckTimer();
    };
  }, [fetchRulesetsStatus, clearRefreshRecheckTimer]);

  // Bounded recheck when server reports ruleset index is actively refreshing
  useEffect(() => {
    clearRefreshRecheckTimer();
    if (!indexStatus?.refreshing) {
      refreshRecheckCountRef.current = 0;
      setRecheckExhausted(false);
      setRecheckError(null);
      return;
    }
    if (recheckError || recheckExhausted) {
      return;
    }
    if (refreshRecheckCountRef.current >= MAX_REFRESH_RECHECKS) {
      setRecheckExhausted(true);
      return;
    }
    refreshRecheckTimerRef.current = window.setTimeout(() => {
      refreshRecheckTimerRef.current = null;
      refreshRecheckCountRef.current += 1;
      void fetchRulesetsStatus({ isRecheck: true });
    }, REFRESH_RECHECK_DELAY_MS);
    return clearRefreshRecheckTimer;
  }, [indexStatus, recheckError, recheckExhausted, fetchRulesetsStatus, clearRefreshRecheckTimer]);

  const executePolicyWrite = useCallback(
    async (
      fn: () => Promise<PolicyResponse>,
      onAccepted?: (res: PolicyResponse) => void,
      opts?: { allowWhileYamlDirty?: boolean }
    ): Promise<PolicyResponse | null> => {
      if (yamlDirty && !opts?.allowWhileYamlDirty) {
        flash("warn", VISUAL_WRITE_DIRTY_YAML_MESSAGE);
        return null;
      }
      if (draftStale) {
        flash("warn", DRAFT_STALE_BLOCK_MESSAGE);
        return null;
      }
      const applyAccepted = (res: PolicyResponse) => {
        lastDraftSnapshotRef.current = `${res.raw_yaml}\u0000${JSON.stringify(normalizePanelRoutes(res.policy))}`;
        invalidateDomainTest();
        onUpdated(res);
        onAccepted?.(res);
      };
      if (runPolicyMutation) {
        const exec = await runPolicyMutation(fn, applyAccepted);
        if (!exec.started) {
          flash("warn", exec.draftStale ? DRAFT_STALE_BLOCK_MESSAGE : POLICY_BUSY_BLOCK_MESSAGE);
          return null;
        }
        return exec.value;
      }
      const coordinator = localCoordinatorRef.current;
      if (coordinator.isBusy()) {
        flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
        return null;
      }
      if (coordinator.isDraftStale()) {
        flash("warn", DRAFT_STALE_BLOCK_MESSAGE);
        return null;
      }
      setLocalPolicyBusy(true);
      try {
        const exec = await executeCoordinatedPolicyMutation(coordinator, fn, applyAccepted);
        if (!exec.started) {
          flash("warn", exec.draftStale ? DRAFT_STALE_BLOCK_MESSAGE : POLICY_BUSY_BLOCK_MESSAGE);
          return null;
        }
        return exec.value;
      } finally {
        if (mountedRef.current) {
          setLocalPolicyBusy(coordinator.isBusy());
        }
      }
    },
    [yamlDirty, draftStale, runPolicyMutation, invalidateDomainTest, onUpdated, flash]
  );

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target as Node)) {
        setDropdownOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  useEffect(() => {
    return () => {
      if (highlightTimerRef.current !== null) {
        window.clearTimeout(highlightTimerRef.current);
      }
      if (routeDragRef.current?.rafId != null) {
        window.cancelAnimationFrame(routeDragRef.current.rafId);
      }
    };
  }, []);

  // Debounced autocomplete search for standalone Geosite input
  useEffect(() => {
    if (!standaloneOpen || saMode !== "geosite") return;
    const q = saGeosite.trim();
    if (!q) {
      setSearchResults(null);
      return;
    }
    const timer = window.setTimeout(async () => {
      setSearchingCatalog(true);
      try {
        const res = await api.searchRulesets(q, 15);
        setSearchResults(res);
      } catch {
        // ignore
      } finally {
        setSearchingCatalog(false);
      }
    }, 180);
    return () => window.clearTimeout(timer);
  }, [saGeosite, saMode, standaloneOpen]);

  const firstDomainToken = (raw: string): string => {
    const parts = raw
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    return parts[0] || "";
  };

  const initOverrideStateFromResult = (
    res: DomainTestResponse,
    routes: RouteRule[],
    fromPrefill: boolean
  ) => {
    const decision = resolveDomainDecision(res);
    const matched = res.matched_rule;
    const editablePanel = isEditablePanelRuleMatch(matched);
    const verified = editablePanel && matched ? verifyMatchedPanelRoute(routes, matched, res.domain) : null;
    const matchedRoute = verified?.ok ? verified.route ?? undefined : undefined;
    const isFinal = decision === "final";
    const canAdjust = canAdjustPanelRouting(res);

    setOverrideAdvOpen(false);
    setOverrideNewTag("");
    setOverrideWriteMode("auto");
    setOverrideProbeResult(null);
    setOverrideSurgeVerifyRes(null);
    setOverrideDomainHint(null);

    if (!canAdjust || (editablePanel && matched && !verified?.ok)) {
      setOverrideOpen(false);
      return;
    }

    const catchAll = isFinal || isCatchAllRule(matchedRoute, matched);
    const specificUncollected = (res.matching_rulesets?.specific || []).filter((m) => !m.in_policy);

    if (catchAll) {
      if (specificUncollected.length > 0) {
        const top = specificUncollected[0];
        setOverrideScope("add_geosite");
        setOverrideAppCat(top.category);
        setOverrideSurgeList(top.needs_explicit_surge && top.surge_list ? top.surge_list : "");
        setOverrideTarget(pickSmartDefaultExit(policy, matched?.to, top.category));
      } else {
        setOverrideScope("override_domain");
        setOverrideAppCat("");
        setOverrideSurgeList("");
        setOverrideTarget(pickSmartDefaultExit(policy, matched?.to));
      }
      setOverrideDomain(res.domain);
      setOverrideMatchType("domain_suffix");
      setOverrideWhy("");
    } else if (editablePanel && matched && verified?.matchedEntry) {
      const entry = verified.matchedEntry;
      setOverrideScope("migrate_inline");
      setOverrideAppCat("");
      setOverrideSurgeList("");
      setOverrideTarget(matched.to);
      setOverrideDomain(entry.value);
      setOverrideMatchType(entry.field);
      setOverrideWhy(matched.why || "");
    } else if (editablePanel && matched) {
      // Specific service ruleset or multi-condition panel row without removable domain entry
      setOverrideScope("edit_matched_rule");
      setOverrideAppCat("");
      setOverrideSurgeList("");
      setOverrideTarget(matched.to);
      setOverrideDomain(res.domain);
      setOverrideMatchType("domain_suffix");
      setOverrideWhy(matched.why || "");
    }

    // Auto-open ONLY when navigated from another page or when domain confirmed fell through to FINAL
    setOverrideOpen(fromPrefill || isFinal);
  };

  const runDomainTest = async (
    raw: string,
    fromPrefill = false,
    routesOverride?: RouteRule[],
    sourceIpOverride?: string
  ) => {
    invalidateDomainTest();
    const first = firstDomainToken(raw);
    if (!first) return;
    const targetSourceIp =
      sourceIpOverride !== undefined ? sourceIpOverride.trim() : activeSourceIp;
    if (targetSourceIp && !isValidSingleIp(targetSourceIp)) {
      const msg = "源设备 IP 必须是单个有效的 IPv4 或 IPv6 地址（不支持网段或端口）";
      setSourceIpError(msg);
      flash("error", msg);
      return;
    }
    setSourceIpError("");
    const seq = ++domainTestSeqRef.current;
    setTesting(true);
    setShowBroadMatches(false);
    try {
      const res = await api.testDomain(first, targetSourceIp || undefined);
      if (seq !== domainTestSeqRef.current) return;
      setTestResult(res);
      setLastTestedSourceIp(targetSourceIp);
      initOverrideStateFromResult(res, routesOverride ?? safeRoutes, fromPrefill);
    } catch (ex) {
      if (seq === domainTestSeqRef.current) {
        setTestResult(null);
        setLastTestedSourceIp("");
        setOverrideOpen(false);
        flash("error", ex instanceof Error ? ex.message : String(ex));
      }
    } finally {
      if (seq === domainTestSeqRef.current) setTesting(false);
    }
  };

  const incomingDomain = initialDomain || prefillDomain;

  useEffect(() => {
    if (incomingDomain) {
      setViewMode("visual");
      setStandaloneOpen(false);
      setDomainInput(incomingDomain);
      void runDomainTest(incomingDomain, true);
      onClearPrefill?.();
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  }, [incomingDomain]);

  const conflictsByRule = useMemo(() => {
    const map = new Map<number, ConflictFinding[]>();
    for (const c of data.conflicts || []) {
      const list = map.get(c.rule_index) || [];
      list.push(c);
      map.set(c.rule_index, list);
    }
    return map;
  }, [data.conflicts]);

  const routeEntries = useMemo(() => {
    const keys = buildStableItemKeys(safeRoutes, getRouteRuleFingerprint);
    return safeRoutes.map((rule, index) => ({
      key: keys[index],
      rule,
      index,
      meta: data.route_meta?.[index],
      kind: getRuleKind(rule),
      conflicts: conflictsByRule.get(index) || [],
    }));
  }, [safeRoutes, data.route_meta, conflictsByRule]);

  const isFiltered = filterKind !== "all" || Boolean(search.trim()) || Boolean(targetFilter);
  const canDesktopDrag = !isFiltered && !saving && !isTouchOrCompact;
  const rulesTableRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!targetFilter || viewMode !== "visual") return;
    const raf = window.requestAnimationFrame(() => {
      rulesTableRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
    return () => window.cancelAnimationFrame(raf);
  }, [targetFilter, viewMode]);

  const clearRouteDrag = useCallback(() => {
    if (routeDragRef.current?.rafId != null) {
      window.cancelAnimationFrame(routeDragRef.current.rafId);
    }
    routeDragRef.current = null;
    setRouteDrag(null);
  }, []);

  useEffect(() => {
    clearRouteDrag();
  }, [canDesktopDrag, safeRoutes, clearRouteDrag]);

  const filteredRoutes = useMemo(() => {
    const q = search.trim().toLowerCase();
    return routeEntries.filter(({ rule, kind, conflicts }) => {
      if (targetFilter && rule.to !== targetFilter) return false;
      if (filterKind === "inline" && kind !== "inline") return false;
      if (filterKind === "geosite" && kind !== "geosite") return false;
      if (filterKind === "geoip" && kind !== "geoip" && kind !== "geoip-lite" && kind !== "custom") return false;
      if (filterKind === "advanced" && !conditionLabels(rule).length) return false;
      if (filterKind === "constraint" && !regionNames.has(rule.to)) return false;
      if (filterKind === "conflict" && conflicts.length === 0) return false;
      if (!q) return true;
      const hay = `${getRuleLabel(rule)} ${getRuleDetail(rule)} ${formatCustomRuleSearchText(rule.custom)} ${rule.to} ${rule.why || ""}`.toLowerCase();
      return hay.includes(q);
    });
  }, [routeEntries, search, filterKind, regionNames, targetFilter]);

  const displayedRoutes = useMemo(() => {
    if (!routeDrag || isFiltered) return filteredRoutes;
    const keys = routeEntries.map((item) => item.key);
    return reorderItemsByKeyOrder(routeEntries, keys, routeDrag.previewOrder);
  }, [routeDrag, isFiltered, filteredRoutes, routeEntries]);

  const jumpToRuleRow = (target: number | "final") => {
    setViewMode("visual");
    if (typeof target === "number") {
      const visible = filteredRoutes.some((r) => r.index === target);
      if (!visible) {
        setSearch("");
        setFilterKind("all");
        onClearTargetFilter?.();
      }
    } else if (targetFilter && policy.final !== targetFilter) {
      onClearTargetFilter?.();
    }
    setHighlightedTarget(target);
    if (highlightTimerRef.current !== null) {
      window.clearTimeout(highlightTimerRef.current);
    }
    window.setTimeout(() => {
      const el = target === "final" ? finalRowRef.current : rowRefs.current.get(target);
      el?.scrollIntoView({ behavior: "smooth", block: "center" });
    }, 50);
    highlightTimerRef.current = window.setTimeout(() => {
      setHighlightedTarget(null);
    }, 2400);
  };

  const openGeositePreview = async (cat: string, filter = "") => {
    const targetCat = cat.trim();
    if (!targetCat) return;
    setPreviewCategory(targetCat);
    setPreviewFilter(filter);
    setPreviewOpen(true);
    setPreviewLoading(true);
    try {
      const res = await api.previewGeosite(targetCat, filter, 80);
      setPreviewData(res);
    } catch (ex) {
      setPreviewData(null);
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleRefreshIndex = async () => {
    if (refreshingIndex || indexStatus?.refreshing) return;
    setRefreshingIndex(true);
    setRecheckExhausted(false);
    setRecheckError(null);
    refreshRecheckCountRef.current = 0;
    try {
      const st = await api.refreshRulesets();
      if (!mountedRef.current) return;
      // Bump status sequence on POST completion so any mid-refresh log GET cannot
      // overwrite the post-refresh snapshot or drop POST completion feedback.
      statusReqSeqRef.current += 1;
      setIndexStatus(st);
      setStatusError(null);
      if (st.refreshing) {
        flash("info", "规则库索引正在后台刷新中，完成后将自动同步最新状态");
      } else if (st.last_error) {
        flash("error", `规则库部分更新失败：${st.last_error}`);
      } else {
        flash(
          "ok",
          `规则库已更新：${st.geosite_categories} 个 Geosite 合集 / ${st.surge_lists} 个 Surge 列表${
            st.last_refresh_via_proxy ? "（上次成功经拉取代理）" : ""
          }`
        );
      }
      if (!st.refreshing && domainInput.trim() && testResult) {
        void runDomainTest(domainInput, false);
      }
    } catch (ex) {
      if (!mountedRef.current) return;
      const msg = ex instanceof Error ? ex.message : String(ex);
      if (!indexStatus) setStatusError(msg);
      flash("error", msg);
    } finally {
      if (mountedRef.current) {
        setRefreshingIndex(false);
      }
    }
  };

  const handleRefreshRulesetStatus = async () => {
    await fetchRulesetsStatus({ manual: true });
  };

  const handleChangeDownloadDetour = async (nextDetour: string) => {
    const guard = evaluateDetourMutationGuard({
      yamlDirty,
      policyBusy: Boolean(policyBusy || localPolicyBusy),
      draftStale,
      optionsStale: detourOptionsStale,
    });
    if (!guard.allowed) {
      flash("warn", guard.message);
      return;
    }
    try {
      const nextPolicy = buildPolicyWithDownloadDetour(policy, nextDetour);
      await executePolicyWrite(
        () => api.savePolicy(nextPolicy),
        (res) => {
          const feedback = summarizeDetourSaveResult(res, nextDetour);
          flash(feedback.kind, feedback.message);
        }
      );
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    }
  };

  const handleProbeGeosite = async (
    category: string,
    surgeList: string,
    onResult: (res: ProbeRulesetResponse) => void,
    onSuggestSurge: (s: string) => void,
    setBusy: (b: boolean) => void
  ) => {
    if (!category.trim()) return;
    setBusy(true);
    try {
      const res = await api.probeRuleset({
        kind: "geosite",
        category: category.trim(),
        surge_list: surgeList.trim() ? surgeList.trim() : undefined,
      });
      onResult(res);
      if (res.suggested_surge_list && !surgeList.trim()) {
        onSuggestSurge(res.suggested_surge_list);
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  const handleVerifySurgeList = async (
    surgeList: string,
    domainHint: string | undefined,
    onResult: (res: SurgeVerifyResponse) => void,
    setBusy: (b: boolean) => void
  ) => {
    const listName = surgeList.split(",")[0]?.trim();
    if (!listName) return;
    setBusy(true);
    try {
      const res = await api.verifySurgeList(listName, domainHint || undefined);
      onResult(res);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  // --- Computed diagnostics & override metadata ---
  const specificMatches = testResult?.matching_rulesets?.specific || [];
  const broadMatches = testResult?.matching_rulesets?.broad || [];
  const uncollectedSpecific = useMemo(() => specificMatches.filter((m) => !m.in_policy), [specificMatches]);

  const diagMeta = useMemo(() => {
    if (!testResult) return null;
    const decisionMeta = getDecisionMeta(testResult);
    const decision = decisionMeta.decision;
    const matched = testResult.matched_rule;
    const editablePanel = isEditablePanelRuleMatch(matched);
    const verifiedMatchedRoute =
      editablePanel && matched
        ? verifyMatchedPanelRoute(safeRoutes, matched, testResult.domain)
        : null;
    const matchedDrifted = Boolean(
      editablePanel && matched && verifiedMatchedRoute && !verifiedMatchedRoute.ok
    );
    const matchedIdx =
      verifiedMatchedRoute?.ok && matched ? verifiedMatchedRoute.index : null;
    const matchedRoute = verifiedMatchedRoute?.ok
      ? verifiedMatchedRoute.route ?? undefined
      : undefined;
    const isFinal = decisionMeta.isFinal;
    const isUncertain = decisionMeta.isUncertain;
    const isConditional = decisionMeta.isConditional;
    const isNonPanel = decisionMeta.isNonPanelMatch;
    const canAdjust = decisionMeta.canAdjustPanel && !matchedDrifted;
    const isCatchAll = isFinal || (editablePanel && !matchedDrifted && isCatchAllRule(matchedRoute, matched));

    const matchedInlineEntry =
      verifiedMatchedRoute?.ok ? verifiedMatchedRoute.matchedEntry : null;
    const canMigrateInline = Boolean(
      !isCatchAll && verifiedMatchedRoute?.ok && matchedInlineEntry
    );

    let situation: MatchSituation;
    if (!canAdjust) situation = "non_panel_or_uncertain";
    else if (isCatchAll) situation = "catch_all_or_final";
    else if (canMigrateInline) situation = "inline_group";
    else situation = "specific_ruleset";

    const allClientsConsistent = areClientsConsistent(testResult);
    const precedingSummary = formatPrecedingSummary(testResult);
    const sourceBadge = formatRuleSourceBadge(matched);
    const clients = getClientsMap(testResult);
    const displayChain = getDisplayChain(testResult);
    const guardedGuidance = getGuardedSourceGuidance(testResult);

    const origInlineRemaining =
      canMigrateInline && matchedRoute
        ? Math.max(0, countInlineDomainEntries(matchedRoute) - 1)
        : 0;
    const origHasOtherMatchers = Boolean(matchedRoute && hasNonDomainMatchers(matchedRoute));

    return {
      decision,
      decisionMeta,
      matched,
      editablePanel: editablePanel && !matchedDrifted,
      matchedDrifted,
      matchedIdx,
      matchedRoute,
      isFinal,
      isUncertain,
      isConditional,
      isNonPanel,
      canAdjust,
      isCatchAll,
      situation,
      allClientsConsistent,
      precedingSummary,
      sourceBadge,
      clients,
      displayChain,
      guardedGuidance,
      matchedInlineEntry,
      origInlineRemaining,
      origHasOtherMatchers,
    };
  }, [testResult, safeRoutes]);

  // Target inline group for "override_domain" (must precede matchedIdx if matched)
  const overrideDomainPlan = useMemo(() => {
    if (!diagMeta) return null;
    const matchedIdx = diagMeta.matchedIdx;
    const groupMatch = findInlineGroupWithIndex(safeRoutes, overrideTarget);
    const canMerge =
      Boolean(groupMatch) &&
      (matchedIdx === null || groupMatch!.index < matchedIdx) &&
      overrideWriteMode !== "new_inline";
    return { groupMatch, canMerge, matchedIdx };
  }, [diagMeta, safeRoutes, overrideTarget, overrideWriteMode]);

  // Target inline group for "migrate_inline" (exclude original matchedIdx)
  const migrateInlinePlan = useMemo(() => {
    if (!diagMeta || diagMeta.situation !== "inline_group" || !diagMeta.matchedInlineEntry) return null;
    const targetGroup = findInlineGroupWithIndex(safeRoutes, overrideTarget, diagMeta.matchedIdx);
    const canMerge = Boolean(targetGroup) && overrideWriteMode !== "new_inline";
    const willDeleteOrig = diagMeta.origInlineRemaining === 0 && !diagMeta.origHasOtherMatchers;
    const willPreserveOtherMatchers =
      diagMeta.origInlineRemaining === 0 && diagMeta.origHasOtherMatchers;
    const entryVal = diagMeta.matchedInlineEntry.value;
    return { targetGroup, canMerge, willDeleteOrig, willPreserveOtherMatchers, entryVal };
  }, [diagMeta, safeRoutes, overrideTarget, overrideWriteMode]);

  // Selected app item metadata for "add_geosite"
  const selectedAppMeta = useMemo(() => {
    if (!overrideAppCat) return null;
    return (
      specificMatches.find((m) => m.category === overrideAppCat) ||
      broadMatches.find((m) => m.category === overrideAppCat) ||
      null
    );
  }, [overrideAppCat, specificMatches, broadMatches]);

  const effectiveOverrideDomain = overrideDomain.trim();

  const overrideHierarchySource = useMemo(() => {
    const orig = testResult?.domain || "";
    const cur = overrideDomain.trim();
    if (orig && (!cur || isDomainAncestorOrEqual(cur, orig))) {
      return orig;
    }
    return cur || orig;
  }, [testResult?.domain, overrideDomain]);

  const overrideCandidates = useMemo(
    () => getDomainHierarchyCandidates(overrideHierarchySource),
    [overrideHierarchySource]
  );

  // Live hit / geosite preview when user promotes or edits target domain to a parent or different domain
  useEffect(() => {
    if (!overrideOpen || !testResult || (overrideScope !== "override_domain" && overrideScope !== "migrate_inline")) {
      overrideHintSeqRef.current += 1;
      setOverrideDomainHint(null);
      setOverrideHintLoading(false);
      return;
    }
    if (overrideMatchType === "domain_keyword") {
      overrideHintSeqRef.current += 1;
      setOverrideDomainHint(null);
      setOverrideHintLoading(false);
      return;
    }
    const normCur = normalizeDomainCandidateInput(overrideDomain);
    const normOrig = normalizeDomainCandidateInput(testResult.domain);
    if (!normCur || normCur === normOrig || !normCur.includes(".")) {
      overrideHintSeqRef.current += 1;
      setOverrideDomainHint(null);
      setOverrideHintLoading(false);
      return;
    }
    const hintSeq = ++overrideHintSeqRef.current;
    setOverrideDomainHint(null);
    setOverrideHintLoading(true);
    const timer = window.setTimeout(async () => {
      try {
        const res = await api.testDomain(normCur);
        if (hintSeq === overrideHintSeqRef.current) setOverrideDomainHint(res);
      } catch {
        if (hintSeq === overrideHintSeqRef.current) setOverrideDomainHint(null);
      } finally {
        if (hintSeq === overrideHintSeqRef.current) setOverrideHintLoading(false);
      }
    }, 220);
    return () => {
      overrideHintSeqRef.current += 1;
      window.clearTimeout(timer);
    };
  }, [overrideOpen, overrideScope, overrideDomain, overrideMatchType, testResult]);

  const overrideDomainGuard = useMemo(
    () =>
      evaluateOverrideDomainGuard({
        scope: overrideScope,
        testedResult: testResult,
        editedDomain: overrideDomain,
        matchType: overrideMatchType,
        matchedEntry: diagMeta?.matchedInlineEntry ?? null,
        hintResult: overrideDomainHint,
        hintLoading: overrideHintLoading,
      }),
    [
      overrideScope,
      testResult,
      overrideDomain,
      overrideMatchType,
      diagMeta?.matchedInlineEntry,
      overrideDomainHint,
      overrideHintLoading,
    ]
  );

  const isSameExitBlocked = Boolean(
    diagMeta?.editablePanel &&
      diagMeta.matched &&
      (overrideScope === "edit_matched_rule" || overrideScope === "migrate_inline") &&
      overrideTarget === diagMeta.matched.to
  );

  const canSaveOverride = Boolean(
    testResult &&
      diagMeta?.canAdjust &&
      !diagMeta.matchedDrifted &&
      !saving &&
      !isSameExitBlocked &&
      overrideDomainGuard.allowed &&
      ((overrideScope !== "edit_matched_rule" && overrideScope !== "migrate_inline") ||
        (diagMeta.editablePanel && diagMeta.matchedIdx !== null)) &&
      (overrideScope !== "add_geosite" || Boolean(overrideAppCat.trim())) &&
      ((overrideScope !== "override_domain" && overrideScope !== "migrate_inline") || Boolean(effectiveOverrideDomain))
  );

  const selectPublicRulesetForOverride = (item: MatchingRulesetItem) => {
    const action = resolveGeositeSuggestionAction(item, Boolean(diagMeta?.canAdjust));
    if (action.type === "preview") {
      void openGeositePreview(action.category);
      return;
    }
    if (action.type === "jump_panel_row") {
      jumpToRuleRow(action.routeIndex);
      return;
    }
    setOverrideScope("add_geosite");
    setOverrideAppCat(item.category);
    setOverrideSurgeList(item.needs_explicit_surge && item.surge_list ? item.surge_list : "");
    setOverrideProbeResult(null);
    setOverrideSurgeVerifyRes(null);
    if (!overrideTarget || overrideTarget === "REJECT" || (diagMeta?.matched && overrideTarget === diagMeta.matched.to)) {
      setOverrideTarget(pickSmartDefaultExit(policy, diagMeta?.matched?.to, item.category));
    }
    setOverrideOpen(true);
  };

  const handleSaveOverride = async () => {
    if (!testResult || !diagMeta || !diagMeta.canAdjust || !canSaveOverride) return;

    const domainGuard = evaluateOverrideDomainGuard({
      scope: overrideScope,
      testedResult: testResult,
      editedDomain: overrideDomain,
      matchType: overrideMatchType,
      matchedEntry: diagMeta.matchedInlineEntry,
      hintResult: overrideDomainHint,
      hintLoading: overrideHintLoading,
    });
    if (!domainGuard.allowed) {
      flash("warn", domainGuard.message || "目标域名校验未通过，请重新测试后再保存");
      return;
    }

    const needsVerifiedPanelRow =
      overrideScope === "edit_matched_rule" ||
      overrideScope === "migrate_inline" ||
      diagMeta.matchedIdx !== null;
    const verifiedPanelRow = needsVerifiedPanelRow && testResult.matched_rule
      ? verifyMatchedPanelRoute(safeRoutes, testResult.matched_rule, testResult.domain)
      : null;

    if (needsVerifiedPanelRow && testResult.matched_rule && (!verifiedPanelRow || !verifiedPanelRow.ok)) {
      invalidateDomainTest();
      flash("warn", "草稿规则已发生变化，原测试结果已失效，请重新测试后再调整分流");
      return;
    }

    const retestDomain = testResult.domain;

    try {
      let successMsg = "";
      let requestFn: () => Promise<PolicyResponse>;

      if (overrideScope === "edit_matched_rule" && verifiedPanelRow?.ok) {
        const idx = verifiedPanelRow.index;
        const nextRoutes = safeRoutes.map((r, i) => {
          if (i !== idx) return r;
          const updated: RouteRule = { ...r, to: overrideTarget };
          if (overrideWhy.trim()) updated.why = overrideWhy.trim();
          else if (overrideAdvOpen) delete updated.why;
          return updated;
        });
        requestFn = () => api.savePolicy({ ...policy, routes: nextRoutes });
        successMsg = `已将规则 #${idx + 1} (${diagMeta.matched?.ident}) 出口修改为 ${formatExitLabel(overrideTarget)}`;
      } else if (
        overrideScope === "migrate_inline" &&
        verifiedPanelRow?.ok &&
        verifiedPanelRow.matchedEntry &&
        domainGuard.allowMigrateRemoval &&
        migrateInlinePlan
      ) {
        const origIdx = verifiedPanelRow.index;
        const matchedEntry = verifiedPanelRow.matchedEntry;
        const valueToMove = domainGuard.effectiveDomain || matchedEntry.value;
        const removed = removeDomainEntryFromPanelRoute(safeRoutes, origIdx, matchedEntry);
        const routesCopy = removed.routes;

        const targetGroupInCopy = findInlineGroupWithIndex(
          routesCopy,
          overrideTarget,
          removed.deletedRow ? null : origIdx
        );

        if (targetGroupInCopy && overrideWriteMode !== "new_inline") {
          const grp = routesCopy[targetGroupInCopy.index];
          const existingList = [...(grp[overrideMatchType] || [])];
          const normVal =
            overrideMatchType === "domain_keyword"
              ? valueToMove.trim().toLowerCase()
              : normalizeDomainHost(valueToMove);
          if (
            !existingList.some((x) =>
              overrideMatchType === "domain_keyword"
                ? x.trim().toLowerCase() === normVal
                : normalizeDomainHost(x) === normVal
            )
          ) {
            existingList.push(valueToMove);
          }
          grp[overrideMatchType] = existingList;
        } else {
          const tag = makeUniqueInlineTag(routesCopy, overrideNewTag, valueToMove);
          const newRule: RouteRule = {
            tag,
            [overrideMatchType]: [valueToMove],
            to: overrideTarget,
            ...(overrideWhy.trim() ? { why: overrideWhy.trim() } : {}),
          };
          const insertAt = Math.max(0, Math.min(origIdx, routesCopy.length));
          routesCopy.splice(insertAt, 0, newRule);
        }

        requestFn = () => api.savePolicy({ ...policy, routes: routesCopy });
        successMsg = removed.preservedOtherMatchers
          ? `已将 ${valueToMove} 迁移至 ${formatExitLabel(overrideTarget)}（原规则其他匹配条件已保留）`
          : `已将 ${valueToMove} 迁移至 ${formatExitLabel(overrideTarget)}`;
      } else if (overrideScope === "add_geosite") {
        const payload: Record<string, unknown> = {
          mode: "new_geosite",
          geosite: overrideAppCat.trim(),
          to: overrideTarget,
          why: overrideWhy.trim() || undefined,
        };
        if (overrideSurgeList.trim()) {
          const parts = overrideSurgeList
            .split(",")
            .map((x) => x.trim())
            .filter(Boolean);
          payload.surge_list = parts.length === 1 ? parts[0] : parts;
        }
        // If overriding a specific non-catch-all rule (e.g. placing cursor above a broad ruleset), insert right before it
        if (verifiedPanelRow?.ok && !diagMeta.isCatchAll) {
          payload.insert_index = verifiedPanelRow.index;
        }
        requestFn = () => api.quickAdd(payload);
        successMsg = `已新增应用规则 geosite:${overrideAppCat.trim()} → ${formatExitLabel(overrideTarget)}`;
      } else {
        // override_domain
        const targetDomainVal = domainGuard.effectiveDomain || testResult.domain;
        if (overrideDomainPlan?.canMerge && overrideDomainPlan.groupMatch) {
          const groupMatch = overrideDomainPlan.groupMatch;
          requestFn = () =>
            api.quickAdd({
              mode: "merge_group",
              group_tag: groupMatch.rule.tag,
              domain: targetDomainVal,
              match_type: overrideMatchType,
            });
          successMsg = `已将 ${targetDomainVal} 归入 #${groupMatch.index + 1} ${groupMatch.rule.tag}`;
        } else {
          const payload: Record<string, unknown> = {
            mode: "new_inline",
            domain: targetDomainVal,
            match_type: overrideMatchType,
            to: overrideTarget,
            tag: overrideNewTag.trim() || undefined,
            why: overrideWhy.trim() || undefined,
          };
          if (verifiedPanelRow?.ok) {
            payload.insert_index = verifiedPanelRow.index;
          }
          requestFn = () => api.quickAdd(payload);
          successMsg = `已新建规则：${targetDomainVal} → ${formatExitLabel(overrideTarget)}`;
        }
      }

      const next = await executePolicyWrite(requestFn, () => {
        flash("ok", successMsg);
        setOverrideOpen(false);
      });
      if (next) {
        await runDomainTest(retestDomain, false, normalizePanelRoutes(next.policy));
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    }
  };

  // --- Standalone "+ 新增规则" helpers ---
  const saDomainGroupMatch = useMemo(
    () => findInlineGroupWithIndex(safeRoutes, saTarget),
    [safeRoutes, saTarget]
  );
  const saDomainCanMerge = Boolean(saDomainGroupMatch) && saWriteMode !== "new_inline";
  const saCandidates = useMemo(() => {
    const raw = saDomainInput.trim();
    if (!raw || raw.includes(",") || raw.includes("\n")) return [];
    const anchor = saDomainAnchor && isDomainAncestorOrEqual(raw, saDomainAnchor) ? saDomainAnchor : raw;
    return getDomainHierarchyCandidates(anchor);
  }, [saDomainInput, saDomainAnchor]);

  const selectStandaloneSuggestion = (item: MatchingRulesetItem) => {
    setSaGeosite(item.category);
    setSaSurgeList(item.needs_explicit_surge && item.surge_list ? item.surge_list : "");
    setDropdownOpen(false);
    setSaProbeResult(null);
    setSaSurgeVerifyRes(null);
  };

  const handleStandaloneSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (saMode === "geosite" && !saGeosite.trim()) {
      flash("error", "请输入或选择一个 Geosite 合集");
      return;
    }
    if (saMode === "domain" && !saDomainInput.trim()) {
      flash("error", "请输入至少一个域名（多个可用逗号分隔）");
      return;
    }
    try {
      let requestFn: () => Promise<PolicyResponse>;
      let onSuccess: () => void;

      if (saMode === "custom") {
        const checked = validateAndBuildCustomConfig(saCustomDraft, policy.routes, { allowAutoTag: true });
        if (!checked.ok) {
          flash("error", checked.error);
          return;
        }
        const targetExit = saTarget;
        requestFn = () =>
          api.quickAdd({
            mode: "new_custom",
            tag: checked.tag,
            custom: checked.custom,
            to: targetExit,
            why: saWhy.trim() || undefined,
          });
        onSuccess = () => {
          flash("ok", `已添加远程规则集 ${checked.tag} → ${formatExitLabel(targetExit)} 到草稿`);
          setSaCustomDraft({ tag: "", singbox: "", clash: "", surge: "" });
          setSaWhy("");
        };
      } else if (saMode === "geosite") {
        const geositeCat = saGeosite.trim();
        const targetExit = saTarget;
        const payload: Record<string, unknown> = {
          mode: "new_geosite",
          geosite: geositeCat,
          to: targetExit,
          why: saWhy.trim() || undefined,
        };
        if (saSurgeList.trim()) {
          const parts = saSurgeList
            .split(",")
            .map((x) => x.trim())
            .filter(Boolean);
          payload.surge_list = parts.length === 1 ? parts[0] : parts;
        }
        requestFn = () => api.quickAdd(payload);
        onSuccess = () => {
          flash("ok", `已添加 geosite:${geositeCat} → ${formatExitLabel(targetExit)} 到草稿`);
          setSaGeosite("");
          setSaSurgeList("");
          setSaWhy("");
          setSaProbeResult(null);
          setSaSurgeVerifyRes(null);
        };
      } else {
        const targetExit = saTarget;
        if (saDomainCanMerge && saDomainGroupMatch) {
          const groupMatch = saDomainGroupMatch;
          requestFn = () =>
            api.quickAdd({
              mode: "merge_group",
              group_tag: groupMatch.rule.tag,
              domain: saDomainInput,
              match_type: saMatchType,
            });
          onSuccess = () => {
            flash("ok", `已归入 #${groupMatch.index + 1} ${groupMatch.rule.tag}（草稿）`);
            setSaDomainInput("");
            setSaDomainAnchor("");
            setSaNewTag("");
            setSaWhy("");
          };
        } else {
          requestFn = () =>
            api.quickAdd({
              mode: "new_inline",
              domain: saDomainInput,
              match_type: saMatchType,
              to: targetExit,
              tag: saNewTag.trim() || undefined,
              why: saWhy.trim() || undefined,
            });
          onSuccess = () => {
            flash("ok", `已新建域名规则指向 ${formatExitLabel(targetExit)}（草稿）`);
            setSaDomainInput("");
            setSaDomainAnchor("");
            setSaNewTag("");
            setSaWhy("");
          };
        }
      }

      const retestDomain = testResult && domainInput.trim() ? domainInput : "";
      const next = await executePolicyWrite(requestFn, onSuccess);
      if (next && retestDomain) {
        void runDomainTest(retestDomain, false, normalizePanelRoutes(next.policy));
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    }
  };

  // --- Rules table mutations ---
  const commitRoutes = async (nextRoutes: RouteRule[]): Promise<boolean> => {
    try {
      const nextPolicy: PolicyDocument = { ...policy, routes: nextRoutes };
      const res = await executePolicyWrite(() => api.savePolicy(nextPolicy));
      return Boolean(res);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
      return false;
    }
  };

  const commitRouteDragDrop = () => {
    const active = routeDragRef.current;
    clearRouteDrag();
    if (!active || saving || isFiltered) return;
    if (!hasOrderChanged(active.initialOrder, active.previewOrder)) return;
    const currentKeys = routeEntries.map((item) => item.key);
    const nextRoutes = reorderItemsByKeyOrder(safeRoutes, currentKeys, active.previewOrder);
    void commitRoutes(nextRoutes);
  };

  const stepRoute = async (fromIndex: number, delta: -1 | 1) => {
    if (saving || isFiltered) return;
    const { next, moved, targetIndex } = moveItemByStep(safeRoutes, fromIndex, delta);
    if (!moved) return;
    const targetKey = buildStableItemKeys(next, getRouteRuleFingerprint)[targetIndex];
    const ok = await commitRoutes(next);
    if (ok && targetKey) {
      triggerFlash(targetKey);
    }
  };

  const deleteRoute = (idx: number) => {
    if (saving) return;
    const r = safeRoutes[idx];
    if (!r) return;
    const label =
      r.geosite
        ? `geosite:${r.geosite}`
        : r.geoip
        ? `geoip:${r.geoip}`
        : r.tag || r.domain_suffix?.[0] || r.domain?.[0] || r.domain_keyword?.[0] || `第 ${idx + 1} 条规则`;
    setDeleteRouteTarget({ idx, label, target: r.to });
  };

  const confirmDeleteRoute = async () => {
    if (!deleteRouteTarget || saving) return;
    const arr = safeRoutes.filter((_, i) => i !== deleteRouteTarget.idx);
    await commitRoutes(arr);
    setDeleteRouteTarget(null);
  };

  const toggleShortcut = async (key: "bittorrent_direct" | "block_quic") => {
    if (saving) return;
    const settings = { ...policy.settings, [key]: !policy.settings?.[key] };
    try {
      await executePolicyWrite(() => api.savePolicy({ ...policy, settings }), () => {
        flash("ok", "协议开关已保存到草稿，发布后生效");
      });
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    }
  };

  const addAdvanced = async () => {
    if (saving) return;
    try {
      const rule = applyConditions({ to: advancedTo, why: advancedWhy.trim() || undefined }, newConditions);
      if (await commitRoutes([rule, ...safeRoutes])) {
        setNewConditions(conditionDraft());
        setAdvancedWhy("");
        setAdvancedOpen(false);
        setStandaloneOpen(false);
        flash("ok", "高级规则已添加到草稿首位，可调整顺序");
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    }
  };

  const openEditModal = (idx: number) => {
    const r = safeRoutes[idx];
    if (!r) return;
    const sList = r.surge?.list;
    setEditIdx(idx);
    setEditConditions(conditionDraft(r));
    setEditDraft({
      to: r.to,
      why: r.why || "",
      tag: r.tag || "",
      domain_suffix: (r.domain_suffix || []).join(", "),
      domain: (r.domain || []).join(", "),
      domain_keyword: (r.domain_keyword || []).join(", "),
      surge_list: Array.isArray(sList) ? sList.join(", ") : sList || "",
      custom_singbox: r.custom?.urls?.singbox || "",
      custom_clash: r.custom?.urls?.clash || "",
      custom_surge: r.custom?.urls?.surge || "",
    });
  };

  const saveEditModal = async () => {
    if (saving || editIdx === null || !editDraft) return;
    const orig = safeRoutes[editIdx];
    if (!orig) {
      setEditIdx(null);
      setEditDraft(null);
      return;
    }
    const kind = getRuleKind(orig);
    const updated: RouteRule = { ...orig, to: editDraft.to };
    if (editDraft.why.trim()) updated.why = editDraft.why.trim();
    else delete updated.why;

    if (kind === "inline") {
      if (editDraft.tag.trim()) updated.tag = editDraft.tag.trim();
      const splitList = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
      const ds = splitList(editDraft.domain_suffix);
      const dm = splitList(editDraft.domain);
      const dk = splitList(editDraft.domain_keyword);
      if (ds.length) updated.domain_suffix = ds;
      else delete updated.domain_suffix;
      if (dm.length) updated.domain = dm;
      else delete updated.domain;
      if (dk.length) updated.domain_keyword = dk;
      else delete updated.domain_keyword;
    } else if (kind === "custom") {
      const checked = validateAndBuildCustomConfig(
        {
          tag: editDraft.tag,
          singbox: editDraft.custom_singbox,
          clash: editDraft.custom_clash,
          surge: editDraft.custom_surge,
        },
        policy.routes,
        { excludeIndex: editIdx, baseCustom: orig.custom, allowAutoTag: false }
      );
      if (!checked.ok) {
        flash("error", checked.error);
        return;
      }
      updated.tag = checked.tag;
      updated.custom = checked.custom;
    } else if (kind === "geosite" || kind === "geoip" || kind === "geoip-lite") {
      const sl = editDraft.surge_list.split(",").map((x) => x.trim()).filter(Boolean);
      if (sl.length > 0) {
        updated.surge = { ...(orig.surge || {}), list: sl.length === 1 ? sl[0] : sl };
      } else if (updated.surge?.list) {
        const copy = { ...updated.surge };
        delete copy.list;
        if (Object.keys(copy).length > 0) updated.surge = copy;
        else delete updated.surge;
      }
    }

    try {
      const rule = applyConditions(updated, editConditions);
      const nextRoutes = safeRoutes.map((r, i) => (i === editIdx ? rule : r));
      if (await commitRoutes(nextRoutes)) {
        setEditIdx(null);
        setEditDraft(null);
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    }
  };

  const saveYaml = async () => {
    try {
      bumpYamlDraftToken(yamlEditGenRef);
      const rawSnapshot = yamlText;
      await executePolicyWrite(
        () => api.saveRawYaml(rawSnapshot),
        () => {
          flash("ok", "policy.yaml 草稿已保存");
        },
        { allowWhileYamlDirty: true }
      );
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    }
  };

  const handleExportYaml = () => {
    try {
      exportPolicyYamlText(yamlText);
      flash("ok", "已导出 policy.yaml");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    }
  };

  const handleImportYamlFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const input = e.target;
    const file = input.files?.[0];
    input.value = "";
    if (!file || saving) return;
    await loadLatestPolicyYamlImport(
      file,
      yamlEditGenRef,
      () => mountedRef.current,
      (nextText) => {
        setYamlText(nextText);
        flash("ok", POLICY_YAML_IMPORT_TOAST);
      },
      (message) => {
        flash("error", message);
      }
    );
  };

  // Plain-language preview text for "调整分流"
  const renderOverridePreview = (): React.ReactNode => {
    if (!testResult || !diagMeta) return null;

    if (!overrideDomainGuard.allowed && overrideDomainGuard.message) {
      return <span style={{ color: "var(--warning-ink)" }}>{overrideDomainGuard.message}</span>;
    }

    if (isSameExitBlocked && diagMeta.matched) {
      return (
        <span>
          当前规则已指向 <strong>{formatExitLabel(diagMeta.matched.to)}</strong>，请选择其他目标出口。
        </span>
      );
    }

    if (overrideScope === "edit_matched_rule" && diagMeta.matched && diagMeta.matchedIdx !== null) {
      return (
        <span>
          将修改规则{" "}
          <strong className="mono">
            #{diagMeta.matchedIdx + 1} ({diagMeta.matched.ident})
          </strong>{" "}
          的出口为 <strong>{formatExitLabel(overrideTarget)}</strong>，不新增冗余规则。
        </span>
      );
    }

    if (overrideScope === "migrate_inline" && diagMeta.matched && diagMeta.matchedIdx !== null && migrateInlinePlan) {
      const displayTargetVal = effectiveOverrideDomain || migrateInlinePlan.entryVal;
      const deleteNote = migrateInlinePlan.willDeleteOrig
        ? "（原组已空将一并删除）"
        : migrateInlinePlan.willPreserveOtherMatchers
          ? "（原规则上的其他匹配条件将保留）"
          : "";
      if (migrateInlinePlan.canMerge && migrateInlinePlan.targetGroup) {
        return (
          <span>
            将把 <strong className="mono">{displayTargetVal}</strong>（{matchTypeLabel(overrideMatchType)}）从{" "}
            <strong className="mono">
              #{diagMeta.matchedIdx + 1} {diagMeta.matched.ident}
            </strong>{" "}
            移除{deleteNote}，并归入{" "}
            <strong className="mono">
              #{migrateInlinePlan.targetGroup.index + 1} {migrateInlinePlan.targetGroup.rule.tag}
            </strong>{" "}
            （<strong>{formatExitLabel(overrideTarget)}</strong>）。
          </span>
        );
      }
      return (
        <span>
          将把 <strong className="mono">{displayTargetVal}</strong>（{matchTypeLabel(overrideMatchType)}）从{" "}
          <strong className="mono">
            #{diagMeta.matchedIdx + 1} {diagMeta.matched.ident}
          </strong>{" "}
          移除{deleteNote}，并在 <strong>#{diagMeta.matchedIdx + 1}</strong> 位置新建独立规则指向{" "}
          <strong>{formatExitLabel(overrideTarget)}</strong>。
        </span>
      );
    }

    if (overrideScope === "add_geosite") {
      const surgeNote = overrideSurgeList.trim()
        ? `（Surge: ${overrideSurgeList.trim()}）`
        : selectedAppMeta?.surge_list
        ? `（自动配对 Surge: ${selectedAppMeta.surge_list}）`
        : "";
      const posNote =
        diagMeta.matchedIdx !== null && !diagMeta.isCatchAll
          ? `，插在 #${diagMeta.matchedIdx + 1} 之前优先生效`
          : "";
      return (
        <span>
          将新增应用规则 <strong className="mono">geosite:{overrideAppCat || "..."}</strong> →{" "}
          <strong>{formatExitLabel(overrideTarget)}</strong>
          {surgeNote}
          {posNote}。
        </span>
      );
    }

    // override_domain
    const previewDomain = effectiveOverrideDomain || testResult.domain;
    if (overrideDomainPlan?.canMerge && overrideDomainPlan.groupMatch) {
      const precNote =
        diagMeta.matchedIdx !== null ? `，排在 #${diagMeta.matchedIdx + 1} 之前优先生效` : "";
      return (
        <span>
          将把 <strong className="mono">{previewDomain}</strong>（{matchTypeLabel(overrideMatchType)}）归入{" "}
          <strong className="mono">
            #{overrideDomainPlan.groupMatch.index + 1} {overrideDomainPlan.groupMatch.rule.tag}
          </strong>
          {precNote}。
        </span>
      );
    }

    const posText = diagMeta.matchedIdx !== null ? `在 #${diagMeta.matchedIdx + 1} 之前` : "在自定义规则区";
    return (
      <span>
        将{posText}新建规则：<strong className="mono">{previewDomain}</strong>（{matchTypeLabel(overrideMatchType)}
        ）→ <strong>{formatExitLabel(overrideTarget)}</strong>。
      </span>
    );
  };

  // Exit pills renderer shared by override panel & standalone add panel
  const renderExitPills = (
    selected: string,
    onSelect: (val: string) => void,
    currentExit?: string
  ) => (
    <div className="flex flex-wrap gap-1.5">
      {exitOptions.map((opt) => {
        const isSelected = selected === opt.value;
        const isCurrent = Boolean(currentExit && currentExit === opt.value);
        const isDanger = opt.kind === "danger";
        return (
          <button
            key={opt.value}
            type="button"
            onClick={() => onSelect(opt.value)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs cursor-pointer transition"
            style={{
              background: isSelected
                ? isDanger
                  ? "var(--critical)"
                  : "var(--accent)"
                : "var(--surface-2)",
              border: `1px solid ${
                isSelected
                  ? isDanger
                    ? "var(--critical)"
                    : "var(--accent)"
                  : isCurrent
                  ? "var(--accent)"
                  : "var(--border)"
              }`,
              color: isSelected ? "#ffffff" : "var(--text-primary)",
              fontWeight: isSelected ? 600 : 400,
            }}
          >
            <span>{opt.label}</span>
            {isCurrent && (
              <span
                className="text-[10px] px-1 py-0 rounded"
                style={{
                  background: isSelected ? "rgba(255,255,255,0.22)" : "var(--accent-soft)",
                  color: isSelected ? "#ffffff" : "var(--accent)",
                }}
              >
                当前
              </span>
            )}
          </button>
        );
      })}
    </div>
  );

  const nativeRuleCount = countNativeRouteRules(policy);
  const deviceRouteCount = Array.isArray(policy.client_routes) ? policy.client_routes.length : 0;
  const editingRoute = editIdx !== null ? safeRoutes[editIdx] : undefined;

  return (
    <div className="space-y-3 sm:space-y-4">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg sm:text-xl font-semibold m-0">路由规则工作台</h2>
          <p className="text-xs mt-0.5 m-0" style={{ color: "var(--text-secondary)" }}>
            面板规则 {safeRoutes.length}（固定地区 {data.compile.stats.constraints}）· 原生规则 {nativeRuleCount} · 设备分流 {deviceRouteCount}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {viewMode !== "devices" && (
            <button
              type="button"
              className="pp-btn pp-btn-primary text-xs"
              onClick={() => {
                setStandaloneOpen((v) => !v);
                setViewMode("visual");
              }}
            >
              <Plus size={14} /> 新增规则
            </button>
          )}

          <div className="inline-flex rounded-lg overflow-hidden" style={{ border: "1px solid var(--border)" }}>
            <button
              type="button"
              className="px-2.5 sm:px-3 py-1.5 text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer"
              style={{
                background: viewMode === "visual" ? "var(--accent-soft)" : "var(--surface-1)",
                color: viewMode === "visual" ? "var(--accent)" : "var(--text-secondary)",
              }}
              onClick={() => setViewMode("visual")}
            >
              <Layers size={13} /> 可视化视图
            </button>
            <button
              type="button"
              className="px-2.5 sm:px-3 py-1.5 text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer"
              style={{
                borderLeft: "1px solid var(--border)",
                background: viewMode === "devices" ? "var(--accent-soft)" : "var(--surface-1)",
                color: viewMode === "devices" ? "var(--accent)" : "var(--text-secondary)",
              }}
              onClick={() => {
                setStandaloneOpen(false);
                setViewMode("devices");
              }}
            >
              <Laptop size={13} />
              <span>设备分流<span className="hidden sm:inline">（仅网关）</span></span>
              {deviceRouteCount > 0 && (
                <span
                  className="px-1.5 py-0 rounded-full text-[10px] font-semibold"
                  style={{
                    background: viewMode === "devices" ? "var(--accent)" : "var(--chip)",
                    color: viewMode === "devices" ? "#ffffff" : "var(--text-secondary)",
                  }}
                >
                  {deviceRouteCount}
                </span>
              )}
            </button>
            <button
              type="button"
              className="px-2.5 sm:px-3 py-1.5 text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer"
              style={{
                borderLeft: "1px solid var(--border)",
                background: viewMode === "yaml" ? "var(--accent-soft)" : "var(--surface-1)",
                color: viewMode === "yaml" ? "var(--accent)" : "var(--text-secondary)",
              }}
              onClick={() => setViewMode("yaml")}
            >
              <Code2 size={13} /> <span className="sm:hidden">YAML</span><span className="hidden sm:inline">policy.yaml 原文</span>
            </button>
          </div>
        </div>
      </div>

      {!data.compile.ok && (
        <div
          className="px-3.5 py-2.5 rounded-xl text-xs space-y-1"
          style={{ background: "var(--critical-soft)", border: "1px solid var(--critical)", color: "var(--critical-ink)" }}
        >
          <div className="font-semibold">当前草稿存在编译错误：</div>
          {data.compile.errors.map((e, i) => (
            <div key={i}>• {e}</div>
          ))}
        </div>
      )}

      {viewMode === "visual" && (
        <ProtocolShortcuts settings={policy.settings} disabled={saving || yamlDirty} onToggle={toggleShortcut} />
      )}

      {/* Standalone "+ 新增规则" Panel */}
      {standaloneOpen && (
        <div
          className="pp-card p-3.5 sm:p-4 space-y-3"
          style={{ borderColor: "var(--accent)", boxShadow: "0 0 0 1px rgba(51, 140, 237, 0.12)" }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-semibold m-0">新增分流规则</h3>
              <div className="inline-flex flex-wrap items-center gap-1">
                <button
                  type="button"
                  onClick={() => setSaMode("geosite")}
                  className="px-2.5 py-1 rounded-lg text-xs font-medium cursor-pointer transition"
                  style={{
                    background: saMode === "geosite" ? "var(--accent-soft)" : "var(--surface-2)",
                    color: saMode === "geosite" ? "var(--accent)" : "var(--text-secondary)",
                    border: `1px solid ${saMode === "geosite" ? "var(--accent)" : "transparent"}`,
                  }}
                >
                  按应用 / 合集添加 (Geosite)
                </button>
                <button
                  type="button"
                  onClick={() => setSaMode("domain")}
                  className="px-2.5 py-1 rounded-lg text-xs font-medium cursor-pointer transition"
                  style={{
                    background: saMode === "domain" ? "var(--accent-soft)" : "var(--surface-2)",
                    color: saMode === "domain" ? "var(--accent)" : "var(--text-secondary)",
                    border: `1px solid ${saMode === "domain" ? "var(--accent)" : "transparent"}`,
                  }}
                >
                  按域名添加
                </button>
                <button
                  type="button"
                  onClick={() => setSaMode("custom")}
                  className="px-2.5 py-1 rounded-lg text-xs font-medium cursor-pointer transition"
                  style={{
                    background: saMode === "custom" ? "var(--accent-soft)" : "var(--surface-2)",
                    color: saMode === "custom" ? "var(--accent)" : "var(--text-secondary)",
                    border: `1px solid ${saMode === "custom" ? "var(--accent)" : "transparent"}`,
                  }}
                >
                  远程规则集 (Custom)
                </button>
                <button type="button" className="pp-btn !py-1 !px-2.5 text-xs" disabled={yamlDirty || saving}
                  onClick={() => setAdvancedOpen(true)}>
                  <SlidersHorizontal size={13} /> 高级匹配
                </button>
              </div>
            </div>

            <div className="flex items-center gap-3">
              {saMode === "geosite" && (
                <div
                  className="inline-flex items-center gap-1.5 text-[11px]"
                  style={{ color: "var(--text-muted)" }}
                >
                  <Database size={12} />
                  <span>
                    {indexStatus?.geosite_ready
                      ? `搜索索引就绪（${indexStatus.geosite_categories} 个合集）`
                      : indexStatus?.refreshing || refreshingIndex
                      ? "搜索索引刷新中..."
                      : "搜索索引未就绪"}
                  </span>
                </div>
              )}

              <button
                type="button"
                className="pp-btn !py-1 !px-2 text-xs"
                onClick={() => setStandaloneOpen(false)}
              >
                <X size={13} /> 关闭
              </button>
            </div>
          </div>

          <form onSubmit={handleStandaloneSubmit} className="space-y-3">
            {saMode === "geosite" ? (
              <>
                <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-end">
                  <div className="sm:col-span-5 relative" ref={dropdownRef}>
                    <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                      搜索应用名 / Geosite / 或直接粘贴域名（{indexStatus?.geosite_categories || 1568} 个合集）
                    </label>
                    <div className="flex gap-1">
                      <input
                        className="pp-input flex-1 mono text-xs"
                        placeholder="如 bili / spotify / example.com"
                        value={saGeosite}
                        onFocus={() => setDropdownOpen(true)}
                        onChange={(e) => {
                          setSaGeosite(e.target.value);
                          setDropdownOpen(true);
                          setSaProbeResult(null);
                        }}
                        required
                      />
                      <button
                        type="button"
                        className="pp-btn !px-2"
                        onClick={() => void openGeositePreview(saGeosite)}
                        disabled={!saGeosite.trim() || !indexStatus?.geosite_ready}
                        title="预览该合集包含的真实域名"
                      >
                        <Eye size={14} />
                      </button>
                      <button
                        type="button"
                        className="pp-btn !px-2"
                        onClick={() =>
                          void handleProbeGeosite(
                            saGeosite,
                            saSurgeList,
                            setSaProbeResult,
                            setSaSurgeList,
                            setSaProbing
                          )
                        }
                        disabled={saProbing || !saGeosite.trim()}
                        title="实时 HTTP 探测三端远程文件"
                      >
                        <Radar size={14} className={saProbing ? "animate-pulse" : ""} />
                      </button>
                    </div>

                    {/* Fuzzy Autocomplete + Domain Reverse-Lookup Dropdown */}
                    {dropdownOpen && saGeosite.trim() && (searchResults || searchingCatalog) && (
                      <div
                        className="absolute left-0 right-0 top-full mt-1 z-40 rounded-xl shadow-xl max-h-72 overflow-y-auto text-xs p-1.5 space-y-1.5"
                        style={{
                          background: "var(--surface-1)",
                          border: "1px solid var(--accent)",
                        }}
                      >
                        {searchingCatalog && !searchResults && (
                          <div className="px-2 py-2" style={{ color: "var(--text-muted)" }}>
                            搜索规则库...
                          </div>
                        )}
                        {searchResults && (
                          <>
                            {searchResults.by_content.specific.length > 0 && (
                              <div className="space-y-0.5">
                                <div className="px-2 py-0.5 text-[10px] font-semibold" style={{ color: "var(--text-muted)" }}>
                                  包含域名「{searchResults.normalized_domain}」的专属合集
                                </div>
                                {searchResults.by_content.specific.map((item) => (
                                  <button
                                    key={`cnt-${item.category}`}
                                    type="button"
                                    className="w-full text-left px-2 py-1.5 rounded-md flex items-center justify-between gap-2 cursor-pointer hover:bg-black/[0.04] dark:hover:bg-white/[0.06]"
                                    onClick={() => selectStandaloneSuggestion(item)}
                                  >
                                    <div className="flex items-center gap-1.5 min-w-0">
                                      <span className="mono font-semibold truncate">{item.category}</span>
                                      <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                                        {item.domain_count}条
                                      </span>
                                      {item.in_policy && (
                                        <span
                                          className="text-[10px] px-1 rounded"
                                          style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                                        >
                                          已存在 #{(item.route_index ?? 0) + 1}
                                        </span>
                                      )}
                                    </div>
                                    {item.surge_list ? (
                                      <span className="text-[11px] shrink-0" style={{ color: "var(--good-ink)" }}>
                                        Surge: {item.surge_list} ✓
                                      </span>
                                    ) : (
                                      <span className="text-[11px] shrink-0" style={{ color: "var(--text-muted)" }}>
                                        无 Surge 映射
                                      </span>
                                    )}
                                  </button>
                                ))}
                              </div>
                            )}

                            {searchResults.by_name.length > 0 && (
                              <div className="space-y-0.5">
                                <div className="px-2 py-0.5 text-[10px] font-semibold" style={{ color: "var(--text-muted)" }}>
                                  按名称匹配
                                </div>
                                {searchResults.by_name.map((item) => (
                                  <button
                                    key={`nm-${item.category}`}
                                    type="button"
                                    className="w-full text-left px-2 py-1.5 rounded-md flex items-center justify-between gap-2 cursor-pointer hover:bg-black/[0.04] dark:hover:bg-white/[0.06]"
                                    onClick={() => selectStandaloneSuggestion(item)}
                                  >
                                    <div className="flex items-center gap-1.5 min-w-0">
                                      <span className="mono font-semibold truncate">{item.category}</span>
                                      <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                                        {item.domain_count}条
                                      </span>
                                      {item.in_policy && (
                                        <span
                                          className="text-[10px] px-1 rounded"
                                          style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                                        >
                                          已存在 #{(item.route_index ?? 0) + 1}
                                        </span>
                                      )}
                                    </div>
                                    {item.surge_list ? (
                                      <span className="text-[11px] shrink-0" style={{ color: "var(--good-ink)" }}>
                                        Surge: {item.surge_list} ✓
                                      </span>
                                    ) : (
                                      <span className="text-[11px] shrink-0" style={{ color: "var(--text-muted)" }}>
                                        需手填 Surge
                                      </span>
                                    )}
                                  </button>
                                ))}
                              </div>
                            )}

                            {searchResults.by_name.length === 0 && searchResults.by_content.specific.length === 0 && (
                              <div className="px-2 py-2" style={{ color: "var(--text-muted)" }}>
                                {searchResults.index_ready
                                  ? "未找到匹配的 Geosite 合集"
                                  : "规则库索引尚未就绪，请在「规则集更新状态与下载出口」卡片中点击「刷新索引」"}
                              </div>
                            )}
                          </>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="sm:col-span-4">
                    <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                      Surge 对应列表（自动配对，可手填）
                    </label>
                    <div className="flex gap-1">
                      <input
                        className="pp-input flex-1 mono text-xs"
                        placeholder="如 BiliBili / Spotify"
                        value={saSurgeList}
                        onChange={(e) => {
                          setSaSurgeList(e.target.value);
                          setSaSurgeVerifyRes(null);
                        }}
                      />
                      <button
                        type="button"
                        className="pp-btn !px-2 text-xs"
                        disabled={saVerifyingSurge || !saSurgeList.trim()}
                        onClick={() =>
                          void handleVerifySurgeList(
                            saSurgeList,
                            firstDomainToken(domainInput) || undefined,
                            setSaSurgeVerifyRes,
                            setSaVerifyingSurge
                          )
                        }
                        title="校验 blackmatrix7 Surge .list 实际规则数"
                      >
                        <CheckCircle2 size={14} />
                      </button>
                    </div>
                  </div>

                  <div className="sm:col-span-3">
                    <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                      备注（可选）
                    </label>
                    <input
                      className="pp-input w-full text-xs"
                      placeholder="记录规则用途"
                      value={saWhy}
                      onChange={(e) => setSaWhy(e.target.value)}
                    />
                  </div>
                </div>

                {saSurgeVerifyRes && (
                  <div
                    className="p-2.5 rounded-lg flex flex-wrap items-center gap-3 text-xs"
                    style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                  >
                    <StatusBadge
                      state={saSurgeVerifyRes.exists ? "ok" : "error"}
                      label={`Surge ${saSurgeVerifyRes.surge_list}.list ${
                        saSurgeVerifyRes.exists
                          ? `有效（${saSurgeVerifyRes.rule_count} 条规则）`
                          : `不存在 (HTTP ${saSurgeVerifyRes.status})`
                      }`}
                    />
                    {saSurgeVerifyRes.domain && (
                      <span style={{ color: saSurgeVerifyRes.domain_matched ? "var(--good-ink)" : "var(--warning-ink)" }}>
                        {saSurgeVerifyRes.domain_matched
                          ? `✓ 包含 ${saSurgeVerifyRes.domain}（${saSurgeVerifyRes.matched_line}）`
                          : `未直接匹配 ${saSurgeVerifyRes.domain}`}
                      </span>
                    )}
                  </div>
                )}

                {saProbeResult && (
                  <div
                    className="p-2.5 rounded-lg flex flex-wrap items-center gap-4 text-xs"
                    style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                  >
                    <span className="font-medium">三端远端探测 ({saProbeResult.category}):</span>
                    <StatusBadge state={saProbeResult.results.singbox.ok ? "ok" : "error"} label="sing-box .srs" />
                    <StatusBadge state={saProbeResult.results.clash.ok ? "ok" : "error"} label="Clash .yaml" />
                    <StatusBadge state={saProbeResult.results.surge.ok ? "ok" : "warn"} label="Surge .list" />
                    {saProbeResult.suggested_surge_list && (
                      <span style={{ color: "var(--accent)" }}>
                        已自动填入 Surge 列表：{saProbeResult.suggested_surge_list}
                      </span>
                    )}
                  </div>
                )}

                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                    目标出口
                  </div>
                  {renderExitPills(saTarget, setSaTarget)}
                </div>

                {saTarget === "REJECT" && (
                  <div
                    className="flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg"
                    style={{
                      background: "var(--critical-soft)",
                      color: "var(--critical-ink)",
                      border: "1px solid var(--critical)",
                    }}
                  >
                    <AlertTriangle size={13} className="shrink-0" />
                    <span>当前目标为拦截（REJECT），命中的域名将无法访问，请确认后再保存。</span>
                  </div>
                )}

                <div
                  className="px-3 py-2 rounded-lg flex flex-wrap items-center justify-between gap-2 text-xs"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                >
                  <span style={{ color: "var(--text-secondary)" }}>
                    {saGeosite.trim() ? (
                      <>
                        将添加应用规则 <strong className="mono">geosite:{saGeosite.trim()}</strong> →{" "}
                        <strong>{formatExitLabel(saTarget)}</strong>
                        {saSurgeList.trim() ? `（Surge: ${saSurgeList.trim()}）` : ""}
                      </>
                    ) : (
                      "请先在上方搜索并选择应用 / Geosite 合集"
                    )}
                  </span>
                  <button
                    type="submit"
                    className="pp-btn pp-btn-primary text-xs"
                    disabled={saving || !saGeosite.trim()}
                  >
                    <Plus size={13} /> 加入草稿
                  </button>
                </div>
              </>
            ) : saMode === "custom" ? (
              <>
                <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
                  <div className="sm:col-span-6 space-y-1">
                    <label className="block text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      规则标签 (tag，留空按 URL 自动生成)
                    </label>
                    <input
                      className="pp-input w-full mono text-xs"
                      placeholder={
                        saCustomDraft.singbox.trim()
                          ? suggestCustomRuleTag(saCustomDraft.singbox, policy.routes)
                          : "如 apple-ai / custom-rules"
                      }
                      value={saCustomDraft.tag}
                      onChange={(e) => setSaCustomDraft({ ...saCustomDraft, tag: e.target.value })}
                    />
                  </div>
                  <div className="sm:col-span-6 space-y-1">
                    <label className="block text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      备注（可选）
                    </label>
                    <input
                      className="pp-input w-full text-xs"
                      placeholder="记录外部规则集来源或用途"
                      value={saWhy}
                      onChange={(e) => setSaWhy(e.target.value)}
                    />
                  </div>
                </div>

                <div className="space-y-2.5">
                  <div>
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <label className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                        sing-box 规则集 URL（<span className="mono">.srs</span>，必填）
                      </label>
                      <div className="inline-flex items-center gap-2">
                        {!saCustomDraft.clash.trim() && deriveClashUrlFromSingbox(saCustomDraft.singbox) && (
                          <button
                            type="button"
                            className="pg-inline-action text-[11px] cursor-pointer"
                            style={{ color: "var(--accent)" }}
                            onClick={() => {
                              const derived = deriveClashUrlFromSingbox(saCustomDraft.singbox);
                              if (derived) setSaCustomDraft({ ...saCustomDraft, clash: derived });
                            }}
                          >
                            自动推导 Clash 链接
                          </button>
                        )}
                        {getSafeExternalHref(saCustomDraft.singbox) && (
                          <a
                            href={getSafeExternalHref(saCustomDraft.singbox)!}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-0.5 text-[11px]"
                            style={{ color: "var(--accent)" }}
                            title="在新标签页打开验证远程文件"
                          >
                            打开检查 <ExternalLink size={11} />
                          </a>
                        )}
                      </div>
                    </div>
                    <input
                      className="pp-input w-full mono text-xs"
                      placeholder="https://raw.githubusercontent.com/.../ruleset.srs"
                      value={saCustomDraft.singbox}
                      onChange={(e) => setSaCustomDraft({ ...saCustomDraft, singbox: e.target.value })}
                      required
                    />
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    <div>
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <label className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                          Clash / Mihomo 规则集 URL（<span className="mono">.yaml / .mrs</span>，可选）
                        </label>
                        {getSafeExternalHref(saCustomDraft.clash) && (
                          <a
                            href={getSafeExternalHref(saCustomDraft.clash)!}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-0.5 text-[11px]"
                            style={{ color: "var(--accent)" }}
                            title="在新标签页打开验证远程文件"
                          >
                            打开检查 <ExternalLink size={11} />
                          </a>
                        )}
                      </div>
                      <input
                        className="pp-input w-full mono text-xs"
                        placeholder="https://raw.githubusercontent.com/.../ruleset.yaml"
                        value={saCustomDraft.clash}
                        onChange={(e) => setSaCustomDraft({ ...saCustomDraft, clash: e.target.value })}
                      />
                    </div>

                    <div>
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <label className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                          Surge 规则集 URL（<span className="mono">.list</span>，可选）
                        </label>
                        {getSafeExternalHref(saCustomDraft.surge) && (
                          <a
                            href={getSafeExternalHref(saCustomDraft.surge)!}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-0.5 text-[11px]"
                            style={{ color: "var(--accent)" }}
                            title="在新标签页打开验证远程文件"
                          >
                            打开检查 <ExternalLink size={11} />
                          </a>
                        )}
                      </div>
                      <input
                        className="pp-input w-full mono text-xs"
                        placeholder="https://raw.githubusercontent.com/.../ruleset.list"
                        value={saCustomDraft.surge}
                        onChange={(e) => setSaCustomDraft({ ...saCustomDraft, surge: e.target.value })}
                      />
                    </div>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                    目标出口
                  </div>
                  {renderExitPills(saTarget, setSaTarget)}
                </div>

                {saTarget === "REJECT" && (
                  <StatusBanner tone="critical" compact>
                    当前目标为拦截（REJECT），命中该远程规则集的流量将无法访问，请确认后再保存。
                  </StatusBanner>
                )}

                <div
                  className="px-3 py-2 rounded-lg flex flex-wrap items-center justify-between gap-2 text-xs"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                >
                  <span style={{ color: "var(--text-secondary)" }}>
                    {saCustomDraft.singbox.trim() ? (
                      <>
                        将添加远程规则集{" "}
                        <strong className="mono">
                          {saCustomDraft.tag.trim() || suggestCustomRuleTag(saCustomDraft.singbox, policy.routes)}
                        </strong>{" "}
                        → <strong>{formatExitLabel(saTarget)}</strong>（
                        {summarizeCustomRuleUrls({
                          urls: {
                            singbox: saCustomDraft.singbox,
                            clash: saCustomDraft.clash || undefined,
                            surge: saCustomDraft.surge || undefined,
                          },
                        })}
                        ）
                      </>
                    ) : (
                      "请填写 sing-box (.srs) 远程规则集链接并选择目标出口"
                    )}
                  </span>
                  <button
                    type="submit"
                    className="pp-btn pp-btn-primary text-xs"
                    disabled={saving || !saCustomDraft.singbox.trim()}
                  >
                    <Plus size={13} /> 加入草稿
                  </button>
                </div>
              </>
            ) : (
              <>
                <div className="space-y-2">
                  <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
                    <div className="sm:col-span-7 space-y-1">
                      <label className="block text-[11px]" style={{ color: "var(--text-secondary)" }}>
                        目标域名（支持逗号批量，可直接编辑或提级到上级域名）
                      </label>
                      <input
                        className="pp-input w-full mono text-xs"
                        placeholder="example.com, api.example.com"
                        value={saDomainInput}
                        onChange={(e) => {
                          const val = e.target.value;
                          setSaDomainInput(val);
                          if (!val.trim()) {
                            setSaDomainAnchor("");
                          } else if (!val.includes(",") && !val.includes("\n")) {
                            if (!saDomainAnchor || !isDomainAncestorOrEqual(val, saDomainAnchor)) {
                              setSaDomainAnchor(val);
                            }
                          } else {
                            setSaDomainAnchor("");
                          }
                        }}
                        required
                      />
                    </div>
                    <div className="sm:col-span-5 space-y-1">
                      <label className="block text-[11px]" style={{ color: "var(--text-secondary)" }}>
                        匹配粒度
                      </label>
                      <select
                        className="pp-input w-full text-xs"
                        value={saMatchType}
                        onChange={(e) => setSaMatchType(e.target.value as MatchType)}
                      >
                        <option value="domain_suffix">含所有子域名（推荐）</option>
                        <option value="domain">仅精确当前域名</option>
                        <option value="domain_keyword">域名关键词包含</option>
                      </select>
                    </div>
                  </div>

                  {saCandidates.length >= 2 && (
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                      <span style={{ color: "var(--text-muted)" }}>快捷提级（应用到上级域名）：</span>
                      {saCandidates.map((c) => {
                        const active = normalizeDomainCandidateInput(saDomainInput) === c.domain;
                        const chipLabel = c.isOriginal
                          ? `当前 ${c.domain}`
                          : `*.${c.domain}${c.isRoot ? "（根域名）" : ""}`;
                        return (
                          <button
                            key={c.domain}
                            type="button"
                            onClick={() => {
                              setSaDomainInput(c.domain);
                              if (!c.isOriginal && saMatchType === "domain") {
                                setSaMatchType("domain_suffix");
                              }
                            }}
                            className="inline-flex items-center px-2 py-0.5 rounded-full mono cursor-pointer transition"
                            style={{
                              background: active ? "var(--accent)" : "var(--surface-2)",
                              color: active ? "#ffffff" : "var(--text-secondary)",
                              border: `1px solid ${active ? "var(--accent)" : "var(--border)"}`,
                              fontWeight: active ? 600 : 400,
                            }}
                            title={c.isOriginal ? `仅使用当前域名 ${c.domain}` : `提级到上级域名 ${c.domain}（*.${c.domain}）`}
                          >
                            {chipLabel}
                          </button>
                        );
                      })}
                    </div>
                  )}

                  {saDomainInput.trim() && (
                    <div
                      className="text-[11px] px-2.5 py-1.5 rounded-lg mono"
                      style={{
                        background: "var(--accent-soft)",
                        color: "var(--accent)",
                      }}
                    >
                      {formatMatchScopePreview(saDomainInput, saMatchType)}
                    </div>
                  )}
                </div>

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                      目标出口
                    </span>
                    <button
                      type="button"
                      className="inline-flex items-center gap-1 text-[11px] cursor-pointer"
                      style={{ color: "var(--text-muted)" }}
                      onClick={() => setSaAdvOpen((v) => !v)}
                    >
                      <SlidersHorizontal size={11} />
                      {saAdvOpen ? "收起高级选项 ▴" : "高级选项 ▾"}
                    </button>
                  </div>
                  {renderExitPills(saTarget, setSaTarget)}
                </div>

                {saAdvOpen && (
                  <div
                    className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 p-2.5 rounded-lg text-xs"
                    style={{ background: "var(--surface-2)", border: "1px dashed var(--border)" }}
                  >
                    <div>
                      <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                        写入方式
                      </label>
                      <select
                        className="pp-input w-full text-xs"
                        value={saWriteMode}
                        onChange={(e) => setSaWriteMode(e.target.value as WriteMode)}
                      >
                        <option value="auto">自动（优先合并已有组）</option>
                        <option value="new_inline">强制新建独立规则</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                        自定义 tag（可选）
                      </label>
                      <input
                        className="pp-input w-full mono text-xs"
                        placeholder="user-custom"
                        value={saNewTag}
                        onChange={(e) => setSaNewTag(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                        备注（可选）
                      </label>
                      <input
                        className="pp-input w-full text-xs"
                        placeholder="记录添加原因"
                        value={saWhy}
                        onChange={(e) => setSaWhy(e.target.value)}
                      />
                    </div>
                  </div>
                )}

                {saTarget === "REJECT" && (
                  <div
                    className="flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg"
                    style={{
                      background: "var(--critical-soft)",
                      color: "var(--critical-ink)",
                      border: "1px solid var(--critical)",
                    }}
                  >
                    <AlertTriangle size={13} className="shrink-0" />
                    <span>当前目标为拦截（REJECT），加入的域名将无法访问，请确认后再保存。</span>
                  </div>
                )}

                <div
                  className="px-3 py-2 rounded-lg flex flex-wrap items-center justify-between gap-2 text-xs"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                >
                  <span style={{ color: "var(--text-secondary)" }}>
                    {saDomainInput.trim() ? (
                      saDomainCanMerge && saDomainGroupMatch ? (
                        <>
                          将把输入域名（{matchTypeLabel(saMatchType)}）自动归入{" "}
                          <strong className="mono">
                            #{saDomainGroupMatch.index + 1} {saDomainGroupMatch.rule.tag}
                          </strong>{" "}
                          （<strong>{formatExitLabel(saTarget)}</strong>）
                        </>
                      ) : (
                        <>
                          将新建独立规则（{matchTypeLabel(saMatchType)}）→{" "}
                          <strong>{formatExitLabel(saTarget)}</strong>
                        </>
                      )
                    ) : (
                      "请输入域名并选择目标出口"
                    )}
                  </span>
                  <button
                    type="submit"
                    className="pp-btn pp-btn-primary text-xs"
                    disabled={saving || !saDomainInput.trim()}
                  >
                    <Plus size={13} /> 加入草稿
                  </button>
                </div>
              </>
            )}
          </form>
        </div>
      )}

      {/* Compact Outer Card: Ruleset Index Status, Gateway .srs Logs & Download Detour */}
      {viewMode !== "devices" && (
        <RulesetStatusCard
          policy={policy}
          downloadDetourOptions={data.download_detour_options}
          hasLive={data.has_live}
          indexStatus={indexStatus}
          statusError={statusError}
          recheckStalled={Boolean(recheckExhausted || recheckError)}
          recheckError={recheckError}
          refreshingIndex={refreshingIndex}
          refreshingStatus={refreshingStatus}
          policyBusy={Boolean(policyBusy || localPolicyBusy)}
          draftStale={draftStale}
          detourOptionsStale={detourOptionsStale}
          syncingPolicy={syncingPolicy}
          policySyncError={policySyncError}
          yamlDirty={yamlDirty}
          onRefreshIndex={() => void handleRefreshIndex()}
          onRefreshStatus={() => void handleRefreshRulesetStatus()}
          onRetryPolicySync={onRetryPolicySync}
          onChangeDownloadDetour={(next) => void handleChangeDownloadDetour(next)}
        />
      )}

      {/* Primary Card: Focused Route Diagnostics (always in visual/yaml; in devices when enabled IP client_routes exist) */}
      {(viewMode !== "devices" || sourceSimInfo.hasEnabledIpRules) && (
      <div className="pp-card p-3 sm:p-4 space-y-3">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runDomainTest(domainInput, false);
          }}
          className="space-y-2.5"
        >
          <div className="flex gap-2 items-stretch">
            <div className="relative flex-1 min-w-0 flex items-center">
              <Search
                size={15}
                className="absolute left-3 pointer-events-none"
                style={{ color: "var(--text-muted)" }}
              />
              <input
                type="text"
                className="pp-input w-full !pl-9 !py-2 mono text-xs sm:text-[13px]"
                placeholder="输入域名或粘贴 URL，进行草稿静态模拟（规则模式）..."
                value={domainInput}
                onChange={(e) => {
                  invalidateDomainTest();
                  setSourceIpError("");
                  setDomainInput(e.target.value);
                }}
              />
            </div>
            <button
              type="submit"
              className="pp-btn pp-btn-primary shrink-0"
              disabled={testing || !domainInput.trim()}
            >
              {testing ? "模拟中..." : "测试路由"}
            </button>
          </div>

          {sourceSimInfo.hasEnabledIpRules && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <label
                htmlFor="pg-domain-test-source-ip"
                className="inline-flex items-center gap-1.5 font-medium shrink-0"
                style={{ color: "var(--text-secondary)" }}
              >
                <Laptop size={13} style={{ color: "var(--accent)" }} />
                <span>按设备模拟</span>
              </label>
              <select
                id="pg-domain-test-source-ip"
                aria-label="按设备模拟源 IP"
                className="pp-input !py-1 !text-xs min-w-[190px] max-w-full"
                value={sourceDeviceSelection}
                onChange={(e) => {
                  const val = e.target.value;
                  const transition = resolveSourceSelectionTransition({
                    nextSelection: val,
                    customSentinel: CUSTOM_SOURCE_IP_VALUE,
                    domainInput,
                    wasTesting: testing,
                    hadResult: Boolean(testResult),
                  });
                  if (transition.invalidate) {
                    invalidateDomainTest();
                  }
                  setSourceDeviceSelection(val);
                  setSourceIpError("");
                  if (transition.shouldRetest) {
                    void runDomainTest(domainInput, false, undefined, transition.nextSourceIp);
                  }
                }}
              >
                <option value="">全局默认（不指定源 IP）</option>
                {sourceSimInfo.options.map((opt) => (
                  <option key={opt.ip} value={opt.ip}>
                    {opt.label}
                  </option>
                ))}
                <option value={CUSTOM_SOURCE_IP_VALUE}>手动输入单个 IP…</option>
              </select>

              {sourceDeviceSelection === CUSTOM_SOURCE_IP_VALUE && (
                <input
                  type="text"
                  aria-label="手动输入模拟源 IP"
                  className="pp-input !py-1 !text-xs mono w-48 sm:w-56"
                  placeholder={
                    sourceSimInfo.subnetHints.length > 0
                      ? `输入单 IP（如 ${sourceSimInfo.subnetHints[0].split("/")[0]}）`
                      : "输入单个 IPv4 / IPv6"
                  }
                  value={customSourceIp}
                  onChange={(e) => {
                    invalidateDomainTest();
                    setCustomSourceIp(e.target.value);
                    setSourceIpError("");
                  }}
                />
              )}

              {sourceIpError && (
                <span role="alert" className="text-[11px]" style={{ color: "var(--critical-ink)" }}>
                  {sourceIpError}
                </span>
              )}
            </div>
          )}
        </form>

        {/* Diagnosis Result Card (Flat Tinted Surface) */}
        {testResult && diagMeta && (
          <div
            className="rounded-xl overflow-hidden text-xs"
            style={{
              background: "var(--surface-2)",
              boxShadow:
                diagMeta.isFinal || diagMeta.isConditional || diagMeta.isUncertain
                  ? "inset 0 0 0 1px var(--warning)"
                  : undefined,
            }}
          >
            {/* Verdict Header */}
            <div className="p-3.5 pb-3 flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 space-y-1.5">
                <div className="flex items-center gap-2 flex-wrap">
                  <span
                    className="mono font-semibold text-[15px] [overflow-wrap:anywhere]"
                    style={{ color: "var(--text-primary)" }}
                  >
                    {testResult.domain}
                  </span>

                  <span
                    className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium"
                    style={{ background: "var(--surface-1)", color: "var(--text-secondary)" }}
                  >
                    草稿静态模拟 · 规则模式
                  </span>

                  {lastTestedSourceIp && (
                    <span
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium mono"
                      style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                    >
                      <Laptop size={11} /> 源设备 {lastTestedSourceIp}
                    </span>
                  )}

                  {diagMeta.isFinal ? (
                    <span
                      className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold"
                      style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                    >
                      兜底命中
                    </span>
                  ) : diagMeta.isUncertain ? (
                    <span
                      className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold"
                      style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                    >
                      无法仅凭域名确定
                    </span>
                  ) : diagMeta.isConditional ? (
                    <span
                      className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold"
                      style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                    >
                      条件候选命中
                    </span>
                  ) : diagMeta.isCatchAll && diagMeta.editablePanel ? (
                    <span
                      className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold"
                      style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                    >
                      通用规则
                    </span>
                  ) : (
                    <span
                      className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold"
                      style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                    >
                      已命中规则
                    </span>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-1.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                  <span>命中：</span>
                  {diagMeta.editablePanel && diagMeta.matched && diagMeta.matchedIdx !== null ? (
                    <button
                      type="button"
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md mono text-[11px] font-medium cursor-pointer transition hover:border-[var(--accent)]"
                      style={{
                        background: "var(--surface-1)",
                        border: "1px solid var(--border)",
                        color: "var(--text-primary)",
                      }}
                      onClick={() => jumpToRuleRow(diagMeta.matchedIdx!)}
                      title="在下方规则表中定位并高亮该规则"
                    >
                      <span>
                        {diagMeta.sourceBadge || `面板 #${diagMeta.matchedIdx + 1}`} {diagMeta.matched.ident}
                      </span>
                      <span style={{ color: "var(--accent)" }}>↓ 定位</span>
                    </button>
                  ) : isClientRouteMatch(diagMeta.matched) && diagMeta.matched ? (
                    <span
                      className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-[11px] font-medium"
                      style={{
                        background: "var(--surface-1)",
                        border: "1px solid var(--border)",
                        color: "var(--text-primary)",
                      }}
                    >
                      <span
                        className="px-1.5 py-0 rounded text-[10px] font-semibold"
                        style={{
                          background: "var(--accent-soft)",
                          color: "var(--accent)",
                        }}
                      >
                        命中设备分流规则
                      </span>
                      <span className="mono">{diagMeta.matched.ident}</span>
                    </span>
                  ) : diagMeta.matched ? (
                    <span
                      className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md mono text-[11px] font-medium"
                      style={{
                        background: "var(--surface-1)",
                        border: "1px solid var(--border)",
                        color: "var(--text-primary)",
                      }}
                    >
                      {diagMeta.sourceBadge && (
                        <span
                          className="px-1.5 py-0 rounded text-[10px] font-semibold"
                          style={{
                            background:
                              diagMeta.decisionMeta.source === "native"
                                ? "var(--accent-soft)"
                                : "var(--chip)",
                            color:
                              diagMeta.decisionMeta.source === "native"
                                ? "var(--accent)"
                                : "var(--text-secondary)",
                          }}
                        >
                          {diagMeta.sourceBadge}
                        </span>
                      )}
                      <span>{diagMeta.matched.ident}</span>
                    </span>
                  ) : diagMeta.isFinal ? (
                    <button
                      type="button"
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md mono text-[11px] font-medium cursor-pointer transition"
                      style={{
                        background: "var(--surface-1)",
                        border: "1px solid var(--border)",
                        color: "var(--text-primary)",
                      }}
                      onClick={() => jumpToRuleRow("final")}
                      title="定位到下方兜底规则"
                    >
                      <span>兜底 FINAL</span>
                      <span style={{ color: "var(--accent)" }}>↓ 定位</span>
                    </button>
                  ) : (
                    <span
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium"
                      style={{
                        background: "var(--surface-1)",
                        border: "1px solid var(--border)",
                        color: "var(--warning-ink)",
                      }}
                    >
                      前置条件未决
                    </span>
                  )}

                  <span
                    className="px-1.5 py-0.5 rounded text-[11px] font-medium"
                    style={{
                      background:
                        diagMeta.isUncertain
                          ? "var(--warning-soft)"
                          : testResult.index_backed
                            ? "var(--good-soft)"
                            : "var(--chip)",
                      color:
                        diagMeta.isUncertain
                          ? "var(--warning-ink)"
                          : testResult.index_backed
                            ? "var(--good-ink)"
                            : "var(--text-secondary)",
                    }}
                  >
                    {formatMatchEvidenceLabel(testResult)}
                  </span>

                  <span className="break-all">{normalizeMatchDetailText(testResult.match_detail)}</span>
                </div>
              </div>

              {/* Single action button: Adjust panel routing OR View YAML (native only) OR source indicator */}
              {diagMeta.canAdjust ? (
                <button
                  type="button"
                  className="pp-btn text-xs shrink-0"
                  style={
                    overrideOpen
                      ? {
                          background: "var(--accent-soft)",
                          borderColor: "var(--accent)",
                          color: "var(--accent)",
                          fontWeight: 600,
                        }
                      : undefined
                  }
                  onClick={() => setOverrideOpen((v) => !v)}
                >
                  {overrideOpen ? (
                    <>
                      收起调整 <ChevronUp size={13} />
                    </>
                  ) : (
                    <>
                      调整分流 <ChevronDown size={13} />
                    </>
                  )}
                </button>
              ) : isClientRouteMatch(diagMeta.matched) && viewMode !== "devices" ? (
                <button
                  type="button"
                  className="pp-btn text-xs shrink-0"
                  onClick={() => setViewMode("devices")}
                >
                  <Laptop size={13} /> 前往设备分流
                </button>
              ) : diagMeta.guardedGuidance.showYamlAction ? (
                <button
                  type="button"
                  className="pp-btn text-xs shrink-0"
                  onClick={openYamlEditor}
                >
                  <Code2 size={13} /> 查看 YAML
                </button>
              ) : diagMeta.guardedGuidance.sourceLabel ? (
                <span
                  className="inline-flex items-center px-2.5 py-1 rounded-lg text-[11px] font-medium shrink-0"
                  style={{
                    background: "var(--surface-1)",
                    border: "1px solid var(--border)",
                    color: "var(--text-secondary)",
                  }}
                >
                  {diagMeta.guardedGuidance.sourceLabel}
                </span>
              ) : null}
            </div>

            {/* Preceding Conditional / Uncertain Notice */}
            {(diagMeta.isConditional || diagMeta.isUncertain) && diagMeta.precedingSummary && (
              <div
                className="mx-3.5 mb-2.5 px-3 py-2 rounded-lg flex flex-wrap items-center justify-between gap-2 text-[11px]"
                style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
              >
                <div className="flex items-start gap-1.5 min-w-0">
                  <AlertTriangle size={13} className="shrink-0 mt-0.5" />
                  <span className="min-w-0 break-words">{diagMeta.precedingSummary}</span>
                </div>
                {diagMeta.canAdjust && diagMeta.guardedGuidance.showPrecedingYamlAction ? (
                  <button
                    type="button"
                    className="pp-btn !py-0.5 !px-2 text-[11px] shrink-0"
                    onClick={openYamlEditor}
                  >
                    <Code2 size={11} /> 查看 YAML
                  </button>
                ) : diagMeta.canAdjust &&
                  (testResult.preceding_conditions?.first_source === "overlay" ||
                    testResult.preceding_conditions?.first_source === "builtin") ? (
                  <span className="text-[11px] font-medium shrink-0">
                    {testResult.preceding_conditions.first_source === "overlay"
                      ? "来自网关 Overlay / 高级附加规则"
                      : isClientRoutePrecedingCondition(testResult)
                        ? "来自设备分流规则"
                        : "来自 sing-box 内置守卫规则"}
                  </span>
                ) : null}
              </div>
            )}

            {/* Non-panel rule mis-edit guard notice */}
            {diagMeta.isNonPanel && diagMeta.guardedGuidance.bannerText && (
              <div
                className="mx-3.5 mb-2.5 px-3 py-2 rounded-lg flex flex-wrap items-center justify-between gap-2 text-[11px]"
                style={{ background: "var(--surface-1)", color: "var(--text-secondary)" }}
              >
                <span>{diagMeta.guardedGuidance.bannerText}</span>
              </div>
            )}

            {/* Visual Route Flow Strip + Compact 3-Client Consistency */}
            <div
              className="mx-3.5 mb-3 px-3 py-2.5 rounded-lg flex flex-wrap items-center justify-between gap-2.5"
              style={{ background: "var(--surface-1)" }}
            >
              {diagMeta.isUncertain ? (
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] font-medium" style={{ color: "var(--text-muted)" }}>
                      预计出口
                    </span>
                    <span
                      className="inline-flex items-center px-2 py-0.5 rounded-md text-xs font-semibold"
                      style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                    >
                      无法仅凭域名确定
                    </span>
                  </div>
                  {diagMeta.decisionMeta.possibleFinal && (
                    <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      若前置条件均未命中，预计兜底走{" "}
                      <strong className="mono" style={{ color: "var(--text-primary)" }}>
                        {diagMeta.decisionMeta.possibleFinalChain.length > 0
                          ? diagMeta.decisionMeta.possibleFinalChain.join(" → ")
                          : diagMeta.decisionMeta.possibleFinal}
                      </strong>
                    </div>
                  )}
                </div>
              ) : (
                <div className="flex flex-wrap items-center gap-1.5">
                  {diagMeta.displayChain.map((step, i) => {
                    const isLast = i === diagMeta.displayChain.length - 1;
                    const isReject = isLast && step === "REJECT";
                    const label = getChainStepLabel(
                      step,
                      i,
                      diagMeta.displayChain.length,
                      diagMeta.isFinal,
                      sceneNames,
                      regionNames,
                      diagMeta.isConditional
                    );
                    const backupNote = isLast ? diagMeta.clients?.singbox?.note || "" : "";

                    const nodeBg = isLast
                      ? isReject
                        ? "var(--critical-soft)"
                        : diagMeta.isFinal || diagMeta.isConditional
                          ? "var(--warning-soft)"
                          : "var(--accent-soft)"
                      : "var(--surface-2)";
                    const nodeBorder = isLast
                      ? isReject
                        ? "var(--critical)"
                        : diagMeta.isFinal || diagMeta.isConditional
                          ? "var(--warning)"
                          : "var(--accent)"
                      : "var(--border)";
                    const valColor = isLast
                      ? isReject
                        ? "var(--critical-ink)"
                        : diagMeta.isFinal || diagMeta.isConditional
                          ? "var(--warning-ink)"
                          : "var(--accent)"
                      : "var(--text-primary)";

                    return (
                      <React.Fragment key={`${step}-${i}`}>
                        {i > 0 && <ArrowRight size={13} style={{ color: "var(--text-muted)" }} />}
                        <div
                          className="inline-flex flex-col px-2.5 py-1 rounded-lg"
                          style={{ background: nodeBg, border: `1px solid ${nodeBorder}` }}
                        >
                          <span className="text-[10px] leading-tight" style={{ color: "var(--text-muted)" }}>
                            {label}
                          </span>
                          <span className="text-xs font-semibold leading-snug" style={{ color: valColor }}>
                            {step}
                            {backupNote && (
                              <span className="font-normal text-[10px] opacity-80 ml-1.5">({backupNote})</span>
                            )}
                          </span>
                        </div>
                      </React.Fragment>
                    );
                  })}
                </div>
              )}

              {isClientRouteMatch(diagMeta.matched) ? (
                <span
                  className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-medium"
                  style={{
                    background: "var(--surface-2)",
                    border: "1px solid var(--border)",
                    color: "var(--text-secondary)",
                  }}
                >
                  <Laptop size={11} style={{ color: "var(--accent)" }} />
                  仅 sing-box 应用设备规则，Clash、Surge 按全局规则
                </span>
              ) : diagMeta.allClientsConsistent && diagMeta.clients ? (
                <div className="flex items-center gap-1.5 flex-wrap">
                  <span className="text-[11px] font-semibold inline-flex items-center gap-1" style={{ color: "var(--good-ink)" }}>
                    三端一致 <Check size={12} strokeWidth={2.8} />
                  </span>
                  {(["singbox", "clash", "surge"] as const).map((cli) => {
                    const res = diagMeta.clients![cli];
                    return (
                      <span
                        key={cli}
                        className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-[11px]"
                        style={{
                          background: "var(--surface-2)",
                          border: "1px solid var(--border)",
                          color: "var(--text-secondary)",
                        }}
                        title={`${CLIENT_LABELS[cli]}：${res.exit}${res.note ? `（${res.note}）` : ""}`}
                      >
                        <span
                          className="w-1.5 h-1.5 rounded-full inline-block"
                          style={{ background: "var(--good)" }}
                        />
                        {CLIENT_LABELS[cli]}
                      </span>
                    );
                  })}
                </div>
              ) : (
                <span
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold"
                  style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                >
                  <AlertTriangle size={11} />{" "}
                  {diagMeta.isUncertain || diagMeta.isConditional ? "存在条件或三端差异" : "三端存在差异"}
                </span>
              )}
            </div>

            {/* Auto-expanded 3-Column Comparison when clients differ or any client is not ok */}
            {!diagMeta.allClientsConsistent && diagMeta.clients && (
              <div className="mx-3.5 mb-3 grid grid-cols-1 sm:grid-cols-3 gap-2">
                {(["singbox", "clash", "surge"] as const).map((cli) => {
                  const res = diagMeta.clients![cli];
                  const exitText =
                    res.exit || res.target || (cli === "singbox" && diagMeta.isUncertain ? "无法确定" : "—");
                  const noteText = res.note || (cli === "singbox" ? diagMeta.clients!.singbox.warn : "");
                  return (
                    <div
                      key={cli}
                      className="rounded-lg px-2.5 py-2 flex items-center justify-between gap-2"
                      style={{
                        background: "var(--surface-1)",
                        border: `1px solid ${
                          res.status === "error"
                            ? "var(--critical)"
                            : res.status === "warn"
                              ? "var(--warning)"
                              : "var(--border)"
                        }`,
                      }}
                    >
                      <div className="min-w-0">
                        <div className="font-semibold text-[11px]" style={{ color: "var(--text-muted)" }}>
                          {CLIENT_LABELS[cli]}
                        </div>
                        <div className="font-medium truncate">{exitText}</div>
                        {noteText && (
                          <div className="text-[11px] truncate" style={{ color: "var(--text-muted)" }} title={noteText}>
                            {noteText}
                          </div>
                        )}
                      </div>
                      <StatusBadge state={res.status} />
                    </div>
                  );
                })}
              </div>
            )}

            {/* Public Rulesets Containing This Domain */}
            {((testResult.index_ready ?? testResult.index_backed) ||
              specificMatches.length > 0 ||
              broadMatches.length > 0) && (
              <div
                className="px-3.5 py-2.5 space-y-2"
                style={{ borderTop: "1px solid var(--border)", background: "rgba(127, 127, 127, 0.03)" }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    包含该域名的公开规则集
                  </span>
                  {broadMatches.length > 0 && (
                    <button
                      type="button"
                      className="inline-flex items-center gap-0.5 text-[11px] cursor-pointer"
                      style={{ color: "var(--text-muted)" }}
                      onClick={() => setShowBroadMatches((v) => !v)}
                    >
                      {showBroadMatches ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                      {showBroadMatches ? "收起通用大类" : `+ ${broadMatches.length} 个通用大类`}
                    </button>
                  )}
                </div>

                {specificMatches.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {specificMatches.slice(0, 12).map((item) => (
                      <div
                        key={item.category}
                        className="inline-flex items-center rounded-lg overflow-hidden text-xs"
                        style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                      >
                        <button
                          type="button"
                          className="px-2 py-1 inline-flex items-center gap-1.5 cursor-pointer hover:opacity-80"
                          onClick={() => selectPublicRulesetForOverride(item)}
                          title={
                            !diagMeta.canAdjust
                              ? `点击预览 geosite:${item.category} 包含的域名`
                              : item.in_policy
                                ? `已在面板策略 #${(item.route_index ?? 0) + 1}，点击定位`
                                : `点击在「调整分流」中选用 geosite:${item.category}`
                          }
                        >
                          <span className="mono font-semibold">{item.category}</span>
                          <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                            {item.domain_count}条
                          </span>
                          {item.surge_list && (
                            <span className="text-[11px]" style={{ color: "var(--good-ink)" }}>
                              Surge: {item.surge_list} ✓
                            </span>
                          )}
                          {item.in_policy && (
                            <span
                              className="px-1 rounded text-[10px] font-medium"
                              style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                            >
                              已存在 #{(item.route_index ?? 0) + 1}
                            </span>
                          )}
                        </button>
                        <button
                          type="button"
                          className="px-1.5 py-1 cursor-pointer hover:opacity-80"
                          style={{ borderLeft: "1px solid var(--border)", color: "var(--text-muted)" }}
                          onClick={() => void openGeositePreview(item.category)}
                          title={`预览 ${item.category} 包含的域名`}
                        >
                          <Eye size={12} />
                        </button>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    公开规则库未收录该专属服务{diagMeta.canAdjust ? "，可直接按域名调整分流。" : "。"}
                  </div>
                )}

                {showBroadMatches && broadMatches.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-0.5">
                    {broadMatches.map((item) => (
                      <div
                        key={item.category}
                        className="inline-flex items-center rounded-md overflow-hidden text-[11px]"
                        style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                      >
                        <button
                          type="button"
                          className="px-2 py-0.5 inline-flex items-center gap-1 cursor-pointer hover:opacity-80"
                          onClick={() => selectPublicRulesetForOverride(item)}
                          title={
                            !diagMeta.canAdjust
                              ? `点击预览 geosite:${item.category} 包含的域名`
                              : item.in_policy
                                ? `已在面板策略 #${(item.route_index ?? 0) + 1}，点击定位`
                                : `点击在「调整分流」中选用 geosite:${item.category}`
                          }
                        >
                          <span className="mono">{item.category}</span>
                          <span style={{ color: "var(--text-muted)" }}>({item.domain_count})</span>
                          {item.in_policy && (
                            <span style={{ color: "var(--accent)" }}>已存在 #{(item.route_index ?? 0) + 1}</span>
                          )}
                        </button>
                        <button
                          type="button"
                          className="px-1.5 py-0.5 cursor-pointer hover:opacity-80"
                          style={{ borderLeft: "1px solid var(--border)", color: "var(--text-muted)" }}
                          onClick={() => void openGeositePreview(item.category)}
                          title={`预览 ${item.category} 包含的域名`}
                        >
                          <Eye size={11} />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {testResult && viewMode !== "devices" && (
          <DomainDiagnosticsCard
            key={`${testResult.domain}:${lastTestedSourceIp}`}
            result={testResult}
            sourceIp={lastTestedSourceIp || undefined}
          />
        )}

        {/* Progressive Smart "调整分流" Panel (Flat Divider SubSection) */}
        {testResult && diagMeta && diagMeta.canAdjust && overrideOpen && (
          <div
            className="pt-3.5 space-y-3.5 text-xs"
            style={{
              borderTop: "1px solid var(--grid)",
            }}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="font-semibold text-[13px] flex items-center gap-1.5 flex-wrap">
                <span>为</span>
                <span className="mono" style={{ color: "var(--accent)" }}>
                  {testResult.domain}
                </span>
                <span>调整分流</span>
              </div>
              <button
                type="button"
                className="text-xs cursor-pointer inline-flex items-center gap-1 px-2 py-0.5 rounded-md"
                style={{ color: "var(--text-secondary)" }}
                onClick={() => setOverrideOpen(false)}
              >
                收起 <X size={13} />
              </button>
            </div>

            {/* Step 1: Smart Scope Selection */}
            {diagMeta.situation === "specific_ruleset" && diagMeta.matched && diagMeta.matchedIdx !== null && (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="font-semibold" style={{ color: "var(--text-secondary)" }}>
                    1. 作用范围
                  </span>
                  <span style={{ color: "var(--text-muted)" }}>
                    已命中 #{diagMeta.matchedIdx + 1} ({diagMeta.matched.ident})
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setOverrideScope("edit_matched_rule");
                      setOverrideWhy(diagMeta.matched?.why || "");
                    }}
                    className="text-left p-2.5 rounded-lg cursor-pointer transition"
                    style={{
                      background: overrideScope === "edit_matched_rule" ? "var(--accent-soft)" : "var(--surface-2)",
                      border: `1px solid ${overrideScope === "edit_matched_rule" ? "var(--accent)" : "var(--border)"}`,
                    }}
                  >
                    <div className="flex items-center justify-between gap-2 font-semibold">
                      <span className="truncate">
                        修改整条规则 <span className="mono">#{diagMeta.matchedIdx + 1} ({diagMeta.matched.ident})</span> 的出口
                      </span>
                      <span
                        className="px-1.5 py-0.5 rounded-full text-[10px] shrink-0"
                        style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                      >
                        推荐
                      </span>
                    </div>
                    <div className="text-[11px] mt-1" style={{ color: "var(--text-secondary)" }}>
                      直接修改现有规则出口（当前：{diagMeta.matched.to}），不产生重复规则
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      setOverrideScope("override_domain");
                      setOverrideWhy("");
                    }}
                    className="text-left p-2.5 rounded-lg cursor-pointer transition"
                    style={{
                      background: overrideScope === "override_domain" ? "var(--accent-soft)" : "var(--surface-2)",
                      border: `1px solid ${overrideScope === "override_domain" ? "var(--accent)" : "var(--border)"}`,
                    }}
                  >
                    <div className="font-semibold truncate">
                      仅单独覆盖当前域名（<span className="mono">{testResult.domain}</span>）
                    </div>
                    <div className="text-[11px] mt-1" style={{ color: "var(--text-secondary)" }}>
                      保持 #{diagMeta.matchedIdx + 1} 不变，摘出该域名并排在 #{diagMeta.matchedIdx + 1} 之前优先生效
                    </div>
                  </button>
                </div>

                {/* Extra indicator if user clicked an uncollected public ruleset chip in Case A */}
                {overrideScope === "add_geosite" && overrideAppCat && (
                  <div
                    className="p-2.5 rounded-lg flex flex-wrap items-center justify-between gap-2"
                    style={{ background: "var(--accent-soft)", border: "1px solid var(--accent)" }}
                  >
                    <div>
                      <span className="font-semibold">
                        已选用公开应用合集：<span className="mono">geosite:{overrideAppCat}</span>
                      </span>
                      {selectedAppMeta && (
                        <span className="ml-2 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                          {selectedAppMeta.domain_count} 条域名
                          {selectedAppMeta.surge_list ? ` · Surge: ${selectedAppMeta.surge_list}` : ""}
                        </span>
                      )}
                    </div>
                    <button
                      type="button"
                      className="pg-inline-action text-[11px] cursor-pointer"
                      style={{ color: "var(--accent)" }}
                      onClick={() => setOverrideScope("edit_matched_rule")}
                    >
                      恢复默认选项
                    </button>
                  </div>
                )}
              </div>
            )}

            {diagMeta.situation === "catch_all_or_final" && uncollectedSpecific.length > 0 && (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="font-semibold" style={{ color: "var(--text-secondary)" }}>
                    1. 作用范围
                  </span>
                  <span style={{ color: "var(--text-muted)" }}>检测到该域名所属公开应用合集</span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setOverrideScope("add_geosite");
                      if (!overrideAppCat && uncollectedSpecific[0]) {
                        const first = uncollectedSpecific[0];
                        setOverrideAppCat(first.category);
                        setOverrideSurgeList(first.needs_explicit_surge && first.surge_list ? first.surge_list : "");
                      }
                    }}
                    className="text-left p-2.5 rounded-lg cursor-pointer transition"
                    style={{
                      background: overrideScope === "add_geosite" ? "var(--accent-soft)" : "var(--surface-2)",
                      border: `1px solid ${overrideScope === "add_geosite" ? "var(--accent)" : "var(--border)"}`,
                    }}
                  >
                    <div className="flex items-center justify-between gap-2 font-semibold">
                      <span className="truncate">
                        按应用合集添加 · <span className="mono">geosite:{overrideAppCat || uncollectedSpecific[0].category}</span>
                      </span>
                      <span
                        className="px-1.5 py-0.5 rounded-full text-[10px] shrink-0"
                        style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                      >
                        推荐
                      </span>
                    </div>
                    <div className="text-[11px] mt-1" style={{ color: "var(--text-secondary)" }}>
                      {(() => {
                        const m = selectedAppMeta || uncollectedSpecific[0];
                        return `覆盖该应用全部 ${m.domain_count} 条域名${
                          m.surge_list ? ` · 自动配对 Surge: ${m.surge_list}` : ""
                        }`;
                      })()}
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setOverrideScope("override_domain")}
                    className="text-left p-2.5 rounded-lg cursor-pointer transition"
                    style={{
                      background: overrideScope === "override_domain" ? "var(--accent-soft)" : "var(--surface-2)",
                      border: `1px solid ${overrideScope === "override_domain" ? "var(--accent)" : "var(--border)"}`,
                    }}
                  >
                    <div className="font-semibold truncate">
                      仅添加当前域名（<span className="mono">{testResult.domain}</span>）
                    </div>
                    <div className="text-[11px] mt-1" style={{ color: "var(--text-secondary)" }}>
                      只影响该域名及其子域名，不引入整套合集
                    </div>
                  </button>
                </div>

                {/* Switch between multiple uncollected specific rulesets when add_geosite is active */}
                {overrideScope === "add_geosite" && uncollectedSpecific.length > 1 && (
                  <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                    <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                      可选合集：
                    </span>
                    {uncollectedSpecific.slice(0, 6).map((item) => {
                      const active = overrideAppCat === item.category;
                      return (
                        <button
                          key={item.category}
                          type="button"
                          onClick={() => {
                            setOverrideAppCat(item.category);
                            setOverrideSurgeList(
                              item.needs_explicit_surge && item.surge_list ? item.surge_list : ""
                            );
                            setOverrideProbeResult(null);
                            setOverrideSurgeVerifyRes(null);
                          }}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] cursor-pointer"
                          style={{
                            background: active ? "var(--accent-soft)" : "var(--surface-2)",
                            border: `1px solid ${active ? "var(--accent)" : "var(--border)"}`,
                            color: active ? "var(--accent)" : "var(--text-secondary)",
                            fontWeight: active ? 600 : 400,
                          }}
                        >
                          <span className="mono">{item.category}</span>
                          <span className="opacity-75">({item.domain_count})</span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {diagMeta.situation === "inline_group" && diagMeta.matched && diagMeta.matchedIdx !== null && (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="font-semibold" style={{ color: "var(--text-secondary)" }}>
                    1. 作用范围
                  </span>
                  <span style={{ color: "var(--text-muted)" }}>
                    当前位于自定义组 #{diagMeta.matchedIdx + 1} ({diagMeta.matched.ident})
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setOverrideScope("migrate_inline");
                      setOverrideWhy("");
                    }}
                    className="text-left p-2.5 rounded-lg cursor-pointer transition"
                    style={{
                      background: overrideScope === "migrate_inline" ? "var(--accent-soft)" : "var(--surface-2)",
                      border: `1px solid ${overrideScope === "migrate_inline" ? "var(--accent)" : "var(--border)"}`,
                    }}
                  >
                    <div className="flex items-center justify-between gap-2 font-semibold">
                      <span className="truncate">迁移当前域名到新出口</span>
                      <span
                        className="px-1.5 py-0.5 rounded-full text-[10px] shrink-0"
                        style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                      >
                        推荐
                      </span>
                    </div>
                    <div className="text-[11px] mt-1" style={{ color: "var(--text-secondary)" }}>
                      从 #{diagMeta.matchedIdx + 1} ({diagMeta.matched.ident}) 移除
                      {diagMeta.matchedInlineEntry ? ` ${diagMeta.matchedInlineEntry.value}` : ""}
                      {diagMeta.origInlineRemaining === 0
                        ? diagMeta.origHasOtherMatchers
                          ? "（原规则上的其他匹配条件将保留）"
                          : "（移除后原组为空将自动删除）"
                        : ""}
                      ，避免冲突
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => {
                      setOverrideScope("edit_matched_rule");
                      setOverrideWhy(diagMeta.matched?.why || "");
                    }}
                    className="text-left p-2.5 rounded-lg cursor-pointer transition"
                    style={{
                      background: overrideScope === "edit_matched_rule" ? "var(--accent-soft)" : "var(--surface-2)",
                      border: `1px solid ${overrideScope === "edit_matched_rule" ? "var(--accent)" : "var(--border)"}`,
                    }}
                  >
                    <div className="font-semibold truncate">
                      修改整组 <span className="mono">#{diagMeta.matchedIdx + 1} ({diagMeta.matched.ident})</span> 的出口
                    </div>
                    <div className="text-[11px] mt-1" style={{ color: "var(--text-secondary)" }}>
                      该组内全部 {countInlineDomainEntries(diagMeta.matchedRoute)} 条域名规则一起切换至新出口
                    </div>
                  </button>
                </div>
              </div>
            )}

            {/* Editable Target Domain + Parent-Domain Quick Promotion + Match Granularity */}
            {(overrideScope === "override_domain" || overrideScope === "migrate_inline") && (
              <div
                className="p-3 rounded-lg space-y-2 text-xs"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
              >
                <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
                  <div className="sm:col-span-7 space-y-1">
                    <label className="block text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                      目标域名（可直接编辑或点击下方提级）
                    </label>
                    <input
                      className="pp-input w-full mono text-xs"
                      placeholder="例如 b.com"
                      value={overrideDomain}
                      onChange={(e) => setOverrideDomain(e.target.value)}
                    />
                  </div>
                  <div className="sm:col-span-5 space-y-1">
                    <label className="block text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                      匹配粒度
                    </label>
                    <select
                      className="pp-input w-full text-xs"
                      value={overrideMatchType}
                      onChange={(e) => setOverrideMatchType(e.target.value as MatchType)}
                    >
                      <option value="domain_suffix">含所有子域名（推荐）</option>
                      <option value="domain">仅精确当前域名</option>
                      <option value="domain_keyword">域名关键词包含</option>
                    </select>
                  </div>
                </div>

                {overrideCandidates.length >= 2 && (
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                    <span style={{ color: "var(--text-muted)" }}>快捷提级（应用到上级域名）：</span>
                    {overrideCandidates.map((c) => {
                      const active = normalizeDomainCandidateInput(overrideDomain) === c.domain;
                      const chipLabel = c.isOriginal
                        ? `当前 ${c.domain}`
                        : `*.${c.domain}${c.isRoot ? "（根域名）" : ""}`;
                      return (
                        <button
                          key={c.domain}
                          type="button"
                          onClick={() => {
                            setOverrideDomain(c.domain);
                            if (!c.isOriginal && overrideMatchType === "domain") {
                              setOverrideMatchType("domain_suffix");
                            }
                          }}
                          className="inline-flex items-center px-2 py-0.5 rounded-full mono cursor-pointer transition"
                          style={{
                            background: active ? "var(--accent)" : "var(--surface-1)",
                            color: active ? "#ffffff" : "var(--text-secondary)",
                            border: `1px solid ${active ? "var(--accent)" : "var(--border)"}`,
                            fontWeight: active ? 600 : 400,
                          }}
                          title={c.isOriginal ? `仅使用当前域名 ${c.domain}` : `提级到上级域名 ${c.domain}（*.${c.domain}）`}
                        >
                          {chipLabel}
                        </button>
                      );
                    })}
                  </div>
                )}

                {effectiveOverrideDomain && (
                  <div
                    className="text-[11px] px-2.5 py-1.5 rounded-lg mono"
                    style={{
                      background: "var(--accent-soft)",
                      color: "var(--accent)",
                    }}
                  >
                    {formatMatchScopePreview(effectiveOverrideDomain, overrideMatchType)}
                  </div>
                )}

                {(overrideHintLoading || overrideDomainHint) && (
                  <div
                    className="flex flex-wrap items-center gap-2 text-[11px] pt-0.5"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    {overrideHintLoading ? (
                      <span style={{ color: "var(--text-muted)" }}>正在检测上级域名命中情况...</span>
                    ) : (
                      overrideDomainHint && (
                        <>
                          <span>
                            上级域名 <strong className="mono">{overrideDomainHint.domain}</strong> 当前命中：
                            {(() => {
                              const hintDecision = resolveDomainDecision(overrideDomainHint);
                              const hintRule = overrideDomainHint.matched_rule;
                              if (hintRule) {
                                const badge = formatRuleSourceBadge(hintRule);
                                return (
                                  <strong className="mono">
                                    {badge ? `${badge} ` : ""}
                                    {hintRule.ident} → {hintRule.to}
                                    {hintDecision === "conditional" ? "（条件候选）" : ""}
                                  </strong>
                                );
                              }
                              if (hintDecision === "uncertain") {
                                return (
                                  <strong>
                                    无法仅凭域名确定
                                    {overrideDomainHint.possible_final
                                      ? `（若前置条件均未命中，预计兜底 ${overrideDomainHint.possible_final}）`
                                      : ""}
                                  </strong>
                                );
                              }
                              return (
                                <strong>
                                  兜底 {overrideDomainHint.default_exit || overrideDomainHint.target}
                                </strong>
                              );
                            })()}
                          </span>
                          {canAdjustPanelRouting(overrideDomainHint) &&
                            (overrideDomainHint.matching_rulesets?.specific || [])
                              .filter((m) => !m.in_policy)
                              .slice(0, 2)
                              .map((m) => (
                                <button
                                  key={m.category}
                                  type="button"
                                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md cursor-pointer"
                                  style={{
                                    background: "var(--surface-1)",
                                    border: "1px solid var(--accent)",
                                    color: "var(--accent)",
                                  }}
                                  onClick={() => selectPublicRulesetForOverride(m)}
                                >
                                  改用公开合集 geosite:{m.category} ({m.domain_count})
                                </button>
                              ))}
                        </>
                      )
                    )}
                  </div>
                )}

                {!overrideDomainGuard.allowed && overrideDomainGuard.message && (
                  <div
                    className="px-2.5 py-2 rounded-lg flex flex-wrap items-center justify-between gap-2 text-[11px]"
                    style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                  >
                    <span className="inline-flex items-start gap-1.5 min-w-0">
                      <AlertTriangle size={12} className="shrink-0 mt-0.5" />
                      <span className="min-w-0 break-words">{overrideDomainGuard.message}</span>
                    </span>
                    {overrideDomainGuard.suggestRetestDomain && (
                      <button
                        type="button"
                        className="pp-btn !py-0.5 !px-2 text-[11px] shrink-0"
                        onClick={() => {
                          const target = overrideDomainGuard.suggestRetestDomain!;
                          setDomainInput(target);
                          void runDomainTest(target, false);
                        }}
                      >
                        测试 {overrideDomainGuard.suggestRetestDomain}
                      </button>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* Step 2: Target Exit */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2 text-[11px]">
                <span className="font-semibold" style={{ color: "var(--text-secondary)" }}>
                  {diagMeta.situation === "catch_all_or_final" && uncollectedSpecific.length === 0
                    ? "目标出口"
                    : "2. 目标出口"}
                </span>
                <button
                  type="button"
                  className="inline-flex items-center gap-1 cursor-pointer"
                  style={{ color: "var(--text-muted)" }}
                  onClick={() => setOverrideAdvOpen((v) => !v)}
                >
                  <SlidersHorizontal size={11} />
                  {overrideAdvOpen ? "收起高级选项 ▴" : "高级选项 ▾"}
                </button>
              </div>
              {renderExitPills(
                overrideTarget,
                setOverrideTarget,
                diagMeta.matched && !diagMeta.isCatchAll ? diagMeta.matched.to : undefined
              )}
            </div>

            {/* Collapsible Advanced Options */}
            {overrideAdvOpen && (
              <SubSection variant="tinted" className="space-y-2.5 text-xs">
                {(overrideScope === "override_domain" || overrideScope === "migrate_inline") && (
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                    <div>
                      <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                        写入方式
                      </label>
                      <select
                        className="pp-input w-full text-xs"
                        value={overrideWriteMode}
                        onChange={(e) => setOverrideWriteMode(e.target.value as WriteMode)}
                      >
                        <option value="auto">自动（优先合并已有组）</option>
                        <option value="new_inline">强制新建独立规则</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                        自定义 tag（可选）
                      </label>
                      <input
                        className="pp-input w-full mono text-xs"
                        placeholder="新建规则时生效"
                        value={overrideNewTag}
                        onChange={(e) => setOverrideNewTag(e.target.value)}
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                        备注（可选）
                      </label>
                      <input
                        className="pp-input w-full text-xs"
                        placeholder="记录调整原因"
                        value={overrideWhy}
                        onChange={(e) => setOverrideWhy(e.target.value)}
                      />
                    </div>
                  </div>
                )}

                {overrideScope === "add_geosite" && (
                  <div className="space-y-2.5">
                    <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-end">
                      <div className="sm:col-span-5">
                        <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                          Surge list（自动配对，可手填）
                        </label>
                        <div className="flex gap-1">
                          <input
                            className="pp-input flex-1 mono text-xs"
                            placeholder={selectedAppMeta?.surge_list || "留空使用默认映射"}
                            value={overrideSurgeList}
                            onChange={(e) => {
                              setOverrideSurgeList(e.target.value);
                              setOverrideSurgeVerifyRes(null);
                            }}
                          />
                          <button
                            type="button"
                            className="pp-btn !px-2 text-xs"
                            disabled={overrideVerifyingSurge || !(overrideSurgeList.trim() || selectedAppMeta?.surge_list)}
                            onClick={() =>
                              void handleVerifySurgeList(
                                overrideSurgeList.trim() || selectedAppMeta?.surge_list || "",
                                testResult.domain,
                                setOverrideSurgeVerifyRes,
                                setOverrideVerifyingSurge
                              )
                            }
                            title="校验 Surge .list 有效性"
                          >
                            <CheckCircle2 size={14} />
                          </button>
                          <button
                            type="button"
                            className="pp-btn !px-2 text-xs"
                            disabled={overrideProbing || !overrideAppCat.trim()}
                            onClick={() =>
                              void handleProbeGeosite(
                                overrideAppCat,
                                overrideSurgeList,
                                setOverrideProbeResult,
                                setOverrideSurgeList,
                                setOverrideProbing
                              )
                            }
                            title="三端远端探测"
                          >
                            <Radar size={14} className={overrideProbing ? "animate-pulse" : ""} />
                          </button>
                        </div>
                      </div>
                      <div className="sm:col-span-7">
                        <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                          备注（可选）
                        </label>
                        <input
                          className="pp-input w-full text-xs"
                          placeholder="记录添加原因"
                          value={overrideWhy}
                          onChange={(e) => setOverrideWhy(e.target.value)}
                        />
                      </div>
                    </div>

                    {overrideSurgeVerifyRes && (
                      <div
                        className="p-2 rounded-lg flex flex-wrap items-center gap-3 text-xs"
                        style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                      >
                        <StatusBadge
                          state={overrideSurgeVerifyRes.exists ? "ok" : "error"}
                          label={`Surge ${overrideSurgeVerifyRes.surge_list}.list ${
                            overrideSurgeVerifyRes.exists
                              ? `有效（${overrideSurgeVerifyRes.rule_count} 条规则）`
                              : `不存在 (HTTP ${overrideSurgeVerifyRes.status})`
                          }`}
                        />
                        {overrideSurgeVerifyRes.domain && (
                          <span
                            style={{
                              color: overrideSurgeVerifyRes.domain_matched ? "var(--good-ink)" : "var(--warning-ink)",
                            }}
                          >
                            {overrideSurgeVerifyRes.domain_matched
                              ? `✓ 包含 ${overrideSurgeVerifyRes.domain}（${overrideSurgeVerifyRes.matched_line}）`
                              : `未直接匹配 ${overrideSurgeVerifyRes.domain}`}
                          </span>
                        )}
                      </div>
                    )}

                    {overrideProbeResult && (
                      <div
                        className="p-2 rounded-lg flex flex-wrap items-center gap-4 text-xs"
                        style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                      >
                        <span className="font-medium">三端远端探测 ({overrideProbeResult.category}):</span>
                        <StatusBadge state={overrideProbeResult.results.singbox.ok ? "ok" : "error"} label="sing-box .srs" />
                        <StatusBadge state={overrideProbeResult.results.clash.ok ? "ok" : "error"} label="Clash .yaml" />
                        <StatusBadge state={overrideProbeResult.results.surge.ok ? "ok" : "warn"} label="Surge .list" />
                      </div>
                    )}
                  </div>
                )}

                {overrideScope === "edit_matched_rule" && (
                  <div>
                    <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                      备注（可选）
                    </label>
                    <input
                      className="pp-input w-full text-xs"
                      placeholder="记录修改原因"
                      value={overrideWhy}
                      onChange={(e) => setOverrideWhy(e.target.value)}
                    />
                  </div>
                )}
              </SubSection>
            )}

            {/* REJECT Warning */}
            {overrideTarget === "REJECT" && (
              <StatusBanner tone="critical" compact>
                当前目标为拦截（REJECT），命中的域名将无法访问，请确认后再保存。
              </StatusBanner>
            )}

            {/* Natural-Language Preview + Save */}
            <div
              className="px-3 py-2.5 rounded-lg flex flex-wrap items-center justify-between gap-2.5"
              style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
            >
              <div className="text-xs leading-relaxed flex-1 min-w-[200px]" style={{ color: "var(--text-secondary)" }}>
                {renderOverridePreview()}
              </div>
              <button
                type="button"
                className="pp-btn pp-btn-primary text-xs shrink-0"
                disabled={!canSaveOverride}
                onClick={() => void handleSaveOverride()}
              >
                {saving ? "保存中..." : isSameExitBlocked ? "当前已是该出口" : "保存到草稿"}
              </button>
            </div>
          </div>
        )}
      </div>
      )}

      {/* Main Content: LAN Device Routing OR Raw YAML OR Visual Rules Order Table */}
      {viewMode === "devices" ? (
        <ClientRoutesPanel
          data={data}
          onUpdated={onUpdated}
          allTargets={allTargets}
          policyBusy={saving}
          yamlDirty={yamlDirty}
          onOpenYaml={openYamlEditor}
          runPolicyMutation={runPolicyMutation}
        />
      ) : viewMode === "yaml" ? (
        <div ref={yamlEditorRef} className="pp-card p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs" style={{ color: "var(--text-secondary)" }}>
              <span className="mono">policy.yaml</span> 草稿
              {yamlDirty && (
                <span
                  className="ml-2 px-1.5 py-0.5 rounded-full text-[10px] font-semibold"
                  style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                >
                  未保存修改
                </span>
              )}
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <input
                ref={yamlFileInputRef}
                type="file"
                accept={POLICY_YAML_ACCEPT}
                className="sr-only"
                disabled={saving}
                onChange={(e) => void handleImportYamlFile(e)}
              />
              <button
                type="button"
                className="pp-btn"
                onClick={handleExportYaml}
                disabled={saving || !yamlText}
              >
                <Download size={14} />
                导出 policy.yaml
              </button>
              <button
                type="button"
                className="pp-btn"
                onClick={() => yamlFileInputRef.current?.click()}
                disabled={saving}
              >
                <Upload size={14} />
                导入 policy.yaml
              </button>
              <button
                type="button"
                className="pp-btn"
                onClick={() => {
                  bumpYamlDraftToken(yamlEditGenRef);
                  setYamlText(data.raw_yaml);
                }}
                disabled={saving || !yamlDirty}
              >
                撤销修改
              </button>
              <button type="button" className="pp-btn pp-btn-primary" onClick={saveYaml} disabled={saving}>
                {saving ? "保存中..." : "保存 YAML 草稿"}
              </button>
            </div>
          </div>
          <textarea
            className="pp-input w-full mono text-xs leading-relaxed disabled:opacity-60"
            style={{ minHeight: "520px", resize: "vertical" }}
            value={yamlText}
            disabled={saving}
            onChange={(e) => {
              if (!saving) {
                bumpYamlDraftToken(yamlEditGenRef);
                setYamlText(e.target.value);
              }
            }}
            spellCheck={false}
          />
        </div>
      ) : (
        <div ref={rulesTableRef} className="pp-card overflow-hidden">
          <div
            className="p-3 sm:p-3.5 flex flex-wrap items-center gap-2 justify-between"
            style={{ borderBottom: "1px solid var(--border)" }}
          >
            <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[200px]">
              <div className="relative flex-1 min-w-[180px] max-w-sm xl:max-w-md 2xl:max-w-lg">
                <Search size={14} className="absolute left-2.5 top-2.5" style={{ color: "var(--text-muted)" }} />
                <input
                  className="pp-input w-full !pl-8 text-xs"
                  placeholder="筛选规则名、域名、远程链接、出口或备注..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
              {targetFilter && (
                <span
                  className="pp-chip pp-chip-scene !py-1 !px-2.5 text-xs inline-flex items-center gap-1.5"
                  title="当前仅显示目标出口精确等于该策略组的规则"
                >
                  <span>
                    出口：{targetFilter}（{filteredRoutes.length} 条）
                  </span>
                  {onClearTargetFilter && (
                    <button
                      type="button"
                      className="inline-flex items-center justify-center bg-transparent border-0 p-0 cursor-pointer text-inherit opacity-75 hover:opacity-100"
                      aria-label="清除出口筛选"
                      title="清除出口筛选，显示全部规则"
                      onClick={onClearTargetFilter}
                    >
                      <X size={12} />
                    </button>
                  )}
                </span>
              )}
            </div>

            <div className="flex flex-wrap gap-1">
              {(
                [
                  ["all", "全部"],
                  ["inline", "自定义域名"],
                  ["geosite", "Geosite"],
                  ["geoip", "IP / Custom"],
                  ["advanced", "高级匹配"],
                  ["constraint", "固定地区"],
                  ["conflict", `冲突/告警 (${(data.conflicts || []).length})`],
                ] as const
              ).map(([k, label]) => (
                <button
                  key={k}
                  type="button"
                  className="px-2.5 py-1 rounded-md text-xs cursor-pointer"
                  style={{
                    background: filterKind === k ? "var(--accent-soft)" : "var(--surface-2)",
                    color: filterKind === k ? "var(--accent)" : "var(--text-secondary)",
                    fontWeight: filterKind === k ? 600 : 400,
                  }}
                  onClick={() => setFilterKind(k)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--text-secondary)" }}>
                  <th className="py-2.5 px-3 text-xs font-semibold w-14">顺序</th>
                  <th className="py-2.5 px-3 text-xs font-semibold">规则 / 匹配内容</th>
                  <th className="py-2.5 px-3 text-xs font-semibold w-24">类型</th>
                  <th className="py-2.5 px-3 text-xs font-semibold w-40">出口目标</th>
                  <th className="py-2.5 px-3 text-xs font-semibold w-28">Surge 来源</th>
                  <th className="py-2.5 px-3 text-xs font-semibold w-36 text-right">操作</th>
                </tr>
              </thead>
              <tbody
                onDragOver={(e) => {
                  if (!routeDragRef.current) return;
                  e.preventDefault();
                  e.dataTransfer.dropEffect = "move";
                }}
                onDrop={(e) => {
                  if (!routeDragRef.current) return;
                  e.preventDefault();
                  commitRouteDragDrop();
                }}
              >
                {displayedRoutes.map((entry, displayIdx) => {
                  const { key: rowKey, rule, index, meta, kind, conflicts } = entry;
                  const isConstraint = regionNames.has(rule.to);
                  const isHighlighted = highlightedTarget === index;
                  const isPlaceholder = routeDrag?.draggedKey === rowKey;
                  const moveFlashClass = getFlashClass(rowKey);
                  const dragDisabledTitle = isFiltered
                    ? "清空筛选后可拖拽调整优先级"
                    : saving
                    ? "正在保存或草稿待同步，暂不可拖拽排序"
                    : "拖拽调整规则优先级";

                  return (
                    <tr
                      key={rowKey}
                      ref={(el) => {
                        if (el) rowRefs.current.set(index, el);
                        else rowRefs.current.delete(index);
                      }}
                      draggable={canDesktopDrag}
                      onDragStart={(e) => {
                        if (!canDesktopDrag) {
                          e.preventDefault();
                          return;
                        }
                        const targetEl = e.target as HTMLElement | null;
                        if (targetEl && targetEl.closest("button, a, input, select, textarea")) {
                          e.preventDefault();
                          return;
                        }
                        e.dataTransfer.effectAllowed = "move";
                        e.dataTransfer.setData("text/plain", rowKey);
                        const initialOrder = routeEntries.map((item) => item.key);
                        const rafId = window.requestAnimationFrame(() => {
                          const cur = routeDragRef.current;
                          if (!cur || cur.draggedKey !== rowKey) return;
                          cur.rafId = null;
                          setRouteDrag({
                            draggedKey: rowKey,
                            previewOrder: [...cur.previewOrder],
                          });
                        });
                        routeDragRef.current = {
                          draggedKey: rowKey,
                          initialOrder,
                          previewOrder: [...initialOrder],
                          rafId,
                        };
                      }}
                      onDragOver={(e) => {
                        const cur = routeDragRef.current;
                        if (!cur) return;
                        e.preventDefault();
                        e.dataTransfer.dropEffect = "move";
                        if (cur.draggedKey === rowKey) return;
                        const rect = e.currentTarget.getBoundingClientRect();
                        const nextPreview = computeDragPreviewOrder(
                          cur.previewOrder,
                          cur.draggedKey,
                          rowKey,
                          e.clientY,
                          rect.top + rect.height / 2
                        );
                        if (nextPreview !== cur.previewOrder) {
                          if (cur.rafId != null) {
                            window.cancelAnimationFrame(cur.rafId);
                            cur.rafId = null;
                          }
                          cur.previewOrder = nextPreview;
                          setRouteDrag({
                            draggedKey: cur.draggedKey,
                            previewOrder: nextPreview,
                          });
                        }
                      }}
                      onDrop={(e) => {
                        if (!routeDragRef.current) return;
                        e.preventDefault();
                        e.stopPropagation();
                        commitRouteDragDrop();
                      }}
                      onDragEnd={() => {
                        clearRouteDrag();
                      }}
                      className={`group/row transition-colors duration-150 motion-reduce:transition-none ${
                        isPlaceholder ? "pg-drag-placeholder-row" : ""
                      } ${moveFlashClass}`}
                      style={{
                        borderBottom: "1px solid var(--grid)",
                        background: isPlaceholder
                          ? undefined
                          : isHighlighted
                          ? "var(--accent-soft)"
                          : conflicts.some((c) => c.severity === "error")
                          ? "var(--critical-soft)"
                          : conflicts.length > 0
                          ? "var(--warning-soft)"
                          : undefined,
                        boxShadow: !isPlaceholder && isHighlighted ? "inset 3px 0 0 var(--accent)" : undefined,
                      }}
                    >
                      <td
                        className={`py-2.5 px-3 whitespace-nowrap ${
                          canDesktopDrag ? "cursor-grab active:cursor-grabbing" : ""
                        } ${isPlaceholder ? "opacity-55 select-none" : ""}`}
                        style={{
                          color: isPlaceholder ? "var(--accent)" : "var(--text-muted)",
                        }}
                        title={!isTouchOrCompact ? dragDisabledTitle : undefined}
                      >
                        <div className="flex items-center gap-1 text-xs">
                          <span
                            className={`pg-desktop-only inline-flex items-center ${
                              canDesktopDrag
                                ? isPlaceholder
                                  ? "opacity-80 cursor-grabbing"
                                  : "opacity-50 group-hover/row:opacity-100 cursor-grab"
                                : "opacity-25 cursor-not-allowed"
                            }`}
                            aria-disabled={!canDesktopDrag}
                            title={dragDisabledTitle}
                          >
                            <GripVertical size={13} />
                          </span>
                          <span className="mono tabular-nums inline-block min-w-[2ch]">
                            {routeDrag ? displayIdx + 1 : index + 1}
                          </span>
                        </div>
                      </td>
                      <td className={`py-2.5 px-3 ${isPlaceholder ? "opacity-25 select-none" : ""}`}>
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-medium mono text-xs">{getRuleLabel(rule)}</span>
                          {conditionLabels(rule).map((label) => (
                            <span key={label} className="pp-chip mono !text-[10px]">{label}</span>
                          ))}
                          {(meta?.singbox_only || !!rule.protocol?.length) && (
                            <span className="pp-chip pp-chip-scene !text-[10px]">仅 sing-box</span>
                          )}
                          {rule.why && (
                            <span className="text-xs" style={{ color: "var(--text-muted)" }}>
                              · {rule.why}
                            </span>
                          )}
                        </div>
                        {getRuleDetail(rule) && (
                          <div
                            className="text-[11px] mono mt-0.5 truncate max-w-[16rem] lg:max-w-md xl:max-w-xl 2xl:max-w-xl"
                            title={rule.custom ? formatCustomRuleTooltip(rule.custom) || getRuleDetail(rule) : getRuleDetail(rule)}
                            style={{ color: "var(--text-secondary)" }}
                          >
                            {getRuleDetail(rule)}
                          </div>
                        )}
                        {conflicts.length > 0 && (
                          <div className="mt-1 space-y-0.5">
                            {conflicts.map((c, ci) => (
                              <div
                                key={ci}
                                className="inline-flex items-center gap-1 text-[11px] font-medium mr-2"
                                style={{ color: c.severity === "error" ? "var(--critical-ink)" : "var(--warning-ink)" }}
                              >
                                <AlertTriangle size={11} /> {c.message}
                              </div>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className={`py-2.5 px-3 whitespace-nowrap ${isPlaceholder ? "opacity-25 select-none" : ""}`}>
                        <span className="pp-chip mono text-[11px]">{kind === "advanced" ? "高级匹配" : kind}</span>
                      </td>
                      <td className={`py-2.5 px-3 whitespace-nowrap ${isPlaceholder ? "opacity-25 select-none" : ""}`}>
                        <span
                          className={`pp-chip ${isConstraint ? "pp-chip-region" : "pp-chip-scene"}`}
                          style={
                            rule.to === "REJECT"
                              ? { background: "var(--critical-soft)", color: "var(--critical-ink)" }
                              : undefined
                          }
                        >
                          {rule.to === "REJECT" ? "🚫 REJECT" : rule.to}
                        </span>
                      </td>
                      <td className={`py-2.5 px-3 whitespace-nowrap ${isPlaceholder ? "opacity-25 select-none" : ""}`}>
                        {meta?.singbox_only || rule.protocol?.length ? (
                          <span className="text-xs" style={{ color: "var(--text-muted)" }}>不适用</span>
                        ) : (
                          <StatusBadge state={meta?.surge_ok ? "ok" : "error"} label={meta?.surge_ok ? "已覆盖" : "缺失"} />
                        )}
                      </td>
                      <td className={`py-2.5 px-3 whitespace-nowrap text-right ${isPlaceholder ? "opacity-25 select-none" : ""}`}>
                        <div className={`inline-flex items-center gap-1 ${isPlaceholder ? "pointer-events-none" : ""}`}>
                          {kind === "geosite" && rule.geosite && indexStatus?.geosite_ready && (
                            <button
                              type="button"
                              className="pp-btn !p-1"
                              title={`预览 ${rule.geosite} 内容`}
                              onClick={() => void openGeositePreview(rule.geosite as string)}
                            >
                              <Eye size={13} />
                            </button>
                          )}
                          <span className="pg-touch-only items-center gap-1 mr-0.5">
                            <button
                              type="button"
                              className="pp-btn !p-1.5 min-w-[28px] min-h-[28px]"
                              title={isFiltered ? "清空筛选后可调整顺序" : "上移规则"}
                              aria-label={`上移规则 ${getRuleLabel(rule)}`}
                              disabled={index === 0 || saving || isFiltered}
                              onClick={() => void stepRoute(index, -1)}
                            >
                              <ArrowUp size={13} />
                            </button>
                            <button
                              type="button"
                              className="pp-btn !p-1.5 min-w-[28px] min-h-[28px]"
                              title={isFiltered ? "清空筛选后可调整顺序" : "下移规则"}
                              aria-label={`下移规则 ${getRuleLabel(rule)}`}
                              disabled={index >= safeRoutes.length - 1 || saving || isFiltered}
                              onClick={() => void stepRoute(index, 1)}
                            >
                              <ArrowDown size={13} />
                            </button>
                          </span>
                          <button
                            type="button"
                            className="pp-btn !p-1"
                            title="编辑"
                            disabled={saving}
                            onClick={() => openEditModal(index)}
                          >
                            <Pencil size={13} />
                          </button>
                          <button
                            type="button"
                            className="pp-btn !p-1 pp-btn-danger"
                            title="删除"
                            disabled={saving}
                            onClick={() => deleteRoute(index)}
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
                {displayedRoutes.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-xs" style={{ color: "var(--text-muted)" }}>
                      {safeRoutes.length === 0 && nativeRuleCount > 0 ? (
                        <div className="inline-flex flex-col items-center gap-2">
                          <div>
                            当前未配置面板规则，草稿已配置{" "}
                            <strong style={{ color: "var(--text-primary)" }}>{nativeRuleCount}</strong> 条原生{" "}
                            <span className="mono">route.rules</span>（执行优先级高于面板规则）。
                          </div>
                          <button
                            type="button"
                            className="pp-btn text-xs !py-1 !px-2.5"
                            onClick={openYamlEditor}
                          >
                            <Code2 size={12} /> 查看 YAML
                          </button>
                        </div>
                      ) : (
                        "没有匹配的路由规则"
                      )}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {(!targetFilter || policy.final === targetFilter) && (
            <div
              ref={finalRowRef}
              className="px-4 py-2.5 flex items-center justify-between text-xs transition-colors duration-300"
              style={{
                background: highlightedTarget === "final" ? "var(--warning-soft)" : "var(--surface-2)",
                borderTop: "1px solid var(--border)",
                boxShadow: highlightedTarget === "final" ? "inset 3px 0 0 var(--warning)" : undefined,
              }}
            >
              <span style={{ color: "var(--text-secondary)" }}>兜底规则（FINAL）</span>
              <span className="pp-chip pp-chip-scene">{policy.final}</span>
            </div>
          )}
        </div>
      )}

      {/* Geosite Content Preview Modal */}
      <Modal
        open={previewOpen}
        title={`规则合集内容预览 · geosite:${previewCategory}`}
        onClose={() => setPreviewOpen(false)}
        maxWidth="max-w-2xl"
      >
        <div className="space-y-3 text-xs">
          <div className="flex gap-2">
            <input
              className="pp-input flex-1 mono text-xs"
              placeholder="在此合集内搜索域名..."
              value={previewFilter}
              onChange={(e) => setPreviewFilter(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  void openGeositePreview(previewCategory, previewFilter);
                }
              }}
            />
            <button
              type="button"
              className="pp-btn"
              onClick={() => void openGeositePreview(previewCategory, previewFilter)}
              disabled={previewLoading}
            >
              筛选
            </button>
          </div>

          {previewLoading ? (
            <div className="py-8 text-center" style={{ color: "var(--text-muted)" }}>
              加载中...
            </div>
          ) : previewData ? (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <span className="pp-chip">共 {previewData.domain_count} 条</span>
                <span className="pp-chip mono">suffix: {previewData.breakdown.suffix}</span>
                <span className="pp-chip mono">full: {previewData.breakdown.full}</span>
                {previewData.breakdown.keyword > 0 && (
                  <span className="pp-chip mono">keyword: {previewData.breakdown.keyword}</span>
                )}
                {previewData.breakdown.regex > 0 && (
                  <span className="pp-chip mono">regex: {previewData.breakdown.regex}</span>
                )}
                {previewData.surge_list && (
                  <span className="pp-chip" style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}>
                    Surge: {previewData.surge_list}
                  </span>
                )}
              </div>

              <div
                className="rounded-lg max-h-80 overflow-y-auto divide-y"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
              >
                {previewData.domains.map((d, i) => (
                  <div
                    key={`${d.type}-${d.value}-${i}`}
                    className="px-3 py-1.5 flex items-center justify-between gap-2 mono text-xs"
                    style={{ borderColor: "var(--grid)" }}
                  >
                    <span className="truncate">{d.value}</span>
                    <div className="flex items-center gap-1 shrink-0">
                      {d.attrs.map((a) => (
                        <span key={a} className="pp-chip text-[10px]">
                          @{a}
                        </span>
                      ))}
                      <span className="pp-chip text-[10px]">{d.type}</span>
                    </div>
                  </div>
                ))}
                {previewData.domains.length === 0 && (
                  <div className="py-6 text-center" style={{ color: "var(--text-muted)" }}>
                    无匹配条目
                  </div>
                )}
              </div>

              {previewData.filtered_count > previewData.domains.length && (
                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  仅展示前 {previewData.domains.length} / {previewData.filtered_count} 条，可输入关键词缩小范围。
                </div>
              )}
            </>
          ) : (
            <div className="py-6 text-center" style={{ color: "var(--text-muted)" }}>
              未能加载该分类数据
            </div>
          )}
        </div>
      </Modal>

      {/* Inline Edit Rule Modal */}
      <Modal open={advancedOpen} title="新增路由规则 · 高级匹配" onClose={() => setAdvancedOpen(false)}>
        <div className="space-y-3 text-xs">
          <RouteConditions value={newConditions} onChange={setNewConditions} />
          <label className="grid gap-1">
            出口目标
            <select className="pp-input w-full" value={advancedTo} onChange={(e) => setAdvancedTo(e.target.value)}>
              {allTargets.map((t) => <option key={t} value={t}>{formatExitLabel(t)}</option>)}
            </select>
          </label>
          <label className="grid gap-1">
            备注
            <input className="pp-input w-full" value={advancedWhy} onChange={(e) => setAdvancedWhy(e.target.value)} />
          </label>
          <div className="flex justify-end gap-2 pt-2">
            <button className="pp-btn" onClick={() => setAdvancedOpen(false)}>取消</button>
            <button className="pp-btn pp-btn-primary" disabled={saving || yamlDirty} onClick={addAdvanced}>添加到草稿首位</button>
          </div>
        </div>
      </Modal>

      <Modal
        open={Boolean(editingRoute && editDraft)}
        title={editingRoute && editIdx !== null ? `编辑规则 #${editIdx + 1} · ${getRuleLabel(editingRoute)}` : ""}
        onClose={() => {
          setEditIdx(null);
          setEditDraft(null);
        }}
      >
        {editIdx !== null && editingRoute && editDraft && (
          <div className="space-y-3 text-xs">
            <div>
              <label className="block mb-1 font-medium">出口目标 (to)</label>
              <select
                className="pp-input w-full"
                value={editDraft.to}
                onChange={(e) => setEditDraft({ ...editDraft, to: e.target.value })}
              >
                {allTargets.map((t) => (
                  <option key={t} value={t}>
                    {t === "REJECT" ? "🚫 REJECT" : t}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block mb-1 font-medium">备注 (why)</label>
              <input
                className="pp-input w-full"
                value={editDraft.why}
                onChange={(e) => setEditDraft({ ...editDraft, why: e.target.value })}
              />
            </div>

            {getRuleKind(editingRoute) === "inline" ? (
              <>
                <div>
                  <label className="block mb-1 font-medium">标签 (tag)</label>
                  <input
                    className="pp-input w-full mono"
                    value={editDraft.tag}
                    onChange={(e) => setEditDraft({ ...editDraft, tag: e.target.value })}
                  />
                </div>
                <div>
                  <label className="block mb-1 font-medium">domain_suffix（逗号或换行分隔）</label>
                  <textarea
                    className="pp-input w-full mono"
                    rows={3}
                    value={editDraft.domain_suffix}
                    onChange={(e) => setEditDraft({ ...editDraft, domain_suffix: e.target.value })}
                  />
                </div>
                <div>
                  <label className="block mb-1 font-medium">domain（精确域名）</label>
                  <input
                    className="pp-input w-full mono"
                    value={editDraft.domain}
                    onChange={(e) => setEditDraft({ ...editDraft, domain: e.target.value })}
                  />
                </div>
                <div>
                  <label className="block mb-1 font-medium">domain_keyword（关键词）</label>
                  <input
                    className="pp-input w-full mono"
                    value={editDraft.domain_keyword}
                    onChange={(e) => setEditDraft({ ...editDraft, domain_keyword: e.target.value })}
                  />
                </div>
              </>
            ) : getRuleKind(editingRoute) === "custom" ? (
              <>
                <div>
                  <label className="block mb-1 font-medium">规则标签 (tag)</label>
                  <input
                    className="pp-input w-full mono"
                    placeholder="如 apple-ai"
                    value={editDraft.tag}
                    onChange={(e) => setEditDraft({ ...editDraft, tag: e.target.value })}
                  />
                </div>
                <div>
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <label className="font-medium">
                      sing-box 规则集 URL（<span className="mono">.srs</span>，必填）
                    </label>
                    <div className="inline-flex items-center gap-2 text-xs">
                      {!editDraft.custom_clash.trim() && deriveClashUrlFromSingbox(editDraft.custom_singbox) && (
                        <button
                          type="button"
                          className="pg-inline-action cursor-pointer"
                          style={{ color: "var(--accent)" }}
                          onClick={() => {
                            const derived = deriveClashUrlFromSingbox(editDraft.custom_singbox);
                            if (derived) setEditDraft({ ...editDraft, custom_clash: derived });
                          }}
                        >
                          自动推导 Clash 链接
                        </button>
                      )}
                      {getSafeExternalHref(editDraft.custom_singbox) && (
                        <a
                          href={getSafeExternalHref(editDraft.custom_singbox)!}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-0.5"
                          style={{ color: "var(--accent)" }}
                        >
                          打开检查 <ExternalLink size={12} />
                        </a>
                      )}
                    </div>
                  </div>
                  <input
                    className="pp-input w-full mono text-xs"
                    placeholder="https://raw.githubusercontent.com/.../ruleset.srs"
                    value={editDraft.custom_singbox}
                    onChange={(e) => setEditDraft({ ...editDraft, custom_singbox: e.target.value })}
                  />
                </div>
                <div>
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <label className="font-medium">
                      Clash / Mihomo 规则集 URL（<span className="mono">.yaml / .mrs</span>，可选）
                    </label>
                    {getSafeExternalHref(editDraft.custom_clash) && (
                      <a
                        href={getSafeExternalHref(editDraft.custom_clash)!}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-0.5 text-xs"
                        style={{ color: "var(--accent)" }}
                      >
                        打开检查 <ExternalLink size={12} />
                      </a>
                    )}
                  </div>
                  <input
                    className="pp-input w-full mono text-xs"
                    placeholder="https://raw.githubusercontent.com/.../ruleset.yaml"
                    value={editDraft.custom_clash}
                    onChange={(e) => setEditDraft({ ...editDraft, custom_clash: e.target.value })}
                  />
                </div>
                <div>
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <label className="font-medium">
                      Surge 规则集 URL（<span className="mono">.list</span>，可选）
                    </label>
                    {getSafeExternalHref(editDraft.custom_surge) && (
                      <a
                        href={getSafeExternalHref(editDraft.custom_surge)!}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-0.5 text-xs"
                        style={{ color: "var(--accent)" }}
                      >
                        打开检查 <ExternalLink size={12} />
                      </a>
                    )}
                  </div>
                  <input
                    className="pp-input w-full mono text-xs"
                    placeholder="https://raw.githubusercontent.com/.../ruleset.list"
                    value={editDraft.custom_surge}
                    onChange={(e) => setEditDraft({ ...editDraft, custom_surge: e.target.value })}
                  />
                </div>
              </>
            ) : getRuleKind(editingRoute) === "advanced" ? null : (
              <div>
                <label className="block mb-1 font-medium">Surge blackmatrix7 列表名（逗号分隔，留空使用默认映射）</label>
                <input
                  className="pp-input w-full mono"
                  placeholder="例如 Steam"
                  value={editDraft.surge_list}
                  onChange={(e) => setEditDraft({ ...editDraft, surge_list: e.target.value })}
                />
              </div>
            )}

            <details open={conditionLabels(editingRoute).length > 0}>
              <summary className="cursor-pointer mb-2 font-medium" style={{ color: "var(--accent)" }}>高级匹配</summary>
              <RouteConditions value={editConditions} onChange={setEditConditions} />
            </details>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                className="pp-btn"
                onClick={() => {
                  setEditIdx(null);
                  setEditDraft(null);
                }}
              >
                取消
              </button>
              <button
                type="button"
                className="pp-btn pp-btn-primary"
                disabled={saving}
                onClick={saveEditModal}
              >
                {saving ? "保存中..." : "保存修改"}
              </button>
            </div>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={deleteRouteTarget !== null}
        title="确认删除分流规则"
        targetName={
          deleteRouteTarget ? `${deleteRouteTarget.label} → ${deleteRouteTarget.target}` : undefined
        }
        description="删除该条分流规则将保存到策略草稿，在「预演与发布」发布后从线上生效。"
        confirmLabel="确认删除"
        busy={saving}
        onCancel={() => setDeleteRouteTarget(null)}
        onConfirm={() => void confirmDeleteRoute()}
      />
    </div>
  );
}
