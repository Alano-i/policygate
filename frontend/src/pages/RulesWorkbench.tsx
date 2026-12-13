import { pageOf, pageSlice } from "../utils/viewState";
import { PolicyRepair } from "../components/PolicyRepair";
import { canMoveRule, compileError, draftWarning, matchesTestedRoute, visualPolicyReady } from "../utils/policyForms";
import { confirmDiscard, useRequestGate, useUnsaved } from "../components/Guards";
import React, { useEffect, useMemo, useRef, useState } from "react";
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
  Eye,
  GripVertical,
  Laptop,
  Layers,
  Pencil,
  Plus,
  Radar,
  RefreshCw,
  Search,
  SlidersHorizontal,
  Trash2,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { ClientRoutesPanel } from "../components/ClientRoutesPanel";
import { Modal } from "../components/Modal";
import { StatusBadge } from "../components/StatusBadge";
import { useToast } from "../components/ToastProvider";
import {
  formatMatchScopePreview,
  getDomainHierarchyCandidates,
  isDomainAncestorOrEqual,
  normalizeDomainCandidateInput,
} from "../utils/domainHierarchy";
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

interface RulesWorkbenchProps {
  data: PolicyResponse;
  onUpdated: (next: PolicyResponse) => void;
  initialDomain?: string;
  initialYaml?: boolean;
  prefillDomain?: string;
  onClearPrefill?: () => void;
}

type MatchSituation = "specific_ruleset" | "catch_all_or_final" | "inline_group";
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
  return "unknown";
}

function getRuleLabel(r: RouteRule): string {
  if (r.tag) return r.tag;
  if (r.geosite) return `geosite:${r.geosite}`;
  if (r.geoip) return `geoip:${r.geoip}`;
  if (r["geoip-lite"]) return `geoip-lite:${r["geoip-lite"]}`;
  return "未命名规则";
}

function getRuleDetail(r: RouteRule): string {
  const parts: string[] = [];
  if (r.domain_suffix?.length) parts.push(`suffix: ${r.domain_suffix.join(", ")}`);
  if (r.domain?.length) parts.push(`domain: ${r.domain.join(", ")}`);
  if (r.domain_keyword?.length) parts.push(`kw: ${r.domain_keyword.join(", ")}`);
  if (r.custom?.urls) parts.push("custom remote ruleset");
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

function normalizeHostValue(v: string): string {
  return v.trim().toLowerCase().replace(/\.+$/, "");
}

function domainMatchesSuffix(host: string, suffix: string): boolean {
  const s = normalizeHostValue(suffix);
  const h = normalizeHostValue(host);
  return h === s || h.endsWith(`.${s}`);
}

function findMatchedInlineEntry(
  rule: RouteRule | undefined,
  host: string
): { field: MatchType; value: string } | null {
  if (!rule) return null;
  const h = normalizeHostValue(host);
  for (const d of rule.domain || []) {
    if (h === normalizeHostValue(d)) return { field: "domain", value: d };
  }
  for (const s of rule.domain_suffix || []) {
    if (domainMatchesSuffix(h, s)) return { field: "domain_suffix", value: s };
  }
  for (const kw of rule.domain_keyword || []) {
    if (kw && h.includes(kw.toLowerCase())) return { field: "domain_keyword", value: kw };
  }
  return null;
}

function countInlineEntries(rule: RouteRule | undefined): number {
  if (!rule) return 0;
  return (rule.domain?.length || 0) + (rule.domain_suffix?.length || 0) + (rule.domain_keyword?.length || 0);
}

function findInlineGroupWithIndex(
  routes: RouteRule[],
  targetExit: string,
  excludeIndex?: number | null
): { index: number; rule: RouteRule } | null {
  for (let i = 0; i < routes.length; i++) {
    if (excludeIndex !== undefined && excludeIndex !== null && i === excludeIndex) continue;
    const r = routes[i];
    if (getRuleKind(r) === "inline" && r.tag && r.to === targetExit) {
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
  regionNames: Set<string>
): string {
  if (idx === total - 1) return "最终出口";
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
    if (aiScene && /(^|[-_])ai($|[-_])/.test(cat)) {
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

  if (currentTo === "DIRECT" && nonFinalScenes.length > 0) {
    return nonFinalScenes[0];
  }
  return nonFinalScenes[0] || "DIRECT";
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

export function RulesWorkbench(props: RulesWorkbenchProps) {
  if (!visualPolicyReady(props.data.policy)) return <PolicyRepair {...props} />;
  return <VisualWorkbench {...props} />;
}

function VisualWorkbench({
  data,
  onUpdated,
  initialDomain,
  initialYaml,
  prefillDomain,
  onClearPrefill,
}: RulesWorkbenchProps) {
  const [viewMode, setViewMode] = useState<"visual" | "devices" | "yaml">(initialYaml ? "yaml" : "visual");
  const [yamlText, setYamlText] = useState(data.raw_yaml);
  const [saving, setSaving] = useState(false);
  const { flash } = useToast();

  // Route Diagnostics state
  const [domainInput, setDomainInput] = useState("");
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<DomainTestResponse | null>(null);
  const [showBroadMatches, setShowBroadMatches] = useState(false);

  // Progressive "调整分流" panel state
  const [overrideOpen, setOverrideOpen] = useState(false);
  const [overrideScope, setOverrideScope] = useState<OverrideScope>("override_domain");
  const [overrideDomain, setOverrideDomain] = useState("");
  const [overrideDomainHint, setOverrideDomainHint] = useState<DomainTestResponse | null>(null);
  const [overrideHintLoading, setOverrideHintLoading] = useState(false);
  const [overrideTarget, setOverrideTarget] = useState("🚀 默认代理");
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
  const [saMode, setSaMode] = useState<"geosite" | "domain">("geosite");
  const [saGeosite, setSaGeosite] = useState("");
  const [saSurgeList, setSaSurgeList] = useState("");
  const [saTarget, setSaTarget] = useState("🚀 默认代理");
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
  const [refreshingIndex, setRefreshingIndex] = useState(false);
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
  const [filterKind, setFilterKind] = useState<"all" | "inline" | "geosite" | "geoip" | "constraint" | "conflict">("all");
  const [dragIdx, setDragIdx] = useState<number | null>(null);
  const [highlightedTarget, setHighlightedTarget] = useState<number | "final" | null>(null);
  const deferredSearch = React.useDeferredValue(search);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const tableRef = useRef<HTMLDivElement>(null);
  const [jump, setJump] = useState<{ target: number | "final" } | null>(null);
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
  } | null>(null);

  const policy = data.policy;
  const catalogGate = useRequestGate();
  const previewGate = useRequestGate();
  const domainGate = useRequestGate();
  const indexGate = useRequestGate();
  const hintGate = useRequestGate();
  const addProbe = useRequestGate();
  const addVerify = useRequestGate();
  const overrideProbe = useRequestGate();
  const overrideVerify = useRequestGate();
  useEffect(() => {
    addProbe.cancel();
    addVerify.cancel();
    setSaProbing(false);
    setSaVerifyingSurge(false);
  }, [saGeosite, saSurgeList, standaloneOpen, addProbe, addVerify]);
  useEffect(() => {
    overrideProbe.cancel();
    overrideVerify.cancel();
    setOverrideProbing(false);
    setOverrideVerifyingSurge(false);
  }, [overrideAppCat, overrideSurgeList, overrideOpen, overrideProbe, overrideVerify]);
  const tested = useRef<{ routes: RouteRule[]; rule?: RouteRule } | null>(null);
  const [overrideDirty, setOverrideDirty] = useState(false);
  const [addDirty, setAddDirty] = useState(false);
  const yamlDirty = yamlText !== data.raw_yaml;
  const canReorder = search === deferredSearch && canMoveRule(filterKind, search, saving);
  useEffect(() => { if (!canReorder) setDragIdx(null); }, [canReorder]);
  useUnsaved(yamlDirty || addDirty || overrideDirty, saving);

  const resetStandalone = () => {
    setStandaloneOpen(false);
    setAddDirty(false);
    setSaMode("geosite");
    setSaGeosite("");
    setSaSurgeList("");
    setSaTarget("🚀 默认代理");
    setSaWhy("");
    setSaDomainInput("");
    setSaDomainAnchor("");
    setSaMatchType("domain_suffix");
    setSaWriteMode("auto");
    setSaNewTag("");
    setSaAdvOpen(false);
    setSaProbeResult(null);
    setSaSurgeVerifyRes(null);
    setDropdownOpen(false);
    setSearchResults(null);
  };

  const closeStandalone = () => {
    if (addDirty && !confirmDiscard()) return;
    resetStandalone();
  };

  const changeView = (next: typeof viewMode) => {
    if (next === viewMode || saving) return;
    if ((yamlDirty || addDirty || overrideDirty) && !confirmDiscard()) return;
    setYamlText(data.raw_yaml);
    resetStandalone();
    if (overrideDirty) invalidateTest();
    setOverrideOpen(false);
    setViewMode(next);
  };

  const invalidateTest = () => {
    domainGate.cancel();
    tested.current = null;
    setTesting(false);
    setTestResult(null);
    setOverrideOpen(false);
    setOverrideDirty(false);
  };
  useEffect(() => { invalidateTest(); }, [policy]);

  const handleCandidateKey = (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (event.nativeEvent.isComposing || !dropdownOpen) return;
    const options = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>("[data-candidate]"));
    const index = options.indexOf(document.activeElement as HTMLButtonElement);
    if (event.key === "Escape") {
      event.preventDefault();
      event.currentTarget.querySelector("input")?.focus();
      setDropdownOpen(false);
    } else if (options.length && (event.key === "ArrowDown" || event.key === "ArrowUp")) {
      event.preventDefault();
      options[event.key === "ArrowDown" ? (index + 1) % options.length : index <= 0 ? options.length - 1 : index - 1].focus();
    }
  };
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

  useEffect(() => {
    setYamlText(data.raw_yaml);
  }, [data.raw_yaml]);

  useEffect(() => {
    const request = indexGate.begin("status");
    void api
      .getRulesetsStatus(request.signal)
      .then(result => { if (request.current()) setIndexStatus(result); })
      .catch(() => {});
  }, []);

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
    };
  }, []);

  // Debounced autocomplete search for standalone Geosite input
  useEffect(() => {
    if (!standaloneOpen || saMode !== "geosite") return;
    const q = saGeosite.trim();
    const request = catalogGate.begin(q);
    setSearchResults(null);
    setSearchingCatalog(false);
    if (!q) {
      setSearchResults(null);
      return;
    }
    const timer = window.setTimeout(async () => {
      setSearchingCatalog(true);
      try {
        const res = await api.searchRulesets(q, 15, request.signal);
        if (!request.current()) return;
        setSearchResults(res);
      } catch {
        // ignore
      } finally {
        if (request.current()) setSearchingCatalog(false);
      }
    }, 180);
    return () => { catalogGate.cancel(); window.clearTimeout(timer); };
  }, [saGeosite, saMode, standaloneOpen]);

  const firstDomainToken = (raw: string): string => {
    const parts = raw
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    return parts[0] || "";
  };

  const initOverrideStateFromResult = (res: DomainTestResponse, routes: RouteRule[]) => {
    const matched = res.matched_rule;
    const matchedRoute = matched ? routes[matched.index] : undefined;
    const isFinal = res.is_final_fallback || !matched;
    const catchAll = isFinal || isCatchAllRule(matchedRoute, matched);
    const specificUncollected = (res.matching_rulesets?.specific || []).filter((m) => !m.in_policy);

    setOverrideAdvOpen(false);
    setOverrideNewTag("");
    setOverrideWriteMode("auto");
    setOverrideProbeResult(null);
    setOverrideSurgeVerifyRes(null);
    setOverrideDomainHint(null);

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
    } else if (matched && matched.kind === "inline") {
      const entry = findMatchedInlineEntry(matchedRoute, res.domain);
      setOverrideScope("migrate_inline");
      setOverrideAppCat("");
      setOverrideSurgeList("");
      setOverrideTarget(matched.to);
      setOverrideDomain(entry?.value || res.domain);
      setOverrideMatchType(entry?.field || "domain_suffix");
      setOverrideWhy(matched.why || "");
    } else if (matched) {
      // Specific service ruleset (e.g., geosite:telegram)
      setOverrideScope("edit_matched_rule");
      setOverrideAppCat("");
      setOverrideSurgeList("");
      setOverrideTarget(matched.to);
      setOverrideDomain(res.domain);
      setOverrideMatchType("domain_suffix");
      setOverrideWhy(matched.why || "");
    }

    setOverrideDirty(false);
  };

  const closeOverride = () => {
    if (overrideDirty && !confirmDiscard()) return;
    if (testResult) initOverrideStateFromResult(testResult, policy.routes);
    setOverrideOpen(false);
  };

  const runDomainTest = async (raw: string, fromPrefill = false, routesOverride?: RouteRule[]) => {
    const first = firstDomainToken(raw);
    if (!first || (overrideDirty && !confirmDiscard())) return;
    setOverrideDirty(false);
    const request = domainGate.begin(first);
    setTesting(true);
    setShowBroadMatches(false);
    try {
      const res = await api.testDomain(first, request.signal);
      if (!request.current()) return;
      const routes = routesOverride || policy.routes;
      tested.current = { routes, rule: res.matched_rule ? routes[res.matched_rule.index] : undefined };
      setTestResult(res);
      initOverrideStateFromResult(res, routes);
      setOverrideOpen(fromPrefill || res.is_final_fallback || !res.matched_rule);
    } catch (ex) {
      if (!request.current()) return;
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (request.current()) setTesting(false);
    }
  };

  const incomingDomain = initialDomain || prefillDomain;

  useEffect(() => {
    if (incomingDomain) {
      setViewMode("visual");
      resetStandalone();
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

  const indexed = useMemo(() => policy.routes.map((rule, index) => ({
    rule, index, kind: getRuleKind(rule), conflicts: conflictsByRule.get(index) || [],
    searchText: [getRuleLabel(rule), getRuleDetail(rule), rule.to, rule.why].join(" ").toLowerCase(),
  })), [policy.routes, conflictsByRule]);
  const conflictIndices = useMemo(() => indexed.filter(row => row.conflicts.length).map(row => row.index), [indexed]);
  const filteredRoutes = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase();
    return indexed.filter(({ rule, kind, conflicts, searchText }) => {
      if (filterKind === "inline" && kind !== "inline") return false;
      if (filterKind === "geosite" && kind !== "geosite") return false;
      if (filterKind === "geoip" && !["geoip", "geoip-lite", "custom"].includes(kind)) return false;
      if (filterKind === "constraint" && !regionNames.has(rule.to)) return false;
      if (filterKind === "conflict" && !conflicts.length) return false;
      return searchText.includes(q);
    });
  }, [indexed, deferredSearch, filterKind, regionNames]);
  const visible = pageSlice(filteredRoutes, page, pageSize);
  const clearFilters = () => {
    setSearch("");
    setFilterKind("all");
    setPage(1);
  };
  const jumpToRuleRow = (target: number | "final") => {
    setViewMode("visual");
    const position = filteredRoutes.findIndex(row => row.index === target);
    if (typeof target === "number") {
      if (position < 0 || search !== deferredSearch) {
        clearFilters();
        setPage(pageOf(target, pageSize));
      } else setPage(pageOf(position, pageSize));
    }
    setJump({ target });
  };
  React.useLayoutEffect(() => {
    if (tableRef.current) tableRef.current.scrollTop = 0;
  }, [visible.page, pageSize, deferredSearch, filterKind]);
  React.useLayoutEffect(() => {
    if (!jump || search !== deferredSearch) return;
    const { target } = jump;
    const el = target === "final" ? finalRowRef.current : rowRefs.current.get(target);
    el?.scrollIntoView({ block: "center", inline: "nearest" });
    setHighlightedTarget(target);
    setJump(null);
    if (highlightTimerRef.current !== null) window.clearTimeout(highlightTimerRef.current);
    highlightTimerRef.current = window.setTimeout(() => setHighlightedTarget(null), 2400);
  }, [jump, search, deferredSearch]);

  const openGeositePreview = async (cat: string, filter = "") => {
    const targetCat = cat.trim();
    if (!targetCat) return;
    const request = previewGate.begin(JSON.stringify([targetCat, filter]));
    setPreviewData(null);
    setPreviewCategory(targetCat);
    setPreviewFilter(filter);
    setPreviewOpen(true);
    setPreviewLoading(true);
    try {
      const res = await api.previewGeosite(targetCat, filter, 80, request.signal);
      if (!request.current()) return;
      setPreviewData(res);
    } catch (ex) {
      if (!request.current()) return;
      setPreviewData(null);
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (request.current()) setPreviewLoading(false);
    }
  };

  const handleRefreshIndex = async () => {
    const request = indexGate.begin("refresh");
    setRefreshingIndex(true);
    try {
      const st = await api.refreshRulesets();
      if (!request.current()) return;
      setIndexStatus(st);
      if (st.last_error) {
        flash("error", `规则库部分更新失败: ${st.last_error}`);
      } else {
        flash("ok", `规则库已更新：${st.geosite_categories} 个 Geosite 合集 / ${st.surge_lists} 个 Surge 列表`);
      }
      if (!overrideDirty) invalidateTest();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setRefreshingIndex(false);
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
    const request = (setBusy === setSaProbing ? addProbe : overrideProbe).begin(JSON.stringify([category, surgeList]));
    setBusy(true);
    try {
      const res = await api.probeRuleset({
        kind: "geosite",
        category: category.trim(),
        surge_list: surgeList.trim() ? surgeList.trim() : undefined,
      }, request.signal);
      if (!request.current()) return;
      onResult(res);
      if (res.suggested_surge_list && !surgeList.trim()) {
        onSuggestSurge(res.suggested_surge_list);
      }
    } catch (ex) {
      if (request.current()) flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (request.current()) setBusy(false);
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
    const request = (setBusy === setSaVerifyingSurge ? addVerify : overrideVerify).begin(JSON.stringify([listName, domainHint]));
    setBusy(true);
    try {
      const res = await api.verifySurgeList(listName, domainHint || undefined, request.signal);
      if (!request.current()) return;
      onResult(res);
    } catch (ex) {
      if (request.current()) flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (request.current()) setBusy(false);
    }
  };

  // --- Computed diagnostics & override metadata ---
  const specificMatches = testResult?.matching_rulesets?.specific || [];
  const broadMatches = testResult?.matching_rulesets?.broad || [];
  const uncollectedSpecific = useMemo(() => specificMatches.filter((m) => !m.in_policy), [specificMatches]);

  const diagMeta = useMemo(() => {
    if (!testResult) return null;
    const matched = testResult.matched_rule;
    const matchedIdx = matched ? matched.index : null;
    const matchedRoute = matchedIdx !== null ? policy.routes[matchedIdx] : undefined;
    const isFinal = testResult.is_final_fallback || !matched;
    const isCatchAll = isFinal || isCatchAllRule(matchedRoute, matched);

    let situation: MatchSituation;
    if (isCatchAll) situation = "catch_all_or_final";
    else if (matched?.kind === "inline") situation = "inline_group";
    else situation = "specific_ruleset";

    const singboxRes = testResult.per_client.singbox;
    const cl = testResult.per_client.clash;
    const sg = testResult.per_client.surge;
    const allClientsConsistent =
      singboxRes.status === "ok" &&
      cl.status === "ok" &&
      sg.status === "ok" &&
      singboxRes.exit === cl.exit &&
      cl.exit === sg.exit;

    const matchedInlineEntry = situation === "inline_group" ? findMatchedInlineEntry(matchedRoute, testResult.domain) : null;
    const origInlineRemaining =
      situation === "inline_group" && matchedRoute
        ? Math.max(0, countInlineEntries(matchedRoute) - (matchedInlineEntry ? 1 : 0))
        : 0;

    return {
      matched,
      matchedIdx,
      matchedRoute,
      isFinal,
      isCatchAll,
      situation,
      allClientsConsistent,
      matchedInlineEntry,
      origInlineRemaining,
    };
  }, [testResult, policy.routes]);

  // Target inline group for "override_domain" (must precede matchedIdx if matched)
  const overrideDomainPlan = useMemo(() => {
    if (!diagMeta) return null;
    const matchedIdx = diagMeta.matchedIdx;
    const groupMatch = findInlineGroupWithIndex(policy.routes, overrideTarget);
    const canMerge =
      Boolean(groupMatch) &&
      (matchedIdx === null || groupMatch!.index < matchedIdx) &&
      overrideWriteMode !== "new_inline";
    return { groupMatch, canMerge, matchedIdx };
  }, [diagMeta, policy.routes, overrideTarget, overrideWriteMode]);

  // Target inline group for "migrate_inline" (exclude original matchedIdx)
  const migrateInlinePlan = useMemo(() => {
    if (!diagMeta || diagMeta.situation !== "inline_group") return null;
    const targetGroup = findInlineGroupWithIndex(policy.routes, overrideTarget, diagMeta.matchedIdx);
    const canMerge = Boolean(targetGroup) && overrideWriteMode !== "new_inline";
    const willDeleteOrig = diagMeta.origInlineRemaining === 0;
    const entryVal = diagMeta.matchedInlineEntry?.value || testResult?.domain || "";
    return { targetGroup, canMerge, willDeleteOrig, entryVal };
  }, [diagMeta, policy.routes, overrideTarget, overrideWriteMode, testResult]);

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

  // Live hit / geosite preview when user promotes or edits target domain to a parent domain
  useEffect(() => {
    if (!overrideOpen || !testResult || (overrideScope !== "override_domain" && overrideScope !== "migrate_inline")) {
      setOverrideDomainHint(null);
      setOverrideHintLoading(false);
      return;
    }
    if (overrideMatchType === "domain_keyword") {
      setOverrideDomainHint(null);
      setOverrideHintLoading(false);
      return;
    }
    const normCur = normalizeDomainCandidateInput(overrideDomain);
    const normOrig = normalizeDomainCandidateInput(testResult.domain);
    if (!normCur || normCur === normOrig || !normCur.includes(".")) {
      setOverrideDomainHint(null);
      setOverrideHintLoading(false);
      return;
    }
    const request = hintGate.begin(normCur);
    setOverrideHintLoading(true);
    const timer = window.setTimeout(async () => {
      try {
        const res = await api.testDomain(normCur, request.signal);
        if (request.current()) setOverrideDomainHint(res);
      } catch {
        if (request.current()) setOverrideDomainHint(null);
      } finally {
        if (request.current()) setOverrideHintLoading(false);
      }
    }, 220);
    return () => {
      hintGate.cancel();
      window.clearTimeout(timer);
    };
  }, [overrideOpen, overrideScope, overrideDomain, overrideMatchType, testResult]);

  const isSameExitBlocked = Boolean(
    diagMeta?.matched &&
      (overrideScope === "edit_matched_rule" || overrideScope === "migrate_inline") &&
      overrideTarget === diagMeta.matched.to
  );

  const canSaveOverride = Boolean(
    testResult &&
      !saving &&
      !isSameExitBlocked &&
      (overrideScope !== "add_geosite" || Boolean(overrideAppCat.trim())) &&
      ((overrideScope !== "override_domain" && overrideScope !== "migrate_inline") || Boolean(effectiveOverrideDomain))
  );

  const selectPublicRulesetForOverride = (item: MatchingRulesetItem) => {
    if (item.in_policy && item.route_index !== null) {
      jumpToRuleRow(item.route_index);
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

  const reportSave = (next: PolicyResponse, message: string, editedIndex?: number) => {
    if (!compileError(next)) { flash("ok", message); return; }
    flash("warn", draftWarning);
    const index = next.quick_add?.rule_index ?? editedIndex;
    if (typeof index === "number" && next.policy?.routes?.[index]) openEditModal(index, next.policy.routes);
  };

  const handleSaveOverride = async () => {
    if (!testResult || !diagMeta || !canSaveOverride) return;
    if (!matchesTestedRoute(policy.routes, testResult.matched_rule) || tested.current?.routes !== policy.routes ||
        (diagMeta.matchedIdx !== null &&
      (!tested.current.rule || tested.current.rule !== policy.routes[diagMeta.matchedIdx]))) {
      invalidateTest();
      flash("warn", "规则已变化，请重新测试");
      return;
    }
    setSaving(true);
    try {
      let next: PolicyResponse;
      if (overrideScope === "edit_matched_rule" && diagMeta.matchedIdx !== null) {
        const idx = diagMeta.matchedIdx;
        const nextRoutes = policy.routes.map((r, i) => {
          if (i !== idx) return r;
          const updated: RouteRule = { ...r, to: overrideTarget };
          if (overrideWhy.trim()) updated.why = overrideWhy.trim();
          else if (overrideAdvOpen) delete updated.why;
          return updated;
        });
        next = await api.savePolicy({ ...policy, routes: nextRoutes });
        reportSave(next, `已将规则 #${idx + 1} (${diagMeta.matched?.ident}) 出口修改为 ${formatExitLabel(overrideTarget)}`, idx);
      } else if (overrideScope === "migrate_inline" && diagMeta.matchedIdx !== null && migrateInlinePlan) {
        const origIdx = diagMeta.matchedIdx;
        const routesCopy: RouteRule[] = policy.routes.map((r) => ({
          ...r,
          ...(r.domain ? { domain: [...r.domain] } : {}),
          ...(r.domain_suffix ? { domain_suffix: [...r.domain_suffix] } : {}),
          ...(r.domain_keyword ? { domain_keyword: [...r.domain_keyword] } : {}),
        }));

        const orig = routesCopy[origIdx];
        const matchedEntry = findMatchedInlineEntry(orig, testResult.domain);
        const valueToMove = effectiveOverrideDomain || matchedEntry?.value || testResult.domain;
        if (matchedEntry) {
          const list = orig[matchedEntry.field] || [];
          const targetNorm = normalizeHostValue(matchedEntry.value);
          const filtered = list.filter((x) => normalizeHostValue(x) !== targetNorm);
          if (filtered.length > 0) orig[matchedEntry.field] = filtered;
          else delete orig[matchedEntry.field];
        }

        const remaining = countInlineEntries(orig);
        if (remaining === 0) {
          routesCopy.splice(origIdx, 1);
        }

        const targetGroupInCopy = findInlineGroupWithIndex(
          routesCopy,
          overrideTarget,
          remaining === 0 ? null : origIdx
        );

        if (targetGroupInCopy && overrideWriteMode !== "new_inline") {
          const grp = routesCopy[targetGroupInCopy.index];
          const existingList = [...(grp[overrideMatchType] || [])];
          const normVal = normalizeHostValue(valueToMove);
          if (!existingList.some((x) => normalizeHostValue(x) === normVal)) {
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

        next = await api.savePolicy({ ...policy, routes: routesCopy });
        reportSave(next, `已将 ${valueToMove} 迁移至 ${formatExitLabel(overrideTarget)}`,
          routesCopy.findIndex(rule => rule.to === overrideTarget && findMatchedInlineEntry(rule, valueToMove)));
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
        // If overriding a specific non-catch-all rule (e.g. placing cursor above category-ai-!cn), insert right before it
        if (diagMeta.matchedIdx !== null && !diagMeta.isCatchAll) {
          payload.insert_index = diagMeta.matchedIdx;
        }
        next = await api.quickAdd(payload);
        reportSave(next, `已新增应用规则 geosite:${overrideAppCat.trim()} → ${formatExitLabel(overrideTarget)}`);
      } else {
        // override_domain
        const targetDomainVal = effectiveOverrideDomain || testResult.domain;
        if (overrideDomainPlan?.canMerge && overrideDomainPlan.groupMatch) {
          next = await api.quickAdd({
            mode: "merge_group",
            group_tag: overrideDomainPlan.groupMatch.rule.tag,
            domain: targetDomainVal,
            match_type: overrideMatchType,
          });
          reportSave(next,
            `已将 ${targetDomainVal} 归入 #${overrideDomainPlan.groupMatch.index + 1} ${overrideDomainPlan.groupMatch.rule.tag}`
          );
        } else {
          const payload: Record<string, unknown> = {
            mode: "new_inline",
            domain: targetDomainVal,
            match_type: overrideMatchType,
            to: overrideTarget,
            tag: overrideNewTag.trim() || undefined,
            why: overrideWhy.trim() || undefined,
          };
          if (diagMeta.matchedIdx !== null) {
            payload.insert_index = diagMeta.matchedIdx;
          }
          next = await api.quickAdd(payload);
          reportSave(next, `已新建规则：${targetDomainVal} → ${formatExitLabel(overrideTarget)}`);
        }
      }

      onUpdated(next);
      setOverrideOpen(false);

    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSaving(false);
    }
  };

  // --- Standalone "+ 新增规则" helpers ---
  const saDomainGroupMatch = useMemo(
    () => findInlineGroupWithIndex(policy.routes, saTarget),
    [policy.routes, saTarget]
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
    setSaving(true);
    try {
      let next: PolicyResponse;
      if (saMode === "geosite") {
        if (!saGeosite.trim()) {
          flash("error", "请输入或选择一个 Geosite 合集");
          return;
        }
        const payload: Record<string, unknown> = {
          mode: "new_geosite",
          geosite: saGeosite.trim(),
          to: saTarget,
          why: saWhy.trim() || undefined,
        };
        if (saSurgeList.trim()) {
          const parts = saSurgeList
            .split(",")
            .map((x) => x.trim())
            .filter(Boolean);
          payload.surge_list = parts.length === 1 ? parts[0] : parts;
        }
        next = await api.quickAdd(payload);
        reportSave(next, `已添加 geosite:${saGeosite.trim()} → ${formatExitLabel(saTarget)} 到草稿`);
      } else {
        if (!saDomainInput.trim()) {
          flash("error", "请输入至少一个域名（多个可用逗号分隔）");
          return;
        }
        if (saDomainCanMerge && saDomainGroupMatch) {
          next = await api.quickAdd({
            mode: "merge_group",
            group_tag: saDomainGroupMatch.rule.tag,
            domain: saDomainInput,
            match_type: saMatchType,
          });
          reportSave(next, `已归入 #${saDomainGroupMatch.index + 1} ${saDomainGroupMatch.rule.tag}（草稿）`);
        } else {
          next = await api.quickAdd({
            mode: "new_inline",
            domain: saDomainInput,
            match_type: saMatchType,
            to: saTarget,
            tag: saNewTag.trim() || undefined,
            why: saWhy.trim() || undefined,
          });
          reportSave(next, `已新建域名规则指向 ${formatExitLabel(saTarget)}（草稿）`);
        }
      }

      onUpdated(next);
      resetStandalone();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSaving(false);
    }
  };

  // --- Rules table mutations ---
  const commitRoutes = async (nextRoutes: RouteRule[]) => {
    setSaving(true);
    try {
      const nextPolicy: PolicyDocument = { ...policy, routes: nextRoutes };
      const res = await api.savePolicy(nextPolicy);
      onUpdated(res);
      if (compileError(res)) { flash("warn", draftWarning); return false; }
      return true;
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSaving(false);
    }
  };

  const moveRoute = (from: number, to: number) => {
    if (!canReorder || from < 0 || from >= policy.routes.length || to < 0 || to >= policy.routes.length || from === to) return;
    if (overrideDirty && !confirmDiscard()) return;
    const arr = [...policy.routes];
    const [item] = arr.splice(from, 1);
    arr.splice(to, 0, item);
    void commitRoutes(arr).then(ok => {
      if (ok && pageOf(from, pageSize) !== pageOf(to, pageSize)) jumpToRuleRow(to);
    });
  };

  const deleteRoute = (idx: number) => {
    if (saving || (overrideDirty && !confirmDiscard()) || !window.confirm(`确定删除规则 #${idx + 1}「${policy.routes[idx].tag || getRuleDetail(policy.routes[idx]) || getRuleLabel(policy.routes[idx])} → ${policy.routes[idx].to}」？`)) return;
    const arr = policy.routes.filter((_, i) => i !== idx);
    void commitRoutes(arr);
  };

  const openEditModal = (idx: number, routes = policy.routes) => {
    const r = routes[idx];
    const sList = r.surge?.list;
    setEditIdx(idx);
    setEditDraft({
      to: r.to,
      why: r.why || "",
      tag: r.tag || "",
      domain_suffix: (r.domain_suffix || []).join(", "),
      domain: (r.domain || []).join(", "),
      domain_keyword: (r.domain_keyword || []).join(", "),
      surge_list: Array.isArray(sList) ? sList.join(", ") : sList || "",
    });
  };

  const saveEditModal = async () => {
    if (editIdx === null || !editDraft) return;
    const orig = policy.routes[editIdx];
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

    const nextRoutes = policy.routes.map((r, i) => (i === editIdx ? updated : r));
    if (await commitRoutes(nextRoutes)) { setEditIdx(null); setEditDraft(null); }
  };

  const saveYaml = async () => {
    setSaving(true);
    try {
      const res = await api.saveRawYaml(yamlText);
      onUpdated(res);
      setYamlText(res.raw_yaml);
      reportSave(res, "policy.yaml 草稿已保存");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSaving(false);
    }
  };

  // Plain-language preview text for "调整分流"
  const renderOverridePreview = (): React.ReactNode => {
    if (!testResult || !diagMeta) return null;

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
      const deleteNote = migrateInlinePlan.willDeleteOrig ? "（原组已空将一并删除）" : "";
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
                  ? "#b02a2b"
                  : "var(--primary-fill)"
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

  return (
    <fieldset disabled={saving} className="min-w-0 space-y-3 sm:space-y-4">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg sm:text-xl font-semibold m-0">路由规则工作台</h2>
          <p className="text-xs mt-0.5 m-0" style={{ color: "var(--text-secondary)" }}>
            共 {policy.routes.length} 条规则（固定地区 {data.compile?.stats?.constraints ?? 0} 条）
            {(policy.client_routes?.length || 0) > 0 && ` · ${policy.client_routes!.length} 条设备分流`}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {viewMode === "visual" && (
            <button
              type="button"
              className="pp-btn pp-btn-sm pp-btn-primary"
              aria-expanded={standaloneOpen}
              onClick={standaloneOpen ? closeStandalone : () => setStandaloneOpen(true)}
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
              onClick={() => changeView("visual")}
            >
              <Layers size={13} /> 域名规则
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
                changeView("devices");
              }}
            >
              <Laptop size={13} />
              <span>设备分流（仅网关）</span>
              {(policy.client_routes?.length || 0) > 0 && (
                <span
                  className="px-1.5 py-0 rounded-full text-[10px] font-semibold"
                  style={{
                    background: viewMode === "devices" ? "var(--primary-fill)" : "var(--chip)",
                    color: viewMode === "devices" ? "#ffffff" : "var(--text-secondary)",
                  }}
                >
                  {policy.client_routes!.length}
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
              onClick={() => changeView("yaml")}
            >
              <Code2 size={13} /> YAML 原文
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

      {/* Standalone "+ 新增规则" Panel */}
      {viewMode === "visual" && standaloneOpen && (
        <div
          className="pp-card p-3.5 sm:p-4 space-y-3"
          style={{ borderColor: "var(--accent)" }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-semibold m-0">新增分流规则</h3>
              <div className="inline-flex items-center gap-1">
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
              </div>
            </div>

            <div className="flex items-center gap-3">
              {saMode === "geosite" && (
                <div
                  className="inline-flex flex-wrap items-center gap-1.5 text-[11px]"
                  style={{ color: "var(--text-muted)" }}
                  title={[
                    indexStatus?.geosite_updated_at
                      ? `上次更新：${new Date(indexStatus.geosite_updated_at).toLocaleString("zh-CN", { hour12: false })}`
                      : "",
                    indexStatus?.next_auto_refresh_at
                      ? `下次自动刷新：${new Date(indexStatus.next_auto_refresh_at).toLocaleString("zh-CN", { hour12: false })}`
                      : "",
                  ]
                    .filter(Boolean)
                    .join("\n")}
                >
                  <Database size={12} />
                  <span>
                    规则库：
                    {indexStatus?.geosite_ready
                      ? `${indexStatus.geosite_categories} 个合集 / ${indexStatus.surge_lists} 个 Surge 列表`
                      : indexStatus?.refreshing
                      ? "正在加载索引..."
                      : "未加载"}
                  </span>
                  {indexStatus?.auto_refresh_enabled && (
                    <span className="hidden sm:inline">· 每天 {indexStatus.auto_refresh_time || "04:30"} 自动刷新</span>
                  )}
                  <button
                    type="button"
                    className="inline-flex items-center gap-1 underline cursor-pointer disabled:opacity-50"
                    style={{ color: "var(--accent)" }}
                    disabled={refreshingIndex}
                    onClick={handleRefreshIndex}
                  >
                    <RefreshCw size={11} className={refreshingIndex ? "animate-spin" : ""} />
                    {refreshingIndex ? "刷新中..." : "刷新索引"}
                  </button>
                </div>
              )}

              <button
                type="button"
                className="pp-btn pp-btn-sm"
                onClick={closeStandalone}
              >
                <X size={13} /> 关闭
              </button>
            </div>
          </div>

          <form onChangeCapture={() => setAddDirty(true)} onSubmit={handleStandaloneSubmit} className="space-y-3">
            {saMode === "geosite" ? (
              <>
                <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-end">
                  <div className="sm:col-span-5 relative" ref={dropdownRef} onKeyDown={handleCandidateKey}>
                    <label htmlFor="rules-workbench-saGeosite" className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                      搜索应用分类或域名{indexStatus && `（${indexStatus.geosite_categories} 个合集）`}
                    </label>
                    <div className="flex gap-1">
                      <input id="rules-workbench-saGeosite"
                        className="pp-input flex-1 mono text-xs"
                        placeholder="输入分类或域名"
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
                        className="pp-btn pp-btn-sm"
                        onClick={() => void openGeositePreview(saGeosite)}
                        disabled={!saGeosite.trim() || !indexStatus?.geosite_ready}
                        title="预览该合集包含的真实域名"
                      >
                        <Eye size={14} />
                      </button>
                      <button
                        type="button"
                        className="pp-btn pp-btn-sm"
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
                        className="pp-card absolute left-0 right-0 top-full mt-1 z-40 shadow-xl max-h-72 overflow-y-auto text-xs p-1.5 space-y-1.5"
                        style={{ borderColor: "var(--accent)" }}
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
                                    data-candidate onClick={() => { setAddDirty(true); selectStandaloneSuggestion(item); }}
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
                                    data-candidate onClick={() => { setAddDirty(true); selectStandaloneSuggestion(item); }}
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
                                  : "规则库索引尚未就绪，请点击右上角「刷新索引」"}
                              </div>
                            )}
                          </>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="sm:col-span-4">
                    <label htmlFor="rules-workbench-saSurgeList" className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                      Surge 对应列表（自动配对，可手填）
                    </label>
                    <div className="flex gap-1">
                      <input id="rules-workbench-saSurgeList"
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
                        className="pp-btn pp-btn-sm"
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
                    <label htmlFor="rules-workbench-saWhy" className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                      备注（可选）
                    </label>
                    <input id="rules-workbench-saWhy"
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
                  {renderExitPills(saTarget, value => { setSaTarget(value); setAddDirty(true); })}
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
                    className="pp-btn pp-btn-sm pp-btn-primary"
                    disabled={saving || !saGeosite.trim()}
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
                      <label htmlFor="rules-workbench-saDomainInput" className="block text-[11px]" style={{ color: "var(--text-secondary)" }}>
                        目标域名（支持逗号批量，可直接编辑或提级到上级域名）
                      </label>
                      <input id="rules-workbench-saDomainInput"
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
                      <label htmlFor="rules-workbench-saMatchType" className="block text-[11px]" style={{ color: "var(--text-secondary)" }}>
                        匹配粒度
                      </label>
                      <select id="rules-workbench-saMatchType"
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
                              if (!c.isOriginal && !window.confirm("扩大匹配范围至 " + c.domain + " 及全部子域名？")) return;
                              setAddDirty(true);
                              setSaDomainInput(c.domain);
                              if (!c.isOriginal && saMatchType === "domain") {
                                setSaMatchType("domain_suffix");
                              }
                            }}
                            className="inline-flex items-center px-2 py-0.5 rounded-full mono cursor-pointer transition"
                            style={{
                              background: active ? "var(--primary-fill)" : "var(--surface-2)",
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
                  {renderExitPills(saTarget, value => { setSaTarget(value); setAddDirty(true); })}
                </div>

                {saAdvOpen && (
                  <div
                    className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 p-2.5 rounded-lg text-xs"
                    style={{ background: "var(--surface-2)", border: "1px dashed var(--border)" }}
                  >
                    <div>
                      <label htmlFor="rules-workbench-saWriteMode" className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                        写入方式
                      </label>
                      <select id="rules-workbench-saWriteMode"
                        className="pp-input w-full text-xs"
                        value={saWriteMode}
                        onChange={(e) => setSaWriteMode(e.target.value as WriteMode)}
                      >
                        <option value="auto">自动（优先合并已有组）</option>
                        <option value="new_inline">强制新建独立规则</option>
                      </select>
                    </div>
                    <div>
                      <label htmlFor="rules-workbench-saNewTag" className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                        自定义 tag（可选）
                      </label>
                      <input id="rules-workbench-saNewTag"
                        className="pp-input w-full mono text-xs"
                        placeholder="user-custom"
                        value={saNewTag}
                        onChange={(e) => setSaNewTag(e.target.value)}
                      />
                    </div>
                    <div>
                      <label htmlFor="rules-workbench-saWhy-2" className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                        备注（可选）
                      </label>
                      <input id="rules-workbench-saWhy-2"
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
                    className="pp-btn pp-btn-sm pp-btn-primary"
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

      {/* Primary Card: Focused Route Diagnostics (domain rules only) */}
      {viewMode === "visual" && (
      <div className="pp-card p-3 sm:p-4 space-y-3">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runDomainTest(domainInput, false);
          }}
          className="flex gap-2 items-stretch"
        >
          <div className="relative flex-1 flex items-center">
            <Search
              size={15}
              className="absolute left-3 pointer-events-none"
              style={{ color: "var(--text-muted)" }}
            />
            <input aria-label="测试域名"
              type="text"
              className="pp-input w-full !pl-9 !py-2 mono text-xs sm:text-[13px]"
              placeholder="输入域名或粘贴 URL，查看实际路由路径..."
              value={domainInput}
              onChange={(e) => {
                if (overrideDirty && !confirmDiscard()) return;
                invalidateTest();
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
        </form>

        {/* Diagnosis Result Card */}
        {testResult && diagMeta && (
          <div
            className="rounded-xl overflow-hidden text-xs"
            style={{
              background: "var(--surface-2)",
              border: `1px solid ${diagMeta.isFinal ? "var(--warning)" : "var(--border)"}`,
            }}
          >
            {/* Verdict Header */}
            <div className="p-3.5 pb-3 flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 space-y-1.5">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="mono font-semibold text-[15px]" style={{ color: "var(--text-primary)" }}>
                    {testResult.domain}
                  </span>

                  {diagMeta.isFinal ? (
                    <span
                      className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold"
                      style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                    >
                      命中兜底
                    </span>
                  ) : diagMeta.isCatchAll ? (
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
                  {diagMeta.matched && diagMeta.matchedIdx !== null ? (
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
                        #{diagMeta.matchedIdx + 1} {diagMeta.matched.ident}
                      </span>
                      <span style={{ color: "var(--accent)" }}>↓ 定位</span>
                    </button>
                  ) : (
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
                  )}

                  <span
                    className="px-1.5 py-0.5 rounded text-[11px] font-medium"
                    style={{
                      background: testResult.index_backed ? "var(--good-soft)" : "var(--warning-soft)",
                      color: testResult.index_backed ? "var(--good-ink)" : "var(--warning-ink)",
                    }}
                  >
                    {testResult.index_backed ? "规则库实测" : "静态估算"}
                  </span>

                  <span className="break-all">{testResult.match_detail}</span>
                </div>
              </div>

              {/* Single action toggle button */}
              <button
                type="button"
                className="pp-btn pp-btn-sm shrink-0"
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
                aria-expanded={overrideOpen}
                onClick={overrideOpen ? closeOverride : () => setOverrideOpen(true)}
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
            </div>

            {/* Visual Route Flow Strip + Compact 3-Client Consistency */}
            <div
              className="mx-3.5 mb-3 px-3 py-2.5 rounded-lg flex flex-wrap items-center justify-between gap-2.5"
              style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
            >
              <div className="flex flex-wrap items-center gap-1.5">
                {testResult.chain.map((step, i) => {
                  const isLast = i === testResult.chain.length - 1;
                  const isReject = isLast && step === "REJECT";
                  const label = getChainStepLabel(
                    step,
                    i,
                    testResult.chain.length,
                    diagMeta.isFinal,
                    sceneNames,
                    regionNames
                  );
                  const backupNote = isLast ? testResult.per_client.singbox.note : "";

                  const nodeBg = isLast
                    ? isReject
                      ? "var(--critical-soft)"
                      : diagMeta.isFinal
                      ? "var(--warning-soft)"
                      : "var(--accent-soft)"
                    : "var(--surface-2)";
                  const nodeBorder = isLast
                    ? isReject
                      ? "var(--critical)"
                      : diagMeta.isFinal
                      ? "var(--warning)"
                      : "var(--accent)"
                    : "var(--border)";
                  const valColor = isLast
                    ? isReject
                      ? "var(--critical-ink)"
                      : diagMeta.isFinal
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

              {diagMeta.allClientsConsistent ? (
                <div className="flex items-center gap-1.5 flex-wrap">
                  <span className="text-[11px] font-semibold inline-flex items-center gap-1" style={{ color: "var(--good-ink)" }}>
                    三端一致 <Check size={12} strokeWidth={2.8} />
                  </span>
                  {(["singbox", "clash", "surge"] as const).map((cli) => {
                    const res = testResult.per_client[cli];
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
                  <AlertTriangle size={11} /> 三端存在差异
                </span>
              )}
            </div>

            {/* Auto-expanded 3-Column Comparison when clients differ or any client is not ok */}
            {!diagMeta.allClientsConsistent && (
              <div className="mx-3.5 mb-3 grid grid-cols-1 sm:grid-cols-3 gap-2">
                {(["singbox", "clash", "surge"] as const).map((cli) => {
                  const res = testResult.per_client[cli];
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
                        <div className="font-medium truncate">{res.exit}</div>
                        {res.note && (
                          <div className="text-[11px] truncate" style={{ color: "var(--text-muted)" }} title={res.note}>
                            {res.note}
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
            {testResult.index_backed && (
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
                            item.in_policy
                              ? `已在策略 #${(item.route_index ?? 0) + 1}，点击定位`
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
                    公开规则库未收录该专属服务，可直接按域名调整分流。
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

        {/* Progressive Smart "调整分流" Panel */}
        {testResult && diagMeta && overrideOpen && (
          <div onChangeCapture={() => setOverrideDirty(true)}
            className="rounded-xl p-3.5 sm:p-4 space-y-3.5 text-xs"
            style={{
              background: "var(--surface-1)",
              border: "1px solid var(--accent)",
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
                onClick={closeOverride}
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
                      className="text-[11px] underline cursor-pointer"
                      style={{ color: "var(--accent)" }}
                      onClick={() => { setOverrideDirty(true); setOverrideScope("edit_matched_rule"); }}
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
                    onClick={() => { setOverrideDirty(true); setOverrideScope("override_domain"); }}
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
                      {diagMeta.origInlineRemaining === 0 ? "（移除后原组为空将自动删除）" : ""}，避免冲突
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
                      该组内全部 {countInlineEntries(diagMeta.matchedRoute)} 条规则一起切换至新出口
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
                    <label htmlFor="rules-workbench-overrideDomain" className="block text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                      目标域名（可直接编辑或点击下方提级）
                    </label>
                    <input id="rules-workbench-overrideDomain"
                      className="pp-input w-full mono text-xs"
                      placeholder="例如 b.com"
                      value={overrideDomain}
                      onChange={(e) => setOverrideDomain(e.target.value)}
                    />
                  </div>
                  <div className="sm:col-span-5 space-y-1">
                    <label htmlFor="rules-workbench-overrideMatchType" className="block text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                      匹配粒度
                    </label>
                    <select id="rules-workbench-overrideMatchType"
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
                            if (!c.isOriginal && !window.confirm("扩大匹配范围至 " + c.domain + " 及全部子域名？")) return;
                            setOverrideDirty(true);
                            setOverrideDomain(c.domain);
                            if (!c.isOriginal && overrideMatchType === "domain") {
                              setOverrideMatchType("domain_suffix");
                            }
                          }}
                          className="inline-flex items-center px-2 py-0.5 rounded-full mono cursor-pointer transition"
                          style={{
                            background: active ? "var(--primary-fill)" : "var(--surface-1)",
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
                            {overrideDomainHint.matched_rule ? (
                              <strong className="mono">
                                #{overrideDomainHint.matched_rule.index + 1} {overrideDomainHint.matched_rule.ident} →{" "}
                                {overrideDomainHint.matched_rule.to}
                              </strong>
                            ) : (
                              <strong>兜底 {overrideDomainHint.default_exit}</strong>
                            )}
                          </span>
                          {(overrideDomainHint.matching_rulesets?.specific || [])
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
                value => { setOverrideTarget(value); setOverrideDirty(true); },
                diagMeta.matched && !diagMeta.isCatchAll ? diagMeta.matched.to : undefined
              )}
            </div>

            {/* Collapsible Advanced Options */}
            {overrideAdvOpen && (
              <div
                className="p-3 rounded-lg space-y-2.5 text-xs"
                style={{ background: "var(--surface-2)", border: "1px dashed var(--border)" }}
              >
                {(overrideScope === "override_domain" || overrideScope === "migrate_inline") && (
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                    <div>
                      <label htmlFor="rules-workbench-overrideWriteMode" className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                        写入方式
                      </label>
                      <select id="rules-workbench-overrideWriteMode"
                        className="pp-input w-full text-xs"
                        value={overrideWriteMode}
                        onChange={(e) => setOverrideWriteMode(e.target.value as WriteMode)}
                      >
                        <option value="auto">自动（优先合并已有组）</option>
                        <option value="new_inline">强制新建独立规则</option>
                      </select>
                    </div>
                    <div>
                      <label htmlFor="rules-workbench-overrideNewTag" className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                        自定义 tag（可选）
                      </label>
                      <input id="rules-workbench-overrideNewTag"
                        className="pp-input w-full mono text-xs"
                        placeholder="新建规则时生效"
                        value={overrideNewTag}
                        onChange={(e) => setOverrideNewTag(e.target.value)}
                      />
                    </div>
                    <div>
                      <label htmlFor="rules-workbench-overrideWhy" className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                        备注（可选）
                      </label>
                      <input id="rules-workbench-overrideWhy"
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
                        <label htmlFor="rules-workbench-overrideSurgeList" className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                          Surge list（自动配对，可手填）
                        </label>
                        <div className="flex gap-1">
                          <input id="rules-workbench-overrideSurgeList"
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
                            className="pp-btn pp-btn-sm"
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
                            className="pp-btn pp-btn-sm"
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
                        <label htmlFor="rules-workbench-overrideWhy-2" className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                          备注（可选）
                        </label>
                        <input id="rules-workbench-overrideWhy-2"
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
                    <label htmlFor="rules-workbench-overrideWhy-3" className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                      备注（可选）
                    </label>
                    <input id="rules-workbench-overrideWhy-3"
                      className="pp-input w-full text-xs"
                      placeholder="记录修改原因"
                      value={overrideWhy}
                      onChange={(e) => setOverrideWhy(e.target.value)}
                    />
                  </div>
                )}
              </div>
            )}

            {/* REJECT Warning */}
            {overrideTarget === "REJECT" && (
              <div
                className="flex items-center gap-1.5 text-xs px-2.5 py-2 rounded-lg"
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
                className="pp-btn pp-btn-sm pp-btn-primary shrink-0"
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
        />
      ) : viewMode === "yaml" ? (
        <div className="pp-card p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs" style={{ color: "var(--text-secondary)" }}>
              <span className="mono">policy.yaml</span> 草稿
            </span>
            <div className="flex gap-2">
              <button className="pp-btn" onClick={() => setYamlText(data.raw_yaml)} disabled={yamlText === data.raw_yaml}>
                撤销修改
              </button>
              <button className="pp-btn pp-btn-primary" onClick={saveYaml} disabled={saving}>
                保存 YAML 草稿
              </button>
            </div>
          </div>
          <textarea
            className="pp-input w-full mono text-xs leading-relaxed"
            style={{ minHeight: "520px", resize: "vertical" }}
            value={yamlText}
            aria-label="policy.yaml 原文" disabled={saving} onChange={(e) => setYamlText(e.target.value)}
            spellCheck={false}
          />
        </div>
      ) : (
        <div className="pp-card">
          <div
            className="sticky top-14 z-10 rounded-t-xl p-3 pp-toolbar justify-between"
            style={{ borderBottom: "1px solid var(--border)", background: "var(--surface-1)" }}
          >
            <div className="relative flex-1 min-w-[180px] max-w-sm">
              <Search size={14} className="absolute left-2.5 top-2.5" style={{ color: "var(--text-muted)" }} />
              <input aria-label="筛选路由规则"
                className="pp-input w-full !pl-8 text-xs"
                placeholder="筛选规则名、域名、出口或备注..."
                value={search}
                onChange={(e) => { setPage(1); setSearch(e.target.value); }}
              />
            </div>

            <div className="flex flex-wrap gap-1">
              {(
                [
                  ["all", "全部"],
                  ["inline", "自定义域名"],
                  ["geosite", "Geosite"],
                  ["geoip", "IP / Custom"],
                  ["constraint", "固定地区"],
                  ["conflict", `冲突/告警 (${data.conflicts.length})`],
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
                  aria-pressed={filterKind === k} onClick={() => { setFilterKind(k); setPage(1); }}
                >
                  {label}
                </button>
              ))}
            </div>
            <div className="pp-toolbar w-full pp-subtle">
              <span aria-live="polite">匹配 {filteredRoutes.length} / {indexed.length} 条</span>
              <button className="pp-btn pp-btn-sm" disabled={!search && filterKind === "all"} onClick={clearFilters}>清空筛选</button>
              {conflictIndices.length > 0 && <select className="pp-input" aria-label="定位冲突" value=""
                onChange={e => jumpToRuleRow(Number(e.target.value))}>
                <option value="" disabled>定位冲突</option>
                {conflictIndices.map(i => <option key={i} value={i}>#{i + 1} {getRuleLabel(policy.routes[i])}</option>)}
              </select>}
              <span>{canReorder ? "按全局顺序编号，上下移可跨页" : "筛选或保存期间不可调整顺序"}</span>
              <div className="pp-toolbar sm:ml-auto">
                <select aria-label="每页规则数" className="pp-input" value={pageSize}
                  onChange={e => { setPage(pageOf(visible.start, +e.target.value)); setPageSize(+e.target.value); }}>
                  {[50, 100].map(size => <option key={size} value={size}>{size} 条/页</option>)}
                </select>
                <button className="pp-btn pp-btn-sm" disabled={visible.page <= 1} onClick={() => setPage(visible.page - 1)}>上一页</button>
                <span>{visible.page} / {visible.pages}</span>
                <button className="pp-btn pp-btn-sm" disabled={visible.page >= visible.pages} onClick={() => setPage(visible.page + 1)}>下一页</button>
              </div>
            </div>
          </div>
          <div ref={tableRef} className="overflow-auto max-h-[62dvh]">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead className="pp-list-head">
                <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--text-secondary)" }}>
                  <th className="py-2.5 px-3 text-xs font-semibold w-14">顺序</th>
                  <th className="py-2.5 px-3 text-xs font-semibold">规则 / 匹配内容</th>
                  <th className="py-2.5 px-3 text-xs font-semibold w-24">类型</th>
                  <th className="py-2.5 px-3 text-xs font-semibold w-40">出口目标</th>
                  <th className="py-2.5 px-3 text-xs font-semibold w-28">Surge 来源</th>
                  <th className="py-2.5 px-3 text-xs font-semibold w-36 text-right">操作</th>
                </tr>
              </thead>
              <tbody>
                {visible.rows.map(({ rule, index, kind, conflicts }) => {
                  const isConstraint = regionNames.has(rule.to);
                  const meta = data.route_meta?.[index];

                  const isHighlighted = highlightedTarget === index;
                  return (
                    <tr
                      data-rule-index={index}
                      key={index}
                      ref={(el) => {
                        if (el) rowRefs.current.set(index, el);
                        else rowRefs.current.delete(index);
                      }}
                      draggable={canReorder}
                      onDragEnd={() => setDragIdx(null)}
                      onDragStart={() => { if (canReorder) setDragIdx(index); }}
                      onDragOver={(e) => {
                        if (canReorder) e.preventDefault();
                      }}
                      onDrop={() => {
                        if (canReorder && dragIdx !== null && dragIdx !== index) {
                          moveRoute(dragIdx, index);
                        }
                        setDragIdx(null);
                      }}
                      className="transition-colors duration-300"
                      style={{
                        borderBottom: "1px solid var(--grid)",
                        background: isHighlighted
                          ? "var(--accent-soft)"
                          : conflicts.some((c) => c.severity === "error")
                          ? "var(--critical-soft)"
                          : conflicts.length > 0
                          ? "var(--warning-soft)"
                          : undefined,
                        borderLeft: isHighlighted ? "3px solid var(--accent)" : undefined,
                      }}
                    >
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="flex items-center gap-1 text-xs" style={{ color: "var(--text-muted)" }}>
                          {canReorder && <GripVertical size={13} className="cursor-grab" />}
                          <span className="mono">{index + 1}</span>
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-medium mono text-xs">{getRuleLabel(rule)}</span>
                          {rule.why && (
                            <span className="text-xs" style={{ color: "var(--text-muted)" }}>
                              · {rule.why}
                            </span>
                          )}
                        </div>
                        {getRuleDetail(rule) && (
                          <div className="text-[11px] mono mt-0.5 truncate max-w-md" style={{ color: "var(--text-secondary)" }}>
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
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className="pp-chip mono text-[11px]">{kind}</span>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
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
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <StatusBadge
                          state={meta?.surge_ok ? "ok" : "error"}
                          label={meta?.surge_ok ? "已覆盖" : "缺失"}
                        />
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap text-right">
                        <div className="inline-flex items-center gap-1">
                          {kind === "geosite" && rule.geosite && indexStatus?.geosite_ready && (
                            <button
                              type="button"
                              className="pp-btn pp-btn-icon"
                              title={`预览 ${rule.geosite} 内容`}
                              onClick={() => void openGeositePreview(rule.geosite as string)}
                            >
                              <Eye size={13} />
                            </button>
                          )}
                          <button
                            type="button"
                            className="pp-btn pp-btn-icon"
                            title="上移"
                            disabled={index === 0 || !canReorder}
                            onClick={() => moveRoute(index, index - 1)}
                          >
                            <ArrowUp size={13} />
                          </button>
                          <button
                            type="button"
                            className="pp-btn pp-btn-icon"
                            title="下移"
                            disabled={index === policy.routes.length - 1 || !canReorder}
                            onClick={() => moveRoute(index, index + 1)}
                          >
                            <ArrowDown size={13} />
                          </button>
                          <button
                            type="button"
                            className="pp-btn pp-btn-icon"
                            title="编辑" disabled={saving}
                            onClick={() => openEditModal(index)}
                          >
                            <Pencil size={13} />
                          </button>
                          <button
                            type="button"
                            className="pp-btn pp-btn-icon pp-btn-danger"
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
                {filteredRoutes.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-xs" style={{ color: "var(--text-muted)" }}>
                      {indexed.length ? "没有匹配的路由规则，请调整筛选条件" : "草稿尚无域名规则，请新增规则"}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <div
            ref={finalRowRef}
            className="px-4 py-2.5 flex items-center justify-between text-xs transition-colors duration-300"
            style={{
              background: highlightedTarget === "final" ? "var(--warning-soft)" : "var(--surface-2)",
              borderTop: "1px solid var(--border)",
              borderLeft: highlightedTarget === "final" ? "3px solid var(--warning)" : undefined,
            }}
          >
            <span style={{ color: "var(--text-secondary)" }}>兜底规则（FINAL）</span>
            <span className="pp-chip pp-chip-scene">{policy.final}</span>
          </div>
        </div>
      )}

      {/* Geosite Content Preview Modal */}
      <Modal
        dirty={false} open={previewOpen}
        title={`规则合集内容预览 · geosite:${previewCategory}`}
        onClose={() => setPreviewOpen(false)}
        maxWidth="max-w-2xl"
      >
        <div className="space-y-3 text-xs">
          <div className="flex gap-2">
            <input aria-label="筛选规则集"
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
      <Modal
        busy={saving} open={editIdx !== null && editDraft !== null}
        title={editIdx !== null ? `编辑规则 #${editIdx + 1} · ${getRuleLabel(policy.routes[editIdx])}` : ""}
        onClose={() => {
          setEditIdx(null);
          setEditDraft(null);
        }}
      >
        {compileError(data) && <p className="pp-error" role="alert">{compileError(data)}</p>}
        {editIdx !== null && editDraft && (
          <div className="space-y-3 text-xs">
            <div>
              <label htmlFor="rules-workbench-editDraft-to" className="block mb-1 font-medium">出口目标 (to)</label>
              <select id="rules-workbench-editDraft-to"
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
              <label htmlFor="rules-workbench-editDraft-why" className="block mb-1 font-medium">备注 (why)</label>
              <input id="rules-workbench-editDraft-why"
                className="pp-input w-full"
                value={editDraft.why}
                onChange={(e) => setEditDraft({ ...editDraft, why: e.target.value })}
              />
            </div>

            {getRuleKind(policy.routes[editIdx]) === "inline" ? (
              <>
                <div>
                  <label htmlFor="rules-workbench-editDraft-tag" className="block mb-1 font-medium">标签 (tag)</label>
                  <input id="rules-workbench-editDraft-tag"
                    className="pp-input w-full mono"
                    value={editDraft.tag}
                    onChange={(e) => setEditDraft({ ...editDraft, tag: e.target.value })}
                  />
                </div>
                <div>
                  <label htmlFor="rules-workbench-editDraft-domain_suffix" className="block mb-1 font-medium">domain_suffix（逗号或换行分隔）</label>
                  <textarea id="rules-workbench-editDraft-domain_suffix"
                    className="pp-input w-full mono"
                    rows={3}
                    value={editDraft.domain_suffix}
                    onChange={(e) => setEditDraft({ ...editDraft, domain_suffix: e.target.value })}
                  />
                </div>
                <div>
                  <label htmlFor="rules-workbench-editDraft-domain" className="block mb-1 font-medium">domain（精确域名）</label>
                  <input id="rules-workbench-editDraft-domain"
                    className="pp-input w-full mono"
                    value={editDraft.domain}
                    onChange={(e) => setEditDraft({ ...editDraft, domain: e.target.value })}
                  />
                </div>
                <div>
                  <label htmlFor="rules-workbench-editDraft-domain_keyword" className="block mb-1 font-medium">domain_keyword（关键词）</label>
                  <input id="rules-workbench-editDraft-domain_keyword"
                    className="pp-input w-full mono"
                    value={editDraft.domain_keyword}
                    onChange={(e) => setEditDraft({ ...editDraft, domain_keyword: e.target.value })}
                  />
                </div>
              </>
            ) : (
              <div>
                <label htmlFor="rules-workbench-editDraft-surge_list" className="block mb-1 font-medium">Surge blackmatrix7 列表名（逗号分隔，留空使用默认映射）</label>
                <input id="rules-workbench-editDraft-surge_list"
                  className="pp-input w-full mono"
                  placeholder="输入列表名，多个用逗号分隔"
                  value={editDraft.surge_list}
                  onChange={(e) => setEditDraft({ ...editDraft, surge_list: e.target.value })}
                />
              </div>
            )}

            <div className="flex justify-end gap-2 pt-2">
              <button data-dialog-cancel
                type="button"
                className="pp-btn"
                onClick={() => {
                  setEditIdx(null);
                  setEditDraft(null);
                }}
              >
                取消
              </button>
              <button type="button" className="pp-btn pp-btn-primary" disabled={saving} onClick={saveEditModal}>
                保存修改
              </button>
            </div>
          </div>
        )}
      </Modal>
    </fieldset>
  );
}
