import type {
  DiagnosticsPolicy,
  DomainMatch,
  DomainTestClients,
  DomainTestDecision,
  DomainTestResponse,
  MatchingRulesetItem,
  PolicyDocument,
  RouteRule,
  RuleSource,
} from "../types";

export type DecisionTone = "good" | "warning" | "neutral";
export type InlineMatchField = "domain" | "domain_suffix" | "domain_keyword";
export type OverrideActionScope =
  | "edit_matched_rule"
  | "override_domain"
  | "add_geosite"
  | "migrate_inline";

export const VISUAL_WRITE_DIRTY_YAML_MESSAGE =
  "YAML 编辑器存在未保存修改，请先保存或撤销 YAML 改动后再执行可视化写入";

export interface DecisionMeta {
  decision: DomainTestDecision;
  label: string;
  shortLabel: string;
  tone: DecisionTone;
  isMatched: boolean;
  isConditional: boolean;
  isUncertain: boolean;
  isFinal: boolean;
  source: RuleSource | null;
  sourceBadge: string;
  isEditablePanelMatch: boolean;
  isNonPanelMatch: boolean;
  canAdjustPanel: boolean;
  hasPrecedingConditions: boolean;
  possibleFinal: string;
  possibleFinalChain: string[];
}

const VALID_DECISIONS = new Set<DomainTestDecision>(["matched", "conditional", "uncertain", "final"]);
const VALID_SOURCES = new Set<RuleSource>(["panel", "native", "overlay", "builtin"]);

export function isClientRouteMatch(rule: DomainMatch | null | undefined): boolean {
  return Boolean(rule && rule.kind === "client_route");
}

export function isClientRoutePrecedingCondition(
  res: Partial<DomainTestResponse> | null | undefined
): boolean {
  const pc = res?.preceding_conditions;
  if (!pc || pc.count <= 0) return false;
  if (pc.first_source !== "builtin") return false;
  return Boolean(
    pc.first_reason?.includes("设备分流") ||
      pc.reasons?.some((r) => r.includes("设备分流"))
  );
}

export function getEffectiveRuleSource(rule: DomainMatch | null | undefined): RuleSource | null {
  if (!rule) return null;
  if (rule.source && VALID_SOURCES.has(rule.source)) {
    return rule.source;
  }
  if (typeof rule.index === "number" && Number.isInteger(rule.index) && rule.index >= 0) {
    return "panel";
  }
  return null;
}

export function isEditablePanelRuleMatch(rule: DomainMatch | null | undefined): boolean {
  if (!rule) return false;
  if (typeof rule.index !== "number" || !Number.isInteger(rule.index) || rule.index < 0) {
    return false;
  }
  if (rule.source === undefined || rule.source === ("" as RuleSource)) {
    return true;
  }
  return rule.source === "panel";
}

export function resolveDomainDecision(
  res: Partial<DomainTestResponse> | null | undefined
): DomainTestDecision {
  if (res?.decision && VALID_DECISIONS.has(res.decision)) {
    return res.decision;
  }
  const precedingCount = res?.preceding_conditions?.count ?? 0;
  if (res?.matched_rule) {
    return precedingCount > 0 ? "conditional" : "matched";
  }
  if (res?.is_final_fallback === true) {
    return "final";
  }
  if (res?.is_final_fallback === false) {
    return "uncertain";
  }
  if (
    precedingCount > 0 ||
    res?.match_confidence === "unknown" ||
    Boolean(res?.possible_final)
  ) {
    return "uncertain";
  }
  return res?.target ? "final" : "uncertain";
}

export function formatRuleSourceBadge(rule: DomainMatch | null | undefined): string {
  if (!rule) return "";
  if (isClientRouteMatch(rule)) return "设备分流";
  const source = getEffectiveRuleSource(rule);
  if (!source) return "";
  const sourceIndex =
    typeof rule.source_index === "number" && Number.isInteger(rule.source_index) && rule.source_index >= 0
      ? rule.source_index
      : -1;
  const panelIndex =
    sourceIndex >= 0
      ? sourceIndex
      : typeof rule.index === "number" && Number.isInteger(rule.index) && rule.index >= 0
        ? rule.index
        : -1;

  switch (source) {
    case "native":
      return sourceIndex >= 0 ? `原生 #${sourceIndex + 1}` : "原生规则";
    case "panel":
      return panelIndex >= 0 ? `面板 #${panelIndex + 1}` : "面板规则";
    case "overlay":
      return sourceIndex >= 0 ? `Overlay #${sourceIndex + 1}` : "Overlay";
    case "builtin":
      return "内置守卫";
    default:
      return "";
  }
}

export function getClientsMap(
  res: Partial<DomainTestResponse> | null | undefined
): DomainTestClients | null {
  return res?.clients ?? res?.per_client ?? null;
}

export function formatPrecedingSummary(
  res: Partial<DomainTestResponse> | null | undefined
): string {
  const decision = resolveDomainDecision(res);
  if (decision !== "conditional" && decision !== "uncertain") {
    return "";
  }
  const pc = res?.preceding_conditions;
  if (pc && pc.count > 0) {
    const first = pc.first_reason?.trim() || pc.reasons?.find((r) => r.trim())?.trim() || "";
    if (first) {
      return pc.count > 1
        ? `${first} 等 ${pc.count} 条前置条件规则可能先拦截`
        : `${first}，可能先拦截`;
    }
    return `前面存在 ${pc.count} 条非域名或未展开条件规则，可能先拦截`;
  }
  const clients = getClientsMap(res);
  const singboxWarn = clients?.singbox?.warn?.trim();
  if (singboxWarn) {
    return singboxWarn;
  }
  return decision === "uncertain"
    ? "前面存在非域名或未展开条件规则，无法仅凭域名确定命中"
    : "前面存在条件规则，实际命中可能被优先拦截";
}

export function countNativeRouteRules(
  policy: Pick<PolicyDocument, "route"> | { route?: { rules?: unknown } } | null | undefined
): number {
  return Array.isArray(policy?.route?.rules) ? policy.route.rules.length : 0;
}

export function canAdjustPanelRouting(
  res: Partial<DomainTestResponse> | null | undefined
): boolean {
  const decision = resolveDomainDecision(res);
  if (decision === "final") return true;
  if (decision === "uncertain") return false;
  return isEditablePanelRuleMatch(res?.matched_rule);
}

export function areClientsConsistent(
  res: Partial<DomainTestResponse> | null | undefined
): boolean {
  const decision = resolveDomainDecision(res);
  if (decision === "uncertain" || decision === "conditional") {
    return false;
  }
  if (isClientRouteMatch(res?.matched_rule)) {
    return false;
  }
  const clients = getClientsMap(res);
  if (!clients?.singbox || !clients?.clash || !clients?.surge) {
    return false;
  }
  const { singbox, clash, surge } = clients;
  if (singbox.warn && singbox.warn.trim()) {
    return false;
  }
  return (
    singbox.status === "ok" &&
    clash.status === "ok" &&
    surge.status === "ok" &&
    Boolean(singbox.exit) &&
    singbox.exit === clash.exit &&
    clash.exit === surge.exit
  );
}

export function formatMatchEvidenceLabel(
  res: Partial<DomainTestResponse> | null | undefined
): string {
  const decision = resolveDomainDecision(res);
  if (decision === "uncertain") return "存在前置条件";
  if (res?.index_backed) return "规则库索引命中";
  if (res?.match_confidence === "exact") return "规则精确命中";
  if (decision === "final") return "静态推演";
  return "静态估算";
}

export function getDisplayChain(
  res: Partial<DomainTestResponse> | null | undefined
): string[] {
  const decision = resolveDomainDecision(res);
  if (decision === "uncertain") {
    return [];
  }
  if (Array.isArray(res?.chain) && res.chain.length > 0) {
    return res.chain;
  }
  if (res?.target) {
    return [res.target];
  }
  if (res?.default_exit) {
    return [res.default_exit];
  }
  return [];
}

export function getDecisionMeta(
  res: Partial<DomainTestResponse> | null | undefined
): DecisionMeta {
  const decision = resolveDomainDecision(res);
  const rule = res?.matched_rule ?? null;
  const source = getEffectiveRuleSource(rule);
  const isEditablePanelMatch = isEditablePanelRuleMatch(rule);
  const isNonPanelMatch = Boolean(rule) && !isEditablePanelMatch;
  const canAdjustPanel = canAdjustPanelRouting(res);
  const hasPrecedingConditions =
    decision === "conditional" ||
    decision === "uncertain" ||
    (res?.preceding_conditions?.count ?? 0) > 0;
  const possibleFinal = (res?.possible_final || "").trim();
  const possibleFinalChain = Array.isArray(res?.possible_final_chain)
    ? res.possible_final_chain.filter(Boolean)
    : [];

  let label = "已命中规则";
  let shortLabel = "命中";
  let tone: DecisionTone = "good";

  if (decision === "conditional") {
    label = "条件候选命中";
    shortLabel = "条件命中";
    tone = "warning";
  } else if (decision === "uncertain") {
    label = "无法仅凭域名确定";
    shortLabel = "无法确定";
    tone = "warning";
  } else if (decision === "final") {
    label = "兜底命中";
    shortLabel = "兜底";
    tone = "warning";
  }

  return {
    decision,
    label,
    shortLabel,
    tone,
    isMatched: decision === "matched",
    isConditional: decision === "conditional",
    isUncertain: decision === "uncertain",
    isFinal: decision === "final",
    source,
    sourceBadge: formatRuleSourceBadge(rule),
    isEditablePanelMatch,
    isNonPanelMatch,
    canAdjustPanel,
    hasPrecedingConditions,
    possibleFinal,
    possibleFinalChain,
  };
}

const ROUTE_METADATA_KEYS = new Set(["tag", "to", "why", "surge"]);
const INLINE_DOMAIN_FIELDS: readonly InlineMatchField[] = [
  "domain",
  "domain_suffix",
  "domain_keyword",
];
const INLINE_DOMAIN_FIELD_SET = new Set<string>(INLINE_DOMAIN_FIELDS);

export function normalizePanelRoutes(
  policy: Pick<PolicyDocument, "routes"> | { routes?: unknown } | null | undefined
): RouteRule[] {
  return Array.isArray(policy?.routes) ? (policy.routes as RouteRule[]) : [];
}

export function normalizeMatchDetailText(detail: string | null | undefined): string {
  if (!detail) return "";
  return detail.replace(/规则库实测/g, "规则库索引命中").replace(/实测命中/g, "索引命中");
}

export function normalizeDomainHost(value: string | null | undefined): string {
  let s = (value || "").trim().toLowerCase();
  if (!s) return "";
  s = s.replace(/^https?:\/\//i, "");
  s = s.split(/[/?#]/)[0] || "";
  if (s.includes(":") && !s.includes("[") && !s.includes("]")) {
    const parts = s.split(":");
    if (parts.length === 2 && /^\d+$/.test(parts[1])) {
      s = parts[0];
    }
  }
  return s.replace(/^\*\./, "").replace(/^\.+/, "").replace(/\.+$/, "");
}

function isDomainAncestorOrSame(candidate: string, original: string): boolean {
  const c = normalizeDomainHost(candidate);
  const o = normalizeDomainHost(original);
  if (!c || !o) return false;
  return o === c || o.endsWith(`.${c}`);
}

function normalizeInlineEntry(field: InlineMatchField, value: string): string {
  const trimmed = value.trim().toLowerCase();
  if (field === "domain_keyword") return trimmed;
  return trimmed.replace(/^\.+/, "").replace(/\.+$/, "");
}

function hasTruthyMatcherValue(value: unknown): boolean {
  if (value === null || value === undefined || value === false) return false;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === "string") return value.trim().length > 0;
  if (typeof value === "number") return Number.isFinite(value);
  if (typeof value === "boolean") return value;
  if (typeof value === "object") return Object.keys(value as Record<string, unknown>).length > 0;
  return false;
}

export function hasNonDomainMatchers(
  rule: RouteRule | Record<string, unknown> | null | undefined
): boolean {
  if (!rule || typeof rule !== "object") return false;
  for (const [key, value] of Object.entries(rule)) {
    if (ROUTE_METADATA_KEYS.has(key) || INLINE_DOMAIN_FIELD_SET.has(key)) continue;
    if (hasTruthyMatcherValue(value)) return true;
  }
  return false;
}

export function countInlineDomainEntries(rule: RouteRule | null | undefined): number {
  if (!rule) return 0;
  return (
    (Array.isArray(rule.domain) ? rule.domain.length : 0) +
    (Array.isArray(rule.domain_suffix) ? rule.domain_suffix.length : 0) +
    (Array.isArray(rule.domain_keyword) ? rule.domain_keyword.length : 0)
  );
}

function getPanelRuleKind(rule: RouteRule): string {
  if (rule.custom) return "custom";
  if (
    (Array.isArray(rule.domain) && rule.domain.length > 0) ||
    (Array.isArray(rule.domain_suffix) && rule.domain_suffix.length > 0) ||
    (Array.isArray(rule.domain_keyword) && rule.domain_keyword.length > 0)
  ) {
    return "inline";
  }
  if (rule.geosite) return "geosite";
  if (rule.geoip) return "geoip";
  if (rule["geoip-lite"]) return "geoip-lite";
  if (hasNonDomainMatchers(rule)) return "advanced";
  return "unknown";
}

function matchesExpectedIdent(
  actualIdent: string,
  expectedPrefixed: string,
  expectedRaw: string
): boolean {
  const actual = actualIdent.trim();
  if (!actual) return true;
  if (actual === expectedPrefixed || actual === expectedRaw) return true;
  if (actual.endsWith("…")) {
    const prefix = actual.slice(0, -1);
    return expectedPrefixed.startsWith(prefix) || expectedRaw.startsWith(prefix);
  }
  return false;
}

function matchesEntryValue(field: InlineMatchField, candidate: string, expected: string): boolean {
  const normCandidate = normalizeInlineEntry(field, candidate);
  const trimmedExpected = expected.trim();
  if (trimmedExpected.endsWith("…")) {
    const prefix = normalizeInlineEntry(field, trimmedExpected.slice(0, -1));
    return Boolean(prefix) && normCandidate.startsWith(prefix);
  }
  return normCandidate === normalizeInlineEntry(field, trimmedExpected);
}

export interface RemovableDomainEntry {
  field: InlineMatchField;
  value: string;
}

export function findRemovableDomainEntry(
  rule: RouteRule | null | undefined,
  host: string,
  matchedRule?: DomainMatch | null
): RemovableDomainEntry | null {
  if (!rule) return null;
  const matchType = matchedRule?.type?.trim() || "";
  const matchValue = matchedRule?.value?.trim() || "";

  if (matchType) {
    if (!INLINE_DOMAIN_FIELD_SET.has(matchType)) {
      return null;
    }
    const field = matchType as InlineMatchField;
    const list = Array.isArray(rule[field]) ? rule[field]! : [];
    if (matchValue) {
      const exact = list.find((item) => matchesEntryValue(field, item, matchValue));
      return exact ? { field, value: exact } : null;
    }
  }

  const normalizedHost = normalizeDomainHost(host);
  if (!normalizedHost) return null;

  for (const d of rule.domain || []) {
    if (normalizedHost === normalizeInlineEntry("domain", d)) {
      return { field: "domain", value: d };
    }
  }
  for (const s of rule.domain_suffix || []) {
    const normSuffix = normalizeInlineEntry("domain_suffix", s);
    if (
      normSuffix &&
      (normalizedHost === normSuffix || normalizedHost.endsWith(`.${normSuffix}`))
    ) {
      return { field: "domain_suffix", value: s };
    }
  }
  for (const kw of rule.domain_keyword || []) {
    const normKw = normalizeInlineEntry("domain_keyword", kw);
    if (normKw && normalizedHost.includes(normKw)) {
      return { field: "domain_keyword", value: kw };
    }
  }
  return null;
}

export interface VerifiedPanelRouteResult {
  ok: boolean;
  reason:
    | "ok"
    | "non_panel"
    | "out_of_bounds"
    | "drifted_to"
    | "drifted_kind"
    | "drifted_ident"
    | "drifted_matcher";
  index: number;
  route: RouteRule | null;
  matchedEntry: RemovableDomainEntry | null;
}

export function verifyMatchedPanelRoute(
  routes: RouteRule[] | null | undefined,
  matchedRule: DomainMatch | null | undefined,
  testedDomain?: string
): VerifiedPanelRouteResult {
  if (!isEditablePanelRuleMatch(matchedRule) || !matchedRule) {
    return { ok: false, reason: "non_panel", index: -1, route: null, matchedEntry: null };
  }
  const safeRoutes = Array.isArray(routes) ? routes : [];
  const index = matchedRule.index;
  if (index < 0 || index >= safeRoutes.length) {
    return { ok: false, reason: "out_of_bounds", index, route: null, matchedEntry: null };
  }
  const row = safeRoutes[index];
  if (!row) {
    return { ok: false, reason: "out_of_bounds", index, route: null, matchedEntry: null };
  }

  if (matchedRule.to && row.to !== matchedRule.to) {
    return { ok: false, reason: "drifted_to", index, route: row, matchedEntry: null };
  }

  const rowKind = getPanelRuleKind(row);
  if (matchedRule.kind && rowKind !== matchedRule.kind) {
    return { ok: false, reason: "drifted_kind", index, route: row, matchedEntry: null };
  }

  const rawIdent =
    row.tag || row.geosite || row.geoip || row["geoip-lite"] || `routes[${index}]`;
  const prefixedIdent = rowKind === "geosite" ? `geosite:${rawIdent}` : rawIdent;
  if (matchedRule.ident && !matchesExpectedIdent(matchedRule.ident, prefixedIdent, rawIdent)) {
    return { ok: false, reason: "drifted_ident", index, route: row, matchedEntry: null };
  }

  const matchType = matchedRule.type?.trim() || "";
  const matchValue = matchedRule.value?.trim() || "";
  let matchedEntry: RemovableDomainEntry | null = null;

  if (INLINE_DOMAIN_FIELD_SET.has(matchType)) {
    matchedEntry = findRemovableDomainEntry(row, testedDomain || "", matchedRule);
    if (!matchedEntry) {
      return { ok: false, reason: "drifted_matcher", index, route: row, matchedEntry: null };
    }
  } else if (matchType === "geosite" && matchValue) {
    const expectedGeo = matchValue.split("（")[0].trim().toLowerCase();
    if (expectedGeo && (row.geosite || "").trim().toLowerCase() !== expectedGeo) {
      return { ok: false, reason: "drifted_matcher", index, route: row, matchedEntry: null };
    }
  } else if (matchType === "ip_cidr" && matchValue) {
    const hasCidr = (row.ip_cidr || []).some(
      (c) => c.trim().toLowerCase() === matchValue.toLowerCase()
    );
    if (!hasCidr) {
      return { ok: false, reason: "drifted_matcher", index, route: row, matchedEntry: null };
    }
  } else if (!matchType && rowKind === "inline" && testedDomain) {
    matchedEntry = findRemovableDomainEntry(row, testedDomain, matchedRule);
    if (!matchedEntry) {
      return { ok: false, reason: "drifted_matcher", index, route: row, matchedEntry: null };
    }
  }

  return { ok: true, reason: "ok", index, route: row, matchedEntry };
}

export interface RemoveDomainEntryResult {
  routes: RouteRule[];
  deletedRow: boolean;
  preservedOtherMatchers: boolean;
  removedCount: number;
}

export function removeDomainEntryFromPanelRoute(
  routes: RouteRule[],
  index: number,
  entry: RemovableDomainEntry
): RemoveDomainEntryResult {
  const routesCopy: RouteRule[] = routes.map((r) => ({
    ...r,
    ...(r.domain ? { domain: [...r.domain] } : {}),
    ...(r.domain_suffix ? { domain_suffix: [...r.domain_suffix] } : {}),
    ...(r.domain_keyword ? { domain_keyword: [...r.domain_keyword] } : {}),
  }));

  const orig = routesCopy[index];
  if (!orig) {
    return {
      routes: routesCopy,
      deletedRow: false,
      preservedOtherMatchers: false,
      removedCount: 0,
    };
  }

  const list = Array.isArray(orig[entry.field]) ? orig[entry.field]! : [];
  const targetNorm = normalizeInlineEntry(entry.field, entry.value);
  const filtered = list.filter((item) => normalizeInlineEntry(entry.field, item) !== targetNorm);
  const removedCount = list.length - filtered.length;

  if (filtered.length > 0) {
    orig[entry.field] = filtered;
  } else {
    delete orig[entry.field];
  }

  const remainingInline = countInlineDomainEntries(orig);
  const hasOtherMatchers = hasNonDomainMatchers(orig);
  const deletedRow = remainingInline === 0 && !hasOtherMatchers;

  if (deletedRow) {
    routesCopy.splice(index, 1);
  }

  return {
    routes: routesCopy,
    deletedRow,
    preservedOtherMatchers: remainingInline === 0 && hasOtherMatchers,
    removedCount,
  };
}

export interface OverrideDomainGuardInput {
  scope: OverrideActionScope;
  testedResult: Partial<DomainTestResponse> | null | undefined;
  editedDomain: string;
  matchType: InlineMatchField;
  matchedEntry?: RemovableDomainEntry | null;
  hintResult?: Partial<DomainTestResponse> | null;
  hintLoading?: boolean;
}

export interface OverrideDomainGuardResult {
  allowed: boolean;
  allowMigrateRemoval: boolean;
  reason:
    | "ok"
    | "missing_result"
    | "guarded_tested"
    | "missing_domain"
    | "missing_matched_entry"
    | "domain_changed_in_migrate"
    | "verifying_domain"
    | "domain_mismatch"
    | "guarded_target_domain";
  message: string;
  effectiveDomain: string;
  suggestRetestDomain: string | null;
}

export function evaluateOverrideDomainGuard(
  input: OverrideDomainGuardInput
): OverrideDomainGuardResult {
  const { scope, testedResult, editedDomain, matchType, matchedEntry, hintResult, hintLoading } =
    input;
  const rawEdited = editedDomain.trim();

  if (!testedResult) {
    return {
      allowed: false,
      allowMigrateRemoval: false,
      reason: "missing_result",
      message: "请先测试域名后再调整分流",
      effectiveDomain: rawEdited,
      suggestRetestDomain: null,
    };
  }

  if (!canAdjustPanelRouting(testedResult)) {
    return {
      allowed: false,
      allowMigrateRemoval: false,
      reason: "guarded_tested",
      message: "当前命中受原生 / 前置规则或未决条件保护，面板写入已禁用",
      effectiveDomain: rawEdited,
      suggestRetestDomain: null,
    };
  }

  if (scope === "edit_matched_rule" || scope === "add_geosite") {
    return {
      allowed: true,
      allowMigrateRemoval: false,
      reason: "ok",
      message: "",
      effectiveDomain: rawEdited || testedResult.domain || "",
      suggestRetestDomain: null,
    };
  }

  if (!rawEdited) {
    return {
      allowed: false,
      allowMigrateRemoval: false,
      reason: "missing_domain",
      message: "请输入目标域名",
      effectiveDomain: "",
      suggestRetestDomain: null,
    };
  }

  const testedDomain = testedResult.domain || "";
  const normTested = normalizeDomainHost(testedDomain);
  const normEdited =
    matchType === "domain_keyword"
      ? rawEdited.toLowerCase()
      : normalizeDomainHost(rawEdited);
  const normEntry = matchedEntry
    ? normalizeInlineEntry(matchedEntry.field, matchedEntry.value)
    : "";
  const hintDomainNorm = hintResult ? normalizeDomainHost(hintResult.domain) : "";
  const hasMatchingHint = Boolean(hintResult && hintDomainNorm && hintDomainNorm === normEdited);

  if (scope === "migrate_inline") {
    if (!matchedEntry) {
      return {
        allowed: false,
        allowMigrateRemoval: false,
        reason: "missing_matched_entry",
        message: "当前命中的面板规则不含可迁移的域名条目，请改为修改整条规则或单独新增覆盖",
        effectiveDomain: rawEdited,
        suggestRetestDomain: null,
      };
    }

    const matchesVerifiedEntry =
      Boolean(normEdited) &&
      (normEdited === normTested || (Boolean(normEntry) && normEdited === normEntry));

    if (!matchesVerifiedEntry) {
      return {
        allowed: false,
        allowMigrateRemoval: false,
        reason: "domain_changed_in_migrate",
        message: `目标域名已从 ${testedDomain} 改为 ${rawEdited}，为避免误删原规则条目，请先对 ${rawEdited} 执行测试后再调整分流`,
        effectiveDomain: rawEdited,
        suggestRetestDomain: rawEdited,
      };
    }

    if (matchType !== "domain_keyword" && normEdited !== normTested) {
      if (hintLoading) {
        return {
          allowed: false,
          allowMigrateRemoval: false,
          reason: "verifying_domain",
          message: `正在校验 ${rawEdited} 的规则命中，请稍候...`,
          effectiveDomain: rawEdited,
          suggestRetestDomain: null,
        };
      }
      if (hasMatchingHint && !canAdjustPanelRouting(hintResult)) {
        return {
          allowed: false,
          allowMigrateRemoval: false,
          reason: "guarded_target_domain",
          message: `${rawEdited} 命中的是原生 / 前置规则或存在未决条件，面板迁移已禁用`,
          effectiveDomain: rawEdited,
          suggestRetestDomain: rawEdited,
        };
      }
    }

    return {
      allowed: true,
      allowMigrateRemoval: true,
      reason: "ok",
      message: "",
      effectiveDomain: rawEdited,
      suggestRetestDomain: null,
    };
  }

  // scope === "override_domain"
  if (matchType === "domain_keyword") {
    if (normEdited && normTested.includes(normEdited)) {
      return {
        allowed: true,
        allowMigrateRemoval: false,
        reason: "ok",
        message: "",
        effectiveDomain: rawEdited,
        suggestRetestDomain: null,
      };
    }
    return {
      allowed: false,
      allowMigrateRemoval: false,
      reason: "domain_mismatch",
      message: `关键词 ${rawEdited} 未匹配当前已测试域名 ${testedDomain}，请先测试目标域名后再调整分流`,
      effectiveDomain: rawEdited,
      suggestRetestDomain: null,
    };
  }

  if (normEdited && normEdited === normTested) {
    return {
      allowed: true,
      allowMigrateRemoval: false,
      reason: "ok",
      message: "",
      effectiveDomain: rawEdited,
      suggestRetestDomain: null,
    };
  }

  if (hintLoading) {
    return {
      allowed: false,
      allowMigrateRemoval: false,
      reason: "verifying_domain",
      message: `正在校验 ${rawEdited} 的当前规则命中，请稍候...`,
      effectiveDomain: rawEdited,
      suggestRetestDomain: null,
    };
  }

  if (hasMatchingHint && !canAdjustPanelRouting(hintResult)) {
    return {
      allowed: false,
      allowMigrateRemoval: false,
      reason: "guarded_target_domain",
      message: `${rawEdited} 命中的是原生 / 前置规则或存在未决条件，面板规则无法覆盖此命中`,
      effectiveDomain: rawEdited,
      suggestRetestDomain: rawEdited,
    };
  }

  if (
    hasMatchingHint &&
    canAdjustPanelRouting(hintResult) &&
    isDomainAncestorOrSame(normEdited, normTested)
  ) {
    return {
      allowed: true,
      allowMigrateRemoval: false,
      reason: "ok",
      message: "",
      effectiveDomain: rawEdited,
      suggestRetestDomain: null,
    };
  }

  return {
    allowed: false,
    allowMigrateRemoval: false,
    reason: "domain_mismatch",
    message: `目标域名 ${rawEdited} 与当前已测试域名 ${testedDomain} 不一致，请先测试 ${rawEdited} 确认命中后再保存`,
    effectiveDomain: rawEdited,
    suggestRetestDomain: rawEdited,
  };
}

export type GeositeSuggestionAction =
  | { type: "preview"; category: string }
  | { type: "jump_panel_row"; routeIndex: number; category: string }
  | { type: "select_for_override"; category: string };

export function resolveGeositeSuggestionAction(
  item: Pick<MatchingRulesetItem, "category" | "in_policy" | "route_index">,
  canAdjust: boolean
): GeositeSuggestionAction {
  if (!canAdjust) {
    return { type: "preview", category: item.category };
  }
  if (
    item.in_policy &&
    typeof item.route_index === "number" &&
    Number.isInteger(item.route_index) &&
    item.route_index >= 0
  ) {
    return { type: "jump_panel_row", routeIndex: item.route_index, category: item.category };
  }
  return { type: "select_for_override", category: item.category };
}

export interface GuardedSourceGuidance {
  showYamlAction: boolean;
  showPrecedingYamlAction: boolean;
  sourceLabel: string;
  bannerText: string;
  shortHint: string;
  topbarActionLabel: string;
  dnsActionLabel: string;
}

export function getGuardedSourceGuidance(
  res: Partial<DomainTestResponse> | null | undefined
): GuardedSourceGuidance {
  const meta = getDecisionMeta(res);
  const firstPrecedingSource = res?.preceding_conditions?.first_source || "";
  const showPrecedingYamlAction = firstPrecedingSource === "native";

  if (meta.source === "native") {
    return {
      showYamlAction: true,
      showPrecedingYamlAction,
      sourceLabel: "草稿原生规则",
      bannerText:
        "该域名命中的是草稿已配置的 sing-box 原生 route.rules（执行优先级高于面板规则），在面板新增规则不会覆盖此命中；如需调整请点击「查看 YAML」直接编辑。",
      shortHint: "草稿已配置原生规则，优先级高于面板规则，请在 YAML 查看",
      topbarActionLabel: "查看规则 / YAML",
      dnsActionLabel: "前往规则页 / YAML",
    };
  }

  if (meta.source === "overlay") {
    return {
      showYamlAction: false,
      showPrecedingYamlAction,
      sourceLabel: "网关 Overlay 规则",
      bannerText:
        "该域名命中的是网关 Overlay / 高级附加规则（不在 policy.yaml 中），无法作为面板规则编辑；请在网关 Overlay 配置中查看或调整。",
      shortHint: "命中网关 Overlay / 高级附加规则（不在 policy.yaml 中）",
      topbarActionLabel: "查看规则诊断",
      dnsActionLabel: "前往规则页查看",
    };
  }

  if (isClientRouteMatch(res?.matched_rule)) {
    return {
      showYamlAction: false,
      showPrecedingYamlAction,
      sourceLabel: "设备分流规则",
      bannerText:
        "该域名命中设备分流规则（仅网关 sing-box 生效，优先级高于全局面板规则），可在「设备分流」列表中直接编辑或调整顺序。",
      shortHint: "命中设备分流规则，请在「设备分流」列表查看或修改",
      topbarActionLabel: "查看设备分流",
      dnsActionLabel: "前往设备分流",
    };
  }

  if (meta.source === "builtin") {
    return {
      showYamlAction: false,
      showPrecedingYamlAction,
      sourceLabel: "内置守卫规则",
      bannerText:
        "该域名命中的是 sing-box 内置守卫规则（不在 policy.yaml 中），无法作为面板规则直接编辑。",
      shortHint: "命中 sing-box 内置守卫规则（不在 policy.yaml 中）",
      topbarActionLabel: "查看规则诊断",
      dnsActionLabel: "前往规则页查看",
    };
  }

  if (meta.isUncertain) {
    if (firstPrecedingSource === "native") {
      return {
        showYamlAction: true,
        showPrecedingYamlAction: true,
        sourceLabel: "草稿原生条件",
        bannerText: "",
        shortHint: "前面存在草稿已配置的原生条件规则，可在 YAML 中查看",
        topbarActionLabel: "查看规则 / YAML",
        dnsActionLabel: "前往规则页 / YAML",
      };
    }
    if (firstPrecedingSource === "overlay") {
      return {
        showYamlAction: false,
        showPrecedingYamlAction: false,
        sourceLabel: "网关 Overlay 条件",
        bannerText: "",
        shortHint: "前面存在网关 Overlay / 高级附加条件规则（不在 policy.yaml 中）",
        topbarActionLabel: "查看规则诊断",
        dnsActionLabel: "前往规则页查看",
      };
    }
    if (firstPrecedingSource === "builtin") {
      if (isClientRoutePrecedingCondition(res)) {
        return {
          showYamlAction: false,
          showPrecedingYamlAction: false,
          sourceLabel: "设备分流条件",
          bannerText: "",
          shortHint: "前面存在设备分流条件规则，可在「按设备模拟」中选择源 IP 或前往「设备分流」查看",
          topbarActionLabel: "查看设备分流",
          dnsActionLabel: "前往设备分流",
        };
      }
      return {
        showYamlAction: false,
        showPrecedingYamlAction: false,
        sourceLabel: "内置守卫条件",
        bannerText: "",
        shortHint: "前面存在 sing-box 内置守卫条件规则（不在 policy.yaml 中）",
        topbarActionLabel: "查看规则诊断",
        dnsActionLabel: "前往规则页查看",
      };
    }
    return {
      showYamlAction: false,
      showPrecedingYamlAction: false,
      sourceLabel: "前置条件未决",
      bannerText: "",
      shortHint: "前面存在非域名或未展开条件规则，无法仅凭域名确定命中",
      topbarActionLabel: "查看规则诊断",
      dnsActionLabel: "前往规则页查看",
    };
  }

  return {
    showYamlAction: false,
    showPrecedingYamlAction,
    sourceLabel: "",
    bannerText: "",
    shortHint: "",
    topbarActionLabel: "查看规则诊断",
    dnsActionLabel: "前往规则页查看",
  };
}

export interface DiagnosticsPolicyView {
  hasError: boolean;
  isUncertain: boolean;
  badge: string;
  badgeTone: DecisionTone | "critical";
  expectedExit: string;
  displayChain: string[];
  main: string;
  lines: string[];
}

export function resolveDiagnosticsPolicyView(
  result: Partial<DomainTestResponse>,
  policy?: DiagnosticsPolicy | null
): DiagnosticsPolicyView {
  const policyError =
    policy && "error" in policy && typeof policy.error === "string" && policy.error.trim()
      ? policy.error.trim()
      : "";

  if (policyError) {
    return {
      hasError: true,
      isUncertain: false,
      badge: "策略推演暂不可用",
      badgeTone: "critical",
      expectedExit: "",
      displayChain: [],
      main: policyError,
      lines: ["静态草稿解析异常"],
    };
  }

  const effectivePolicy: Partial<DomainTestResponse> = policy ? { ...result, ...policy } : result;
  const decisionMeta = getDecisionMeta(effectivePolicy);
  const precedingSummary = formatPrecedingSummary(effectivePolicy);
  const displayChain = getDisplayChain(effectivePolicy);

  const expectedExit = decisionMeta.isUncertain
    ? ""
    : effectivePolicy.default_exit?.trim() ||
      displayChain[displayChain.length - 1] ||
      effectivePolicy.target?.trim() ||
      "";

  const main = decisionMeta.isUncertain
    ? "无法仅凭域名确定"
    : decisionMeta.isFinal
      ? `兜底命中 → 预计出口 ${expectedExit || "—"}`
      : `${[decisionMeta.sourceBadge, effectivePolicy.matched_rule?.ident]
          .filter(Boolean)
          .join(" ")} → 预计出口 ${expectedExit || "—"}`;

  const detail = decisionMeta.isUncertain
    ? [
        precedingSummary,
        decisionMeta.possibleFinal
          ? `若前置条件均未命中，预计兜底走 ${decisionMeta.possibleFinal}`
          : "",
      ]
        .filter(Boolean)
        .join("；")
    : decisionMeta.isConditional
      ? precedingSummary
      : normalizeMatchDetailText(effectivePolicy.match_detail) || "草稿规则模式静态推演";

  const lines: string[] = [];
  if (!decisionMeta.isUncertain && displayChain.length > 1) {
    lines.push(`推演链路：${displayChain.join(" → ")}`);
  }
  if (detail) {
    lines.push(detail);
  }

  return {
    hasError: false,
    isUncertain: decisionMeta.isUncertain,
    badge: decisionMeta.shortLabel,
    badgeTone: decisionMeta.tone,
    expectedExit,
    displayChain,
    main,
    lines,
  };
}
