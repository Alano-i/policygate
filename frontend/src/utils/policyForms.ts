import type {
  AutoRegionGroupType,
  PolicyDnsConfig,
  PolicyDocument,
  PolicyResponse,
  PolicyRouteConfig,
  RegionConfig,
  RegionGroupType,
  SceneConfig,
  SceneGroupType,
} from "../types";
import { isGroupIconEmpty } from "./groupIcons.ts";

export type OptimisticMode = "inherit" | "on" | "off";

function text(value: unknown) {
  return typeof value === "string" ? value.trim() : "";
}

export function readDnsForm(dns: PolicyDnsConfig) {
  const opt = dns.optimistic;
  const enabled = typeof opt === "object" ? opt?.enabled : opt;
  const mode: OptimisticMode = enabled == null ? "inherit" : enabled ? "on" : "off";
  const evaluation = dns.evaluate_cn_fallback;
  const tags = Object.keys(dns.servers || {});
  const server = text(evaluation?.server);
  return {
    mode,
    optTimeout: typeof opt === "object" ? text(opt?.timeout) : "",
    timeout: text(dns.timeout),
    evalEnabled: evaluation?.enabled === true,
    server: server && tags.includes(server) ? server : tags.includes("local") ? "local" : tags[0] || "",
    fallback: text(evaluation?.fallback_server),
  };
}

export function needsEvaluationRepair(dns: PolicyDnsConfig, enabled: boolean, server: string) {
  return Boolean(enabled && dns.evaluate_cn_fallback?.server && server !== dns.evaluate_cn_fallback.server);
}

export function formatEvalFallbackDefaultOption(dnsFinal?: string): string {
  const configured = text(dnsFinal);
  if (configured) {
    return `默认沿用 dns.final (${configured})`;
  }
  return "自动推导（建议显式指定）";
}

export interface EvalFallbackWarning {
  kind: "same_server" | "implicit_final" | null;
  message: string;
}

const DIRECT_DETOUR = "🎯 全球直连";

function resolverTag(value: unknown): string {
  if (typeof value === "string") return value.trim();
  if (value && typeof value === "object") {
    return text((value as Record<string, unknown>).server);
  }
  return "";
}

function isIpOrEmptyHost(host: string): boolean {
  if (!host || host.includes(":")) return true;
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  return parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

// Mirrors backend compiler deriveCompilerDNSFinal / renderer resolveDNS so the UI
// detects self-fallback even when dns.final is omitted.
export function deriveEffectiveDnsFinal(
  dns?: PolicyDnsConfig,
  route?: PolicyRouteConfig
): string {
  const explicitFinal = text(dns?.final);
  if (explicitFinal) return explicitFinal;

  const rawServers = dns?.servers;
  const servers =
    rawServers && typeof rawServers === "object"
      ? (rawServers as Record<string, Record<string, unknown> | undefined>)
      : {};
  const hasServer = (tag: string) =>
    Boolean(tag) && Object.prototype.hasOwnProperty.call(servers, tag) && servers[tag] != null;

  const explicitResolver =
    resolverTag(route?.default_domain_resolver) || resolverTag(dns?.default_domain_resolver);
  if (hasServer(explicitResolver)) {
    return explicitResolver;
  }

  const isBootstrapable = (startTag: string): boolean => {
    const seen = new Set<string>();
    let tag = startTag;
    while (tag && !seen.has(tag)) {
      seen.add(tag);
      const server = servers[tag];
      if (!server || typeof server !== "object") return false;
      const detour = text(server.detour);
      if (detour && detour !== DIRECT_DETOUR) return false;
      const typ = text(server.type);
      if (typ === "fakeip" || typ === "rcode") return false;
      const drTag = resolverTag(server.domain_resolver);
      if (!drTag) {
        return isIpOrEmptyHost(text(server.server));
      }
      tag = drTag;
    }
    return false;
  };

  const serverTags = Object.keys(servers);
  const candidates = [
    "public",
    "local",
    ...serverTags.filter((tag) => tag !== "public" && tag !== "local"),
  ];
  for (const candidate of candidates) {
    if (isBootstrapable(candidate)) {
      return candidate;
    }
  }
  if (serverTags.length === 1) {
    return serverTags[0];
  }
  return "";
}

export function evaluateEvalFallbackWarning(
  evalEnabled: boolean,
  evalServer: string,
  evalFallbackServer: string,
  dns?: PolicyDnsConfig,
  route?: PolicyRouteConfig
): EvalFallbackWarning {
  const server = text(evalServer);
  if (!evalEnabled || !server) {
    return { kind: null, message: "" };
  }
  const fallback = text(evalFallbackServer);
  if (fallback && fallback === server) {
    return {
      kind: "same_server",
      message: `回退服务器不能与国内评估服务器相同（${server}），否则非国内域名评估失败后仍将回退至同一服务器导致 DNS 泄露，请选择其他海外上游。`,
    };
  }
  if (!fallback) {
    const configuredFinal = text(dns?.final);
    const effectiveFinal = deriveEffectiveDnsFinal(dns, route);
    if (effectiveFinal && effectiveFinal === server) {
      return {
        kind: "same_server",
        message: configuredFinal
          ? `未指定回退服务器且 dns.final 与国内评估服务器相同（${server}），非国内域名将无法回退至海外上游，请显式指定不同的回退服务器。`
          : `未指定回退服务器且未配置 dns.final，系统将自动推导默认 DNS 为当前评估服务器（${server}），非国内域名将无法回退至海外上游，请显式指定不同的回退服务器。`,
      };
    }
    if (!configuredFinal) {
      return {
        kind: "implicit_final",
        message: effectiveFinal
          ? `当前未配置 dns.final 且未指定回退服务器，回退目标将由系统自动推导为 ${effectiveFinal}，建议显式指定海外回退服务器以防 DNS 泄露。`
          : "当前未配置 dns.final 且未指定回退服务器，回退目标将由系统自动推导，建议显式指定海外回退服务器以防 DNS 泄露。",
      };
    }
  }
  return { kind: null, message: "" };
}

export interface DnsEnhancementsCardStateInput {
  loadingCaps: boolean;
  evalSupported: boolean;
  evalConfiguredInPolicy: boolean;
  evalEnabled: boolean;
  optSupported: boolean;
  optConfiguredInPolicy: boolean;
  optEnabled: boolean;
  timeoutSupported: boolean;
  timeoutConfiguredInPolicy: boolean;
  dnsTimeout: string;
  hasCacheConflict: boolean;
  hasUnsavedChanges: boolean;
  hasErrors: boolean;
}

export interface DnsEnhancementsCardState {
  evalDowngraded: boolean;
  optDowngraded: boolean;
  timeoutDowngraded: boolean;
  optConflictActive: boolean;
  hasAdvancedWarning: boolean;
  hasAdvancedAlert: boolean;
  hasCardAlert: boolean;
  defaultCardOpen: boolean;
  collapsedSummaryText: string;
  collapsedSummaryWarning: boolean;
}

export function evaluateDnsEnhancementsCardState(
  input: DnsEnhancementsCardStateInput
): DnsEnhancementsCardState {
  const evalDowngraded =
    !input.loadingCaps && !input.evalSupported && (input.evalConfiguredInPolicy || input.evalEnabled);
  const optDowngraded =
    !input.loadingCaps && !input.optSupported && (input.optConfiguredInPolicy || input.optEnabled);
  const timeoutDowngraded =
    !input.loadingCaps &&
    !input.timeoutSupported &&
    (input.timeoutConfiguredInPolicy || Boolean(input.dnsTimeout.trim()));
  const optConflictActive = input.optEnabled && input.hasCacheConflict;
  const hasAdvancedWarning = optDowngraded || timeoutDowngraded || optConflictActive;
  const hasAdvancedAlert = input.hasErrors || hasAdvancedWarning;
  const hasCardAlert = hasAdvancedAlert || evalDowngraded;
  const defaultCardOpen = input.hasUnsavedChanges || hasCardAlert;

  let collapsedSummaryText = "默认配置";
  let collapsedSummaryWarning = false;
  if (evalDowngraded) {
    collapsedSummaryText = "RealIP 防污染：当前内核不支持，已回退";
    collapsedSummaryWarning = true;
  } else if (hasAdvancedWarning) {
    collapsedSummaryText =
      input.evalEnabled && !input.loadingCaps && input.evalSupported
        ? "RealIP 防污染已开 · 存在调优告警"
        : "存在高级解析告警";
    collapsedSummaryWarning = true;
  } else if (input.hasErrors) {
    collapsedSummaryText = "存在编译错误";
    collapsedSummaryWarning = true;
  } else if (input.evalEnabled) {
    collapsedSummaryText = input.loadingCaps ? "RealIP 防污染已配置" : "RealIP 防污染已开";
  }

  return {
    evalDowngraded,
    optDowngraded,
    timeoutDowngraded,
    optConflictActive,
    hasAdvancedWarning,
    hasAdvancedAlert,
    hasCardAlert,
    defaultCardOpen,
    collapsedSummaryText,
    collapsedSummaryWarning,
  };
}

// Only rewrite edited fields. In particular, omission and explicit false have different meanings.
export function saveDnsForm(dns: PolicyDnsConfig, form: ReturnType<typeof readDnsForm>): PolicyDnsConfig {
  const next = { ...dns };
  const saved = readDnsForm(dns);
  if (form.mode !== saved.mode || (form.mode === "on" && form.optTimeout !== saved.optTimeout)) {
    if (form.mode === "inherit") delete next.optimistic;
    else if (form.mode === "off") next.optimistic = false;
    else next.optimistic = form.optTimeout ? { enabled: true, timeout: form.optTimeout } : true;
  }
  if (form.timeout) next.timeout = form.timeout;
  else delete next.timeout;
  if (form.evalEnabled && (!saved.evalEnabled || form.server !== saved.server ||
      form.fallback !== saved.fallback || needsEvaluationRepair(dns, form.evalEnabled, form.server))) {
    const evaluation = { ...dns.evaluate_cn_fallback, enabled: true, server: form.server };
    if (form.fallback) evaluation.fallback_server = form.fallback;
    else delete evaluation.fallback_server;
    next.evaluate_cn_fallback = evaluation;
  } else if (!form.evalEnabled && saved.evalEnabled) {
    next.evaluate_cn_fallback = { ...dns.evaluate_cn_fallback, enabled: false };
  }
  return next;
}

export function clientTarget(value: string) {
  const target = text(value);
  if (target === "🎯 全球直连" || target.toLowerCase() === "direct") return "DIRECT";
  if (target.toLowerCase() === "reject") return "REJECT";
  return target;
}

export function clientTargets(targets: string[]) {
  return [...new Set([...targets.map(clientTarget), "DIRECT", "REJECT", "🐸 手动选择", "♻️ 自动选择"])];
}

export const draftWarning = "草稿已保存但存在编译错误，修正后方可发布";

export function compileError(res: PolicyResponse) {
  return res.compile?.ok === false ? res.compile.errors.join("；") || draftWarning : "";
}

export function normalizeRegionType(value?: string): RegionGroupType {
  const raw = text(value).toLowerCase();
  if (raw === "selector" || raw === "select") return "selector";
  if (raw === "urltest" || raw === "url-test") return "urltest";
  if (raw === "smart") return "smart";
  return "fallback";
}

export function normalizeAutoRegionType(value?: string): AutoRegionGroupType {
  const raw = text(value).toLowerCase();
  if (raw === "smart") return "smart";
  return "urltest";
}

export function applyAutoRegionType(
  regions: PolicyDocument["regions"],
  nextType: AutoRegionGroupType
): PolicyDocument["regions"] {
  const next = { ...regions };
  if (normalizeAutoRegionType(nextType) === "urltest") {
    delete next.auto_type;
  } else {
    next.auto_type = "smart";
  }
  return next;
}

export function applyRegionPatch(region: RegionConfig, patch: Partial<RegionConfig>): RegionConfig {
  const next: RegionConfig = { ...region, ...patch };
  if ("icon" in patch && isGroupIconEmpty(next.icon)) delete next.icon;
  if ("prefer" in patch && !next.prefer) {
    delete next.prefer;
  }
  if ("type" in patch) {
    const normalized = normalizeRegionType(patch.type);
    if (normalized === "fallback") {
      delete next.type;
    } else {
      next.type = normalized;
    }
  }
  return next;
}

export function buildRegionConfig(draft: RegionConfig): RegionConfig {
  const next: RegionConfig = {
    name: draft.name.trim(),
    filter: draft.filter.trim(),
  };
  if (!isGroupIconEmpty(draft.icon)) next.icon = draft.icon;
  const prefer = draft.prefer?.trim();
  if (prefer) {
    next.prefer = prefer;
  }
  const normalized = normalizeRegionType(draft.type);
  if (normalized !== "fallback") {
    next.type = normalized;
  }
  return next;
}

export function normalizeSceneType(value?: string): SceneGroupType {
  const raw = text(value).toLowerCase();
  if (raw === "urltest" || raw === "url-test") return "urltest";
  if (raw === "fallback") return "fallback";
  return "selector";
}

export function applyScenePatch(scene: SceneConfig, patch: Partial<SceneConfig>): SceneConfig {
  const next: SceneConfig = { ...scene, ...patch };
  if ("icon" in patch && isGroupIconEmpty(next.icon)) {
    delete next.icon;
  }
  if ("note" in patch) {
    const trimmed = next.note?.trim();
    if (trimmed) next.note = trimmed;
    else delete next.note;
  }
  if ("type" in patch) {
    const normalized = normalizeSceneType(patch.type);
    if (normalized === "selector") {
      delete next.type;
    } else {
      next.type = normalized;
    }
  }
  return next;
}
