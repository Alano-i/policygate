import type { PolicyDnsConfig, PolicyResponse, RegionConfig, RegionGroupType } from "../types";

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
  const raw = text(value);
  if (raw === "selector" || raw === "select") return "selector";
  if (raw === "urltest" || raw === "url-test") return "urltest";
  return "fallback";
}

export function applyRegionPatch(region: RegionConfig, patch: Partial<RegionConfig>): RegionConfig {
  const next: RegionConfig = { ...region, ...patch };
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
