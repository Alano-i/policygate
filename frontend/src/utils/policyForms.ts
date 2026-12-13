import type { DomainTestResponse, PolicyDnsConfig, PolicyResponse, RouteRule } from "../types";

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
  } else if (!form.evalEnabled && dns.evaluate_cn_fallback) {
    const evaluation = { ...dns.evaluate_cn_fallback, enabled: false };
    if (form.server !== saved.server) evaluation.server = form.server;
    if (form.fallback !== saved.fallback) {
      if (form.fallback) evaluation.fallback_server = form.fallback;
      else delete evaluation.fallback_server;
    }
    next.evaluate_cn_fallback = evaluation;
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
  return res.compile?.ok === false ? res.compile.errors?.join("；") || draftWarning : "";
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
const strings = (value: unknown) => Array.isArray(value) && value.every(v => typeof v === "string");
const optionalList = (value: unknown) => value === undefined || strings(value);

// The API deliberately returns persisted invalid YAML alongside compilation errors.
export function visualPolicyReady(policy: unknown) {
  if (!record(policy) || !record(policy.regions)) return false;
  const { scenes, regions, routes, client_routes: clients } = policy;
  return Array.isArray(regions.list) && regions.list.every(r => record(r) && typeof r.name === "string" &&
    typeof r.filter === "string" && (r.prefer === undefined || typeof r.prefer === "string")) &&
    Array.isArray(scenes) && scenes.every(s => record(s) && typeof s.name === "string" && strings(s.options) &&
      (s.note === undefined || typeof s.note === "string")) &&
    Array.isArray(routes) && routes.every(r => record(r) && typeof r.to === "string" &&
      ["domain", "domain_suffix", "domain_keyword"].every(key => optionalList(r[key])) &&
      (r.surge === undefined || (record(r.surge) && (typeof r.surge.list === "string" || optionalList(r.surge.list)))) &&
      ["why", "tag", "geosite", "geoip", "geoip-lite"].every(key => r[key] === undefined || typeof r[key] === "string")) &&
    (clients === undefined || (Array.isArray(clients) && clients.every(r => record(r) && typeof r.tag === "string" &&
      typeof r.to === "string" && record(r.match) && optionalList(r.match.source_mac_address) &&
      optionalList(r.match.source_hostname) && optionalList(r.match.source_ip_cidr))));
}

export function canMoveRule(filter: string, search: string, saving: boolean) {
  return filter === "all" && !search.trim() && !saving;
}

/** Recheck the server match against the displayed row before using its index. */
export function matchesTestedRoute(routes: RouteRule[], match: DomainTestResponse["matched_rule"]) {
  if (!match) return true;
  const row = routes[match.index];
  if (!row || match.to !== row.to) return false;
  if (match.kind === "geosite") return !!row.geosite && match.ident === "geosite:" + row.geosite;
  return match.ident === (row.tag || row.geosite || row.geoip || row["geoip-lite"] || "routes[" + match.index + "]");
}
