import type {
  BuiltinDnsStatus,
  BuiltinDnsUpstreamsUpdateRequest,
  DnsConfigResponse,
  DnsConfigSaveRequest,
  DnsProvider,
  DnsQuerylogItem,
  DnsStatusResponse,
  EffectiveDnsProvider,
} from "../types";

export const BUILTIN_DNS_ENABLE_ENV = "GATEWAY_BUILTIN_DNS_ENABLED=1";
export const DEFAULT_MAX_FALLBACK_UPSTREAMS = 5;

export const DNS_PROVIDER_OPTIONS: {
  id: DnsProvider;
  title: string;
  badge: string;
  summary: string;
}[] = [
  {
    id: "auto",
    title: "自动选择",
    badge: "默认",
    summary: "已配置外接 AdGuard Home 时优先使用；否则自动启用原生网关内置 DNS 服务。",
  },
  {
    id: "builtin",
    title: "内置 DNS 服务",
    badge: "推荐 · 无需额外容器",
    summary: "由原生网关内置 Go DNS 提供设备关联查询日志、域名重写与内存缓存，不含去广告。",
  },
  {
    id: "adguard",
    title: "外接 AdGuard Home",
    badge: "可选兼容",
    summary: "连接已有 AdGuard Home（v0.107.x）实例，完整保留过滤保护开关、查询日志与重写管理。",
  },
  {
    id: "disabled",
    title: "停用",
    badge: "关闭",
    summary: "关闭面板 DNS 入口管理视图，不影响底层 sing-box 网关路由与上游分流解析。",
  },
];

export const BUILTIN_QUERYLOG_STATUS_OPTIONS = [
  { value: "all", label: "全部状态" },
  { value: "rewritten", label: "已重写" },
  { value: "forwarded", label: "已转发" },
  { value: "cached", label: "缓存命中" },
  { value: "nxdomain", label: "NXDOMAIN" },
  { value: "error", label: "错误" },
] as const;

export const ADGUARD_QUERYLOG_STATUS_OPTIONS = [
  { value: "all", label: "全部状态" },
  { value: "processed", label: "已放行" },
  { value: "blocked", label: "已拦截" },
  { value: "rewritten", label: "已重写" },
  { value: "whitelisted", label: "白名单" },
  { value: "cached", label: "缓存命中" },
] as const;

export interface DnsViewMode {
  dnsProvider: DnsProvider;
  effectiveProvider: EffectiveDnsProvider;
  isBuiltin: boolean;
  isAdguard: boolean;
  isDisabled: boolean;
  builtinAvailable: boolean;
  aghConfigured: boolean;
  supportsProtection: boolean;
  showProtectionControls: boolean;
  supportsRewriteDisable: boolean;
  supportsDeepQuerylog: boolean;
  activeReady: boolean;
}

export interface BuiltinStatusSummary {
  enabled: boolean;
  running: boolean;
  listen: string;
  upstream: string;
  fallbackUpstreams: string[];
  upstreamsSource: "env" | "file" | "";
  maxFallbackUpstreams: number;
  primaryDegraded: boolean;
  rewritesCount: number;
  numQueries: number;
  numRewritten: number;
  numErrors: number;
  cacheEntries: number;
  logSize: number;
  logCapacity: number;
  avgMs: string;
}

export interface BuiltinUpstreamsDraftValidation {
  ok: boolean;
  error?: string;
  payload?: BuiltinDnsUpstreamsUpdateRequest;
}

export interface DnsBadgeStyle {
  label: string;
  bg: string;
  fg: string;
}

export function formatLatencyMs(value: number | null | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    return "0";
  }
  const rounded = Math.round(value * 100) / 100;
  return String(rounded);
}

export function normalizeDnsProvider(raw?: string | null): DnsProvider {
  if (raw === "builtin" || raw === "adguard" || raw === "disabled" || raw === "auto") {
    return raw;
  }
  return "auto";
}

export function isBuiltinStatusSnapshot(status: DnsStatusResponse | null): boolean {
  if (!status) return false;
  if (status.provider === "builtin" || status.effective_provider === "builtin") {
    return true;
  }
  return (
    status.listen !== undefined ||
    status.num_rewritten !== undefined ||
    status.cache_entries !== undefined ||
    status.rewrites_count !== undefined ||
    status.log_capacity !== undefined ||
    status.enabled !== undefined
  );
}

export function statusForbidsProtection(status: DnsStatusResponse | null): boolean {
  if (!status) return false;
  return isBuiltinStatusSnapshot(status) || status.supports_protection === false;
}

export function resolveEffectiveProvider(
  config: DnsConfigResponse | null,
  status: DnsStatusResponse | null
): EffectiveDnsProvider {
  // Explicit builtin status always overrides stale/unrefreshed AGH config snapshots.
  if (isBuiltinStatusSnapshot(status)) {
    return "builtin";
  }
  if (status?.provider === "disabled" || status?.effective_provider === "disabled") {
    return "disabled";
  }
  if (
    config?.effective_provider === "builtin" ||
    config?.effective_provider === "adguard" ||
    config?.effective_provider === "disabled"
  ) {
    return config.effective_provider;
  }
  const configuredProvider = normalizeDnsProvider(config?.dns_provider);
  if (configuredProvider === "builtin" || configuredProvider === "adguard" || configuredProvider === "disabled") {
    return configuredProvider;
  }
  if (config?.configured) {
    return "adguard";
  }
  if (config?.builtin_available) {
    return "builtin";
  }
  if (status?.configured) {
    return "adguard";
  }
  return "disabled";
}

export function resolveDnsViewMode(
  config: DnsConfigResponse | null,
  status: DnsStatusResponse | null
): DnsViewMode {
  const dnsProvider = normalizeDnsProvider(config?.dns_provider);
  const effectiveProvider = resolveEffectiveProvider(config, status);
  const isBuiltin = effectiveProvider === "builtin";
  const isAdguard = effectiveProvider === "adguard";
  const isDisabled = effectiveProvider === "disabled";
  const aghConfigured = Boolean(config?.configured);
  const builtinAvailable = Boolean(
    config?.builtin_available ?? (isBuiltin && Boolean(status?.reachable))
  );
  // Builtin DNS or any status explicitly disallowing protection vetoes protection controls
  // even if dnsConfig has not refreshed yet.
  const vetoedByStatus = statusForbidsProtection(status);
  const supportsProtection = isAdguard && !vetoedByStatus && (config?.supports_protection ?? true);
  const activeReady = Boolean(status?.configured && status?.reachable);
  return {
    dnsProvider,
    effectiveProvider,
    isBuiltin,
    isAdguard,
    isDisabled,
    builtinAvailable,
    aghConfigured,
    supportsProtection,
    showProtectionControls: supportsProtection && activeReady,
    supportsRewriteDisable: isAdguard,
    supportsDeepQuerylog: isAdguard,
    activeReady,
  };
}

export function canSubmitDnsProtection(
  config: DnsConfigResponse | null,
  status: DnsStatusResponse | null
): boolean {
  return resolveDnsViewMode(config, status).showProtectionControls;
}

export function shouldShowAghFields(provider: DnsProvider): boolean {
  return provider === "adguard" || provider === "auto";
}

export function canSaveDnsConfig(
  provider: DnsProvider,
  url: string,
  aghConfigured = false
): boolean {
  if (provider === "builtin" || provider === "disabled" || provider === "auto") {
    return true;
  }
  return Boolean(url.trim() || aghConfigured);
}

export interface BuildDnsConfigPayloadInput {
  dns_provider: DnsProvider;
  url: string;
  username?: string;
  password?: string;
  clear_password?: boolean;
  timeout_seconds?: number;
  aghConfigured?: boolean;
  aghDirty?: boolean;
}

export function buildDnsConfigSavePayload(
  input: BuildDnsConfigPayloadInput
): DnsConfigSaveRequest {
  const provider = normalizeDnsProvider(input.dns_provider);
  if (provider === "builtin" || provider === "disabled") {
    return { dns_provider: provider };
  }

  const cleanUrl = (input.url || "").trim();
  const shouldWriteAgh =
    input.aghDirty !== undefined
      ? input.aghDirty || (!input.aghConfigured && Boolean(cleanUrl))
      : Boolean(cleanUrl);

  if (provider === "adguard") {
    if (!cleanUrl && !input.aghConfigured) {
      throw new Error("选择外接 AdGuard Home 时请先填写服务地址");
    }
    if (!shouldWriteAgh && input.aghConfigured) {
      return { dns_provider: "adguard" };
    }
    if (!cleanUrl) {
      throw new Error("AdGuard Home 地址不能为空");
    }
  } else if (!shouldWriteAgh || !cleanUrl) {
    return { dns_provider: "auto" };
  }

  const payload: DnsConfigSaveRequest = {
    dns_provider: provider,
    url: cleanUrl,
    username: (input.username || "").trim(),
  };
  if (input.password) {
    payload.password = input.password;
  }
  if (input.clear_password) {
    payload.clear_password = true;
  }
  if (typeof input.timeout_seconds === "number" && Number.isFinite(input.timeout_seconds)) {
    payload.timeout_seconds = input.timeout_seconds;
  }
  return payload;
}

export function getQuerylogStatusOptions(effectiveProvider: EffectiveDnsProvider) {
  return effectiveProvider === "builtin"
    ? BUILTIN_QUERYLOG_STATUS_OPTIONS
    : ADGUARD_QUERYLOG_STATUS_OPTIONS;
}

export function sanitizeQuerylogStatusForProvider(
  currentStatus: string,
  effectiveProvider: EffectiveDnsProvider
): string {
  const normalized = (currentStatus || "").trim().toLowerCase();
  if (!normalized || normalized === "all") {
    return "all";
  }
  const options = getQuerylogStatusOptions(effectiveProvider);
  return options.some((opt) => opt.value === normalized) ? normalized : "all";
}

export function sanitizeQuerylogFiltersForProvider(
  filters: { responseStatus: string; queryMode: "fast" | "deep" },
  effectiveProvider: EffectiveDnsProvider
): { responseStatus: string; queryMode: "fast" | "deep" } {
  return {
    responseStatus: sanitizeQuerylogStatusForProvider(filters.responseStatus, effectiveProvider),
    queryMode: effectiveProvider === "builtin" ? "fast" : filters.queryMode,
  };
}

export function getQuerylogBadge(
  row: Pick<DnsQuerylogItem, "reason" | "cached" | "status" | "rcode">,
  effectiveProvider: EffectiveDnsProvider
): DnsBadgeStyle {
  if (effectiveProvider === "builtin") {
    const reason = (row.reason || "").trim().toLowerCase();
    const status = (row.status || "").trim().toLowerCase();
    const rcode = (row.rcode || "").trim().toUpperCase();

    if (reason === "rewrite" || status === "rewritten") {
      return { label: "已重写", bg: "var(--accent-soft)", fg: "var(--accent)" };
    }
    if (status === "nxdomain" || rcode === "NXDOMAIN") {
      return { label: "NXDOMAIN", bg: "var(--warning-soft)", fg: "var(--warning-ink)" };
    }
    if (
      reason === "upstreamerror" ||
      status === "servfail" ||
      status === "refused" ||
      (rcode !== "" && rcode !== "NOERROR")
    ) {
      return { label: "错误", bg: "var(--critical-soft)", fg: "var(--critical-ink)" };
    }
    if (row.cached) {
      return { label: "缓存命中", bg: "var(--good-soft)", fg: "var(--good-ink)" };
    }
    if (reason === "fallback") {
      return { label: "备用转发", bg: "var(--warning-soft)", fg: "var(--warning-ink)" };
    }
    return { label: "已转发", bg: "var(--chip)", fg: "var(--text-secondary)" };
  }

  // AdGuard Home mode (100% preserved)
  const r = (row.reason || "").toLowerCase();
  if (r.startsWith("notfiltered")) {
    if (r.includes("whitelist")) {
      return { label: "白名单", bg: "var(--good-soft)", fg: "var(--good-ink)" };
    }
    if (r.includes("error")) {
      return { label: "解析异常", bg: "var(--warning-soft)", fg: "var(--warning-ink)" };
    }
    if (row.cached) {
      return { label: "缓存命中", bg: "var(--good-soft)", fg: "var(--good-ink)" };
    }
    return { label: "已放行", bg: "var(--chip)", fg: "var(--text-secondary)" };
  }
  if (r.startsWith("rewrite")) {
    return { label: "已重写", bg: "var(--accent-soft)", fg: "var(--accent)" };
  }
  if (r.startsWith("filtered") || r.includes("blocked")) {
    return { label: "已拦截", bg: "var(--critical-soft)", fg: "var(--critical-ink)" };
  }
  if (row.cached) {
    return { label: "缓存命中", bg: "var(--good-soft)", fg: "var(--good-ink)" };
  }
  return { label: "已放行", bg: "var(--chip)", fg: "var(--text-secondary)" };
}

function isBuiltinStatusForSummary(status: DnsStatusResponse | null): boolean {
  if (!status) return false;
  if (
    status.effective_provider === "adguard" ||
    status.effective_provider === "disabled" ||
    status.provider === "adguard" ||
    status.provider === "disabled"
  ) {
    return false;
  }
  return (
    isBuiltinStatusSnapshot(status) ||
    status.upstream !== undefined ||
    status.fallback_upstreams !== undefined ||
    status.primary_degraded !== undefined ||
    status.upstreams_source !== undefined ||
    status.max_fallback_upstreams !== undefined
  );
}

export function parseFallbackUpstreamsInput(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of (raw || "").split(/[\r\n,，;；]+/)) {
    const trimmed = part.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

function normalizeUpstreamHost(host: string): string {
  // Align with backend strings.TrimSuffix(strings.ToLower(host), ".") for domain hosts,
  // without altering IPv4/numeric-dotted addresses (e.g. 1.1.1.1 or malformed 1.1.1.1.).
  if (host.endsWith(".") && !/^[0-9.]+$/.test(host)) {
    return host.slice(0, -1);
  }
  return host;
}

export function canonicalUpstreamKey(raw: string): string {
  const s = raw.trim().toLowerCase();
  if (!s) return "";
  if (s.startsWith("[")) {
    return s.endsWith("]") ? `${s}:53` : s;
  }
  const firstColon = s.indexOf(":");
  if (firstColon !== -1 && s.indexOf(":", firstColon + 1) !== -1) {
    return `[${s}]:53`;
  }
  if (firstColon === -1) {
    return `${normalizeUpstreamHost(s)}:53`;
  }
  const host = normalizeUpstreamHost(s.slice(0, firstColon));
  const port = s.slice(firstColon + 1);
  return `${host}:${port}`;
}

export function validateBuiltinUpstreamsDraft(
  upstream: string,
  fallbackText: string,
  maxFallbacks = DEFAULT_MAX_FALLBACK_UPSTREAMS
): BuiltinUpstreamsDraftValidation {
  const primary = (upstream || "").trim();
  if (!primary) {
    return { ok: false, error: "主上游 DNS 地址不能为空" };
  }
  if (primary.includes("://") || primary.includes("/") || /\s/.test(primary)) {
    return {
      ok: false,
      error: "主上游地址格式无效，请填写 IP:端口 或 域名:端口（无需协议前缀）",
    };
  }
  const limit =
    typeof maxFallbacks === "number" && Number.isInteger(maxFallbacks) && maxFallbacks > 0
      ? maxFallbacks
      : DEFAULT_MAX_FALLBACK_UPSTREAMS;
  const primaryKey = canonicalUpstreamKey(primary);
  const parsed = parseFallbackUpstreamsInput(fallbackText);
  const fallbacks: string[] = [];
  const seen = new Set<string>([primaryKey]);
  for (const item of parsed) {
    if (item.includes("://") || item.includes("/") || /\s/.test(item)) {
      return {
        ok: false,
        error: `备用上游「${item}」格式无效，请填写 IP:端口 或 域名:端口（无需协议前缀）`,
      };
    }
    const key = canonicalUpstreamKey(item);
    if (seen.has(key)) continue;
    seen.add(key);
    fallbacks.push(item);
  }
  if (fallbacks.length > limit) {
    return {
      ok: false,
      error: `备用上游数量不能超过 ${limit} 个（当前有效 ${fallbacks.length} 个）`,
    };
  }
  return {
    ok: true,
    payload: {
      upstream: primary,
      fallback_upstreams: fallbacks,
    },
  };
}

export function getBuiltinStatusSummary(
  config: DnsConfigResponse | null,
  status: DnsStatusResponse | null,
  fallbackRewritesCount = 0
): BuiltinStatusSummary {
  const b: Partial<BuiltinDnsStatus> = config?.builtin_status ?? {};
  // Never mix AdGuard Home /api/dns/status fields (such as AGH fallback_dns) into builtin summary.
  const s: DnsStatusResponse | null = isBuiltinStatusForSummary(status) ? status : null;
  const enabled = Boolean(s?.enabled ?? b.enabled ?? config?.builtin_available ?? false);
  const running = Boolean(s?.running ?? b.running ?? false);
  const listen = s?.listen || b.listen || ":53";
  const upstream =
    s?.upstream || s?.upstream_dns?.[0] || b.upstream || "127.0.0.1:1053";
  const rawFallbacks =
    Array.isArray(s?.fallback_upstreams)
      ? s.fallback_upstreams
      : Array.isArray(b.fallback_upstreams)
      ? b.fallback_upstreams
      : Array.isArray(s?.fallback_dns) && s.fallback_dns.length > 0
      ? s.fallback_dns
      : [];
  const fallbackUpstreams = rawFallbacks.filter(
    (item): item is string => typeof item === "string" && item.trim().length > 0
  );
  const rawSource = s?.upstreams_source ?? b.upstreams_source;
  const upstreamsSource: "env" | "file" | "" =
    rawSource === "env" || rawSource === "file" ? rawSource : "";
  const rawMax = s?.max_fallback_upstreams ?? b.max_fallback_upstreams;
  const maxFallbackUpstreams =
    typeof rawMax === "number" && Number.isInteger(rawMax) && rawMax > 0
      ? rawMax
      : DEFAULT_MAX_FALLBACK_UPSTREAMS;
  const primaryDegraded = Boolean(s?.primary_degraded ?? b.primary_degraded ?? false);
  const rewritesCount =
    typeof s?.rewrites_count === "number"
      ? s.rewrites_count
      : typeof b.rewrites_count === "number"
      ? b.rewrites_count
      : fallbackRewritesCount;
  const numQueries =
    typeof s?.num_dns_queries === "number"
      ? s.num_dns_queries
      : typeof b.num_dns_queries === "number"
      ? b.num_dns_queries
      : 0;
  const numRewritten =
    typeof s?.num_rewritten === "number"
      ? s.num_rewritten
      : typeof b.num_rewritten === "number"
      ? b.num_rewritten
      : 0;
  const numErrors =
    typeof s?.num_errors === "number"
      ? s.num_errors
      : typeof b.num_errors === "number"
      ? b.num_errors
      : 0;
  const cacheEntries =
    typeof s?.cache_entries === "number"
      ? s.cache_entries
      : typeof b.cache_entries === "number"
      ? b.cache_entries
      : 0;
  const logSize =
    typeof s?.log_size === "number"
      ? s.log_size
      : typeof b.log_size === "number"
      ? b.log_size
      : 0;
  const logCapacity =
    typeof s?.log_capacity === "number"
      ? s.log_capacity
      : typeof b.log_capacity === "number"
      ? b.log_capacity
      : 0;
  const avgRaw =
    typeof s?.avg_processing_time_ms === "number"
      ? s.avg_processing_time_ms
      : typeof b.avg_processing_time_ms === "number"
      ? b.avg_processing_time_ms
      : 0;

  return {
    enabled,
    running,
    listen,
    upstream,
    fallbackUpstreams,
    upstreamsSource,
    maxFallbackUpstreams,
    primaryDegraded,
    rewritesCount,
    numQueries,
    numRewritten,
    numErrors,
    cacheEntries,
    logSize,
    logCapacity,
    avgMs: formatLatencyMs(avgRaw),
  };
}

export function effectiveProviderLabel(provider: EffectiveDnsProvider): string {
  if (provider === "builtin") return "内置 DNS 服务";
  if (provider === "adguard") return "外接 AdGuard Home";
  return "未启用 / 已停用";
}
