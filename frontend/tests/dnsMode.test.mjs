import { test } from "node:test";
import assert from "node:assert/strict";
import { api } from "../src/api/client.ts";
import {
  ADGUARD_QUERYLOG_STATUS_OPTIONS,
  BUILTIN_DNS_ENABLE_ENV,
  BUILTIN_QUERYLOG_STATUS_OPTIONS,
  DNS_PROVIDER_OPTIONS,
  buildDnsConfigSavePayload,
  canSaveDnsConfig,
  canSubmitDnsProtection,
  canonicalUpstreamKey,
  effectiveProviderLabel,
  formatLatencyMs,
  getBuiltinStatusSummary,
  getQuerylogBadge,
  getQuerylogStatusOptions,
  parseFallbackUpstreamsInput,
  resolveDnsViewMode,
  sanitizeQuerylogFiltersForProvider,
  sanitizeQuerylogStatusForProvider,
  shouldShowAghFields,
  validateBuiltinUpstreamsDraft,
} from "../src/utils/dnsMode.ts";

test("DNS provider options cover auto, builtin, adguard, and disabled", () => {
  assert.deepEqual(
    DNS_PROVIDER_OPTIONS.map((o) => o.id),
    ["auto", "builtin", "adguard", "disabled"]
  );
  assert.equal(BUILTIN_DNS_ENABLE_ENV, "GATEWAY_BUILTIN_DNS_ENABLED=1");
});

test("builtin mode strictly hides protection toggle and AGH-only controls", () => {
  const cfg = {
    configured: false,
    source: "none",
    url: "",
    username: "",
    password_set: false,
    timeout_seconds: 5,
    dns_provider: "builtin",
    effective_provider: "builtin",
    builtin_available: true,
    builtin_status: {
      enabled: true,
      running: true,
      listen: ":53",
      upstream: "127.0.0.1:1053",
      rewrites_count: 3,
      num_dns_queries: 120,
      num_rewritten: 14,
      num_errors: 2,
      cache_entries: 9,
      log_size: 80,
      log_capacity: 500,
      avg_processing_time_ms: 0.4567,
    },
    supports_protection: false,
  };
  const status = {
    configured: true,
    reachable: true,
    version: null,
    running: true,
    protection_enabled: true, // even if unexpectedly true, builtin must never expose protection toggle
    filtering_enabled: false,
    upstream_dns: ["127.0.0.1:1053"],
    fallback_dns: [],
    cache_enabled: true,
    cache_optimistic: false,
    aaaa_disabled: false,
    num_dns_queries: 120,
    num_blocked_filtering: 0,
    avg_processing_time_ms: 0.4567,
    cache_hit_ratio: null,
    cache_hit_sample_size: 0,
    cache_hit_source: null,
    top_queried_domains: [],
    top_clients: [],
    error: null,
    enabled: true,
    listen: "0.0.0.0:53",
    upstream: "127.0.0.1:1053",
    rewrites_count: 3,
    log_size: 80,
    log_capacity: 500,
    cache_entries: 9,
    num_rewritten: 14,
    num_errors: 2,
  };

  const mode = resolveDnsViewMode(cfg, status);
  assert.equal(mode.effectiveProvider, "builtin");
  assert.equal(mode.isBuiltin, true);
  assert.equal(mode.isAdguard, false);
  assert.equal(mode.supportsProtection, false);
  assert.equal(mode.showProtectionControls, false);
  assert.equal(mode.supportsRewriteDisable, false);
  assert.equal(mode.supportsDeepQuerylog, false);
  assert.equal(mode.activeReady, true);

  const summary = getBuiltinStatusSummary(cfg, status);
  assert.equal(summary.listen, "0.0.0.0:53");
  assert.equal(summary.upstream, "127.0.0.1:1053");
  assert.deepEqual(summary.fallbackUpstreams, []);
  assert.equal(summary.primaryDegraded, false);
  assert.equal(summary.rewritesCount, 3);
  assert.equal(summary.numQueries, 120);
  assert.equal(summary.numRewritten, 14);
  assert.equal(summary.numErrors, 2);
  assert.equal(summary.cacheEntries, 9);
  assert.equal(summary.logSize, 80);
  assert.equal(summary.logCapacity, 500);
  assert.equal(summary.avgMs, "0.46");
});

test("adguard mode preserves protection toggle, deep querylog, and rewrite disable controls", () => {
  const cfg = {
    configured: true,
    source: "file",
    url: "http://192.168.1.3:3000",
    username: "admin",
    password_set: true,
    timeout_seconds: 5,
    dns_provider: "auto",
    effective_provider: "adguard",
    builtin_available: true,
    builtin_status: null,
    supports_protection: true,
  };
  const status = {
    configured: true,
    reachable: true,
    version: "v0.107.75",
    running: true,
    protection_enabled: true,
    filtering_enabled: true,
    upstream_dns: ["127.0.0.1:1053"],
    fallback_dns: [],
    cache_enabled: true,
    cache_optimistic: true,
    aaaa_disabled: false,
    num_dns_queries: 500,
    num_blocked_filtering: 42,
    avg_processing_time_ms: 8.5,
    cache_hit_ratio: 62.5,
    cache_hit_sample_size: 200,
    cache_hit_source: "recent_querylog_sample",
    top_queried_domains: [],
    top_clients: [],
    error: null,
  };

  const mode = resolveDnsViewMode(cfg, status);
  assert.equal(mode.effectiveProvider, "adguard");
  assert.equal(mode.isAdguard, true);
  assert.equal(mode.supportsProtection, true);
  assert.equal(mode.showProtectionControls, true);
  assert.equal(mode.supportsRewriteDisable, true);
  assert.equal(mode.supportsDeepQuerylog, true);
  assert.equal(mode.activeReady, true);
});

test("disabled mode and unavailable builtin mode resolve safely without enabling protection", () => {
  const disabledMode = resolveDnsViewMode(
    {
      configured: false,
      source: "none",
      url: "",
      username: "",
      password_set: false,
      timeout_seconds: 5,
      dns_provider: "disabled",
      effective_provider: "disabled",
      builtin_available: false,
      builtin_status: null,
      supports_protection: false,
    },
    null
  );
  assert.equal(disabledMode.isDisabled, true);
  assert.equal(disabledMode.showProtectionControls, false);
  assert.equal(disabledMode.activeReady, false);
  assert.equal(effectiveProviderLabel("disabled"), "未启用 / 已停用");

  const unavailableBuiltin = resolveDnsViewMode(
    {
      configured: false,
      source: "none",
      url: "",
      username: "",
      password_set: false,
      timeout_seconds: 5,
      dns_provider: "builtin",
      effective_provider: "builtin",
      builtin_available: false,
      builtin_status: { enabled: false, running: false },
      supports_protection: false,
    },
    {
      configured: true,
      reachable: false,
      version: null,
      running: false,
      protection_enabled: false,
      filtering_enabled: false,
      upstream_dns: [],
      fallback_dns: [],
      cache_enabled: false,
      cache_optimistic: false,
      aaaa_disabled: false,
      num_dns_queries: 0,
      num_blocked_filtering: 0,
      avg_processing_time_ms: 0,
      cache_hit_ratio: null,
      cache_hit_sample_size: 0,
      cache_hit_source: null,
      top_queried_domains: [],
      top_clients: [],
      error: "内置 DNS 未启用或无法连接",
    }
  );
  assert.equal(unavailableBuiltin.isBuiltin, true);
  assert.equal(unavailableBuiltin.builtinAvailable, false);
  assert.equal(unavailableBuiltin.activeReady, false);
  assert.equal(unavailableBuiltin.showProtectionControls, false);
});

test("builtin and disabled modes hide AGH inputs and save without requiring AGH URL", () => {
  assert.equal(shouldShowAghFields("builtin"), false);
  assert.equal(shouldShowAghFields("disabled"), false);
  assert.equal(shouldShowAghFields("adguard"), true);
  assert.equal(shouldShowAghFields("auto"), true);

  assert.equal(canSaveDnsConfig("builtin", ""), true);
  assert.equal(canSaveDnsConfig("disabled", ""), true);
  assert.equal(canSaveDnsConfig("auto", ""), true);
  assert.equal(canSaveDnsConfig("adguard", "", false), false);
  assert.equal(canSaveDnsConfig("adguard", "", true), true);
  assert.equal(canSaveDnsConfig("adguard", "http://192.168.1.3:3000", false), true);

  // Builtin omits url/credentials even if stale inputs were present
  assert.deepEqual(
    buildDnsConfigSavePayload({
      dns_provider: "builtin",
      url: "http://192.168.1.3:3000",
      username: "admin",
      password: "secret",
      clear_password: true,
    }),
    { dns_provider: "builtin" }
  );

  // Disabled omits url/credentials
  assert.deepEqual(
    buildDnsConfigSavePayload({ dns_provider: "disabled", url: "" }),
    { dns_provider: "disabled" }
  );

  // Auto with empty URL saves provider only
  assert.deepEqual(
    buildDnsConfigSavePayload({ dns_provider: "auto", url: "   " }),
    { dns_provider: "auto" }
  );

  // AdGuard without URL and not previously configured throws
  assert.throws(() =>
    buildDnsConfigSavePayload({ dns_provider: "adguard", url: "", aghConfigured: false })
  );

  // AdGuard already configured via env without local edits switches provider without overwriting agh.env
  assert.deepEqual(
    buildDnsConfigSavePayload({
      dns_provider: "adguard",
      url: "http://agh.test",
      aghConfigured: true,
      aghDirty: false,
    }),
    { dns_provider: "adguard" }
  );

  // AdGuard with dirty URL and clear_password sends complete payload
  assert.deepEqual(
    buildDnsConfigSavePayload({
      dns_provider: "adguard",
      url: " http://192.168.1.3:3000 ",
      username: " admin ",
      clear_password: true,
      timeout_seconds: 8,
      aghDirty: true,
    }),
    {
      dns_provider: "adguard",
      url: "http://192.168.1.3:3000",
      username: "admin",
      clear_password: true,
      timeout_seconds: 8,
    }
  );
});

test("querylog status options and row badges align strictly with builtin vs AGH contracts", () => {
  assert.deepEqual(
    getQuerylogStatusOptions("builtin").map((o) => o.value),
    ["all", "rewritten", "fallback", "error"]
  );
  assert.deepEqual(
    getQuerylogStatusOptions("builtin").map((o) => o.label),
    ["全部", "自定义重写", "备用上游", "失败"]
  );
  assert.equal(
    BUILTIN_QUERYLOG_STATUS_OPTIONS.some(
      (o) => o.value === "blocked" || o.value === "whitelisted" || o.value === "cached"
    ),
    false
  );
  assert.deepEqual(getQuerylogStatusOptions("adguard"), ADGUARD_QUERYLOG_STATUS_OPTIONS);
  assert.equal(
    ADGUARD_QUERYLOG_STATUS_OPTIONS.some((o) => o.value === "cached" && o.label === "缓存命中"),
    true
  );

  // Switching from AGH "cached"/"blocked"/"deep" filters to builtin resets safely to "all" + "fast"
  assert.equal(sanitizeQuerylogStatusForProvider("cached", "builtin"), "all");
  assert.equal(sanitizeQuerylogStatusForProvider("blocked", "builtin"), "all");
  assert.equal(sanitizeQuerylogStatusForProvider("deep", "builtin"), "all");
  assert.equal(sanitizeQuerylogStatusForProvider("whitelisted", "builtin"), "all");
  assert.equal(sanitizeQuerylogStatusForProvider("rewritten", "builtin"), "rewritten");
  assert.equal(sanitizeQuerylogStatusForProvider("fallback", "builtin"), "fallback");
  assert.equal(sanitizeQuerylogStatusForProvider("error", "builtin"), "error");
  assert.equal(sanitizeQuerylogStatusForProvider("fallback", "adguard"), "all");
  assert.equal(sanitizeQuerylogStatusForProvider("error", "adguard"), "all");
  assert.equal(sanitizeQuerylogStatusForProvider("cached", "adguard"), "cached");
  assert.equal(sanitizeQuerylogStatusForProvider("blocked", "adguard"), "blocked");
  assert.deepEqual(
    sanitizeQuerylogFiltersForProvider({ responseStatus: "cached", queryMode: "deep" }, "builtin"),
    { responseStatus: "all", queryMode: "fast" }
  );
  assert.deepEqual(
    sanitizeQuerylogFiltersForProvider({ responseStatus: "blocked", queryMode: "deep" }, "builtin"),
    { responseStatus: "all", queryMode: "fast" }
  );
  assert.deepEqual(
    sanitizeQuerylogFiltersForProvider({ responseStatus: "deep", queryMode: "deep" }, "builtin"),
    { responseStatus: "all", queryMode: "fast" }
  );
  assert.deepEqual(
    sanitizeQuerylogFiltersForProvider({ responseStatus: "rewritten", queryMode: "deep" }, "builtin"),
    { responseStatus: "rewritten", queryMode: "fast" }
  );
  assert.deepEqual(
    sanitizeQuerylogFiltersForProvider({ responseStatus: "fallback", queryMode: "deep" }, "builtin"),
    { responseStatus: "fallback", queryMode: "fast" }
  );
  assert.deepEqual(
    sanitizeQuerylogFiltersForProvider({ responseStatus: "blocked", queryMode: "deep" }, "adguard"),
    { responseStatus: "blocked", queryMode: "deep" }
  );
  assert.deepEqual(
    sanitizeQuerylogFiltersForProvider({ responseStatus: "cached", queryMode: "fast" }, "adguard"),
    { responseStatus: "cached", queryMode: "fast" }
  );

  // Builtin row badges
  assert.equal(
    getQuerylogBadge({ reason: "Rewrite", status: "rewritten", rcode: "NOERROR", cached: false }, "builtin").label,
    "已重写"
  );
  assert.equal(
    getQuerylogBadge({ reason: "Upstream", status: "forwarded", rcode: "NOERROR", cached: false }, "builtin").label,
    "已转发"
  );
  assert.equal(
    getQuerylogBadge({ reason: "Upstream", status: "forwarded", rcode: "NOERROR", cached: true }, "builtin").label,
    "缓存命中"
  );
  assert.deepEqual(
    getQuerylogBadge({ reason: "Fallback", status: "forwarded", rcode: "NOERROR", cached: false }, "builtin"),
    { label: "备用转发", bg: "var(--warning-soft)", fg: "var(--warning-ink)" }
  );
  assert.equal(
    getQuerylogBadge({ reason: "Upstream", status: "nxdomain", rcode: "NXDOMAIN", cached: false }, "builtin").label,
    "NXDOMAIN"
  );
  assert.equal(
    getQuerylogBadge({ reason: "UpstreamError", status: "servfail", rcode: "SERVFAIL", cached: false }, "builtin").label,
    "错误"
  );
  assert.equal(
    getQuerylogBadge({ reason: "UpstreamError", status: "refused", rcode: "REFUSED", cached: false }, "builtin").label,
    "错误"
  );

  // AGH row badges preserved
  assert.equal(
    getQuerylogBadge({ reason: "FilteredBlackList", status: "NOERROR", cached: false }, "adguard").label,
    "已拦截"
  );
  assert.equal(
    getQuerylogBadge({ reason: "NotFilteredWhiteList", status: "NOERROR", cached: false }, "adguard").label,
    "白名单"
  );
  assert.equal(
    getQuerylogBadge({ reason: "NotFilteredNotFound", status: "NOERROR", cached: false }, "adguard").label,
    "已放行"
  );
  assert.equal(formatLatencyMs(0.256), "0.26");
  assert.equal(formatLatencyMs(12), "12");
  assert.equal(formatLatencyMs(undefined), "0");
});

test("DNS write API calls send X-PolicyGate-CSRF: 1 and match backend endpoints", async (t) => {
  const calls = [];
  t.mock.method(globalThis, "fetch", async (path, init = {}) => {
    calls.push({
      method: init.method || "GET",
      path,
      headers: init.headers || {},
      body: init.body ? JSON.parse(init.body) : undefined,
    });
    return Response.json({ ok: true });
  });

  await api.saveDnsConfig({ dns_provider: "builtin" });
  await api.testDnsConfig({ url: "http://192.168.1.3:3000" });
  await api.deleteDnsConfig();
  await api.addDnsRewrite({ domain: "*.home.lan", answer: "192.168.1.50", enabled: true });
  await api.updateDnsRewrite(
    { domain: "nas.home.lan", answer: "192.168.1.50", enabled: true },
    { domain: "nas.home.lan", answer: "192.168.1.60", enabled: true }
  );
  await api.deleteDnsRewrite("nas.home.lan", "192.168.1.60");
  await api.clearDnsCache();
  await api.setDnsProtection(true);
  await api.updateBuiltinDnsUpstreams({
    upstream: "10.0.0.22:53",
    fallback_upstreams: ["127.0.0.1:1053", "223.5.5.5:53"],
  });
  await api.resetBuiltinDnsUpstreams();
  await api.getDnsQuerylog({ search: "home.lan", response_status: "rewritten", client: "nas", limit: 50 });
  await api.getDnsQuerylog({ response_status: "all", limit: 120 });

  assert.equal(calls.length, 12);
  for (const writeCall of calls.slice(0, 10)) {
    assert.equal(writeCall.headers["X-PolicyGate-CSRF"], "1", `${writeCall.method} ${writeCall.path} missing CSRF`);
  }
  assert.deepEqual(calls[0].body, { dns_provider: "builtin" });
  assert.equal(calls[0].method, "PUT");
  assert.equal(calls[0].path, "/api/dns/config");
  assert.equal(calls[8].method, "PUT");
  assert.equal(calls[8].path, "/api/dns/upstreams");
  assert.deepEqual(calls[8].body, {
    upstream: "10.0.0.22:53",
    fallback_upstreams: ["127.0.0.1:1053", "223.5.5.5:53"],
  });
  assert.equal(calls[9].method, "DELETE");
  assert.equal(calls[9].path, "/api/dns/upstreams");
  assert.equal(
    calls[10].path,
    "/api/dns/querylog?search=home.lan&response_status=rewritten&limit=50&client=nas"
  );
  assert.equal(calls[11].path, "/api/dns/querylog?limit=120");
});

test("regression: stale AGH config with builtin status vetoes protection controls and submission", () => {
  const staleAghConfig = {
    configured: true,
    source: "file",
    url: "http://192.168.1.3:3000",
    username: "admin",
    password_set: true,
    timeout_seconds: 5,
    dns_provider: "auto",
    effective_provider: "adguard",
    builtin_available: false,
    builtin_status: null,
    supports_protection: true,
  };

  const baseStatus = {
    configured: true,
    reachable: true,
    version: null,
    running: true,
    protection_enabled: true,
    filtering_enabled: false,
    upstream_dns: ["127.0.0.1:1053"],
    fallback_dns: [],
    cache_enabled: true,
    cache_optimistic: false,
    aaaa_disabled: false,
    num_dns_queries: 18,
    num_blocked_filtering: 0,
    avg_processing_time_ms: 0.3,
    cache_hit_ratio: null,
    cache_hit_sample_size: 0,
    cache_hit_source: null,
    top_queried_domains: [],
    top_clients: [],
    error: null,
  };

  // Case 1: explicit provider === "builtin"
  const byProvider = resolveDnsViewMode(staleAghConfig, { ...baseStatus, provider: "builtin" });
  assert.equal(byProvider.effectiveProvider, "builtin");
  assert.equal(byProvider.supportsProtection, false);
  assert.equal(byProvider.showProtectionControls, false);
  assert.equal(canSubmitDnsProtection(staleAghConfig, { ...baseStatus, provider: "builtin" }), false);

  // Case 2: explicit supports_protection === false
  const byFlag = resolveDnsViewMode(staleAghConfig, { ...baseStatus, supports_protection: false });
  assert.equal(byFlag.supportsProtection, false);
  assert.equal(byFlag.showProtectionControls, false);
  assert.equal(canSubmitDnsProtection(staleAghConfig, { ...baseStatus, supports_protection: false }), false);

  // Case 3: builtin status metrics (listen / num_rewritten / cache_entries) override stale AGH config
  const byMetrics = resolveDnsViewMode(staleAghConfig, {
    ...baseStatus,
    listen: ":53",
    num_rewritten: 4,
    cache_entries: 2,
  });
  assert.equal(byMetrics.effectiveProvider, "builtin");
  assert.equal(byMetrics.supportsProtection, false);
  assert.equal(byMetrics.showProtectionControls, false);
  assert.equal(
    canSubmitDnsProtection(staleAghConfig, {
      ...baseStatus,
      listen: ":53",
      num_rewritten: 4,
      cache_entries: 2,
    }),
    false
  );
});

test("getBuiltinStatusSummary reads fallback upstreams and primary_degraded from status or config", () => {
  const fromFallbackDns = getBuiltinStatusSummary(null, {
    configured: true,
    reachable: true,
    version: null,
    running: true,
    protection_enabled: false,
    filtering_enabled: false,
    upstream_dns: ["127.0.0.1:1053"],
    fallback_dns: ["223.5.5.5:53", "119.29.29.29:53"],
    primary_degraded: true,
    cache_enabled: true,
    cache_optimistic: false,
    aaaa_disabled: false,
    num_dns_queries: 10,
    num_blocked_filtering: 0,
    avg_processing_time_ms: 1.2,
    cache_hit_ratio: null,
    cache_hit_sample_size: 0,
    cache_hit_source: null,
    top_queried_domains: [],
    top_clients: [],
    error: null,
  });
  assert.deepEqual(fromFallbackDns.fallbackUpstreams, ["223.5.5.5:53", "119.29.29.29:53"]);
  assert.equal(fromFallbackDns.primaryDegraded, true);

  const fromStatusFallbackUpstreams = getBuiltinStatusSummary(null, {
    configured: true,
    reachable: true,
    version: null,
    running: true,
    protection_enabled: false,
    filtering_enabled: false,
    upstream_dns: ["127.0.0.1:1053"],
    fallback_dns: [],
    fallback_upstreams: ["1.1.1.1:53"],
    primary_degraded: false,
    cache_enabled: true,
    cache_optimistic: false,
    aaaa_disabled: false,
    num_dns_queries: 10,
    num_blocked_filtering: 0,
    avg_processing_time_ms: 1.2,
    cache_hit_ratio: null,
    cache_hit_sample_size: 0,
    cache_hit_source: null,
    top_queried_domains: [],
    top_clients: [],
    error: null,
  });
  assert.deepEqual(fromStatusFallbackUpstreams.fallbackUpstreams, ["1.1.1.1:53"]);
  assert.equal(fromStatusFallbackUpstreams.primaryDegraded, false);

  const fromConfigBuiltinStatus = getBuiltinStatusSummary(
    {
      configured: false,
      source: "none",
      url: "",
      username: "",
      password_set: false,
      timeout_seconds: 5,
      dns_provider: "builtin",
      effective_provider: "builtin",
      builtin_available: true,
      builtin_status: {
        enabled: true,
        running: true,
        listen: ":53",
        upstream: "127.0.0.1:1053",
        fallback_upstreams: ["223.5.5.5:53"],
        primary_degraded: true,
      },
      supports_protection: false,
    },
    null
  );
  assert.deepEqual(fromConfigBuiltinStatus.fallbackUpstreams, ["223.5.5.5:53"]);
  assert.equal(fromConfigBuiltinStatus.primaryDegraded, true);
  assert.equal(fromConfigBuiltinStatus.maxFallbackUpstreams, 5);
});

test("regression: getBuiltinStatusSummary never leaks AdGuard fallback_dns in auto+adguard mode", () => {
  const aghStatus = {
    configured: true,
    reachable: true,
    version: "v0.107.75",
    running: true,
    protection_enabled: true,
    filtering_enabled: true,
    upstream_dns: ["8.8.8.8"],
    fallback_dns: ["9.9.9.9"],
    cache_enabled: true,
    cache_optimistic: false,
    aaaa_disabled: false,
    num_dns_queries: 320,
    num_blocked_filtering: 12,
    avg_processing_time_ms: 4.5,
    cache_hit_ratio: 50,
    cache_hit_sample_size: 100,
    cache_hit_source: "recent_querylog_sample",
    top_queried_domains: [],
    top_clients: [],
    error: null,
  };

  // Case 1: builtin_status has empty fallback_upstreams -> must NOT leak AGH 9.9.9.9
  const withEmptyBuiltinFallbacks = getBuiltinStatusSummary(
    {
      configured: true,
      source: "file",
      url: "http://192.168.1.3:3000",
      username: "admin",
      password_set: true,
      timeout_seconds: 5,
      dns_provider: "auto",
      effective_provider: "adguard",
      builtin_available: true,
      builtin_status: {
        enabled: true,
        running: true,
        listen: ":53",
        upstream: "127.0.0.1:1053",
        fallback_upstreams: [],
        upstreams_source: "env",
        max_fallback_upstreams: 5,
        primary_degraded: false,
      },
      supports_protection: true,
    },
    aghStatus
  );
  assert.equal(withEmptyBuiltinFallbacks.upstream, "127.0.0.1:1053");
  assert.deepEqual(withEmptyBuiltinFallbacks.fallbackUpstreams, []);
  assert.equal(withEmptyBuiltinFallbacks.upstreamsSource, "env");

  // Case 2: builtin_status has explicit fallback_upstreams -> preserves builtin list without AGH 9.9.9.9
  const withBuiltinFallbacks = getBuiltinStatusSummary(
    {
      configured: true,
      source: "file",
      url: "http://192.168.1.3:3000",
      username: "admin",
      password_set: true,
      timeout_seconds: 5,
      dns_provider: "auto",
      effective_provider: "adguard",
      builtin_available: true,
      builtin_status: {
        enabled: true,
        running: true,
        listen: ":53",
        upstream: "10.0.0.22:53",
        fallback_upstreams: ["127.0.0.1:1053"],
        upstreams_source: "file",
      },
      supports_protection: true,
    },
    aghStatus
  );
  assert.equal(withBuiltinFallbacks.upstream, "10.0.0.22:53");
  assert.deepEqual(withBuiltinFallbacks.fallbackUpstreams, ["127.0.0.1:1053"]);
  assert.equal(withBuiltinFallbacks.upstreamsSource, "file");

  // Case 3: builtin_status is null while AGH status is active -> must NOT leak AGH fallback_dns
  const withNullBuiltinStatus = getBuiltinStatusSummary(
    {
      configured: true,
      source: "file",
      url: "http://192.168.1.3:3000",
      username: "admin",
      password_set: true,
      timeout_seconds: 5,
      dns_provider: "auto",
      effective_provider: "adguard",
      builtin_available: false,
      builtin_status: null,
      supports_protection: true,
    },
    aghStatus
  );
  assert.deepEqual(withNullBuiltinStatus.fallbackUpstreams, []);
});

test("parseFallbackUpstreamsInput and validateBuiltinUpstreamsDraft normalize and validate inputs", () => {
  assert.deepEqual(
    parseFallbackUpstreamsInput(" 223.5.5.5 , 119.29.29.29\n223.5.5.5，1.1.1.1:5353; 8.8.8.8；\n "),
    ["223.5.5.5", "119.29.29.29", "1.1.1.1:5353", "8.8.8.8"]
  );
  assert.deepEqual(parseFallbackUpstreamsInput("   \n , "), []);

  // Empty primary rejected
  assert.equal(validateBuiltinUpstreamsDraft("  ", "223.5.5.5").ok, false);
  // Scheme rejected
  assert.equal(validateBuiltinUpstreamsDraft("https://1.1.1.1", "").ok, false);
  assert.equal(validateBuiltinUpstreamsDraft("127.0.0.1:1053", "http://223.5.5.5").ok, false);

  // Deduplicates and removes entries matching primary (including implicit :53)
  const deduped = validateBuiltinUpstreamsDraft(
    " 223.5.5.5 ",
    "223.5.5.5:53\n127.0.0.1:1053, 127.0.0.1:1053\n119.29.29.29\n119.29.29.29:53"
  );
  assert.equal(deduped.ok, true);
  assert.deepEqual(deduped.payload, {
    upstream: "223.5.5.5",
    fallback_upstreams: ["127.0.0.1:1053", "119.29.29.29"],
  });

  // Exceeding limit (default 5) fails; exactly 5 passes
  const six = validateBuiltinUpstreamsDraft(
    "127.0.0.1:1053",
    "1.1.1.1\n2.2.2.2\n3.3.3.3\n4.4.4.4\n5.5.5.5\n6.6.6.6"
  );
  assert.equal(six.ok, false);
  assert.match(six.error || "", /5/);

  const fivePlusPrimaryDup = validateBuiltinUpstreamsDraft(
    "127.0.0.1:1053",
    "127.0.0.1:1053\n1.1.1.1\n2.2.2.2\n3.3.3.3\n4.4.4.4\n5.5.5.5"
  );
  assert.equal(fivePlusPrimaryDup.ok, true);
  assert.equal(fivePlusPrimaryDup.payload?.fallback_upstreams.length, 5);
});

test("canonicalUpstreamKey and validateBuiltinUpstreamsDraft strip trailing dot on domain hosts like backend", () => {
  // Direct canonical key checks: domain trailing dot stripped (case-insensitive), IPv4/IPv6 preserved
  assert.equal(canonicalUpstreamKey("dns.example."), "dns.example:53");
  assert.equal(canonicalUpstreamKey("dns.example"), "dns.example:53");
  assert.equal(canonicalUpstreamKey("dns.example.:53"), "dns.example:53");
  assert.equal(canonicalUpstreamKey("DNS.Example.:5353"), "dns.example:5353");
  assert.equal(canonicalUpstreamKey("dns.example:5353"), "dns.example:5353");
  assert.equal(canonicalUpstreamKey("1.1.1.1"), "1.1.1.1:53");
  assert.equal(canonicalUpstreamKey("1.1.1.1:53"), "1.1.1.1:53");
  assert.equal(canonicalUpstreamKey("1.1.1.1."), "1.1.1.1.:53");
  assert.equal(canonicalUpstreamKey("::1"), "[::1]:53");
  assert.equal(canonicalUpstreamKey("[::1]"), "[::1]:53");
  assert.equal(canonicalUpstreamKey("[::1]:5353"), "[::1]:5353");

  // 1. dns.example. and dns.example (with/without port, mixed case) deduplicate to 1 entry per port
  const dupDomains = validateBuiltinUpstreamsDraft(
    "127.0.0.1:1053",
    "dns.example.\ndns.example\ndns.example.:53\nDNS.Example:53\nDNS.Example.:5353\ndns.example:5353"
  );
  assert.equal(dupDomains.ok, true);
  assert.deepEqual(dupDomains.payload, {
    upstream: "127.0.0.1:1053",
    fallback_upstreams: ["dns.example.", "DNS.Example.:5353"],
  });

  // 2. Fallback dns.example. matching primary dns.example:53 (and vice versa) is skipped
  const matchesPrimaryWithPort = validateBuiltinUpstreamsDraft(
    "dns.example:53",
    "dns.example.\nDNS.Example.:53\n223.5.5.5"
  );
  assert.equal(matchesPrimaryWithPort.ok, true);
  assert.deepEqual(matchesPrimaryWithPort.payload, {
    upstream: "dns.example:53",
    fallback_upstreams: ["223.5.5.5"],
  });

  const matchesPrimaryBare = validateBuiltinUpstreamsDraft(
    "dns.example",
    "dns.example.\ndns.example.:53\n1.1.1.1"
  );
  assert.equal(matchesPrimaryBare.ok, true);
  assert.deepEqual(matchesPrimaryBare.payload, {
    upstream: "dns.example",
    fallback_upstreams: ["1.1.1.1"],
  });

  // 3. 5 unique fallbacks + 1 trailing-dot duplicate (6 lines total) passes without exceeding limit of 5
  const fiveUniquePlusTrailingDotDup = validateBuiltinUpstreamsDraft(
    "127.0.0.1:1053",
    "dns1.example\ndns2.example\ndns3.example\ndns4.example\ndns5.example\ndns1.example."
  );
  assert.equal(fiveUniquePlusTrailingDotDup.ok, true);
  assert.deepEqual(fiveUniquePlusTrailingDotDup.payload?.fallback_upstreams, [
    "dns1.example",
    "dns2.example",
    "dns3.example",
    "dns4.example",
    "dns5.example",
  ]);

  const fiveUniquePlusPrimaryTrailingDotDup = validateBuiltinUpstreamsDraft(
    "dns.example",
    "dns.example.\ndns1.example\ndns2.example\ndns3.example\ndns4.example\ndns5.example"
  );
  assert.equal(fiveUniquePlusPrimaryTrailingDotDup.ok, true);
  assert.equal(fiveUniquePlusPrimaryTrailingDotDup.payload?.fallback_upstreams.length, 5);
});
