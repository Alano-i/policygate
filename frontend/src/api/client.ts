import type {
  ExternalSubscriptionsResponse,
  ClashConnectionsSnapshot,
  ConnAgentEntry,
  ConnAgentsResponse,
  DelayTestResponse,
  DeploymentMode,
  DiagnosticsRunResponse,
  DnsActionResponse,
  DnsConfigDeleteResponse,
  DnsConfigResponse,
  DnsConfigTestResponse,
  DnsQuerylogResponse,
  DnsRewriteItem,
  DnsRewritesResponse,
  DnsStatusResponse,
  DomainTestResponse,
  EnrichConnectionsResponse,
  FeatureFlags,
  GatewayCapabilitiesResponse,
  GatewayDriverKind,
  GatewayOverlayDetectResponse,
  GatewaySync,
  GatewayOverlayResponse,
  GatewayTestResponse,
  GeositePreviewResponse,
  HistoryCommit,
  IPTVStatus,
  NodesResponse,
  OverlayPreset,
  PipelineLog,
  PipelineResult,
  PipelineStep,
  PolicyDocument,
  PolicyResponse,
  ProbeRulesetResponse,
  QuotaForecastResponse,
  RulesetIndexStatus,
  RulesetSearchResponse,
  RuntimeOverview,
  RuntimeSettingsResponse,
  SSHSettingsResponse,
  SSHTestResponse,
  SetupStatusResponse,
  StructuredDiff,
  SubscriptionLinksResponse,
  SubscriptionNodesPreviewResponse,
  SubscriptionSyncResult,
  SurgeVerifyResponse,
  SystemStatus,
  TargetSingBoxVersion,
  TrafficDevicesResponse,
  TrafficLeaksResponse,
  TrafficRange,
  TrafficScope,
  TrafficSummaryResponse,
  UniFiSettingsResponse,
  UniFiSyncResponse,
  UniFiTestResponse,
  VPSMonitorsResponse,
  VPSTestResponse,
} from "../types";

export interface AuthStatus {
  auth_required: boolean;
  authenticated: boolean;
}

// A rejected WebSocket handshake does not expose the HTTP status to the browser.
export async function recheckSession() {
  const status = await api.authStatus();
  if (status.auth_required && !status.authenticated) {
    window.dispatchEvent(new Event("policygate:unauthorized"));
  }
}

async function adminFetch(path: string, init: RequestInit) {
  const res = await fetch(path, { ...init, credentials: "same-origin" });
  if (res.status === 401 && !path.startsWith("/api/auth/")) {
    window.dispatchEvent(new Event("policygate:unauthorized"));
  }
  return res;
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await adminFetch(path, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
  });
  const text = await res.text();
  if (!res.ok) throw new HttpError(res.status, text);
  return text ? JSON.parse(text) as T : undefined as T;
}

function errorDetail(value: unknown): string {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return value.map(errorDetail).filter(Boolean).join("，");
  if (!value || typeof value !== "object") return "";
  const obj = value as Record<string, unknown>;
  return errorDetail(obj.detail ?? obj.message ?? obj.msg ?? obj.error ?? obj.errors);
}

export class HttpError extends Error {
  readonly status: number;
  constructor(status: number, body: string) {
    let message = body;
    try { message = errorDetail(JSON.parse(body)); } catch { /* plain text */ }
    if (/^\s*</.test(message)) message = "";
    message = message.replace(/\s+/g, " ").trim().slice(0, 240);
    super(`HTTP ${status}${message ? " · " + message : ""}`);
    this.status = status;
  }
}

// All policy endpoints mutate the same document. A second stale whole-document
// write must never wait in a queue and overwrite the first result.
let savingPolicy = false;
async function writeDraft(path: string, method: "POST" | "PUT", body?: unknown) {
  if (savingPolicy) throw new Error("草稿正在保存，请稍后重试");
  savingPolicy = true;
  try {
    return await req<PolicyResponse>(path, { method, body: JSON.stringify(body) });
  } finally {
    savingPolicy = false;
  }
}

export const api = {
  authStatus: () => req<AuthStatus>("/api/auth/status"),
  login: (token: string) => req("/api/auth/login", { method: "POST", body: JSON.stringify({ token }) }),
  logout: () => req("/api/auth/logout", { method: "POST" }),
  getStatus: () => req<SystemStatus>("/api/status"),
  getFeatures: (signal?: AbortSignal) => req<FeatureFlags>("/api/features", { signal }),
  getGatewayCapabilities: (refresh = false, signal?: AbortSignal) =>
    req<GatewayCapabilitiesResponse>(
      refresh ? "/api/gateway/capabilities?refresh=1" : "/api/gateway/capabilities", { signal }),

  // Policy
  getPolicy: () => req<PolicyResponse>("/api/policy"),
  savePolicy: (policy: PolicyDocument) => writeDraft("/api/policy", "PUT", { policy }),
  saveRawYaml: (raw_yaml: string) => writeDraft("/api/policy", "PUT", { raw_yaml }),
  resetDraft: () => writeDraft("/api/policy/reset-draft", "POST"),
  testDomain: (query: string, signal?: AbortSignal) =>
    req<DomainTestResponse>("/api/policy/test-domain", {
      signal, method: "POST",
      body: JSON.stringify({ query }),
    }),
  quickAdd: (payload: Record<string, unknown>) => writeDraft("/api/policy/quick-add", "POST", payload),
  probeRuleset: (payload: { kind: string; category: string; surge_list?: string | string[] }, signal?: AbortSignal) =>
    req<ProbeRulesetResponse>("/api/policy/probe-ruleset", {
      signal,
      method: "POST",
      body: JSON.stringify(payload),
    }),

  // Ruleset Index
  getRulesetsStatus: (signal?: AbortSignal) => req<RulesetIndexStatus>("/api/rulesets/status", { signal }),
  refreshRulesets: () => req<RulesetIndexStatus>("/api/rulesets/refresh", { method: "POST" }),
  searchRulesets: (q: string, limit = 20, signal?: AbortSignal) =>
    req<RulesetSearchResponse>(`/api/rulesets/search?q=${encodeURIComponent(q)}&limit=${limit}`, { signal }),
  previewGeosite: (category: string, q = "", limit = 60, signal?: AbortSignal) =>
    req<GeositePreviewResponse>(
      `/api/rulesets/geosite/${encodeURIComponent(category)}?q=${encodeURIComponent(q)}&limit=${limit}`, { signal }),
  verifySurgeList: (surge_list: string, domain?: string, signal?: AbortSignal) =>
    req<SurgeVerifyResponse>("/api/rulesets/verify-surge", {
      signal,
      method: "POST",
      body: JSON.stringify({ surge_list, domain: domain || undefined }),
    }),

  // Nodes
  listNodes: () => req<NodesResponse>("/api/nodes"),
  importNodeUris: (uris: string) =>
    req<NodesResponse>("/api/nodes/import-uri", {
      method: "POST",
      body: JSON.stringify({ uris }),
    }),
  createNode: (payload: Record<string, unknown>) =>
    req<NodesResponse>("/api/nodes", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateNode: (id: string, payload: Record<string, unknown>) =>
    req<NodesResponse>(`/api/nodes/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  toggleNode: (id: string, enabled: boolean) =>
    req<NodesResponse>(`/api/nodes/${id}/toggle`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    }),
  reorderNodes: (ids: string[]) =>
    req<NodesResponse>("/api/nodes/reorder", {
      method: "POST",
      body: JSON.stringify({ ids }),
    }),
  deleteNode: (id: string) =>
    req<NodesResponse>(`/api/nodes/${id}`, { method: "DELETE" }),
  getSubscriptionLinks: (reveal = false, signal?: AbortSignal) =>
    req<SubscriptionLinksResponse>(`/api/nodes/subscription-links?reveal=${reveal ? "true" : "false"}`, { signal }),

  // External Subscriptions
  listSubscriptions: (signal?: AbortSignal) => req<ExternalSubscriptionsResponse>("/api/subscriptions", { signal }),
  createSubscription: (payload: Record<string, unknown>) =>
    req<ExternalSubscriptionsResponse>("/api/subscriptions", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateSubscription: (subId: string, payload: Record<string, unknown>) =>
    req<ExternalSubscriptionsResponse>(`/api/subscriptions/${encodeURIComponent(subId)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteSubscription: (subId: string) =>
    req<ExternalSubscriptionsResponse>(`/api/subscriptions/${encodeURIComponent(subId)}`, {
      method: "DELETE",
    }),
  syncSubscription: (subId: string) =>
    req<SubscriptionSyncResult & ExternalSubscriptionsResponse>(
      `/api/subscriptions/${encodeURIComponent(subId)}/sync`,
      { method: "POST" }
    ),
  syncAllSubscriptions: () =>
    req<ExternalSubscriptionsResponse>("/api/subscriptions/sync-all", { method: "POST" }),
  previewSubscriptionNodes: (subId: string, signal?: AbortSignal) =>
    req<SubscriptionNodesPreviewResponse>(`/api/subscriptions/${encodeURIComponent(subId)}/nodes`, { signal }),

  // IPTV
  getIptvStatus: (signal?: AbortSignal) => req<IPTVStatus>("/api/iptv/status", { signal }),
  refreshIptv: () => req<IPTVStatus>("/api/iptv/refresh", { method: "POST" }),

  // Live Runtime & Clash Same-Origin Proxy
  getRuntimeOverview: (signal?: AbortSignal) => req<RuntimeOverview>("/api/runtime/overview", { signal }),
  testProxyDelays: (names: string[], url?: string, timeout_ms?: number) =>
    req<DelayTestResponse>("/api/runtime/delay-test", {
      method: "POST",
      body: JSON.stringify({
        names,
        ...(url ? { url } : {}),
        ...(timeout_ms ? { timeout_ms } : {}),
      }),
    }),
  selectClashProxy: (groupName: string, targetName: string) =>
    req<void>(`/api/clash/proxies/${encodeURIComponent(groupName)}`, {
      method: "PUT",
      body: JSON.stringify({ name: targetName }),
    }),
  getClashConnections: (signal?: AbortSignal) => req<ClashConnectionsSnapshot>("/api/clash/connections", { signal }),
  closeClashConnection: (id: string) =>
    req<void>(`/api/clash/connections/${encodeURIComponent(id)}`, { method: "DELETE" }),
  closeAllClashConnections: () =>
    req<void>("/api/clash/connections", { method: "DELETE" }),

  // VPS Traffic Quota Monitor (KiwiVM / SolusVM)
  listVpsMonitors: (signal?: AbortSignal) => req<VPSMonitorsResponse>("/api/vps/monitors", { signal }),
  createVpsMonitor: (payload: Record<string, unknown>) =>
    req<VPSMonitorsResponse>("/api/vps/monitors", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateVpsMonitor: (id: string, payload: Record<string, unknown>) =>
    req<VPSMonitorsResponse>(`/api/vps/monitors/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteVpsMonitor: (id: string) =>
    req<VPSMonitorsResponse>(`/api/vps/monitors/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  refreshVpsMonitors: (monitor_id?: string) =>
    req<VPSMonitorsResponse>("/api/vps/refresh", {
      method: "POST",
      body: JSON.stringify(monitor_id ? { monitor_id } : {}),
    }),
  testVpsMonitor: (payload: Record<string, unknown>) =>
    req<VPSTestResponse>("/api/vps/test", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  // Traffic Analytics, Leaks Audit, Quota Forecast, Devices & Container Attribution
  getTrafficSummary: (params: {
    range: TrafficRange;
    scope: TrafficScope;
    tier?: string;
    tag?: string;
    outbound?: string;
    client_key?: string;
    scene?: string;
  }, signal?: AbortSignal) => {
    const qs = new URLSearchParams();
    qs.set("range", params.range);
    qs.set("scope", params.scope);
    if (params.tier) qs.set("tier", params.tier);
    if (params.tag) qs.set("tag", params.tag);
    if (params.outbound) qs.set("outbound", params.outbound);
    if (params.client_key) qs.set("client_key", params.client_key);
    if (params.scene) qs.set("scene", params.scene);
    return req<TrafficSummaryResponse>(`/api/traffic/summary?${qs.toString()}`, { signal });
  },
  getTrafficLeaks: (range: "24h" | "7d" = "24h", signal?: AbortSignal) =>
    req<TrafficLeaksResponse>(`/api/traffic/leaks?range=${encodeURIComponent(range)}`, { signal }),
  getQuotaForecast: (signal?: AbortSignal) => req<QuotaForecastResponse>("/api/traffic/quota-forecast", { signal }),
  listTrafficDevices: (signal?: AbortSignal) => req<TrafficDevicesResponse>("/api/traffic/devices", { signal }),
  setDeviceAlias: (ip: string, alias: string, note = "") =>
    req<TrafficDevicesResponse>(`/api/traffic/devices/${encodeURIComponent(ip)}`, {
      method: "PUT",
      body: JSON.stringify({ alias, note }),
    }),
  deleteDeviceAlias: (ip: string) =>
    req<TrafficDevicesResponse>(`/api/traffic/devices/${encodeURIComponent(ip)}`, {
      method: "DELETE",
    }),
  syncUnifiDevices: () => req<UniFiSyncResponse>("/api/traffic/devices/sync-unifi", { method: "POST" }),
  getConnAgents: (signal?: AbortSignal) => req<ConnAgentsResponse>("/api/traffic/agents", { signal }),
  enrichConnections: (
    connections: {
      id: string;
      network?: string;
      sourceIP?: string;
      sourcePort?: string | number;
      destinationIP?: string;
      destinationPort?: string | number;
    }[],
    signal?: AbortSignal
  ) =>
    req<EnrichConnectionsResponse>("/api/traffic/enrich-connections", {
      method: "POST",
      signal,
      body: JSON.stringify({ connections }),
    }),

  // Publish & History
  reapplyLive: (sha: string) => req<GatewaySync>(`/api/publish/reapply?sha=${encodeURIComponent(sha)}`, { method: "POST" }),
  getPublishDiff: () =>
    req<{
      dirty: boolean;
      compile_ok: boolean;
      compile_errors: string[];
      compile_warnings: string[];
      diff: StructuredDiff;
      live: SystemStatus["live"];
    }>("/api/publish/diff"),
  listHistory: () =>
    req<{ commits: HistoryCommit[]; live: SystemStatus["live"] }>("/api/history"),
  getHistoryDetail: (sha: string) =>
    req<{ sha: string; policy_yaml: string; diff_vs_live: StructuredDiff }>(`/api/history/${sha}`),
  rollbackHistory: (sha: string, auto_publish: boolean, reload_momo = false) =>
    req<{ ok: boolean; published: boolean; message?: string; short_sha?: string }>(
      `/api/history/${sha}/rollback`,
      {
        method: "POST",
        body: JSON.stringify({ auto_publish, reload_momo }),
      }
    ),

  // AdGuard Home DNS Management
  getDnsConfig: (signal?: AbortSignal) => req<DnsConfigResponse>("/api/dns/config", { signal }),
  testDnsConfig: (payload: {
    url: string;
    username?: string;
    password?: string;
    timeout_seconds?: number;
    use_saved_password?: boolean;
  }) =>
    req<DnsConfigTestResponse>("/api/dns/config/test", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  saveDnsConfig: (payload: {
    url: string;
    username?: string;
    password?: string;
    clear_password?: boolean;
    timeout_seconds?: number;
  }) =>
    req<DnsConfigResponse>("/api/dns/config", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteDnsConfig: () => req<DnsConfigDeleteResponse>("/api/dns/config", { method: "DELETE" }),
  getDnsStatus: (signal?: AbortSignal) => req<DnsStatusResponse>("/api/dns/status", { signal }),
  getDnsQuerylog: (params?: {
    search?: string;
    response_status?: string;
    limit?: number;
    older_than?: string;
    client?: string;
    mode?: "fast" | "deep";
  }, signal?: AbortSignal) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.response_status) qs.set("response_status", params.response_status);
    if (params?.limit) qs.set("limit", String(params.limit));
    if (params?.older_than) qs.set("older_than", params.older_than);
    if (params?.client) qs.set("client", params.client);
    if (params?.mode) qs.set("mode", params.mode);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<DnsQuerylogResponse>(`/api/dns/querylog${suffix}`, { signal });
  },
  listDnsRewrites: (signal?: AbortSignal) => req<DnsRewritesResponse>("/api/dns/rewrites", { signal }),
  addDnsRewrite: (payload: DnsRewriteItem) =>
    req<DnsActionResponse>("/api/dns/rewrites", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateDnsRewrite: (target: DnsRewriteItem, update: DnsRewriteItem) =>
    req<DnsActionResponse>("/api/dns/rewrites", {
      method: "PUT",
      body: JSON.stringify({ target, update }),
    }),
  deleteDnsRewrite: (domain: string, answer: string) =>
    req<DnsActionResponse>("/api/dns/rewrites", {
      method: "DELETE",
      body: JSON.stringify({ domain, answer }),
    }),
  clearDnsCache: () => req<DnsActionResponse>("/api/dns/cache/clear", { method: "POST" }),
  setDnsProtection: (enabled: boolean) =>
    req<DnsActionResponse>("/api/dns/protection", {
      method: "POST",
      body: JSON.stringify({ enabled }),
    }),

  // One-Click Chain Diagnostics
  runDiagnostics: () => req<DiagnosticsRunResponse>("/api/diagnostics/run", { method: "POST" }),

  // Setup Wizard & Hot-Reloadable System Settings
  getSetupStatus: () => req<SetupStatusResponse>("/api/setup/status"),
  completeSetup: (payload?: {
    deployment_mode?: DeploymentMode;
    gateway_driver?: "" | GatewayDriverKind;
    sub_base_url?: string;
  }) =>
    req<SetupStatusResponse>("/api/setup/complete", {
      method: "POST",
      body: JSON.stringify(payload || {}),
    }),
  getRuntimeSettings: () => req<RuntimeSettingsResponse>("/api/settings"),
  updateRuntimeSettings: (payload: {
    setup_completed?: boolean;
    deployment_mode?: DeploymentMode;
    gateway_driver?: "" | GatewayDriverKind;
    gateway_ctl_socket?: string;
    gateway_ctl_url?: string;
    gateway_ctl_token?: string;
    clear_gateway_ctl_token?: boolean;
    sub_base_url?: string;
    gateway_api_url?: string;
    momo_api_url?: string;
    gateway_api_secret?: string;
    clear_gateway_api_secret?: boolean;
    router_ssh?: string;
    gateway_reload_cmd?: string;
    gateway_local_check_url?: string;
    sub_fetch_proxy?: string;
    conn_agents?: ConnAgentEntry[];
    diag_domestic_domain?: string;
    diag_overseas_domain?: string;
    diag_dns_server?: string;
    diag_pbr_probe_enabled?: boolean | null;
    target_singbox_version?: TargetSingBoxVersion;
    kernel_feature_toggles?: Record<string, boolean>;
  }) =>
    req<RuntimeSettingsResponse>("/api/settings", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  testGatewayConnection: (payload: {
    url?: string;
    secret?: string;
    use_saved_secret?: boolean;
    gateway_driver?: "" | GatewayDriverKind;
    gateway_ctl_socket?: string;
    gateway_ctl_url?: string;
    gateway_ctl_token?: string;
    use_saved_ctl_token?: boolean;
  }) =>
    req<GatewayTestResponse>("/api/settings/gateway/test", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getGatewayOverlay: () => req<GatewayOverlayResponse>("/api/settings/gateway/overlay"),
  detectGatewayOverlay: (payload?: {
    router_ssh?: string;
    gateway_driver?: "" | GatewayDriverKind;
    gateway_ctl_socket?: string;
    gateway_ctl_url?: string;
    gateway_ctl_token?: string;
    use_saved_ctl_token?: boolean;
  }) =>
    req<GatewayOverlayDetectResponse>("/api/settings/gateway/overlay/detect", {
      method: "POST",
      body: JSON.stringify(payload || {}),
    }),
  updateGatewayOverlay: (payload: {
    preset: OverlayPreset;
    tproxy_port: number;
    dns_port: number;
    mixed_port: number;
    mixed_listen?: "127.0.0.1" | "::1";
    clash_api_listen: string;
    cache_file_path: string;
    default_mark?: number | null;
    clash_api_secret?: string;
    clear_clash_api_secret?: boolean;
    sync_gateway_secret?: boolean;
  }) =>
    req<GatewayOverlayResponse>("/api/settings/gateway/overlay", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  getSshSettings: () => req<SSHSettingsResponse>("/api/settings/ssh"),
  generateSshKey: (rotate = false) =>
    req<SSHSettingsResponse>("/api/settings/ssh/generate", {
      method: "POST",
      body: JSON.stringify({ rotate }),
    }),
  testSshConnection: (payload?: { router_ssh?: string; scan_host_key?: boolean }) =>
    req<SSHTestResponse>("/api/settings/ssh/test", {
      method: "POST",
      body: JSON.stringify(payload || {}),
    }),
  getUnifiSettings: () => req<UniFiSettingsResponse>("/api/settings/unifi"),
  saveUnifiSettings: (payload: {
    url: string;
    api_key?: string;
    clear_api_key?: boolean;
    site?: string;
    verify_ssl?: boolean;
  }) =>
    req<UniFiSettingsResponse>("/api/settings/unifi", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteUnifiSettings: () =>
    req<UniFiSettingsResponse & { ok: boolean; deleted: boolean }>("/api/settings/unifi", {
      method: "DELETE",
    }),
  testUnifiSettings: (payload: {
    url?: string;
    api_key?: string;
    use_saved_key?: boolean;
    site?: string;
    verify_ssl?: boolean;
  }) =>
    req<UniFiTestResponse>("/api/settings/unifi/test", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};

export interface SSEHandlers {
  onStep?: (step: PipelineStep) => void;
  onLog?: (log: PipelineLog) => void;
  onResult?: (result: PipelineResult) => void;
}

export async function streamPublishSSE(
  endpoint: "/api/publish/preview" | "/api/publish/apply",
  payload: Record<string, unknown>,
  handlers: SSEHandlers
): Promise<PipelineResult | null> {
  const res = await adminFetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok || !res.body) {
    throw new Error(`SSE 请求失败: HTTP ${res.status}`);
  }

  return readPublishStream(res.body, handlers);
}

export async function readPublishStream(stream: ReadableStream<Uint8Array>, handlers: SSEHandlers) {
  const reader = stream.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  let finalResult: PipelineResult | null = null;

  const dispatchBlock = (block: string) => {
    let ev = "";
    const dataLines: string[] = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith("event:")) {
        ev = line.slice(6).trim();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (!ev || dataLines.length === 0) return;
    const parsed = JSON.parse(dataLines.join("\n"));
    if (ev === "step") handlers.onStep?.(parsed as PipelineStep);
    else if (ev === "log") handlers.onLog?.(parsed as PipelineLog);
    else if (ev === "result") {
      finalResult = parsed as PipelineResult;
      handlers.onResult?.(finalResult);
    }
  };

  try {
    while (true) {
      const { done, value } = await reader.read();
      buffer += done ? decoder.decode() : decoder.decode(value, { stream: true });
      const blocks = buffer.split(/\r?\n\r?\n/);
      buffer = blocks.pop() || "";
      blocks.forEach(dispatchBlock);
      if (done) break;
    }
    if (buffer.trim()) dispatchBlock(buffer);
    return finalResult as PipelineResult | null;
  } finally {
    reader.releaseLock();
  }
}
