import type { BoostRequest, DeviceBoost, DeviceOverview } from "../utils/deviceCenter";
import type { Channel, Delivery, Evaluation, GuardForm, GuardSnapshot, HistoryItem, NotificationConfig } from "../utils/automation";
import type {
  AllDnsStatusResponse,
  ExternalSubscriptionsResponse,
  ClashConnectionsSnapshot,
  ClosedConnectionsResponse,
  ClashMode,
  RuntimeMode,
  ConnAgentEntry,
  ConnAgentsResponse,
  CustomDeviceIconImportResponse,
  CustomDeviceIconsResponse,
  DeviceIconCatalogResponse,
  DeviceIconCatalogSource,
  DeviceIconOverrideRequest,
  DeviceIconOverrideTarget,
  DashboardGeoEntry,
  DashboardOrigin,
  DashboardLatencyHistoryResponse,
  DashboardSummaryResponse,
  DelayTestResponse,
  DeploymentMode,
  DiagnosticsRunResponse,
  DnsActionResponse,
  BuiltinDnsUpstreamsResponse,
  BuiltinDnsUpstreamsUpdateRequest,
  DnsConfigDeleteResponse,
  DnsConfigResponse,
  DnsConfigSaveRequest,
  DnsConfigTestResponse,
  DnsProvider,
  DnsQuerylogResponse,
  DnsRewriteItem,
  DnsRewritesResponse,
  DnsStatusResponse,
  DnsSyncResponse,
  DomainTestResponse,
  DomainDiagnostics,
  EnrichConnectionsResponse,
  FeatureFlags,
  GatewayCapabilitiesResponse,
  GatewayDriverKind,
  GatewayJoinTokenRequest,
  GatewayJoinTokenResponse,
  GatewayOverlayDetectResponse,
  GatewayPoolAddInput,
  GatewayPoolEditInput,
  GatewayPoolInitialSyncResponse,
  GatewayPoolResponse,
  GatewayPoolSavedResponse,
  GatewayPoolTestResponse,
  GatewaySync,
  GatewaySyncMap,
  GatewayOverlayResponse,
  GatewayTestResponse,
  GeositePreviewResponse,
  GroupIconValue,
  HAConfigPut,
  HADrill,
  HADrillRequest,
  HAMutation,
  HAPreflight,
  HAStatus,
  HistoryCommit,
  IPTVStatus,
  IssueRemoteAccessTokenRequest,
  ManagedACMECleanupTxtResponse,
  ManagedACMEIssueRequest,
  ManagedACMEIssueResponse,
  ManagedACMERenewNowRequest,
  ManagedDDNSSyncRequest,
  ManagedDDNSSyncResponse,
  ManagedDNSCredentialsDeleteResponse,
  ManagedDNSCredentialsUpdateRequest,
  ManagedDNSCredentialsUpdateResponse,
  ManagedUnifiWansResponse,
  ManagedVerifyProviderRequest,
  ManagedVerifyProviderResponse,
  ExitProbeResult,
  RouteTraceResult,
  TraceNode,
  NodeExitProbeCache,
  NodesResponse,
  OverlayPreset,
  PipelineLog,
  PipelineResult,
  PipelineStep,
  PolicyDocument,
  PolicyResponse,
  ProbeRulesetResponse,
  QuotaForecastResponse,
  RemoteAccessCheckRequest,
  RemoteAccessCheckResponse,
  RemoteAccessDraftUpdateRequest,
  RemoteAccessIssuedTokenResponse,
  RemoteAccessLegacyImportResponse,
  RemoteAccessProbeResponse,
  RemoteAccessRevokeGrantResponse,
  RemoteAccessRevokeTokenResponse,
  RemoteAccessStateResponse,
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
  SystemUpdateStatusResponse,
  TargetSingBoxVersion,
  TrafficDevicesResponse,
  TrafficLeaksResponse,
  TrafficRange,
  TrafficScope,
  TrafficSummaryResponse,
  UniFiSettingsResponse,
  UniFiSyncResponse,
  UniFiTestResponse,
  IkuaiAuthMode,
  IkuaiSettingsResponse,
  IkuaiSyncResponse,
  IkuaiTestResponse,
  OpenWrtAuthMode,
  OpenWrtKeySource,
  OpenWrtSettingsResponse,
  OpenWrtSyncResponse,
  OpenWrtTestResponse,
  ASUSAuthMode,
  ASUSKeySource,
  ASUSSettingsResponse,
  ASUSSyncResponse,
  ASUSTestResponse,
  VPSMonitor,
  VPSMonitorsResponse,
  VPSTestResponse,
} from "../types";

export interface AuthStatus {
  auth_required: boolean;
  authenticated: boolean;
}

export class ApiError extends Error {
  status: number;
  code: string;
  detail: string;
  emergencyDisablePath?: string;
  retryAfter?: number;
  nextAllowedAt?: string;
  preflight?: HAPreflight;
  payload?: unknown;

  constructor(
    message: string,
    opts: {
      status: number;
      code?: string;
      detail?: string;
      emergencyDisablePath?: string;
      retryAfter?: number;
      nextAllowedAt?: string;
      preflight?: HAPreflight;
      payload?: unknown;
    }
  ) {
    super(message);
    this.name = "ApiError";
    this.status = opts.status;
    this.code = opts.code || "";
    this.detail = opts.detail || message;
    this.emergencyDisablePath = opts.emergencyDisablePath;
    this.retryAfter = opts.retryAfter;
    this.nextAllowedAt = opts.nextAllowedAt;
    this.preflight = opts.preflight;
    this.payload = opts.payload;
  }
}

const REMOTE_ACCESS_CSRF_HEADERS: Record<string, string> = {
  "X-PolicyGate-CSRF": "1",
};

const GATEWAY_REAPPLY_TIMEOUT_MS = 60_000;
const HA_OPERATION_TIMEOUT_MS = 60_000;

function withGatewayQuery(path: string, gatewayId?: string): string {
  const id = (gatewayId || "").trim();
  if (!id) return path;
  const sep = path.includes("?") ? "&" : "?";
  return `${path}${sep}gateway_id=${encodeURIComponent(id)}`;
}

function getDnsStatusRequest(gatewayId: "all"): Promise<AllDnsStatusResponse>;
function getDnsStatusRequest(gatewayId?: string): Promise<DnsStatusResponse>;
function getDnsStatusRequest(gatewayId?: string): Promise<DnsStatusResponse | AllDnsStatusResponse> {
  return req<DnsStatusResponse | AllDnsStatusResponse>(
    withGatewayQuery("/api/dns/status", gatewayId)
  );
}

function parseRevisionFromEtag(etag: string | null | undefined, fallback?: number): number | undefined {
  if (!etag) return fallback;
  const cleaned = etag.trim().replace(/^W\//, "").replace(/^"|"$/g, "").trim();
  if (/^\d+$/.test(cleaned)) {
    return Number(cleaned);
  }
  return fallback;
}

function formatIfMatch(expectedRevision: number | string): string {
  const raw = String(expectedRevision).trim();
  const cleaned = raw.replace(/^W\//, "").replace(/^"|"$/g, "").trim();
  return `"${cleaned}"`;
}

type AuthChange = "login" | "logout";
const authChannelName = "policygate-auth";
let channel: BroadcastChannel | undefined;
let authGeneration = 0;
let pendingCheck: Promise<void> | undefined;

// Responses sent before a login or logout must not lock the new session.
function resetChecks() {
  authGeneration++;
  pendingCheck = undefined;
}

export function subscribeAuthChanges(onChange: (change: AuthChange) => void) {
  function receive(value: unknown) {
    if (value === "login" || value === "logout") {
      resetChecks();
      onChange(value);
    }
  }
  try {
    const subscription = new window.BroadcastChannel(authChannelName);
    channel = subscription;
    subscription.onmessage = (event) => receive(event.data);
    return () => {
      subscription.close();
      channel = undefined;
    };
  } catch {
    const onStorage = (event: StorageEvent) => {
      if (event.key === authChannelName) receive(event.newValue);
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }
}

function announceAuthChange(change: AuthChange) {
  resetChecks();
  if (channel) {
    channel.postMessage(change);
    return;
  }
  try {
    window.localStorage.setItem(authChannelName, change);
    window.localStorage.removeItem(authChannelName);
  } catch {
    // Storage may also be unavailable in a restricted browsing context.
  }
}

function sessionExpired() {
  window.dispatchEvent(new CustomEvent("policygate:unauthorized", { detail: { reason: "expired" } }));
}

// Concurrent WebSocket closures and unmarked 401s share one status request.
export function recheckSession(): Promise<void> {
  if (pendingCheck) return pendingCheck;
  const generation = authGeneration;
  pendingCheck = api.authStatus().then((status) => {
    if (generation === authGeneration && status?.auth_required === true && status.authenticated === false) {
      sessionExpired();
    }
  }).finally(() => {
    if (generation === authGeneration) pendingCheck = undefined;
  });
  return pendingCheck;
}

async function adminFetch(path: string, init: RequestInit) {
  const generation = authGeneration;
  const res = await fetch(path, { ...init, credentials: "same-origin" });
  if (res.status === 401 && !path.startsWith("/api/auth/") && generation === authGeneration) {
    if (res.headers.get("X-PolicyGate-Auth") === "required") sessionExpired();
    else void recheckSession().catch(() => {});
  }
  return res;
}

async function parseErrorResponse(res: Response): Promise<ApiError> {
  let msg = `HTTP ${res.status}`;
  let code = "";
  let detailText = "";
  let emergencyDisablePath: string | undefined;
  let retryAfter: number | undefined;
  let nextAllowedAt: string | undefined;
  let preflight: HAPreflight | undefined;
  let parsedPayload: unknown;

  const hdrRetry = res.headers.get("Retry-After");
  if (hdrRetry && /^\d+$/.test(hdrRetry.trim())) {
    retryAfter = Number(hdrRetry.trim());
  }

  try {
    const err = await res.json();
    parsedPayload = err;
    if (err && typeof err === "object") {
      const top = err as Record<string, unknown>;
      if (top.preflight && typeof top.preflight === "object") {
        const pf = top.preflight as Partial<HAPreflight>;
        if (typeof pf.ok === "boolean" && Array.isArray(pf.checks)) {
          preflight = top.preflight as HAPreflight;
        }
      }
      const rawDetail = top.detail;
      if (typeof rawDetail === "string") {
        detailText = rawDetail;
        code = typeof top.code === "string" ? top.code : "";
        msg = detailText;
      } else if (rawDetail && typeof rawDetail === "object") {
        const dObj = rawDetail as Record<string, unknown>;
        code = typeof dObj.code === "string" ? dObj.code : typeof top.code === "string" ? top.code : "";
        detailText =
          typeof dObj.detail === "string"
            ? dObj.detail
            : typeof dObj.message === "string"
            ? dObj.message
            : JSON.stringify(dObj);
        if (typeof dObj.emergency_disable_path === "string") {
          emergencyDisablePath = dObj.emergency_disable_path;
        }
        if (typeof dObj.retry_after === "number" && Number.isFinite(dObj.retry_after)) {
          retryAfter = dObj.retry_after;
        }
        if (typeof dObj.next_allowed_at === "string" && dObj.next_allowed_at) {
          nextAllowedAt = dObj.next_allowed_at;
        }
        msg = code && detailText ? `[${code}] ${detailText}` : detailText || code || `HTTP ${res.status}`;
      } else if (typeof top.error === "string" && top.error.trim()) {
        detailText = top.error;
        code = typeof top.code === "string" ? top.code : "";
        msg = detailText;
      } else {
        code = typeof top.code === "string" ? top.code : "";
        msg = JSON.stringify(err);
        detailText = msg;
      }
    }
  } catch {
    // A proxy may return HTML. Keep the HTTP status without re-reading or
    // displaying the response body already consumed by json().
  }

  return new ApiError(msg, {
    status: res.status,
    code,
    detail: detailText || msg,
    emergencyDisablePath,
    retryAfter,
    nextAllowedAt,
    preflight,
    payload: parsedPayload,
  });
}

async function reqWithTimeout<T>(
  path: string,
  init: RequestInit,
  timeoutMs: number,
  timeoutMsg: string
): Promise<T> {
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await req<T>(path, { ...init, signal: controller.signal });
  } catch (ex) {
    if (controller.signal.aborted) {
      throw new Error(timeoutMsg);
    }
    throw ex;
  } finally {
    globalThis.clearTimeout(timer);
  }
}

async function reqWithResponse<T>(path: string, init?: RequestInit): Promise<{ data: T; res: Response }> {
  const res = await adminFetch(path, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
  });
  if (!res.ok) {
    throw await parseErrorResponse(res);
  }
  if (res.status === 204) {
    return { data: undefined as T, res };
  }
  const text = await res.text();
  if (!text) return { data: undefined as T, res };
  return { data: JSON.parse(text) as T, res };
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const { data } = await reqWithResponse<T>(path, init);
  return data;
}

export interface TailscaleConfig {
  enabled: boolean;
  hostname: string;
  advertise_routes: string[];
  control_url: string;
  advertise_exit_node: boolean;
  accept_routes: boolean;
  ephemeral: boolean;
  state_directory: string;
}

export interface TailscaleView extends TailscaleConfig {
  has_auth_key: boolean;
  auth_key_preview: string;
  supported: boolean;
  kernel_version: string;
  missing_tag_reason: string;
  suggested_route: string;
}

const snapshotPost = (body: string) => ({ method: "POST", headers: REMOTE_ACCESS_CSRF_HEADERS, body });

export const api = {
  getTailscale: () => req<TailscaleView>("/api/remote-access/tailscale"),
  saveTailscale: (data: TailscaleConfig & { auth_key?: string; clear_auth_key: boolean }) =>
    req<TailscaleView>("/api/remote-access/tailscale", {
      method: "PUT", headers: REMOTE_ACCESS_CSRF_HEADERS, body: JSON.stringify(data),
    }),
  exportSnapshot: async (include_secrets: boolean) => {
    const res = await adminFetch("/api/backup/export", {
      ...snapshotPost(JSON.stringify({ include_secrets })),
      headers: { ...REMOTE_ACCESS_CSRF_HEADERS, "Content-Type": "application/json" },
    });
    if (!res.ok) throw await parseErrorResponse(res);
    const name = res.headers.get("Content-Disposition")?.match(/policygate-backup-[0-9-]+\.json/)?.[0];
    return { blob: await res.blob(), name: name || "policygate-backup.json" };
  },
  previewSnapshot: (body: string) =>
    req<import("../utils/backup").BackupPreview>("/api/backup/preview", snapshotPost(body)),
  restoreSnapshot: (body: string) =>
    req<{ ok: true; restored_files: number; needs_publish: true }>("/api/backup/restore", snapshotPost(body)),
  authStatus: () => req<AuthStatus>("/api/auth/status"),
  login: async (token: string) => {
    await req("/api/auth/login", { method: "POST", body: JSON.stringify({ token }) });
    const status = await api.authStatus();
    if (status.authenticated) announceAuthChange("login");
    return status;
  },
  logout: async (options?: { all?: boolean }) => {
    const result = await req<{ ok: boolean; revoked_all?: boolean }>("/api/auth/logout", {
      method: "POST",
      body: options?.all ? JSON.stringify({ all: true }) : undefined,
    });
    if (!result?.ok || (options?.all && !result.revoked_all)) throw new Error("面板未确认退出操作");
    announceAuthChange("logout");
  },
  getStatus: () => req<SystemStatus>("/api/status"),
  getFeatures: () => req<FeatureFlags>("/api/features"),
  getGatewayCapabilities: (refresh = false) =>
    req<GatewayCapabilitiesResponse>(
      refresh ? "/api/gateway/capabilities?refresh=1" : "/api/gateway/capabilities"
    ),

  // Multi-Gateway Pool (Phase 1)
  getGateways: () => req<GatewayPoolResponse>("/api/gateways"),
  addGateway: (payload: GatewayPoolAddInput) =>
    req<GatewayPoolSavedResponse>("/api/gateways", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(payload),
    }),
  updateGateway: (id: string, payload: GatewayPoolEditInput) =>
    req<GatewayPoolSavedResponse>(`/api/gateways/${encodeURIComponent(id)}`, {
      method: "PUT",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(payload),
    }),
  deleteGateway: (id: string) =>
    req<GatewayPoolSavedResponse>(`/api/gateways/${encodeURIComponent(id)}`, {
      method: "DELETE",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
    }),
  testGateway: (id: string) =>
    req<GatewayPoolTestResponse>(`/api/gateways/${encodeURIComponent(id)}/test`, {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify({}),
    }),
  reapplyGateway: async (id: string): Promise<GatewayPoolInitialSyncResponse> => {
    const controller = new AbortController();
    const timer = globalThis.setTimeout(() => controller.abort(), GATEWAY_REAPPLY_TIMEOUT_MS);
    try {
      return await req<GatewayPoolInitialSyncResponse>(
        `/api/gateways/${encodeURIComponent(id)}/reapply`,
        {
          method: "POST",
          headers: REMOTE_ACCESS_CSRF_HEADERS,
          body: JSON.stringify({}),
          signal: controller.signal,
        }
      );
    } catch (ex) {
      if (controller.signal.aborted) {
        throw new Error("补发超时（超过 60 秒），请稍后刷新网关池确认同步状态");
      }
      throw ex;
    } finally {
      globalThis.clearTimeout(timer);
    }
  },
  createGatewayJoinToken: (payload: GatewayJoinTokenRequest = {}) =>
    req<GatewayJoinTokenResponse>("/api/gateways/join-token", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(payload),
    }),

  // Built-in Data-Plane HA (Phase 2)
  getHaStatus: () => req<HAStatus>("/api/ha/status"),
  saveHaConfig: (payload: HAConfigPut) => {
    const sanitized: Record<string, unknown> = {
      vip_bindings: payload.vip_bindings,
    };
    if (payload.standby_gateway_id !== undefined) {
      sanitized.standby_gateway_id = payload.standby_gateway_id;
    }
    if (payload.witness_ips !== undefined) sanitized.witness_ips = payload.witness_ips;
    if (payload.heartbeat_port !== undefined) sanitized.heartbeat_port = payload.heartbeat_port;
    if (payload.advertise_interval_ms !== undefined) {
      sanitized.advertise_interval_ms = payload.advertise_interval_ms;
    }
    if (payload.dead_interval_ms !== undefined) sanitized.dead_interval_ms = payload.dead_interval_ms;
    if (payload.reload_hold_sec !== undefined) sanitized.reload_hold_sec = payload.reload_hold_sec;
    if (payload.preempt !== undefined) sanitized.preempt = payload.preempt;
    if (payload.preempt_delay_sec !== undefined) {
      sanitized.preempt_delay_sec = payload.preempt_delay_sec;
    }
    return req<HAMutation>("/api/ha/config", {
      method: "PUT",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(sanitized),
    });
  },
  runHaPreflight: () =>
    reqWithTimeout<HAPreflight>(
      "/api/ha/preflight",
      {
        method: "POST",
        headers: REMOTE_ACCESS_CSRF_HEADERS,
        body: JSON.stringify({}),
      },
      HA_OPERATION_TIMEOUT_MS,
      "预检超时（超过 60 秒），刷新状态后重试"
    ),
  activateHa: () =>
    reqWithTimeout<HAMutation>(
      "/api/ha/activate",
      {
        method: "POST",
        headers: REMOTE_ACCESS_CSRF_HEADERS,
        body: JSON.stringify({}),
      },
      HA_OPERATION_TIMEOUT_MS,
      "启用超时（超过 60 秒），刷新状态确认两端归属"
    ),
  deactivateHa: () =>
    reqWithTimeout<HAMutation>(
      "/api/ha/deactivate",
      {
        method: "POST",
        headers: REMOTE_ACCESS_CSRF_HEADERS,
        body: JSON.stringify({}),
      },
      HA_OPERATION_TIMEOUT_MS,
      "停用超时（超过 60 秒），刷新状态确认浮动 VIP 是否已释放"
    ),
  drainHa: (gatewayId: string) =>
    req<HAMutation>("/api/ha/drain", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify({ gateway_id: gatewayId }),
    }),
  resumeHa: (gatewayId: string) =>
    req<HAMutation>("/api/ha/resume", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify({ gateway_id: gatewayId }),
    }),
  switchbackHa: () =>
    reqWithTimeout<HAMutation>(
      "/api/ha/switchback",
      {
        method: "POST",
        headers: REMOTE_ACCESS_CSRF_HEADERS,
        body: JSON.stringify({}),
      },
      HA_OPERATION_TIMEOUT_MS,
      "切回主网关超时（超过 60 秒），刷新状态确认当前承载节点"
    ),
  runHaFailoverTest: (payload: HADrillRequest = { revert_after_verify: true }) =>
    reqWithTimeout<HADrill>(
      "/api/ha/failover-test",
      {
        method: "POST",
        headers: REMOTE_ACCESS_CSRF_HEADERS,
        body: JSON.stringify(payload),
      },
      HA_OPERATION_TIMEOUT_MS,
      "切换演练超时（超过 60 秒），刷新状态确认当前承载节点"
    ),

  // Policy
  getPolicy: () => req<PolicyResponse>("/api/policy"),
  savePolicy: (policy: PolicyDocument) =>
    req<PolicyResponse>("/api/policy", {
      method: "PUT",
      body: JSON.stringify({ policy }),
    }),
  saveRawYaml: (raw_yaml: string) =>
    req<PolicyResponse>("/api/policy", {
      method: "PUT",
      body: JSON.stringify({ raw_yaml }),
    }),
  resetDraft: () => req<PolicyResponse>("/api/policy/reset-draft", { method: "POST" }),
  diagnoseDomain: (domain: string, signal: AbortSignal, port: 443 | 80 = 443, gatewayId?: string) =>
    req<DomainDiagnostics>(withGatewayQuery("/api/diagnostics/domain", gatewayId), {
      method: "POST",
      body: JSON.stringify({
        domain,
        port,
        ...(gatewayId ? { gateway_id: gatewayId } : {}),
      }),
      signal,
    }),
  testDomain: (query: string, sourceIp?: string) => {
    const trimmedSource = sourceIp?.trim();
    const payload: { query: string; source_ip?: string } = trimmedSource
      ? { query, source_ip: trimmedSource }
      : { query };
    return req<DomainTestResponse>("/api/policy/test-domain", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  quickAdd: (payload: Record<string, unknown>) =>
    req<PolicyResponse>("/api/policy/quick-add", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  renameGroup: (payload: { kind: "scene" | "region"; old_name: string; new_name: string; icon?: GroupIconValue }) =>
    req<PolicyResponse>("/api/policy/rename-group", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  probeRuleset: (payload: { kind: string; category: string; surge_list?: string | string[] }) =>
    req<ProbeRulesetResponse>("/api/policy/probe-ruleset", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  // Ruleset Index
  getRulesetsStatus: () => req<RulesetIndexStatus>("/api/rulesets/status"),
  refreshRulesets: () => req<RulesetIndexStatus>("/api/rulesets/refresh", { method: "POST" }),
  searchRulesets: (q: string, limit = 20) =>
    req<RulesetSearchResponse>(`/api/rulesets/search?q=${encodeURIComponent(q)}&limit=${limit}`),
  previewGeosite: (category: string, q = "", limit = 60) =>
    req<GeositePreviewResponse>(
      `/api/rulesets/geosite/${encodeURIComponent(category)}?q=${encodeURIComponent(q)}&limit=${limit}`
    ),
  verifySurgeList: (surge_list: string, domain?: string) =>
    req<SurgeVerifyResponse>("/api/rulesets/verify-surge", {
      method: "POST",
      body: JSON.stringify({ surge_list, domain: domain || undefined }),
    }),

  // Nodes
  traceRoute: (input: (TraceNode & { refresh: boolean } | { target: string; port?: number }) & {
    protocol: RouteTraceResult["protocol"]; disable_geoip: boolean; max_hops?: number;
  }, signal: AbortSignal) =>
    req<RouteTraceResult>("tag" in input ? "/api/nodes/trace" : "/api/diagnostics/trace", {
      method: "POST", headers: { "X-PolicyGate-CSRF": "1" }, body: JSON.stringify(input), signal,
    }),
  getNodeExitProbeCache: () => req<NodeExitProbeCache>("/api/nodes/probe-exit/cache"),
  probeNodeExit: (nodeName: string, includeSpeedtest = false, signal?: AbortSignal) =>
    req<ExitProbeResult>("/api/nodes/probe-exit", {
      method: "POST",
      body: JSON.stringify({ node_name: nodeName, include_speedtest: includeSpeedtest }),
      signal,
    }),
  listNodes: () => req<NodesResponse>("/api/nodes"),
  importNodeUris: (uris: string) =>
    req<NodesResponse>("/api/nodes/import-uri", {
      method: "POST",
      body: JSON.stringify({ uris }),
    }),
  createNode: (payload: Record<string, unknown> & { detour?: string }) =>
    req<NodesResponse>("/api/nodes", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateNode: (id: string, payload: Record<string, unknown> & { detour?: string }) =>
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
  getSubscriptionLinks: (reveal = false) =>
    req<SubscriptionLinksResponse>(`/api/nodes/subscription-links?reveal=${reveal ? "true" : "false"}`),

  // External Subscriptions
  listSubscriptions: () => req<ExternalSubscriptionsResponse>("/api/subscriptions"),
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
  previewSubscriptionNodes: (subId: string) =>
    req<SubscriptionNodesPreviewResponse>(`/api/subscriptions/${encodeURIComponent(subId)}/nodes`),

  // IPTV
  getIptvStatus: () => req<IPTVStatus>("/api/iptv/status"),
  refreshIptv: () => req<IPTVStatus>("/api/iptv/refresh", { method: "POST" }),

  // Live Runtime & Clash Same-Origin Proxy
  getDashboardSummary: () => req<DashboardSummaryResponse>("/api/dashboard/summary"),
  setDashboardOrigin: (origin: DashboardOrigin) =>
    req<DashboardGeoEntry>("/api/dashboard/origin", { method: "PUT", body: JSON.stringify(origin) }),
  clearDashboardOrigin: () =>
    req<{ cleared: boolean; recalibrating: boolean }>("/api/dashboard/origin", { method: "DELETE" }),
  getDashboardLatencyHistory: (hours: 12 | 24 = 24) =>
    req<DashboardLatencyHistoryResponse>(`/api/dashboard/latency-history?hours=${hours}`),
  getRuntimeOverview: (gatewayId?: string) =>
    req<RuntimeOverview>(withGatewayQuery("/api/runtime/overview", gatewayId)),
  getRuntimeMode: (gatewayId?: string) =>
    req<RuntimeMode>(withGatewayQuery("/api/runtime/mode", gatewayId)),
  setRuntimeMode: (mode: ClashMode) =>
    req<RuntimeMode>("/api/runtime/mode", { method: "PATCH", body: JSON.stringify({ mode }) }),
  testProxyDelays: (names: string[], url?: string, timeout_ms?: number, gatewayId?: string) =>
    req<DelayTestResponse>(withGatewayQuery("/api/runtime/delay-test", gatewayId), {
      method: "POST",
      body: JSON.stringify({
        names,
        ...(url ? { url } : {}),
        ...(timeout_ms ? { timeout_ms } : {}),
      }),
    }),
  runDelayTest: (names: string[], url?: string, timeout_ms?: number, gatewayId?: string) =>
    req<DelayTestResponse>(withGatewayQuery("/api/runtime/delay-test", gatewayId), {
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
  getClashConnections: () => req<ClashConnectionsSnapshot>("/api/clash/connections"),
  getClosedConnections: () => req<ClosedConnectionsResponse>("/api/runtime/connections/closed?limit=500"),
  clearClosedConnections: () => req<{ ok: boolean }>("/api/runtime/connections/closed", { method: "DELETE" }),
  deviceOverview: () => req<DeviceOverview>("/api/devices/overview"),
  boostDevice: (payload: BoostRequest) =>
    req<{ boost: DeviceBoost; closed_connections: number }>("/api/devices/boosts", { method: "POST", body: JSON.stringify(payload) }),
  updateBoost: (id: string, payload: Partial<Pick<BoostRequest, "note" | "target_outbound" | "close_connections">> & { extend_minutes?: number }) =>
    req<{ boost: DeviceBoost; closed_connections: number }>(`/api/devices/boosts/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(payload) }),
  revertBoost: (id: string) =>
    req<{ closed_connections: number }>(`/api/devices/boosts/${encodeURIComponent(id)}?close_connections=1`, { method: "DELETE" }),

  closeClashConnection: (id: string) =>
    req<void>(`/api/clash/connections/${encodeURIComponent(id)}`, { method: "DELETE" }),
  closeAllClashConnections: () =>
    req<void>("/api/clash/connections", { method: "DELETE" }),

  notificationConfig: () => req<NotificationConfig>("/api/notifications/config"),
  saveNotifications: (payload: Record<string, unknown>) =>
    req<NotificationConfig>("/api/notifications/config", { method: "PUT", body: JSON.stringify(payload) }),
  testNotifications: (channel: Channel | "all") =>
    req<{ results: Delivery[] }>("/api/notifications/test", { method: "POST", body: JSON.stringify({ channel }) }),
  notificationHistory: () => req<{ history: HistoryItem[] }>("/api/notifications/history?limit=50"),

  quotaGuard: () => req<GuardSnapshot>("/api/quota-guard/rules"),
  saveGuard: ({ id, ...rule }: GuardForm) =>
    req("/api/quota-guard/rules" + (id ? "/" + encodeURIComponent(id) : ""), {
      method: id ? "PUT" : "POST", body: JSON.stringify(rule),
    }),
  deleteGuard: (id: string) => req("/api/quota-guard/rules/" + encodeURIComponent(id), { method: "DELETE" }),
  evaluateGuard: (id: string, dry_run: boolean) =>
    req<Evaluation>(`/api/quota-guard/rules/${encodeURIComponent(id)}/evaluate`, {
      method: "POST", body: JSON.stringify({ dry_run }),
    }),
  restoreGuard: (id: string) =>
    req<Evaluation>(`/api/quota-guard/rules/${encodeURIComponent(id)}/restore`, { method: "POST" }),

  // VPS Traffic Quota Monitor (KiwiVM / SolusVM / Aliyun CDT)
  listVpsMonitors: () => req<VPSMonitorsResponse>("/api/vps/monitors"),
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
  reorderVpsMonitors: (ids: string[]) =>
    req<VPSMonitorsResponse>("/api/vps/reorder", {
      method: "POST",
      body: JSON.stringify({ ids }),
    }),
  refreshVpsMonitors: (monitor_id?: string) =>
    req<VPSMonitorsResponse>("/api/vps/refresh", {
      method: "POST",
      body: JSON.stringify(monitor_id ? { monitor_id } : {}),
    }),
  drillVpsFuse: (id: string) =>
    req<{ ok: boolean; error?: string }>(`/api/vps/monitors/${encodeURIComponent(id)}/fuse-drill`, { method: "POST" }),
  clearVpsFuse: (id: string) =>
    req<{ ok: boolean; monitors: VPSMonitor[] }>(`/api/vps/monitors/${encodeURIComponent(id)}/fuse-clear`, { method: "POST" }),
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
  }) => {
    const qs = new URLSearchParams();
    qs.set("range", params.range);
    qs.set("scope", params.scope);
    if (params.tier) qs.set("tier", params.tier);
    if (params.tag) qs.set("tag", params.tag);
    if (params.outbound) qs.set("outbound", params.outbound);
    if (params.client_key) qs.set("client_key", params.client_key);
    if (params.scene) qs.set("scene", params.scene);
    return req<TrafficSummaryResponse>(`/api/traffic/summary?${qs.toString()}`);
  },
  getTrafficLeaks: (range: "24h" | "7d" = "24h") =>
    req<TrafficLeaksResponse>(`/api/traffic/leaks?range=${encodeURIComponent(range)}`),
  getQuotaForecast: () => req<QuotaForecastResponse>("/api/traffic/quota-forecast"),
  listTrafficDevices: () => req<TrafficDevicesResponse>("/api/traffic/devices"),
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
  syncIkuaiDevices: () => req<IkuaiSyncResponse>("/api/traffic/devices/sync-ikuai", { method: "POST" }),
  syncOpenwrtDevices: () => req<OpenWrtSyncResponse>("/api/traffic/devices/sync-openwrt", { method: "POST" }),
  syncAsusDevices: () => req<ASUSSyncResponse>("/api/traffic/devices/sync-asus", { method: "POST" }),
  getDeviceIconCatalog: (params?: { source?: DeviceIconCatalogSource; q?: string; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.source) qs.set("source", params.source);
    if (params?.q) qs.set("q", params.q);
    if (params?.limit) qs.set("limit", String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<DeviceIconCatalogResponse>(`/api/devices/icons/catalog${suffix}`);
  },
  setDeviceIconOverride: (payload: DeviceIconOverrideRequest) =>
    req<{ ok: boolean; key: string; icon_url: string }>("/api/devices/icon-override", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteDeviceIconOverride: (payload: DeviceIconOverrideTarget) =>
    req<{ ok: boolean; key: string; removed: boolean }>("/api/devices/icon-override", {
      method: "DELETE",
      body: JSON.stringify(payload),
    }),
  listCustomDeviceIcons: () => req<CustomDeviceIconsResponse>("/api/devices/icons/custom"),
  importDeviceIconUrl: (url: string) =>
    req<CustomDeviceIconImportResponse>("/api/devices/icons/import-url", {
      method: "POST",
      body: JSON.stringify({ url }),
    }),
  uploadDeviceIcon: async (file: File): Promise<CustomDeviceIconImportResponse> => {
    const form = new FormData();
    form.append("file", file);
    const res = await adminFetch("/api/devices/icons/upload", {
      method: "POST",
      body: form,
    });
    if (!res.ok) {
      throw await parseErrorResponse(res);
    }
    return res.json();
  },
  deleteCustomDeviceIcon: (file: string) =>
    req<{ ok: boolean; deleted: boolean }>(`/api/devices/icons/custom/${encodeURIComponent(file)}`, {
      method: "DELETE",
    }),
  getConnAgents: () => req<ConnAgentsResponse>("/api/traffic/agents"),
  enrichConnections: (
    connections: {
      id: string;
      network?: string;
      sourceIP?: string;
      sourcePort?: string | number;
      destinationIP?: string;
      destinationPort?: string | number;
    }[]
  ) =>
    req<EnrichConnectionsResponse>("/api/traffic/enrich-connections", {
      method: "POST",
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
      gateway_sync?: GatewaySync | null;
      gateway_syncs?: GatewaySyncMap | null;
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

  // DNS Management (Builtin Lightweight DNS & AdGuard Home)
  getDnsConfig: () => req<DnsConfigResponse>("/api/dns/config"),
  testDnsConfig: (payload: {
    url: string;
    username?: string;
    password?: string;
    timeout_seconds?: number;
    use_saved_password?: boolean;
  }) =>
    req<DnsConfigTestResponse>("/api/dns/config/test", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(payload),
    }),
  saveDnsConfig: (payload: DnsConfigSaveRequest) =>
    req<DnsConfigResponse>("/api/dns/config", {
      method: "PUT",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(payload),
    }),
  deleteDnsConfig: () =>
    req<DnsConfigDeleteResponse>("/api/dns/config", {
      method: "DELETE",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
    }),
  getDnsStatus: getDnsStatusRequest,
  getAllDnsStatus: () => req<AllDnsStatusResponse>("/api/dns/status?gateway_id=all"),
  syncDns: (gatewayId?: string) =>
    req<DnsSyncResponse>("/api/dns/sync", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(gatewayId ? { gateway_id: gatewayId } : {}),
    }),
  getDnsQuerylog: (params?: {
    search?: string;
    response_status?: string;
    limit?: number;
    older_than?: string;
    client?: string;
    mode?: "fast" | "deep";
    gateway_id?: string;
  }, gatewayId?: string) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.response_status && params.response_status !== "all") {
      qs.set("response_status", params.response_status);
    }
    if (params?.limit) qs.set("limit", String(params.limit));
    if (params?.older_than) qs.set("older_than", params.older_than);
    if (params?.client) qs.set("client", params.client);
    if (params?.mode) qs.set("mode", params.mode);
    const effectiveGatewayId = (gatewayId ?? params?.gateway_id ?? "").trim();
    if (effectiveGatewayId) qs.set("gateway_id", effectiveGatewayId);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return req<DnsQuerylogResponse>(`/api/dns/querylog${suffix}`);
  },
  listDnsRewrites: () => req<DnsRewritesResponse>("/api/dns/rewrites"),
  addDnsRewrite: (payload: DnsRewriteItem) =>
    req<DnsActionResponse>("/api/dns/rewrites", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(payload),
    }),
  updateDnsRewrite: (target: DnsRewriteItem, update: DnsRewriteItem) =>
    req<DnsActionResponse>("/api/dns/rewrites", {
      method: "PUT",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify({ target, update }),
    }),
  deleteDnsRewrite: (domain: string, answer: string) =>
    req<DnsActionResponse>("/api/dns/rewrites", {
      method: "DELETE",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify({ domain, answer }),
    }),
  clearDnsCache: () =>
    req<DnsActionResponse>("/api/dns/cache/clear", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
    }),
  setDnsProtection: (enabled: boolean) =>
    req<DnsActionResponse>("/api/dns/protection", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify({ enabled }),
    }),
  updateBuiltinDnsUpstreams: (payload: BuiltinDnsUpstreamsUpdateRequest) =>
    req<BuiltinDnsUpstreamsResponse>("/api/dns/upstreams", {
      method: "PUT",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(payload),
    }),
  resetBuiltinDnsUpstreams: () =>
    req<BuiltinDnsUpstreamsResponse>("/api/dns/upstreams", {
      method: "DELETE",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
    }),

  // One-Click Chain Diagnostics
  runDiagnostics: (gatewayId?: string) =>
    req<DiagnosticsRunResponse>(withGatewayQuery("/api/diagnostics/run", gatewayId), {
      method: "POST",
      body: JSON.stringify(gatewayId ? { gateway_id: gatewayId } : {}),
    }),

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
  getRuntimeSettings: () => req<RuntimeSettingsResponse>("/api/settings/runtime"),
  updateRuntimeSettings: (payload: {
    dns_provider?: DnsProvider;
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
    delay_test_url?: string;
    direct_delay_test_url?: string;
    diag_domestic_domain?: string;
    diag_overseas_domain?: string;
    diag_dns_server?: string;
    diag_pbr_probe_enabled?: boolean | null;
    target_singbox_version?: TargetSingBoxVersion;
    kernel_feature_toggles?: Record<string, boolean>;
  }) =>
    req<RuntimeSettingsResponse>("/api/settings/runtime", {
      method: "PUT",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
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
  getIkuaiSettings: () => req<IkuaiSettingsResponse>("/api/settings/ikuai"),
  saveIkuaiSettings: (payload: {
    auth_mode?: IkuaiAuthMode;
    url: string;
    api_token?: string;
    clear_token?: boolean;
    username?: string;
    password?: string;
    clear_password?: boolean;
    verify_ssl?: boolean;
  }) =>
    req<IkuaiSettingsResponse>("/api/settings/ikuai", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteIkuaiSettings: () =>
    req<IkuaiSettingsResponse & { ok: boolean; deleted: boolean }>("/api/settings/ikuai", {
      method: "DELETE",
    }),
  testIkuaiSettings: (payload: {
    auth_mode?: IkuaiAuthMode;
    url?: string;
    api_token?: string;
    use_saved_token?: boolean;
    username?: string;
    password?: string;
    use_saved_password?: boolean;
    verify_ssl?: boolean;
  }) =>
    req<IkuaiTestResponse>("/api/settings/ikuai/test", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getOpenwrtSettings: () => req<OpenWrtSettingsResponse>("/api/settings/openwrt"),
  saveOpenwrtSettings: (payload: {
    auth_mode?: OpenWrtAuthMode;
    host: string;
    port?: number;
    username?: string;
    key_source?: OpenWrtKeySource;
    private_key?: string;
    key_path?: string;
    clear_private_key?: boolean;
    password?: string;
    clear_password?: boolean;
    reset_host_key?: boolean;
    expected_host_key_fingerprint?: string;
  }) =>
    req<OpenWrtSettingsResponse>("/api/settings/openwrt", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteOpenwrtSettings: () =>
    req<OpenWrtSettingsResponse & { ok: boolean; deleted: boolean }>("/api/settings/openwrt", {
      method: "DELETE",
    }),
  testOpenwrtSettings: (payload: {
    auth_mode?: OpenWrtAuthMode;
    host?: string;
    port?: number;
    username?: string;
    key_source?: OpenWrtKeySource;
    private_key?: string;
    key_path?: string;
    use_saved_private_key?: boolean;
    password?: string;
    use_saved_password?: boolean;
    trust_host_key?: boolean;
    reset_host_key?: boolean;
    expected_host_key_fingerprint?: string;
  }) =>
    req<OpenWrtTestResponse>("/api/settings/openwrt/test", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getAsusSettings: () => req<ASUSSettingsResponse>("/api/settings/asus"),
  saveAsusSettings: (payload: {
    auth_mode?: ASUSAuthMode;
    host: string;
    port?: number;
    username?: string;
    key_source?: ASUSKeySource;
    private_key?: string;
    key_path?: string;
    clear_private_key?: boolean;
    password?: string;
    clear_password?: boolean;
    verify_ssl?: boolean;
    reset_host_key?: boolean;
    expected_host_key_fingerprint?: string;
  }) =>
    req<ASUSSettingsResponse>("/api/settings/asus", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteAsusSettings: () =>
    req<ASUSSettingsResponse & { ok: boolean; deleted: boolean }>("/api/settings/asus", {
      method: "DELETE",
    }),
  testAsusSettings: (payload: {
    auth_mode?: ASUSAuthMode;
    host?: string;
    port?: number;
    username?: string;
    key_source?: ASUSKeySource;
    private_key?: string;
    key_path?: string;
    use_saved_private_key?: boolean;
    password?: string;
    use_saved_password?: boolean;
    verify_ssl?: boolean;
    trust_host_key?: boolean;
    reset_host_key?: boolean;
    expected_host_key_fingerprint?: string;
  }) =>
    req<ASUSTestResponse>("/api/settings/asus/test", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  // Managed Remote Access (Phase 1A/1B)
  getRemoteAccess: async (probeGateway = false): Promise<RemoteAccessStateResponse> => {
    const query = probeGateway ? "?probe_gateway=true" : "";
    const { data, res } = await reqWithResponse<RemoteAccessStateResponse>(`/api/remote-access${query}`);
    const etag = res.headers.get("ETag") || `"${data.draft.revision}"`;
    return { ...data, etag };
  },
  updateRemoteAccess: async (
    payload: RemoteAccessDraftUpdateRequest,
    expectedRevision: number | string
  ): Promise<RemoteAccessStateResponse> => {
    const revNum =
      typeof expectedRevision === "number"
        ? expectedRevision
        : parseRevisionFromEtag(expectedRevision, payload.expected_revision);
    const bodyPayload: RemoteAccessDraftUpdateRequest = {
      ...payload,
      ...(revNum !== undefined ? { expected_revision: revNum } : {}),
    };
    const { data, res } = await reqWithResponse<RemoteAccessStateResponse>("/api/remote-access", {
      method: "PUT",
      headers: {
        ...REMOTE_ACCESS_CSRF_HEADERS,
        "If-Match": formatIfMatch(expectedRevision),
      },
      body: JSON.stringify(bodyPayload),
    });
    const etag = res.headers.get("ETag") || `"${data.draft.revision}"`;
    return { ...data, etag };
  },
  checkRemoteAccess: (payload: RemoteAccessCheckRequest = {}) =>
    req<RemoteAccessCheckResponse>("/api/remote-access/check", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(payload),
    }),
  probeRemoteAccess: (endpointId: string) =>
    req<RemoteAccessProbeResponse>("/api/remote-access/probe", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify({ endpoint_id: endpointId }),
    }),
  issueRemoteAccessToken: (grantId: string, payload: IssueRemoteAccessTokenRequest) =>
    req<RemoteAccessIssuedTokenResponse>(
      `/api/remote-access/grants/${encodeURIComponent(grantId)}/tokens`,
      {
        method: "POST",
        headers: REMOTE_ACCESS_CSRF_HEADERS,
        body: JSON.stringify(payload),
      }
    ),
  revokeRemoteAccessGrant: (grantId: string, reason = "manual_revoke") =>
    req<RemoteAccessRevokeGrantResponse>(
      `/api/remote-access/grants/${encodeURIComponent(grantId)}/revoke`,
      {
        method: "POST",
        headers: REMOTE_ACCESS_CSRF_HEADERS,
        body: JSON.stringify({ reason }),
      }
    ),
  revokeRemoteAccessToken: (tokenId: string) =>
    req<RemoteAccessRevokeTokenResponse>(`/api/remote-access/tokens/${encodeURIComponent(tokenId)}`, {
      method: "DELETE",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
    }),
  getLegacyRemoteAccessImport: () =>
    req<RemoteAccessLegacyImportResponse>("/api/remote-access/legacy-import"),

  // Managed Remote Access Mode B (Phase 2A/2B: DNS Credentials, Verify, Anti-Pollution DDNS, ACME DNS-01)
  updateManagedDnsCredentials: (payload: ManagedDNSCredentialsUpdateRequest) =>
    req<ManagedDNSCredentialsUpdateResponse>("/api/remote-access/managed/credentials", {
      method: "PUT",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(payload),
    }),
  deleteManagedDnsCredentials: () =>
    req<ManagedDNSCredentialsDeleteResponse>("/api/remote-access/managed/credentials", {
      method: "DELETE",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
    }),
  verifyManagedDnsProvider: (payload: ManagedVerifyProviderRequest = {}) =>
    req<ManagedVerifyProviderResponse>("/api/remote-access/managed/verify-provider", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(payload),
    }),
  syncManagedDdns: (payload: ManagedDDNSSyncRequest = {}) =>
    req<ManagedDDNSSyncResponse>("/api/remote-access/managed/ddns/sync", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(payload),
    }),
  getManagedUnifiWans: () => req<ManagedUnifiWansResponse>("/api/remote-access/managed/unifi-wans"),
  issueManagedAcmeCert: (payload: ManagedACMEIssueRequest) =>
    req<ManagedACMEIssueResponse>("/api/remote-access/managed/acme/issue", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(payload),
    }),
  renewManagedAcmeCertNow: (payload: ManagedACMERenewNowRequest = {}) =>
    req<ManagedACMEIssueResponse>("/api/remote-access/managed/acme/renew-now", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(payload),
    }),
  cleanupManagedAcmeTxt: () =>
    req<ManagedACMECleanupTxtResponse>("/api/remote-access/managed/acme/cleanup-txt", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify({}),
    }),

  // System online update & rollback (admin only)
  getSystemUpdate: (init?: { signal?: AbortSignal }) =>
    req<SystemUpdateStatusResponse>(
      "/api/system/update",
      init?.signal ? { signal: init.signal } : undefined
    ),

  checkSystemUpdate: () =>
    req<SystemUpdateStatusResponse>("/api/system/update/check", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify({}),
    }),

  updateSystemUpdateSettings: (autoUpdate: boolean) =>
    req<SystemUpdateStatusResponse>("/api/system/update/settings", {
      method: "PUT",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify({ auto_update: autoUpdate }),
    }),

  applySystemUpdate: (version?: string) =>
    req<SystemUpdateStatusResponse>("/api/system/update/apply", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(version ? { version } : {}),
    }),

  rollbackSystemUpdate: (snapshotId?: string) =>
    req<SystemUpdateStatusResponse>("/api/system/update/rollback", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(snapshotId ? { snapshot_id: snapshotId } : {}),
    }),

  checkKernelUpdate: () =>
    req<SystemUpdateStatusResponse>("/api/system/kernel/check", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify({}),
    }),

  applyKernelUpdate: (version?: string) =>
    req<SystemUpdateStatusResponse>("/api/system/kernel/apply", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify(version ? { version } : {}),
    }),

  rollbackKernelUpdate: (version: string) =>
    req<SystemUpdateStatusResponse>("/api/system/kernel/rollback", {
      method: "POST",
      headers: REMOTE_ACCESS_CSRF_HEADERS,
      body: JSON.stringify({ version }),
    }),

  resumeFallbackGroup: (group?: string) =>
    req<{ ok: boolean; resumed: number }>("/api/runtime/fallback/resume", {
      method: "POST",
      body: JSON.stringify(group ? { group } : {}),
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
): Promise<PipelineResult> {
  const res = await adminFetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    throw await parseErrorResponse(res);
  }
  if (!res.body) {
    throw new ApiError(`SSE 响应体为空：HTTP ${res.status}`, { status: res.status });
  }

  const reader = res.body.getReader();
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

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let idx = buffer.indexOf("\n\n");
    while (idx !== -1) {
      const block = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 2);
      dispatchBlock(block);
      idx = buffer.indexOf("\n\n");
    }
  }
  buffer += decoder.decode();
  if (buffer.trim()) {
    dispatchBlock(buffer);
  }
  if (finalResult === null) {
    throw new Error("SSE 连接已断开，未收到服务端结果");
  }
  return finalResult;
}
