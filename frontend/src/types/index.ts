export type RegionGroupType = "fallback" | "urltest" | "smart" | "selector";
export type SceneGroupType = "selector" | "urltest" | "fallback";
export type AutoRegionGroupType = "urltest" | "smart";

export interface SplitGroupIcon {
  surge?: string;
  clash?: string;
}

export type GroupIconValue = string | SplitGroupIcon;
export type GroupIconPreset = "" | "qure" | "clash-verge";
export type GroupIconSurgeMode = "" | "image" | "native";

export interface GroupIconsConfig {
  auto_match?: boolean;
  clash_b1_icons?: boolean;
  strip_emoji?: boolean;
  preset?: GroupIconPreset;
  base_url?: string;
  surge_mode?: GroupIconSurgeMode;
  emoji_base_url?: string;
  system_overrides?: Record<string, GroupIconValue>;
}

export interface RegionConfig {
  icon?: GroupIconValue;
  name: string;
  filter: string;
  prefer?: string;
  type?: RegionGroupType;
  interval?: string;
}

export interface SceneConfig {
  icon?: GroupIconValue;
  name: string;
  note?: string;
  type?: SceneGroupType;
  interval?: string;
  options: string[];
}

export interface SurgeOverride {
  list?: string | string[];
  domain?: string[];
  domain_suffix?: string[];
  domain_keyword?: string[];
}

export interface CustomRuleConfig {
  behavior?: string;
  format?: string;
  urls?: {
    singbox?: string;
    clash?: string;
    surge?: string;
  };
}

export type SniffProtocol = "bittorrent" | "quic" | "tls" | "http" | "dns" | "ssh" | "stun" | "dtls" | "rdp";

export interface RouteRule {
  ip_cidr?: string[];
  port?: number[];
  port_range?: string[];
  protocol?: SniffProtocol[];
  network?: "tcp" | "udp";
  tag?: string;
  geosite?: string;
  geoip?: string;
  "geoip-lite"?: string;
  domain?: string[];
  domain_suffix?: string[];
  domain_keyword?: string[];
  custom?: CustomRuleConfig;
  surge?: SurgeOverride;
  to: string;
  why?: string;
}

export interface DeviceConfig {
  name: string;
  clients: string[];
  wg_conf: string;
  note?: string;
}

export type ClientRouteScope = "" | "all" | "non_direct";

export interface ClientRouteMatch {
  source_ip_cidr?: string[];
  source_mac_address?: string[];
  source_hostname?: string[];
  domain?: string[];
  domain_suffix?: string[];
  geosite?: string[];
  rule_set?: string[];
  ip_cidr?: string[];
  port?: number[];
  port_range?: string[];
  network?: "tcp" | "udp";
}

export interface ClientRouteRule {
  tag: string;
  enabled?: boolean;
  strict?: boolean;
  scope?: ClientRouteScope;
  match: ClientRouteMatch;
  to: string;
  why?: string;
}

export type DnsOptimisticConfig = boolean | { enabled: boolean; timeout?: string };

export interface DnsEvaluateCnFallbackConfig {
  enabled: boolean;
  server?: string;
  fallback_server?: string;
  speculative?: boolean;
  race?: boolean;
}

export interface PolicyDnsConfig {
  servers?: Record<string, Record<string, unknown>>;
  rules?: Record<string, unknown>[];
  final?: string;
  strategy?: string;
  independent_cache?: boolean;
  cache_capacity?: number;
  client_subnet?: string;
  disable_cache?: boolean;
  disable_expire?: boolean;
  optimistic?: DnsOptimisticConfig;
  timeout?: string;
  evaluate_cn_fallback?: DnsEvaluateCnFallbackConfig;
  [k: string]: unknown;
}

export interface PolicySettings {
  bittorrent_direct?: boolean;
  block_quic?: boolean;
  gh_proxy?: string;
  ruleset_download_detour?: string;
  [k: string]: unknown;
}

export interface PolicyRouteConfig {
  rules?: Record<string, unknown>[];
  rule_set?: Record<string, unknown>[];
  final?: string;
  [k: string]: unknown;
}

export interface PolicyDocument {
  version?: number;
  settings?: PolicySettings;
  group_icons?: GroupIconsConfig;
  regions: {
    probe_interval?: string;
    list: RegionConfig[];
    auto_type?: AutoRegionGroupType;
    auto_interval?: string;
    auto_tolerance?: number;
    fallback_max_failed?: number;
    fallback_recover_times?: number;
    fallback_cooldown?: string;
    fallback_auto_failback?: boolean;
  };
  scenes: SceneConfig[];
  routes: RouteRule[];
  route?: PolicyRouteConfig;
  client_routes?: ClientRouteRule[];
  final: string;
  dns?: PolicyDnsConfig;
  devices?: Record<string, DeviceConfig>;
}

export interface ConflictFinding {
  rule_index: number;
  related_index: number | null;
  severity: "error" | "warning";
  code: string;
  message: string;
}

export interface RouteMeta {
  singbox_only?: boolean;
  index: number;
  surge_ok: boolean;
  surge_source: string;
}

export interface DownloadDetourOptions {
  groups: string[];
  nodes: string[];
}

export interface GroupRenameSummary {
  kind: "scene" | "region";
  old_name: string;
  new_name: string;
  total_refs: number;
  updated_refs: Record<string, number>;
}

export interface PolicyResponse {
  policy: PolicyDocument;
  raw_yaml: string;
  dirty: boolean;
  has_live: boolean;
  compile: {
    ok: boolean;
    errors: string[];
    warnings: string[];
    stats: {
      regions: number;
      scenes: number;
      rules: number;
      constraints: number;
      client_routes?: number;
    };
  };
  download_detour_options?: DownloadDetourOptions;
  conflicts: ConflictFinding[];
  route_meta: RouteMeta[];
  quick_add?: Record<string, unknown>;
  rename?: GroupRenameSummary;
}

export type RuleSource = "panel" | "native" | "overlay" | "builtin";
export type DomainTestDecision = "matched" | "conditional" | "uncertain" | "final";

export interface DomainMatch {
  index: number;
  source?: RuleSource;
  source_index?: number;
  kind: string;
  ident: string;
  to: string;
  why: string;
  type?: string;
  value?: string;
  note?: string;
}

export interface PrecedingConditions {
  count: number;
  first_source: RuleSource | "";
  first_source_index: number;
  first_reason: string;
  reasons: string[];
}

export interface ClientRouteResolution {
  target?: string;
  exit: string;
  chain: string[];
  status: "ok" | "warn" | "error";
  note: string;
}

export interface SingboxClientRouteResolution extends ClientRouteResolution {
  warn?: string;
}

export interface DomainTestClients {
  singbox: SingboxClientRouteResolution;
  clash: ClientRouteResolution;
  surge: ClientRouteResolution;
}

export interface MatchingRulesetItem {
  category: string;
  domain_count: number;
  broad: boolean;
  match_type?: string;
  matched_value?: string;
  attrs?: string[];
  in_policy: boolean;
  route_index: number | null;
  policy_expr?: string | null;
  surge_list: string | null;
  surge_builtin: boolean;
  needs_explicit_surge: boolean;
}

interface DiagnosticStep {
  available: boolean;
  latency_ms: number;
  error?: string;
  skipped_reason?: string;
}

export type DiagnosticsPolicy =
  | (Partial<DomainTestResponse> & {
      error?: undefined;
      live_group_now?: string;
      live_exit_node?: string;
      live_exit_delay_ms?: number | null;
    })
  | {
      error: string;
      live_group_now?: string;
      live_exit_node?: string;
      live_exit_delay_ms?: number | null;
    };

export interface DomainDiagnostics {
  domain: string;
  port: number;
  policy: DiagnosticsPolicy;
  dns: DiagnosticStep & {
    resolver: string;
    rcode: string;
    ips_v4: string[] | null;
    ips_v6: string[] | null;
    rewrite_matched: boolean;
    is_fakeip: boolean;
  };
  probe: DiagnosticStep & {
    ok: boolean;
    status_code: number;
    tls_ok: boolean;
    observed_rule: string;
    observed_chains: string[] | null;
  };
  verdict: { status: "ok" | "warn" | "error"; summary: string };
}

export interface DomainTestResponse {
  query: string;
  host?: string;
  domain: string;
  assumptions?: string;
  decision?: DomainTestDecision;
  matched_rule: DomainMatch | null;
  target: string;
  chain: string[];
  default_exit: string;
  is_final_fallback: boolean;
  possible_final?: string;
  possible_final_chain?: string[];
  preceding_conditions?: PrecedingConditions;
  match_confidence:
    | "exact"
    | "geosite_exact"
    | "geosite_known"
    | "geosite_heuristic"
    | "unknown"
    | "final";
  match_detail: string;
  index_backed?: boolean;
  index_ready?: boolean;
  clients?: DomainTestClients;
  per_client: DomainTestClients;
  available_inline_groups: {
    tag: string;
    to: string;
    why: string;
    count: number;
  }[];
  matching_rulesets?: {
    specific: MatchingRulesetItem[];
    broad: MatchingRulesetItem[];
  };
}

export interface RulesetEvent {
  tag: string;
  status: "success" | "error";
  timestamp: string;
  message: string;
}

export interface GatewayRulesetsStatus {
  available: boolean;
  source: "native_agent" | "legacy_ssh" | "unavailable";
  total_remote_rulesets: number;
  download_detour: string;
  recent_updates: RulesetEvent[];
  recent_errors: RulesetEvent[];
  last_activity_at: string;
}

export interface RulesetIndexStatus {
  geosite_ready: boolean;
  surge_ready: boolean;
  refreshing: boolean;
  geosite_categories: number;
  geosite_domains: number;
  geosite_size_bytes: number;
  geosite_updated_at: string | null;
  surge_lists: number;
  surge_updated_at: string | null;
  auto_refresh_enabled?: boolean;
  auto_refresh_time?: string;
  next_auto_refresh_at?: string | null;
  last_error: string | null;
  fetch_proxy_configured?: boolean;
  last_refresh_via_proxy?: boolean;
  gateway_rulesets?: GatewayRulesetsStatus | null;
}

export interface RulesetSearchResponse {
  query: string;
  normalized_domain: string;
  by_name: MatchingRulesetItem[];
  by_content: {
    specific: MatchingRulesetItem[];
    broad: MatchingRulesetItem[];
  };
  index_ready: boolean;
}

export interface GeositePreviewResponse {
  category: string;
  base_category: string;
  domain_count: number;
  filtered_count: number;
  broad: boolean;
  breakdown: {
    full: number;
    suffix: number;
    keyword: number;
    regex: number;
  };
  domains: { type: string; value: string; attrs: string[] }[];
  in_policy: boolean;
  route_index: number | null;
  surge_list: string | null;
  surge_builtin: boolean;
  needs_explicit_surge: boolean;
}

export interface SurgeVerifyResponse {
  surge_list: string;
  exists: boolean;
  status: number;
  url: string;
  rule_count: number;
  domain: string | null;
  domain_matched: boolean | null;
  matched_line: string | null;
  sample_rules: string[];
}

export interface ProbeRulesetResponse {
  kind: string;
  category: string;
  results: {
    singbox: { ok: boolean; checks: { url: string; ok: boolean; status: number }[] };
    clash: { ok: boolean; checks: { url: string; ok: boolean; status: number }[] };
    surge: { ok: boolean; checks: { url: string; ok: boolean; status: number }[] };
  };
  suggested_surge_list: string | null;
}

export interface DetourOption {
  tag: string;
  surge: boolean;
}

export interface DetourOptions {
  manual: DetourOption[];
  groups: DetourOption[];
  subscriptions: DetourOption[];
}

export interface ServiceProbeResult {
  id: string;
  name: string;
  category: "streaming" | "ai";
  status: "available" | "limited" | "blocked" | "error";
  region: string;
  detail: string;
  latency_ms: number;
}

export interface RouteHop {
  ttl: number;
  ip?: string;
  hostname?: string;
  rtt_ms?: number;
  asn?: string;
  country?: string;
  province?: string;
  city?: string;
  isp?: string;
  owner?: string;
  lat?: number;
  lng?: number;
}

export interface RouteTraceResult {
  target: string;
  resolved_ip: string;
  protocol: "icmp" | "tcp" | "udp";
  port?: number;
  reached: boolean;
  geo_degraded: boolean;
  backbone_tags: string[];
  hops: RouteHop[];
}

export interface TraceNode {
  source: "manual" | "subscription";
  tag: string;
}

export interface ExitProbeResult {
  ok: boolean;
  ip: string;
  country_code: string;
  country: string;
  region: string;
  city: string;
  asn: number;
  org: string;
  isp: string;
  probe_latency_ms: number;
  timestamp: string;
  path: string[];
  services: ServiceProbeResult[];
  speedtest?: {
    ok: boolean;
    download_mbps: number;
    download_mbs: number;
    bytes: number;
    duration_ms: number;
    error: string;
  };
}

export interface NodeExitProbeCache {
  supported: boolean;
  reason: string;
  results: Record<string, ExitProbeResult>;
}

export interface MaskedNode {
  probe_tag?: string;
  id: string;
  tag: string;
  effective_tag?: string;
  detour?: string;
  detour_status?: { valid: boolean; surge: boolean; message: string };
  type: "trojan" | "vless" | "shadowsocks" | "vmess" | "hysteria2" | "tuic" | "anytls" | "socks" | "snell";
  proto_label: string;
  server: string;
  server_port: number;
  enabled: boolean;
  note: string;
  tier: "standard" | "premium" | "bulk";
  tags: string[];
  security_mode: "tls" | "reality" | "none";
  tls_enabled: boolean;
  sni: string;
  insecure: boolean;
  alpn: string[];
  fingerprint: string;
  reality_enabled: boolean;
  reality_public_key_preview: string;
  reality_short_id: string;
  flow: string;
  method: string;
  alter_id: number;
  security: string;
  transport_type: "" | "ws" | "grpc";
  ws_path: string;
  ws_host: string;
  grpc_service_name: string;
  snell_version?: number;
  reuse?: boolean | null;
  tfo?: boolean;
  udp_port?: number;
  snell_obfs?: "" | "http" | "tls" | string;
  obfs_host?: string;
  obfs_uri?: string;
  snell_mode?: "" | "default" | "unshaped" | "unsafe-raw" | string;
  dns_ip_preference?: "" | "default" | "prefer-ipv4" | "prefer-ipv6" | "ipv4-only" | "ipv6-only" | string;
  has_secret: boolean;
  secret_masked: string;
  client_compat: {
    singbox: boolean;
    clash: boolean;
    surge: boolean;
  };
  matched_regions: string[];
}

export interface RegionPreview {
  name: string;
  filter: string;
  prefer: string;
  matched_all: string[];
  matched_surge: string[];
}

export interface NodesResponse {
  nodes: MaskedNode[];
  detour_options?: DetourOptions;
  regions_preview: RegionPreview[];
  devices: Record<string, DeviceConfig>;
  subscription: {
    has_token: boolean;
    token_masked: string;
    token_count: number;
    legacy_enabled: boolean;
    legacy_prefix_masked: string;
  };
}

export interface SubscriptionLinkItem {
  label: string;
  target: string;
  device: string;
  url: string;
  grant_id?: string;
  requires_device_token?: boolean;
  has_active_token?: boolean;
  active_token_count?: number;
}

export interface SubscriptionLinksResponse {
  revealed: boolean;
  remote_access_enabled?: boolean;
  meta: NodesResponse["subscription"];
  links: SubscriptionLinkItem[];
  legacy_url: string;
}

export interface StructuredDiff {
  gateway_out_of_sync?: boolean;
  has_changes: boolean;
  has_live: boolean;
  nodes_changed?: boolean;
  rendered_changed_targets?: string[];
  groups: {
    added: { id: string; children: string[] }[];
    removed: { id: string; children: string[] }[];
    changed: { id: string; before: string[]; after: string[] }[];
  };
  rules: {
    added: string[];
    removed: string[];
    order_changed: boolean;
  };
  final_changed: { before: string; after: string } | null;
  yaml_diff: string;
  sizes: {
    singbox?: { draft: number; live: number | null };
    clash?: { draft: number; live: number | null };
    surge?: { draft: number; live: number | null };
    devices?: Record<string, { draft: number; live: number | null }>;
  };
}

export interface PipelineStep {
  step: number;
  title: string;
  status: "pending" | "running" | "ok" | "warn" | "error" | "skipped";
  detail: string;
}

export interface PipelineLog {
  step: number;
  level: "info" | "ok" | "warn" | "error";
  message: string;
}

export interface PipelineDegradation {
  capability_id: string;
  action: "omit_safely" | "fallback" | "block_with_warning" | string;
  target: string;
  message: string;
}

export interface PipelineTargetKernel {
  driver: string;
  effective_version: string;
  effective_profile: string;
  detected_version: string | null;
  version_override: TargetSingBoxVersion | string;
  source: string;
  stale: boolean;
  tags_known: boolean;
  tags: string[];
  version_drift_warning?: string;
}

export interface GatewaySyncedSelector {
  gateway_id?: string;
  group: string;
  from: string;
  to: string;
  ok: boolean;
}

export interface PipelineResult {
  passed: boolean;
  applied: boolean;
  no_changes?: boolean;
  commit_sha?: string;
  short_sha?: string;
  published_at?: string;
  momo_reloaded?: boolean;
  gateway_reloaded?: boolean;
  gateway_sync?: GatewaySync | null;
  gateway_syncs?: GatewaySyncMap | null;
  gateway_synced?: boolean;
  gateway_out_of_sync?: boolean;
  standby_error?: string;
  synced_selectors?: GatewaySyncedSelector[];
  steps: PipelineStep[];
  errors: string[];
  warnings: string[];
  diff: StructuredDiff | null;
  target_kernel?: PipelineTargetKernel | null;
  degradations?: PipelineDegradation[];
}

export interface HistoryCommit {
  sha: string;
  short_sha: string;
  timestamp: string;
  message: string;
  is_live: boolean;
}

export type DeploymentMode = "pbr_router" | "side_router" | "client_only";
export type GatewayDriverKind = "native_agent" | "legacy_ssh";
export type GatewayAccessType = "native_gateway" | "openwrt_momo" | "linux_singbox";
export type TargetSingBoxVersion = "auto" | "1.12" | "1.13" | "1.14";
export type KernelCapabilityMode = "auto_compat" | "auto_optimize" | "user_feature";
export type KernelCapabilityCategory =
  | "compat"
  | "dns"
  | "routing"
  | "ruleset"
  | "protocol"
  | "transport";

export interface KernelCapabilityItem {
  id: string;
  category: KernelCapabilityCategory;
  mode: KernelCapabilityMode;
  title: string;
  description: string;
  min_version: string;
  required_tags: string[];
  required_runtime: string[];
  supported: boolean;
  version_supported: boolean;
  tags_supported: boolean;
  runtime_supported: boolean;
  user_enabled: boolean | null;
  effective_enabled: boolean;
  reason_code: string;
  reason: string;
  requires_label: string;
  recommended_label?: string;
  downgrade_behavior: "omit_safely" | "fallback" | "block_with_warning" | string;
  schema_verified: boolean;
}

export interface KernelCapabilitiesSummaryCounts {
  tier_a_active: number;
  tier_b_supported: number;
  tier_b_enabled: number;
  tier_c_supported: number;
  tier_c_total: number;
  locked_count: number;
}

export interface GatewayKernelSummary {
  driver: string;
  effective_version: string;
  effective_profile: string;
  detected_version: string | null;
  version_override: TargetSingBoxVersion | string;
  source: string;
  stale: boolean;
  tags_known: boolean;
  version_mismatch_with_local: boolean;
  version_drift_warning?: string;
  unlocked_features: string[];
  summary: KernelCapabilitiesSummaryCounts;
}

export interface GatewayCapabilitiesResponse {
  driver: string;
  deployment_mode: DeploymentMode;
  network_mode: string;
  proxy_engine: string;
  source: string;
  stale: boolean;
  probed_at: string | null;
  probe_error: string | null;
  version_override: TargetSingBoxVersion;
  detected_version: string | null;
  effective_version: string;
  effective_profile: string;
  prerelease?: boolean;
  tags_known: boolean;
  tags: string[];
  runtime_hints?: {
    has_libcronet?: boolean;
    kernel_tls_module?: boolean;
    os_kernel?: string;
    [k: string]: unknown;
  };
  local_panel_version: string | null;
  version_mismatch_with_local: boolean;
  version_drift_warning?: string;
  summary: KernelCapabilitiesSummaryCounts;
  capabilities: KernelCapabilityItem[];
  effective_map: Record<string, boolean>;
}

export interface GatewayMetadata {
  driver_name: string;
  deployment_mode?: DeploymentMode;
  base_url: string;
  ws_base_url: string;
  ssh_available: boolean;
  control_available?: boolean;
  pbr_probe_enabled?: boolean;
  control_endpoint?: string;
  control_token_configured?: boolean;
  phase2_stub?: boolean;
}

export interface FeatureFlags {
  nexttrace_available?: boolean;
  deployment_mode?: DeploymentMode;
  gateway_driver?: GatewayDriverKind;
  dns_provider?: DnsProvider;
  effective_dns_provider?: EffectiveDnsProvider;
  embedded_gateway?: boolean;
  iptv_enabled: boolean;
  unifi_configured: boolean;
  ikuai_configured?: boolean;
  openwrt_configured?: boolean;
  asus_configured?: boolean;
  conn_agents_configured: boolean;
  conn_agents_count?: number;
  agh_configured: boolean;
  vps_monitors_count: number;
  home_wg_configured: boolean;
  gateway_configured: boolean;
  ssh_configured?: boolean;
  sub_base_url?: string;
  fetch_proxy_configured?: boolean;
  setup_completed?: boolean;
  needs_setup?: boolean;
  gateway_kernel?: GatewayKernelSummary | null;
  remote_access_enabled?: boolean;
  remote_access_locked?: boolean;
}

export type GatewayPoolSyncState =
  | "synced"
  | "pending_sync"
  | "out_of_sync"
  | "maintenance"
  | "unreachable";

export type GatewayPoolRole = "primary" | "standby";
export type GatewayPoolTransport = "uds" | "http" | "ssh";

export interface GatewayPoolStatus {
  reachable: boolean;
  singbox_running: boolean;
  singbox_version: string;
  config_sha256: string;
  dns_enabled: boolean;
  dns_rewrites_sha256: string;
  dns_upstreams_sha256: string;
  clash_reachable: boolean;
  last_checked_at: string | null;
  last_error: string;
  sync_state: GatewayPoolSyncState;
}

export interface GatewayPoolEntry {
  id: string;
  name: string;
  driver: GatewayDriverKind;
  role: GatewayPoolRole;
  enabled: boolean;
  maintenance: boolean;
  transport: GatewayPoolTransport;
  ctl_socket: string;
  ctl_url: string;
  ctl_token_set: boolean;
  api_url: string;
  api_secret_set: boolean;
  created_at: string;
  ha_priority: number;
  status: GatewayPoolStatus;
}

export interface GatewayPoolResponse {
  gateways: GatewayPoolEntry[];
  pool_revision: number;
  active_gateway_id: string;
  max_gateways: number;
  error?: string;
}

export interface GatewayPoolEditInput {
  name?: string;
  enabled?: boolean;
  maintenance?: boolean;
  ctl_url?: string;
  ctl_token?: string;
  api_url?: string;
  api_secret?: string;
  ha_priority?: number;
  probe?: boolean;
}

export interface GatewayPoolAddInput extends GatewayPoolEditInput {
  ctl_url: string;
  ctl_token: string;
  driver?: "native_agent";
  role?: "standby";
  transport?: "http";
}

export interface GatewayPoolSavedResponse {
  ok: true;
  gateway_id: string;
  gateway: GatewayPoolEntry;
}

export interface GatewayPoolTestResponse {
  ok: boolean;
  gateway_id: string;
  status: GatewayPoolStatus;
}

export interface GatewayPoolInitialSyncResponse {
  ok: boolean;
  gateway_id: string;
  initial_config_synced: boolean;
  initial_dns_synced: boolean;
  warnings: string[];
}

export interface GatewayJoinTokenRequest {
  name?: string;
  role?: "standby";
  ttl_seconds?: number;
  panel_advertised_url?: string;
}

export interface GatewayJoinTokenResponse {
  ok: true;
  token_id: string;
  join_token: string;
  expires_at: string;
  panel_url: string;
  join_command: string;
}

// ---------------- Built-in Data-Plane HA (Phase 2) ----------------

export type HAState =
  | "disabled"
  | "init"
  | "shadow_standby"
  | "standby"
  | "pre_active"
  | "active"
  | "maintenance_drain"
  | "failover_test";

export type HAMode = "disabled" | "shadow_standby" | "active_standby";

export interface VIPBinding {
  iface: string;
  vip_cidr: string;
  role: "lan" | "transit";
}

export interface BoundVIP extends VIPBinding {
  bound: boolean;
  mac?: string;
}

export interface HAConfig {
  schema_version: 1;
  cluster_id: string;
  enabled: boolean;
  standby_gateway_id: string;
  vip_bindings: VIPBinding[];
  witness_ips: string[];
  heartbeat_port: number;
  advertise_interval_ms: number;
  dead_interval_ms: number;
  reload_hold_sec: number;
  preempt: boolean;
  preempt_delay_sec: number;
  revision: number;
}

export type HAConfigPut = Pick<HAConfig, "vip_bindings"> &
  Partial<Omit<HAConfig, "vip_bindings">> & { cluster_psk?: string };

export interface AgentHAStatus {
  state: HAState | "";
  node_id: string;
  mode: HAMode | "";
  vip_bindings: BoundVIP[];
  peer_seen_at: string | null;
  peer_state: HAState | "";
  witness_ok: boolean;
  local_healthy: boolean;
  reload_hold: boolean;
  flap_damped: boolean;
  last_transition_at: string | null;
  last_error: string;
  warning: string;
  config_gen: number;
}

export type HANode = AgentHAStatus & {
  gateway_id: string;
  online: boolean;
};

export interface HAStatus {
  config: HAConfig;
  active_gateway_id: string;
  gateways: HANode[];
  degraded: boolean;
  degraded_reason: string;
  flap_damped: boolean;
  last_transition_at: string | null;
}

export type HACode =
  | "HA_CAP_NET_ADMIN"
  | "HA_CAP_NET_RAW"
  | "HA_IFACE_MISSING"
  | "HA_VIP_EQUALS_HOST_IP"
  | "HA_VIP_ARP_CONFLICT"
  | "HA_DNS_PORT_53_READY"
  | "HA_WITNESS_REACHABLE"
  | "HA_PEER_HEARTBEAT_UDP"
  | "HA_SYSCTL_CHECK"
  | "HA_PEER_CTL_REACHABLE"
  | "HA_CONFIG_PARITY"
  | "HA_KERNEL_VERSION_DRIFT"
  | "HA_TOPOLOGY_MODE_MISMATCH";

export interface HACheck {
  code: HACode;
  gateway_id?: string;
  status: "pass" | "warn" | "fail";
  summary: string;
  remediation: string;
}

export interface HAPreflight {
  ok: boolean;
  ready_to_activate: boolean;
  checked_at: string;
  summary: { pass: number; warn: number; fail: number };
  checks: HACheck[];
}

export interface HADrillRequest {
  target_gateway_id?: string;
  revert_after_verify?: boolean;
  verify_timeout_sec?: number;
}

export interface HADrill {
  ok: boolean;
  drill_passed: boolean;
  reverted: boolean;
  failover_ms: number;
  switchback_ms: number;
  error?: string;
}

export interface HAError {
  ok: false;
  error: string;
  preflight?: HAPreflight;
}

export interface HAMutation {
  ok: true;
  status: HAStatus;
}

export interface GatewayPeerSync {
  ok: boolean;
  sha: string;
  config_sha256: string;
  status: "synced" | "pending_sync" | "out_of_sync";
  applied_at?: string;
  error?: string;
  remote_access_omitted_non_uds?: boolean;
}

export type GatewaySyncMap = Record<string, GatewaySync | GatewayPeerSync | null | undefined>;

export interface GatewaySync {
  driver: string;
  endpoint: string;
  sha: string;
  ok: boolean;
  applied_at: string | null;
  error?: string | null;
  config_sha256?: string;
  generation?: string;
  active_sha256?: string;
  gateway_syncs?: GatewaySyncMap | null;
}

export interface GatewayNetworkInfo {
  network_mode?: "none" | "side_router" | "pbr_return";
  lan_iface?: string;
  lan_ip?: string;
  lan_subnet?: string;
  lan_gateway_ip?: string;
  transit_iface?: string;
  transit_ip?: string;
  transit_subnet?: string;
  pbr_gw?: string;
}

export interface PanelStatus {
  app_version?: string;
  gateway_network?: GatewayNetworkInfo;
  settings_generation?: number;
  embedded_gateway?: boolean;
  gateway_synced?: boolean;
  gateway_out_of_sync?: boolean;
  publish_busy?: boolean;
  gateway_sync?: GatewaySync | null;
  gateway_syncs?: GatewaySyncMap | null;
  dirty: boolean;
  has_live: boolean;
  live: {
    commit_sha: string;
    short_sha: string;
    published_at: string;
    message: string;
    target_kernel?: PipelineTargetKernel | null;
    degradations?: PipelineDegradation[];
  } | null;
  capabilities: {
    node: boolean;
    mihomo: boolean;
    singbox: boolean;
    router_ssh_configured: boolean;
    gateway_control_available?: boolean;
  };
  gateway?: GatewayMetadata | null;
  gateway_kernel?: GatewayKernelSummary | null;
  features?: FeatureFlags;
}

export type SystemStatus = PanelStatus;

export interface IPTVStatus {
  enabled?: boolean;
  cached: boolean;
  stale: boolean;
  channel_count: number;
  updated_at: string | null;
  expires_at: string | null;
  msd: string;
  source_url: string;
  last_error: string | null;
  playlist_name?: string;
  playlist_url?: string;
  cache?: string;
}

// ---------------- External Subscriptions (外部订阅) ----------------

export interface SubscriptionUserInfo {
  upload?: number;
  download?: number;
  total?: number;
  expire?: number;
}

export interface ExternalSubscription {
  id: string;
  name: string;
  slug: string;
  url_masked: string;
  has_url: boolean;
  enabled: boolean;
  user_agent: string;
  use_proxy: boolean;
  exclude_regex: string;
  include_regex: string;
  name_prefix: string;
  tier: "standard" | "premium" | "bulk";
  tags: string[];
  refresh_interval_hours: number;
  auto_publish: boolean;
  created_at?: string;
  updated_at?: string;
  userinfo: SubscriptionUserInfo | null;
  format: string | null;
  total_parsed: number;
  enabled_count: number;
  filtered_out_count: number;
  skipped_unsupported_count: number;
  skipped_reasons: Record<string, number>;
  protocol_counts: Record<string, number>;
  last_sync_at: string | null;
  last_status: "ok" | "error" | "pending";
  last_error: string | null;
}

export interface ExternalSubscriptionsResponse {
  subscriptions: ExternalSubscription[];
  fetch_proxy_configured: boolean;
  subscription?: ExternalSubscription;
  sync_result?: SubscriptionSyncResult | null;
  results?: SubscriptionSyncResult[];
}

export interface SubscriptionSyncResult {
  ok: boolean;
  changed: boolean;
  auto_published: boolean;
  auto_publish_error?: string | null;
  error?: string;
  subscription: ExternalSubscription;
}

export interface SubscriptionNodePreview {
  effective_tag?: string;
  detour?: string;
  tag: string;
  type: string;
  proto_label: string;
  server: string;
  server_port: number;
  transport_type: string;
  has_obfs: boolean;
  client_compat: {
    singbox: boolean;
    clash: boolean;
    surge: boolean;
  };
  matched_regions: string[];
}

export interface SubscriptionNodesPreviewResponse {
  subscription: ExternalSubscription | null;
  nodes: SubscriptionNodePreview[];
  total: number;
}

// ---------------- Live Runtime (Gateway Clash API) ----------------

export type RuntimeFallbackMode = "auto" | "failover" | "degraded" | "manual_override";

export interface RuntimeFallbackState {
  tag: string;
  kind: "region" | "scene" | string;
  mode: RuntimeFallbackMode;
  primary: string;
  expected_now: string;
  actual_now: string;
  interval: string;
  auto_failback: boolean;
  consecutive_failures: number;
  primary_recover_successes: number;
  last_probe_at?: string;
  last_probe_latency_ms: number;
  last_switch_at?: string;
  last_reason?: string;
}

export interface RuntimeGroup {
  name: string;
  type: string;
  policy_type?: string;
  policy_name?: string;
  icon?: GroupIconValue;
  category: "scene" | "region" | "utility" | "system";
  now: string;
  all: string[];
  resolved_node: string;
  delay: number | null;
  alive: boolean;
  selectable: boolean;
  fallback?: RuntimeFallbackState;
}

export interface RuntimeProxyLeaf {
  name: string;
  type: string;
  delay: number | null;
  alive: boolean;
  last_tested_at: string | null;
}

export interface FailoverLogEntry {
  timestamp: string;
  level: "up" | "down" | "switch" | "info";
  message: string;
  raw: string;
}

export type ClashMode = "rule" | "global" | "direct";

export interface RuntimeMode {
  mode: ClashMode | "";
  supported: boolean;
}

export interface RuntimeOverview {
  clash_mode: ClashMode | "";
  clash_mode_supported: boolean;
  online: boolean;
  version: string | null;
  momo_api_url: string;
  gateway_driver?: string;
  deployment_mode?: DeploymentMode;
  gateway_configured?: boolean;
  fallback_enabled?: boolean;
  group_icons?: GroupIconsConfig;
  groups: RuntimeGroup[];
  proxies: Record<string, RuntimeProxyLeaf>;
  connections_count: number;
  upload_total: number;
  download_total: number;
  memory_bytes: number;
  failover_logs: FailoverLogEntry[];
  error: string | null;
}

export interface DelayTestResponse {
  results: Record<string, { delay_ms: number | null; error?: string }>;
}

export interface ClashTrafficFrame {
  up: number;
  down: number;
}

export interface ClashMemoryFrame {
  inuse: number;
  oslimit?: number;
}

export interface ClashConnectionMetadata {
  network?: string;
  type?: string;
  sourceIP?: string;
  destinationIP?: string;
  sourcePort?: string;
  destinationPort?: string;
  host?: string;
  dnsMode?: string;
  processPath?: string;
}

export interface ClashConnectionItem {
  id: string;
  metadata: ClashConnectionMetadata;
  upload: number;
  download: number;
  start: string;
  chains: string[];
  rule: string;
  rulePayload?: string;
}

export interface ClosedConnection extends ConnectionEnrichmentItem {
  id: string;
  start: string;
  closed_at: string;
  duration_sec: number;
  download: number;
  upload: number;
  network: string;
  host: string;
  destination_ip: string;
  destination_port: string;
  source_port: string;
  rule: string;
  rule_payload: string;
  chains: string[];
  inbound_type: string;
  inbound_name: string;
  dns_mode: string;
  process_path?: string;
}

export interface ClosedConnectionsResponse {
  connections: ClosedConnection[];
  total: number;
  capacity: number;
}

export interface ClashConnectionsSnapshot {
  downloadTotal: number;
  uploadTotal: number;
  memory?: number;
  connections: ClashConnectionItem[] | null;
}

// ---------------- VPS Quota Monitor (KiwiVM / SolusVM / Aliyun CDT / Nezha / DStatus) ----------------

export type VPSProvider = "kiwivm" | "solusvm" | "aliyun_cdt" | "nezha" | "dstatus";
export type CDTScope = "overseas" | "mainland";

export interface VPSUsageSnapshot {
  provider: VPSProvider;
  plan_bytes: number;
  raw_used_bytes: number;
  used_bytes: number;
  remaining_bytes: number;
  used_pct: number;
  multiplier: number;
  next_reset_ts: number;
  next_reset_iso: string | null;
  days_until_reset: number | null;
  datacenter: string;
  location: string;
  plan: string;
  hostname?: string;
  suspended: boolean;
  fetched_at: string;
}

export interface VPSFuse {
  enabled: boolean;
  region: string;
  instance_id: string;
  threshold_pct: number;
  tripped: boolean;
  since: string;
  error: string;
}

export interface VPSMonitor {
  id: string;
  name: string;
  node_name: string;
  provider: VPSProvider;
  veid: string;
  api_host: string;
  cdt_scope?: CDTScope;
  quota_gb?: number;
  fuse?: VPSFuse;
  has_api_key: boolean;
  api_key_masked: string;
  has_api_hash: boolean;
  api_hash_masked: string;
  warn_threshold_pct: number;
  enabled: boolean;
  created_at?: string;
  updated_at?: string;
  usage: VPSUsageSnapshot | null;
  stale: boolean;
  last_error: string | null;
  status: "ok" | "warn" | "critical" | "suspended" | "error" | "pending" | "disabled";
}

export interface VPSMonitorsResponse {
  monitors: VPSMonitor[];
  monitor?: VPSMonitor;
}

export interface VPSTestResponse {
  ok: boolean;
  usage?: VPSUsageSnapshot;
  error?: string;
}

// ---------------- Traffic Analytics & Container Attribution ----------------

export type TrafficRange = "24h" | "7d" | "30d";
export type TrafficScope = "all" | "proxy" | "direct" | "metered";

export interface TrafficCollectorStatus {
  enabled: boolean;
  connected: boolean;
  active_connections: number;
  last_event_at: string | null;
  last_flush_at: string | null;
  total_flushes: number;
  db_size_bytes: number;
  agents_configured: number;
  last_error: string | null;
}

export interface TrafficTrendPoint {
  ts: number;
  label: string;
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  metered_bytes: number;
  other_proxy_bytes: number;
  direct_bytes: number;
  by_outbound: Record<string, number>;
}

export interface TrafficClientRow {
  client_key: string;
  source_ip: string;
  container_host: string;
  container_name: string;
  display_name: string;
  device_name: string;
  device_source: "container" | "manual" | "unifi" | "ikuai" | "openwrt" | "asus" | "wireguard" | "ip";
  device_icon_url?: string;
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  proxy_bytes: number;
  metered_bytes: number;
  conn_count: number;
  top_outbound: string;
  share_pct: number;
}

export interface TrafficDomainRow {
  domain_root: string;
  sample_host: string;
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  conn_count: number;
  primary_scene: string;
  primary_outbound: string;
  primary_rule: string;
  is_leak: boolean;
  is_metered: boolean;
  share_pct: number;
}

export interface TrafficOutboundRow {
  outbound: string;
  is_proxy: boolean;
  is_metered: boolean;
  tier: string;
  tags: string[];
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  conn_count: number;
  share_pct: number;
}

export interface TrafficSceneRow {
  scene: string;
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  conn_count: number;
  share_pct: number;
}

export interface TrafficSummaryResponse {
  range: TrafficRange;
  scope: TrafficScope;
  filters: {
    tier: string;
    tag: string;
    outbound: string;
    client_key: string;
    scene: string;
  };
  metered_nodes: string[];
  available_tags: string[];
  available_outbounds: string[];
  bucket_sec: number;
  kpis: {
    total_bytes: number;
    upload_bytes: number;
    download_bytes: number;
    conn_count: number;
    proxy_bytes: number;
    direct_bytes: number;
    proxy_ratio_pct: number;
    metered_bytes: number;
    metered_ratio_pct: number;
    top_client: {
      client_key: string;
      display_name: string;
      source_ip: string;
      device_icon_url?: string;
      container_host: string;
      container_name: string;
      total_bytes: number;
    } | null;
    top_domain: {
      domain_root: string;
      sample_host: string;
      total_bytes: number;
      primary_scene: string;
      primary_outbound: string;
    } | null;
  };
  trend: TrafficTrendPoint[];
  clients: TrafficClientRow[];
  domains: TrafficDomainRow[];
  outbounds: TrafficOutboundRow[];
  scenes: TrafficSceneRow[];
  collector: TrafficCollectorStatus;
}

export interface LeakGeositeSuggestion {
  category: string;
  surge_list: string | null;
  domain_count: number;
  in_policy: boolean;
}

export interface TrafficLeakItem {
  domain_root: string;
  sample_host: string;
  is_ip: boolean;
  upload_bytes: number;
  download_bytes: number;
  total_bytes: number;
  conn_count: number;
  top_outbound: string;
  top_client: string;
  is_metered: boolean;
  suggested_geosites: LeakGeositeSuggestion[];
  broad_geosites: string[];
}

export interface TrafficLeaksResponse {
  range: "24h" | "7d";
  total_leak_bytes: number;
  total_proxy_bytes: number;
  leak_ratio_pct: number;
  geosite_ready: boolean;
  items: TrafficLeakItem[];
}

export interface QuotaForecastMonitor {
  monitor_id: string;
  name: string;
  node_name: string;
  provider: string;
  status: string;
  warn_threshold_pct: number;
  plan_bytes: number;
  used_bytes: number;
  remaining_bytes: number;
  used_pct: number;
  multiplier: number;
  days_until_reset: number | null;
  next_reset_iso: string | null;
  observed_7d_bytes: number;
  daily_avg_bytes: number;
  projected_used_bytes: number;
  projected_pct: number;
  will_exceed: boolean;
  days_to_exhaust: number | null;
  rate_source: "observed" | "cycle_average" | "none";
  low_confidence: boolean;
  sample_window_hours: number;
  sample_window_label: string;
  top_clients: { client_key: string; display_name: string; total_bytes: number; billed_bytes: number }[];
  top_domains: { domain_root: string; sample_host: string; total_bytes: number; billed_bytes: number }[];
}

export interface QuotaForecastResponse {
  monitors: QuotaForecastMonitor[];
}

export interface TrafficDeviceItem {
  ip: string;
  display_name: string;
  source: "manual" | "unifi" | "ikuai" | "openwrt" | "asus" | "wireguard" | "ip";
  device_icon_url?: string;
  manual_alias: string;
  manual_note: string;
  unifi_name: string;
  unifi_hostname: string;
  unifi_model?: string;
  ikuai_name?: string;
  ikuai_hostname?: string;
  openwrt_name?: string;
  openwrt_hostname?: string;
  asus_name?: string;
  asus_hostname?: string;
  asus_vendor?: string;
  asus_network?: string;
  mac: string;
  wg_name: string;
}

export interface TrafficDevicesResponse {
  devices: TrafficDeviceItem[];
  unifi_configured: boolean;
  unifi_synced_at: string | null;
  unifi_count: number;
  unifi_last_error: string | null;
  ikuai_configured?: boolean;
  ikuai_synced_at?: string | null;
  ikuai_count?: number;
  ikuai_last_error?: string | null;
  openwrt_configured?: boolean;
  openwrt_synced_at?: string | null;
  openwrt_count?: number;
  openwrt_last_error?: string | null;
  asus_configured?: boolean;
  asus_synced_at?: string | null;
  asus_count?: number;
  asus_last_error?: string | null;
}

export interface UniFiSyncResponse {
  ok: boolean;
  configured: boolean;
  cached?: boolean;
  synced_count: number;
  updated_at: string | null;
  error: string | null;
}

export interface IkuaiSyncResponse {
  ok: boolean;
  configured: boolean;
  cached?: boolean;
  synced_count: number;
  updated_at: string | null;
  error: string | null;
}

export interface OpenWrtSyncResponse {
  ok: boolean;
  configured: boolean;
  cached?: boolean;
  synced_count: number;
  updated_at: string | null;
  error: string | null;
}

export interface ASUSSyncResponse {
  ok: boolean;
  configured: boolean;
  cached?: boolean;
  synced_count: number;
  online_count?: number;
  router_model?: string;
  updated_at: string | null;
  error: string | null;
}

export interface ConnAgentHealth {
  ip: string;
  url: string;
  online: boolean;
  host_label: string;
  host_ip: string;
  containers_count: number;
  bridge_ips_count: number;
  mnt_ns_count: number;
  bridge_cache_size: number;
  host_cache_size: number;
  ctnetlink_ok: boolean;
  ctnetlink_events: number;
  conntrack_source: string;
  error: string | null;
}

export interface ConnAgentsResponse {
  agents: ConnAgentHealth[];
  collector: TrafficCollectorStatus;
}

export interface ConnectionEnrichmentItem {
  source_ip: string;
  device_name: string;
  device_source: string;
  device_icon_url?: string;
  container_icon_url?: string;
  container_host: string;
  container_name: string;
  container_mode: string;
  display_label: string;
}

export type DeviceIconCatalogSource = "all" | "app" | "ui" | "unifi";

export interface DeviceIconCatalogItem {
  source: "app" | "ui" | "unifi";
  id: string;
  name: string;
  subtitle?: string;
  icon_url: string;
}

export interface DeviceIconCatalogResponse {
  items: DeviceIconCatalogItem[];
  total_matched: number;
  sources: {
    app: { count: number; ready: boolean };
    ui: { count: number; ready: boolean };
    unifi: { count: number; ready: boolean; available: boolean };
  };
}

export type DeviceIconOverrideTarget =
  | { kind: "device"; ip: string }
  | { kind: "container"; container_host: string; container_name: string };

export type DeviceIconOverrideRequest = DeviceIconOverrideTarget & { icon_url: string };

export interface CustomDeviceIconItem {
  file: string;
  icon_url: string;
  format: string;
  bytes: number;
  updated_at: string;
}

export interface CustomDeviceIconsResponse {
  items: CustomDeviceIconItem[];
  count: number;
}

export interface CustomDeviceIconImportResponse {
  ok: boolean;
  file: string;
  icon_url: string;
  format: string;
  bytes: number;
}

export interface EnrichConnectionsResponse {
  results: Record<string, ConnectionEnrichmentItem>;
}

// ---------------- DNS Management (Builtin Lightweight DNS & AdGuard Home) ----------------

export type DnsProvider = "auto" | "builtin" | "adguard" | "disabled";
export type EffectiveDnsProvider = "builtin" | "adguard" | "disabled";

export interface DnsSyncDelivery {
  ok: boolean;
  status: "synced" | "disabled" | "pending_sync";
  error?: string;
}

export interface DnsMutationSyncFields {
  partial_sync?: boolean;
  dns_sync_status?: Record<string, DnsSyncDelivery>;
}

export interface DnsSyncResponse extends DnsMutationSyncFields {
  ok: true;
}

export interface BuiltinDnsStatus {
  enabled: boolean;
  running: boolean;
  listen?: string;
  upstream?: string;
  fallback_upstreams?: string[];
  primary_degraded?: boolean;
  upstreams_source?: "env" | "file";
  max_fallback_upstreams?: number;
  rewrites_count?: number;
  rewrites_sha256?: string;
  upstreams_sha256?: string;
  log_size?: number;
  log_capacity?: number;
  cache_entries?: number;
  num_dns_queries?: number;
  num_rewritten?: number;
  num_errors?: number;
  avg_processing_time_ms?: number;
}

export interface BuiltinDnsUpstreamsUpdateRequest {
  upstream: string;
  fallback_upstreams: string[];
}

export interface BuiltinDnsUpstreamsResponse extends DnsMutationSyncFields {
  ok: boolean;
  upstream: string;
  fallback_upstreams: string[];
  upstreams_source: "env" | "file";
  message?: string;
}

export interface DnsConfigResponse {
  configured: boolean;
  source: "file" | "env" | "none";
  url: string;
  username: string;
  password_set: boolean;
  timeout_seconds: number;
  dns_provider?: DnsProvider;
  effective_provider?: EffectiveDnsProvider;
  builtin_available?: boolean;
  builtin_status?: BuiltinDnsStatus | null;
  supports_protection?: boolean;
}

export interface DnsConfigSaveRequest {
  dns_provider?: DnsProvider;
  url?: string;
  username?: string;
  password?: string;
  clear_password?: boolean;
  timeout_seconds?: number;
}

export interface DnsConfigTestResponse {
  ok: boolean;
  version: string | null;
  running: boolean;
  protection_enabled: boolean;
  latency_ms: number;
  error: string | null;
}

export interface DnsConfigDeleteResponse {
  ok: boolean;
  configured: boolean;
  source: "file" | "env" | "none";
}

export interface DnsTopDomain {
  domain: string;
  count: number;
}

export interface DnsTopClient {
  client: string;
  count: number;
  device_name: string;
  device_source: string;
  device_icon_url?: string;
}

export interface DnsStatusResponse {
  configured: boolean;
  reachable: boolean;
  version: string | null;
  running: boolean;
  protection_enabled: boolean;
  filtering_enabled: boolean;
  upstream_dns: string[];
  fallback_dns: string[];
  cache_enabled: boolean;
  cache_optimistic: boolean;
  aaaa_disabled: boolean;
  num_dns_queries: number;
  num_blocked_filtering: number;
  avg_processing_time_ms: number;
  cache_hit_ratio: number | null;
  cache_hit_sample_size: number;
  cache_hit_source: string | null;
  top_queried_domains: DnsTopDomain[];
  top_clients: DnsTopClient[];
  error: string | null;
  // Builtin lightweight DNS metrics (present when effective_provider === "builtin")
  provider?: EffectiveDnsProvider;
  effective_provider?: EffectiveDnsProvider;
  supports_protection?: boolean;
  enabled?: boolean;
  listen?: string;
  upstream?: string;
  fallback_upstreams?: string[];
  primary_degraded?: boolean;
  upstreams_source?: "env" | "file";
  max_fallback_upstreams?: number;
  rewrites_count?: number;
  rewrites_sha256?: string;
  upstreams_sha256?: string;
  log_size?: number;
  log_capacity?: number;
  cache_entries?: number;
  num_rewritten?: number;
  num_errors?: number;
}

export interface AllDnsStatusResponse {
  gateways: Record<string, DnsStatusResponse>;
}

export interface DnsQuerylogItem {
  time: string;
  client: string;
  device_name: string;
  device_source: string;
  device_icon_url?: string;
  domain: string;
  query_type: string;
  answers: string[];
  elapsed_ms: number;
  upstream: string;
  cached: boolean;
  status: string;
  rcode?: string;
  reason: string;
  blocked?: boolean;
  rule: string;
  gateway_id?: string;
  gateway_name?: string;
}

export interface AllDnsQueryLogItem extends DnsQuerylogItem {
  gateway_id: string;
  gateway_name: string;
}

export type DnsQuerylogMode = "fast" | "deep";

export interface DnsQuerylogResponse {
  configured: boolean;
  mode?: DnsQuerylogMode;
  scanned_count?: number;
  total?: number;
  items: DnsQuerylogItem[];
  oldest: string;
  errors?: Record<string, { error: string }>;
}

export interface AllDnsQueryLogResponse extends DnsQuerylogResponse {
  items: AllDnsQueryLogItem[];
  errors: Record<string, { error: string }>;
}

export interface DnsRewriteItem {
  domain: string;
  answer: string;
  enabled: boolean;
}

export interface DnsRewritesResponse {
  configured: boolean;
  items: DnsRewriteItem[];
}

export interface DnsActionResponse extends DnsMutationSyncFields {
  ok: boolean;
  enabled?: boolean;
  fallback_used?: boolean;
  item?: DnsRewriteItem;
  message?: string;
}

// ---------------- Proxy Core Real-Time Logs ----------------

export type LogLevel = "debug" | "info" | "warning" | "error" | "silent";

export interface ClashLogFrame {
  type: string;
  payload: string;
}

// ---------------- One-Click Chain Diagnostics ----------------

export type DiagnosticCheckStatus = "ok" | "warn" | "error" | "skipped";

export interface DiagnosticCheckItem {
  id: string;
  title: string;
  status: DiagnosticCheckStatus;
  latency_ms: number;
  summary: string;
  details: Record<string, unknown>;
}

export interface DiagnosticsRemoteAccessCachedProbe {
  source?: string;
  endpoint_id?: string;
  ok?: boolean;
  error_code?: string;
  cert_leaf_sha256?: string | null;
  cert_status?: string | null;
  cert_days_remaining?: number | null;
  quic_supported?: boolean | null;
  conflict_count?: number;
  local_status?: string;
  dns_status?: string;
  public_status?: string;
  device_auth_status?: string;
  leaf_sha256?: string;
  matches_disk?: boolean;
  cached_at?: string;
}

export interface DiagnosticsRemoteAccessSummary {
  enabled: boolean;
  status: "ok" | "warn" | "disabled" | string;
  summary: string;
  mode: RemoteAccessMode | string;
  fqdn: string;
  active_generation: string;
  endpoint_count: number;
  active_grant_count: number;
  emergency_disabled: boolean;
  intent_status: string;
  cached_probe: DiagnosticsRemoteAccessCachedProbe | null;
  public_network_triggered: boolean;
}

export interface DiagnosticsRunResponse {
  gateway_id?: string;
  status: "ok" | "warn" | "error";
  checked_at: string;
  total_latency_ms: number;
  driver: string;
  deployment_mode?: DeploymentMode;
  checks: DiagnosticCheckItem[];
  remote_access?: DiagnosticsRemoteAccessSummary | null;
}

// ---------------- Setup Wizard & Hot-Reloadable System Settings ----------------

export type SettingSource = "panel" | "env" | "default" | "overlay";

export interface SetupStatusResponse {
  setup_completed: boolean;
  auto_detected_existing: boolean;
  needs_setup: boolean;
  deployment_mode: DeploymentMode;
  gateway_driver?: GatewayDriverKind;
  has_live_policy: boolean;
  has_nodes_or_subs: boolean;
  gateway_configured: boolean;
  agh_configured: boolean;
  ssh_configured: boolean;
}

export interface ConnAgentEntry {
  name: string;
  url: string;
}

export interface RuntimeSettingsResponse {
  setup_completed: boolean;
  deployment_mode: DeploymentMode;
  gateway_driver: GatewayDriverKind;
  gateway_driver_setting?: "" | GatewayDriverKind;
  dns_provider?: DnsProvider;
  gateway_ctl_socket: string;
  gateway_ctl_url: string;
  gateway_ctl_token_set: boolean;
  gateway_ctl_token_file_available?: boolean;
  sub_base_url: string;
  gateway_api_url: string;
  momo_api_url?: string;
  gateway_api_secret_set: boolean;
  router_ssh: string;
  gateway_reload_cmd: string;
  gateway_local_check_url: string;
  sub_fetch_proxy: string;
  conn_agents: ConnAgentEntry[];
  delay_test_url: string;
  direct_delay_test_url: string;
  diag_domestic_domain: string;
  diag_overseas_domain: string;
  diag_dns_server: string;
  diag_pbr_probe_enabled: boolean | null;
  effective_diag_pbr_probe_enabled: boolean;
  embedded_gateway?: boolean;
  target_singbox_version?: TargetSingBoxVersion;
  kernel_feature_toggles?: Record<string, boolean>;
  sources: Record<string, SettingSource>;
}

export interface NativeGatewayHealthSummary {
  ok?: boolean;
  status?: string;
  singbox?: {
    running?: boolean;
    pid?: number;
    uptime_sec?: number;
    restarts?: number;
    clash_api_ready?: boolean;
  };
  last_apply?: {
    at?: string;
    ok?: boolean;
    commit_sha?: string;
    rolled_back?: boolean;
  } | null;
  error?: string;
}

export interface GatewayTestResponse {
  ok: boolean;
  driver?: GatewayDriverKind;
  version: string | null;
  latency_ms: number;
  status_code: number | null;
  singbox_version?: string | null;
  singbox_tags?: string[];
  capabilities?: Record<string, unknown> | null;
  network_mode?: string | null;
  proxy_engine?: string | null;
  lkg_available?: boolean;
  health?: NativeGatewayHealthSummary | null;
  clash_api_ok?: boolean | null;
  error: string | null;
}

export type OverlayPreset = "native_gateway" | "openwrt_momo" | "linux_singbox" | "custom";

export interface GatewayOverlayResponse {
  exists: boolean;
  filename: string;
  preset: OverlayPreset;
  tproxy_port: number;
  dns_port: number;
  mixed_port: number;
  mixed_needs_loopback: boolean;
  clash_api_listen: string;
  clash_api_secret_set: boolean;
  cache_file_path: string;
  default_mark?: number | null;
  client_overlay_exists: boolean;
}

export interface GatewayOverlayDetectResponse {
  endpoint?: string;
  ok: boolean;
  driver?: GatewayDriverKind;
  config_path: string | null;
  preset: OverlayPreset | null;
  tproxy_port: number | null;
  dns_port: number | null;
  mixed_port: number | null;
  clash_api_listen: string | null;
  clash_api_secret_set: boolean;
  cache_file_path: string | null;
  singbox_version?: string | null;
  singbox_tags?: string[];
  capabilities?: Record<string, unknown> | null;
  network_mode?: string | null;
  proxy_engine?: string | null;
  agent_version?: string | null;
  arch?: string | null;
  lkg_available?: boolean;
  commit_sha?: string;
  health?: NativeGatewayHealthSummary | null;
  error: string | null;
}

export interface SSHSettingsResponse {
  has_managed_key: boolean;
  has_legacy_key: boolean;
  active_key_source: "managed" | "legacy" | "none";
  public_key: string;
  fingerprint: string;
  known_hosts_count: number;
  router_ssh: string;
  gateway_reload_cmd: string;
  gateway_local_check_url: string;
  install_cmd_dropbear: string;
  install_cmd_openssh: string;
}

export interface SSHTestResponse {
  ok: boolean;
  ssh_ok: boolean;
  host_key_saved: boolean;
  singbox_version: string | null;
  singbox_semver?: string | null;
  singbox_tags?: string[];
  tags_known?: boolean;
  latency_ms: number;
  active_key_source: "managed" | "legacy" | "none";
  error: string | null;
}

export interface UniFiSettingsResponse {
  configured: boolean;
  url: string;
  site: string;
  verify_ssl: boolean;
  has_api_key: boolean;
  synced_count: number;
  synced_at: string | null;
  last_error: string | null;
}

export interface UniFiTestResponse {
  ok: boolean;
  device_count: number;
  latency_ms: number;
  error: string | null;
}

export type IkuaiAuthMode = "token" | "password";

export interface IkuaiSettingsResponse {
  configured: boolean;
  auth_mode: IkuaiAuthMode;
  url: string;
  username: string;
  verify_ssl: boolean;
  has_token: boolean;
  has_password: boolean;
  synced_count: number;
  synced_at: string | null;
  last_error: string | null;
}

export interface IkuaiTestResponse {
  ok: boolean;
  auth_mode?: IkuaiAuthMode;
  device_count: number;
  latency_ms: number;
  error: string | null;
}

export type OpenWrtAuthMode = "key" | "password";
export type OpenWrtKeySource = "pasted" | "managed" | "path";

export interface OpenWrtSampleDevice {
  ip: string;
  name: string;
  mac: string;
  online: boolean;
  source: string;
}

export interface OpenWrtSettingsResponse {
  configured: boolean;
  auth_mode: OpenWrtAuthMode;
  host: string;
  port: number;
  username: string;
  key_source: OpenWrtKeySource;
  key_path: string;
  has_private_key: boolean;
  key_fingerprint: string;
  has_password: boolean;
  host_key_trusted: boolean;
  host_key_fingerprint: string;
  synced_count: number;
  synced_at: string | null;
  last_error: string | null;
}

export interface OpenWrtTestResponse {
  ok: boolean;
  auth_mode?: OpenWrtAuthMode;
  device_count: number;
  named_count: number;
  latency_ms: number;
  host_key_saved: boolean;
  host_key_mismatch: boolean;
  host_key_fingerprint: string;
  old_host_key_fingerprint?: string;
  sources_present: {
    dhcp_leases: boolean;
    arp: boolean;
    uci_dhcp: boolean;
  };
  sample_devices: OpenWrtSampleDevice[];
  error: string | null;
}

export type ASUSAuthMode = "key" | "password" | "http";
export type ASUSKeySource = "pasted" | "managed" | "path";

export interface ASUSSampleDevice {
  ip: string;
  name: string;
  mac: string;
  online: boolean;
  source: string;
  vendor?: string;
  network?: string;
}

export interface ASUSSettingsResponse {
  configured: boolean;
  auth_mode: ASUSAuthMode;
  host: string;
  port: number;
  username: string;
  key_source: ASUSKeySource;
  key_path: string;
  has_private_key: boolean;
  key_fingerprint: string;
  has_password: boolean;
  verify_ssl?: boolean;
  host_key_trusted: boolean;
  host_key_fingerprint: string;
  router_model: string;
  online_count: number;
  synced_count: number;
  synced_at: string | null;
  last_error: string | null;
}

export interface ASUSTestResponse {
  ok: boolean;
  auth_mode?: ASUSAuthMode;
  device_count: number;
  online_count: number;
  named_count: number;
  router_model: string;
  latency_ms: number;
  host_key_saved: boolean;
  host_key_mismatch: boolean;
  host_key_fingerprint: string;
  old_host_key_fingerprint?: string;
  sources_present: {
    dhcp_leases: boolean;
    arp: boolean;
    clientlist: boolean;
    wiredclientlist: boolean;
    allwclientlist: boolean;
    nmp_cl_json: boolean;
    nvram: boolean;
  };
  sample_devices: ASUSSampleDevice[];
  error: string | null;
}

// ---------------- Managed Remote Access (Phase 1A/1B + Phase 2A/2B) ----------------

export type RemoteAccessMode = "external" | "managed";
export type RemoteAccessProtocol = "trojan" | "vmess" | "hysteria2" | "anytls";
export type RemoteAccessFamily = "ipv4" | "ipv6";
export type RemoteAccessScope = "lan_only" | "lan_direct_exit";
export type RemoteAccessTarget = "clash" | "surge";
export type RemoteAccessDNSProvider = "cloudflare" | "alidns" | "tencentcloud";
export type RemoteAccessACMEEnvironment = "staging" | "production";
export type RemoteAccessDDNSIpSource = "public_probe" | "unifi_wan";
export type UniFiWanIPv4Category = "public" | "cgnat" | "private" | "reserved" | "none" | string;

export interface RemoteAccessCertSource {
  external_chain_relpath?: string;
  external_key_relpath?: string;
  provider?: "" | RemoteAccessDNSProvider;
  zone?: string;
  record_id?: string;
  account_ref?: string;
  environment?: RemoteAccessACMEEnvironment;
}

export interface RemoteAccessEndpoint {
  id: string;
  protocol: RemoteAccessProtocol;
  bind_address: string;
  listen_port: number;
  public_port: number | null;
  family: RemoteAccessFamily;
  scope: RemoteAccessScope;
  allow_domain_targets?: boolean;
  lan_cidrs: string[];
  allowed_ports: number[];
  allowed_gateway_ports?: number[];
}

export interface RemoteAccessGrantView {
  id: string;
  device_id: string;
  targets: RemoteAccessTarget[];
  endpoint_id: string;
  opaque_user_id: string;
  enabled: boolean;
  revoked: boolean;
  expires_at: string | null;
  has_credential: boolean;
  credential_fingerprint_short: string | null;
  active_token_count: number;
}

export interface RemoteAccessGrantInput {
  id: string;
  device_id: string;
  targets: RemoteAccessTarget[];
  endpoint_id: string;
  opaque_user_id: string;
  credential_ref?: string;
  enabled: boolean;
  expires_at: string | null;
}

export interface RemoteAccessLegacyTakeover {
  taken_over: boolean;
  source_tag: string;
  source_protocol?: "" | RemoteAccessProtocol;
  source_fingerprint: string;
  strategy: "" | "isomorphic_takeover" | "parallel_migration";
  taken_over_at: string | null;
  suppress_legacy_inbound: boolean;
}

export interface RemoteAccessConfigView {
  schema_version: 1;
  revision: number;
  enabled: boolean;
  mode: RemoteAccessMode;
  fqdn: string;
  families: RemoteAccessFamily[];
  ddns_enabled?: boolean;
  ddns_ttl?: number;
  ddns_ip_source?: RemoteAccessDDNSIpSource;
  ddns_unifi_wan?: string;
  cert_source: RemoteAccessCertSource;
  endpoints: RemoteAccessEndpoint[];
  grants: RemoteAccessGrantView[];
  legacy_takeover: RemoteAccessLegacyTakeover;
  needs_cert_source: boolean;
}

export interface RemoteAccessBlockingReason {
  code: string;
  message: string;
}

export interface RemoteAccessCertStatusSummary {
  configured: boolean;
  mode?: RemoteAccessMode | string;
  generation?: string;
  source_generation?: string;
  fqdn?: string;
  leaf_sha256?: string;
  disk_leaf_sha256?: string;
  presented_leaf_sha256?: string;
  not_before?: string;
  not_after?: string;
  days_remaining: number;
  status: string;
  installed_chain_path?: string;
  installed_key_path?: string;
  last_reload_mode?: string;
  last_reload_at?: string;
  verification_status?: string;
  last_error_code?: string;
  consecutive_failures?: number;
  backoff_until?: string;
}

export interface RemoteAccessManagedInboundSummary {
  tag: string;
  type: string;
  listen: string;
  listen_port: number;
  user_count: number;
}

export interface RemoteAccessGatewayStatus {
  ok: boolean;
  contract_version?: string;
  managed_remote_access_supported?: boolean;
  ready?: boolean;
  apply_in_progress?: boolean;
  generation?: string;
  active_sha256?: string;
  commit_sha?: string;
  applied_at?: string;
  managed_enabled?: boolean;
  listeners?: RemoteAccessManagedInboundSummary[];
  revoked_user_count?: number;
  error_code?: string;
  singbox_running?: boolean;
  singbox_tags?: string[];
  installed_chain_path?: string;
  installed_key_path?: string;
  cert_status?: RemoteAccessCertStatusSummary | null;
  os?: string;
}

export interface RemoteAccessCapabilities {
  ready_to_enable: boolean;
  admin_auth_configured: boolean;
  driver_is_native_agent: boolean;
  gateway_driver: string;
  deployment_mode: DeploymentMode | string;
  deployment_mode_supported: boolean;
  transport_is_uds: boolean;
  unifi_configured?: boolean;
  panel_platform: string;
  is_linux: boolean;
  blocking_reasons: RemoteAccessBlockingReason[];
  gateway_status: RemoteAccessGatewayStatus | null;
}

export interface RemoteAccessTokenRecord {
  token_id: string;
  grant_id: string;
  device_id: string;
  target: RemoteAccessTarget;
  generation_policy: string;
  created_at: string | null;
  expires_at: string | null;
  revoked: boolean;
  revoked_at: string | null;
}

export interface RemoteAccessRevocationsSummary {
  opaque_user_ids: number;
  credential_refs: number;
  token_ids: number;
  grant_ids: number;
}

export interface RemoteAccessIntentSummary {
  status: string;
  generation: string;
  updated_at: string | null;
}

export interface RemoteAccessDNSCredentialsSummary {
  configured: boolean;
  provider: "" | RemoteAccessDNSProvider;
  fields_present: string[];
  fingerprint_short: string | null;
  updated_at: string | null;
}

export interface RemoteAccessDNSZoneSummary {
  provider: string;
  zone_id: string;
  zone_name: string;
  rr_name: string;
  fqdn: string;
}

export interface RemoteAccessDNSRecordSummary {
  record_id: string;
  name: string;
  rr_name: string;
  type: string;
  value: string;
  ttl: number;
  proxied: boolean;
  line: string;
}

export type RemoteAccessDDNSFamilyStatus =
  | "disabled"
  | "idle"
  | "synced"
  | "paused_unverified_wan"
  | "paused_conflict"
  | "backoff"
  | "error"
  | string;

export interface RemoteAccessDDNSFamilyState {
  family: RemoteAccessFamily;
  status: RemoteAccessDDNSFamilyStatus;
  current_ip: string;
  pending_candidate_ip: string;
  consecutive_hits: number;
  first_seen_at: string | null;
  last_seen_at: string | null;
  last_updated_at: string | null;
  last_remote_verified_at: string | null;
  next_retry_at: string | null;
  consecutive_errors: number;
  owned_record_id: string;
  owned_provider: string;
  owned_fqdn: string;
  zone_id: string;
  zone_name: string;
  last_error_code: string;
  last_error_message: string;
  evidence_level:
    | "verified_direct"
    | "consensus_public"
    | "unifi_gateway_api"
    | "unverified_upstream"
    | "cgnat_or_private"
    | "inconsistent"
    | "unavailable"
    | string;
  sources_succeeded: number;
  sources_agreed: number;
  sources_total: number;
  direct_interface_match: boolean;
  matched_interface: string;
  source_reverify_required?: boolean;
  conflicts: RemoteAccessDNSRecordSummary[];
}

export interface RemoteAccessDDNSStatus {
  schema_version: 1;
  updated_at: string | null;
  last_sync_at: string | null;
  fqdn: string;
  provider: string;
  ip_source?: RemoteAccessDDNSIpSource | string;
  unifi_wan?: string;
  provider_next_retry_at: string | null;
  provider_consecutive_rate_limits: number;
  provider_last_rate_limit_code: string;
  families: {
    ipv4: RemoteAccessDDNSFamilyState;
    ipv6: RemoteAccessDDNSFamilyState;
  };
}

export interface RemoteAccessACMEEnvSummary {
  environment: RemoteAccessACMEEnvironment;
  status:
    | "unconfigured"
    | "idle"
    | "valid"
    | "expired"
    | "delivery_pending"
    | "backoff"
    | "circuit_open"
    | string;
  fqdn: string;
  has_account: boolean;
  account_registered_at: string | null;
  active_generation: string;
  by_fqdn_count: number;
  leaf_sha256: string;
  not_before: string | null;
  not_after: string | null;
  total_lifetime_days: number | null;
  days_remaining: number | null;
  cert_valid: boolean;
  gateway_installed_sha256: string;
  gateway_installed_generation: string;
  pending_delivery_generation: string;
  delivery_next_retry_at: string | null;
  next_allowed_at: string | null;
  consecutive_failures: number;
  circuit_open: boolean;
  circuit_reason: string;
  last_error_code: string;
  last_error_message: string;
  last_attempt_at: string | null;
  last_success_at: string | null;
}

export interface RemoteAccessACMEPendingTxtEntry {
  id: string;
  provider: string;
  zone_name: string;
  challenge_fqdn: string;
  environment: string;
  created_at: string | null;
}

export interface RemoteAccessACMEStatus {
  staging: RemoteAccessACMEEnvSummary;
  production: RemoteAccessACMEEnvSummary;
  pending_txt_cleanup_count: number;
  pending_txt_cleanups: RemoteAccessACMEPendingTxtEntry[];
  production_ready_for_fqdn: boolean;
}

export interface RemoteAccessStateResponse {
  draft: RemoteAccessConfigView;
  active: RemoteAccessConfigView;
  needs_cert_source: boolean;
  warnings: RemoteAccessBlockingReason[];
  active_generation: string;
  activated_at: string | null;
  migrated: boolean;
  emergency_disabled: boolean;
  capabilities: RemoteAccessCapabilities;
  tokens: RemoteAccessTokenRecord[];
  revocations_summary: RemoteAccessRevocationsSummary;
  intent: RemoteAccessIntentSummary;
  dns_credentials_summary?: RemoteAccessDNSCredentialsSummary;
  ddns_status?: RemoteAccessDDNSStatus;
  acme_status?: RemoteAccessACMEStatus;
  locked: boolean;
  lock_code: string | null;
  etag?: string;
}

export interface RemoteAccessDraftUpdateRequest {
  schema_version: 1;
  expected_revision?: number;
  enabled: boolean;
  mode: RemoteAccessMode;
  fqdn: string;
  families: RemoteAccessFamily[];
  ddns_enabled?: boolean;
  ddns_ttl?: number;
  ddns_ip_source?: RemoteAccessDDNSIpSource;
  ddns_unifi_wan?: string;
  cert_source: RemoteAccessCertSource;
  endpoints: RemoteAccessEndpoint[];
  grants: RemoteAccessGrantInput[];
  legacy_takeover?: RemoteAccessLegacyTakeover | null;
}

export interface RemoteAccessCertValidationResult {
  valid: boolean;
  error_code?: string;
  error?: string;
  leaf_sha256?: string;
  bundle_sha256?: string;
  subject_cn?: string;
  san_dns?: string[];
  chain_length?: number;
  not_before?: string;
  not_after?: string;
  days_remaining: number;
  status: "ok" | "renew_soon" | "expiring" | "expired" | "invalid" | string;
}

export interface RemoteAccessPreflightPortResult {
  endpoint_id: string;
  tag: string;
  protocol: RemoteAccessProtocol | string;
  transport: string;
  bind_address: string;
  listen_port: number;
  available: boolean;
  owned_by_ra: boolean;
  owned_by_legacy_takeover?: boolean;
  error_code?: string;
  detail?: string;
}

export interface RemoteAccessGatewayPreflight {
  ok: boolean;
  error_code?: string;
  error?: string;
  singbox_version?: string;
  singbox_tags?: string[];
  quic_supported?: boolean;
  quic_required?: boolean;
  cert_source_dir?: string;
  cert?: RemoteAccessCertValidationResult | null;
  staged?: boolean;
  staged_chain_path?: string;
  staged_key_path?: string;
  installed_chain_path?: string;
  installed_key_path?: string;
  cert_generation?: string;
  candidate_generation?: string;
  source_generation?: string;
  leaf_sha256?: string;
  bundle_sha256?: string;
  not_before?: string;
  not_after?: string;
  days_remaining?: number;
  status?: string;
  ports?: RemoteAccessPreflightPortResult[];
}

export interface RemoteAccessClientOverlayConflict {
  code: string;
  severity: "warning" | "info" | "error" | string;
  message: string;
  recommendation?: string;
  group?: string;
  existing_type?: string;
  has_direct?: boolean;
  managed_group?: string;
  proxy_name?: string;
  endpoint_id?: string;
  overlapping_cidrs?: string[];
}

export interface RemoteAccessPortForwardingRule {
  endpoint_id: string;
  protocol: RemoteAccessProtocol | string;
  transport: "TCP" | "UDP" | string;
  family: RemoteAccessFamily | string;
  public_port: number;
  bind_address: string;
  listen_port: number;
  scope: RemoteAccessScope | string;
  rule_text: string;
  note: string;
}

export interface RemoteAccessPortForwardingGuide {
  fqdn: string;
  rules: RemoteAccessPortForwardingRule[];
  copyable_text: string;
  ipv6_guidance: string;
  forbidden_management_ports: number[];
  security_warnings: string[];
}

export interface RemoteAccessLegacyInboundSummary {
  tag: string;
  type: string;
  listen: string;
  listen_port: number | null;
  user_count: number;
  tls_enabled: boolean;
  tls_cert_path_set: boolean;
  tls_key_path_set: boolean;
  has_transport: boolean;
  transport_type: string | null;
  has_legacy_sniff: boolean;
  has_nonzero_alter_id: boolean;
  source_fingerprint: string;
  strategy: "isomorphic_takeover" | "parallel_migration";
  strategy_reasons: string[];
}

export interface RemoteAccessLegacyImportResponse {
  found: boolean;
  overlay_file: string;
  inbounds: RemoteAccessLegacyInboundSummary[];
  takeover_state: RemoteAccessLegacyTakeover;
}

export interface RemoteAccessCheckRequest {
  use_active?: boolean;
  install_cert?: boolean;
}

export interface RemoteAccessCertBinding {
  mode: RemoteAccessMode | string;
  generation: string;
  fqdn: string;
  source_generation?: string;
  external_chain_relpath?: string;
  external_key_relpath?: string;
}

export interface RemoteAccessUnifiWanItem {
  wan_key: string;
  ifname: string;
  port_idx: number | null;
  up: boolean;
  enable: boolean;
  ipv4: string;
  ipv4_category: UniFiWanIPv4Category;
  is_public_ipv4: boolean;
  ipv6: string[];
  is_public_ipv6: boolean;
  device_name: string;
  isp_name?: string;
}

export interface ManagedUnifiWansResponse {
  ok: boolean;
  configured: boolean;
  device_name: string;
  wans: RemoteAccessUnifiWanItem[];
  fetched_at: string | null;
  error_code?: string;
  error: string | null;
}

export interface RemoteAccessUnifiWanCheckSummary {
  ok: boolean;
  configured: boolean;
  wan_key: string;
  error_code?: string;
  message?: string;
  warnings?: string[];
  wan?: RemoteAccessUnifiWanItem | null;
}

export interface RemoteAccessCheckResponse {
  ok: boolean;
  error_code: string;
  checked_at: string;
  capabilities: RemoteAccessCapabilities;
  config_errors: RemoteAccessBlockingReason[];
  dns_zone?: RemoteAccessDNSZoneSummary | null;
  unifi_wan_check?: RemoteAccessUnifiWanCheckSummary | null;
  cert_binding?: RemoteAccessCertBinding | null;
  acme_status?: RemoteAccessACMEStatus | null;
  gateway_preflight: RemoteAccessGatewayPreflight | null;
  client_overlay_conflicts: RemoteAccessClientOverlayConflict[];
  legacy_inventory: RemoteAccessLegacyImportResponse;
  port_forwarding_guide: RemoteAccessPortForwardingGuide;
}

export interface RemoteAccessProbeLocalTier {
  tier: "local_config" | string;
  status: "ok" | "warn" | "error";
  handshake_ok: boolean;
  leaf_sha256: string;
  disk_leaf_sha256: string;
  matches_disk: boolean;
  tls_version: string;
  latency_ms: number;
  error_code: string;
  summary: string;
}

export interface RemoteAccessProbeDnsTier {
  tier: "dns_and_wan" | string;
  fqdn: string;
  status: "ok" | "warn" | "error";
  summary: string;
  resolved_ipv4: string[];
  resolved_ipv6: string[];
  non_public_ipv4: string[];
  non_public_ipv6: string[];
  has_private_or_special: boolean;
  mixed_public_private: boolean;
  family_consistent: boolean;
  dns_error?: string;
}

export interface RemoteAccessProbePublicTier {
  tier: "public_transport" | string;
  status: "unverified_externally" | string;
  verified_externally: false;
  loopback_spoofing_forbidden: true;
  reason: string;
  summary: string;
}

export interface RemoteAccessProbeDeviceAuthTier {
  tier: "device_auth" | string;
  status: "ok" | "warn";
  active_generation: string;
  active_grant_count: number;
  active_token_count: number;
  authorized_devices: string[];
  summary: string;
}

export interface RemoteAccessProbeResponse {
  ok: boolean;
  endpoint_id: string;
  tag: string;
  protocol: RemoteAccessProtocol | string;
  fqdn: string;
  probed_at: string;
  tiers: {
    local_config: RemoteAccessProbeLocalTier;
    dns_and_wan: RemoteAccessProbeDnsTier;
    public_transport: RemoteAccessProbePublicTier;
    device_auth: RemoteAccessProbeDeviceAuthTier;
  };
}

export interface IssueRemoteAccessTokenRequest {
  target: RemoteAccessTarget;
  expires_in_days?: number;
  generation_policy?: string;
}

export interface RemoteAccessIssuedTokenResponse {
  token_id: string;
  token: string;
  grant_id: string;
  device_id: string;
  target: RemoteAccessTarget;
  generation_policy: string;
  created_at: string;
  expires_at: string;
}

export interface RemoteAccessRevokeGrantResponse {
  ok: boolean;
  grant_id: string;
  opaque_user_id: string;
  revoked_token_count: number;
  revoked_at: string;
}

export interface RemoteAccessRevokeTokenResponse {
  ok: boolean;
  token_id: string;
  grant_id: string;
  device_id: string;
  target: RemoteAccessTarget;
  revoked: boolean;
  revoked_at: string;
}

// ---------------- Managed Remote Access Mode B (Phase 2A/2B API Contracts) ----------------

export type ManagedDNSCredentialsUpdateRequest =
  | { provider: "cloudflare"; api_token: string }
  | { provider: "alidns"; access_key_id: string; access_key_secret: string }
  | { provider: "tencentcloud"; secret_id: string; secret_key: string };

export interface ManagedDNSCredentialsUpdateResponse {
  ok: boolean;
  dns_credentials_summary: RemoteAccessDNSCredentialsSummary;
}

export interface ManagedDNSCredentialsDeleteResponse {
  ok: boolean;
  cleared: boolean;
  dns_credentials_summary: RemoteAccessDNSCredentialsSummary;
}

export interface ManagedVerifyProviderRequest {
  fqdn?: string | null;
}

export interface ManagedVerifyProviderFamilyPreview {
  record_type: "A" | "AAAA" | string;
  existing_count: number;
  existing_records: RemoteAccessDNSRecordSummary[];
  owned: boolean;
  takeover_required: boolean;
  conflict_code: string;
  conflicts: RemoteAccessDNSRecordSummary[];
}

export interface ManagedVerifyProviderResponse {
  ok: boolean;
  read_only: boolean;
  provider: string;
  fqdn: string;
  zone?: RemoteAccessDNSZoneSummary;
  records?: RemoteAccessDNSRecordSummary[];
  has_cname_conflict?: boolean;
  has_proxied_conflict?: boolean;
  families_preview?: Partial<Record<RemoteAccessFamily, ManagedVerifyProviderFamilyPreview>>;
  error_code?: string;
  error?: string;
  retry_after?: number;
  conflicts?: RemoteAccessDNSRecordSummary[];
}

export interface ManagedDDNSSyncRequest {
  allow_takeover?: boolean;
  families?: RemoteAccessFamily[] | null;
}

export interface RemoteAccessWanFamilyProbeSummary {
  candidate_ip: string;
  sources_succeeded: number;
  sources_agreed: number;
  sources_total: number;
  direct_interface_match: boolean;
  matched_interface: string;
  temporary_or_deprecated_only: boolean;
  explicit_direct_route_verified: boolean;
  evidence_level: string;
  reason: string;
}

export interface RemoteAccessWanProbeSummary {
  ok: boolean;
  probed_at?: string | null;
  error_code?: string;
  ipv4?: RemoteAccessWanFamilyProbeSummary;
  ipv6?: RemoteAccessWanFamilyProbeSummary;
}

export interface ManagedDDNSSyncResponse {
  ok: boolean;
  synced_any: boolean;
  wrote_any: boolean;
  error_code?: string;
  ddns_status: RemoteAccessDDNSStatus;
  wan_probe: RemoteAccessWanProbeSummary | null;
}

export interface ManagedACMEIssueRequest {
  environment: RemoteAccessACMEEnvironment;
  tos_accepted: boolean;
  contact_email?: string | null;
  force_renew?: boolean;
  reset_circuit?: boolean;
  fqdn?: string | null;
}

export interface ManagedACMEGatewayDelivery {
  ok: boolean;
  delivered: boolean;
  skipped?: boolean;
  mode?: string;
  changed?: boolean;
  restarted?: boolean;
  generation?: string;
  leaf_sha256?: string;
  verification_status?: string;
  error_code?: string;
  gateway_error_code?: string;
  delivery_next_retry_at?: string;
}

export interface ManagedACMEIssueResponse {
  ok: boolean;
  action: "issued" | "skipped_not_due" | "delivery_retried" | "delivery_backoff_active" | string;
  environment: RemoteAccessACMEEnvironment;
  fqdn: string;
  generation: string;
  leaf_sha256: string;
  not_before?: string | null;
  not_after?: string | null;
  total_lifetime_days?: number | null;
  days_remaining?: number | null;
  recovered_order?: boolean;
  delivery_next_retry_at?: string | null;
  gateway_delivery?: ManagedACMEGatewayDelivery | null;
  acme_status?: RemoteAccessACMEStatus;
}

export interface ManagedACMERenewNowRequest {
  force_renew?: boolean;
  reset_circuit?: boolean;
}

export interface ManagedACMECleanupTxtResponse {
  ok: boolean;
  cleaned: number;
  already_absent: number;
  skipped_mismatch: number;
  skipped_active: number;
  failed: number;
  remaining: number;
  acme_status: RemoteAccessACMEStatus;
}

export interface DashboardOrigin {
  country_code: string;
  country: string;
  city: string;
  lat: number;
  lng: number;
}

export interface DashboardGeoEntry {
  country_code: string;
  country: string;
  province: string;
  city: string;
  lat: number | null;
  lng: number | null;
  asn: string;
  isp: string;
  backbone_tags: string[] | null;
  source: "route_trace" | "exit_probe" | "manual";
  updated_at: number;
}

export interface DashboardSummaryResponse {
  generated_at: string;
  gateway: {
    online: boolean;
    nexttrace_available: boolean;
    driver: string;
    deployment_mode: DeploymentMode;
    embedded_gateway: boolean;
    gateway_configured: boolean;
    core_name: string | null;
    version: string | null;
    network_mode: string | null;
    proxy_engine: string | null;
    dataplane_ready: boolean | null;
    memory_bytes: number | null;
    uptime_sec: number | null;
    restarts: number | null;
    clash_mode: ClashMode | "";
    delay_test_url: string;
    has_live: boolean;
    dirty: boolean;
    live_short_sha: string | null;
    error: string | null;
  };
  throughput: {
    today_bytes: number | null;
    today_upload_bytes: number | null;
    today_download_bytes: number | null;
    today_source: "collector_today" | "runtime_total" | null;
    active_connections: number | null;
    active_devices: number | null;
  };
  primary_exit: {
    group: string;
    via: string;
    node: string;
    delay_ms: number | null;
    alive: boolean;
    test_url: string;
  } | null;
  nodes: Pick<RuntimeOverview, "groups" | "proxies"> & {
    total_count: number;
    online_count: number;
    geo_cache: Record<string, DashboardGeoEntry>;
  };
  dns: Partial<DnsStatusResponse> & { effective_provider: EffectiveDnsProvider };
  vps: VPSMonitorsResponse;
  diagnostics: DiagnosticsRunResponse | null;
  gateway_pool?: GatewayPoolResponse;
}

export interface DashboardLatencyHistoryResponse {
  hours: 12 | 24;
  interval_minutes: number;
  series: {
    node_name: string;
    points: { ts: number; delay_ms: number | null; ok: boolean }[];
  }[];
}

// ---------------- System Online Update & Rollback ----------------

export interface SystemUpdateReleaseNotes {
  tag: string;
  version: string;
  published_at: string;
  body: string;
}

export type KernelUpdateSpan = "patch" | "minor" | "major" | "";

export interface KernelSlotInfo {
  version: string;
  active: boolean;
  installed_at: string;
  last_used_at: string;
  sha256_prefix?: string;
  tags?: string[];
}

export interface KernelUpdateInfo {
  current_version: string;
  latest_version: string;
  latest_tag: string;
  has_update: boolean;
  update_span: KernelUpdateSpan;
  asset_ready: boolean;
  can_update: boolean;
  readonly_reason?: string;
  upgrade_cmd?: string;
  asset_digests?: Record<string, string>;
  mode: "native_systemd" | "docker" | "remote_gateway" | "disabled" | "unsupported";
  runtime_topology?: "stack" | "aio" | "docker_stack" | "docker_aio" | "remote_gateway" | "disabled" | "unsupported" | string;
  restarts_panel?: boolean;
  enabled: boolean;
  checked_at: string;
  check_error?: string;
  release_notes: SystemUpdateReleaseNotes | null;
  max_slots: number;
  slots: KernelSlotInfo[];
}

export interface SystemUpdateTask {
  id: string;
  action: "upgrade" | "rollback" | "kernel_upgrade" | "kernel_rollback" | "";
  state: "idle" | "running" | "succeeded" | "failed";
  target: string;
  progress: number;
  message: string;
  source?: "manual" | "auto" | "";
  rolled_back?: boolean;
  error?: string;
  updated_at?: string;
}

export interface SystemUpdateBackupSlot {
  id: string;
  version: string;
  created_at: string;
}

export interface SystemUpdateStatusResponse {
  current_version: string;
  arch: string;
  deployment_kind: "systemd" | "docker";
  can_self_update: boolean;
  self_update_reason?: string;
  docker_upgrade_cmd?: string;
  latest_version: string;
  latest_tag: string;
  has_update: boolean;
  checked_at: string;
  check_error?: string;
  release_notes: SystemUpdateReleaseNotes | null;
  auto_update: boolean;
  auto_update_hour: number;
  skipped_version?: string;
  task: SystemUpdateTask;
  previous_backup: SystemUpdateBackupSlot | null;
  kernel?: KernelUpdateInfo;
}
