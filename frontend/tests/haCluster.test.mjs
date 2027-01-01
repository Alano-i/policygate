import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { api, ApiError } from "../src/api/client.ts";
import { notificationPayload } from "../src/utils/automation.ts";
import { HA_FLOATING_VIP_GUIDE } from "../src/utils/networkingGuideData.ts";
import {
  buildInitialHaDraft,
  canRenderHaCluster,
  canSwitchbackToPrimary,
  extractHaPreflightFromError,
  formatDashboardHaTag,
  formatHaCheckRemediation,
  formatHaClusterBadge,
  formatHaStateLabel,
  formatTopbarHaIndicator,
  getConfirmedActiveHaNode,
  getLanVipAddress,
  getStandbySelectionIssue,
  getVisibleNotificationEvents,
  hasConfirmedLanVip,
  isDeactivationConfirmed,
  isGatewayLockedByHa,
  isHaEnabled,
  isHaPairActive,
  isHaStandbyHolding,
  needsActivationCleanup,
  shouldRenderHaClusterPanel,
  shouldShowHaNotificationEvents,
  validateHaDraft,
} from "../src/utils/haCluster.ts";
import { PRIMARY_GATEWAY_ID } from "../src/utils/gatewayPool.ts";

function makePoolEntry(overrides = {}) {
  return {
    id: PRIMARY_GATEWAY_ID,
    name: "主网关",
    driver: "native_agent",
    role: "primary",
    enabled: true,
    maintenance: false,
    transport: "uds",
    ctl_socket: "",
    ctl_url: "",
    ctl_token_set: true,
    api_url: "http://127.0.0.1:9095",
    api_secret_set: false,
    created_at: "",
    ha_priority: 120,
    ...overrides,
    status: {
      reachable: true,
      singbox_running: true,
      singbox_version: "1.14.9",
      config_sha256: "sha-sync-1",
      dns_enabled: true,
      dns_rewrites_sha256: "rw-1",
      dns_upstreams_sha256: "up-1",
      clash_reachable: true,
      last_checked_at: "2027-01-02T00:00:00Z",
      last_error: "",
      sync_state: "synced",
      ...(overrides.status || {}),
    },
  };
}

function makePool(gateways) {
  return {
    gateways,
    pool_revision: gateways.length > 1 ? 2 : 0,
    active_gateway_id: PRIMARY_GATEWAY_ID,
    max_gateways: 4,
  };
}

function makeNode(overrides = {}) {
  return {
    gateway_id: PRIMARY_GATEWAY_ID,
    online: true,
    state: "active",
    node_id: PRIMARY_GATEWAY_ID,
    mode: "active_standby",
    vip_bindings: [
      { iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: true },
    ],
    peer_seen_at: "2027-01-02T00:00:00Z",
    peer_state: "standby",
    witness_ok: true,
    local_healthy: true,
    reload_hold: false,
    flap_damped: false,
    last_transition_at: "2027-01-02T00:00:00Z",
    last_error: "",
    warning: "",
    config_gen: 3,
    ...overrides,
  };
}

function makeHaStatus(overrides = {}) {
  const baseConfig = {
    schema_version: 1,
    cluster_id: "cluster-1",
    enabled: false,
    standby_gateway_id: "gw-standby-1",
    vip_bindings: [
      { iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan" },
      { iface: "eth0.90", vip_cidr: "10.0.0.250/24", role: "transit" },
    ],
    witness_ips: ["192.168.1.1"],
    heartbeat_port: 5394,
    advertise_interval_ms: 1000,
    dead_interval_ms: 3000,
    reload_hold_sec: 10,
    preempt: false,
    preempt_delay_sec: 300,
    revision: 0,
  };
  return {
    config: { ...baseConfig, ...(overrides.config || {}) },
    active_gateway_id: "",
    gateways: [],
    degraded: false,
    degraded_reason: "",
    flap_damped: false,
    last_transition_at: null,
    ...overrides,
    ...(overrides.config ? { config: { ...baseConfig, ...overrides.config } } : {}),
  };
}

test("HA visibility gate requires >= 2 native gateways and admin auth, except stranded active/cleanup recovery", () => {
  const primary = makePoolEntry();
  const standby = makePoolEntry({
    id: "gw-standby-1",
    name: "备用网关 B",
    role: "standby",
    transport: "http",
    ctl_url: "http://192.168.1.3:9096",
    api_url: "http://192.168.1.3:9095",
  });
  const legacy = makePoolEntry({ id: "gw-ssh", role: "standby", driver: "legacy_ssh" });

  assert.equal(canRenderHaCluster(null, true), false);
  assert.equal(canRenderHaCluster(makePool([primary]), true), false);
  assert.equal(canRenderHaCluster(makePool([primary, legacy]), true), false);
  assert.equal(canRenderHaCluster(makePool([primary, standby]), false), false);
  assert.equal(canRenderHaCluster(makePool([primary, standby]), true), true);

  // Single-gateway disabled HA renders nothing, while stranded enabled/uncertain HA stays recoverable for admin.
  const singlePool = makePool([primary]);
  const disabledStatus = makeHaStatus({ config: { enabled: false, revision: 0, vip_bindings: [] } });
  const strandedEnabled = makeHaStatus({ config: { enabled: true, revision: 2 } });
  const uncertainCleanup = makeHaStatus({ config: { enabled: false, revision: 2 } });

  assert.equal(shouldRenderHaClusterPanel(singlePool, true, disabledStatus, false), false);
  assert.equal(shouldRenderHaClusterPanel(singlePool, true, strandedEnabled, false), true);
  assert.equal(shouldRenderHaClusterPanel(singlePool, true, uncertainCleanup, true), true);
  assert.equal(shouldRenderHaClusterPanel(singlePool, false, strandedEnabled, false), false);
});

test("active-HA pool guards lock primary and configured standby while enabled, activating, or pending cleanup", () => {
  const disabled = makeHaStatus({ config: { enabled: false, revision: 1, standby_gateway_id: "gw-s1" } });
  const active = makeHaStatus({ config: { enabled: true, revision: 2, standby_gateway_id: "gw-s1" } });
  const lingering = makeHaStatus({
    config: { enabled: false, revision: 2, standby_gateway_id: "gw-s1" },
    gateways: [makeNode({ gateway_id: PRIMARY_GATEWAY_ID, state: "active" })],
  });

  // Disabled & idle -> unlocked
  assert.equal(isGatewayLockedByHa(PRIMARY_GATEWAY_ID, disabled, false), false);
  assert.equal(isGatewayLockedByHa("gw-s1", disabled, false), false);
  assert.equal(isGatewayLockedByHa("gw-s2", disabled, false), false);

  // Activating -> locks primary and target standby, leaves unrelated standby unlocked
  assert.equal(isGatewayLockedByHa(PRIMARY_GATEWAY_ID, disabled, true, "gw-s1"), true);
  assert.equal(isGatewayLockedByHa("gw-s1", disabled, true, "gw-s1"), true);
  assert.equal(isGatewayLockedByHa("gw-s2", disabled, true, "gw-s1"), false);

  // Enabled -> locks primary and configured standby only
  assert.equal(isGatewayLockedByHa(PRIMARY_GATEWAY_ID, active, false), true);
  assert.equal(isGatewayLockedByHa("gw-s1", active, false), true);
  assert.equal(isGatewayLockedByHa("gw-s2", active, false), false);

  // Lingering VIP after failed activation -> stays locked until deactivated
  assert.equal(isGatewayLockedByHa("gw-s1", lingering, false), true);
});

test("failed activation cleanup detection and deactivation confirmation helpers work accurately", () => {
  const shadowReleased = makeHaStatus({
    config: { enabled: false, revision: 2 },
    gateways: [
      makeNode({
        gateway_id: PRIMARY_GATEWAY_ID,
        state: "shadow_standby",
        vip_bindings: [{ iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: false }],
      }),
      makeNode({
        gateway_id: "gw-standby-1",
        node_id: "gw-standby-1",
        state: "shadow_standby",
        vip_bindings: [{ iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: false }],
      }),
    ],
  });
  assert.equal(needsActivationCleanup(shadowReleased, false), false);
  assert.equal(needsActivationCleanup(shadowReleased, true), true);
  assert.equal(isDeactivationConfirmed(shadowReleased), true);

  const lingeringBoundVip = makeHaStatus({
    config: { enabled: false, revision: 2 },
    gateways: [
      makeNode({
        gateway_id: PRIMARY_GATEWAY_ID,
        state: "active",
        vip_bindings: [{ iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: true }],
      }),
      makeNode({
        gateway_id: "gw-standby-1",
        node_id: "gw-standby-1",
        state: "shadow_standby",
        vip_bindings: [{ iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: false }],
      }),
    ],
  });
  assert.equal(needsActivationCleanup(lingeringBoundVip, false), true);
  assert.equal(isDeactivationConfirmed(lingeringBoundVip), false);
  assert.equal(formatHaClusterBadge(lingeringBoundVip).label, "待确认释放");

  const offlineNode = makeHaStatus({
    config: { enabled: false, revision: 2 },
    gateways: [
      makeNode({
        gateway_id: PRIMARY_GATEWAY_ID,
        state: "shadow_standby",
        vip_bindings: [{ iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: false }],
      }),
      makeNode({
        gateway_id: "gw-standby-1",
        node_id: "gw-standby-1",
        online: false,
        state: "",
        vip_bindings: [],
      }),
    ],
  });
  assert.equal(isDeactivationConfirmed(offlineNode), false);
});

test("HA badge and ownership helpers never claim unconfirmed primary or LAN VIP ownership", () => {
  const pool = makePool([
    makePoolEntry(),
    makePoolEntry({ id: "gw-standby-1", name: "备用网关 B", role: "standby" }),
  ]);

  const disabled = makeHaStatus({ config: { enabled: false, revision: 0, vip_bindings: [] } });
  assert.equal(isHaEnabled(disabled), false);
  assert.equal(getLanVipAddress(disabled, pool), "");
  assert.equal(formatHaClusterBadge(disabled, pool).label, "未启用");
  assert.equal(formatTopbarHaIndicator(disabled, pool), null);

  const shadow = makeHaStatus({ config: { enabled: false, revision: 2 } });
  assert.equal(isHaEnabled(shadow), false);
  assert.equal(formatHaClusterBadge(shadow, pool).label, "影子热备");
  assert.equal(formatTopbarHaIndicator(shadow, pool), null);

  // Startup before first live sample: enabled === true but gateways is empty -> NEVER green primary!
  const startupPending = makeHaStatus({
    config: { enabled: true, revision: 3 },
    active_gateway_id: "",
    gateways: [],
  });
  assert.equal(getConfirmedActiveHaNode(startupPending), null);
  assert.equal(formatHaClusterBadge(startupPending, pool).label, "主备状态确认中");
  assert.equal(formatHaClusterBadge(startupPending, pool).tone, "warning");
  assert.equal(hasConfirmedLanVip(startupPending, pool), false);
  assert.equal(getLanVipAddress(startupPending, pool), "");
  assert.deepEqual(formatDashboardHaTag(startupPending, pool), {
    label: "HA 双机 · 待确认",
    warn: true,
  });

  // Active state reported but LAN VIP bound === false -> still unconfirmed!
  const unboundVip = makeHaStatus({
    config: { enabled: true, revision: 3 },
    active_gateway_id: PRIMARY_GATEWAY_ID,
    gateways: [
      makeNode({
        vip_bindings: [{ iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: false }],
      }),
      makeNode({
        gateway_id: "gw-standby-1",
        node_id: "gw-standby-1",
        state: "standby",
        vip_bindings: [{ iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: false }],
      }),
    ],
  });
  assert.equal(getConfirmedActiveHaNode(unboundVip), null);
  assert.equal(hasConfirmedLanVip(unboundVip, pool), false);
  assert.equal(getLanVipAddress(unboundVip, pool), "");

  // Drain returned immediately before standby has promoted -> no confirmed owner yet!
  const pendingDrain = makeHaStatus({
    config: { enabled: true, revision: 3 },
    active_gateway_id: "",
    degraded: false,
    gateways: [
      makeNode({
        state: "maintenance_drain",
        vip_bindings: [{ iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: false }],
      }),
      makeNode({
        gateway_id: "gw-standby-1",
        node_id: "gw-standby-1",
        state: "pre_active",
        vip_bindings: [{ iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: false }],
      }),
    ],
  });
  assert.equal(getConfirmedActiveHaNode(pendingDrain), null);
  assert.equal(isHaStandbyHolding(pendingDrain), false);

  // Confirmed primary online + active + bound LAN VIP
  const activePrimary = makeHaStatus({
    config: { enabled: true, revision: 3 },
    active_gateway_id: PRIMARY_GATEWAY_ID,
    gateways: [
      makeNode(),
      makeNode({
        gateway_id: "gw-standby-1",
        node_id: "gw-standby-1",
        state: "standby",
        vip_bindings: [{ iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: false }],
      }),
    ],
  });
  assert.equal(isHaEnabled(activePrimary), true);
  assert.equal(isHaStandbyHolding(activePrimary), false);
  assert.equal(hasConfirmedLanVip(activePrimary, pool), true);
  assert.equal(getLanVipAddress(activePrimary, pool), "192.168.1.250");
  assert.equal(formatHaClusterBadge(activePrimary, pool).label, "双机热备 · 主节点承载 VIP");
  assert.equal(formatTopbarHaIndicator(activePrimary, pool), null);
  assert.deepEqual(formatDashboardHaTag(activePrimary, pool), {
    label: "HA 双机 · 主",
    warn: false,
  });

  // Confirmed standby holding VIP
  const standbyHolding = makeHaStatus({
    config: { enabled: true, revision: 3 },
    active_gateway_id: "gw-standby-1",
    gateways: [
      makeNode({ state: "standby", vip_bindings: [{ iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: false }] }),
      makeNode({ gateway_id: "gw-standby-1", node_id: "gw-standby-1", state: "active" }),
    ],
  });
  assert.equal(isHaStandbyHolding(standbyHolding), true);
  assert.equal(formatHaClusterBadge(standbyHolding, pool).label, "已切至备用节点");
  assert.equal(formatTopbarHaIndicator(standbyHolding, pool)?.label, "高可用已切备");
  assert.deepEqual(formatDashboardHaTag(standbyHolding, pool), {
    label: "HA 双机 · 备",
    warn: true,
  });

  // Degraded / Drained / Flap-damped
  const degraded = makeHaStatus({
    config: { enabled: true, revision: 3 },
    active_gateway_id: PRIMARY_GATEWAY_ID,
    degraded: true,
    degraded_reason: "gw-standby-1 控制接口离线，请检查网络。",
    gateways: [
      makeNode(),
      makeNode({ gateway_id: "gw-standby-1", node_id: "gw-standby-1", online: false, state: "" }),
    ],
  });
  assert.equal(formatHaClusterBadge(degraded, pool).label, "高可用降级");
  assert.equal(formatHaClusterBadge(degraded, pool).tone, "critical");
  assert.equal(formatTopbarHaIndicator(degraded, pool)?.label, "高可用降级");
  assert.deepEqual(formatDashboardHaTag(degraded, pool), {
    label: "HA 双机 · 降级",
    warn: true,
  });

  const drained = makeHaStatus({
    config: { enabled: true, revision: 3 },
    active_gateway_id: "gw-standby-1",
    degraded: true,
    degraded_reason: "当前节点处于维护排空模式",
    gateways: [
      makeNode({ state: "maintenance_drain", warning: "当前节点处于维护排空模式", vip_bindings: [{ iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: false }] }),
      makeNode({ gateway_id: "gw-standby-1", node_id: "gw-standby-1", state: "active" }),
    ],
  });
  assert.equal(formatHaStateLabel("maintenance_drain"), "维护排空");
  assert.equal(formatHaClusterBadge(drained, pool).label, "高可用降级");
  assert.equal(formatHaClusterBadge(drained, pool).tone, "warning");

  const flapDamped = makeHaStatus({
    config: { enabled: true, revision: 3 },
    active_gateway_id: PRIMARY_GATEWAY_ID,
    flap_damped: true,
    gateways: [
      makeNode({ flap_damped: true }),
      makeNode({ gateway_id: "gw-standby-1", node_id: "gw-standby-1", state: "standby" }),
    ],
  });
  assert.equal(formatHaClusterBadge(flapDamped, pool).label, "切换防抖中");
  assert.equal(formatTopbarHaIndicator(flapDamped, pool)?.label, "高可用防抖中");

  assert.equal(formatHaStateLabel("active"), "承载 VIP");
  assert.equal(formatHaStateLabel("standby"), "热备待命");
  assert.equal(formatHaStateLabel("shadow_standby"), "影子热备");
  assert.equal(formatHaStateLabel("pre_active"), "接管准备中");
  assert.equal(formatHaStateLabel("failover_test"), "演练切换中");
  assert.equal(formatHaStateLabel("init"), "初始化中");
  assert.equal(formatHaStateLabel("disabled"), "未启用");
});

test("single-gateway stale enabled HA config never leaks operational badges or notification clutter", () => {
  const singlePool = makePool([makePoolEntry()]);
  const pairPool = makePool([
    makePoolEntry(),
    makePoolEntry({ id: "gw-standby-1", name: "备用网关 B", role: "standby" }),
  ]);
  const staleEnabled = makeHaStatus({
    config: { enabled: true, revision: 3 },
    active_gateway_id: PRIMARY_GATEWAY_ID,
    degraded: true,
    degraded_reason: "未找到可用备用网关",
    gateways: [makeNode()],
  });

  // Operational HA surfaces strictly require enabled && >= 2 native gateways
  assert.equal(isHaPairActive(staleEnabled, singlePool), false);
  assert.equal(isHaPairActive(staleEnabled, null), false);
  assert.equal(formatTopbarHaIndicator(staleEnabled, singlePool), null);
  assert.equal(formatTopbarHaIndicator(staleEnabled, null), null);
  assert.equal(formatDashboardHaTag(staleEnabled, singlePool), null);
  assert.equal(getLanVipAddress(staleEnabled, singlePool), "");

  // NotificationsCard hides HA checkboxes on single-gateway disabled HA while preserving saved keys on save
  const disabled = makeHaStatus({ config: { enabled: false, revision: 0 } });
  assert.equal(shouldShowHaNotificationEvents(singlePool, disabled), false);
  assert.equal(shouldShowHaNotificationEvents(pairPool, disabled), true);

  const allEvents = [
    "gateway_health",
    "ha_failover",
    "ha_flapping",
    "ha_standby_offline",
  ];
  assert.deepEqual(getVisibleNotificationEvents(allEvents, false), ["gateway_health"]);
  assert.deepEqual(getVisibleNotificationEvents(allEvents, true), allEvents);

  const savedConfig = {
    telegram: { enabled: false, bot_token: "", chat_id: "", api_base: "", use_proxy: false },
    feishu: { enabled: false, webhook_url: "", secret: "" },
    bark: { enabled: false, device_key: "", group: "", server_url: "", use_proxy: false },
    webhook: { enabled: false, url: "", auth_header: "", use_proxy: false },
    cooldown_minutes: 15,
    events: {
      gateway_health: true,
      ha_failover: true,
      ha_flapping: false,
      ha_standby_offline: true,
    },
  };
  const payload = notificationPayload({
    ...savedConfig,
    events: { ...savedConfig.events, gateway_health: false },
  });
  assert.equal(payload.events.ha_failover, true);
  assert.equal(payload.events.ha_standby_offline, true);
  assert.equal(payload.events.gateway_health, false);
});

test("disappeared or unavailable standby selection is flagged visibly and blocks silent submission", () => {
  const poolWithB = makePool([
    makePoolEntry(),
    makePoolEntry({ id: "gw-b", name: "备用网关 B", role: "standby" }),
  ]);
  const savedMissingA = makeHaStatus({
    config: { enabled: false, revision: 2, standby_gateway_id: "gw-a" },
  });

  const draft = buildInitialHaDraft(savedMissingA, poolWithB);
  // Preserves missing saved ID instead of silently swapping to gw-b
  assert.equal(draft.standby_gateway_id, "gw-a");
  const issue = getStandbySelectionIssue(draft.standby_gateway_id, poolWithB);
  assert.ok(issue);
  assert.equal(issue.missing, true);
  assert.equal(validateHaDraft(draft, poolWithB).ok, false);

  // Explicit re-selection to gw-b clears issue and allows save
  const reselected = { ...draft, standby_gateway_id: "gw-b" };
  assert.equal(getStandbySelectionIssue(reselected.standby_gateway_id, poolWithB), null);
  assert.equal(validateHaDraft(reselected, poolWithB).ok, true);

  // Maintenance standby is also flagged
  const maintPool = makePool([
    makePoolEntry(),
    makePoolEntry({ id: "gw-b", name: "备用网关 B", role: "standby", maintenance: true }),
  ]);
  const maintIssue = getStandbySelectionIssue("gw-b", maintPool);
  assert.ok(maintIssue);
  assert.equal(maintIssue.missing, false);
  assert.equal(maintIssue.unavailable, true);
  assert.equal(validateHaDraft(reselected, maintPool).ok, false);
});

test("canSwitchbackToPrimary enforces primary online, standby state, health, witness, revision, and pool sync", () => {
  const pool = makePool([
    makePoolEntry(),
    makePoolEntry({ id: "gw-standby-1", name: "备用网关 B", role: "standby" }),
  ]);

  const eligible = makeHaStatus({
    config: { enabled: true, revision: 4 },
    active_gateway_id: "gw-standby-1",
    gateways: [
      makeNode({
        gateway_id: PRIMARY_GATEWAY_ID,
        state: "standby",
        online: true,
        local_healthy: true,
        witness_ok: true,
        reload_hold: false,
        config_gen: 4,
        vip_bindings: [{ iface: "eth0", vip_cidr: "192.168.1.250/24", role: "lan", bound: false }],
      }),
      makeNode({
        gateway_id: "gw-standby-1",
        node_id: "gw-standby-1",
        state: "active",
        online: true,
        config_gen: 4,
      }),
    ],
  });

  assert.equal(canSwitchbackToPrimary(eligible, pool), true);

  // Primary in shadow_standby or maintenance_drain cannot switch back
  assert.equal(
    canSwitchbackToPrimary(
      { ...eligible, gateways: [{ ...eligible.gateways[0], state: "shadow_standby" }, eligible.gateways[1]] },
      pool
    ),
    false
  );
  assert.equal(
    canSwitchbackToPrimary(
      { ...eligible, gateways: [{ ...eligible.gateways[0], state: "maintenance_drain" }, eligible.gateways[1]] },
      pool
    ),
    false
  );

  // Unhealthy / witness failed / offline / stale config_gen primary cannot switch back
  assert.equal(
    canSwitchbackToPrimary(
      { ...eligible, gateways: [{ ...eligible.gateways[0], online: false }, eligible.gateways[1]] },
      pool
    ),
    false
  );
  assert.equal(
    canSwitchbackToPrimary(
      { ...eligible, gateways: [{ ...eligible.gateways[0], local_healthy: false }, eligible.gateways[1]] },
      pool
    ),
    false
  );
  assert.equal(
    canSwitchbackToPrimary(
      { ...eligible, gateways: [{ ...eligible.gateways[0], witness_ok: false }, eligible.gateways[1]] },
      pool
    ),
    false
  );
  assert.equal(
    canSwitchbackToPrimary(
      { ...eligible, gateways: [{ ...eligible.gateways[0], config_gen: 3 }, eligible.gateways[1]] },
      pool
    ),
    false
  );

  // Out-of-sync pool entry or mismatched DNS rewrite digest blocks switchback
  const outOfSyncPool = makePool([
    makePoolEntry({ status: { sync_state: "out_of_sync" } }),
    makePoolEntry({ id: "gw-standby-1", role: "standby" }),
  ]);
  assert.equal(canSwitchbackToPrimary(eligible, outOfSyncPool), false);

  const dnsDriftPool = makePool([
    makePoolEntry({ status: { dns_rewrites_sha256: "rw-new" } }),
    makePoolEntry({ id: "gw-standby-1", role: "standby", status: { dns_rewrites_sha256: "rw-old" } }),
  ]);
  assert.equal(canSwitchbackToPrimary(eligible, dnsDriftPool), false);
});

test("buildInitialHaDraft and validateHaDraft enforce VIP CIDR, interface, witness, and timer rules", () => {
  const pool = makePool([
    makePoolEntry(),
    makePoolEntry({ id: "gw-standby-1", name: "备用网关 B", role: "standby" }),
  ]);

  const initialPbr = buildInitialHaDraft(null, pool, {
    network_mode: "pbr_return",
    lan_iface: "eth0",
    lan_ip: "192.168.1.2",
    lan_subnet: "192.168.1.0/24",
    lan_gateway_ip: "192.168.1.1",
    transit_iface: "eth0.90",
    transit_ip: "10.0.0.2",
    transit_subnet: "10.0.0.0/24",
    pbr_gw: "10.0.0.1",
  });
  assert.equal(initialPbr.standby_gateway_id, "gw-standby-1");
  assert.equal(initialPbr.vip_bindings.length, 2);
  assert.deepEqual(initialPbr.vip_bindings[0], {
    role: "lan",
    iface: "eth0",
    vip_cidr: "192.168.1.250/24",
  });
  assert.deepEqual(initialPbr.vip_bindings[1], {
    role: "transit",
    iface: "eth0.90",
    vip_cidr: "10.0.0.250/24",
  });
  assert.equal(initialPbr.witness_ips_text, "192.168.1.1, 10.0.0.1");
  assert.equal(initialPbr.preempt, false);

  const valid = validateHaDraft(initialPbr, pool);
  assert.equal(valid.ok, true);
  assert.deepEqual(valid.errors, []);
  assert.deepEqual(valid.warnings, []);
  assert.ok(valid.payload);
  assert.equal("cluster_psk" in valid.payload, false);

  // Empty witness produces warning but remains valid
  const noWitness = validateHaDraft({ ...initialPbr, witness_ips_text: "" }, pool);
  assert.equal(noWitness.ok, true);
  assert.equal(noWitness.warnings.length, 1);

  // Reject network/broadcast/duplicate/invalid CIDR and invalid timers
  assert.equal(
    validateHaDraft({
      ...initialPbr,
      vip_bindings: [{ role: "lan", iface: "eth0", vip_cidr: "192.168.1.0/24" }],
    }).ok,
    false
  );
  assert.equal(
    validateHaDraft({
      ...initialPbr,
      vip_bindings: [{ role: "lan", iface: "eth0", vip_cidr: "192.168.1.255/24" }],
    }).ok,
    false
  );
  assert.equal(
    validateHaDraft({
      ...initialPbr,
      vip_bindings: [{ role: "lan", iface: "eth0", vip_cidr: "127.0.0.1/24" }],
    }).ok,
    false
  );
  assert.equal(
    validateHaDraft({
      ...initialPbr,
      vip_bindings: [
        { role: "lan", iface: "eth0", vip_cidr: "192.168.1.250/24" },
        { role: "transit", iface: "eth0.90", vip_cidr: "192.168.1.250/24" },
      ],
    }).ok,
    false
  );
  assert.equal(
    validateHaDraft({
      ...initialPbr,
      vip_bindings: [{ role: "lan", iface: "bad iface!", vip_cidr: "192.168.1.250/24" }],
    }).ok,
    false
  );
  assert.equal(
    validateHaDraft({
      ...initialPbr,
      advertise_interval_ms: "3000",
      dead_interval_ms: "3000",
    }).ok,
    false
  );
});

test("formatHaCheckRemediation maps HA_CAP_NET_ADMIN and HA_CAP_NET_RAW failures to plain Chinese without jargon", () => {
  const realFailedPreflight = {
    ok: false,
    ready_to_activate: false,
    checked_at: "2027-01-02T00:00:00Z",
    summary: { pass: 10, warn: 0, fail: 2 },
    checks: [
      {
        code: "HA_CAP_NET_ADMIN",
        gateway_id: PRIMARY_GATEWAY_ID,
        status: "fail",
        summary: "内核地址管理权限：未通过",
        remediation: "请授予网关进程 CAP_NET_ADMIN 并允许路由 Netlink 套接字。",
      },
      {
        code: "HA_CAP_NET_RAW",
        gateway_id: "gw-standby-1",
        status: "fail",
        summary: "二层报文权限：未通过",
        remediation: "请授予网关进程 CAP_NET_RAW 并允许 AF_PACKET 套接字。",
      },
      {
        code: "HA_VIP_ARP_CONFLICT",
        gateway_id: PRIMARY_GATEWAY_ID,
        status: "pass",
        summary: "地址冲突检测：通过",
        remediation: "",
      },
    ],
  };

  const adminMsg = formatHaCheckRemediation(realFailedPreflight.checks[0]);
  const rawMsg = formatHaCheckRemediation(realFailedPreflight.checks[1]);
  const passMsg = formatHaCheckRemediation(realFailedPreflight.checks[2]);

  assert.ok(adminMsg.includes("NET_ADMIN"));
  assert.equal(adminMsg.includes("Netlink"), false);
  assert.equal(adminMsg.includes("CapEff"), false);

  assert.ok(rawMsg.includes("NET_RAW"));
  assert.equal(rawMsg.includes("AF_PACKET"), false);
  assert.equal(rawMsg.includes("CapEff"), false);

  assert.equal(passMsg, "");
});

test("API client omits cluster_psk in saveHaConfig and parses HTTP 409 preflight payload cleanly", async () => {
  const originalFetch = globalThis.fetch;
  const captured = [];

  globalThis.fetch = async (url, init) => {
    captured.push({ url, init });
    if (url === "/api/ha/config") {
      return new Response(
        JSON.stringify({ ok: true, status: makeHaStatus({ config: { revision: 1 } }) }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    if (url === "/api/ha/activate") {
      return new Response(
        JSON.stringify({
          ok: false,
          error: "预检未通过，请修复失败项后重试",
          preflight: {
            ok: false,
            ready_to_activate: false,
            checked_at: "2027-01-02T00:00:00Z",
            summary: { pass: 11, warn: 1, fail: 1 },
            checks: [
              {
                code: "HA_VIP_ARP_CONFLICT",
                gateway_id: PRIMARY_GATEWAY_ID,
                status: "fail",
                summary: "虚拟地址存在局域网冲突",
                remediation: "请更换未使用的虚拟地址",
              },
            ],
          },
        }),
        { status: 409, headers: { "Content-Type": "application/json" } }
      );
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  try {
    await api.saveHaConfig({
      standby_gateway_id: "gw-standby-1",
      vip_bindings: [{ role: "lan", iface: "eth0", vip_cidr: "192.168.1.250/24" }],
      witness_ips: ["192.168.1.1"],
      cluster_psk: "must-never-be-sent-by-ui",
    });

    const sentBody = JSON.parse(String(captured[0].init.body));
    assert.equal("cluster_psk" in sentBody, false, "UI saveHaConfig must never serialize cluster_psk");
    assert.equal(captured[0].init.headers["X-PolicyGate-CSRF"], "1");

    let caught = null;
    try {
      await api.activateHa();
    } catch (ex) {
      caught = ex;
    }
    assert.ok(caught instanceof ApiError);
    assert.equal(caught.status, 409);
    assert.equal(caught.message, "预检未通过，请修复失败项后重试");
    const pf = extractHaPreflightFromError(caught);
    assert.ok(pf);
    assert.equal(pf.summary.fail, 1);
    assert.equal(pf.checks[0].code, "HA_VIP_ARP_CONFLICT");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("cross-page HA guards enforce Dashboard admin gate, single Step-5 hint, collapsed guide, and safe order", () => {
  const dashboardSrc = fs.readFileSync(new URL("../src/pages/Dashboard.tsx", import.meta.url), "utf8");
  const appSrc = fs.readFileSync(new URL("../src/App.tsx", import.meta.url), "utf8");
  const publishSrc = fs.readFileSync(new URL("../src/pages/PublishHistory.tsx", import.meta.url), "utf8");
  const dnsSrc = fs.readFileSync(new URL("../src/pages/DnsManager.tsx", import.meta.url), "utf8");
  const overviewSrc = fs.readFileSync(new URL("../src/pages/Overview.tsx", import.meta.url), "utf8");
  const modalSrc = fs.readFileSync(new URL("../src/components/NetworkingGuideModal.tsx", import.meta.url), "utf8");

  // Dashboard skips HA polling when !admin and runs it independently from summary
  assert.match(appSrc, /<Dashboard\s+admin=\{isAdmin\}/);
  assert.match(dashboardSrc, /if\s*\(!admin\)\s*\{[\s\S]*setHaStatus\(null\)/);
  assert.match(dashboardSrc, /const haGeneration = useRef\(0\)/);

  // PublishHistory renders Step 5 HA hold hint exactly once (not in Step 3, not duplicated in Step 5)
  const hintMatches = publishSrc.match(/data-testid="publish-step5-ha-hold-hint"/g) || [];
  assert.equal(hintMatches.length, 1, "publish-step5-ha-hold-hint must render exactly once under Step 5");
  assert.match(publishSrc, /st\.step === 5 && isHaPairActive\(haStatus, gatewayPool\)/);

  // DnsManager uses monotonic poolReqSeqRef and gates LAN VIP badge on built-in DNS + confirmed pair
  assert.match(dnsSrc, /poolReqSeqRef\.current/);
  assert.match(dnsSrc, /showMultiGatewayDns && isHaPairActive\(haStatus, gatewayPool\)/);

  // Overview refreshes pool with monotonic guard and reconnects WebSockets on effective holder change
  assert.match(overviewSrc, /poolGeneration\.current/);
  assert.match(overviewSrc, /wsTargetKey/);

  // NetworkingGuideModal collapses HA VIP guidance on demand; guide copy follows activate -> canary -> drill order
  assert.match(modalSrc, /const \[haGuideOpen, setHaGuideOpen\] = useState\(false\)/);
  assert.match(modalSrc, /<SmoothCollapse open=\{haGuideOpen\}>/);
  const orderPoint = HA_FLOATING_VIP_GUIDE.points.join(" ");
  assert.ok(orderPoint.includes("运行预检 (13 类) → 启用高可用 → 单机灰度（192.168.1.100）→ 受控切换演练"));
  assert.equal(orderPoint.includes("激活前通过面板"), false);
});

test("HA UI sources contain zero forbidden internal jargon and zero hover:underline", () => {
  const forbiddenJargon = [
    "SECRETS_DIR",
    "0600",
    "ha_cluster.json",
    "ha-config.json",
    "cluster_psk",
    "AF_PACKET",
    "Netlink",
    "gateway-ctl",
    "CapEff",
  ];

  const strictNewFiles = ["../src/utils/haCluster.ts"];
  const haPanelUrl = new URL("../src/components/HaClusterPanel.tsx", import.meta.url);
  if (fs.existsSync(haPanelUrl)) {
    strictNewFiles.push("../src/components/HaClusterPanel.tsx");
  }

  for (const rel of strictNewFiles) {
    const src = fs.readFileSync(new URL(rel, import.meta.url), "utf8");
    for (const term of forbiddenJargon) {
      assert.equal(
        src.includes(term),
        false,
        `${rel} must not contain forbidden internal jargon "${term}"`
      );
    }
    assert.equal(src.includes("hover:underline"), false, `${rel} must not use hover:underline`);
    assert.equal(src.includes("localStorage"), false, `${rel} must not touch localStorage`);
    assert.equal(src.includes("sessionStorage"), false, `${rel} must not touch sessionStorage`);
  }

  const touchedUiFiles = [
    "../src/components/GatewayPoolCard.tsx",
    "../src/components/Topbar.tsx",
    "../src/components/NotificationsCard.tsx",
    "../src/pages/Overview.tsx",
    "../src/pages/PublishHistory.tsx",
    "../src/pages/DnsManager.tsx",
    "../src/pages/Dashboard.tsx",
  ];
  for (const rel of touchedUiFiles) {
    const src = fs.readFileSync(new URL(rel, import.meta.url), "utf8");
    assert.equal(src.includes("hover:underline"), false, `${rel} must not contain hover:underline`);
  }
});
