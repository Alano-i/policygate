import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  PRIMARY_GATEWAY_ID,
  REMOTE_ACCESS_OMITTED_TOOLTIP,
  buildFallbackPublishSyncEntries,
  canManageGatewayPool,
  extractDnsOperationFailures,
  extractPendingDnsDeliveries,
  formatGatewayRoleLabel,
  formatGatewaySyncBadge,
  formatJoinTokenCountdown,
  formatPreviewValidationEntries,
  isAppliedDeliveryRecord,
  isGatewayRuntimeWsEligible,
  isGatewaySyncEntry,
  isMultiGatewayPool,
  maskGatewayControlEndpoint,
  needsGatewayReapply,
  orderPublishSyncEntries,
  resolveStep5GatewaySyncEntries,
  sanitizeDnsGatewayScope,
  shouldAcceptPoolSnapshot,
  summarizeDnsSyncState,
} from "../src/utils/gatewayPool.ts";

function makeEntry(overrides = {}) {
  const baseStatus = {
    reachable: true,
    singbox_running: true,
    singbox_version: "1.13.0",
    config_sha256: "abc123",
    dns_enabled: true,
    dns_rewrites_sha256: "rw-1",
    dns_upstreams_sha256: "up-1",
    clash_reachable: true,
    last_checked_at: "2027-01-01T12:00:00Z",
    last_error: "",
    sync_state: "synced",
  };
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
    status: { ...baseStatus, ...(overrides.status || {}) },
  };
}

function makePool(gateways, overrides = {}) {
  return {
    gateways,
    pool_revision: gateways.length > 1 ? 2 : 0,
    active_gateway_id: PRIMARY_GATEWAY_ID,
    max_gateways: 4,
    ...overrides,
  };
}

test("single-gateway hidden state and management capability checks", () => {
  const singlePool = makePool([makeEntry()]);
  const multiPool = makePool([
    makeEntry(),
    makeEntry({
      id: "gw-standby-1",
      name: "备用网关 B",
      role: "standby",
      transport: "http",
      ctl_url: "http://192.168.1.3:9096",
      api_url: "http://192.168.1.3:9095",
      ha_priority: 100,
    }),
  ]);

  assert.equal(isMultiGatewayPool(null), false);
  assert.equal(isMultiGatewayPool(undefined), false);
  assert.equal(isMultiGatewayPool(makePool([])), false);
  assert.equal(isMultiGatewayPool(singlePool), false);
  assert.equal(isMultiGatewayPool(multiPool), true);

  assert.equal(canManageGatewayPool("pbr_router", "native_agent"), true);
  assert.equal(canManageGatewayPool("side_router", "native_agent"), true);
  assert.equal(canManageGatewayPool("client_only", "native_agent"), false);
  assert.equal(canManageGatewayPool("pbr_router", "legacy_ssh"), false);
  assert.equal(canManageGatewayPool("side_router", "legacy_ssh"), false);
  assert.equal(canManageGatewayPool("client_only", "legacy_ssh"), false);

  const singleDns = summarizeDnsSyncState(singlePool);
  assert.equal(singleDns.multiGateway, false);
  assert.equal(singleDns.allSynced, true);
  assert.equal(singleDns.badgeLabel, "");
  assert.deepEqual(singleDns.items, []);
});

test("formatGatewaySyncBadge covers all sync states and disabled/maintenance precedence", () => {
  assert.deepEqual(
    { label: formatGatewaySyncBadge("synced").label, tone: formatGatewaySyncBadge("synced").tone },
    { label: "已同步", tone: "good" }
  );
  assert.deepEqual(
    { label: formatGatewaySyncBadge("pending_sync").label, tone: formatGatewaySyncBadge("pending_sync").tone },
    { label: "待同步", tone: "warning" }
  );
  assert.deepEqual(
    { label: formatGatewaySyncBadge("out_of_sync").label, tone: formatGatewaySyncBadge("out_of_sync").tone },
    { label: "需补发", tone: "warning" }
  );
  assert.deepEqual(
    { label: formatGatewaySyncBadge("maintenance").label, tone: formatGatewaySyncBadge("maintenance").tone },
    { label: "维护中", tone: "muted" }
  );
  assert.deepEqual(
    { label: formatGatewaySyncBadge("unreachable").label, tone: formatGatewaySyncBadge("unreachable").tone },
    { label: "离线", tone: "critical" }
  );

  const disabledEntry = makeEntry({ id: "gw-s1", role: "standby", enabled: false });
  assert.equal(formatGatewaySyncBadge(disabledEntry).label, "已停用");
  assert.equal(needsGatewayReapply(disabledEntry), false);

  const maintEntry = makeEntry({
    id: "gw-s1",
    role: "standby",
    maintenance: true,
    status: { sync_state: "out_of_sync" },
  });
  assert.equal(formatGatewaySyncBadge(maintEntry).label, "维护中");
  assert.equal(needsGatewayReapply(maintEntry), false);

  const pendingStandby = makeEntry({
    id: "gw-s1",
    role: "standby",
    status: { sync_state: "pending_sync" },
  });
  assert.equal(needsGatewayReapply(pendingStandby), true);

  const outOfSyncStandby = makeEntry({
    id: "gw-s1",
    role: "standby",
    status: { sync_state: "out_of_sync" },
  });
  assert.equal(needsGatewayReapply(outOfSyncStandby), true);

  const outOfSyncPrimary = makeEntry({
    id: PRIMARY_GATEWAY_ID,
    role: "primary",
    status: { sync_state: "out_of_sync" },
  });
  assert.equal(needsGatewayReapply(outOfSyncPrimary), false);
});

test("orderPublishSyncEntries always places standbys before primary and handles nullable map entries", () => {
  const gateways = [
    makeEntry({ id: PRIMARY_GATEWAY_ID, name: "主网关", role: "primary" }),
    makeEntry({ id: "gw-standby-a", name: "备用网关 A", role: "standby" }),
    makeEntry({ id: "gw-standby-b", name: "备用网关 B", role: "standby" }),
  ];

  // Primary first in input map, plus an explicit null entry (P2-3)
  const syncs = {
    [PRIMARY_GATEWAY_ID]: {
      driver: "native_agent",
      endpoint: "local",
      sha: "abcdef1",
      ok: true,
      applied_at: "2027-01-01T12:00:02Z",
    },
    "gw-null-entry": null,
    "gw-standby-b": {
      ok: false,
      sha: "abcdef1",
      config_sha256: "xyz",
      status: "pending_sync",
      error: "备用网关暂不可达",
      remote_access_omitted_non_uds: true,
    },
    "gw-standby-a": {
      ok: true,
      sha: "abcdef1",
      config_sha256: "xyz",
      status: "synced",
      applied_at: "2027-01-01T12:00:01Z",
      remote_access_omitted_non_uds: true,
    },
  };

  assert.equal(isGatewaySyncEntry(null), false);
  assert.equal(isGatewaySyncEntry(undefined), false);
  assert.equal(isGatewaySyncEntry(syncs[PRIMARY_GATEWAY_ID]), true);

  const ordered = orderPublishSyncEntries(syncs, gateways);
  assert.deepEqual(
    ordered.map((it) => it.id),
    ["gw-standby-a", "gw-standby-b", PRIMARY_GATEWAY_ID]
  );
  assert.equal(ordered[0].label, "已同步");
  assert.equal(ordered[0].remoteAccessOmittedNonUds, true);
  assert.equal(ordered[0].canReapply, false);

  assert.equal(ordered[1].label, "待同步");
  assert.equal(ordered[1].canReapply, true);
  assert.equal(ordered[1].remoteAccessOmittedNonUds, true);

  assert.equal(ordered[2].role, "primary");
  assert.equal(ordered[2].label, "已同步");
  assert.equal(ordered[2].canReapply, false);

  const fallback = buildFallbackPublishSyncEntries(gateways);
  assert.deepEqual(
    fallback.map((it) => it.id),
    ["gw-standby-a", "gw-standby-b", PRIMARY_GATEWAY_ID]
  );
});

test("P1-2: Step 5 hides deleted standbys, rejects empty-SHA preview validation records, and keeps Step 3 validation separate", () => {
  const primary = makeEntry({ id: PRIMARY_GATEWAY_ID, name: "主网关", role: "primary" });
  const standbyA = makeEntry({
    id: "gw-standby-a",
    name: "备用网关 A",
    role: "standby",
    status: { sync_state: "pending_sync" },
  });

  // 1. Deleted last standby: legacy manifest still has both keys, pool now has only primary -> Step 5 MUST be empty!
  const legacyManifestSyncs = {
    [PRIMARY_GATEWAY_ID]: {
      driver: "native_agent",
      endpoint: "local",
      sha: "live123",
      ok: true,
      applied_at: "2027-01-01T12:00:02Z",
      error: null,
    },
    "gw-deleted": {
      ok: false,
      sha: "live123",
      config_sha256: "xyz",
      status: "pending_sync",
      error: "离线",
    },
  };
  assert.deepEqual(
    resolveStep5GatewaySyncEntries({
      pool: makePool([primary]),
      liveCommitSha: "live123",
      liveSyncs: legacyManifestSyncs,
    }),
    []
  );

  // 2. Deleted standby when another standby still exists: deleted ID is never shown
  const multiWithLegacy = resolveStep5GatewaySyncEntries({
    pool: makePool([primary, standbyA]),
    liveCommitSha: "live123",
    liveSyncs: legacyManifestSyncs,
  });
  assert.deepEqual(
    multiWithLegacy.map((x) => x.id),
    ["gw-standby-a", PRIMARY_GATEWAY_ID]
  );

  // 3. Dry-run preview validation record (empty sha, no applied_at) MUST NOT be treated as applied delivery!
  const dryRunValidationRec = {
    ok: true,
    sha: "",
    config_sha256: "dryrun",
    status: "synced",
  };
  assert.equal(isAppliedDeliveryRecord(dryRunValidationRec, "live123"), false);
  // Even with a matching sha, synced standby without applied_at is rejected
  assert.equal(
    isAppliedDeliveryRecord({ ok: true, sha: "live123", config_sha256: "x", status: "synced" }, "live123"),
    false
  );
  // Stale generation sha is rejected
  assert.equal(
    isAppliedDeliveryRecord(
      { ok: true, sha: "old999", config_sha256: "x", status: "synced", applied_at: "2027-01-01T12:00:00Z" },
      "live123"
    ),
    false
  );

  // Step 5 falls back to standbyA's actual pool state ("待同步"), NEVER "已同步" from preview validation!
  const step5DuringDryRun = resolveStep5GatewaySyncEntries({
    pool: makePool([primary, standbyA]),
    liveCommitSha: "live123",
    liveSyncs: { "gw-standby-a": dryRunValidationRec, [PRIMARY_GATEWAY_ID]: null },
  });
  assert.equal(step5DuringDryRun[0].id, "gw-standby-a");
  assert.equal(step5DuringDryRun[0].label, "待同步");
  assert.equal(step5DuringDryRun[0].canReapply, true);

  // Step 3 preview validation helper labels dry-run checks as "校验通过", NEVER "已同步"
  const step3Items = formatPreviewValidationEntries(
    { "gw-standby-a": dryRunValidationRec },
    makePool([primary, standbyA])
  );
  assert.equal(step3Items.length, 1);
  assert.equal(step3Items[0].label, "校验通过");
  assert.notEqual(step3Items[0].label, "已同步");
});

test("P1-5: DNS sync summary keeps cache-clear and single-resource ops separate from digest config sync", () => {
  const primary = makeEntry({
    id: PRIMARY_GATEWAY_ID,
    name: "主网关",
    status: { dns_enabled: true, dns_rewrites_sha256: "rw-1", dns_upstreams_sha256: "up-1" },
  });
  const standbySynced = makeEntry({
    id: "gw-b",
    name: "备用网关 B",
    role: "standby",
    status: { dns_enabled: true, dns_rewrites_sha256: "rw-1", dns_upstreams_sha256: "up-1" },
  });
  const standbyDrifted = makeEntry({
    id: "gw-c",
    name: "备用网关 C",
    role: "standby",
    status: { dns_enabled: true, dns_rewrites_sha256: "rw-old", dns_upstreams_sha256: "up-1" },
  });
  const standbyDisabledDns = makeEntry({
    id: "gw-d",
    name: "备用网关 D",
    role: "standby",
    status: { dns_enabled: false, dns_rewrites_sha256: "", dns_upstreams_sha256: "" },
  });

  // Digest drift keeps badge at 部分网关待同步 even after a successful single-resource op
  // (because single-resource mutations only extract pending failures, never passing ok:true as fullSyncDelivery)
  const driftedPool = makePool([primary, standbySynced, standbyDrifted, standbyDisabledDns]);
  const singleOpOkDelivery = {
    [PRIMARY_GATEWAY_ID]: { ok: true, status: "synced" },
    "gw-b": { ok: true, status: "synced" },
    "gw-c": { ok: true, status: "synced" },
  };
  const pendingFromSingleOp = extractPendingDnsDeliveries(singleOpOkDelivery);
  assert.deepEqual(pendingFromSingleOp, {});

  const stillDrifted = summarizeDnsSyncState(driftedPool, null, pendingFromSingleOp);
  assert.equal(stillDrifted.allSynced, false);
  assert.equal(stillDrifted.badgeLabel, "部分网关待同步");
  assert.equal(stillDrifted.pendingCount, 1);
  assert.equal(stillDrifted.disabledCount, 1);

  // Partial config write failure marks synced standby as pending immediately
  const partialFailDelivery = {
    [PRIMARY_GATEWAY_ID]: { ok: true, status: "synced" },
    "gw-b": { ok: false, status: "pending_sync", error: "连接超时" },
  };
  const withPartialFail = summarizeDnsSyncState(
    makePool([primary, standbySynced]),
    null,
    extractPendingDnsDeliveries(partialFailDelivery)
  );
  assert.equal(withPartialFail.allSynced, false);
  assert.equal(withPartialFail.items.find((x) => x.id === "gw-b")?.error, "连接超时");

  // Cache clear failure is extracted separately for cache-clear retry (never mixed with syncDns)
  const cacheFailures = extractDnsOperationFailures(partialFailDelivery, [primary, standbySynced]);
  assert.deepEqual(cacheFailures, [{ id: "gw-b", name: "备用网关 B", error: "连接超时" }]);

  // Full sync response (POST /api/dns/sync) clears drift cleanly
  const afterFullSync = summarizeDnsSyncState(driftedPool, singleOpOkDelivery, {});
  assert.equal(afterFullSync.allSynced, true);
  assert.equal(afterFullSync.badgeLabel, "多网关已同步");
});

test("P1-3, P1-4, P1-7: scope sanitization, WS eligibility, and pool snapshot revision/sequence guards", () => {
  const primaryNoApi = makeEntry({ id: PRIMARY_GATEWAY_ID, role: "primary", api_url: "" });
  const standbyWithApi = makeEntry({
    id: "gw-s1",
    role: "standby",
    api_url: "http://192.168.1.3:9095",
  });
  const standbyNoApi = makeEntry({ id: "gw-s2", role: "standby", api_url: "" });
  const standbyMaint = makeEntry({
    id: "gw-s3",
    role: "standby",
    maintenance: true,
    api_url: "http://192.168.1.4:9095",
  });
  const pool = makePool([primaryNoApi, standbyWithApi, standbyNoApi, standbyMaint]);

  // P1-3: sanitizeDnsGatewayScope resets hidden/invalid scopes
  assert.equal(sanitizeDnsGatewayScope("all", "builtin", pool), "all");
  assert.equal(sanitizeDnsGatewayScope("gw-s1", "builtin", pool), "gw-s1");
  assert.equal(sanitizeDnsGatewayScope("gw-deleted", "builtin", pool), "");
  assert.equal(sanitizeDnsGatewayScope("all", "adguard", pool), "");
  assert.equal(sanitizeDnsGatewayScope("gw-s1", "disabled", pool), "");
  assert.equal(sanitizeDnsGatewayScope("all", "builtin", makePool([primaryNoApi])), "");

  // P1-4: WS eligibility uses selected gateway's api_url in multi-gateway mode
  assert.equal(
    isGatewayRuntimeWsEligible({
      isClientOnly: false,
      multiGateway: true,
      selectedGateway: standbyNoApi,
      fallbackGatewayConfigured: true,
    }),
    false
  );
  assert.equal(
    isGatewayRuntimeWsEligible({
      isClientOnly: false,
      multiGateway: true,
      selectedGateway: standbyWithApi,
      fallbackGatewayConfigured: false,
    }),
    true
  );
  assert.equal(
    isGatewayRuntimeWsEligible({
      isClientOnly: false,
      multiGateway: true,
      selectedGateway: standbyMaint,
      fallbackGatewayConfigured: true,
    }),
    false
  );
  assert.equal(
    isGatewayRuntimeWsEligible({
      isClientOnly: false,
      multiGateway: false,
      selectedGateway: null,
      fallbackGatewayConfigured: true,
    }),
    true
  );

  // P1-7: stale requestSeq and older pool_revision are rejected; error responses still accepted on latest seq
  assert.equal(
    shouldAcceptPoolSnapshot({ requestSeq: 1, latestSeq: 2, incomingRevision: 5, currentRevision: 2 }),
    false
  );
  assert.equal(
    shouldAcceptPoolSnapshot({ requestSeq: 2, latestSeq: 2, incomingRevision: 1, currentRevision: 2 }),
    false
  );
  assert.equal(
    shouldAcceptPoolSnapshot({ requestSeq: 2, latestSeq: 2, incomingRevision: 2, currentRevision: 2 }),
    true
  );
  assert.equal(
    shouldAcceptPoolSnapshot({ requestSeq: 3, latestSeq: 3, incomingRevision: 3, currentRevision: 2 }),
    true
  );
  assert.equal(
    shouldAcceptPoolSnapshot({
      requestSeq: 3,
      latestSeq: 3,
      incomingRevision: 0,
      currentRevision: 2,
      hasError: true,
    }),
    true
  );
});

test("maskGatewayControlEndpoint and formatJoinTokenCountdown format safely", () => {
  assert.equal(maskGatewayControlEndpoint("", "uds"), "本机控制通道");
  assert.equal(maskGatewayControlEndpoint("/tmp/ignored.sock", "uds"), "本机控制通道");
  assert.equal(maskGatewayControlEndpoint("http://192.168.1.3:9096", "http"), "192.168.1.3:9096");
  assert.equal(
    maskGatewayControlEndpoint("https://user:secret@192.168.1.3:9096/v1/info?token=abc", "http"),
    "192.168.1.3:9096"
  );
  assert.equal(maskGatewayControlEndpoint("http://[fd00::3]:9096/", "http"), "[fd00::3]:9096");

  const baseNow = Date.parse("2027-01-01T12:00:00Z");
  const active = formatJoinTokenCountdown("2027-01-01T12:09:42Z", baseNow);
  assert.equal(active.expired, false);
  assert.equal(active.remainingSec, 582);
  assert.equal(active.label, "剩余 09:42");

  const expired = formatJoinTokenCountdown("2027-01-01T11:59:59Z", baseNow);
  assert.equal(expired.expired, true);
  assert.equal(expired.remainingSec, 0);
  assert.equal(expired.label, "已过期");
});

test("user-facing labels and new multi-gateway UI contain zero forbidden jargon, zero hover:underline, and zero browser secret storage", () => {
  const forbiddenJargon = [
    "SECRETS_DIR",
    "0600",
    "gateways.json",
    "/run/policygate",
    "DATA_DIR",
    "dns_rewrites.json",
    "SHA-256",
    "gateway-ctl",
  ];

  const sampleLabels = [
    formatGatewayRoleLabel("primary"),
    formatGatewayRoleLabel("standby"),
    REMOTE_ACCESS_OMITTED_TOOLTIP,
    maskGatewayControlEndpoint("", "uds"),
    formatGatewaySyncBadge("synced").label,
    formatGatewaySyncBadge("pending_sync").label,
    formatGatewaySyncBadge("out_of_sync").label,
    formatGatewaySyncBadge("maintenance").label,
    formatGatewaySyncBadge("unreachable").label,
  ];
  for (const label of sampleLabels) {
    for (const term of forbiddenJargon) {
      assert.equal(
        label.includes(term),
        false,
        `User-facing label "${label}" must not contain forbidden internal jargon "${term}"`
      );
    }
  }

  const newFiles = [
    "../src/utils/gatewayPool.ts",
    "../src/components/GatewayPoolCard.tsx",
  ];
  for (const rel of newFiles) {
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
    "../src/pages/SystemSettings.tsx",
    "../src/pages/PublishHistory.tsx",
    "../src/pages/Overview.tsx",
    "../src/pages/DnsManager.tsx",
    "../src/components/ChainDiagnosticsPanel.tsx",
  ];
  for (const rel of touchedUiFiles) {
    const src = fs.readFileSync(new URL(rel, import.meta.url), "utf8");
    assert.equal(src.includes("hover:underline"), false, `${rel} must not contain hover:underline`);
  }

  // Verify single-gateway subtle HA guidance & guide button wiring without underline
  const poolCardSrc = fs.readFileSync(
    new URL("../src/components/GatewayPoolCard.tsx", import.meta.url),
    "utf8"
  );
  assert.equal(
    poolCardSrc.includes("如需双机热备，在第二台机器部署纯备网关后点「添加备用网关」接入；运行时主备切换不依赖控制面。"),
    true,
    "GatewayPoolCard single-gateway state must include concise HA guidance"
  );
  assert.equal(
    poolCardSrc.includes('data-testid="gateway-pool-guide-btn"'),
    true,
    "GatewayPoolCard should expose subtle no-underline guide trigger"
  );
  const settingsSrc = fs.readFileSync(
    new URL("../src/pages/SystemSettings.tsx", import.meta.url),
    "utf8"
  );
  assert.match(
    settingsSrc,
    /<GatewayPoolCard[\s\S]*onOpenGuide=\{onOpenGuide\}/,
    "SystemSettings must wire onOpenGuide to GatewayPoolCard"
  );
});
