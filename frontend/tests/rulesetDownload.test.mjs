import { test } from "node:test";
import assert from "node:assert/strict";
import { api } from "../src/api/client.ts";
import {
  AUTO_GROUP_TAG,
  DEFAULT_PROXY_GROUP_TAG,
  DETOUR_RECOMMENDATION_HINT,
  DIRECT_DETOUR_OPTION_LABEL,
  DIRECT_DETOUR_TAG,
  DIRTY_YAML_BLOCK_MESSAGE,
  DRAFT_STALE_BLOCK_MESSAGE,
  GATEWAY_LEGACY_SSH_HINT,
  GATEWAY_UNAVAILABLE_HINT,
  GLOBAL_GROUP_TAG,
  HELPER_GROUP_TAG,
  MANUAL_GROUP_TAG,
  OPTIONS_STALE_BLOCK_MESSAGE,
  POLICY_BUSY_BLOCK_MESSAGE,
  buildDownloadDetourOptions,
  buildPolicyWithDownloadDetour,
  canAuthorizePublish,
  createPolicyMutationCoordinator,
  evaluateDetourMutationGuard,
  executeCoordinatedPolicyMutation,
  executeCoordinatedRollback,
  formatDownloadDetourLabel,
  formatEventTimestamp,
  formatGatewayRulesetsSummary,
  formatRulesetIndexSummary,
  hasPendingDetourChange,
  isDirectDownloadDetour,
  normalizeDownloadDetour,
  pickLatestValidTimestamp,
  rollbackErrorMayHaveMutatedDraft,
  runSaveWithSecondaryReload,
  summarizeDetourSaveResult,
} from "../src/utils/rulesetDownload.ts";

function makeBasePolicy(overrides = {}) {
  return {
    version: 1,
    settings: {
      gh_proxy: "https://mirror.example.test/",
      ruleset_download_detour: "",
      custom_flag: true,
    },
    regions: {
      list: [
        { name: "west", filter: "edge" },
        { name: "empty-region", filter: "nomatch" },
      ],
    },
    scenes: [
      { name: DEFAULT_PROXY_GROUP_TAG, options: ["west", AUTO_GROUP_TAG, MANUAL_GROUP_TAG] },
      { name: "media", options: ["west", DEFAULT_PROXY_GROUP_TAG] },
      { name: "dead-scene", options: ["empty-region"] },
    ],
    routes: [],
    final: DEFAULT_PROXY_GROUP_TAG,
    ...overrides,
  };
}

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test("direct and proxy detour normalization treats empty, DIRECT, and 🎯 全球直连 as direct", () => {
  for (const val of ["", "   ", undefined, null, "DIRECT", " DIRECT ", DIRECT_DETOUR_TAG, ` ${DIRECT_DETOUR_TAG} `]) {
    assert.equal(normalizeDownloadDetour(val), "");
    assert.equal(isDirectDownloadDetour(val), true);
    assert.equal(formatDownloadDetourLabel(val), DIRECT_DETOUR_TAG);
  }

  assert.equal(normalizeDownloadDetour(` ${AUTO_GROUP_TAG} `), AUTO_GROUP_TAG);
  assert.equal(isDirectDownloadDetour(AUTO_GROUP_TAG), false);
  assert.equal(formatDownloadDetourLabel(AUTO_GROUP_TAG), AUTO_GROUP_TAG);
  assert.equal(normalizeDownloadDetour("edge #2"), "edge #2");
  assert.equal(formatDownloadDetourLabel("edge #2"), "edge #2");
});

test("buildDownloadDetourOptions consumes authoritative backend lists in exact order including GLOBAL, delay helper, subscription nodes, and #2 suffixes", () => {
  const policy = makeBasePolicy();
  const backendOptions = {
    groups: [
      AUTO_GROUP_TAG,
      DEFAULT_PROXY_GROUP_TAG,
      MANUAL_GROUP_TAG,
      "west",
      "media",
      GLOBAL_GROUP_TAG,
      HELPER_GROUP_TAG,
    ],
    nodes: ["edge", "edge #2", "feed-only"],
  };

  const options = buildDownloadDetourOptions(policy, backendOptions);

  assert.equal(options.hasAuthoritativeOptions, true);
  assert.deepEqual(options.directOption, {
    value: "",
    label: DIRECT_DETOUR_OPTION_LABEL,
  });
  assert.match(DIRECT_DETOUR_OPTION_LABEL, /如已配置 gh_proxy/);
  assert.match(DETOUR_RECOMMENDATION_HINT, /Clash 在所选代理可用时/);

  assert.deepEqual(
    options.groupOptions.map((o) => o.value),
    [
      AUTO_GROUP_TAG,
      DEFAULT_PROXY_GROUP_TAG,
      MANUAL_GROUP_TAG,
      "west",
      "media",
      GLOBAL_GROUP_TAG,
      HELPER_GROUP_TAG,
    ]
  );
  assert.deepEqual(
    options.nodeOptions.map((o) => o.value),
    ["edge", "edge #2", "feed-only"]
  );
  assert.equal(options.groupOptions.some((o) => o.value === "empty-region" || o.value === "dead-scene"), false);
  assert.equal(options.unavailableDraftOption, null);
  assert.equal(options.selectedValue, "");
});

test("buildDownloadDetourOptions handles zero-node snapshots, unavailable custom draft values, and missing backend options safely", () => {
  const policyWithUnavailable = makeBasePolicy({
    settings: { gh_proxy: "", ruleset_download_detour: "broken-removed-node" },
  });
  const opts = buildDownloadDetourOptions(policyWithUnavailable, {
    groups: [AUTO_GROUP_TAG, MANUAL_GROUP_TAG, GLOBAL_GROUP_TAG, HELPER_GROUP_TAG],
    nodes: [],
  });

  assert.deepEqual(
    opts.groupOptions.map((o) => o.value),
    [AUTO_GROUP_TAG, MANUAL_GROUP_TAG, GLOBAL_GROUP_TAG, HELPER_GROUP_TAG]
  );
  assert.deepEqual(opts.nodeOptions, []);
  assert.equal(opts.selectedValue, "broken-removed-node");
  assert.deepEqual(opts.unavailableDraftOption, {
    value: "broken-removed-node",
    label: "broken-removed-node（当前草稿值 · 不可用）",
    disabled: true,
  });

  const fallback = buildDownloadDetourOptions(makeBasePolicy(), null);
  assert.equal(fallback.hasAuthoritativeOptions, false);
  assert.deepEqual(
    fallback.groupOptions.map((o) => o.value),
    [AUTO_GROUP_TAG, MANUAL_GROUP_TAG, GLOBAL_GROUP_TAG, HELPER_GROUP_TAG]
  );
  assert.deepEqual(fallback.nodeOptions, []);

  const directDraft = buildDownloadDetourOptions(
    makeBasePolicy({ settings: { ruleset_download_detour: "DIRECT" } }),
    { groups: [AUTO_GROUP_TAG], nodes: [] }
  );
  assert.equal(directDraft.selectedValue, "");
  assert.equal(directDraft.unavailableDraftOption, null);
});

test("hasPendingDetourChange requires hasLive=true and loaded gateway status before showing diff", () => {
  const liveDirect = {
    available: true,
    source: "native_agent",
    total_remote_rulesets: 12,
    download_detour: DIRECT_DETOUR_TAG,
    recent_updates: [],
    recent_errors: [],
    last_activity_at: "",
  };
  const liveProxy = { ...liveDirect, download_detour: AUTO_GROUP_TAG };

  assert.equal(hasPendingDetourChange("", liveDirect, false), false);
  assert.equal(hasPendingDetourChange(AUTO_GROUP_TAG, liveDirect, false), false);
  assert.equal(hasPendingDetourChange("", liveProxy, false), false);

  assert.equal(hasPendingDetourChange(AUTO_GROUP_TAG, null, true), false);
  assert.equal(hasPendingDetourChange(AUTO_GROUP_TAG, undefined, true), false);

  assert.equal(hasPendingDetourChange("", liveDirect, true), false);
  assert.equal(hasPendingDetourChange("DIRECT", liveDirect, true), false);
  assert.equal(hasPendingDetourChange(DIRECT_DETOUR_TAG, liveDirect, true), false);
  assert.equal(hasPendingDetourChange(AUTO_GROUP_TAG, liveDirect, true), true);
  assert.equal(hasPendingDetourChange("", liveProxy, true), true);
  assert.equal(hasPendingDetourChange(AUTO_GROUP_TAG, liveProxy, true), false);
  assert.equal(hasPendingDetourChange(DEFAULT_PROXY_GROUP_TAG, liveProxy, true), true);
});

test("dirty YAML, policy busy, draft stale, and options stale guards block conflicting detour writes", () => {
  const blockedDirty = evaluateDetourMutationGuard({ yamlDirty: true, policyBusy: false });
  assert.equal(blockedDirty.allowed, false);
  assert.equal(blockedDirty.reason, "dirty_yaml");
  assert.equal(blockedDirty.message, DIRTY_YAML_BLOCK_MESSAGE);

  const blockedBusy = evaluateDetourMutationGuard({ yamlDirty: false, policyBusy: true });
  assert.equal(blockedBusy.allowed, false);
  assert.equal(blockedBusy.reason, "policy_busy");
  assert.equal(blockedBusy.message, POLICY_BUSY_BLOCK_MESSAGE);

  const blockedDraftStale = evaluateDetourMutationGuard({
    yamlDirty: false,
    policyBusy: false,
    draftStale: true,
  });
  assert.equal(blockedDraftStale.allowed, false);
  assert.equal(blockedDraftStale.reason, "draft_stale");
  assert.equal(blockedDraftStale.message, DRAFT_STALE_BLOCK_MESSAGE);

  const blockedOptionsStale = evaluateDetourMutationGuard({
    yamlDirty: false,
    policyBusy: false,
    optionsStale: true,
  });
  assert.equal(blockedOptionsStale.allowed, false);
  assert.equal(blockedOptionsStale.reason, "options_stale");
  assert.equal(blockedOptionsStale.message, OPTIONS_STALE_BLOCK_MESSAGE);

  const allowed = evaluateDetourMutationGuard({
    yamlDirty: false,
    policyBusy: false,
    draftStale: false,
    optionsStale: false,
  });
  assert.equal(allowed.allowed, true);
  assert.equal(allowed.reason, "ok");
});

test("R2 P1-1: policy GET started during a write is permanently ineligible even after write settlement and coalesces one fresh refresh", async () => {
  const coordinator = createPolicyMutationCoordinator();
  let state = "initial";
  let deferredRefreshCount = 0;

  const deferredWrite = createDeferred();
  const writePromise = executeCoordinatedPolicyMutation(
    coordinator,
    () => deferredWrite.promise,
    (v) => {
      state = v;
    },
    () => {
      deferredRefreshCount += 1;
    }
  );

  // Two background/inventory reads start during the write
  coordinator.markOptionsStale();
  const readDuringWrite1 = coordinator.beginRead();
  const readDuringWrite2 = coordinator.beginRead();
  assert.equal(readDuringWrite1.eligible, false);
  assert.equal(readDuringWrite2.eligible, false);
  assert.equal(coordinator.shouldAcceptRead(readDuringWrite1), false);

  // Write succeeds and settles
  deferredWrite.resolve("saved-detour-v2");
  const writeRes = await writePromise;
  assert.deepEqual(writeRes, {
    started: true,
    value: "saved-detour-v2",
    needsDeferredRefresh: true,
  });
  assert.equal(state, "saved-detour-v2");
  // Multiple refresh requests during write coalesced into a single deferred refresh callback
  assert.equal(deferredRefreshCount, 1);
  // Options stay stale until the post-settlement fresh GET succeeds
  assert.equal(coordinator.isOptionsStale(), true);

  // Late response from a GET started during write MUST STILL BE REJECTED after settlement
  const acceptedLate = coordinator.acceptRead(readDuringWrite1, () => {
    state = "stale-old-draft";
  });
  assert.equal(acceptedLate, false);
  assert.equal(state, "saved-detour-v2");

  // Single post-settlement fresh GET succeeds and clears optionsStale
  const postSettleRead = coordinator.beginRead();
  assert.equal(postSettleRead.eligible, true);
  const acceptedFresh = coordinator.acceptRead(postSettleRead, () => {
    state = "fresh-post-settle";
  });
  assert.equal(acceptedFresh, true);
  assert.equal(state, "fresh-post-settle");
  assert.equal(coordinator.isOptionsStale(), false);
});

test("R2 P1-1 & P1-3: reversed, delayed, and failed inventory-triggered GETs never overwrite newer options or prematurely clear stale state", async () => {
  const coordinator = createPolicyMutationCoordinator();
  let currentOptions = ["edge-old"];

  // Inventory change #1 starts slow GET #1
  coordinator.markOptionsStale();
  const slowGet1 = createDeferred();
  const token1 = coordinator.beginRead();

  // Inventory change #2 starts faster GET #2 before GET #1 completes
  coordinator.markOptionsStale();
  const fastGet2 = createDeferred();
  const token2 = coordinator.beginRead();

  // Reversed completion order: GET #2 resolves first -> accepted and clears stale
  fastGet2.resolve(["edge-new"]);
  const opts2 = await fastGet2.promise;
  assert.equal(
    coordinator.acceptRead(token2, () => {
      currentOptions = opts2;
    }),
    true
  );
  assert.deepEqual(currentOptions, ["edge-new"]);
  assert.equal(coordinator.isOptionsStale(), false);

  // Stale GET #1 resolves later -> REJECTED, cannot restore pre-change options
  slowGet1.resolve(["edge-old"]);
  const opts1 = await slowGet1.promise;
  assert.equal(
    coordinator.acceptRead(token1, () => {
      currentOptions = opts1;
    }),
    false
  );
  assert.deepEqual(currentOptions, ["edge-new"]);

  // Case where older GET #3 finishes BEFORE newer GET #4 fails:
  // Older GET #3 must NOT prematurely clear optionsStale while GET #4 is still in flight
  coordinator.markOptionsStale();
  const token3 = coordinator.beginRead();
  const token4 = coordinator.beginRead();

  assert.equal(
    coordinator.acceptRead(token3, () => {
      currentOptions = ["intermediate-stale"];
    }),
    false
  );
  assert.equal(coordinator.isOptionsStale(), true);
  assert.deepEqual(currentOptions, ["edge-new"]);

  // GET #4 fails -> isLatestRead(token4) is true, optionsStale stays true until manual retry succeeds
  assert.equal(coordinator.isLatestRead(token4), true);
  assert.equal(coordinator.isLatestRead(token3), false);
  assert.equal(coordinator.isOptionsStale(), true);

  // Manual retry GET #5 succeeds and clears optionsStale
  const token5 = coordinator.beginRead();
  assert.equal(
    coordinator.acceptRead(token5, () => {
      currentOptions = ["edge-retried"];
    }),
    true
  );
  assert.equal(coordinator.isOptionsStale(), false);
  assert.deepEqual(currentOptions, ["edge-retried"]);
});

test("R2 P1-1: overlapping policy writes are blocked in both orders and failed write while optionsStale schedules recovery refresh", async () => {
  const coordinator = createPolicyMutationCoordinator();
  const accepted = [];

  // Order 1: route reorder starts first (deferred), concurrent detour write is rejected
  const preWriteRead = coordinator.beginRead();
  const deferredReorder = createDeferred();
  const reorderRun = executeCoordinatedPolicyMutation(
    coordinator,
    () => deferredReorder.promise,
    (v) => accepted.push(v)
  );
  assert.equal(coordinator.isBusy(), true);

  const overlappingDetour = await executeCoordinatedPolicyMutation(
    coordinator,
    async () => "detour-should-not-run",
    (v) => accepted.push(v)
  );
  assert.deepEqual(overlappingDetour, { started: false, busy: true });

  deferredReorder.resolve("reorder-v1");
  await reorderRun;
  assert.equal(coordinator.isBusy(), false);
  assert.equal(coordinator.shouldAcceptRead(preWriteRead), false);

  // Order 2: detour starts first (deferred), concurrent route reorder is rejected
  const deferredDetour = createDeferred();
  const detourRun = executeCoordinatedPolicyMutation(
    coordinator,
    () => deferredDetour.promise,
    (v) => accepted.push(v)
  );
  const overlappingReorder = await executeCoordinatedPolicyMutation(
    coordinator,
    async () => "reorder-should-not-run",
    (v) => accepted.push(v)
  );
  assert.deepEqual(overlappingReorder, { started: false, busy: true });

  deferredDetour.resolve("detour-v2");
  await detourRun;
  assert.deepEqual(accepted, ["reorder-v1", "detour-v2"]);

  // Failed write while optionsStale was already true triggers a recovery deferred refresh
  coordinator.markOptionsStale();
  let recoveryTriggered = 0;
  await assert.rejects(
    executeCoordinatedPolicyMutation(
      coordinator,
      async () => {
        throw new Error("write failed");
      },
      undefined,
      () => {
        recoveryTriggered += 1;
      }
    )
  );
  assert.equal(coordinator.isBusy(), false);
  assert.equal(coordinator.isOptionsStale(), true);
  assert.equal(recoveryTriggered, 1);
});

test("R2 P1-2: coordinated rollback holds lock through post-rollback sync, recovers on HTTP 422, and marks draft stale on sync failure", async () => {
  const coordinator = createPolicyMutationCoordinator();
  let currentDraft = "pre-rollback";

  // 1) Rollback + sync holds lock across BOTH phases, blocking concurrent detour save
  const deferredRollback = createDeferred();
  const deferredSync = createDeferred();
  const rbPromise = executeCoordinatedRollback(coordinator, {
    rollbackFn: () => deferredRollback.promise,
    syncPolicyFn: () => deferredSync.promise,
    applyPolicy: (p) => {
      currentDraft = p;
    },
  });
  assert.equal(coordinator.isBusy(), true);
  assert.deepEqual(
    await executeCoordinatedPolicyMutation(coordinator, async () => "detour-during-rollback"),
    { started: false, busy: true }
  );

  deferredRollback.resolve({ ok: true, published: false });
  // Still locked while post-rollback GET /api/policy is pending!
  await Promise.resolve();
  assert.equal(coordinator.isBusy(), true);
  assert.deepEqual(
    await executeCoordinatedPolicyMutation(coordinator, async () => "detour-during-sync"),
    { started: false, busy: true }
  );

  deferredSync.resolve("restored-draft-sha1");
  const rbRes = await rbPromise;
  assert.equal(rbRes.started, true);
  assert.equal(rbRes.synced, true);
  assert.equal(currentDraft, "restored-draft-sha1");
  assert.equal(coordinator.isBusy(), false);
  assert.equal(coordinator.isDraftStale(), false);

  // 2) Reverse order: delayed detour write blocks rollback until detour finishes
  const deferredDetour = createDeferred();
  const detourRun = executeCoordinatedPolicyMutation(coordinator, () => deferredDetour.promise);
  const blockedRollback = await executeCoordinatedRollback(coordinator, {
    rollbackFn: async () => ({ ok: true }),
    syncPolicyFn: async () => "should-not-run",
    applyPolicy: () => {},
  });
  assert.deepEqual(blockedRollback, { started: false, busy: true, synced: false });
  deferredDetour.resolve("detour-done");
  await detourRun;

  // 3) HTTP 422 auto-publish failure STILL syncs the restored draft under the lock
  assert.equal(rollbackErrorMayHaveMutatedDraft({ status: 422 }), true);
  assert.equal(rollbackErrorMayHaveMutatedDraft({ status: 404 }), false);
  const err422 = Object.assign(new Error("回滚版本未通过校验，已恢复至草稿区但未发布"), { status: 422 });
  const res422 = await executeCoordinatedRollback(coordinator, {
    rollbackFn: async () => {
      throw err422;
    },
    syncPolicyFn: async () => "restored-draft-after-422",
    applyPolicy: (p) => {
      currentDraft = p;
    },
  });
  assert.equal(res422.started, true);
  assert.equal(res422.synced, true);
  assert.equal(res422.rollbackError, err422);
  assert.equal(currentDraft, "restored-draft-after-422");
  assert.equal(coordinator.isDraftStale(), false);

  // 4) Post-rollback sync failure marks draft & options stale and blocks full-policy writes until retry succeeds
  const resSyncFail = await executeCoordinatedRollback(coordinator, {
    rollbackFn: async () => ({ ok: true, published: false }),
    syncPolicyFn: async () => {
      throw new Error("sync timeout");
    },
    applyPolicy: () => {},
  });
  assert.equal(resSyncFail.started, true);
  assert.equal(resSyncFail.synced, false);
  assert.ok(resSyncFail.syncError instanceof Error);
  assert.equal(coordinator.isBusy(), false);
  assert.equal(coordinator.isDraftStale(), true);
  assert.equal(coordinator.isOptionsStale(), true);

  // Full-policy write is blocked while draftStale is true
  const blockedWrite = await executeCoordinatedPolicyMutation(coordinator, async () => "stale-write");
  assert.deepEqual(blockedWrite, { started: false, draftStale: true });

  // Retry GET /api/policy succeeds -> clears draftStale and optionsStale -> writes resume
  const retryToken = coordinator.beginRead();
  assert.equal(
    coordinator.acceptRead(retryToken, () => {
      currentDraft = "synced-after-retry";
    }),
    true
  );
  assert.equal(coordinator.isDraftStale(), false);
  assert.equal(coordinator.isOptionsStale(), false);
  const resumedWrite = await executeCoordinatedPolicyMutation(coordinator, async () => "ok-after-sync");
  assert.equal(resumedWrite.started, true);
});

test("saving download detour preserves all other policy settings and formats compile feedback", () => {
  const original = makeBasePolicy();
  const updated = buildPolicyWithDownloadDetour(original, DEFAULT_PROXY_GROUP_TAG);

  assert.equal(updated.settings.ruleset_download_detour, DEFAULT_PROXY_GROUP_TAG);
  assert.equal(updated.settings.gh_proxy, "https://mirror.example.test/");
  assert.equal(updated.settings.custom_flag, true);
  assert.equal(original.settings.ruleset_download_detour, "");

  const resetToDirect = buildPolicyWithDownloadDetour(updated, "DIRECT");
  assert.equal(resetToDirect.settings.ruleset_download_detour, "");
  assert.equal(resetToDirect.settings.gh_proxy, "https://mirror.example.test/");

  const okProxy = summarizeDetourSaveResult(
    { compile: { ok: true, errors: [], warnings: [] } },
    AUTO_GROUP_TAG
  );
  assert.equal(okProxy.kind, "ok");
  assert.match(okProxy.message, /自动选择/);
  assert.match(okProxy.message, /sing-box/);

  const okDirect = summarizeDetourSaveResult(
    { compile: { ok: true, errors: [], warnings: [] } },
    ""
  );
  assert.equal(okDirect.kind, "ok");
  assert.match(okDirect.message, /如已配置 gh_proxy/);

  const warnSingleNode = summarizeDetourSaveResult(
    {
      compile: {
        ok: true,
        errors: [],
        warnings: [
          "settings.ruleset_download_detour 指向单个节点，节点不可用时可能阻塞冷启动，建议选择 ♻️ 自动选择 或 🚀 默认代理",
        ],
      },
    },
    "edge"
  );
  assert.equal(warnSingleNode.kind, "warn");
  assert.match(warnSingleNode.message, /冷启动/);

  const compileFail = summarizeDetourSaveResult(
    {
      compile: {
        ok: false,
        errors: ["settings.ruleset_download_detour 必须指向可用策略组或已启用节点"],
        warnings: [],
      },
    },
    "REJECT"
  );
  assert.equal(compileFail.kind, "error");
  assert.match(compileFail.message, /编译错误/);
});

test("gateway .srs status formatting distinguishes hasLive=false, loading vs error, untimed events, legacy_ssh, and failed native reads", () => {
  const loadingLive = formatGatewayRulesetsSummary(null, { hasLive: true });
  assert.equal(loadingLive.loaded, false);
  assert.equal(loadingLive.loadFailed, false);
  assert.equal(loadingLive.liveDetourLabel, "读取中...");

  const loadingUnpublished = formatGatewayRulesetsSummary(null, { hasLive: false });
  assert.equal(loadingUnpublished.liveDetourLabel, "尚未发布");

  const failedLoad = formatGatewayRulesetsSummary(null, { hasLive: true, loadError: "HTTP 502" });
  assert.equal(failedLoad.loaded, false);
  assert.equal(failedLoad.loadFailed, true);
  assert.equal(failedLoad.liveDetourLabel, "读取失败");
  assert.equal(failedLoad.statusLabel, "读取失败");

  const unpublishedLoaded = formatGatewayRulesetsSummary(
    {
      available: true,
      source: "native_agent",
      total_remote_rulesets: 0,
      download_detour: DIRECT_DETOUR_TAG,
      recent_updates: [],
      recent_errors: [],
      last_activity_at: "",
    },
    { hasLive: false }
  );
  assert.equal(unpublishedLoaded.loaded, true);
  assert.equal(unpublishedLoaded.hasLive, false);
  assert.equal(unpublishedLoaded.liveDetourLabel, "尚未发布");
  assert.equal(unpublishedLoaded.isDirectDetour, false);

  const untimedErrors = formatGatewayRulesetsSummary(
    {
      available: true,
      source: "native_agent",
      total_remote_rulesets: 14,
      download_detour: AUTO_GROUP_TAG,
      recent_updates: [],
      recent_errors: [
        {
          tag: "geosite-google",
          status: "error",
          timestamp: "",
          message: "update rule-set [geosite-google] failed: timeout",
        },
      ],
      last_activity_at: "",
    },
    { hasLive: true }
  );
  assert.equal(untimedErrors.hasLogs, true);
  assert.equal(untimedErrors.hasErrors, true);
  assert.equal(untimedErrors.errorCount, 1);
  assert.equal(untimedErrors.activitySummaryText, "最近活动时间未知");
  assert.equal(formatEventTimestamp(""), "时间未知");
  assert.equal(formatEventTimestamp("invalid"), "时间未知");

  const legacySsh = formatGatewayRulesetsSummary(
    {
      available: false,
      source: "legacy_ssh",
      total_remote_rulesets: 10,
      download_detour: "DIRECT",
      recent_updates: [],
      recent_errors: [],
      last_activity_at: "",
    },
    { hasLive: true }
  );
  assert.equal(legacySsh.source, "legacy_ssh");
  assert.equal(legacySsh.liveDetourLabel, DIRECT_DETOUR_TAG);
  assert.equal(legacySsh.unavailableMessage, GATEWAY_LEGACY_SSH_HINT);
  assert.equal(legacySsh.statusTone, "neutral");

  const failedNative = formatGatewayRulesetsSummary(
    {
      available: false,
      source: "unavailable",
      total_remote_rulesets: 10,
      download_detour: AUTO_GROUP_TAG,
      recent_updates: [],
      recent_errors: [],
      last_activity_at: "",
    },
    { hasLive: true }
  );
  assert.equal(failedNative.source, "unavailable");
  assert.equal(failedNative.unavailableMessage, GATEWAY_UNAVAILABLE_HINT);
  assert.notEqual(failedNative.unavailableMessage, legacySsh.unavailableMessage);
  assert.equal(failedNative.statusTone, "warn");
  assert.equal(failedNative.statusLabel, "日志读取失败");
});

test("ruleset index summary handles latest timestamp, neutral proxy badge on uncertain history, and stalled recheck recovery", () => {
  assert.equal(
    pickLatestValidTimestamp("2026-12-15T04:30:00Z", "2026-12-16T08:15:00Z"),
    "2026-12-16T08:15:00Z"
  );
  assert.equal(pickLatestValidTimestamp("not-a-date", "2026-12-16T08:15:00Z"), "2026-12-16T08:15:00Z");
  assert.equal(pickLatestValidTimestamp(null, undefined, ""), null);

  const failedFetch = formatRulesetIndexSummary(null, "HTTP 503");
  assert.equal(failedFetch.loaded, false);
  assert.equal(failedFetch.loadFailed, true);
  assert.equal(failedFetch.state, "error");
  assert.equal(failedFetch.badgeLabel, "读取失败");
  assert.equal(failedFetch.errorMessage, "HTTP 503");

  // First partial failure with proxy configured and last_refresh_via_proxy=false MUST NOT claim "上次成功直连"
  const uncertainProxyHistory = formatRulesetIndexSummary({
    geosite_ready: true,
    surge_ready: false,
    refreshing: false,
    geosite_categories: 1568,
    geosite_domains: 120000,
    geosite_size_bytes: 5000000,
    geosite_updated_at: "2026-12-16T04:30:00Z",
    surge_lists: 0,
    surge_updated_at: null,
    last_error: "Surge 更新失败",
    fetch_proxy_configured: true,
    last_refresh_via_proxy: false,
  });
  assert.equal(uncertainProxyHistory.proxyBadge?.tone, "neutral");
  assert.equal(uncertainProxyHistory.proxyBadge?.label, "已配置拉取代理");

  // Complete successful direct refresh with both timestamps valid and no error
  const completeDirectWithProxy = formatRulesetIndexSummary({
    geosite_ready: true,
    surge_ready: true,
    refreshing: false,
    geosite_categories: 1568,
    geosite_domains: 120000,
    geosite_size_bytes: 5000000,
    geosite_updated_at: "2026-12-16T04:30:00Z",
    surge_lists: 420,
    surge_updated_at: "2026-12-16T04:30:00Z",
    auto_refresh_enabled: false,
    last_error: null,
    fetch_proxy_configured: true,
    last_refresh_via_proxy: false,
  });
  assert.equal(completeDirectWithProxy.proxyBadge?.label, "已配置拉取代理 · 上次直连刷新");
  assert.equal(completeDirectWithProxy.nextRefreshText, "自动刷新已关闭");

  // Complete successful proxy refresh followed by partial failure still accurately qualifies proxy history
  const partialNewerSurge = formatRulesetIndexSummary({
    geosite_ready: true,
    surge_ready: true,
    refreshing: false,
    geosite_categories: 1568,
    geosite_domains: 120000,
    geosite_size_bytes: 5000000,
    geosite_updated_at: "2026-12-15T04:30:00Z",
    surge_lists: 420,
    surge_updated_at: "2026-12-16T09:00:00Z",
    auto_refresh_enabled: true,
    auto_refresh_time: "04:30",
    next_auto_refresh_at: "2026-12-17T04:30:00Z",
    last_error: "geosite.dat 更新失败",
    fetch_proxy_configured: true,
    last_refresh_via_proxy: true,
  });
  assert.equal(partialNewerSurge.state, "warn");
  assert.equal(partialNewerSurge.lastUpdatedAt, "2026-12-16T09:00:00Z");
  assert.equal(partialNewerSurge.proxyBadge?.tone, "accent");
  assert.match(partialNewerSurge.proxyBadge?.label || "", /上次成功经代理/);

  // Stalled recheck surfaces recovery badge instead of permanent spinning state
  const stalledRefresh = formatRulesetIndexSummary(
    {
      geosite_ready: true,
      surge_ready: true,
      refreshing: true,
      geosite_categories: 1568,
      geosite_domains: 120000,
      geosite_size_bytes: 5000000,
      geosite_updated_at: "2026-12-16T04:30:00Z",
      surge_lists: 420,
      surge_updated_at: "2026-12-16T04:30:00Z",
      last_error: null,
    },
    null,
    { recheckStalled: true }
  );
  assert.equal(stalledRefresh.recheckStalled, true);
  assert.equal(stalledRefresh.state, "warn");
  assert.equal(stalledRefresh.badgeLabel, "刷新状态待同步");
});

test("ruleset API client calls hit expected status, refresh, policy, rollback, and reset-draft endpoints", async (t) => {
  const requests = [];
  t.mock.method(globalThis, "fetch", async (path, init = {}) => {
    requests.push({
      method: init.method || "GET",
      path,
      body: init.body ? JSON.parse(init.body) : undefined,
    });
    return Response.json({ ok: true });
  });

  await api.getRulesetsStatus();
  await api.refreshRulesets();
  const nextPolicy = buildPolicyWithDownloadDetour(makeBasePolicy(), AUTO_GROUP_TAG);
  await api.savePolicy(nextPolicy);
  await api.resetDraft();
  await api.rollbackHistory("abc1234", true, false);

  assert.equal(requests.length, 5);
  assert.deepEqual(requests[0], { method: "GET", path: "/api/rulesets/status", body: undefined });
  assert.deepEqual(requests[1], { method: "POST", path: "/api/rulesets/refresh", body: undefined });
  assert.equal(requests[2].method, "PUT");
  assert.equal(requests[2].path, "/api/policy");
  assert.equal(requests[2].body.policy.settings.ruleset_download_detour, AUTO_GROUP_TAG);
  assert.equal(requests[2].body.policy.settings.gh_proxy, "https://mirror.example.test/");
  assert.deepEqual(requests[3], { method: "POST", path: "/api/policy/reset-draft", body: undefined });
  assert.deepEqual(requests[4], {
    method: "POST",
    path: "/api/history/abc1234/rollback",
    body: { auto_publish: true, reload_momo: false },
  });
});

test("R3 P1: rollback (success and HTTP 422) with failed sync and same-status recovery invalidates preview and blocks publish until fresh preview", async () => {
  for (const mode of ["restore_ok", "auto_publish_422"]) {
    const coordinator = createPolicyMutationCoordinator();
    let policyRevision = 1;
    let previewPassed = true;
    let diffDraft = "draft-A";
    let applyCalls = 0;

    // Preview of draft A previously passed
    assert.equal(
      canAuthorizePublish({
        previewPassed,
        hasChanges: true,
        running: false,
        policyBusy: coordinator.isBusy(),
        draftStale: coordinator.isDraftStale(),
      }),
      true
    );

    // Rollback confirmed -> immediately invalidate prior preview and diff before network settles
    previewPassed = false;
    diffDraft = null;

    const rbRes = await executeCoordinatedRollback(coordinator, {
      rollbackFn: async () => {
        if (mode === "auto_publish_422") {
          throw Object.assign(new Error("回滚版本未通过校验，已恢复至草稿区但未发布"), { status: 422 });
        }
        return { ok: true, published: false };
      },
      syncPolicyFn: async () => {
        throw Object.assign(new Error("HTTP 503"), { status: 503 });
      },
      applyPolicy: () => {
        policyRevision += 1;
      },
    });

    assert.equal(rbRes.started, true);
    assert.equal(rbRes.synced, false);
    assert.equal(coordinator.isDraftStale(), true);
    assert.equal(previewPassed, false);
    assert.equal(diffDraft, null);
    // Publish blocked while draftStale is true (even if previewPassed were somehow stale)
    assert.equal(
      canAuthorizePublish({
        previewPassed: true,
        hasChanges: true,
        running: false,
        policyBusy: coordinator.isBusy(),
        draftStale: coordinator.isDraftStale(),
      }),
      false
    );

    // Same-status recovery ("重新同步策略") returns draft B with unchanged dirty/live/sync/gen fields
    const recoverToken = coordinator.beginRead();
    assert.equal(coordinator.isSyncingRead(), true);
    const accepted = coordinator.acceptRead(recoverToken, () => {
      policyRevision += 1;
    });
    coordinator.settleRead(recoverToken);
    assert.equal(accepted, true);
    assert.equal(coordinator.isDraftStale(), false);
    assert.equal(policyRevision, 2);

    // Recovery reloads B's diff while keeping previewPassed=false -> publish STILL blocked
    diffDraft = "draft-B";
    previewPassed = false;
    assert.equal(
      canAuthorizePublish({
        previewPassed,
        hasChanges: true,
        running: false,
        policyBusy: coordinator.isBusy(),
        draftStale: coordinator.isDraftStale(),
      }),
      false
    );
    if (
      canAuthorizePublish({
        previewPassed,
        hasChanges: true,
        running: false,
        policyBusy: coordinator.isBusy(),
        draftStale: coordinator.isDraftStale(),
      })
    ) {
      applyCalls += 1;
    }
    assert.equal(applyCalls, 0);

    // Only after B passes a fresh preview can publish proceed
    previewPassed = true;
    assert.equal(
      canAuthorizePublish({
        previewPassed,
        hasChanges: true,
        running: false,
        policyBusy: coordinator.isBusy(),
        draftStale: coordinator.isDraftStale(),
      }),
      true
    );
  }
});

test("R3 P2-1: accepted policy PUT followed by failed secondary nodes reload is treated as saved without duplicate retry", async () => {
  let putCount = 0;
  let reloadCount = 0;
  const err503 = Object.assign(new Error("HTTP 503"), { status: 503 });

  const outcome = await runSaveWithSecondaryReload({
    saveFn: async () => {
      putCount += 1;
      return { saved: true, value: { policy: makeBasePolicy() } };
    },
    reloadFn: async () => {
      reloadCount += 1;
      throw err503;
    },
  });

  assert.equal(putCount, 1);
  assert.equal(reloadCount, 1);
  assert.equal(outcome.saved, true);
  assert.equal(outcome.reloadOk, false);
  assert.equal(outcome.reloadError, err503);

  // If primary save is rejected/not saved, secondary reload is never attempted
  let secondaryRan = false;
  const rejectedOutcome = await runSaveWithSecondaryReload({
    saveFn: async () => ({ saved: false }),
    reloadFn: async () => {
      secondaryRan = true;
    },
  });
  assert.equal(rejectedOutcome.saved, false);
  assert.equal(secondaryRan, false);
});

test("R3 P2-2: reopened wizard pending first GET + failed exit GET clears syncing immediately so retry surfaces and wins over late first GET", async () => {
  const coordinator = createPolicyMutationCoordinator();
  let currentNodes = ["old-node"];
  let syncError = null;

  // Step 1: Reopened wizard creates & syncs subscription -> marks optionsStale and starts GET #1 (which hangs)
  coordinator.markOptionsStale();
  const hangingGet1 = createDeferred();
  const token1 = coordinator.beginRead();
  assert.equal(coordinator.isSyncingRead(), true);
  assert.equal(coordinator.isOptionsStale(), true);

  // Step 2: User exits wizard ("返回系统设置") -> triggers GET #2, superseding GET #1
  coordinator.markOptionsStale();
  const token2 = coordinator.beginRead();
  assert.equal(coordinator.isSyncingRead(), true);
  assert.equal(coordinator.isLatestRead(token1), false);
  assert.equal(coordinator.isLatestRead(token2), true);

  // Step 3: GET #2 fails with HTTP 503 while GET #1 is STILL hanging indefinitely
  if (coordinator.isLatestRead(token2)) {
    syncError = "HTTP 503";
  }
  coordinator.settleRead(token2);

  // Syncing indicator clears IMMEDIATELY despite superseded hanging GET #1, surfacing Retry right away
  assert.equal(coordinator.isSyncingRead(), false);
  assert.equal(coordinator.isOptionsStale(), true);
  assert.equal(syncError, "HTTP 503");

  // Step 4: User clicks Retry -> GET #3 starts and succeeds with fresh subscription nodes
  const token3 = coordinator.beginRead();
  assert.equal(coordinator.isSyncingRead(), true);
  const accepted3 = coordinator.acceptRead(token3, () => {
    currentNodes = ["old-node", "sub-node-1"];
    syncError = null;
  });
  coordinator.settleRead(token3);

  assert.equal(accepted3, true);
  assert.equal(coordinator.isSyncingRead(), false);
  assert.equal(coordinator.isOptionsStale(), false);
  assert.equal(syncError, null);
  assert.deepEqual(currentNodes, ["old-node", "sub-node-1"]);

  // Step 5: Hanging GET #1 finally resolves later -> completely rejected and does not touch state or syncing
  hangingGet1.resolve(["stale-node"]);
  const lateNodes = await hangingGet1.promise;
  const accepted1 = coordinator.acceptRead(token1, () => {
    currentNodes = lateNodes;
  });
  coordinator.settleRead(token1);
  assert.equal(accepted1, false);
  assert.equal(coordinator.isSyncingRead(), false);
  assert.deepEqual(currentNodes, ["old-node", "sub-node-1"]);
});
