import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import {
  createMainEntranceState,
  resolveMainContentClassName,
  resolveMainEntranceAnimation,
  resolveOverviewKpiCardClassName,
} from "../src/utils/startup.ts";
import {
  awaitPrewarmWithinBudget,
  canApplyRuntimePrewarm,
  createRuntimeModeCoordinator,
  resolveInitialRuntimePrewarmKind,
  RUNTIME_PREWARM_WAIT_MS,
  runtimeModeFromOverview,
} from "../src/utils/runtimePrewarm.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const srcRoot = resolve(__dirname, "../src");

function readSrc(rel) {
  return readFileSync(resolve(srcRoot, rel), "utf8");
}

function createFakeTimerEnv() {
  let nextId = 1;
  const pending = new Map();
  return {
    env: {
      setTimeout(fn, ms) {
        const id = nextId++;
        pending.set(id, { fn, ms });
        return id;
      },
      clearTimeout(id) {
        pending.delete(id);
      },
    },
    pendingCount: () => pending.size,
    pendingTimers: () => Array.from(pending.values()),
    flushNext() {
      const first = pending.entries().next();
      if (first.done) return false;
      const [id, entry] = first.value;
      pending.delete(id);
      entry.fn();
      return true;
    },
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

function extractClassTokenSets(source) {
  const sets = [];
  for (const m of source.matchAll(/className\s*=\s*(?:"([^"]*)"|'([^']*)'|\{`([^`]*)`\})/g)) {
    const raw = (m[1] ?? m[2] ?? m[3] ?? "").replace(/\$\{[^}]*\}/g, " ");
    const tokens = new Set(raw.split(/\s+/).filter(Boolean));
    if (tokens.size > 0) sets.push(tokens);
  }
  return sets;
}

function hasElementWithClasses(source, requiredTokens, forbiddenTokens = []) {
  return extractClassTokenSets(source).some(
    (tokens) =>
      requiredTokens.every((t) => tokens.has(t)) &&
      forbiddenTokens.every((t) => !tokens.has(t))
  );
}

test("initial main-shell mount suppresses entrance animations across same-tab re-renders and re-enables them on tab switches", () => {
  const state = createMainEntranceState();

  // While loading / wizard / dashboard is active, main shell is not visible yet.
  assert.equal(resolveMainEntranceAnimation(state, "overview", false), false);
  assert.equal(state.initialTab, null);

  // First visible main-shell mount (including React StrictMode double-render & late updates) stays non-animated.
  assert.equal(resolveMainEntranceAnimation(state, "overview", true), false);
  assert.equal(resolveMainEntranceAnimation(state, "overview", true), false);
  assert.equal(resolveMainEntranceAnimation(state, "overview", true), false);
  assert.equal(resolveMainContentClassName(false), undefined);
  assert.equal(
    resolveOverviewKpiCardClassName("pp-card pg-spotlight-card p-3.5", false),
    "pp-card pg-spotlight-card p-3.5"
  );

  // Switching to another tab enables entrance animations for all subsequent tab transitions.
  assert.equal(resolveMainEntranceAnimation(state, "rules", true), true);
  assert.equal(resolveMainEntranceAnimation(state, "rules", true), true);
  assert.equal(resolveMainContentClassName(true), "pg-page-enter");
  assert.equal(
    resolveOverviewKpiCardClassName("pp-card pg-spotlight-card p-3.5", true),
    "pp-card pg-spotlight-card p-3.5 pg-kpi-stagger"
  );

  // Returning to the initial tab preserves entrance animations.
  assert.equal(resolveMainEntranceAnimation(state, "overview", true), true);
});

test("App.tsx and Overview.tsx wire initial mount entrance animation gating without hardcoded opacity-0 flashes", () => {
  const app = readSrc("App.tsx");
  assert.match(app, /resolveMainEntranceAnimation\(/);
  assert.match(app, /<div key=\{tab\} className=\{resolveMainContentClassName\(animateMainEntrance\)\}>/);
  assert.match(app, /animateEntrance=\{animateMainEntrance\}/);
  assert.doesNotMatch(app, /<div key=\{tab\} className="pg-page-enter">/);

  const overview = readSrc("pages/Overview.tsx");
  assert.doesNotMatch(overview, /className="[^"]*pg-kpi-stagger[^"]*"/);
  const kpiMatches = overview.match(/resolveOverviewKpiCardClassName\(/g) || [];
  assert.equal(kpiMatches.length, 4, "All 4 Overview KPI cards must gate pg-kpi-stagger via resolveOverviewKpiCardClassName");
});

test("initial runtime prewarm routing and eligibility guards respect dashboard, setup wizard, client_only, and unconfigured gateways", () => {
  assert.equal(resolveInitialRuntimePrewarmKind("overview"), "overview");
  assert.equal(resolveInitialRuntimePrewarmKind("dashboard"), "none");
  assert.equal(resolveInitialRuntimePrewarmKind("rules"), "mode");
  assert.equal(resolveInitialRuntimePrewarmKind("nodes"), "mode");
  assert.equal(resolveInitialRuntimePrewarmKind("settings"), "mode");

  assert.equal(
    canApplyRuntimePrewarm({
      needsSetup: false,
      deploymentMode: "gateway",
      gatewayConfigured: true,
      showWizardManual: false,
    }),
    true
  );
  assert.equal(canApplyRuntimePrewarm({ needsSetup: true, deploymentMode: "gateway", gatewayConfigured: true }), false);
  assert.equal(canApplyRuntimePrewarm({ showWizardManual: true, deploymentMode: "gateway", gatewayConfigured: true }), false);
  assert.equal(canApplyRuntimePrewarm({ needsSetup: false, deploymentMode: "client_only", gatewayConfigured: true }), false);
  assert.equal(canApplyRuntimePrewarm({ needsSetup: false, deploymentMode: "gateway", gatewayConfigured: false }), false);

  assert.deepEqual(
    runtimeModeFromOverview({
      clash_mode: "rule",
      online: true,
      deployment_mode: "gateway",
      clash_mode_supported: true,
    }),
    { mode: "rule", supported: true }
  );
  assert.deepEqual(
    runtimeModeFromOverview({
      clash_mode: "rule",
      online: false,
      deployment_mode: "gateway",
      clash_mode_supported: true,
    }),
    { mode: "rule", supported: false }
  );
  assert.deepEqual(
    runtimeModeFromOverview({
      clash_mode: "rule",
      online: true,
      deployment_mode: "client_only",
      clash_mode_supported: true,
    }),
    { mode: "rule", supported: false }
  );
});

test("awaitPrewarmWithinBudget coalesces fast responses, fails fast on error, and never blocks or leaks rejections on timeout", async () => {
  assert.equal(RUNTIME_PREWARM_WAIT_MS, 150);

  // 1. Fast resolution within budget clears timer and returns ok immediately.
  const fastTimers = createFakeTimerEnv();
  const fastDeferred = createDeferred();
  const fastWait = awaitPrewarmWithinBudget(fastDeferred.promise, 150, fastTimers.env);
  assert.equal(fastTimers.pendingCount(), 1);
  assert.equal(fastTimers.pendingTimers()[0].ms, 150);
  fastDeferred.resolve({ ok: true });
  const fastResult = await fastWait;
  assert.deepEqual(fastResult, { status: "ok", value: { ok: true } });
  assert.equal(fastTimers.pendingCount(), 0);

  // 2. Fast rejection fails immediately without waiting for timeout.
  const errTimers = createFakeTimerEnv();
  const errDeferred = createDeferred();
  const errWait = awaitPrewarmWithinBudget(errDeferred.promise, 150, errTimers.env);
  const boom = new Error("gateway offline");
  errDeferred.reject(boom);
  const errResult = await errWait;
  assert.equal(errResult.status, "error");
  assert.equal(errResult.error, boom);
  assert.equal(errTimers.pendingCount(), 0);

  // 3. Slow promise times out at budget; late rejection is safely absorbed without unhandledRejection.
  const slowTimers = createFakeTimerEnv();
  const slowDeferred = createDeferred();
  const slowWait = awaitPrewarmWithinBudget(slowDeferred.promise, 150, slowTimers.env);
  assert.equal(slowTimers.flushNext(), true);
  const slowResult = await slowWait;
  assert.deepEqual(slowResult, { status: "timeout" });

  let unhandled = false;
  const onUnhandled = () => {
    unhandled = true;
  };
  process.on("unhandledRejection", onUnhandled);
  try {
    slowDeferred.reject(new Error("late 2s backend timeout"));
    await new Promise((r) => setImmediate(r));
  } finally {
    process.off("unhandledRejection", onUnhandled);
  }
  assert.equal(unhandled, false, "late prewarm rejection after timeout must not emit unhandledRejection");
});

test("RuntimeModeCoordinator preserves prewarmed mode, skips duplicate initial poll, and guards cancel/switch/unmount races", async () => {
  const modeHistory = [];
  const pendingHistory = [];
  const coordinator = createRuntimeModeCoordinator({
    onModeChange: (m) => modeHistory.push(m),
    onPendingChange: (p) => pendingHistory.push(p),
  });

  // 1. Initial boot on non-overview tab: prewarm runs while enabled is still false.
  coordinator.setEnabled(false);
  const prewarm1 = createDeferred();
  const prewarmPromise = coordinator.runModeLoad(() => prewarm1.promise, { markPrewarm: true });
  assert.equal(coordinator.isPrewarmCurrent(), true);

  // Panel finishes loading (enabled becomes true) while prewarm is still in flight:
  // mode stays preserved and isPrewarmCurrent() stays true so polling skips duplicate immediate fetch.
  coordinator.setEnabled(true);
  assert.equal(coordinator.isPrewarmCurrent(), true);

  // Slow prewarm settles smoothly later and updates mode.
  prewarm1.resolve({ mode: "rule", supported: true });
  await prewarmPromise;
  assert.equal(coordinator.getMode(), "rule");
  assert.equal(modeHistory.at(-1), "rule");

  // 2. Manual mode switch blocks an older in-flight read from overwriting the switched mode.
  const stalePoll = createDeferred();
  const stalePollPromise = coordinator.runModeLoad(() => stalePoll.promise);
  assert.equal(coordinator.isPrewarmCurrent(), false);

  const switchDeferred = createDeferred();
  const switchPromise = coordinator.runModeSwitch("global", () => switchDeferred.promise);
  assert.equal(coordinator.isSwitching(), true);

  // Stale read resolves during switching -> must be ignored.
  stalePoll.resolve({ mode: "direct", supported: true });
  await stalePollPromise;
  assert.equal(coordinator.getMode(), "rule");

  // Switch completes -> mode becomes global and revision advances.
  switchDeferred.resolve({ mode: "global", supported: true });
  const switchOutcome = await switchPromise;
  assert.equal(switchOutcome.started, true);
  assert.equal(coordinator.isSwitching(), false);
  assert.equal(coordinator.getMode(), "global");
  assert.deepEqual(pendingHistory, [true, false]);

  // 3. Cancellation (e.g. client_only / SetupWizard) invalidates in-flight prewarm and clears mode.
  const cancelledPrewarm = createDeferred();
  const cancelledPromise = coordinator.runModeLoad(() => cancelledPrewarm.promise, { markPrewarm: true });
  coordinator.cancelPrewarm();
  assert.equal(coordinator.getMode(), "");
  assert.equal(coordinator.isPrewarmCurrent(), false);
  cancelledPrewarm.resolve({ mode: "rule", supported: true });
  await cancelledPromise;
  assert.equal(coordinator.getMode(), "");

  // 4. Transitioning enabled true -> false clears mode and invalidates in-flight overview load.
  const ovDeferred = createDeferred();
  const ovPromise = coordinator.runOverviewLoad(() => ovDeferred.promise);
  coordinator.setEnabled(false);
  ovDeferred.resolve({
    clash_mode: "direct",
    clash_mode_supported: true,
    online: true,
    deployment_mode: "gateway",
  });
  await ovPromise;
  assert.equal(coordinator.getMode(), "");

  // 5. Transient failure in markPrewarm load clears prewarmVersion so ModeSwitch
  // immediately retries instead of waiting 30s for the next poll interval.
  coordinator.setEnabled(false);
  const failedModePrewarm = createDeferred();
  const failedModePromise = coordinator.runModeLoad(() => failedModePrewarm.promise, { markPrewarm: true });
  assert.equal(coordinator.isPrewarmCurrent(), true);
  failedModePrewarm.reject(new Error("transient 502"));
  const failedModeResult = await failedModePromise;
  assert.equal(failedModeResult, null);
  assert.equal(coordinator.isPrewarmCurrent(), false);
  assert.equal(coordinator.getMode(), "");

  const failedOverviewPrewarm = createDeferred();
  const failedOverviewPromise = coordinator.runOverviewLoad(() => failedOverviewPrewarm.promise, { markPrewarm: true });
  assert.equal(coordinator.isPrewarmCurrent(), true);
  failedOverviewPrewarm.reject(new Error("transient overview timeout"));
  await assert.rejects(failedOverviewPromise, /transient overview timeout/);
  assert.equal(coordinator.isPrewarmCurrent(), false);

  // Stale prewarm failure must never clear a newer active prewarmVersion.
  const stalePrewarm = createDeferred();
  const stalePrewarmPromise = coordinator.runModeLoad(() => stalePrewarm.promise, { markPrewarm: true });
  const newerPrewarm = createDeferred();
  const newerPrewarmPromise = coordinator.runModeLoad(() => newerPrewarm.promise, { markPrewarm: true });
  assert.equal(coordinator.isPrewarmCurrent(), true);
  stalePrewarm.reject(new Error("stale failure"));
  await stalePrewarmPromise;
  assert.equal(coordinator.isPrewarmCurrent(), true, "stale failure must not clear newer prewarmVersion");
  newerPrewarm.resolve({ mode: "direct", supported: true });
  await newerPrewarmPromise;
  assert.equal(coordinator.getMode(), "direct");
  assert.equal(coordinator.isPrewarmCurrent(), true);

  // 6. Unmount suppresses late callbacks.
  const beforeUnmountCount = modeHistory.length;
  coordinator.setEnabled(true);
  const unmountDeferred = createDeferred();
  const unmountPromise = coordinator.runModeLoad(() => unmountDeferred.promise);
  coordinator.setMounted(false);
  unmountDeferred.resolve({ mode: "rule", supported: true });
  await unmountPromise;
  assert.equal(modeHistory.length, beforeUnmountCount);
});

test("RuntimeModeCoordinator notifies ModeSwitch to recover once when an in-flight prewarm fails after mount without looping or racing", async () => {
  // Case A: Non-overview initial prewarm exceeds 150ms soft budget -> ModeSwitch mounts while
  // prewarm is still pending (skips initial refresh and subscribes onPrewarmFailure) -> prewarm
  // rejects late -> triggers exactly one immediate regular refresh() and restores mode.
  {
    const coordinator = createRuntimeModeCoordinator({ onModeChange: () => {} });
    const timers = createFakeTimerEnv();
    const latePrewarm = createDeferred();
    const prewarmPromise = coordinator.runModeLoad(() => latePrewarm.promise, { markPrewarm: true });

    const waitPromise = awaitPrewarmWithinBudget(prewarmPromise, 150, timers.env);
    assert.equal(timers.flushNext(), true);
    const waited = await waitPromise;
    assert.equal(waited.status, "timeout");

    // ModeSwitch effect mounts after soft timeout: prewarm is still current & pending.
    coordinator.setEnabled(true);
    assert.equal(coordinator.isPrewarmCurrent(), true);
    assert.equal(coordinator.isPrewarmPending(), true);

    let recoveryFetches = 0;
    let recoveryPromise = null;
    let recovered = false;
    let unsub = null;
    unsub = coordinator.onPrewarmFailure(() => {
      if (recovered) return;
      recovered = true;
      unsub?.();
      unsub = null;
      recoveryFetches++;
      recoveryPromise = coordinator.runModeLoad(async () => ({ mode: "rule", supported: true }));
    });

    assert.equal(recoveryFetches, 0, "must not fetch while prewarm is still in flight");

    // Late rejection arrives after ModeSwitch mounted.
    latePrewarm.reject(new Error("late 502"));
    await prewarmPromise;
    assert.equal(recoveryFetches, 1, "late prewarm failure must immediately trigger one recovery fetch");
    assert.ok(recoveryPromise, "recovery refresh promise must have been started");
    await recoveryPromise;
    assert.equal(coordinator.getMode(), "rule");
    assert.equal(coordinator.isPrewarmCurrent(), false);
    assert.equal(coordinator.isPrewarmPending(), false);
  }

  // Case B: If the immediate recovery fetch itself fails (regular load without markPrewarm),
  // onPrewarmFailure must NOT fire again (exact recovery count = 1, zero infinite retry loop).
  {
    const coordinator = createRuntimeModeCoordinator({ onModeChange: () => {} });
    const latePrewarm = createDeferred();
    const prewarmPromise = coordinator.runModeLoad(() => latePrewarm.promise, { markPrewarm: true });
    coordinator.setEnabled(true);

    let notifyCount = 0;
    let recoveryFetchCount = 0;
    let recoveryPromise = null;
    const unsub = coordinator.onPrewarmFailure(() => {
      notifyCount++;
      recoveryFetchCount++;
      recoveryPromise = coordinator.runModeLoad(async () => {
        throw new Error("persistent 503");
      });
    });

    latePrewarm.reject(new Error("initial late 502"));
    await prewarmPromise;
    assert.ok(recoveryPromise);
    const recoveryResult = await recoveryPromise;
    assert.equal(recoveryResult, null);
    assert.equal(notifyCount, 1, "non-prewarm recovery failure must not re-trigger onPrewarmFailure");
    assert.equal(recoveryFetchCount, 1, "must perform at most 1 immediate recovery fetch before falling back to 30s polling");
    assert.equal(coordinator.getMode(), "");
    unsub();
  }

  // Case C: Prewarm already failed before ModeSwitch mounted -> isPrewarmCurrent() is false,
  // ModeSwitch runs regular refresh() directly once without double-fetching.
  {
    const coordinator = createRuntimeModeCoordinator({ onModeChange: () => {} });
    const earlyFail = createDeferred();
    const prewarmPromise = coordinator.runModeLoad(() => earlyFail.promise, { markPrewarm: true });
    earlyFail.reject(new Error("early failure before mount"));
    await prewarmPromise;

    coordinator.setEnabled(true);
    assert.equal(coordinator.isPrewarmCurrent(), false);
    assert.equal(coordinator.isPrewarmPending(), false);
    let lateNotify = 0;
    const unsub = coordinator.onPrewarmFailure(() => {
      lateNotify++;
    });
    assert.equal(lateNotify, 0);
    unsub();
  }

  // Case D: Stale prewarm late failure after a newer load or cancelPrewarm() must not notify.
  {
    const coordinator = createRuntimeModeCoordinator({ onModeChange: () => {} });
    const stalePrewarm = createDeferred();
    const stalePromise = coordinator.runModeLoad(() => stalePrewarm.promise, { markPrewarm: true });
    coordinator.setEnabled(true);

    let notifyCount = 0;
    const unsub = coordinator.onPrewarmFailure(() => {
      notifyCount++;
    });

    // Supersede with a newer load.
    const newer = await coordinator.runModeLoad(async () => ({ mode: "direct", supported: true }));
    assert.equal(newer?.mode, "direct");
    stalePrewarm.reject(new Error("stale late rejection"));
    await stalePromise;
    assert.equal(notifyCount, 0, "stale prewarm rejection after newer load must not notify");
    assert.equal(coordinator.getMode(), "direct");

    // Cancelled prewarm rejection must also not notify.
    const cancelledPrewarm = createDeferred();
    const cancelledPromise = coordinator.runModeLoad(() => cancelledPrewarm.promise, { markPrewarm: true });
    coordinator.cancelPrewarm();
    cancelledPrewarm.reject(new Error("cancelled late rejection"));
    await cancelledPromise;
    assert.equal(notifyCount, 0, "cancelled prewarm rejection must not notify");
    unsub();
  }

  // Case E: Late prewarm failure after unmount or after unsubscribe must not notify.
  {
    const coordinator = createRuntimeModeCoordinator({ onModeChange: () => {} });
    const unmountPrewarm = createDeferred();
    const unmountPromise = coordinator.runModeLoad(() => unmountPrewarm.promise, { markPrewarm: true });
    coordinator.setEnabled(true);

    let notifyCount = 0;
    coordinator.onPrewarmFailure(() => {
      notifyCount++;
    });
    coordinator.setMounted(false);
    unmountPrewarm.reject(new Error("late failure after unmount"));
    await unmountPromise;
    assert.equal(notifyCount, 0, "late prewarm rejection after unmount must not notify");

    // Unsubscribed listener must also not notify.
    const coordinator2 = createRuntimeModeCoordinator({ onModeChange: () => {} });
    const unsubPrewarm = createDeferred();
    const unsubPromise = coordinator2.runModeLoad(() => unsubPrewarm.promise, { markPrewarm: true });
    coordinator2.setEnabled(true);
    let unsubNotifyCount = 0;
    const unsub = coordinator2.onPrewarmFailure(() => {
      unsubNotifyCount++;
    });
    unsub();
    unsubPrewarm.reject(new Error("late failure after unsubscribe"));
    await unsubPromise;
    assert.equal(unsubNotifyCount, 0, "unsubscribed listener must not be called");
  }

  // Case F: Late prewarm failure during or after runModeSwitch must not notify.
  {
    const coordinator = createRuntimeModeCoordinator({ onModeChange: () => {} });
    const prewarmDuringSwitch = createDeferred();
    const prewarmPromise = coordinator.runModeLoad(() => prewarmDuringSwitch.promise, { markPrewarm: true });
    coordinator.setEnabled(true);

    let notifyCount = 0;
    const unsub = coordinator.onPrewarmFailure(() => {
      notifyCount++;
    });

    const switchDeferred = createDeferred();
    const switchPromise = coordinator.runModeSwitch("global", () => switchDeferred.promise);
    assert.equal(coordinator.isSwitching(), true);
    prewarmDuringSwitch.reject(new Error("late failure during switch"));
    await prewarmPromise;
    assert.equal(notifyCount, 0, "late prewarm rejection during mode switch must not notify");

    switchDeferred.resolve({ mode: "global", supported: true });
    await switchPromise;
    assert.equal(coordinator.getMode(), "global");

    // Late rejection after switch completes must also not notify.
    const prewarmBeforeSwitch = createDeferred();
    const prewarmPromise2 = coordinator.runModeLoad(() => prewarmBeforeSwitch.promise, { markPrewarm: true });
    const switchOutcome = await coordinator.runModeSwitch("direct", async () => ({
      mode: "direct",
      supported: true,
    }));
    assert.equal(switchOutcome.started, true);
    prewarmBeforeSwitch.reject(new Error("late failure after switch"));
    await prewarmPromise2;
    assert.equal(notifyCount, 0, "late prewarm rejection after mode switch must not notify");
    assert.equal(coordinator.getMode(), "direct");
    unsub();
  }
});

test("App.tsx, ModeSwitch.tsx, and Overview.tsx integrate bounded runtime prewarm handoff while preserving kernel probe and polling", () => {
  const app = readSrc("App.tsx");
  assert.match(app, /resolveInitialRuntimePrewarmKind\(tabRef\.current\)/);
  assert.match(app, /canApplyRuntimePrewarm\(/);
  assert.match(app, /awaitPrewarmWithinBudget\(/);
  assert.match(app, /cancelPrewarm\(\)/);
  assert.match(app, /initialOverviewHandoff=\{initialOverviewHandoff\}/);

  const modeSwitch = readSrc("components/ModeSwitch.tsx");
  assert.match(modeSwitch, /createRuntimeModeCoordinator\(/);
  assert.match(modeSwitch, /if \(!coordinator\.isPrewarmCurrent\(\)\)/);
  assert.match(modeSwitch, /coordinator\.isPrewarmPending\(\)/);
  assert.match(modeSwitch, /coordinator\.onPrewarmFailure\(/);
  assert.match(modeSwitch, /unsubscribePrewarmFailure\?\.\(\)/);
  assert.match(modeSwitch, /window\.setInterval\([\s\S]*30_000/);

  const overview = readSrc("pages/Overview.tsx");
  assert.match(overview, /initialOverviewHandoff\?\.status === "ready"/);
  assert.match(overview, /handoff\.status === "error"/);
  assert.match(overview, /handoff\.promise/);
  assert.match(overview, /refreshGatewayKernel\(generation\)/);
  assert.match(overview, /api\.getFeatures\(\)/);
  assert.match(overview, /Promise\.all\(\[fetchVps\(\), fetchDns\(\)\]\)/);
  assert.match(overview, /window\.setInterval\([\s\S]*15000/);
});

test("Topbar desktop layout uses symmetric 3-column grid so search stays centered with zero shift and zero mobile regression", () => {
  const topbar = readSrc("components/Topbar.tsx");
  const indexCss = readSrc("index.css");

  // Header preserves PR #57 mobile flex + safe-area classes while adopting a single symmetric desktop 3-column grid
  // driven by --pg-topbar-search-max so Tailwind v4 media-query ordering can never override wider breakpoints.
  assert.ok(
    hasElementWithClasses(
      topbar,
      [
        "flex",
        "items-center",
        "justify-between",
        "w-full",
        "max-w-full",
        "pg-topbar",
        "pg-glass-bar",
        "md:grid",
        "md:grid-cols-[minmax(max-content,1fr)_minmax(0,var(--pg-topbar-search-max,18rem))_minmax(max-content,1fr)]",
      ],
      ["h-14", "overflow-x-clip", "overflow-hidden"]
    ),
    "Topbar header must preserve mobile flex/safe-area shell and adopt symmetric responsive desktop 3-column grid"
  );

  // Verify ascending responsive --pg-topbar-search-max cascade in index.css.
  const bpExpectations = [
    ["18rem", /\.pg-topbar\s*\{[^}]*--pg-topbar-search-max:\s*18rem;/],
    ["1024px->18.5rem", /@media\s*\(min-width:\s*1024px\)\s*\{\s*\.pg-topbar\s*\{\s*--pg-topbar-search-max:\s*18\.5rem;/],
    ["1280px->19rem", /@media\s*\(min-width:\s*1280px\)\s*\{\s*\.pg-topbar\s*\{\s*--pg-topbar-search-max:\s*19rem;/],
    ["1536px->22rem", /@media\s*\(min-width:\s*1536px\)\s*\{\s*\.pg-topbar\s*\{\s*--pg-topbar-search-max:\s*22rem;/],
    ["1720px->32rem", /@media\s*\(min-width:\s*1720px\)\s*\{\s*\.pg-topbar\s*\{\s*--pg-topbar-search-max:\s*32rem;/],
    ["1920px->40rem", /@media\s*\(min-width:\s*1920px\)\s*\{\s*\.pg-topbar\s*\{\s*--pg-topbar-search-max:\s*40rem;/],
    ["2100px->42rem", /@media\s*\(min-width:\s*2100px\)\s*\{\s*\.pg-topbar\s*\{\s*--pg-topbar-search-max:\s*42rem;/],
  ];
  let prevIdx = -1;
  for (const [label, regex] of bpExpectations) {
    const match = indexCss.match(regex);
    assert.ok(match && typeof match.index === "number", `index.css must declare ${label} for .pg-topbar`);
    assert.ok(match.index > prevIdx, `index.css breakpoint ${label} must appear in ascending cascade order`);
    prevIdx = match.index;
  }

  // Left brand sits in column 1, left-aligned.
  assert.ok(
    hasElementWithClasses(topbar, [
      "flex",
      "items-center",
      "gap-2",
      "min-w-0",
      "shrink-0",
      "md:col-start-1",
      "md:justify-self-start",
    ]),
    "Topbar brand container must be anchored to md:col-start-1 md:justify-self-start"
  );

  // Search box is centered in column 2 without md:justify-self-start / mx-auto / flex-1 drift,
  // while keeping responsive widescreen max-width caps required by widescreenLayout.test.mjs.
  assert.ok(
    hasElementWithClasses(
      topbar,
      [
        "hidden",
        "md:flex",
        "md:col-start-2",
        "md:justify-self-center",
        "min-w-0",
        "relative",
        "w-full",
        "max-w-md",
        "xl:max-w-lg",
        "2xl:max-w-2xl",
      ],
      ["md:justify-self-start", "mx-auto", "flex-1"]
    ),
    "Topbar search container must be centered in track 2 without md:justify-self-start, mx-auto, or flex-1"
  );

  // Right toolbar keeps mobile ml-auto and pins to column 3 right edge on md+ (even when hideQuickSearch is true).
  assert.ok(
    hasElementWithClasses(topbar, [
      "flex",
      "items-center",
      "min-w-0",
      "shrink-0",
      "ml-auto",
      "md:ml-0",
      "md:col-start-3",
      "md:justify-self-end",
    ]),
    "Topbar right toolbar must pin to md:col-start-3 md:justify-self-end on desktop"
  );
});
