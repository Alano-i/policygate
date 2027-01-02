import test from "node:test";
import assert from "node:assert/strict";

import {
  createMainEntranceState,
  resolveMainContentClassName,
  resolveMainEntranceAnimation,
  resolveOverviewKpiCardClassName,
} from "../src/utils/startup.ts";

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
