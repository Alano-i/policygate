import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  VISUAL_WRITE_DIRTY_YAML_MESSAGE,
  areClientsConsistent,
  canAdjustPanelRouting,
  countNativeRouteRules,
  evaluateOverrideDomainGuard,
  findRemovableDomainEntry,
  formatMatchEvidenceLabel,
  formatPrecedingSummary,
  formatRuleSourceBadge,
  getDecisionMeta,
  getDisplayChain,
  getGuardedSourceGuidance,
  hasNonDomainMatchers,
  isEditablePanelRuleMatch,
  normalizeMatchDetailText,
  normalizePanelRoutes,
  removeDomainEntryFromPanelRoute,
  resolveDiagnosticsPolicyView,
  resolveDomainDecision,
  resolveGeositeSuggestionAction,
  verifyMatchedPanelRoute,
} from "../src/utils/domainTest.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(__dirname, "../src");

function makeClients(overrides = {}) {
  return {
    singbox: {
      target: "PROXY",
      exit: "PROXY",
      chain: ["PROXY"],
      status: "ok",
      note: "",
      warn: "",
      ...(overrides.singbox || {}),
    },
    clash: {
      target: "PROXY",
      exit: "PROXY",
      chain: ["PROXY"],
      status: "ok",
      note: "",
      ...(overrides.clash || {}),
    },
    surge: {
      target: "PROXY",
      exit: "PROXY",
      chain: ["PROXY"],
      status: "ok",
      note: "",
      ...(overrides.surge || {}),
    },
  };
}

test("resolveDomainDecision and getDecisionMeta handle all 4 finalized decisions", () => {
  const matched = {
    query: "example.com",
    domain: "example.com",
    decision: "matched",
    matched_rule: {
      index: 1,
      source: "panel",
      source_index: 1,
      kind: "geosite",
      ident: "geosite:example",
      to: "PROXY",
      why: "",
    },
    target: "PROXY",
    chain: ["PROXY"],
    default_exit: "PROXY",
    is_final_fallback: false,
    possible_final: "",
    possible_final_chain: [],
    preceding_conditions: { count: 0, first_source: "", first_source_index: -1, first_reason: "", reasons: [] },
    match_confidence: "geosite_exact",
    match_detail: "geosite:example",
    index_backed: true,
    clients: makeClients(),
    per_client: makeClients(),
  };

  assert.equal(resolveDomainDecision(matched), "matched");
  const matchedMeta = getDecisionMeta(matched);
  assert.equal(matchedMeta.isMatched, true);
  assert.equal(matchedMeta.sourceBadge, "面板 #2");
  assert.equal(matchedMeta.isEditablePanelMatch, true);
  assert.equal(matchedMeta.canAdjustPanel, true);
  assert.equal(formatMatchEvidenceLabel(matched), "规则库索引命中");

  const conditional = {
    ...matched,
    decision: "conditional",
    preceding_conditions: {
      count: 2,
      first_source: "native",
      first_source_index: 0,
      first_reason: "原生 #1 含非域名或未展开条件（ip_cidr）",
      reasons: [
        "原生 #1 含非域名或未展开条件（ip_cidr）",
        "原生 #2 含非域名或未展开条件（port）",
      ],
    },
    clients: makeClients({
      singbox: { status: "warn", warn: "原生 #1 含非域名或未展开条件（ip_cidr），可能改变出口" },
    }),
    per_client: makeClients({
      singbox: { status: "warn", warn: "原生 #1 含非域名或未展开条件（ip_cidr），可能改变出口" },
    }),
  };

  assert.equal(resolveDomainDecision(conditional), "conditional");
  const condMeta = getDecisionMeta(conditional);
  assert.equal(condMeta.isConditional, true);
  assert.equal(condMeta.tone, "warning");
  assert.match(formatPrecedingSummary(conditional), /原生 #1.*等 2 条前置条件规则可能先拦截/);
  assert.equal(areClientsConsistent(conditional), false);

  const uncertain = {
    query: "api.example.test",
    domain: "api.example.test",
    decision: "uncertain",
    matched_rule: null,
    target: "",
    chain: [],
    default_exit: "",
    is_final_fallback: false,
    possible_final: "PROXY",
    possible_final_chain: ["PROXY", "US-Auto"],
    preceding_conditions: {
      count: 1,
      first_source: "native",
      first_source_index: 0,
      first_reason: "原生 #1 含非域名或未展开条件（port）",
      reasons: ["原生 #1 含非域名或未展开条件（port）"],
    },
    match_confidence: "unknown",
    match_detail: "原生 #1 含非域名或未展开条件（port），可能改变出口，无法确定是否落入兜底 PROXY",
    clients: makeClients({
      singbox: { target: "", exit: "", chain: [], status: "warn", note: "可能改变出口", warn: "可能改变出口" },
    }),
    per_client: makeClients({
      singbox: { target: "", exit: "", chain: [], status: "warn", note: "可能改变出口", warn: "可能改变出口" },
    }),
  };

  assert.equal(resolveDomainDecision(uncertain), "uncertain");
  const uncMeta = getDecisionMeta(uncertain);
  assert.equal(uncMeta.isUncertain, true);
  assert.equal(uncMeta.isFinal, false);
  assert.equal(uncMeta.canAdjustPanel, false);
  assert.equal(uncMeta.possibleFinal, "PROXY");
  assert.deepEqual(uncMeta.possibleFinalChain, ["PROXY", "US-Auto"]);
  assert.deepEqual(getDisplayChain(uncertain), []);
  assert.equal(areClientsConsistent(uncertain), false);

  const finalRes = {
    query: "fallback.example.test",
    domain: "fallback.example.test",
    decision: "final",
    matched_rule: null,
    target: "PROXY",
    chain: ["PROXY"],
    default_exit: "PROXY",
    is_final_fallback: true,
    possible_final: "",
    possible_final_chain: [],
    preceding_conditions: { count: 0, first_source: "", first_source_index: -1, first_reason: "", reasons: [] },
    match_confidence: "final",
    match_detail: "未命中具体规则，落入兜底 PROXY",
    clients: makeClients(),
    per_client: makeClients(),
  };

  assert.equal(resolveDomainDecision(finalRes), "final");
  const finalMeta = getDecisionMeta(finalRes);
  assert.equal(finalMeta.isFinal, true);
  assert.equal(finalMeta.canAdjustPanel, true);
  assert.deepEqual(getDisplayChain(finalRes), ["PROXY"]);
  assert.equal(areClientsConsistent(finalRes), true);
});

test("source attribution and mis-edit guard block native, overlay, builtin, and index collision", () => {
  const nativeRule = {
    index: -1,
    source: "native",
    source_index: 0,
    kind: "native",
    ident: "domain_suffix: example.test",
    to: "DIRECT",
    why: "",
  };
  assert.equal(isEditablePanelRuleMatch(nativeRule), false);
  assert.equal(formatRuleSourceBadge(nativeRule), "原生 #1");

  // Same-index collision guard: native source_index=0 cannot edit panel routes[0]
  const panelRoutes = [{ tag: "panel-0", domain_suffix: ["other.test"], to: "PROXY" }];
  assert.equal(isEditablePanelRuleMatch(nativeRule), false);
  assert.equal(
    canAdjustPanelRouting({
      decision: "matched",
      matched_rule: nativeRule,
      is_final_fallback: false,
    }),
    false
  );
  // Even if a malformed payload carried source="native" with index=0, guard still rejects it
  assert.equal(
    isEditablePanelRuleMatch({ ...nativeRule, index: 0 }),
    false
  );
  assert.equal(panelRoutes[0].to, "PROXY");

  const panelRule = {
    index: 0,
    source: "panel",
    source_index: 0,
    kind: "inline",
    ident: "panel-0",
    to: "PROXY",
    why: "",
  };
  assert.equal(isEditablePanelRuleMatch(panelRule), true);
  assert.equal(formatRuleSourceBadge(panelRule), "面板 #1");
  assert.equal(
    canAdjustPanelRouting({
      decision: "matched",
      matched_rule: panelRule,
      is_final_fallback: false,
    }),
    true
  );

  const overlayRule = {
    index: -1,
    source: "overlay",
    source_index: 0,
    kind: "overlay",
    ident: "domain: gw.example.test",
    to: "DIRECT",
    why: "",
  };
  assert.equal(isEditablePanelRuleMatch(overlayRule), false);
  assert.equal(formatRuleSourceBadge(overlayRule), "Overlay #1");

  const builtinRule = {
    index: -1,
    source: "builtin",
    source_index: -1,
    kind: "builtin_private",
    ident: "ip_is_private: true",
    to: "DIRECT",
    why: "",
  };
  assert.equal(isEditablePanelRuleMatch(builtinRule), false);
  assert.equal(formatRuleSourceBadge(builtinRule), "内置守卫");
});

test("uncertain payload without decision field is never misclassified as final", () => {
  const uncertainNoDecision = {
    matched_rule: null,
    is_final_fallback: false,
    possible_final: "PROXY",
    target: "",
    chain: [],
    default_exit: "",
  };
  assert.equal(resolveDomainDecision(uncertainNoDecision), "uncertain");
  assert.notEqual(resolveDomainDecision(uncertainNoDecision), "final");
  assert.equal(canAdjustPanelRouting(uncertainNoDecision), false);
});

test("legacy responses without decision or source fields stay backward-compatible", () => {
  const legacyPanelHit = {
    query: "example.org",
    domain: "example.org",
    is_final_fallback: false,
    match_confidence: "exact",
    match_detail: "domain_suffix:example.org",
    matched_rule: {
      index: 2,
      ident: "custom-group",
      kind: "inline",
      to: "DIRECT",
      why: "legacy",
    },
    target: "DIRECT",
    chain: ["DIRECT"],
    default_exit: "DIRECT",
    per_client: makeClients({
      singbox: { exit: "DIRECT", chain: ["DIRECT"] },
      clash: { exit: "DIRECT", chain: ["DIRECT"] },
      surge: { exit: "DIRECT", chain: ["DIRECT"] },
    }),
  };

  assert.equal(resolveDomainDecision(legacyPanelHit), "matched");
  assert.equal(isEditablePanelRuleMatch(legacyPanelHit.matched_rule), true);
  assert.equal(formatRuleSourceBadge(legacyPanelHit.matched_rule), "面板 #3");
  assert.equal(canAdjustPanelRouting(legacyPanelHit), true);
  assert.equal(areClientsConsistent(legacyPanelHit), true);

  const legacyFinal = {
    query: "unknown.example.org",
    domain: "unknown.example.org",
    is_final_fallback: true,
    match_confidence: "final",
    match_detail: "未命中具体规则，落入兜底 PROXY",
    matched_rule: null,
    target: "PROXY",
    chain: ["PROXY"],
    default_exit: "PROXY",
    per_client: makeClients(),
  };

  assert.equal(resolveDomainDecision(legacyFinal), "final");
  assert.equal(canAdjustPanelRouting(legacyFinal), true);
});

test("countNativeRouteRules handles undefined, null, non-array, and populated arrays safely", () => {
  assert.equal(countNativeRouteRules(undefined), 0);
  assert.equal(countNativeRouteRules(null), 0);
  assert.equal(countNativeRouteRules({}), 0);
  assert.equal(countNativeRouteRules({ route: undefined }), 0);
  assert.equal(countNativeRouteRules({ route: { rules: null } }), 0);
  assert.equal(countNativeRouteRules({ route: { rules: "invalid" } }), 0);
  assert.equal(countNativeRouteRules({ route: { rules: [] } }), 0);
  assert.equal(
    countNativeRouteRules({
      route: {
        rules: [{ domain_suffix: ["example.com"], outbound: "DIRECT" }, { port: [53], action: "hijack-dns" }],
      },
    }),
    2
  );
});

test("multi-client divergence detects sing-box native hit vs Clash/Surge panel fallback", () => {
  const diverged = {
    query: "direct.example.test",
    domain: "direct.example.test",
    decision: "matched",
    matched_rule: {
      index: -1,
      source: "native",
      source_index: 0,
      kind: "native",
      ident: "domain_suffix: direct.example.test",
      to: "DIRECT",
      why: "",
    },
    target: "DIRECT",
    chain: ["DIRECT"],
    default_exit: "DIRECT",
    is_final_fallback: false,
    clients: makeClients({
      singbox: { target: "DIRECT", exit: "DIRECT", chain: ["DIRECT"], status: "ok", warn: "" },
      clash: { target: "PROXY", exit: "PROXY", chain: ["PROXY"], status: "ok" },
      surge: { target: "PROXY", exit: "PROXY", chain: ["PROXY"], status: "ok" },
    }),
    per_client: makeClients({
      singbox: { target: "DIRECT", exit: "DIRECT", chain: ["DIRECT"], status: "ok", warn: "" },
      clash: { target: "PROXY", exit: "PROXY", chain: ["PROXY"], status: "ok" },
      surge: { target: "PROXY", exit: "PROXY", chain: ["PROXY"], status: "ok" },
    }),
  };

  assert.equal(areClientsConsistent(diverged), false);
  assert.equal(canAdjustPanelRouting(diverged), false);
  assert.equal(getDecisionMeta(diverged).sourceBadge, "原生 #1");
});

test("normalizePanelRoutes handles omitted, null, non-array, and populated routes safely", () => {
  assert.deepEqual(normalizePanelRoutes(undefined), []);
  assert.deepEqual(normalizePanelRoutes(null), []);
  assert.deepEqual(normalizePanelRoutes({}), []);
  assert.deepEqual(normalizePanelRoutes({ routes: undefined }), []);
  assert.deepEqual(normalizePanelRoutes({ routes: null }), []);
  assert.deepEqual(normalizePanelRoutes({ routes: "invalid" }), []);
  assert.deepEqual(normalizePanelRoutes({ routes: [] }), []);
  const sample = [{ tag: "panel-0", domain_suffix: ["example.com"], to: "DIRECT" }];
  assert.deepEqual(normalizePanelRoutes({ routes: sample }), sample);
});

test("verifyMatchedPanelRoute rejects stale index drift after reorder, edit, or deletion", () => {
  const originalRoutes = [
    { tag: "direct-list", domain_suffix: ["a.example.com"], to: "DIRECT" },
    { tag: "proxy-list", domain_suffix: ["b.example.com"], to: "PROXY" },
    { geosite: "google", to: "PROXY" },
  ];

  const matchedA = {
    index: 0,
    source: "panel",
    source_index: 0,
    kind: "inline",
    ident: "direct-list",
    to: "DIRECT",
    why: "",
    type: "domain_suffix",
    value: "a.example.com",
  };

  // Matches original row cleanly
  const okRes = verifyMatchedPanelRoute(originalRoutes, matchedA, "sub.a.example.com");
  assert.equal(okRes.ok, true);
  assert.equal(okRes.index, 0);
  assert.deepEqual(okRes.matchedEntry, { field: "domain_suffix", value: "a.example.com" });

  // Geosite match with backend indexed-match detail suffix also verifies cleanly
  const matchedGeo = {
    index: 2,
    source: "panel",
    source_index: 2,
    kind: "geosite",
    ident: "geosite:google",
    to: "PROXY",
    why: "",
    type: "geosite",
    value: "google（geosite.dat 索引命中 suffix:google.com）",
  };
  assert.equal(verifyMatchedPanelRoute(originalRoutes, matchedGeo, "google.com").ok, true);

  // After reordering rows, index 0 now holds proxy-list -> must refuse mutation
  const reordered = [originalRoutes[1], originalRoutes[0], originalRoutes[2]];
  const drifted = verifyMatchedPanelRoute(reordered, matchedA, "sub.a.example.com");
  assert.equal(drifted.ok, false);
  assert.notEqual(drifted.reason, "ok");

  // After deleting all rows -> out_of_bounds
  const emptyCheck = verifyMatchedPanelRoute([], matchedA, "sub.a.example.com");
  assert.equal(emptyCheck.ok, false);
  assert.equal(emptyCheck.reason, "out_of_bounds");

  // After removing domain entry from same tag/exit row -> drifted_matcher
  const mutatedSameTag = [{ tag: "direct-list", domain_suffix: ["other.example.com"], to: "DIRECT" }];
  const matcherDrifted = verifyMatchedPanelRoute(mutatedSameTag, matchedA, "sub.a.example.com");
  assert.equal(matcherDrifted.ok, false);
  assert.equal(matcherDrifted.reason, "drifted_matcher");

  // Non-panel rule is always rejected
  assert.equal(
    verifyMatchedPanelRoute(originalRoutes, { ...matchedA, source: "native" }, "sub.a.example.com").reason,
    "non_panel"
  );
});

test("removeDomainEntryFromPanelRoute preserves multi-condition rows and deletes only pure empty domain rows", () => {
  // Multi-condition row with ip_cidr + port + protocol + single domain_suffix
  const multiRow = {
    tag: "hybrid-rule",
    domain_suffix: ["only.example.com"],
    ip_cidr: ["198.51.100.0/24"],
    port: [443],
    protocol: ["tls"],
    to: "DIRECT",
  };
  assert.equal(hasNonDomainMatchers(multiRow), true);

  const kept = removeDomainEntryFromPanelRoute([multiRow], 0, {
    field: "domain_suffix",
    value: "only.example.com",
  });
  assert.equal(kept.deletedRow, false);
  assert.equal(kept.preservedOtherMatchers, true);
  assert.equal(kept.removedCount, 1);
  assert.equal(kept.routes.length, 1);
  assert.equal("domain_suffix" in kept.routes[0], false);
  assert.deepEqual(kept.routes[0].ip_cidr, ["198.51.100.0/24"]);
  assert.deepEqual(kept.routes[0].port, [443]);
  assert.deepEqual(kept.routes[0].protocol, ["tls"]);

  // Multi-condition row with extra YAML matcher keys (ip_is_private, source_ip_cidr, domain_regex)
  const extraMatcherRow = {
    tag: "extra-matchers",
    domain: ["exact.example.com"],
    ip_is_private: true,
    source_ip_cidr: ["203.0.113.0/24"],
    domain_regex: ["^internal\\."],
    to: "DIRECT",
  };
  const keptExtra = removeDomainEntryFromPanelRoute([extraMatcherRow], 0, {
    field: "domain",
    value: "exact.example.com",
  });
  assert.equal(keptExtra.deletedRow, false);
  assert.equal(keptExtra.preservedOtherMatchers, true);
  assert.equal("domain" in keptExtra.routes[0], false);
  assert.equal(keptExtra.routes[0].ip_is_private, true);
  assert.deepEqual(keptExtra.routes[0].source_ip_cidr, ["203.0.113.0/24"]);
  assert.deepEqual(keptExtra.routes[0].domain_regex, ["^internal\\."]);

  // Row with remaining domain_keyword keeps row when domain_suffix is stripped
  const mixedDomainRow = {
    tag: "mixed-domains",
    domain_suffix: ["only.example.com"],
    domain_keyword: ["internal"],
    to: "DIRECT",
  };
  const keptKeyword = removeDomainEntryFromPanelRoute([mixedDomainRow], 0, {
    field: "domain_suffix",
    value: "only.example.com",
  });
  assert.equal(keptKeyword.deletedRow, false);
  assert.equal("domain_suffix" in keptKeyword.routes[0], false);
  assert.deepEqual(keptKeyword.routes[0].domain_keyword, ["internal"]);

  // Pure single-domain row with no other matchers IS deleted when emptied
  const pureRow = {
    tag: "pure-domain",
    domain_suffix: ["only.example.com"],
    to: "DIRECT",
    why: "note",
  };
  assert.equal(hasNonDomainMatchers(pureRow), false);
  const deleted = removeDomainEntryFromPanelRoute([pureRow], 0, {
    field: "domain_suffix",
    value: "only.example.com",
  });
  assert.equal(deleted.deletedRow, true);
  assert.equal(deleted.preservedOtherMatchers, false);
  assert.equal(deleted.routes.length, 0);

  // Non-domain match (e.g. ip_cidr or domain_regex) offers no removable domain entry
  const ipMatchedRule = {
    index: 0,
    source: "panel",
    source_index: 0,
    kind: "inline",
    ident: "hybrid-rule",
    to: "DIRECT",
    why: "",
    type: "ip_cidr",
    value: "198.51.100.0/24",
  };
  assert.equal(findRemovableDomainEntry(multiRow, "198.51.100.1", ipMatchedRule), null);
  assert.equal(
    findRemovableDomainEntry(extraMatcherRow, "internal.example.test", {
      ...ipMatchedRule,
      type: "domain_regex",
      value: "^internal\\.",
    }),
    null
  );
});

test("evaluateOverrideDomainGuard blocks cross-domain edits and guarded target domains", () => {
  const panelResultA = {
    domain: "a.example.com",
    decision: "matched",
    matched_rule: {
      index: 0,
      source: "panel",
      source_index: 0,
      kind: "inline",
      ident: "user-a",
      to: "DIRECT",
      why: "",
      type: "domain_suffix",
      value: "a.example.com",
    },
    is_final_fallback: false,
  };

  const nativeResultB = {
    domain: "b.example.com",
    decision: "matched",
    matched_rule: {
      index: -1,
      source: "native",
      source_index: 0,
      kind: "native",
      ident: "domain_suffix: b.example.com",
      to: "DIRECT",
      why: "",
    },
    is_final_fallback: false,
  };

  const overlayResultB = {
    ...nativeResultB,
    matched_rule: { ...nativeResultB.matched_rule, source: "overlay" },
  };
  const builtinResultB = {
    ...nativeResultB,
    matched_rule: { ...nativeResultB.matched_rule, source: "builtin" },
  };
  const uncertainResultB = {
    domain: "b.example.com",
    decision: "uncertain",
    matched_rule: null,
    is_final_fallback: false,
    possible_final: "PROXY",
  };

  // Same domain in migrate_inline -> allowed & removal allowed
  const sameMigrate = evaluateOverrideDomainGuard({
    scope: "migrate_inline",
    testedResult: panelResultA,
    editedDomain: "a.example.com",
    matchType: "domain_suffix",
    matchedEntry: { field: "domain_suffix", value: "a.example.com" },
  });
  assert.equal(sameMigrate.allowed, true);
  assert.equal(sameMigrate.allowMigrateRemoval, true);

  // Changing A -> B in migrate_inline MUST block both write and removal of A (even if B is panel or native)
  for (const hint of [nativeResultB, overlayResultB, builtinResultB, uncertainResultB, null]) {
    const changedMigrate = evaluateOverrideDomainGuard({
      scope: "migrate_inline",
      testedResult: panelResultA,
      editedDomain: "b.example.com",
      matchType: "domain_suffix",
      matchedEntry: { field: "domain_suffix", value: "a.example.com" },
      hintResult: hint,
    });
    assert.equal(changedMigrate.allowed, false);
    assert.equal(changedMigrate.allowMigrateRemoval, false);
    assert.equal(changedMigrate.reason, "domain_changed_in_migrate");
  }

  // Changing A -> guarded B in override_domain MUST block write
  for (const guardedHint of [nativeResultB, overlayResultB, builtinResultB, uncertainResultB]) {
    const blockedOverride = evaluateOverrideDomainGuard({
      scope: "override_domain",
      testedResult: panelResultA,
      editedDomain: "b.example.com",
      matchType: "domain_suffix",
      hintResult: guardedHint,
    });
    assert.equal(blockedOverride.allowed, false);
    assert.equal(blockedOverride.reason, "guarded_target_domain");
  }

  // Unrelated unverified domain B in override_domain -> blocked
  const unrelatedOverride = evaluateOverrideDomainGuard({
    scope: "override_domain",
    testedResult: panelResultA,
    editedDomain: "b.example.com",
    matchType: "domain_suffix",
    hintResult: {
      domain: "b.example.com",
      decision: "final",
      matched_rule: null,
      is_final_fallback: true,
    },
  });
  assert.equal(unrelatedOverride.allowed, false);
  assert.equal(unrelatedOverride.reason, "domain_mismatch");

  // Parent-domain promotion (sub.example.com -> example.com) checks hint verification & guard
  const subResult = {
    domain: "sub.example.com",
    decision: "final",
    matched_rule: null,
    is_final_fallback: true,
  };
  assert.equal(
    evaluateOverrideDomainGuard({
      scope: "override_domain",
      testedResult: subResult,
      editedDomain: "example.com",
      matchType: "domain_suffix",
      hintLoading: true,
    }).reason,
    "verifying_domain"
  );
  assert.equal(
    evaluateOverrideDomainGuard({
      scope: "override_domain",
      testedResult: subResult,
      editedDomain: "example.com",
      matchType: "domain_suffix",
      hintResult: { ...nativeResultB, domain: "example.com" },
    }).reason,
    "guarded_target_domain"
  );
  assert.equal(
    evaluateOverrideDomainGuard({
      scope: "override_domain",
      testedResult: subResult,
      editedDomain: "example.com",
      matchType: "domain_suffix",
      hintResult: {
        domain: "example.com",
        decision: "final",
        matched_rule: null,
        is_final_fallback: true,
      },
    }).allowed,
    true
  );
});

test("resolveGeositeSuggestionAction opens preview instead of jumping to panel row 0 when guarded", () => {
  const inPolicyItem = { category: "google", in_policy: true, route_index: 0 };
  const newItem = { category: "spotify", in_policy: false, route_index: null };

  // Guarded (!canAdjust): MUST open preview even when in_policy && route_index === 0
  assert.deepEqual(resolveGeositeSuggestionAction(inPolicyItem, false), {
    type: "preview",
    category: "google",
  });
  assert.deepEqual(resolveGeositeSuggestionAction(newItem, false), {
    type: "preview",
    category: "spotify",
  });

  // Adjustable (canAdjust === true): jump when in_policy, select for override otherwise
  assert.deepEqual(resolveGeositeSuggestionAction(inPolicyItem, true), {
    type: "jump_panel_row",
    routeIndex: 0,
    category: "google",
  });
  assert.deepEqual(resolveGeositeSuggestionAction(newItem, true), {
    type: "select_for_override",
    category: "spotify",
  });
});

test("getGuardedSourceGuidance reserves YAML action for native rules and explains overlay/builtin accurately", () => {
  const nativeGuidance = getGuardedSourceGuidance({
    decision: "matched",
    matched_rule: { index: -1, source: "native", source_index: 0, kind: "native", ident: "x", to: "DIRECT", why: "" },
  });
  assert.equal(nativeGuidance.showYamlAction, true);
  assert.match(nativeGuidance.bannerText, /草稿已配置/);

  const overlayGuidance = getGuardedSourceGuidance({
    decision: "matched",
    matched_rule: { index: -1, source: "overlay", source_index: 0, kind: "overlay", ident: "x", to: "DIRECT", why: "" },
  });
  assert.equal(overlayGuidance.showYamlAction, false);
  assert.match(overlayGuidance.bannerText, /网关 Overlay/);
  assert.match(overlayGuidance.bannerText, /不在 policy\.yaml/);

  const builtinGuidance = getGuardedSourceGuidance({
    decision: "matched",
    matched_rule: { index: -1, source: "builtin", source_index: -1, kind: "builtin", ident: "x", to: "DIRECT", why: "" },
  });
  assert.equal(builtinGuidance.showYamlAction, false);
  assert.match(builtinGuidance.bannerText, /sing-box 内置守卫规则/);
  assert.match(builtinGuidance.bannerText, /不在 policy\.yaml/);

  const uncertainOverlay = getGuardedSourceGuidance({
    decision: "uncertain",
    matched_rule: null,
    preceding_conditions: { count: 1, first_source: "overlay", first_source_index: 0, first_reason: "x", reasons: ["x"] },
  });
  assert.equal(uncertainOverlay.showYamlAction, false);

  const uncertainNative = getGuardedSourceGuidance({
    decision: "uncertain",
    matched_rule: null,
    preceding_conditions: { count: 1, first_source: "native", first_source_index: 0, first_reason: "x", reasons: ["x"] },
  });
  assert.equal(uncertainNative.showYamlAction, true);

  assert.equal(
    normalizeMatchDetailText("geosite:example（geosite.dat 实测命中 suffix:example.com）"),
    "geosite:example（geosite.dat 索引命中 suffix:example.com）"
  );
  assert.equal(normalizeMatchDetailText("规则库实测"), "规则库索引命中");
  assert.match(VISUAL_WRITE_DIRTY_YAML_MESSAGE, /YAML/);
});

test("resolveDiagnosticsPolicyView prefers resolved chain tail and renders explicit error badge on policy.error", () => {
  const baseMultiHop = {
    query: "app.example.com",
    domain: "app.example.com",
    decision: "matched",
    matched_rule: {
      index: 0,
      source: "panel",
      source_index: 0,
      kind: "geosite",
      ident: "geosite:example",
      to: "web",
      why: "",
    },
    target: "web",
    chain: ["web", "region", "edge"],
    default_exit: "edge",
    is_final_fallback: false,
    match_detail: "geosite:example（geosite.dat 实测命中 suffix:example.com）",
  };

  // Prefers default_exit ("edge") instead of first hop ("web"), and displays full chain
  const viewWithDefaultExit = resolveDiagnosticsPolicyView(baseMultiHop);
  assert.equal(viewWithDefaultExit.hasError, false);
  assert.equal(viewWithDefaultExit.expectedExit, "edge");
  assert.match(viewWithDefaultExit.main, /预计出口 edge$/);
  assert.equal(viewWithDefaultExit.lines[0], "推演链路：web → region → edge");
  assert.match(viewWithDefaultExit.lines[1], /geosite\.dat 索引命中/);

  // Falls back to chain tail ("edge") when default_exit is empty
  const viewWithoutDefaultExit = resolveDiagnosticsPolicyView({
    ...baseMultiHop,
    default_exit: "",
  });
  assert.equal(viewWithoutDefaultExit.expectedExit, "edge");
  assert.match(viewWithoutDefaultExit.main, /预计出口 edge$/);

  // When policy.error is present, explicitly renders unavailable badge and NEVER retains previous hit badge
  const errorView = resolveDiagnosticsPolicyView(baseMultiHop, {
    error: "草稿路由编译失败",
  });
  assert.equal(errorView.hasError, true);
  assert.equal(errorView.badge, "策略推演暂不可用");
  assert.notEqual(errorView.badge, "命中");
  assert.equal(errorView.badgeTone, "critical");
  assert.equal(errorView.main, "草稿路由编译失败");
  assert.equal(errorView.expectedExit, "");
});

test("UI surfaces remove misleading live-measurement copy, draft-active claims, and hover:underline regressions", () => {
  const targets = [
    "utils/domainTest.ts",
    "components/Topbar.tsx",
    "components/DomainDiagnosticsCard.tsx",
    "pages/RulesWorkbench.tsx",
    "pages/DnsManager.tsx",
  ];
  for (const rel of targets) {
    const content = fs.readFileSync(path.join(SRC_DIR, rel), "utf8");
    assert.equal(content.includes("实际路由路径"), false, `${rel} must not contain '实际路由路径'`);
    assert.equal(content.includes("hover:underline"), false, `${rel} must not contain 'hover:underline'`);
    if (rel !== "utils/domainTest.ts") {
      assert.equal(content.includes("规则库实测"), false, `${rel} must not contain '规则库实测'`);
      assert.equal(content.includes("实测命中"), false, `${rel} must not contain '实测命中'`);
    }
  }
  const rulesContent = fs.readFileSync(path.join(SRC_DIR, "pages/RulesWorkbench.tsx"), "utf8");
  assert.equal(
    rulesContent.includes("route.rules</span> 正在生效"),
    false,
    "RulesWorkbench.tsx must not claim unpublished draft route.rules are live"
  );
  assert.equal(
    rulesContent.includes('placeholder="如 bili / spotify / example.com"'),
    true,
    "RulesWorkbench.tsx geosite input must use compliant example.com placeholder"
  );
});
