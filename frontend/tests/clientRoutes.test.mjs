import test from "node:test";
import assert from "node:assert/strict";
import { api } from "../src/api/client.ts";
import {
  appendUniqueListToken,
  collectKnownRuleSetTags,
  createDefaultClientRouteForm,
  evaluateClientRouteWriteGuard,
  extractClientRouteSourceOptions,
  formatClientRouteTargetChips,
  getClientRouteMode,
  getClientRouteModeMeta,
  hasClientRouteTargetConditions,
  inspectClientRoutesDraft,
  isValidClientHostname,
  isValidIpOrCidr,
  isValidSingleIp,
  moveClientRoute,
  parseTargetPortsInput,
  readClientRouteForm,
  resolveSourceSelectionTransition,
  splitDelimitedTokens,
  switchClientRouteMode,
  switchClientRouteTargetKind,
  validateAndBuildClientRoute,
} from "../src/utils/clientRoutes.ts";
import {
  hasPermanentRule,
  routeBadge,
  visibleDevices,
} from "../src/utils/deviceCenter.ts";
import {
  areClientsConsistent,
  canAdjustPanelRouting,
  formatRuleSourceBadge,
  getDecisionMeta,
  getGuardedSourceGuidance,
  isClientRouteMatch,
  isClientRoutePrecedingCondition,
  isEditablePanelRuleMatch,
  resolveDiagnosticsPolicyView,
  verifyMatchedPanelRoute,
} from "../src/utils/domainTest.ts";

test("new client route defaults to non_direct and omits unused target fields", () => {
  const form = {
    ...createDefaultClientRouteForm("🇺🇲 美国"),
    tag: "dev-tv",
    sourceIps: "192.168.1.50/32",
    why: "客厅电视走美国代理，保留国内直连",
  };
  assert.equal(form.mode, "non_direct");

  const built = validateAndBuildClientRoute(form, [], null);
  assert.equal(built.ok, true);
  assert.deepEqual(built.rule, {
    tag: "dev-tv",
    enabled: true,
    scope: "non_direct",
    match: {
      source_ip_cidr: ["192.168.1.50/32"],
    },
    to: "🇺🇲 美国",
    why: "客厅电视走美国代理，保留国内直连",
  });
  assert.equal("ip_cidr" in built.rule.match, false);
  assert.equal("port" in built.rule.match, false);
  assert.equal("port_range" in built.rule.match, false);
  assert.equal("network" in built.rule.match, false);
});

test("legacy omitted-scope rule stays omitted when edited without mode switch, and writes scope when switched", () => {
  const legacyRule = {
    tag: "dev-console",
    enabled: true,
    match: { source_ip_cidr: ["192.168.1.60/32"] },
    to: "🇭🇰 香港",
  };

  assert.equal(getClientRouteMode(legacyRule), "all");
  const form = readClientRouteForm(legacyRule);
  assert.equal(form.mode, "all");
  assert.equal(form.preserveOmittedAllScope, true);

  // Editing unrelated fields preserves omitted scope to avoid YAML diff.
  const sameMode = validateAndBuildClientRoute(
    { ...form, why: "游戏主机全流量" },
    [legacyRule],
    0
  );
  assert.equal(sameMode.ok, true);
  assert.equal("scope" in sameMode.rule, false);
  assert.equal(sameMode.rule.why, "游戏主机全流量");

  // Switching to non_direct writes explicit scope: "non_direct".
  const toNonDirectForm = switchClientRouteMode(form, "non_direct");
  assert.equal(toNonDirectForm.preserveOmittedAllScope, false);
  const toNonDirect = validateAndBuildClientRoute(toNonDirectForm, [legacyRule], 0);
  assert.equal(toNonDirect.ok, true);
  assert.equal(toNonDirect.rule.scope, "non_direct");

  // Switching back to all writes explicit scope: "all".
  const backToAllForm = switchClientRouteMode(toNonDirectForm, "all");
  const backToAll = validateAndBuildClientRoute(backToAllForm, [legacyRule], 0);
  assert.equal(backToAll.ok, true);
  assert.equal(backToAll.rule.scope, "all");

  // Creating a brand-new "all" rule writes explicit scope: "all".
  const newAll = validateAndBuildClientRoute(
    {
      ...switchClientRouteMode(createDefaultClientRouteForm("🇭🇰 香港"), "all"),
      tag: "dev-new-all",
      sourceIps: "192.168.1.61",
    },
    [],
    null
  );
  assert.equal(newAll.ok, true);
  assert.equal(newAll.rule.scope, "all");
});

test("conditional mode omits scope, preserves leading-dot domain_suffix and spaced rule_set, clears stale fields on switches, and omits empty fields", () => {
  let form = switchClientRouteMode(
    createDefaultClientRouteForm("🇹🇼 台湾"),
    "conditional"
  );
  form = {
    ...form,
    tag: "tv-netflix",
    sourceIps: "192.168.1.50",
    geosites: "geosite:netflix, openai",
    ruleSets: "Video Sites, custom-stream",
    targetIpCidrs: "198.51.100.0/24",
    targetPorts: "443, 6881-6889",
    targetNetwork: "tcp",
  };

  const builtRuleset = validateAndBuildClientRoute(form, [], null);
  assert.equal(builtRuleset.ok, true);
  assert.equal("scope" in builtRuleset.rule, false);
  assert.deepEqual(builtRuleset.rule.match, {
    source_ip_cidr: ["192.168.1.50"],
    geosite: ["netflix", "openai"],
    rule_set: ["Video Sites", "custom-stream"],
    ip_cidr: ["198.51.100.0/24"],
    port: [443],
    port_range: ["6881:6889"],
    network: "tcp",
  });
  assert.equal("domain" in builtRuleset.rule.match, false);
  assert.equal("domain_suffix" in builtRuleset.rule.match, false);

  // Switch targetKind from ruleset -> domain: clears geosites & ruleSets; preserves leading dot on domain_suffix.
  const domainForm = {
    ...switchClientRouteTargetKind(form, "domain"),
    domainSuffixes: ".netflix.com, stream.example.org",
    domains: "api.example.com",
    targetIpCidrs: "",
    targetPorts: "",
    targetNetwork: "",
  };
  assert.equal(domainForm.geosites, "");
  assert.equal(domainForm.ruleSets, "");

  const builtDomain = validateAndBuildClientRoute(domainForm, [], null);
  assert.equal(builtDomain.ok, true);
  assert.equal("scope" in builtDomain.rule, false);
  assert.deepEqual(builtDomain.rule.match, {
    source_ip_cidr: ["192.168.1.50"],
    domain_suffix: [".netflix.com", "stream.example.org"],
    domain: ["api.example.com"],
  });
  assert.equal("geosite" in builtDomain.rule.match, false);
  assert.equal("rule_set" in builtDomain.rule.match, false);
  assert.equal("ip_cidr" in builtDomain.rule.match, false);
  assert.equal("port" in builtDomain.rule.match, false);
  assert.equal("port_range" in builtDomain.rule.match, false);
  assert.equal("network" in builtDomain.rule.match, false);

  // Switch mode conditional -> non_direct clears all target matchers.
  const nonDirectForm = switchClientRouteMode(domainForm, "non_direct");
  assert.equal(nonDirectForm.domainSuffixes, "");
  assert.equal(nonDirectForm.domains, "");
  const builtNonDirect = validateAndBuildClientRoute(nonDirectForm, [], null);
  assert.equal(builtNonDirect.ok, true);
  assert.equal(builtNonDirect.rule.scope, "non_direct");
  assert.deepEqual(builtNonDirect.rule.match, {
    source_ip_cidr: ["192.168.1.50"],
  });

  // Hand-edited rule with both scope: "non_direct" and target condition reads as conditional and omits scope on save.
  const hybridLegacy = {
    tag: "hybrid-rule",
    scope: "non_direct",
    match: {
      source_ip_cidr: ["192.168.1.50"],
      network: "udp",
      port: [443],
    },
    to: "REJECT",
  };
  assert.equal(getClientRouteMode(hybridLegacy), "conditional");
  const hybridSaved = validateAndBuildClientRoute(
    readClientRouteForm(hybridLegacy),
    [hybridLegacy],
    0
  );
  assert.equal(hybridSaved.ok, true);
  assert.equal("scope" in hybridSaved.rule, false);
  assert.deepEqual(hybridSaved.rule.match, {
    source_ip_cidr: ["192.168.1.50"],
    port: [443],
    network: "udp",
  });
});

test("editing only why preserves match verbatim for leading-dot domain_suffix and spaced rule_set tags", () => {
  const leadingDotRule = {
    tag: "tv-sub-only",
    enabled: true,
    match: {
      source_ip_cidr: ["192.168.1.50/32"],
      domain_suffix: [".netflix.com", "example.org"],
      domain: ["api.example.org"],
    },
    to: "🇹🇼 台湾",
    why: "旧备注",
  };

  const editedDot = validateAndBuildClientRoute(
    { ...readClientRouteForm(leadingDotRule), why: "仅改备注不改匹配语义" },
    [leadingDotRule],
    0
  );
  assert.equal(editedDot.ok, true);
  assert.deepEqual(editedDot.rule.match, leadingDotRule.match);
  assert.equal(editedDot.rule.why, "仅改备注不改匹配语义");

  const spacedRuleSetRule = {
    tag: "tv-video-set",
    enabled: true,
    match: {
      source_ip_cidr: ["192.168.1.50/32"],
      rule_set: ["Video Sites", "My Streaming Group"],
    },
    to: "🇹🇼 台湾",
    why: "旧备注",
  };

  const editedSpaced = validateAndBuildClientRoute(
    { ...readClientRouteForm(spacedRuleSetRule), why: "新备注" },
    [spacedRuleSetRule],
    0
  );
  assert.equal(editedSpaced.ok, true);
  assert.deepEqual(editedSpaced.rule.match, spacedRuleSetRule.match);
  assert.equal(editedSpaced.rule.why, "新备注");

  assert.deepEqual(
    splitDelimitedTokens("Video Sites, geosite-netflix\nCustom AI Group; Video Sites"),
    ["Video Sites", "geosite-netflix", "Custom AI Group"]
  );
  assert.equal(
    appendUniqueListToken("Video Sites", "Custom AI Group", "delimited"),
    "Video Sites, Custom AI Group"
  );
});

test("client route form validation handles invalid domains, hostnames, ports, zero-padded ranges, IPs, and duplicate tags", () => {
  const existing = [
    {
      tag: "tv-main",
      match: { source_ip_cidr: ["192.168.1.50"] },
      to: "🇺🇲 美国",
      scope: "non_direct",
    },
  ];

  // Duplicate tag
  const dup = validateAndBuildClientRoute(
    { ...createDefaultClientRouteForm("🇺🇲 美国"), tag: "tv-main", sourceIps: "192.168.1.51" },
    existing,
    null
  );
  assert.equal(dup.ok, false);

  // Conditional mode with zero target conditions
  const emptyCond = validateAndBuildClientRoute(
    {
      ...switchClientRouteMode(createDefaultClientRouteForm("🇹🇼 台湾"), "conditional"),
      tag: "empty-cond",
      sourceIps: "192.168.1.51",
    },
    existing,
    null
  );
  assert.equal(emptyCond.ok, false);
  assert.match(emptyCond.error, /至少填写一项目标条件/);

  // Domain validation: rejects bare dot, double leading dots, trailing dot, and leading dot on exact domain
  for (const badSuffix of [".", "..netflix.com", "netflix.com.", "https://netflix.com"]) {
    const res = validateAndBuildClientRoute(
      {
        ...switchClientRouteTargetKind(
          switchClientRouteMode(createDefaultClientRouteForm("🇹🇼 台湾"), "conditional"),
          "domain"
        ),
        tag: "bad-suffix",
        sourceIps: "192.168.1.51",
        domainSuffixes: badSuffix,
      },
      existing,
      null
    );
    assert.equal(res.ok, false, `expected invalid domain_suffix: ${badSuffix}`);
  }
  const badExact = validateAndBuildClientRoute(
    {
      ...switchClientRouteTargetKind(
        switchClientRouteMode(createDefaultClientRouteForm("🇹🇼 台湾"), "conditional"),
        "domain"
      ),
      tag: "bad-exact",
      sourceIps: "192.168.1.51",
      domains: ".api.example.com",
    },
    existing,
    null
  );
  assert.equal(badExact.ok, false);

  // Go-aligned hostname validation (P2-C)
  assert.equal(isValidClientHostname("living-room-tv"), true);
  assert.equal(isValidClientHostname("tv_01.lan"), true);
  assert.equal(isValidClientHostname("bad/host"), false);
  const badHost = validateAndBuildClientRoute(
    {
      ...createDefaultClientRouteForm("🇺🇲 美国"),
      tag: "bad-host-rule",
      sourceHostnames: "bad/host",
    },
    existing,
    null
  );
  assert.equal(badHost.ok, false);

  // Invalid port / port ranges vs zero-padded valid port_range (P2-C)
  for (const bad of ["0", "65536", "443:443", "0443:0443", "0000:0443", "000080:0443", "8000:7000", "1:65536", "0443", "abc", "80:"]) {
    const parsed = parseTargetPortsInput(bad);
    assert.equal(parsed.ok, false, `expected invalid port input: ${bad}`);
  }
  const goodPorts = parseTargetPortsInput("80, 443, 0080:0443, 6881:6889, 8000-8080, 443");
  assert.equal(goodPorts.ok, true);
  assert.deepEqual(goodPorts.ports, [80, 443]);
  assert.deepEqual(goodPorts.portRanges, ["80:443", "6881:6889", "8000:8080"]);

  // Round-trip Go-valid zero-padded port_range normalizes cleanly on read & re-save
  const paddedRangeRule = {
    tag: "nas-padded",
    enabled: true,
    match: {
      source_ip_cidr: ["192.168.1.90"],
      port_range: ["0080:0443"],
    },
    to: "DIRECT",
  };
  const paddedForm = readClientRouteForm(paddedRangeRule);
  assert.equal(paddedForm.targetPorts, "80:443");
  const paddedSaved = validateAndBuildClientRoute(paddedForm, [paddedRangeRule], 0);
  assert.equal(paddedSaved.ok, true);
  assert.deepEqual(paddedSaved.rule.match.port_range, ["80:443"]);

  // Invalid target IP / CIDR
  for (const badIp of ["192.168.1.300", "192.168.1.1/33", "2001:db8::/129", "fe80::1%en0", "not-an-ip"]) {
    assert.equal(isValidIpOrCidr(badIp), false, badIp);
  }
  for (const goodIp of ["192.168.1.50", "198.51.100.0/24", "2001:db8::1", "2001:db8::/64"]) {
    assert.equal(isValidIpOrCidr(goodIp), true, goodIp);
  }

  // Standalone port/network conditional rule is accepted
  const portOnly = validateAndBuildClientRoute(
    {
      ...switchClientRouteMode(createDefaultClientRouteForm("DIRECT"), "conditional"),
      tag: "nas-bt",
      sourceIps: "192.168.1.90",
      targetPorts: "6881:6889",
      targetNetwork: "udp",
    },
    existing,
    null
  );
  assert.equal(portOnly.ok, true);
  assert.deepEqual(portOnly.rule.match, {
    source_ip_cidr: ["192.168.1.90"],
    port_range: ["6881:6889"],
    network: "udp",
  });
});

test("malformed compile-error drafts never throw and preserve original rows for YAML recovery (P1-4)", () => {
  // 1. Top-level client_routes is a non-array object
  const nonArrayDraft = { tag: "invalid" };
  const nonArrayInsp = inspectClientRoutesDraft(nonArrayDraft);
  assert.equal(nonArrayInsp.isArray, false);
  assert.equal(nonArrayInsp.hasMalformed, true);
  assert.deepEqual(extractClientRouteSourceOptions(nonArrayDraft), {
    hasEnabledIpRules: false,
    options: [],
    subnetHints: [],
  });
  assert.deepEqual(
    collectKnownRuleSetTags({
      regions: { list: [] },
      scenes: [],
      routes: [],
      client_routes: nonArrayDraft,
      final: "DIRECT",
    }),
    []
  );

  // 2. Non-string source_ip_cidr ([123]) and scalar port (443) in compile-error draft
  const malformedRows = [
    {
      tag: "valid-tv",
      enabled: true,
      scope: "non_direct",
      match: { source_ip_cidr: ["192.168.1.50/32"] },
      to: "🇺🇲 美国",
    },
    {
      tag: "bad-source-ip",
      enabled: true,
      match: { source_ip_cidr: [123] },
      to: "🇺🇲 美国",
    },
    {
      tag: "bad-port-scalar",
      enabled: true,
      match: { source_ip_cidr: ["192.168.1.60/32"], port: 443 },
      to: "🇭🇰 香港",
    },
    {
      tag: 42,
      match: null,
      to: "DIRECT",
    },
  ];

  const insp = inspectClientRoutesDraft(malformedRows);
  assert.equal(insp.isArray, true);
  assert.equal(insp.hasMalformed, true);
  assert.equal(insp.items.length, 4);
  assert.equal(insp.inspections[0].valid, true);
  assert.equal(insp.inspections[1].valid, false);
  assert.match(insp.inspections[1].issues.join("；"), /source_ip_cidr/);
  assert.equal(insp.inspections[2].valid, false);
  assert.match(insp.inspections[2].issues.join("；"), /port/);
  assert.equal(insp.inspections[3].valid, false);

  // Source extraction & chip/form helpers must not throw on malformed items
  const srcOpts = extractClientRouteSourceOptions(malformedRows);
  assert.equal(srcOpts.hasEnabledIpRules, true);
  assert.deepEqual(
    srcOpts.options.map((o) => o.ip),
    ["192.168.1.50", "192.168.1.60"]
  );
  assert.deepEqual(formatClientRouteTargetChips(malformedRows[2].match), []);
  assert.equal(hasClientRouteTargetConditions(malformedRows[2].match), false);
  assert.equal(readClientRouteForm(malformedRows[2]).targetPorts, "");

  // Editing valid row 0 succeeds without crashing on malformed sibling row with numeric tag
  const editedValid = validateAndBuildClientRoute(
    { ...readClientRouteForm(malformedRows[0]), why: "保持其他异常行不动" },
    malformedRows,
    0
  );
  assert.equal(editedValid.ok, true);
});

test("write guard blocks dirty YAML, in-flight saving, and non-array drafts; source transition invalidates stale/in-flight tests (P1-1, P1-2, P1-5)", () => {
  assert.deepEqual(
    evaluateClientRouteWriteGuard({ yamlDirty: true, saving: false, draftNonArray: false }),
    { allowed: false, reason: "yaml_dirty" }
  );
  assert.deepEqual(
    evaluateClientRouteWriteGuard({ yamlDirty: false, saving: true, draftNonArray: false }),
    { allowed: false, reason: "saving" }
  );
  assert.deepEqual(
    evaluateClientRouteWriteGuard({ yamlDirty: false, saving: false, draftNonArray: true }),
    { allowed: false, reason: "malformed_draft" }
  );
  assert.deepEqual(
    evaluateClientRouteWriteGuard({ yamlDirty: false, saving: false, draftNonArray: false }),
    { allowed: true, reason: null }
  );

  // Switching back to global while first request is still in-flight (wasTesting: true, hadResult: false)
  // MUST invalidate old request and immediately retest with empty source_ip.
  assert.deepEqual(
    resolveSourceSelectionTransition({
      nextSelection: "",
      customSentinel: "__custom__",
      domainInput: "netflix.com",
      wasTesting: true,
      hadResult: false,
    }),
    { invalidate: true, shouldRetest: true, nextSourceIp: "" }
  );

  // Switching to custom manual IP invalidates old result/request without prematurely firing a request.
  assert.deepEqual(
    resolveSourceSelectionTransition({
      nextSelection: "__custom__",
      customSentinel: "__custom__",
      domainInput: "netflix.com",
      wasTesting: false,
      hadResult: true,
    }),
    { invalidate: true, shouldRetest: false, nextSourceIp: "" }
  );

  // Switching between presets with an existing result invalidates and retests with new IP.
  assert.deepEqual(
    resolveSourceSelectionTransition({
      nextSelection: "192.168.1.60",
      customSentinel: "__custom__",
      domainInput: "netflix.com",
      wasTesting: false,
      hadResult: true,
    }),
    { invalidate: true, shouldRetest: true, nextSourceIp: "192.168.1.60" }
  );

  // Switching source before any test was started does not fire an unprompted test.
  assert.deepEqual(
    resolveSourceSelectionTransition({
      nextSelection: "192.168.1.50",
      customSentinel: "__custom__",
      domainInput: "netflix.com",
      wasTesting: false,
      hadResult: false,
    }),
    { invalidate: true, shouldRetest: false, nextSourceIp: "192.168.1.50" }
  );
});

test("reorder, target chips, known rule_set tags, and source IP simulation options behave accurately", () => {
  const rules = [
    {
      tag: "tv-video",
      enabled: true,
      match: {
        source_ip_cidr: ["192.168.1.50/32"],
        geosite: ["netflix"],
        network: "tcp",
        port: [443],
      },
      to: "🇹🇼 台湾",
    },
    {
      tag: "tv-default",
      enabled: true,
      scope: "non_direct",
      match: { source_ip_cidr: ["192.168.1.50"] },
      to: "🇺🇲 美国",
    },
    {
      tag: "disabled-rule",
      enabled: false,
      scope: "all",
      match: { source_ip_cidr: ["192.168.1.99"] },
      to: "🇭🇰 香港",
    },
    {
      tag: "subnet-lab",
      enabled: true,
      scope: "all",
      match: { source_ip_cidr: ["192.168.1.0/24"] },
      to: "🇯🇵 日本",
    },
  ];

  // Reorder does not mutate input and respects boundaries
  const movedDown = moveClientRoute(rules, 0, 1);
  assert.equal(movedDown[0].tag, "tv-default");
  assert.equal(movedDown[1].tag, "tv-video");
  assert.equal(rules[0].tag, "tv-video");
  assert.deepEqual(
    moveClientRoute(rules, 0, -1).map((r) => r.tag),
    rules.map((r) => r.tag)
  );

  // Target chips & mode metadata
  assert.equal(hasClientRouteTargetConditions(rules[0].match), true);
  assert.equal(hasClientRouteTargetConditions(rules[1].match), false);
  assert.equal(getClientRouteModeMeta("non_direct").badge, "海外代理");
  assert.equal(getClientRouteModeMeta("non_direct").title, "海外代理");
  assert.equal(getClientRouteModeMeta("all").badge, "全流量");
  assert.equal(getClientRouteModeMeta("all").title, "全流量");
  assert.equal(getClientRouteModeMeta("conditional").badge, "条件分流");
  assert.equal(getClientRouteModeMeta("conditional").title, "按条件分流");
  assert.deepEqual(
    formatClientRouteTargetChips(rules[0].match).map((c) => c.label),
    ["geosite: netflix", "tcp:443"]
  );
  assert.deepEqual(
    formatClientRouteTargetChips({
      domain_suffix: [".example.com"],
      domain: ["api.example.com"],
      ip_cidr: ["198.51.100.0/24"],
      port_range: ["6881:6889"],
    }).map((c) => c.label),
    ["domain: .example.com", "exact: api.example.com", "ip: 198.51.100.0/24", "port: 6881:6889"]
  );

  // Progressive disclosure source IP options
  assert.equal(extractClientRouteSourceOptions([]).hasEnabledIpRules, false);
  assert.equal(extractClientRouteSourceOptions([rules[2]]).hasEnabledIpRules, false);
  assert.equal(
    extractClientRouteSourceOptions([
      { tag: "mac-only", match: { source_mac_address: ["aa:bb:cc:dd:ee:ff"] }, to: "DIRECT" },
    ]).hasEnabledIpRules,
    false
  );

  const summary = extractClientRouteSourceOptions(rules);
  assert.equal(summary.hasEnabledIpRules, true);
  assert.deepEqual(summary.options, [
    {
      ip: "192.168.1.50",
      label: "tv-video · tv-default (192.168.1.50)",
      tags: ["tv-video", "tv-default"],
    },
  ]);
  assert.deepEqual(summary.subnetHints, ["192.168.1.0/24"]);

  // Single IP validation matches backend TestDomainWithSource contract
  assert.equal(isValidSingleIp("192.168.1.50"), true);
  assert.equal(isValidSingleIp("2001:db8::50"), true);
  assert.equal(isValidSingleIp("192.168.1.50/32"), false);
  assert.equal(isValidSingleIp("192.168.1.50:443"), false);
  assert.equal(isValidSingleIp("fe80::1%en0"), false);

  // Collect known rule_set tags skips disabled client routes
  const tags = collectKnownRuleSetTags({
    regions: { list: [] },
    scenes: [],
    routes: [
      { geosite: "cn", to: "DIRECT" },
      { geoip: "cn", to: "DIRECT" },
      { tag: "Video Sites", domain_suffix: ["example.com"], to: "DIRECT" },
    ],
    route: { rule_set: [{ tag: "native-rs" }] },
    dns: { rule_set: [{ tag: "dns-rs" }] },
    client_routes: [
      { tag: "c1", enabled: true, match: { source_ip_cidr: ["192.168.1.50"], geosite: ["netflix"] }, to: "🇹🇼 台湾" },
      { tag: "c2", enabled: false, match: { source_ip_cidr: ["192.168.1.51"], geosite: ["hulu"] }, to: "🇺🇲 美国" },
    ],
    final: "DIRECT",
  });
  assert.deepEqual(tags, [
    "geosite-cn",
    "geoip-cn",
    "Video Sites",
    "native-rs",
    "dns-rs",
    "geosite-netflix",
  ]);
});

test("api.testDomain sends source_ip only when non-empty", async (t) => {
  const bodies = [];
  t.mock.method(globalThis, "fetch", async (_path, init) => {
    bodies.push(JSON.parse(init.body));
    return Response.json({
      query: "netflix.com",
      domain: "netflix.com",
      matched_rule: null,
      target: "🇺🇲 美国",
      chain: ["🇺🇲 美国"],
      default_exit: "🇺🇲 美国",
      is_final_fallback: false,
      match_confidence: "exact",
      match_detail: "",
      per_client: {},
      available_inline_groups: [],
    });
  });

  await api.testDomain("netflix.com");
  await api.testDomain("netflix.com", "   ");
  await api.testDomain("netflix.com", " 192.168.1.50 ");

  assert.deepEqual(bodies, [
    { query: "netflix.com" },
    { query: "netflix.com" },
    { query: "netflix.com", source_ip: "192.168.1.50" },
  ]);
});

test("device center formats all 4 permanent_scope states, legacy compat, and fixed filter accurately", () => {
  const devNonDirect = {
    name: "客厅 Apple TV",
    kind: "device",
    ip: "192.168.1.50",
    online: true,
    connections: 12,
    download: 1000,
    upload: 200,
    permanent_outbound: "🇺🇲 美国",
    permanent_scope: "non_direct",
    permanent_rule_count: 2,
  };
  const devAll = {
    name: "书房 PS5",
    kind: "device",
    ip: "192.168.1.60",
    online: true,
    connections: 5,
    download: 500,
    upload: 100,
    permanent_outbound: "🇭🇰 香港",
    permanent_scope: "all",
    permanent_rule_count: 1,
  };
  const devConditional = {
    name: "卧室平板",
    kind: "device",
    ip: "192.168.1.70",
    online: true,
    connections: 3,
    download: 300,
    upload: 50,
    permanent_scope: "conditional",
    permanent_rule_count: 2,
  };
  const devLegacy = {
    name: "旧接口终端",
    kind: "device",
    ip: "192.168.1.80",
    online: false,
    connections: 0,
    download: 0,
    upload: 0,
    permanent_outbound: "🇯🇵 日本",
  };
  const devDefault = {
    name: "普通手机",
    kind: "device",
    ip: "192.168.1.90",
    online: true,
    connections: 8,
    download: 200,
    upload: 40,
    permanent_scope: "",
    permanent_rule_count: 0,
  };

  assert.deepEqual(routeBadge(devNonDirect), {
    kind: "fixed",
    scope: "non_direct",
    label: "海外代理 → 🇺🇲 美国",
    extra: "共 2 条",
    count: 2,
  });
  assert.deepEqual(routeBadge(devAll), {
    kind: "fixed",
    scope: "all",
    label: "全流量 → 🇭🇰 香港",
    extra: "",
    count: 1,
  });
  assert.deepEqual(routeBadge(devConditional), {
    kind: "conditional",
    scope: "conditional",
    label: "条件分流 · 2 条",
    extra: "",
    count: 2,
  });
  assert.deepEqual(routeBadge(devLegacy), {
    kind: "fixed",
    scope: "all",
    label: "全流量 → 🇯🇵 日本",
    extra: "",
    count: 1,
  });
  assert.deepEqual(routeBadge(devDefault), {
    kind: "default",
    scope: "",
    label: "默认",
    extra: "",
    count: 0,
  });

  assert.equal(hasPermanentRule(devConditional), true);
  assert.equal(hasPermanentRule(devLegacy), true);
  assert.equal(hasPermanentRule(devDefault), false);

  const all = [devNonDirect, devAll, devConditional, devLegacy, devDefault];
  const fixedOnly = visibleDevices(all, "fixed", "name", "");
  assert.deepEqual(
    fixedOnly.map((d) => d.ip).sort(),
    ["192.168.1.50", "192.168.1.60", "192.168.1.70", "192.168.1.80"]
  );
  assert.deepEqual(
    visibleDevices(all, "fixed", "name", "条件分流").map((d) => d.ip),
    ["192.168.1.70"]
  );
  assert.deepEqual(
    visibleDevices(all, "fixed", "name", "海外代理").map((d) => d.ip),
    ["192.168.1.50"]
  );
});

test("domain test protects client_route index === -1 and never marks client_route as three-way consistent (P2-A)", () => {
  const clientMatch = {
    index: -1,
    source: "builtin",
    source_index: -1,
    kind: "client_route",
    ident: "rule_set: geosite-netflix",
    to: "🇹🇼 台湾",
    why: "",
    type: "rule_set",
    value: "geosite-netflix",
    note: "",
  };
  const sameExitClients = {
    singbox: { target: "🇹🇼 台湾", exit: "🇹🇼 台湾", chain: ["🇹🇼 台湾"], status: "ok", note: "", warn: "" },
    clash: { target: "📺 流媒体", exit: "🇹🇼 台湾", chain: ["📺 流媒体", "🇹🇼 台湾"], status: "ok", note: "" },
    surge: { target: "📺 流媒体", exit: "🇹🇼 台湾", chain: ["📺 流媒体", "🇹🇼 台湾"], status: "ok", note: "" },
  };
  const response = {
    query: "netflix.com",
    domain: "netflix.com",
    decision: "matched",
    matched_rule: clientMatch,
    target: "🇹🇼 台湾",
    chain: ["🇹🇼 台湾"],
    default_exit: "🇹🇼 台湾",
    is_final_fallback: false,
    match_confidence: "geosite_exact",
    match_detail: "rule_set:geosite-netflix",
    index_backed: true,
    clients: sameExitClients,
    per_client: sameExitClients,
    preceding_conditions: {
      count: 0,
      first_source: "",
      first_source_index: -1,
      first_reason: "",
      reasons: [],
    },
  };

  assert.equal(isClientRouteMatch(clientMatch), true);
  assert.equal(isEditablePanelRuleMatch(clientMatch), false);
  assert.equal(canAdjustPanelRouting(response), false);
  // Even when all three clients share the same exit, Clash/Surge never evaluate client_routes.
  assert.equal(areClientsConsistent(response), false);

  const verified = verifyMatchedPanelRoute(
    [{ geosite: "cn", to: "DIRECT" }],
    clientMatch,
    "netflix.com"
  );
  assert.equal(verified.ok, false);
  assert.equal(verified.reason, "non_panel");

  const badge = formatRuleSourceBadge(clientMatch);
  assert.equal(badge, "设备分流");
  assert.equal(badge.includes("#0"), false);
  assert.equal(badge.includes("-1"), false);

  const meta = getDecisionMeta(response);
  assert.equal(meta.sourceBadge, "设备分流");
  assert.equal(meta.isEditablePanelMatch, false);
  assert.equal(meta.canAdjustPanel, false);

  const guidance = getGuardedSourceGuidance(response);
  assert.equal(guidance.showYamlAction, false);
  assert.equal(guidance.sourceLabel, "设备分流");
  assert.match(guidance.bannerText, /设备分流/);

  const diagView = resolveDiagnosticsPolicyView(response);
  assert.match(diagView.main, /^设备分流 rule_set: geosite-netflix → 预计出口 🇹🇼 台湾$/);
  assert.equal(diagView.main.includes("#0"), false);

  // Preceding device condition in uncertain response guides to client routes
  const uncertainDevice = {
    query: "unknown.example.com",
    domain: "unknown.example.com",
    decision: "uncertain",
    matched_rule: null,
    target: "",
    chain: [],
    default_exit: "",
    is_final_fallback: false,
    preceding_conditions: {
      count: 1,
      first_source: "builtin",
      first_source_index: -1,
      first_reason: "设备分流 含非域名或未展开条件（source_ip_cidr）",
      reasons: ["设备分流 含非域名或未展开条件（source_ip_cidr）"],
    },
  };
  assert.equal(isClientRoutePrecedingCondition(uncertainDevice), true);
  assert.equal(getGuardedSourceGuidance(uncertainDevice).sourceLabel, "设备分流条件");
});
