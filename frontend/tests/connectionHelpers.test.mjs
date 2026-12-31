import { test } from "node:test";
import assert from "node:assert/strict";
import {
  CONNECTIONS_DETAIL_MODE_KEY,
  CONN_ROW_SELECTOR,
  DEFAULT_CONNECTION_SORT,
  DRAWER_ELEMENT_SELECTOR,
  ENRICH_BATCH_LIMIT,
  LEGACY_CONNECTIONS_DETAIL_MODE_KEY,
  MODAL_SURFACE_SELECTOR,
  aggregateSourcePills,
  captureDisconnected,
  describeConnection,
  enrichHistory,
  filterConnections,
  fromClosedConnection,
  mergeHistory,
  buildIpDeviceMapFromDevices,
  classifyDrawerOutsideTarget,
  classifyExitNode,
  classifyProtocol,
  computeAggregateSpeeds,
  encodeSortOption,
  findUnenrichedConnectionIds,
  formatClockTime,
  formatConnectionDuration,
  formatDeviceSourceLabel,
  formatFiveTuple,
  formatRuleDisplay,
  getColumnAriaSort,
  getDefaultSortDirection,
  isMeaningfulDeviceName,
  learnIpDevicesFromEnrichment,
  loadDetailModePreference,
  matchesTrafficTypeFilter,
  normalizeIp,
  parseDetailMode,
  parseRuleDisplay,
  parseSortOption,
  pruneAndMergeEnrichment,
  reconcileDrawerSelection,
  reconcileIpDeviceMapFromDevices,
  resolveConnectionSource,
  resolveRenderedConnections,
  saveDetailModePreference,
  shouldAutoFreezeInline,
  shouldCloseDrawerOnOutsideInteraction,
  sortConnections,
  splitConnectionChain,
  toggleConnectionSort,
  toggleTrafficColumnSort,
  transitionInlineFreezeState,
} from "../src/utils/connectionHelpers.ts";

test("buildIpDeviceMapFromDevices caches valid device names and ignores bare-IP self-entries", () => {
  const devices = [
    {
      ip: "192.168.10.88",
      display_name: "Workstation-Mini",
      source: "unifi",
      manual_alias: "",
      manual_note: "",
      unifi_name: "Workstation-Mini",
      unifi_hostname: "workstation-mini",
      mac: "aa:bb:cc:dd:ee:01",
      wg_name: "",
    },
    {
      ip: "192.168.10.42/32",
      display_name: "NAS-Storage",
      source: "manual",
      manual_alias: "NAS-Storage",
      manual_note: "",
      unifi_name: "",
      unifi_hostname: "",
      mac: "",
      wg_name: "",
    },
    {
      ip: "192.168.10.99",
      display_name: "192.168.10.99",
      source: "ip",
      manual_alias: "",
      manual_note: "",
      unifi_name: "",
      unifi_hostname: "",
      mac: "",
      wg_name: "",
    },
    {
      ip: "192.168.10.100",
      display_name: "192.168.10.100",
      source: "unifi",
      manual_alias: "",
      manual_note: "",
      unifi_name: "",
      unifi_hostname: "",
      mac: "",
      wg_name: "",
    },
    {
      ip: "192.168.10.101",
      display_name: "未知",
      source: "unifi",
      manual_alias: "",
      manual_note: "",
      unifi_name: "",
      unifi_hostname: "",
      mac: "",
      wg_name: "",
    },
  ];

  const map = buildIpDeviceMapFromDevices(devices);
  assert.deepEqual(map, {
    "192.168.10.88": { displayName: "Workstation-Mini", source: "unifi" },
    "192.168.10.42": { displayName: "NAS-Storage", source: "manual" },
  });

  // Referential stability when directory refresh returns identical devices
  const sameRef = reconcileIpDeviceMapFromDevices(map, devices);
  assert.equal(sameRef, map);

  // Authoritative refresh removes deleted alias and updates renamed device
  const updated = reconcileIpDeviceMapFromDevices(map, [
    { ...devices[0], display_name: "Workstation-Renamed" },
  ]);
  assert.deepEqual(updated, {
    "192.168.10.88": { displayName: "Workstation-Renamed", source: "unifi" },
  });
});

test("learnIpDevicesFromEnrichment caches non-container devices and never poisons cache with containers or bare IPs", () => {
  const initial = {
    "192.168.10.88": { displayName: "Workstation-Mini", source: "unifi" },
  };

  // No-op when enrichment has only bare IP, unknown, or container attribution
  const unchanged = learnIpDevicesFromEnrichment(initial, {
    c1: {
      source_ip: "192.168.10.77",
      device_name: "192.168.10.77",
      device_source: "ip",
      container_host: "",
      container_name: "",
      container_mode: "",
      display_label: "192.168.10.77",
    },
    c2: {
      source_ip: "192.168.10.78",
      device_name: "未知",
      device_source: "unifi",
      container_host: "",
      container_name: "",
      container_mode: "",
      display_label: "未知",
    },
    c3: {
      source_ip: "192.168.10.103",
      device_name: "CT103",
      device_source: "unifi",
      container_host: "CT103",
      container_name: "tg-bridge",
      container_mode: "bridge",
      display_label: "CT103 · tg-bridge",
    },
  });
  assert.equal(unchanged, initial);

  // Learns newly resolved non-container device name for future frame-1 renders
  const learned = learnIpDevicesFromEnrichment(initial, {
    c4: {
      source_ip: "192.168.10.55",
      device_name: "Phone-Pro",
      device_source: "unifi",
      container_host: "",
      container_name: "",
      container_mode: "",
      display_label: "Phone-Pro",
    },
  });
  assert.notEqual(learned, initial);
  assert.deepEqual(learned["192.168.10.55"], { displayName: "Phone-Pro", source: "unifi" });
  assert.deepEqual(learned["192.168.10.88"], { displayName: "Workstation-Mini", source: "unifi" });

  // Repeat with identical payload returns same reference
  const repeated = learnIpDevicesFromEnrichment(learned, {
    c5: {
      source_ip: "192.168.10.55",
      device_name: "Phone-Pro",
      device_source: "unifi",
      container_host: "",
      container_name: "",
      container_mode: "",
      display_label: "Phone-Pro",
    },
  });
  assert.equal(repeated, learned);
});

test("resolveConnectionSource enforces priority: container > direct enrichment > instant IP cache > bare IP fallback", () => {
  const ipDeviceMap = {
    "192.168.10.88": { displayName: "Workstation-Mini", source: "unifi" },
    "192.168.10.103": { displayName: "CT103-Host", source: "manual" },
  };

  // Priority 3: brand-new unenriched connection from known UniFi IP NEVER flashes bare IP
  const instantKnown = resolveConnectionSource("192.168.10.88", undefined, ipDeviceMap);
  assert.equal(instantKnown.isContainer, false);
  assert.equal(instantKnown.sourceKey, "192.168.10.88");
  assert.equal(instantKnown.sourceLabel, "Workstation-Mini");
  assert.equal(instantKnown.deviceName, "Workstation-Mini");
  assert.equal(instantKnown.deviceSource, "unifi");

  // Priority 2: direct enrichment device name overrides cached name
  const directEnriched = resolveConnectionSource(
    "192.168.10.88",
    {
      source_ip: "192.168.10.88",
      device_name: "Workstation-Alias",
      device_source: "manual",
      container_host: "",
      container_name: "",
      container_mode: "",
      display_label: "Workstation-Alias",
    },
    ipDeviceMap
  );
  assert.equal(directEnriched.sourceLabel, "Workstation-Alias");
  assert.equal(directEnriched.deviceSource, "manual");
  assert.equal(directEnriched.sourceKey, "192.168.10.88");

  // Priority 2 fallback to 3: bare-IP / "未知" enrichment does not mask valid IP cache
  const bareEnr = resolveConnectionSource(
    "192.168.10.88",
    {
      source_ip: "192.168.10.88",
      device_name: "192.168.10.88",
      device_source: "ip",
      container_host: "",
      container_name: "",
      container_mode: "",
      display_label: "192.168.10.88",
    },
    ipDeviceMap
  );
  assert.equal(bareEnr.sourceLabel, "Workstation-Mini");

  // Priority 1: container attribution overrides host device name and sets container sourceKey
  const containerRes = resolveConnectionSource(
    "192.168.10.103",
    {
      source_ip: "192.168.10.103",
      device_name: "CT103-Host",
      device_source: "manual",
      container_host: "CT103",
      container_name: "tg-bridge",
      container_mode: "bridge",
      display_label: "CT103 · tg-bridge",
    },
    ipDeviceMap
  );
  assert.equal(containerRes.isContainer, true);
  assert.equal(containerRes.sourceKey, "container:CT103:tg-bridge");
  assert.equal(containerRes.sourceLabel, "CT103 · tg-bridge");
  assert.equal(containerRes.deviceName, "CT103-Host");
  assert.equal(containerRes.containerMode, "bridge");

  // Priority 4: genuinely unknown IP gracefully falls back to bare IP (and "未知" when empty)
  const unknownIp = resolveConnectionSource("192.168.10.201", undefined, ipDeviceMap);
  assert.equal(unknownIp.sourceKey, "192.168.10.201");
  assert.equal(unknownIp.sourceLabel, "192.168.10.201");
  assert.equal(unknownIp.deviceSource, "ip");

  const emptyIp = resolveConnectionSource("", undefined, ipDeviceMap);
  assert.equal(emptyIp.sourceKey, "未知");
  assert.equal(emptyIp.sourceLabel, "未知");
});

test("aggregateSourcePills keeps known devices unified without duplicate bare-IP chips", () => {
  const pills = aggregateSourcePills([
    { sourceKey: "192.168.10.88", sourceLabel: "Workstation-Mini", isContainer: false, sourceIp: "192.168.10.88" },
    { sourceKey: "192.168.10.88", sourceLabel: "Workstation-Mini", isContainer: false, sourceIp: "192.168.10.88" },
    { sourceKey: "container:CT103:tg-bridge", sourceLabel: "CT103 · tg-bridge", isContainer: true, sourceIp: "192.168.10.103" },
    { sourceKey: "192.168.10.201", sourceLabel: "192.168.10.201", isContainer: false, sourceIp: "192.168.10.201" },
    { sourceKey: "192.168.10.201", sourceLabel: "Late-Resolved", isContainer: false, sourceIp: "192.168.10.201" },
  ]);

  assert.deepEqual(pills, [
    { key: "192.168.10.201", label: "Late-Resolved", isContainer: false, count: 2 },
    { key: "192.168.10.88", label: "Workstation-Mini", isContainer: false, count: 2 },
    { key: "container:CT103:tg-bridge", label: "CT103 · tg-bridge", isContainer: true, count: 1 },
  ]);
});

test("findUnenrichedConnectionIds detects only brand-new IDs outside enrichmentMap and in-flight set", () => {
  const conns = [
    { id: "conn-1" },
    { id: "conn-2" },
    { id: "conn-3" },
    { id: "conn-4" },
    { id: "conn-3" }, // duplicate in snapshot
    { id: "" },
  ];
  const enrichmentMap = { "conn-1": { source_ip: "192.168.10.88" } };
  const inFlight = new Set(["conn-2"]);

  assert.deepEqual(
    findUnenrichedConnectionIds(conns, enrichmentMap, inFlight),
    ["conn-3", "conn-4"]
  );

  // Respects ENRICH_BATCH_LIMIT so connections past the batch cap do not trigger request loops
  const bigBatch = Array.from({ length: ENRICH_BATCH_LIMIT + 5 }, (_, idx) => ({
    id: `c-${idx}`,
  }));
  const enrichedFirstWindow = Object.fromEntries(
    bigBatch.slice(0, ENRICH_BATCH_LIMIT).map((c) => [c.id, {}])
  );
  assert.deepEqual(
    findUnenrichedConnectionIds(bigBatch, enrichedFirstWindow),
    []
  );
});

test("pruneAndMergeEnrichment drops closed connections and merges fresh active enrichment", () => {
  const prev = {
    "c-old": {
      source_ip: "192.168.10.10",
      device_name: "Old",
      device_source: "unifi",
      container_host: "",
      container_name: "",
      container_mode: "",
      display_label: "Old",
    },
    "c-keep": {
      source_ip: "192.168.10.11",
      device_name: "Keep",
      device_source: "unifi",
      container_host: "",
      container_name: "",
      container_mode: "",
      display_label: "Keep",
    },
  };
  const incoming = {
    "c-new": {
      source_ip: "192.168.10.12",
      device_name: "New",
      device_source: "manual",
      container_host: "",
      container_name: "",
      container_mode: "",
      display_label: "New",
    },
    "c-already-closed": {
      source_ip: "192.168.10.13",
      device_name: "Gone",
      device_source: "manual",
      container_host: "",
      container_name: "",
      container_mode: "",
      display_label: "Gone",
    },
  };
  const merged = pruneAndMergeEnrichment(prev, incoming, new Set(["c-keep", "c-new"]));
  assert.deepEqual(Object.keys(merged).sort(), ["c-keep", "c-new"]);
});

test("splitConnectionChain separates exit node pill from intermediate breadcrumbs and classifies direct/proxy/reject", () => {
  // sing-box chains are inner-to-outer [exit, ..., outerGroup]
  const proxyChain = splitConnectionChain([
    "US-CN2-GIA",
    "🇺🇸 美国",
    "🚀 默认代理",
    "🐟 漏网之鱼",
  ]);
  assert.equal(proxyChain.exitNode, "US-CN2-GIA");
  assert.deepEqual(proxyChain.breadcrumbs, ["🐟 漏网之鱼", "🚀 默认代理", "🇺🇸 美国"]);
  assert.deepEqual(proxyChain.fullPath, ["🐟 漏网之鱼", "🚀 默认代理", "🇺🇸 美国", "US-CN2-GIA"]);
  assert.equal(proxyChain.exitKind, "proxy");

  const directChain = splitConnectionChain(["DIRECT", "🎯 全球直连"]);
  assert.equal(directChain.exitNode, "DIRECT");
  assert.deepEqual(directChain.breadcrumbs, ["🎯 全球直连"]);
  assert.equal(directChain.exitKind, "direct");

  const directZhOnly = splitConnectionChain(["🎯 全球直连"]);
  assert.equal(directZhOnly.exitNode, "🎯 全球直连");
  assert.deepEqual(directZhOnly.breadcrumbs, []);
  assert.equal(directZhOnly.exitKind, "direct");

  const rejectChain = splitConnectionChain(["REJECT", "🛑 广告拦截"]);
  assert.equal(rejectChain.exitNode, "REJECT");
  assert.equal(rejectChain.exitKind, "reject");

  const blockChain = splitConnectionChain(["block"]);
  assert.equal(blockChain.exitKind, "reject");

  const emptyChain = splitConnectionChain([]);
  assert.equal(emptyChain.exitNode, "");
  assert.deepEqual(emptyChain.breadcrumbs, []);
  assert.equal(emptyChain.exitKind, "direct");

  assert.equal(classifyExitNode("dns-out"), "direct");
  assert.equal(classifyExitNode("HK-Edge-01"), "proxy");
});

test("matchesTrafficTypeFilter accurately slices all, proxy, and direct traffic", () => {
  assert.equal(matchesTrafficTypeFilter("proxy", "all"), true);
  assert.equal(matchesTrafficTypeFilter("direct", "all"), true);
  assert.equal(matchesTrafficTypeFilter("reject", "all"), true);

  assert.equal(matchesTrafficTypeFilter("proxy", "proxy"), true);
  assert.equal(matchesTrafficTypeFilter("direct", "proxy"), false);
  assert.equal(matchesTrafficTypeFilter("reject", "proxy"), false);

  assert.equal(matchesTrafficTypeFilter("direct", "direct"), true);
  assert.equal(matchesTrafficTypeFilter("proxy", "direct"), false);
  assert.equal(matchesTrafficTypeFilter("reject", "direct"), false);
});

test("utility helpers normalize IPs, aggregate speeds, classify protocol, format rules and 5-tuples", () => {
  assert.equal(normalizeIp(" 192.168.10.88/24 "), "192.168.10.88");
  assert.equal(isMeaningfulDeviceName("Workstation", "192.168.10.88", "unifi"), true);
  assert.equal(isMeaningfulDeviceName("192.168.10.88", "192.168.10.88", "unifi"), false);
  assert.equal(isMeaningfulDeviceName("Workstation", "192.168.10.88", "ip"), false);

  assert.deepEqual(
    computeAggregateSpeeds([
      { down: 1024, up: 256 },
      { down: 2048, up: 512 },
      { down: -10, up: Number.NaN },
    ]),
    { down: 3072, up: 768, total: 3840 }
  );

  assert.deepEqual(classifyProtocol("tcp"), { label: "TCP", kind: "tcp" });
  assert.deepEqual(classifyProtocol("UDP"), { label: "UDP", kind: "udp" });
  assert.deepEqual(classifyProtocol("icmp"), { label: "ICMP", kind: "other" });

  assert.equal(formatDeviceSourceLabel("manual"), "手动别名");
  assert.equal(formatDeviceSourceLabel("unifi"), "UniFi");
  assert.equal(formatDeviceSourceLabel("ikuai"), "爱快");
  assert.equal(formatDeviceSourceLabel("openwrt"), "OpenWrt");
  assert.equal(formatDeviceSourceLabel("asus"), "华硕");
  assert.equal(formatDeviceSourceLabel("wireguard"), "WireGuard");
  assert.equal(formatDeviceSourceLabel("ip"), "");

  assert.equal(formatRuleDisplay("rule_set=geosite-cn => route(DIRECT)"), "geosite-cn");
  assert.deepEqual(parseRuleDisplay("geosite-cn"), { kind: "GEOSITE", value: "cn", isFinal: false });
  assert.deepEqual(parseRuleDisplay("final"), { kind: "FINAL", value: "", isFinal: true });

  assert.equal(
    formatFiveTuple({
      sourceIP: "192.168.10.88",
      sourcePort: "54321",
      destinationIP: "203.0.113.10",
      destinationPort: "443",
    }),
    "192.168.10.88:54321 → 203.0.113.10:443"
  );
  assert.equal(
    formatFiveTuple({
      sourceIP: "2001:db8::8",
      sourcePort: "51000",
      destinationIP: "2001:db8::443",
      destinationPort: "443",
    }),
    "[2001:db8::8]:51000 → [2001:db8::443]:443"
  );
});

test("detail view mode preference defaults to drawer, persists cleanly, and migrates legacy key", () => {
  assert.equal(CONNECTIONS_DETAIL_MODE_KEY, "pg_connections_detail_mode");
  assert.equal(LEGACY_CONNECTIONS_DETAIL_MODE_KEY, "pg_connections_detail_preview_mode");

  assert.equal(parseDetailMode(null), "drawer");
  assert.equal(parseDetailMode(undefined), "drawer");
  assert.equal(parseDetailMode(""), "drawer");
  assert.equal(parseDetailMode("unknown-mode"), "drawer");
  assert.equal(parseDetailMode("drawer"), "drawer");
  assert.equal(parseDetailMode("inline-freeze"), "inline-freeze");

  // Fresh storage defaults to drawer
  const store = new Map();
  const mockStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, v),
    removeItem: (k) => store.delete(k),
  };
  assert.equal(loadDetailModePreference(mockStorage), "drawer");

  // Migrates legacy key into permanent pg_connections_detail_mode
  store.set(LEGACY_CONNECTIONS_DETAIL_MODE_KEY, "inline-freeze");
  assert.equal(loadDetailModePreference(mockStorage), "inline-freeze");
  assert.equal(store.get(CONNECTIONS_DETAIL_MODE_KEY), "inline-freeze");
  assert.equal(store.has(LEGACY_CONNECTIONS_DETAIL_MODE_KEY), false);

  // Saving updates permanent key and cleans legacy key if present
  store.set(LEGACY_CONNECTIONS_DETAIL_MODE_KEY, "inline-freeze");
  saveDetailModePreference(mockStorage, "drawer");
  assert.equal(store.get(CONNECTIONS_DETAIL_MODE_KEY), "drawer");
  assert.equal(store.has(LEGACY_CONNECTIONS_DETAIL_MODE_KEY), false);

  // Primary key takes precedence over legacy key
  store.set(CONNECTIONS_DETAIL_MODE_KEY, "drawer");
  store.set(LEGACY_CONNECTIONS_DETAIL_MODE_KEY, "inline-freeze");
  assert.equal(loadDetailModePreference(mockStorage), "drawer");

  // Resilient to storage exceptions
  const throwingStorage = {
    getItem: () => {
      throw new Error("quota");
    },
    setItem: () => {
      throw new Error("quota");
    },
  };
  assert.equal(loadDetailModePreference(throwingStorage), "drawer");
  assert.doesNotThrow(() => saveDetailModePreference(throwingStorage, "inline-freeze"));
});

test("drawer click-outside classification ignores drawer, modals/ConfirmDialog, and connection rows while closing elsewhere", () => {
  // Direct boolean policy checks
  assert.equal(
    shouldCloseDrawerOnOutsideInteraction({
      isInsideDrawer: true,
      isInsideModal: false,
      isInsideConnRow: false,
      isModalOpen: false,
    }),
    false
  );
  assert.equal(
    shouldCloseDrawerOnOutsideInteraction({
      isInsideDrawer: false,
      isInsideModal: true,
      isInsideConnRow: false,
      isModalOpen: false,
    }),
    false
  );
  assert.equal(
    shouldCloseDrawerOnOutsideInteraction({
      isInsideDrawer: false,
      isInsideModal: false,
      isInsideConnRow: false,
      isModalOpen: true,
    }),
    false
  );
  assert.equal(
    shouldCloseDrawerOnOutsideInteraction({
      isInsideDrawer: false,
      isInsideModal: false,
      isInsideConnRow: true,
      isModalOpen: false,
    }),
    false
  );
  assert.equal(
    shouldCloseDrawerOnOutsideInteraction({
      isInsideDrawer: false,
      isInsideModal: false,
      isInsideConnRow: false,
      isModalOpen: false,
      isPrimaryButton: false,
    }),
    false
  );
  assert.equal(
    shouldCloseDrawerOnOutsideInteraction({
      isInsideDrawer: false,
      isInsideModal: false,
      isInsideConnRow: false,
      isModalOpen: false,
      isPrimaryButton: true,
    }),
    true
  );

  // Selector-based target classification
  const makeTarget = (matchedSelectors) => ({
    closest: (sel) => (matchedSelectors.includes(sel) ? {} : null),
  });

  // Inside drawer via ref or data attribute -> stay open
  assert.equal(classifyDrawerOutsideTarget(makeTarget([]), { insideDrawerRef: true }), false);
  assert.equal(classifyDrawerOutsideTarget(makeTarget([DRAWER_ELEMENT_SELECTOR])), false);

  // Inside modal/ConfirmDialog or while modalOpen -> stay open
  assert.equal(classifyDrawerOutsideTarget(makeTarget([MODAL_SURFACE_SELECTOR])), false);
  assert.equal(classifyDrawerOutsideTarget(makeTarget([]), { modalOpen: true }), false);

  // Another connection row/card -> stay open so row onClick switches/toggles in 1 click
  assert.equal(classifyDrawerOutsideTarget(makeTarget([CONN_ROW_SELECTOR])), false);

  // Anywhere else outside (whitespace, table header, sidebar, etc.) -> close drawer
  assert.equal(classifyDrawerOutsideTarget(makeTarget([])), true);
  assert.equal(classifyDrawerOutsideTarget(null), true);
});

test("reconcileDrawerSelection stays open with zeroed closed snapshot when connection leaves live list", () => {
  const connA1 = {
    id: "conn-a",
    targetHost: "api.example.com",
    download: 12000,
    upload: 3400,
    downSpeed: 4096,
    upSpeed: 1024,
    totalSpeed: 5120,
  };
  const connA2 = {
    ...connA1,
    download: 24000,
    upload: 4200,
    downSpeed: 8192,
    upSpeed: 512,
    totalSpeed: 8704,
  };
  const connB = {
    id: "conn-b",
    targetHost: "cdn.example.net",
    download: 500,
    upload: 200,
    downSpeed: 256,
    upSpeed: 64,
    totalSpeed: 320,
  };

  // Tick 1: selected connection is live
  const s1 = reconcileDrawerSelection("conn-a", null, null, [connA1, connB], 1_000_000);
  assert.equal(s1.selectedId, "conn-a");
  assert.equal(s1.snapshot, connA1);
  assert.equal(s1.closedAt, null);
  assert.equal(s1.isLive, true);

  // Tick 2: still live -> snapshot updates with fresh counters and speeds
  const s2 = reconcileDrawerSelection(
    s1.selectedId,
    s1.snapshot,
    s1.closedAt,
    [connA2, connB],
    1_001_000
  );
  assert.equal(s2.selectedId, "conn-a");
  assert.equal(s2.snapshot, connA2);
  assert.equal(s2.closedAt, null);
  assert.equal(s2.isLive, true);

  // Tick 3: conn-a closes and vanishes from live list -> drawer stays OPEN with frozen snapshot & zeroed speed
  const s3 = reconcileDrawerSelection(
    s2.selectedId,
    s2.snapshot,
    s2.closedAt,
    [connB],
    1_002_000
  );
  assert.equal(s3.selectedId, "conn-a");
  assert.equal(s3.isLive, false);
  assert.equal(s3.closedAt, 1_002_000);
  assert.equal(s3.snapshot?.targetHost, "api.example.com");
  assert.equal(s3.snapshot?.download, 24000);
  assert.equal(s3.snapshot?.upload, 4200);
  assert.equal(s3.snapshot?.downSpeed, 0);
  assert.equal(s3.snapshot?.upSpeed, 0);
  assert.equal(s3.snapshot?.totalSpeed, 0);

  // Tick 4: subsequent live ticks preserve original closedAt and snapshot object reference
  const s4 = reconcileDrawerSelection(
    s3.selectedId,
    s3.snapshot,
    s3.closedAt,
    [connB],
    1_005_000
  );
  assert.equal(s4.selectedId, "conn-a");
  assert.equal(s4.isLive, false);
  assert.equal(s4.closedAt, 1_002_000);
  assert.equal(s4.snapshot, s3.snapshot);
});

test("reconcileDrawerSelection resumes live updates on ID reappearance and switches rows cleanly", () => {
  const closedSnap = {
    id: "conn-a",
    targetHost: "api.example.com",
    downSpeed: 0,
    upSpeed: 0,
    totalSpeed: 0,
  };
  const liveAgain = {
    id: "conn-a",
    targetHost: "api.example.com",
    downSpeed: 2048,
    upSpeed: 512,
    totalSpeed: 2560,
  };
  const rowB = {
    id: "conn-b",
    targetHost: "media.example.org",
    downSpeed: 9000,
    upSpeed: 300,
    totalSpeed: 9300,
  };

  // Matching ID reappears -> resumes live updates and clears closedAt
  const resumed = reconcileDrawerSelection(
    "conn-a",
    closedSnap,
    1_002_000,
    [liveAgain, rowB],
    1_008_000
  );
  assert.equal(resumed.selectedId, "conn-a");
  assert.equal(resumed.snapshot, liveAgain);
  assert.equal(resumed.closedAt, null);
  assert.equal(resumed.isLive, true);

  // Switching directly to a different row from a closed snapshot updates cleanly
  const switched = reconcileDrawerSelection(
    "conn-b",
    closedSnap,
    1_002_000,
    [rowB],
    1_009_000
  );
  assert.equal(switched.selectedId, "conn-b");
  assert.equal(switched.snapshot, rowB);
  assert.equal(switched.closedAt, null);
  assert.equal(switched.isLive, true);

  // Clearing selection or selecting a nonexistent ID with mismatched prevSnapshot resets cleanly
  const cleared = reconcileDrawerSelection(null, rowB, null, [rowB], 1_010_000);
  assert.deepEqual(cleared, { selectedId: null, snapshot: null, closedAt: null, isLive: false });

  const orphan = reconcileDrawerSelection("conn-missing", rowB, null, [rowB], 1_010_000);
  assert.deepEqual(orphan, { selectedId: null, snapshot: null, closedAt: null, isLive: false });
});

test("inline-freeze mode locks snapshot while expanded and releases cleanly without clobbering manual pause", () => {
  assert.equal(shouldAutoFreezeInline("drawer", "c1"), false);
  assert.equal(shouldAutoFreezeInline("inline-freeze", null), false);
  assert.equal(shouldAutoFreezeInline("inline-freeze", ""), false);
  assert.equal(shouldAutoFreezeInline("inline-freeze", "c1"), true);

  const tick1 = [
    { id: "c1", host: "alpha.example" },
    { id: "c2", host: "beta.example" },
    { id: "c3", host: "gamma.example" },
  ];
  const tick2 = [
    { id: "c4", host: "new-top.example" },
    { id: "c2", host: "beta.example" },
  ]; // c1 disconnected in background, c4 inserted at top

  let manualPaused = false;
  let inlineState = { expandedId: null, frozenRows: null };

  // Live before expanding
  assert.equal(resolveRenderedConnections("inline-freeze", inlineState, tick1), tick1);

  // Expand c1 -> locks tick1 snapshot
  inlineState = transitionInlineFreezeState(inlineState, {
    type: "toggle",
    id: "c1",
    currentLiveRows: tick1,
  });
  assert.equal(inlineState.expandedId, "c1");
  assert.equal(shouldAutoFreezeInline("inline-freeze", inlineState.expandedId), true);
  assert.deepEqual(resolveRenderedConnections("inline-freeze", inlineState, tick2), tick1);

  // Switch directly to c2 while frozen -> keeps same locked snapshot without jumping
  const lockedRef = inlineState.frozenRows;
  inlineState = transitionInlineFreezeState(inlineState, {
    type: "toggle",
    id: "c2",
    currentLiveRows: tick2,
  });
  assert.equal(inlineState.expandedId, "c2");
  assert.equal(inlineState.frozenRows, lockedRef);

  // Disconnecting a non-expanded sibling c3 removes it cleanly from frozenRows without collapsing c2
  inlineState = transitionInlineFreezeState(inlineState, { type: "disconnect", id: "c3" });
  assert.equal(inlineState.expandedId, "c2");
  assert.deepEqual(
    inlineState.frozenRows?.map((r) => r.id),
    ["c1", "c2"]
  );

  // Collapse by toggling c2 again -> immediately unfreezes to latest live stream (tick2)
  inlineState = transitionInlineFreezeState(inlineState, {
    type: "toggle",
    id: "c2",
    currentLiveRows: tick2,
  });
  assert.deepEqual(inlineState, { expandedId: null, frozenRows: null });
  assert.equal(resolveRenderedConnections("inline-freeze", inlineState, tick2), tick2);
  assert.equal(manualPaused, false);

  // Manual pause interaction: if user manually paused on tick2, expanding & collapsing preserves manualPaused=true and tick2
  manualPaused = true;
  const manuallyPausedSnapshot = tick2;
  inlineState = transitionInlineFreezeState(inlineState, {
    type: "toggle",
    id: "c4",
    currentLiveRows: manuallyPausedSnapshot,
  });
  assert.equal(inlineState.expandedId, "c4");
  inlineState = transitionInlineFreezeState(inlineState, { type: "collapse" });
  assert.deepEqual(inlineState, { expandedId: null, frozenRows: null });
  assert.equal(manualPaused, true);
  assert.equal(
    resolveRenderedConnections("inline-freeze", inlineState, manuallyPausedSnapshot),
    manuallyPausedSnapshot
  );

  // Disconnecting the currently expanded row cleanly collapses and unfreezes
  inlineState = transitionInlineFreezeState(inlineState, {
    type: "toggle",
    id: "c4",
    currentLiveRows: tick2,
  });
  inlineState = transitionInlineFreezeState(inlineState, { type: "disconnect", id: "c4" });
  assert.deepEqual(inlineState, { expandedId: null, frozenRows: null });

  // Switching detail preview mode resets inline state without touching manual pause
  inlineState = transitionInlineFreezeState(inlineState, {
    type: "toggle",
    id: "c2",
    currentLiveRows: tick2,
  });
  inlineState = transitionInlineFreezeState(inlineState, {
    type: "mode-change",
    mode: "drawer",
  });
  assert.deepEqual(inlineState, { expandedId: null, frozenRows: null });
  assert.equal(manualPaused, true);
});

test("formatConnectionDuration freezes elapsed time at closedAt and formatClockTime formats HH:MM:SS", () => {
  const startIso = "2026-12-19T02:00:00.000Z";
  const startMs = Date.parse(startIso);
  assert.equal(formatConnectionDuration(startIso, startMs + 42_000), "42s");
  assert.equal(formatConnectionDuration(startIso, startMs + 195_000), "3m 15s");
  assert.equal(formatConnectionDuration(startIso, startMs + 7_500_000), "2h 5m");
  assert.equal(formatConnectionDuration(startIso, startMs - 5_000), "0s");
  assert.equal(formatConnectionDuration("", startMs), "-");
  assert.equal(formatConnectionDuration("not-a-date", startMs), "-");

  const sampleClock = formatClockTime(new Date(2026, 11, 19, 9, 5, 7).getTime());
  assert.equal(sampleClock, "09:05:07");
  assert.equal(formatClockTime(null), "");
});

test("clickable header sort toggling, aria-sort, and dropdown encode/parse stay 1:1 synchronized", () => {
  assert.deepEqual(DEFAULT_CONNECTION_SORT, { key: "duration", dir: "asc" });

  // Natural defaults: text & duration start asc; traffic/speed/download/upload start desc
  assert.equal(getDefaultSortDirection("host"), "asc");
  assert.equal(getDefaultSortDirection("source"), "asc");
  assert.equal(getDefaultSortDirection("rule"), "asc");
  assert.equal(getDefaultSortDirection("exit"), "asc");
  assert.equal(getDefaultSortDirection("duration"), "asc");
  assert.equal(getDefaultSortDirection("traffic"), "desc");
  assert.equal(getDefaultSortDirection("speed"), "desc");
  assert.equal(getDefaultSortDirection("download"), "desc");
  assert.equal(getDefaultSortDirection("upload"), "desc");

  // Toggle active column flips asc <-> desc; switching column resets to that column's default
  let state = DEFAULT_CONNECTION_SORT;
  state = toggleConnectionSort(state, "duration");
  assert.deepEqual(state, { key: "duration", dir: "desc" });
  assert.equal(getColumnAriaSort(state, "duration"), "descending");
  assert.equal(getColumnAriaSort(state, "host"), "none");

  state = toggleConnectionSort(state, "host");
  assert.deepEqual(state, { key: "host", dir: "asc" });
  assert.equal(getColumnAriaSort(state, "host"), "ascending");

  state = toggleConnectionSort(state, "host");
  assert.deepEqual(state, { key: "host", dir: "desc" });

  state = toggleConnectionSort(state, "speed");
  assert.deepEqual(state, { key: "speed", dir: "desc" });
  assert.equal(
    getColumnAriaSort(state, ["traffic", "speed", "download", "upload"]),
    "descending"
  );

  // Clicking 流量 from speed switches to traffic desc; clicking again flips to traffic asc
  state = toggleTrafficColumnSort(state);
  assert.deepEqual(state, { key: "traffic", dir: "desc" });
  state = toggleTrafficColumnSort(state);
  assert.deepEqual(state, { key: "traffic", dir: "asc" });

  // Clicking 流量 while download/upload is selected from dropdown flips that key cleanly
  state = toggleTrafficColumnSort({ key: "download", dir: "desc" });
  assert.deepEqual(state, { key: "download", dir: "asc" });
  state = toggleTrafficColumnSort({ key: "upload", dir: "desc" });
  assert.deepEqual(state, { key: "upload", dir: "asc" });

  // Dropdown encode/parse round-trip + invalid fallback
  assert.equal(encodeSortOption({ key: "exit", dir: "desc" }), "exit:desc");
  assert.deepEqual(parseSortOption("exit:desc"), { key: "exit", dir: "desc" });
  assert.deepEqual(parseSortOption("traffic"), { key: "traffic", dir: "desc" });
  assert.deepEqual(parseSortOption("host"), { key: "host", dir: "asc" });
  assert.deepEqual(parseSortOption("bad:asc"), DEFAULT_CONNECTION_SORT);
  assert.deepEqual(parseSortOption(null), DEFAULT_CONNECTION_SORT);
});

test("sortConnections orders asc and desc cleanly across host, source, rule, exit, traffic, speed, and duration", () => {
  const sample = [
    {
      id: "c1",
      start: "2026-12-19T10:00:50.000Z", // newest (shortest duration)
      targetHost: "zeta.example.com",
      sourceLabel: "Workstation",
      sourceIp: "192.168.10.20",
      ruleDisplay: "geosite-google",
      rawRuleTitle: "rule_set=geosite-google",
      chainSplit: { exitNode: "US-West-02", fullPath: ["默认代理", "US-West-02"] },
      download: 200,
      upload: 800, // total 1000
      totalSpeed: 500,
      metadata: { destinationPort: "443" },
    },
    {
      id: "c2",
      start: "2026-12-19T10:00:10.000Z", // oldest (longest duration)
      targetHost: "alpha.example.com",
      sourceLabel: "CT103 · api",
      sourceIp: "192.168.10.103",
      ruleDisplay: "domain_suffix:alpha.example.com",
      rawRuleTitle: "domain_suffix (alpha.example.com)",
      chainSplit: { exitNode: "DIRECT", fullPath: ["全球直连", "DIRECT"] },
      download: 5000,
      upload: 100, // total 5100
      totalSpeed: 120,
      metadata: { destinationPort: "80" },
    },
    {
      id: "c3",
      start: "2026-12-19T10:00:30.000Z", // middle duration
      targetHost: "Beta.example.com",
      sourceLabel: "NAS-Storage",
      sourceIp: "192.168.10.42",
      ruleDisplay: "final",
      rawRuleTitle: "final",
      chainSplit: { exitNode: "HK-Edge-01", fullPath: ["默认代理", "HK-Edge-01"] },
      download: 1500,
      upload: 1500, // total 3000
      totalSpeed: 9000,
      metadata: { destinationPort: "443" },
    },
  ];

  const ids = (sort) => sortConnections(sample, sort).map((c) => c.id);

  // Duration: asc = newest first, desc = longest-lived first
  assert.deepEqual(ids({ key: "duration", dir: "asc" }), ["c1", "c3", "c2"]);
  assert.deepEqual(ids({ key: "duration", dir: "desc" }), ["c2", "c3", "c1"]);

  // Host: case-insensitive A->Z / Z->A
  assert.deepEqual(ids({ key: "host", dir: "asc" }), ["c2", "c3", "c1"]);
  assert.deepEqual(ids({ key: "host", dir: "desc" }), ["c1", "c3", "c2"]);

  // Source: A->Z / Z->A
  assert.deepEqual(ids({ key: "source", dir: "asc" }), ["c2", "c3", "c1"]);
  assert.deepEqual(ids({ key: "source", dir: "desc" }), ["c1", "c3", "c2"]);

  // Rule: A->Z / Z->A
  assert.deepEqual(ids({ key: "rule", dir: "asc" }), ["c2", "c3", "c1"]);
  assert.deepEqual(ids({ key: "rule", dir: "desc" }), ["c1", "c3", "c2"]);

  // Exit node: A->Z / Z->A
  assert.deepEqual(ids({ key: "exit", dir: "asc" }), ["c2", "c3", "c1"]);
  assert.deepEqual(ids({ key: "exit", dir: "desc" }), ["c1", "c3", "c2"]);

  // Total traffic (download + upload): desc / asc
  assert.deepEqual(ids({ key: "traffic", dir: "desc" }), ["c2", "c3", "c1"]);
  assert.deepEqual(ids({ key: "traffic", dir: "asc" }), ["c1", "c3", "c2"]);

  // Live speed: desc / asc
  assert.deepEqual(ids({ key: "speed", dir: "desc" }), ["c3", "c1", "c2"]);
  assert.deepEqual(ids({ key: "speed", dir: "asc" }), ["c2", "c1", "c3"]);

  // Download & upload individual keys
  assert.deepEqual(ids({ key: "download", dir: "desc" }), ["c2", "c3", "c1"]);
  assert.deepEqual(ids({ key: "download", dir: "asc" }), ["c1", "c3", "c2"]);
  assert.deepEqual(ids({ key: "upload", dir: "desc" }), ["c3", "c1", "c2"]);
  assert.deepEqual(ids({ key: "upload", dir: "asc" }), ["c2", "c1", "c3"]);

  // Missing / "-" values stay at the bottom regardless of asc/desc
  const withMissing = [
    ...sample,
    {
      ...sample[0],
      id: "c-empty",
      start: "",
      targetHost: "-",
      chainSplit: { exitNode: "", fullPath: [] },
    },
  ];
  assert.equal(sortConnections(withMissing, { key: "host", dir: "asc" }).at(-1)?.id, "c-empty");
  assert.equal(sortConnections(withMissing, { key: "host", dir: "desc" }).at(-1)?.id, "c-empty");
  assert.equal(sortConnections(withMissing, { key: "exit", dir: "asc" }).at(-1)?.id, "c-empty");
  assert.equal(sortConnections(withMissing, { key: "exit", dir: "desc" }).at(-1)?.id, "c-empty");
  assert.equal(sortConnections(withMissing, { key: "duration", dir: "asc" }).at(-1)?.id, "c-empty");
  assert.equal(sortConnections(withMissing, { key: "duration", dir: "desc" }).at(-1)?.id, "c-empty");
});

const start = "2026-01-01T00:00:00Z";
const sample = {
  id: "sample", start, chains: ["direct"], download: 45, upload: 6,
  rule: "domain", rulePayload: "example.test",
  metadata: { host: "example.test", sourceIP: "192.0.2.5", destinationPort: "443" },
};
const attribution = {
  source_ip: "192.0.2.5", device_name: "test-device", device_source: "manual",
  container_name: "worker", container_host: "test-host", container_mode: "bridge",
  display_label: "test-host · worker",
};

test("captureDisconnected freezes only missing IDs with their final counters and source", () => {
  const now = Date.parse(start) + 1300;
  const active = { ...sample, id: "active" };
  const rows = captureDisconnected([sample, active], [active], { sample: attribution }, now);
  assert.deepEqual(rows, [{ ...sample, closedAt: now, attribution }]);
  assert.deepEqual(captureDisconnected([active], [active], {}, now), []);
  const conn = describeConnection(rows[0], rows[0].attribution, {});
  assert.equal(formatConnectionDuration(conn.start, conn.closedAt), "1s");
  assert.equal(conn.sourceLabel, "test-host · worker");
  assert.equal(conn.totalSpeed, 0);
  const selection = reconcileDrawerSelection(conn.id, null, null, [conn], now + 2000);
  assert.equal(selection.isLive, false);
  assert.equal(selection.closedAt, now);
});

test("mergeHistory deduplicates server and local snapshots and retains richer fields", () => {
  const server = fromClosedConnection({
    ...attribution, id: sample.id, start, closed_at: "2026-01-01T00:00:02Z",
    download: 39, upload: 10, host: "", inbound_type: "mixed", inbound_name: "test",
    rule: "", chains: [], container_host: "", container_name: "",
  });
  const local = captureDisconnected([sample], [], {
    sample: { ...attribution, device_name: "192.0.2.5", device_source: "ip" },
  }, Date.parse(start) + 1000);
  for (const rows of [mergeHistory(local, [server]), mergeHistory([server], local)]) {
    assert.equal(rows.length, 1);
    const [conn] = rows;
    assert.equal(conn.closedAt, server.closedAt);
    assert.equal(conn.download, 45);
    assert.equal(conn.upload, 10);
    assert.equal(conn.metadata.host, "example.test");
    assert.equal(conn.metadata.type, "mixed/test");
    assert.equal(conn.attribution.device_name, "test-device");
    assert.equal(conn.attribution.container_name, "worker");
    assert.deepEqual(conn.chains, ["direct"]);
  }
  const late = enrichHistory([server], { sample: attribution });
  assert.equal(late[0].attribution.container_name, "worker");
  assert.deepEqual(enrichHistory([], { sample: attribution }), []);
});

test("mergeHistory keeps the latest 500 unique IDs", () => {
  const rows = mergeHistory([], Array.from({ length: 513 }, (_, i) => ({
    ...sample, id: String(i), closedAt: Date.parse(start) + i,
  })));
  assert.equal(rows.length, 500);
  assert.equal(rows[0].id, "512");
  assert.equal(rows.at(-1).id, "13");
});

test("history shares search, source and exit filters and sorts by close time or elapsed time", () => {
  const t = Date.parse(start);
  const direct = describeConnection({ ...sample, closedAt: t + 12000 }, attribution, {});
  const edge = describeConnection({
    ...sample, id: "edge", start: new Date(t + 3000).toISOString(), closedAt: t + 4500,
    chains: ["proxy", "group"], download: 300, metadata: { host: "edge.example.test" },
  }, undefined, {});
  const rows = [edge, direct];
  assert.deepEqual(filterConnections(rows, "WORKER", direct.sourceKey, "direct"), [direct]);
  assert.deepEqual(filterConnections(rows, "example", "ALL", "proxy"), [edge]);
  assert.deepEqual(filterConnections(rows, "group", "ALL", "direct"), []);
  assert.deepEqual(sortConnections(rows, parseSortOption("closed:desc")), [direct, edge]);
  assert.deepEqual(sortConnections(rows, parseSortOption("duration:asc")), [edge, direct]);
  assert.deepEqual(sortConnections(rows, parseSortOption("traffic:desc")), [edge, direct]);
});

test("container_icon_url takes precedence over the host icon in container source pills", () => {
  const containerResolved = resolveConnectionSource("192.168.1.10", {
    source_ip: "192.168.1.10",
    device_name: "docker-host",
    device_source: "unifi",
    device_icon_url: "/api/devices/icon/5254",
    container_icon_url: "/api/devices/icon/app/flaresolverr",
    container_host: "docker-host",
    container_name: "flaresolverr",
    container_mode: "bridge",
    display_label: "docker-host · flaresolverr",
  }, {});
  assert.equal(containerResolved.isContainer, true);
  assert.equal(containerResolved.containerIconUrl, "/api/devices/icon/app/flaresolverr");
  assert.equal(containerResolved.deviceIconUrl, "/api/devices/icon/5254");

  const containerPills = aggregateSourcePills([
    {
      sourceKey: containerResolved.sourceKey,
      sourceLabel: containerResolved.sourceLabel,
      isContainer: containerResolved.isContainer,
      sourceIp: "192.168.1.10",
      deviceIconUrl: containerResolved.deviceIconUrl,
      containerIconUrl: containerResolved.containerIconUrl,
    },
  ]);
  assert.deepEqual(containerPills, [
    {
      key: "container:docker-host:flaresolverr",
      label: "docker-host · flaresolverr",
      isContainer: true,
      count: 1,
      iconUrl: "/api/devices/icon/app/flaresolverr",
    },
  ]);
});

test("device_icon_url propagates through device directory cache, enrichment, and source pills", () => {
  const dirMap = buildIpDeviceMapFromDevices([
    {
      ip: "10.0.0.81",
      display_name: "Sonos Arc Ultra",
      source: "manual",
      device_icon_url: "/api/devices/icon/4456",
      manual_alias: "Sonos Arc Ultra",
      manual_note: "",
      unifi_name: "Sonos",
      unifi_hostname: "sonos-arc",
      mac: "aa:bb:cc:dd:ee:81",
      wg_name: "",
    },
  ]);
  assert.deepEqual(dirMap, {
    "10.0.0.81": {
      displayName: "Sonos Arc Ultra",
      source: "manual",
      iconUrl: "/api/devices/icon/4456",
    },
  });

  const resolvedFromCache = resolveConnectionSource("10.0.0.81", undefined, dirMap);
  assert.equal(resolvedFromCache.deviceName, "Sonos Arc Ultra");
  assert.equal(resolvedFromCache.deviceIconUrl, "/api/devices/icon/4456");

  const learned = learnIpDevicesFromEnrichment({}, {
    c1: {
      source_ip: "10.0.0.12",
      device_name: "RS1221",
      device_source: "unifi",
      device_icon_url: "/api/devices/icon/2222?engine=2",
      container_host: "",
      container_name: "",
      container_mode: "",
      display_label: "RS1221",
    },
  });
  assert.deepEqual(learned, {
    "10.0.0.12": {
      displayName: "RS1221",
      source: "unifi",
      iconUrl: "/api/devices/icon/2222?engine=2",
    },
  });

  const pills = aggregateSourcePills([
    {
      sourceKey: "10.0.0.81",
      sourceLabel: "Sonos Arc Ultra",
      isContainer: false,
      sourceIp: "10.0.0.81",
      deviceIconUrl: "/api/devices/icon/4456",
    },
    {
      sourceKey: "container:pve:nginx",
      sourceLabel: "pve · nginx",
      isContainer: true,
      sourceIp: "10.0.0.12",
      deviceIconUrl: "/api/devices/icon/2222",
    },
  ]);
  assert.deepEqual(pills, [
    { key: "container:pve:nginx", label: "pve · nginx", isContainer: true, count: 1 },
    { key: "10.0.0.81", label: "Sonos Arc Ultra", isContainer: false, count: 1, iconUrl: "/api/devices/icon/4456" },
  ]);
});
