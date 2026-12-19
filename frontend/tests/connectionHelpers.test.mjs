import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ENRICH_BATCH_LIMIT,
  aggregateSourcePills,
  buildIpDeviceMapFromDevices,
  classifyExitNode,
  classifyProtocol,
  computeAggregateSpeeds,
  findUnenrichedConnectionIds,
  formatDeviceSourceLabel,
  formatFiveTuple,
  formatRuleDisplay,
  isMeaningfulDeviceName,
  learnIpDevicesFromEnrichment,
  matchesTrafficTypeFilter,
  normalizeIp,
  parseRuleDisplay,
  pruneAndMergeEnrichment,
  reconcileIpDeviceMapFromDevices,
  resolveConnectionSource,
  splitConnectionChain,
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
