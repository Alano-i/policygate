import assert from "node:assert/strict";
import test from "node:test";
import {
  computeInitialCamera,
  createCameraBasis,
  interpolateGreatCircle,
  latLngToVec3,
  projectVec3,
} from "../src/utils/globeProjection.ts";
import {
  buildShareCardModel,
  computeShareGlobeZoom,
  formatShareCardFilename,
  haversineDistanceKm,
  isPrivateOrReservedIp,
  layoutShareGlobeCallouts,
  maskFirstPublicHopIp,
  normalizeIpAddress,
  renderRouteTraceShareCard,
  SHARE_CARD_BRAND,
  SHARE_CARD_SPECS,
  SHARE_GLOBE_CALLOUT_BOUNDS,
} from "../src/utils/routeTraceShareCard.ts";

const FIXED_DATE = new Date(2026, 11, 24, 14, 5); // 2026-12-24 14:05 local

function makeTransPacificResult(overrides = {}) {
  return {
    target: "edge.example.org",
    resolved_ip: "8.8.8.8",
    protocol: "tcp",
    port: 443,
    reached: true,
    geo_degraded: false,
    backbone_tags: ["电信 CN2 GIA"],
    hops: [
      { ttl: 1, ip: "192.168.1.1", rtt_ms: 0.6 },
      { ttl: 2, ip: "100.64.0.1", rtt_ms: 2.1 },
      {
        ttl: 3,
        ip: "58.41.12.34",
        asn: "4812",
        country: "中国",
        province: "上海",
        city: "上海",
        isp: "电信",
        rtt_ms: 4.2,
        lat: 31.2304,
        lng: 121.4737,
      },
      { ttl: 4 }, // timeout *
      {
        ttl: 5,
        ip: "58.41.99.10",
        asn: "4812",
        country: "中国",
        province: "上海",
        city: "上海",
        isp: "电信",
        rtt_ms: 4.7,
        lat: 31.2304,
        lng: 121.4737,
      },
      {
        ttl: 6,
        ip: "59.43.138.22",
        asn: "4809",
        country: "中国",
        province: "上海",
        city: "上海",
        isp: "电信 CN2",
        rtt_ms: 5.1,
        lat: 31.2304,
        lng: 121.4737,
      },
      {
        ttl: 7,
        ip: "59.43.39.142",
        asn: "4809",
        country: "中国",
        province: "上海",
        city: "上海",
        isp: "电信 CN2",
        rtt_ms: 5.8,
        lat: 31.2304,
        lng: 121.4737,
      },
      {
        ttl: 8,
        ip: "59.43.189.34",
        asn: "4809",
        country: "美国",
        province: "加利福尼亚",
        city: "洛杉矶",
        isp: "电信 CN2",
        rtt_ms: 131.4,
        lat: 34.0549,
        lng: -118.2426,
      },
      {
        ttl: 9,
        ip: "59.43.189.99",
        asn: "4809",
        country: "美国",
        province: "加利福尼亚",
        city: "洛杉矶",
        isp: "电信 CN2",
        rtt_ms: 132.1,
        lat: 34.0549,
        lng: -118.2426,
      },
      {
        ttl: 10,
        ip: "1.0.0.1",
        asn: "13335",
        country: "美国",
        province: "加利福尼亚",
        city: "洛杉矶",
        isp: "Cloudflare",
        rtt_ms: 133.8,
        lat: 34.0549,
        lng: -118.2426,
      },
      {
        ttl: 11,
        ip: "8.8.4.4",
        asn: "15169",
        country: "美国",
        province: "加利福尼亚",
        city: "洛杉矶",
        isp: "Google",
        rtt_ms: 132.4,
        lat: 34.0549,
        lng: -118.2426,
      },
      {
        ttl: 12,
        ip: "8.8.8.8",
        hostname: "edge.example.org",
        asn: "15169",
        country: "美国",
        province: "加利福尼亚",
        city: "洛杉矶",
        isp: "目的节点",
        rtt_ms: 132.0,
        lat: 34.0549,
        lng: -118.2426,
      },
    ],
    ...overrides,
  };
}

function createRecordingCanvas() {
  const texts = [];
  const noop = () => {};
  const grad = { addColorStop: noop };
  const ctx = {
    fillStyle: "",
    strokeStyle: "",
    lineWidth: 1,
    lineCap: "butt",
    lineJoin: "miter",
    font: "",
    textAlign: "left",
    textBaseline: "alphabetic",
    globalAlpha: 1,
    shadowColor: "",
    shadowBlur: 0,
    shadowOffsetX: 0,
    shadowOffsetY: 0,
    setTransform: noop,
    clearRect: noop,
    fillRect: noop,
    beginPath: noop,
    closePath: noop,
    moveTo: noop,
    lineTo: noop,
    arc: noop,
    arcTo: noop,
    bezierCurveTo: noop,
    clip: noop,
    fill: noop,
    stroke: noop,
    save: noop,
    restore: noop,
    translate: noop,
    rotate: noop,
    scale: noop,
    setLineDash: noop,
    createLinearGradient: () => grad,
    createRadialGradient: () => grad,
    measureText: (t) => ({ width: String(t).length * 7 }),
    fillText: (t) => {
      texts.push(String(t));
    },
  };
  const canvas = {
    width: 0,
    height: 0,
    getContext: () => ctx,
  };
  return { canvas, texts };
}

test("isPrivateOrReservedIp filters private, CGNAT, benchmarking, documentation, and mapped IPv6 ranges", () => {
  for (const addr of [
    "",
    "*",
    "192.168.1.1",
    "192.168.10.1",
    "10.0.0.1",
    "172.28.0.1",
    "100.64.0.1",
    "100.127.255.254",
    "127.0.0.1",
    "169.254.1.1",
    "192.0.0.1",
    "192.0.2.1",
    "192.88.99.1",
    "198.18.0.1",
    "198.19.255.254",
    "198.51.100.88",
    "203.0.113.5",
    "240.0.0.1",
    "::1",
    "::",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1%eth0",
    "2001::1",
    "2001:db8::1",
    "2002::1",
    "3fff::1",
    "::ffff:192.168.1.1",
    "::ffff:c0a8:101",
    "::ffff:198.18.0.1",
    "::ffff:c612:0001",
  ]) {
    assert.equal(isPrivateOrReservedIp(addr), true, `expected non-public: ${addr}`);
  }

  for (const pub of [
    "58.41.12.34",
    "59.43.138.22",
    "202.97.50.1",
    "1.1.1.1",
    "8.8.8.8",
    "::ffff:58.41.12.34",
    "::ffff:3a29:0c22",
    "240e:390:abcd::1",
    "2606:4700:4700::1111",
  ]) {
    assert.equal(isPrivateOrReservedIp(pub), false, `expected public: ${pub}`);
  }
});

test("normalizeIpAddress and maskFirstPublicHopIp unmap IPv4-mapped IPv6 before masking", () => {
  assert.equal(normalizeIpAddress("::ffff:58.41.12.34"), "58.41.12.34");
  assert.equal(normalizeIpAddress("[::ffff:58.41.12.34]"), "58.41.12.34");
  assert.equal(normalizeIpAddress("::ffff:3a29:0c22"), "58.41.12.34");
  assert.equal(normalizeIpAddress("::ffff:c0a8:101"), "192.168.1.1");
  assert.equal(normalizeIpAddress("240e:0390:abcd::1"), "240e:390:abcd::1");

  assert.equal(maskFirstPublicHopIp("58.41.12.34"), "58.41.•••.•••");
  assert.equal(maskFirstPublicHopIp("::ffff:58.41.12.34"), "58.41.•••.•••");
  assert.equal(maskFirstPublicHopIp("::ffff:3a29:0c22"), "58.41.•••.•••");
  assert.equal(maskFirstPublicHopIp("240e:0390:abcd:1234::1"), "240e:390:•••");
  assert.equal(maskFirstPublicHopIp("[240e:390:abcd::1]"), "240e:390:•••");
});

test("buildShareCardModel filters private/timeout hops, selects <= 6 key hops, masks sensitive IPs, and detects ocean crossing", () => {
  const model = buildShareCardModel(makeTransPacificResult(), {
    maskSensitive: true,
    generatedAt: FIXED_DATE,
  });

  // Brand copy follows final approved copy (no deprecated wording)
  assert.equal(model.brand.subtitleZh, "统一网关控制与策略中心");
  assert.equal(model.brand.egressNote, "网关直出探测");
  assert.equal(model.brand.subtitleEn, "ROUTE TRACE · DIRECT EGRESS");
  assert.equal(model.timestamp, "2026-12-24 14:05");

  // Dynamic geographic headline & distance (no personal node name)
  assert.equal(model.headline.kind, "route");
  assert.equal(model.headline.text, "上海 → 洛杉矶");
  assert.ok(model.distanceKm !== null && model.distanceKm > 10300 && model.distanceKm < 10600);
  assert.equal(model.distanceNote, "跨太平洋");
  assert.equal(model.targetIpDisplay, "8.•••.•••.8");
  assert.equal(model.protocolLabel, "TCP · 443");
  assert.equal(model.statusLabel, "已到达");
  assert.equal(model.totalRawHops, 12);
  assert.equal(model.hopsSummaryBadge, "6 / 12 跳精选");

  // Private LAN / CGNAT / timeout hops excluded; 6 key hops selected in ascending TTL order
  assert.equal(model.hops.length, 6);
  const ttls = model.hops.map((h) => h.ttl);
  assert.deepEqual(ttls, [...ttls].sort((a, b) => a - b));
  assert.equal(model.hops[0].ttl, 3);
  assert.equal(model.hops[model.hops.length - 1].ttl, 12);
  for (const h of model.hops) {
    assert.doesNotMatch(h.ip, /^192\.168\.|^100\.64\./);
  }

  // First public hop and final destination hop masked; intermediate backbone hops intact
  assert.equal(model.hops[0].ip, "58.41.•••.•••");
  assert.equal(model.hops[0].masked, true);
  assert.equal(model.hops[model.hops.length - 1].ip, "8.•••.•••.8");
  assert.equal(model.hops[model.hops.length - 1].masked, true);

  // AS4809 backbone hops highlighted dynamically
  const backboneHops = model.hops.filter((h) => h.isBackbone);
  assert.ok(backboneHops.length >= 2);
  assert.ok(backboneHops.every((h) => h.asn === "AS4809"));

  // Major trans-oceanic crossing detected between Shanghai CN2 (#7) and Los Angeles CN2 (#8)
  assert.ok(model.crossing !== null);
  assert.match(model.crossing.label, /^跨洋跃迁 \+125\.\d ms$/);
  assert.equal(model.hops[model.crossing.afterIndex].ttl, 7);
  assert.equal(model.hops[model.crossing.afterIndex + 1].ttl, 8);
});

test("buildShareCardModel masks consecutive and non-consecutive repeats of the first public IP across all rows", () => {
  const result = {
    target: "8.8.8.8",
    resolved_ip: "8.8.8.8",
    protocol: "icmp",
    reached: false,
    geo_degraded: true,
    backbone_tags: [],
    hops: [
      { ttl: 1, ip: "198.18.0.1", rtt_ms: 0.5 }, // benchmarking special-use filtered out
      { ttl: 2, ip: "58.41.12.34", rtt_ms: 4.1 }, // first public IP
      { ttl: 3, ip: "58.41.12.34", rtt_ms: 4.4 }, // consecutive duplicate
      { ttl: 4, ip: "202.97.50.1", rtt_ms: 11.2 },
      { ttl: 5, ip: "::ffff:58.41.12.34", rtt_ms: 12.8 }, // non-consecutive mapped IPv6 duplicate
      { ttl: 6, ip: "1.1.1.1", rtt_ms: 28.5 },
    ],
  };

  const model = buildShareCardModel(result, { maskSensitive: true, generatedAt: FIXED_DATE });
  assert.equal(model.hops.length, 5);
  assert.deepEqual(
    model.hops.map((h) => h.ip),
    ["58.41.•••.•••", "58.41.•••.•••", "202.97.50.1", "58.41.•••.•••", "1.1.1.1"],
  );
  assert.equal(model.hops[0].masked, true);
  assert.equal(model.hops[1].masked, true);
  assert.equal(model.hops[3].masked, true);

  for (const layout of ["landscape", "portrait"]) {
    const { canvas, texts } = createRecordingCanvas();
    renderRouteTraceShareCard(canvas, model, layout);
    const joined = texts.join("\n");
    assert.doesNotMatch(joined, /58\.41\.12\.34/, `${layout} leaked duplicate firstPublicIp`);
    assert.doesNotMatch(joined, /198\.18\.0\.1/, `${layout} leaked benchmarking IP`);
  }
});

test("buildShareCardModel and Canvas renderers sanitize anomalous metadata and reject non-numeric ASNs across both layouts", () => {
  const result = {
    target: "node.test",
    resolved_ip: "1.1.1.1",
    protocol: "tcp",
    port: 443,
    reached: true,
    geo_degraded: false,
    backbone_tags: ["电信 CN2 GIA"],
    hops: [
      {
        ttl: 1,
        ip: "58.41.12.34",
        asn: "gw.lan",
        country: "node.test",
        city: "node.test",
        isp: "58.41.12.34",
        rtt_ms: 4.5,
        lat: 31.2304,
        lng: 121.4737,
      },
      {
        ttl: 2,
        ip: "59.43.138.22",
        asn: "AS4809",
        country: "中国",
        city: "上海",
        isp: "电信 CN2",
        rtt_ms: 5.5,
        lat: 31.2304,
        lng: 121.4737,
      },
      {
        ttl: 3,
        ip: "58.41.12.34",
        asn: "ASnode.test",
        country: "中国",
        city: "上海",
        isp: "loop-58.41.12.34",
        rtt_ms: 6.2,
        lat: 31.2304,
        lng: 121.4737,
      },
      {
        ttl: 4,
        ip: "1.1.1.1",
        hostname: "node.test",
        asn: "1.1.1.1",
        country: "新加坡",
        city: "node.test",
        isp: "edge-node.test (1.1.1.1)",
        rtt_ms: 48.0,
        lat: 1.3521,
        lng: 103.8198,
      },
    ],
  };

  const model = buildShareCardModel(result, { maskSensitive: true, generatedAt: FIXED_DATE });
  // Non-numeric ASNs rejected cleanly; valid numeric ASN preserved
  assert.equal(model.hops[0].asn, "");
  assert.equal(model.hops[1].asn, "AS4809");
  assert.equal(model.hops[2].asn, "");
  assert.equal(model.hops[3].asn, "");

  // All pre-sanitized flank and city labels free of target / firstPublicIp
  assert.doesNotMatch(model.originFlankTitle, /node\.test/i);
  assert.doesNotMatch(model.destFlankTitle, /node\.test/i);
  assert.doesNotMatch(model.originCityLabel, /node\.test/i);
  assert.doesNotMatch(model.destCityLabel, /node\.test/i);

  // Verify actual rendered Canvas fillText output for BOTH landscape & portrait
  for (const layout of ["landscape", "portrait"]) {
    const { canvas, texts } = createRecordingCanvas();
    renderRouteTraceShareCard(canvas, model, layout);
    const joined = texts.join("\n");
    assert.doesNotMatch(joined, /node\.test/i, `${layout} fillText leaked target hostname`);
    assert.doesNotMatch(joined, /58\.41\.12\.34/, `${layout} fillText leaked first public IP`);
    assert.doesNotMatch(joined, /1\.1\.1\.1/, `${layout} fillText leaked resolved IP`);
    assert.doesNotMatch(joined, /gw\.lan/i, `${layout} fillText leaked dirty ASN`);
    assert.match(joined, /AS4809/, `${layout} fillText should retain valid numeric ASN`);
  }
});

test("buildShareCardModel passes through raw public IPs when maskSensitive is false while still excluding LAN hops", () => {
  const model = buildShareCardModel(makeTransPacificResult(), {
    maskSensitive: false,
    generatedAt: FIXED_DATE,
  });

  assert.equal(model.targetIpDisplay, "8.8.8.8");
  assert.equal(model.hops[0].ip, "58.41.12.34");
  assert.equal(model.hops[0].masked, false);
  assert.equal(model.hops[model.hops.length - 1].ip, "8.8.8.8");
  assert.equal(model.hops[model.hops.length - 1].masked, false);
  // Private LAN hop #1 and CGNAT hop #2 are still filtered out
  assert.equal(model.hops[0].ttl, 3);
});

test("buildShareCardModel handles IPv6 first hop and cross-border crossing", () => {
  const result = makeTransPacificResult({
    target: "secret.example.org",
    resolved_ip: "2606:4700:4700::1111",
    hops: [
      {
        ttl: 1,
        ip: "240e:390:abcd::1",
        asn: "4134",
        country: "中国",
        city: "上海",
        isp: "电信",
        rtt_ms: 5.0,
        lat: 31.2304,
        lng: 121.4737,
      },
      {
        ttl: 2,
        ip: "2606:4700:4700::1111",
        hostname: "secret.example.org",
        asn: "13335",
        country: "新加坡",
        city: "新加坡",
        isp: "edge-secret.example.org",
        rtt_ms: 48.0,
        lat: 1.3521,
        lng: 103.8198,
      },
    ],
  });

  const model = buildShareCardModel(result, { maskSensitive: true, generatedAt: FIXED_DATE });
  assert.equal(model.hops[0].ip, "240e:390:•••");
  assert.equal(model.hops[1].ip, "2606:•••:1111");
  assert.doesNotMatch(model.hops[1].location, /secret\.example\.org/i);
  assert.equal(model.hopsSummaryBadge, "共 2 跳");
  assert.equal(model.distanceNote, "跨境直连");
  assert.ok(model.crossing !== null);
  assert.match(model.crossing.label, /^跨境跃迁 \+43\.0 ms$/);
});

test("buildShareCardModel handles single-city route with no crossing and 0 backbone tags", () => {
  const result = {
    target: "1.1.1.1",
    resolved_ip: "1.1.1.1",
    protocol: "icmp",
    reached: true,
    geo_degraded: false,
    backbone_tags: [],
    hops: [
      { ttl: 1, ip: "10.0.0.1", rtt_ms: 0.4 },
      {
        ttl: 2,
        ip: "58.41.10.1",
        asn: "4812",
        country: "中国",
        city: "上海",
        isp: "电信",
        rtt_ms: 3.1,
        lat: 31.2304,
        lng: 121.4737,
      },
      {
        ttl: 3,
        ip: "1.1.1.1",
        asn: "13335",
        country: "中国",
        city: "上海",
        isp: "电信",
        rtt_ms: 6.4,
        lat: 31.24,
        lng: 121.48,
      },
    ],
  };

  const model = buildShareCardModel(result, { maskSensitive: true, generatedAt: FIXED_DATE });
  assert.equal(model.headline.kind, "single_city");
  assert.equal(model.headline.text, "上海");
  assert.equal(model.distanceKm, null);
  assert.equal(model.backboneTags.length, 0);
  assert.equal(model.hops.some((h) => h.isBackbone), false);
  assert.equal(model.crossing, null);
  assert.equal(model.hopsSummaryBadge, "共 2 跳");
});

test("buildShareCardModel handles offline geo_degraded, unreached status, and 2 backbone tags", () => {
  const result = {
    target: "node.example.net",
    resolved_ip: "8.8.4.4",
    protocol: "tcp",
    port: 443,
    reached: false,
    geo_degraded: true,
    backbone_tags: ["联通 AS9929", "电信 CN2 GIA", "多余标签应截断"],
    hops: [
      { ttl: 1, ip: "172.28.0.1", rtt_ms: 0.8 },
      { ttl: 2, ip: "218.104.10.1", asn: "9929", rtt_ms: 6.2 },
      { ttl: 3, ip: "59.43.80.1", asn: "4809", rtt_ms: 15.4 },
      { ttl: 4 }, // final hop timed out
    ],
  };

  const model = buildShareCardModel(result, { maskSensitive: true, generatedAt: FIXED_DATE });
  assert.equal(model.headline.kind, "target");
  assert.equal(model.headline.text, "8.•••.•••.4");
  assert.equal(model.globeRoute.waypoints.length, 0);
  assert.equal(model.distanceKm, null);
  assert.equal(model.geoDegraded, true);
  assert.equal(model.reached, false);
  assert.equal(model.statusLabel, "未到达");
  assert.equal(model.finalLatencyMs, null);
  assert.equal(model.finalLatencyLabel, "--");
  assert.deepEqual(model.backboneTags, ["联通 AS9929", "电信 CN2 GIA"]);
  assert.equal(model.hops[0].isBackbone, true);
  assert.equal(model.hops[1].isBackbone, true);
  assert.equal(model.crossing, null);
});

test("haversineDistanceKm and formatShareCardFilename return expected values", () => {
  const km = haversineDistanceKm(
    { lat: 31.2304, lng: 121.4737 },
    { lat: 34.0549, lng: -118.2426 },
  );
  assert.ok(km > 10400 && km < 10460, `unexpected Shanghai-LA distance: ${km}`);
  assert.equal(formatShareCardFilename("landscape", FIXED_DATE), "policygate-trace-landscape-20261224-1405.png");
  assert.equal(formatShareCardFilename("portrait", FIXED_DATE), "policygate-trace-portrait-20261224-1405.png");
  assert.doesNotMatch(
    `${SHARE_CARD_BRAND.subtitleZh} ${SHARE_CARD_BRAND.egressNote} ${SHARE_CARD_BRAND.subtitleEn}`,
    /家宽|已绕过代理|仅去程|已脱敏/,
  );
});

test("computeShareGlobeZoom keeps long-haul and single-city routes at 1.0x and smoothly zooms regional routes up to 2.6x", () => {
  const SHANGHAI = { lat: 31.2304, lng: 121.4737 };
  const HANGZHOU = { lat: 30.2741, lng: 120.1551 };
  const BEIJING = { lat: 39.9042, lng: 116.4074 };
  const HONG_KONG = { lat: 22.3193, lng: 114.1694 };
  const TOKYO = { lat: 35.6762, lng: 139.6503 };
  const OSAKA = { lat: 34.6937, lng: 135.5023 };
  const SINGAPORE = { lat: 1.3521, lng: 103.8198 };
  const LOS_ANGELES = { lat: 34.0549, lng: -118.2426 };
  const FRANKFURT = { lat: 50.1109, lng: 8.6821 };

  // Empty, single-city, and near-coincident points stay at 1.0x
  assert.equal(computeShareGlobeZoom([]), 1);
  assert.equal(computeShareGlobeZoom([SHANGHAI]), 1);
  assert.equal(computeShareGlobeZoom([SHANGHAI, { lat: 31.24, lng: 121.48 }]), 1);

  // Trans-Pacific, intercontinental, and exact 42° threshold stay at 1.0x
  assert.equal(computeShareGlobeZoom([SHANGHAI, LOS_ANGELES]), 1);
  assert.equal(computeShareGlobeZoom([SHANGHAI, FRANKFURT]), 1);
  assert.equal(computeShareGlobeZoom([{ lat: 0, lng: 0 }, { lat: 0, lng: 42 }]), 1);

  // Southeast Asia (~34.2°): moderate zoom > 1.1x (around 1.25x - 1.4x)
  const sgZoom = computeShareGlobeZoom([SHANGHAI, SINGAPORE]);
  assert.ok(sgZoom > 1.1 && sgZoom <= 1.5, `expected Shanghai->Singapore zoom in (1.1, 1.5], got ${sgZoom}`);

  // East Asia Japan & Hong Kong: crisp regional zoom (> 1.8x && <= 2.6x)
  const osakaZoom = computeShareGlobeZoom([SHANGHAI, TOKYO, OSAKA]);
  assert.ok(
    osakaZoom > 1.8 && osakaZoom <= 2.6,
    `expected Shanghai->Tokyo->Osaka zoom in (1.8, 2.6], got ${osakaZoom}`,
  );
  assert.ok(
    osakaZoom >= 2.1 && osakaZoom <= 2.4,
    `expected Shanghai->Tokyo->Osaka zoom near 2.1x-2.4x, got ${osakaZoom}`,
  );

  const shHkZoom = computeShareGlobeZoom([SHANGHAI, HONG_KONG]);
  assert.ok(
    shHkZoom > 1.8 && shHkZoom <= 2.6,
    `expected Shanghai->HK zoom in (1.8, 2.6], got ${shHkZoom}`,
  );

  const bjHkZoom = computeShareGlobeZoom([BEIJING, HONG_KONG]);
  assert.ok(
    bjHkZoom > 1.8 && bjHkZoom <= 2.6,
    `expected Beijing->HK zoom in (1.8, 2.6], got ${bjHkZoom}`,
  );

  // Ultra-short domestic route caps cleanly at 2.6x
  const hzZoom = computeShareGlobeZoom([SHANGHAI, HANGZHOU]);
  assert.equal(hzZoom, 2.6);

  // Monotonically non-increasing as angular span widens from 2° to 50°
  let prevZoom = Infinity;
  for (const deg of [2, 5, 10, 15, 22, 30, 36, 41.5, 42, 50]) {
    const z = computeShareGlobeZoom([{ lat: 0, lng: 0 }, { lat: 0, lng: deg }]);
    assert.ok(z <= prevZoom + 1e-9, `expected monotonic zoom at ${deg}°: ${z} > ${prevZoom}`);
    assert.ok(z >= 1 && z <= 2.6, `zoom out of [1, 2.6] at ${deg}°: ${z}`);
    prevZoom = z;
  }
});

test("layoutShareGlobeCallouts guarantees zero overlap (>= 8 px gap), beacon core clearance, and 9:16 full-width / 16:9 bounds across 5 route geometries", () => {
  // Portrait 9:16 (720×1280 @2× = 1440×2560) & Landscape 16:9 (1200×675 @2× = 2400×1350)
  assert.deepEqual(SHARE_CARD_SPECS.portrait, { width: 720, height: 1280, dpr: 2 });
  assert.deepEqual(SHARE_CARD_SPECS.landscape, { width: 1200, height: 675, dpr: 2 });

  const portraitCoordStripTopY = 670; // Dual-column ORIGIN/DESTINATION coordinate bar below globe
  const portraitChipRowBottomY = 189; // Band 2 chip row bottom

  const aabbSeparation = (a, b) => {
    const dx = Math.max(0, Math.max(a.left - b.right, b.left - a.right));
    const dy = Math.max(0, Math.max(a.top - b.bottom, b.top - a.bottom));
    return Math.max(dx, dy);
  };

  const rectsTouch = (a, b) => !(a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top);

  const scenarios = [
    {
      id: "osaka-real-case",
      waypoints: [
        { lat: 31.2304, lng: 121.4737 }, // 上海
        { lat: 35.6762, lng: 139.6503 }, // 东京 (intermediate transit waypoint)
        { lat: 34.6937, lng: 135.5023 }, // 大阪市
      ],
      originW: 94,
      destW: 136,
      apexW: 152,
      kind: "short-horizontal",
    },
    {
      id: "beijing-hongkong-vertical",
      waypoints: [
        { lat: 39.9042, lng: 116.4074 }, // 北京
        { lat: 22.3193, lng: 114.1694 }, // 香港
      ],
      originW: 94,
      destW: 128,
      apexW: 146,
      kind: "vertical",
    },
    {
      id: "shanghai-hangzhou-ultra-close",
      waypoints: [
        { lat: 31.2304, lng: 121.4737 }, // 上海
        { lat: 30.2741, lng: 120.1551 }, // 杭州
      ],
      originW: 94,
      destW: 124,
      apexW: 96,
      kind: "ultra-close",
    },
    {
      id: "shanghai-losangeles-transpacific",
      waypoints: [
        { lat: 31.2304, lng: 121.4737 }, // 上海
        { lat: 34.0549, lng: -118.2426 }, // 洛杉矶
      ],
      originW: 94,
      destW: 140,
      apexW: 164,
      kind: "long-haul",
    },
    {
      id: "shanghai-singapore-regional-diagonal",
      waypoints: [
        { lat: 31.2304, lng: 121.4737 }, // 上海
        { lat: 1.3521, lng: 103.8198 }, // 新加坡
      ],
      originW: 94,
      destW: 138,
      apexW: 154,
      kind: "vertical",
    },
  ];

  const layouts = [
    { name: "portrait", cx: 360, cy: 434, globeR: 202, bounds: SHARE_GLOBE_CALLOUT_BOUNDS.portrait },
    { name: "landscape", cx: 300, cy: 348, globeR: 210, bounds: SHARE_GLOBE_CALLOUT_BOUNDS.landscape },
  ];

  for (const sc of scenarios) {
    const zoom = computeShareGlobeZoom(sc.waypoints);
    const cam = computeInitialCamera(sc.waypoints);
    const basis = createCameraBasis(cam.lat, cam.lng);

    for (const lay of layouts) {
      const projR = lay.globeR * zoom;
      const pts = sc.waypoints.map((wp) =>
        projectVec3(latLngToVec3(wp.lat, wp.lng), basis, projR, lay.cx, lay.cy, 0),
      );
      const maxLift = zoom > 1 ? 0.145 / zoom : 0.145;
      const arc0 = interpolateGreatCircle(sc.waypoints[0], sc.waypoints[1], 88, maxLift).map((pt) =>
        projectVec3(pt, basis, projR, lay.cx, lay.cy, pt.altitude),
      );
      const apexPt = arc0[Math.floor(arc0.length * 0.5)];
      const routeMinY = Math.min(...pts.map((p) => p.y), ...arc0.map((p) => p.y));
      const obstacles = pts.slice(1, -1).map((p) => ({ x: p.x, y: p.y, radius: 9 }));

      const originAnchor = { x: pts[0].x, y: pts[0].y, width: sc.originW, height: 27, dotRadius: 11 };
      const destAnchor = {
        x: pts[pts.length - 1].x,
        y: pts[pts.length - 1].y,
        width: sc.destW,
        height: 27,
        dotRadius: 12,
      };
      const apexAnchor = {
        x: apexPt.x,
        y: zoom > 1 ? Math.min(apexPt.y, routeMinY) : apexPt.y,
        width: sc.apexW,
        height: 24,
      };

      const res = layoutShareGlobeCallouts({
        origin: originAnchor,
        destination: destAnchor,
        apex: apexAnchor,
        obstacles,
        bounds: lay.bounds,
        minGap: 8,
      });

      assert.ok(res.origin && res.destination && res.apex, `${sc.id} [${lay.name}] missing callout`);
      const pills = [
        ["origin", res.origin],
        ["destination", res.destination],
        ["apex", res.apex],
      ];

      // 1. Pairwise zero overlap with >= 8 px (>= 6 px spec minimum) clear gap
      for (let i = 0; i < pills.length; i++) {
        for (let j = i + 1; j < pills.length; j++) {
          const [nameA, rectA] = pills[i];
          const [nameB, rectB] = pills[j];
          const gap = aabbSeparation(rectA, rectB);
          assert.ok(
            !rectsTouch(rectA, rectB) && gap >= 6,
            `${sc.id} [${lay.name}] ${nameA} vs ${nameB} overlap/tight gap=${gap}`,
          );
          assert.ok(
            gap >= 8,
            `${sc.id} [${lay.name}] ${nameA} vs ${nameB} gap=${gap} < 8px`,
          );
        }
      }

      // 2. Strict bounds & 9:16 vertical stage clearance (chips above, coordinate bar below, 36px margins)
      for (const [name, rect] of pills) {
        assert.ok(
          rect.left >= lay.bounds.minX &&
            rect.right <= lay.bounds.maxX &&
            rect.top >= lay.bounds.minY &&
            rect.bottom <= lay.bounds.maxY,
          `${sc.id} [${lay.name}] ${name} escaped bounds: ${JSON.stringify(rect)}`,
        );
        if (lay.name === "portrait") {
          assert.ok(
            rect.left >= 36 && rect.right <= 684,
            `${sc.id} [portrait] ${name} breached 36px side margins: [${rect.left}, ${rect.right}]`,
          );
          assert.ok(
            rect.top > portraitChipRowBottomY && rect.bottom < portraitCoordStripTopY,
            `${sc.id} [portrait] ${name} intruded into header chips or lower coordinate strip: [${rect.top}, ${rect.bottom}]`,
          );
        }
      }

      // 3. No callout covers any waypoint beacon core (including intermediate Tokyo node)
      const beaconCores = [
        { label: "origin-dot", x: originAnchor.x, y: originAnchor.y, r: 9 },
        { label: "dest-dot", x: destAnchor.x, y: destAnchor.y, r: 10 },
        ...obstacles.map((o, idx) => ({ label: `mid-dot-${idx}`, x: o.x, y: o.y, r: 7 })),
      ];
      for (const [name, rect] of pills) {
        for (const dot of beaconCores) {
          const dotRect = {
            left: dot.x - dot.r,
            top: dot.y - dot.r,
            right: dot.x + dot.r,
            bottom: dot.y + dot.r,
          };
          assert.equal(
            rectsTouch(rect, dotRect),
            false,
            `${sc.id} [${lay.name}] ${name} occluded ${dot.label}`,
          );
        }
      }

      // 4. Mode-specific natural placement assertions
      if (sc.kind === "short-horizontal") {
        // Shanghai hugs left outer side; Osaka hugs right outer side; apex sits cleanly above peak
        assert.ok(res.origin.right < originAnchor.x, `${sc.id} [${lay.name}] origin should sit left-outer`);
        assert.ok(res.destination.left > destAnchor.x, `${sc.id} [${lay.name}] dest should sit right-outer`);
        assert.ok(res.apex.bottom < routeMinY, `${sc.id} [${lay.name}] apex should float above route peak`);
      } else if (sc.kind === "vertical") {
        // Upper city sits above top dot; lower city sits below bottom dot
        assert.ok(res.origin.bottom < originAnchor.y, `${sc.id} [${lay.name}] upper city should sit above dot`);
        assert.ok(res.destination.top > destAnchor.y, `${sc.id} [${lay.name}] lower city should sit below dot`);
      } else if (sc.kind === "long-haul") {
        // Classic centered-below pills & top apex badge at 1.0x
        assert.equal(zoom, 1);
        assert.ok(res.origin.top > originAnchor.y, `${sc.id} [${lay.name}] long-haul origin sits below dot`);
        assert.ok(res.destination.top > destAnchor.y, `${sc.id} [${lay.name}] long-haul dest sits below dot`);
        assert.ok(res.apex.bottom < apexAnchor.y, `${sc.id} [${lay.name}] long-haul apex sits above arc`);
      }
    }
  }
});

test("renderRouteTraceShareCard renders boss Shanghai->Tokyo->Osaka short-haul route cleanly in both layouts", () => {
  const osakaResult = {
    target: "osaka.edge.example",
    resolved_ip: "203.104.209.71",
    protocol: "tcp",
    port: 443,
    reached: true,
    geo_degraded: false,
    backbone_tags: ["电信 CN2 GIA"],
    hops: [
      { ttl: 1, ip: "192.168.1.1", rtt_ms: 0.4 },
      { ttl: 2, ip: "100.64.0.1", rtt_ms: 1.9 },
      {
        ttl: 3,
        ip: "58.41.12.34",
        asn: "4812",
        country: "中国",
        province: "上海",
        city: "上海",
        isp: "电信",
        rtt_ms: 4.1,
        lat: 31.2304,
        lng: 121.4737,
      },
      {
        ttl: 4,
        ip: "59.43.138.22",
        asn: "4809",
        country: "中国",
        province: "上海",
        city: "上海",
        isp: "电信 CN2",
        rtt_ms: 5.3,
        lat: 31.2304,
        lng: 121.4737,
      },
      {
        ttl: 5,
        ip: "59.43.39.142",
        asn: "4809",
        country: "中国",
        province: "上海",
        city: "上海",
        isp: "电信 CN2",
        rtt_ms: 6.2,
        lat: 31.2304,
        lng: 121.4737,
      },
      { ttl: 6 },
      {
        ttl: 7,
        ip: "59.43.246.10",
        asn: "4809",
        country: "日本",
        province: "东京都",
        city: "东京",
        isp: "电信 CN2",
        rtt_ms: 39.8,
        lat: 35.6762,
        lng: 139.6503,
      },
      {
        ttl: 8,
        ip: "59.43.246.42",
        asn: "4809",
        country: "日本",
        province: "东京都",
        city: "东京",
        isp: "电信 CN2",
        rtt_ms: 41.2,
        lat: 35.6762,
        lng: 139.6503,
      },
      {
        ttl: 9,
        ip: "202.97.90.18",
        asn: "4134",
        country: "日本",
        province: "大阪府",
        city: "大阪市",
        isp: "NTT",
        rtt_ms: 48.6,
        lat: 34.6937,
        lng: 135.5023,
      },
      {
        ttl: 10,
        ip: "129.250.4.12",
        asn: "2914",
        country: "日本",
        province: "大阪府",
        city: "大阪市",
        isp: "NTT",
        rtt_ms: 49.9,
        lat: 34.6937,
        lng: 135.5023,
      },
      {
        ttl: 11,
        ip: "203.104.209.71",
        hostname: "osaka.edge.example",
        asn: "2914",
        country: "日本",
        province: "大阪府",
        city: "大阪市",
        isp: "目的节点",
        rtt_ms: 50.5,
        lat: 34.6937,
        lng: 135.5023,
      },
    ],
  };

  const model = buildShareCardModel(osakaResult, { maskSensitive: true, generatedAt: FIXED_DATE });
  assert.equal(model.headline.text, "上海 → 大阪市");
  assert.equal(model.globeRoute.waypoints.length, 3);
  assert.equal(model.globeRoute.waypoints[1].city, "东京");
  assert.equal(model.totalRawHops, 11);
  assert.equal(model.finalLatencyLabel, "50.5 ms");
  assert.ok(model.distanceKm !== null && model.distanceKm > 2100 && model.distanceKm < 2200);

  for (const layout of ["portrait", "landscape"]) {
    const { canvas, texts } = createRecordingCanvas();
    renderRouteTraceShareCard(canvas, model, layout);
    const expectedSpec = SHARE_CARD_SPECS[layout];
    assert.equal(canvas.width, expectedSpec.width * expectedSpec.dpr);
    assert.equal(canvas.height, expectedSpec.height * expectedSpec.dpr);
    const joined = texts.join("\n");
    assert.match(joined, /上海/);
    assert.match(joined, /大阪市/);
    assert.match(joined, /CN2 GIA · 2,\d{3} km/);
    assert.match(joined, /50\.5 ms/);
    if (layout === "portrait") {
      assert.match(joined, /ORIGIN/);
      assert.match(joined, /DESTINATION/);
      assert.match(joined, /中国 · 上海/);
      assert.match(joined, /日本 · 大阪市/);
    }
    assert.doesNotMatch(joined, /58\.41\.12\.34/);
    assert.doesNotMatch(joined, /203\.104\.209\.71/);
  }
});
