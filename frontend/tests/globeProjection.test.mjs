import assert from "node:assert/strict";
import test from "node:test";
import {
  buildGlobeRoute,
  clipRingToHemisphere,
  computeInitialCamera,
  createCameraBasis,
  greatCircleDistanceKm,
  hasValidCoords,
  haversineKm,
  interpolateGreatCircle,
  latLngToVec3,
  projectPoint,
} from "../src/utils/globeProjection.ts";
import { getWorldInlandWaterRings, getWorldLandRings } from "../src/utils/worldLandData.ts";

const SHANGHAI = { lat: 31.2304, lng: 121.4737 };
const TOKYO = { lat: 35.6762, lng: 139.6503 };
const SINGAPORE = { lat: 1.3521, lng: 103.8198 };
const LOS_ANGELES = { lat: 34.0522, lng: -118.2437 };
const SAN_JOSE = { lat: 37.3382, lng: -121.8863 };
const VANCOUVER = { lat: 49.2827, lng: -123.1207 };
const STOCKHOLM = { lat: 59.3293, lng: 18.0686 };
const FRANKFURT = { lat: 50.1109, lng: 8.6821 };
const LONDON = { lat: 51.5074, lng: -0.1278 };
const NEW_YORK = { lat: 40.71, lng: -74 };

test("projectPoint accurately projects center, cardinal limbs, and back hemisphere", () => {
  const r = 100;
  const cx = 200;
  const cy = 150;

  const center = projectPoint(30, 120, 30, 120, r, cx, cy);
  assert.equal(center.visible, true);
  assert.ok(Math.abs(center.x - cx) < 1e-9);
  assert.ok(Math.abs(center.y - cy) < 1e-9);
  assert.ok(Math.abs(center.z - 1) < 1e-9);

  // Antipode is directly behind
  const antipode = projectPoint(-30, -60, 30, 120, r, cx, cy);
  assert.equal(antipode.visible, false);
  assert.ok(antipode.z < -0.999999);

  // Equator view: +90 deg east -> (cx + r, cy), +90 deg north -> (cx, cy - r)
  const east = projectPoint(0, 90, 0, 0, r, cx, cy);
  assert.equal(east.visible, true);
  assert.ok(Math.abs(east.x - (cx + r)) < 1e-9);
  assert.ok(Math.abs(east.y - cy) < 1e-9);

  const north = projectPoint(90, 0, 0, 0, r, cx, cy);
  assert.equal(north.visible, true);
  assert.ok(Math.abs(north.x - cx) < 1e-9);
  assert.ok(Math.abs(north.y - (cy - r)) < 1e-9);

  // Far back side of equator is hidden
  const back = projectPoint(0, 130, 0, 0, r, cx, cy);
  assert.equal(back.visible, false);
  assert.ok(back.z < 0);

  // Elevated point scales outward radially
  const lifted = projectPoint(0, 60, 0, 0, r, cx, cy, 0.1);
  const surface = projectPoint(0, 60, 0, 0, r, cx, cy, 0);
  assert.equal(lifted.visible, true);
  assert.ok(Math.abs((lifted.x - cx) - (surface.x - cx) * 1.1) < 1e-9);
});

test("interpolateGreatCircle crosses the 180° Pacific antimeridian on shortest arc", () => {
  const pts = interpolateGreatCircle(SHANGHAI, LOS_ANGELES, 64, 0.08);
  assert.equal(pts.length, 65);

  const mid = pts[32];
  // Shortest arc between Shanghai (121.5°E) and Los Angeles (-118.2°W) crosses ~180° over North Pacific
  assert.ok(Math.abs(mid.lng) > 165, `expected Pacific midpoint near ±180°, got lng=${mid.lng}`);
  assert.ok(mid.lat > 45 && mid.lat < 58, `expected North Pacific arc latitude, got lat=${mid.lat}`);
  assert.ok(mid.altitude > 0.04, `expected positive radial lift at midpoint, got ${mid.altitude}`);
  assert.equal(pts[0].altitude, 0);
  assert.equal(pts[pts.length - 1].altitude, 0);

  // Ensure NO point wanders across Europe or Atlantic (lng in [-60, 60])
  for (const p of pts) {
    assert.ok(
      p.lng < -60 || p.lng > 60,
      `trans-Pacific arc unexpectedly crossed Europe/Atlantic at lng=${p.lng}`,
    );
  }

  // Sum of segment chord distances must match true ~10,420 km great-circle distance
  let sumKm = 0;
  for (let i = 0; i + 1 < pts.length; i++) {
    sumKm += greatCircleDistanceKm(pts[i], pts[i + 1]);
  }
  const directKm = greatCircleDistanceKm(SHANGHAI, LOS_ANGELES);
  assert.ok(directKm > 10000 && directKm < 10800, `direct distance=${directKm}`);
  assert.ok(Math.abs(sumKm - directKm) < 5, `arc sum=${sumKm}, direct=${directKm}`);
});

test("interpolateGreatCircle handles coincident, zero-lift, and antipodal endpoints safely", () => {
  const same = interpolateGreatCircle(SHANGHAI, SHANGHAI, 16, 0.08);
  assert.equal(same.length, 2);
  assert.equal(same[0].altitude, 0);
  assert.equal(same[1].altitude, 0);

  const flat = interpolateGreatCircle(SHANGHAI, TOKYO, 20, 0);
  assert.ok(flat.every((p) => p.altitude === 0));

  const anti = interpolateGreatCircle({ lat: 31, lng: 121 }, { lat: -31, lng: -59 }, 24, 0.08);
  assert.equal(anti.length, 25);
  for (const p of anti) {
    assert.ok(Number.isFinite(p.lat) && Number.isFinite(p.lng) && Number.isFinite(p.altitude));
    assert.ok(Math.abs(Math.hypot(p.x, p.y, p.z) - 1) < 1e-6);
  }
});

test("buildGlobeRoute filters invalid coords, clusters consecutive same-city hops, and preserves revisits", () => {
  assert.equal(hasValidCoords({ lat: 0, lng: 0 }), false);
  assert.equal(hasValidCoords({ lat: 51.5, lng: 0 }), true);
  assert.equal(hasValidCoords({ lat: 0, lng: 103.8 }), true);
  assert.equal(hasValidCoords({ lat: NaN, lng: 120 }), false);
  assert.equal(hasValidCoords({ lat: 95, lng: 120 }), false);
  assert.equal(hasValidCoords({ lat: 31, lng: 185 }), false);

  const hops = [
    { ttl: 1, ip: "198.51.100.1", rtt_ms: 0.4, lat: 0, lng: 0 }, // placeholder -> skipped
    { ttl: 2 }, // timeout -> skipped
    { ttl: 3, ip: "198.51.100.3", rtt_ms: 4.2, country: "中国", province: "上海", city: "上海", asn: "4809", isp: "电信", lat: 31.2304, lng: 121.4737 },
    { ttl: 4, ip: "198.51.100.4", rtt_ms: 6.8, country: "中国", province: "上海", city: "上海", asn: "4809", isp: "电信 CN2", lat: 31.24, lng: 121.48 }, // < 0.05° -> clustered
    { ttl: 5, ip: "198.51.100.5", rtt_ms: 132.5, country: "美国", province: "加利福尼亚", city: "洛杉矶", asn: "4809", isp: "China Telecom", lat: 34.0522, lng: -118.2437 },
    { ttl: 6, ip: "198.51.100.6", rtt_ms: 158.1, country: "加拿大", province: "不列颠哥伦比亚", city: "温哥华", asn: "2914", isp: "NTT", lat: 49.2827, lng: -123.1207 },
    { ttl: 7, ip: "198.51.100.7", rtt_ms: 171.3, country: "美国", province: "加利福尼亚", city: "洛杉矶", asn: "13335", isp: "Cloudflare", lat: 34.0522, lng: -118.2437 }, // revisit -> distinct waypoint
  ];

  const route = buildGlobeRoute(hops);
  assert.equal(route.filteredOutlierCount, 0);
  assert.equal(route.waypoints.length, 4);
  assert.equal(route.segments.length, 3);

  const wp0 = route.waypoints[0];
  assert.equal(wp0.label, "上海");
  assert.deepEqual(wp0.ttls, [3, 4]);
  assert.deepEqual(wp0.hopIndices, [2, 3]);
  assert.equal(wp0.minRttMs, 4.2);
  assert.equal(wp0.maxRttMs, 6.8);
  assert.deepEqual(wp0.asns, ["4809"]);
  assert.deepEqual(wp0.isps, ["电信", "电信 CN2"]);
  assert.equal(wp0.isStart, true);
  assert.equal(wp0.isEnd, false);

  // Non-consecutive revisit to LA stays a distinct final waypoint
  assert.equal(route.waypoints[1].label, "洛杉矶");
  assert.equal(route.waypoints[2].label, "温哥华");
  assert.equal(route.waypoints[3].label, "洛杉矶");
  assert.equal(route.waypoints[3].isEnd, true);
  assert.equal(route.segments[0].crossesAntimeridian, true);
  assert.equal(route.hopIndexToWaypoint.get(3), 0);
  assert.equal(route.hopIndexToWaypoint.get(6), 3);
  assert.equal(route.ttlToWaypoint.get(6), 2);
});

test("buildGlobeRoute degrades cleanly for single-city and coordinate-less traces", () => {
  const single = buildGlobeRoute([
    { ttl: 1, ip: "198.51.100.1", rtt_ms: 3.1, city: "上海", lat: 31.23, lng: 121.47 },
    { ttl: 2, ip: "198.51.100.2", rtt_ms: 4.5, city: "上海", lat: 31.235, lng: 121.475 },
  ]);
  assert.equal(single.waypoints.length, 1);
  assert.equal(single.segments.length, 0);
  assert.equal(single.waypoints[0].isStart, true);
  assert.equal(single.waypoints[0].isEnd, true);

  const empty = buildGlobeRoute([
    { ttl: 1, ip: "198.51.100.1", rtt_ms: 1.2 },
    { ttl: 2, ip: "198.51.100.2", rtt_ms: 2.3, lat: 0, lng: 0 },
  ]);
  assert.equal(empty.waypoints.length, 0);
  assert.equal(empty.segments.length, 0);
  assert.equal(empty.filteredOutlierCount, 0);
});

test("haversineKm computes accurate spherical great-circle distances including antimeridian", () => {
  assert.equal(haversineKm(SHANGHAI, SHANGHAI), 0);

  const shLax = haversineKm(SHANGHAI, LOS_ANGELES);
  assert.ok(shLax > 10300 && shLax < 10550, `SH->LAX=${shLax}`);
  assert.ok(Math.abs(shLax - haversineKm(LOS_ANGELES, SHANGHAI)) < 1e-6);

  const laxSto = haversineKm(LOS_ANGELES, STOCKHOLM);
  assert.ok(laxSto > 8800 && laxSto < 8950, `LAX->STO=${laxSto}`);

  const laxYvr = haversineKm(LOS_ANGELES, VANCOUVER);
  assert.ok(laxYvr > 1700 && laxYvr < 1780, `LAX->YVR=${laxYvr}`);

  // Consistent with vector-dot greatCircleDistanceKm
  assert.ok(Math.abs(shLax - greatCircleDistanceKm(SHANGHAI, LOS_ANGELES)) < 1e-6);
});

test("buildGlobeRoute filters Arelion Stockholm GeoIP outlier and merges Los Angeles hops", () => {
  const hops = [
    { ttl: 1, ip: "198.51.100.1", rtt_ms: 0.4, lat: 0, lng: 0 },
    { ttl: 4, ip: "203.0.113.4", rtt_ms: 3.3, country: "中国", province: "上海", city: "上海", asn: "4134", isp: "电信", ...SHANGHAI },
    { ttl: 5, ip: "203.0.113.5", rtt_ms: 6.6, country: "中国", province: "上海", city: "上海", asn: "4134", isp: "电信 163", ...SHANGHAI },
    { ttl: 9, ip: "203.0.113.9", rtt_ms: 154.6, country: "美国", province: "加利福尼亚", city: "洛杉矶", asn: "4134", isp: "China Telecom", ...LOS_ANGELES },
    { ttl: 10, ip: "203.0.113.10", rtt_ms: 156.2, country: "美国", province: "加利福尼亚", city: "洛杉矶", asn: "4134", isp: "China Telecom", ...LOS_ANGELES },
    { ttl: 11, ip: "62.115.140.1", rtt_ms: 154.6, country: "瑞典", province: "斯德哥尔摩", city: "斯德哥尔摩", asn: "1299", isp: "Arelion", ...STOCKHOLM },
    { ttl: 12 }, // timeout
    { ttl: 14, ip: "198.51.100.14", rtt_ms: 164.9, country: "美国", province: "加利福尼亚", city: "洛杉矶", asn: "36352", isp: "RackNerd", ...LOS_ANGELES },
  ];

  const route = buildGlobeRoute(hops);
  assert.equal(route.filteredOutlierCount, 1);
  assert.equal(route.waypoints.length, 2);
  assert.equal(route.segments.length, 1);

  assert.equal(route.waypoints[0].label, "上海");
  assert.equal(route.waypoints[0].isStart, true);
  assert.equal(route.waypoints[0].isEnd, false);

  const lax = route.waypoints[1];
  assert.equal(lax.label, "洛杉矶");
  assert.equal(lax.isStart, false);
  assert.equal(lax.isEnd, true);
  assert.deepEqual(lax.ttls, [9, 10, 14]);
  assert.deepEqual(lax.hopIndices, [3, 4, 7]);
  assert.equal(lax.minRttMs, 154.6);
  assert.equal(lax.maxRttMs, 164.9);
  assert.deepEqual(lax.asns, ["4134", "36352"]);
  assert.deepEqual(lax.isps, ["China Telecom", "RackNerd"]);

  // Filtered hop 11 (index 5) is omitted from map lookup tables so hover stays silent
  assert.equal(route.hopIndexToWaypoint.has(5), false);
  assert.equal(route.ttlToWaypoint.has(11), false);
  assert.equal(route.hopIndexToWaypoint.get(7), 1);

  // Resulting camera centers cleanly over the Pacific rather than skewing to the Arctic
  const cam = computeInitialCamera(route.waypoints);
  assert.ok(Math.abs(cam.lng) > 165, `expected Pacific camera lng near ±180°, got ${cam.lng}`);
});

test("buildGlobeRoute filters IT7 Vancouver GeoIP outlier and merges Los Angeles hops", () => {
  const hops = [
    { ttl: 3, ip: "203.0.113.3", rtt_ms: 4.4, country: "中国", province: "上海", city: "上海", asn: "4809", isp: "电信 CN2", ...SHANGHAI },
    { ttl: 8, ip: "203.0.113.8", rtt_ms: 133.1, country: "美国", province: "加利福尼亚", city: "洛杉矶", asn: "4809", isp: "China Telecom", ...LOS_ANGELES },
    { ttl: 9, ip: "203.0.113.9", rtt_ms: 132.3, country: "加拿大", province: "不列颠哥伦比亚", city: "温哥华", asn: "25820", isp: "IT7", ...VANCOUVER },
    { ttl: 10, ip: "203.0.113.10", rtt_ms: 131.3, country: "美国", province: "加利福尼亚", city: "洛杉矶", asn: "25820", isp: "IT7", ...LOS_ANGELES },
  ];

  const route = buildGlobeRoute(hops);
  assert.equal(route.filteredOutlierCount, 1);
  assert.equal(route.waypoints.length, 2);
  assert.equal(route.waypoints[0].label, "上海");
  assert.equal(route.waypoints[1].label, "洛杉矶");
  assert.deepEqual(route.waypoints[1].ttls, [8, 10]);
  assert.deepEqual(route.waypoints[1].hopIndices, [1, 3]);
  assert.equal(route.waypoints[1].minRttMs, 131.3);
  assert.equal(route.waypoints[1].maxRttMs, 133.1);
  assert.equal(route.hopIndexToWaypoint.has(2), false);
});

test("buildGlobeRoute filters cross-city rebound outlier without merging distinct cities (LA -> Stockholm -> San Jose)", () => {
  const hops = [
    { ttl: 1, ip: "203.0.113.1", rtt_ms: 5, country: "中国", province: "上海", city: "上海", ...SHANGHAI },
    { ttl: 8, ip: "203.0.113.8", rtt_ms: 155, country: "美国", province: "加利福尼亚", city: "洛杉矶", ...LOS_ANGELES },
    { ttl: 9, ip: "62.115.140.1", rtt_ms: 155, country: "瑞典", province: "斯德哥尔摩", city: "斯德哥尔摩", ...STOCKHOLM },
    { ttl: 10, ip: "203.0.113.10", rtt_ms: 158, country: "美国", province: "加利福尼亚", city: "圣何塞", ...SAN_JOSE },
  ];

  const route = buildGlobeRoute(hops);
  assert.equal(route.filteredOutlierCount, 1);
  assert.deepEqual(route.waypoints.map((w) => w.label), ["上海", "洛杉矶", "圣何塞"]);
  assert.equal(route.segments.length, 2);
  assert.equal(route.waypoints[2].isEnd, true);
});

test("buildGlobeRoute preserves legitimate intercontinental and detour routes with zero false positives", () => {
  // 1. Shanghai -> Tokyo -> Singapore
  const asiaDetour = buildGlobeRoute([
    { ttl: 1, ip: "203.0.113.1", rtt_ms: 5, city: "上海", ...SHANGHAI },
    { ttl: 2, ip: "203.0.113.2", rtt_ms: 35, city: "东京", ...TOKYO },
    { ttl: 3, ip: "203.0.113.3", rtt_ms: 102, city: "新加坡", ...SINGAPORE },
  ]);
  assert.equal(asiaDetour.filteredOutlierCount, 0);
  assert.deepEqual(asiaDetour.waypoints.map((w) => w.label), ["上海", "东京", "新加坡"]);

  // 2. Shanghai -> Singapore -> Frankfurt
  const sinFra = buildGlobeRoute([
    { ttl: 1, ip: "203.0.113.1", rtt_ms: 5, city: "上海", ...SHANGHAI },
    { ttl: 2, ip: "203.0.113.2", rtt_ms: 75, city: "新加坡", ...SINGAPORE },
    { ttl: 3, ip: "203.0.113.3", rtt_ms: 240, city: "法兰克福", ...FRANKFURT },
  ]);
  assert.equal(sinFra.filteredOutlierCount, 0);
  assert.deepEqual(sinFra.waypoints.map((w) => w.label), ["上海", "新加坡", "法兰克福"]);

  // 3. Shanghai -> Los Angeles -> Frankfurt -> London
  const shLaxFraLon = buildGlobeRoute([
    { ttl: 1, ip: "203.0.113.1", rtt_ms: 5, city: "上海", ...SHANGHAI },
    { ttl: 2, ip: "203.0.113.2", rtt_ms: 140, city: "洛杉矶", ...LOS_ANGELES },
    { ttl: 3, ip: "203.0.113.3", rtt_ms: 280, city: "法兰克福", ...FRANKFURT },
    { ttl: 4, ip: "203.0.113.4", rtt_ms: 295, city: "伦敦", ...LONDON },
  ]);
  assert.equal(shLaxFraLon.filteredOutlierCount, 0);
  assert.deepEqual(shLaxFraLon.waypoints.map((w) => w.label), ["上海", "洛杉矶", "法兰克福", "伦敦"]);

  // 4. Legitimate waypoint with ICMP rate-limited high RTT is never falsely dropped
  const rateLimitedReal = buildGlobeRoute([
    { ttl: 1, ip: "203.0.113.1", rtt_ms: 5, city: "上海", ...SHANGHAI },
    { ttl: 2, ip: "203.0.113.2", rtt_ms: 210, city: "新加坡", ...SINGAPORE },
    { ttl: 3, ip: "203.0.113.3", rtt_ms: 240, city: "法兰克福", ...FRANKFURT },
  ]);
  assert.equal(rateLimitedReal.filteredOutlierCount, 0);
  assert.deepEqual(rateLimitedReal.waypoints.map((w) => w.label), ["上海", "新加坡", "法兰克福"]);

  // 5. Outlier with ICMP rate-limited high RTT is still caught via detour condition 3b
  const rateLimitedOutlier = buildGlobeRoute([
    { ttl: 1, ip: "203.0.113.1", rtt_ms: 5, city: "上海", ...SHANGHAI },
    { ttl: 2, ip: "203.0.113.2", rtt_ms: 154.6, city: "洛杉矶", ...LOS_ANGELES },
    { ttl: 3, ip: "62.115.140.1", rtt_ms: 220, city: "斯德哥尔摩", ...STOCKHOLM },
    { ttl: 4, ip: "203.0.113.4", rtt_ms: 164.9, city: "洛杉矶", ...LOS_ANGELES },
  ]);
  assert.equal(rateLimitedOutlier.filteredOutlierCount, 1);
  assert.deepEqual(rateLimitedOutlier.waypoints.map((w) => w.label), ["上海", "洛杉矶"]);

  // 6. Extended route after high-RTT outlier (SH -> LA -> Stockholm 220ms -> LA -> NY):
  // detour-first ranking removes Stockholm (detour ~17,761 km) rather than the following real LA hop.
  const extendedHighRttOutlier = buildGlobeRoute([
    { ttl: 1, ip: "203.0.113.1", rtt_ms: 5, city: "上海", ...SHANGHAI },
    { ttl: 2, ip: "203.0.113.2", rtt_ms: 154.6, city: "洛杉矶", ...LOS_ANGELES },
    { ttl: 3, ip: "62.115.140.1", rtt_ms: 220, city: "斯德哥尔摩", ...STOCKHOLM },
    { ttl: 4, ip: "203.0.113.4", rtt_ms: 164.9, city: "洛杉矶", ...LOS_ANGELES },
    { ttl: 5, ip: "203.0.113.5", rtt_ms: 225, city: "纽约", ...NEW_YORK },
  ]);
  assert.equal(extendedHighRttOutlier.filteredOutlierCount, 1);
  assert.deepEqual(extendedHighRttOutlier.waypoints.map((w) => w.label), ["上海", "洛杉矶", "纽约"]);
  assert.deepEqual(extendedHighRttOutlier.waypoints[0].ttls, [1]);
  assert.deepEqual(extendedHighRttOutlier.waypoints[1].ttls, [2, 4]);
  assert.deepEqual(extendedHighRttOutlier.waypoints[2].ttls, [5]);
  assert.deepEqual(extendedHighRttOutlier.waypoints[1].hopIndices, [1, 3]);
  assert.equal(extendedHighRttOutlier.waypoints[1].minRttMs, 154.6);
  assert.equal(extendedHighRttOutlier.waypoints[1].maxRttMs, 164.9);
  assert.equal(extendedHighRttOutlier.ttlToWaypoint.has(3), false);
  assert.equal(extendedHighRttOutlier.hopIndexToWaypoint.has(2), false);
  assert.equal(extendedHighRttOutlier.hopIndexToWaypoint.get(0), 0);
  assert.equal(extendedHighRttOutlier.hopIndexToWaypoint.get(1), 1);
  assert.equal(extendedHighRttOutlier.hopIndexToWaypoint.get(3), 1);
  assert.equal(extendedHighRttOutlier.hopIndexToWaypoint.get(4), 2);
  assert.equal(extendedHighRttOutlier.ttlToWaypoint.get(1), 0);
  assert.equal(extendedHighRttOutlier.ttlToWaypoint.get(2), 1);
  assert.equal(extendedHighRttOutlier.ttlToWaypoint.get(4), 1);
  assert.equal(extendedHighRttOutlier.ttlToWaypoint.get(5), 2);
});

test("buildGlobeRoute conservatively keeps hops when RTT evidence is missing or zero", () => {
  const missingMiddleRtt = buildGlobeRoute([
    { ttl: 1, ip: "203.0.113.1", rtt_ms: 5, city: "上海", ...SHANGHAI },
    { ttl: 2, ip: "203.0.113.2", rtt_ms: 155, city: "洛杉矶", ...LOS_ANGELES },
    { ttl: 3, ip: "62.115.140.1", city: "斯德哥尔摩", ...STOCKHOLM },
    { ttl: 4, ip: "203.0.113.4", rtt_ms: 160, city: "洛杉矶", ...LOS_ANGELES },
  ]);
  assert.equal(missingMiddleRtt.filteredOutlierCount, 0);
  assert.equal(missingMiddleRtt.waypoints.length, 4);

  const zeroRttNeighbor = buildGlobeRoute([
    { ttl: 1, ip: "203.0.113.1", rtt_ms: 5, city: "上海", ...SHANGHAI },
    { ttl: 2, ip: "203.0.113.2", rtt_ms: 0, city: "洛杉矶", ...LOS_ANGELES },
    { ttl: 3, ip: "62.115.140.1", rtt_ms: 155, city: "斯德哥尔摩", ...STOCKHOLM },
    { ttl: 4, ip: "203.0.113.4", rtt_ms: 160, city: "洛杉矶", ...LOS_ANGELES },
  ]);
  assert.equal(zeroRttNeighbor.filteredOutlierCount, 0);
  assert.equal(zeroRttNeighbor.waypoints.length, 4);
});

test("buildGlobeRoute handles consecutive multi-hop outliers and never removes start or end waypoints", () => {
  // Consecutive hops at same drifted city cluster into 1 outlier and get filtered cleanly
  const sameCityMultiHop = buildGlobeRoute([
    { ttl: 1, ip: "203.0.113.1", rtt_ms: 5, city: "上海", ...SHANGHAI },
    { ttl: 2, ip: "203.0.113.2", rtt_ms: 154, city: "洛杉矶", ...LOS_ANGELES },
    { ttl: 3, ip: "62.115.140.1", rtt_ms: 154.5, city: "斯德哥尔摩", ...STOCKHOLM },
    { ttl: 4, ip: "62.115.140.2", rtt_ms: 155.1, city: "斯德哥尔摩", ...STOCKHOLM },
    { ttl: 5, ip: "203.0.113.5", rtt_ms: 160, city: "洛杉矶", ...LOS_ANGELES },
  ]);
  assert.equal(sameCityMultiHop.filteredOutlierCount, 1);
  assert.deepEqual(sameCityMultiHop.waypoints.map((w) => w.label), ["上海", "洛杉矶"]);
  assert.deepEqual(sameCityMultiHop.waypoints[1].ttls, [2, 5]);

  // Consecutive hops drifted to two distinct distant cities both get removed iteratively
  const twoDistinctOutliers = buildGlobeRoute([
    { ttl: 1, ip: "203.0.113.1", rtt_ms: 5, city: "上海", ...SHANGHAI },
    { ttl: 2, ip: "203.0.113.2", rtt_ms: 154, city: "洛杉矶", ...LOS_ANGELES },
    { ttl: 3, ip: "62.115.140.1", rtt_ms: 154.5, city: "斯德哥尔摩", ...STOCKHOLM },
    { ttl: 4, ip: "203.0.113.4", rtt_ms: 155, city: "法兰克福", ...FRANKFURT },
    { ttl: 5, ip: "203.0.113.5", rtt_ms: 160, city: "洛杉矶", ...LOS_ANGELES },
  ]);
  assert.equal(twoDistinctOutliers.filteredOutlierCount, 2);
  assert.deepEqual(twoDistinctOutliers.waypoints.map((w) => w.label), ["上海", "洛杉矶"]);
  assert.deepEqual(twoDistinctOutliers.waypoints[1].ttls, [2, 5]);

  // Start and end waypoints are never removed even with physically impossible RTTs
  const twoEndpointsOnly = buildGlobeRoute([
    { ttl: 1, ip: "203.0.113.1", rtt_ms: 5, city: "上海", ...SHANGHAI },
    { ttl: 2, ip: "62.115.140.1", rtt_ms: 5, city: "斯德哥尔摩", ...STOCKHOLM },
  ]);
  assert.equal(twoEndpointsOnly.filteredOutlierCount, 0);
  assert.deepEqual(twoEndpointsOnly.waypoints.map((w) => w.label), ["上海", "斯德哥尔摩"]);

  // Endpoint drifted to Stockholm does not remove the endpoint OR falsely blame the preceding LA hop
  const driftedEndpoint = buildGlobeRoute([
    { ttl: 1, ip: "203.0.113.1", rtt_ms: 5, city: "上海", ...SHANGHAI },
    { ttl: 2, ip: "203.0.113.2", rtt_ms: 154, city: "洛杉矶", ...LOS_ANGELES },
    { ttl: 3, ip: "62.115.140.1", rtt_ms: 154.6, city: "斯德哥尔摩", ...STOCKHOLM },
  ]);
  assert.equal(driftedEndpoint.filteredOutlierCount, 0);
  assert.deepEqual(driftedEndpoint.waypoints.map((w) => w.label), ["上海", "洛杉矶", "斯德哥尔摩"]);

  // Start drifted to Stockholm is never deleted
  const driftedStart = buildGlobeRoute([
    { ttl: 1, ip: "62.115.140.1", rtt_ms: 5, city: "斯德哥尔摩", ...STOCKHOLM },
    { ttl: 2, ip: "203.0.113.2", rtt_ms: 154, city: "洛杉矶", ...LOS_ANGELES },
    { ttl: 3, ip: "203.0.113.3", rtt_ms: 158, city: "圣何塞", ...SAN_JOSE },
  ]);
  assert.equal(driftedStart.filteredOutlierCount, 0);
  assert.deepEqual(driftedStart.waypoints.map((w) => w.label), ["斯德哥尔摩", "洛杉矶", "圣何塞"]);
});

test("computeInitialCamera frames canonical Asia, Pacific, and Europe routes cleanly", () => {
  const cases = [
    { name: "SH->TYO", pts: [SHANGHAI, TOKYO], minZoom: 1.2, maxZoom: 1.5 },
    { name: "SH->SIN", pts: [SHANGHAI, SINGAPORE], minZoom: 1.1, maxZoom: 1.35 },
    { name: "SH->LAX", pts: [SHANGHAI, LOS_ANGELES], minZoom: 0.99, maxZoom: 1.05 },
    { name: "SH->LAX->YVR->LAX", pts: [SHANGHAI, LOS_ANGELES, VANCOUVER, LOS_ANGELES], minZoom: 0.99, maxZoom: 1.05 },
    { name: "SH->FRA", pts: [SHANGHAI, FRANKFURT], minZoom: 0.99, maxZoom: 1.05 },
  ];

  for (const tc of cases) {
    const cam = computeInitialCamera(tc.pts);
    assert.ok(cam.lat >= -75 && cam.lat <= 75, `${tc.name} lat out of range: ${cam.lat}`);
    assert.ok(cam.zoom >= tc.minZoom && cam.zoom <= tc.maxZoom, `${tc.name} zoom=${cam.zoom}`);
    for (const pt of tc.pts) {
      const p = projectPoint(pt.lat, pt.lng, cam.lat, cam.lng, 100, 100, 100);
      assert.equal(p.visible, true, `${tc.name} endpoint not visible on front hemisphere`);
      assert.ok(p.z > 0.45, `${tc.name} endpoint too close to limb: z=${p.z}`);
    }
  }

  // Trans-Pacific camera must point over the Pacific (|lng| > 155°)
  const pac = computeInitialCamera([SHANGHAI, LOS_ANGELES]);
  assert.ok(Math.abs(pac.lng) > 165, `expected Pacific camera lng near ±180°, got ${pac.lng}`);

  // Multi-city skewed trans-oceanic route (4 domestic cities + New York):
  // centroid alone would push New York behind the horizon; fallback must keep all 5 visible.
  const multiCityTransOcean = [
    { lat: 39.9, lng: 116.4 },     // 北京
    { lat: 31.23, lng: 121.47 },   // 上海
    { lat: 23.13, lng: 113.26 },   // 广州
    { lat: 22.3, lng: 114.17 },    // 香港
    { lat: 40.71, lng: -74.0 },    // 纽约
  ];
  const skewedCam = computeInitialCamera(multiCityTransOcean);
  assert.ok(skewedCam.lat >= -75 && skewedCam.lat <= 75, `skewedCam lat=${skewedCam.lat}`);
  assert.equal(skewedCam.zoom, 1);
  for (const pt of multiCityTransOcean) {
    const p = projectPoint(pt.lat, pt.lng, skewedCam.lat, skewedCam.lng, 100, 100, 100);
    assert.equal(p.visible, true, `waypoint (${pt.lat}, ${pt.lng}) hidden on initial view`);
    assert.ok(p.z > 0, `waypoint (${pt.lat}, ${pt.lng}) expected z > 0, got ${p.z}`);
  }

  // Single city and empty degrade cleanly
  const singleCam = computeInitialCamera([SHANGHAI]);
  assert.ok(Math.abs(singleCam.lat - SHANGHAI.lat) < 1e-6);
  assert.ok(Math.abs(singleCam.lng - SHANGHAI.lng) < 1e-6);
  const emptyCam = computeInitialCamera([]);
  assert.ok(Number.isFinite(emptyCam.lat) && Number.isFinite(emptyCam.lng) && emptyCam.zoom === 1);
});

test("worldLandData decodes Natural Earth 110m rings and hemisphere clipper stays finite across viewpoints", () => {
  const land = getWorldLandRings();
  const water = getWorldInlandWaterRings();
  assert.ok(land.length >= 120, `expected Natural Earth 110m rings, got ${land.length}`);
  assert.equal(water.length, 1);

  let totalVertices = 0;
  for (const ring of land) {
    assert.ok(ring.length >= 3);
    totalVertices += ring.length;
    for (const [lng, lat] of ring) {
      assert.ok(lng >= -180 && lng <= 180 && lat >= -90 && lat <= 90);
    }
  }
  assert.ok(totalVertices > 4000, `expected >4000 real coastline vertices, got ${totalVertices}`);

  const vecRings = land.map((ring) => ring.map(([lng, lat]) => latLngToVec3(lat, lng)));
  const cameras = [
    [35, 135],
    [48, -175],
    [50, 70],
    [40, -100],
    [15, 110],
    [0, 20],
    [70, 0],
    [-70, 0],
  ];

  for (const [lat, lng] of cameras) {
    const basis = createCameraBasis(lat, lng);
    let visiblePolys = 0;
    for (const vr of vecRings) {
      const clipped = clipRingToHemisphere(vr, basis);
      visiblePolys += clipped.polygons.length;
      for (const poly of clipped.polygons) {
        assert.ok(poly.length >= 3);
        for (const [x, y] of poly) {
          assert.ok(Number.isFinite(x) && Number.isFinite(y));
          assert.ok(Math.hypot(x, y) <= 1.001, `clipped vertex outside unit disk: (${x}, ${y})`);
        }
      }
    }
    assert.ok(visiblePolys > 0, `no visible land polygons for camera (${lat}, ${lng})`);
  }
});
