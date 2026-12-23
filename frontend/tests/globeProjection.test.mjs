import assert from "node:assert/strict";
import test from "node:test";
import {
  buildGlobeRoute,
  clipRingToHemisphere,
  computeInitialCamera,
  createCameraBasis,
  greatCircleDistanceKm,
  hasValidCoords,
  interpolateGreatCircle,
  latLngToVec3,
  projectPoint,
} from "../src/utils/globeProjection.ts";
import { getWorldInlandWaterRings, getWorldLandRings } from "../src/utils/worldLandData.ts";

const SHANGHAI = { lat: 31.2304, lng: 121.4737 };
const TOKYO = { lat: 35.6762, lng: 139.6503 };
const SINGAPORE = { lat: 1.3521, lng: 103.8198 };
const LOS_ANGELES = { lat: 34.0522, lng: -118.2437 };
const VANCOUVER = { lat: 49.2827, lng: -123.1207 };
const FRANKFURT = { lat: 50.1109, lng: 8.6821 };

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
