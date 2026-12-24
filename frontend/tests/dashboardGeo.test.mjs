import test from "node:test";
import assert from "node:assert/strict";
import { projectPoint, hasValidCoords, interpolateGreatCircle } from "../src/utils/globeProjection.ts";
import {
  horizonPoint,
  projectFlight,
  isPinVisible,
  placeBearings,
  computeBearingTether,
  intersects,
  originPresets,
  resolvePlace,
  clusterNodes,
  cameraFor,
  flagSrc,
} from "../src/utils/dashboardGeo.ts";

test("city names, bounded codes, regions and emoji work offline", () => {
  assert.equal(resolvePlace("JP-OSA-2").name, "大阪");
  assert.equal(resolvePlace("edge", "🇬🇧").code, "GB");
  assert.equal(resolvePlace("node", "🇺🇸 西雅图").name, "西雅图");
  assert.equal(resolvePlace("research"), undefined);
  assert.equal(resolvePlace("unknown"), undefined);
  assert.equal(resolvePlace("sg-01").name, "新加坡");
  assert.ok(flagSrc("HK").startsWith("data:image/svg+xml,"));
  assert.equal(flagSrc("XX"), undefined);
});
test("cache wins over tag and no gateway is fabricated", () => {
  assert.equal(resolvePlace("JP-TYO", "", { country_code: "US", city: "Seattle" }).name, "西雅图");
  assert.equal(resolvePlace("LAX", "", { country_code: "JP", city: "Tokyo", lat: 34, lng: 139 }).lat, 34);
  assert.equal(resolvePlace("LAX", "", { lat: 0, lng: 0 }).name, "洛杉矶");
  const nodes = {
    groups: [],
    proxies: { a: { name: "東京-NRT" }, b: { name: "Tokyo" }, c: { name: "unknown" }, d: { name: "LAX" } },
    geo_cache: {},
  };
  const map = clusterNodes(nodes, { node: "LAX", delay_ms: 21 });
  assert.equal(map.origin, undefined);
  assert.equal(map.pops.length, 3);
  assert.equal(map.pops[1].nodes.length, 2);
  assert.equal(map.pops[2].point, undefined);
  assert.equal(cameraFor(map, true).lng, -118.24);
  assert.notEqual(cameraFor(map).lng, cameraFor(map, true).lng);
  assert.deepEqual(cameraFor(clusterNodes()), { lat: 20, lng: 120, zoom: 0 });
  nodes.geo_cache.__gateway_origin__ = { lat: 10, lng: 20, source: "route_trace" };
  assert.deepEqual(clusterNodes(nodes).origin, { lat: 10, lng: 20 });
});

test("manual origin is opt-in and uses an offline city centre", () => {
  const options = Object.values(originPresets).flat();
  assert.ok(options.length >= 35 && options.length <= 45);
  assert.ok(options.every((p) => p.city && p.country && p.country_code && hasValidCoords(p)));
  const { lat, lng } = options[0];
  const nodes = {
    groups: [],
    proxies: {},
    geo_cache: { __gateway_origin__: { lat, lng, source: "manual" } },
  };
  assert.deepEqual(clusterNodes(nodes).origin, { lat, lng });
});

test("intercontinental global view keeps the primary and gateway in front", () => {
  const pops = [
    { point: { lat: 51.5, lng: 0 } },
    { point: { lat: 22.32, lng: 114.17 } },
    { point: { lat: 35.68, lng: 139.69 } },
    { point: { lat: 34.05, lng: -118.24 }, primary: true },
  ];
  for (const origin of [undefined, { lat: 31.23, lng: 121.47 }]) {
    const view = cameraFor({ pops, origin });
    const depth = (p) => projectPoint(p.lat, p.lng, view.lat, view.lng, 1, 0, 0).z;
    assert.ok(view.lat >= -28 && view.lat <= 34);
    assert.ok(depth(pops[3].point) >= (origin ? 0.25 : 0.35));
    if (origin) assert.ok(depth(origin) >= 0.25);
  }
});

const stage = { cx: 720, cy: 460, r: 418, w: 1440, h: 530, inset: 290 };
test("great-circle limb is independent of tessellation and joins both projected halves exactly", () => {
  const origin = { lat: 31, lng: 121 },
    pop = { lat: 51.5, lng: 0 },
    view = { lat: 22, lng: 174 };
  const route = (count) =>
    projectFlight(
      interpolateGreatCircle(origin, pop, count, 0).map((p) => ({ ...p, lift: 0 })),
      pop,
      view,
      stage,
    );
  const a = route(3),
    b = route(101);
  assert.ok(a.z < 0);
  assert.ok(Math.abs(a.theta - b.theta) < 1e-9);
  const cut = a.front.at(-1);
  assert.deepEqual(cut, a.back[0]);
  assert.ok(Math.abs(Math.hypot(cut[0] - stage.cx, cut[1] - stage.cy) - stage.r) < 1e-9);
  assert.ok(cut[1] < 100);
  const projected = projectPoint(pop.lat, pop.lng, view.lat, view.lng, stage.r, stage.cx, stage.cy);
  assert.deepEqual(a.back.at(-1), [projected.x, projected.y]);
  assert.deepEqual([b.x, b.y, b.z], [projected.x, projected.y, projected.z]);
  const isolated = projectFlight([], pop, view, stage);
  assert.deepEqual(isolated.front, []);
  assert.deepEqual(isolated.back, []);
  assert.equal(isolated.theta, Math.atan2(projected.y - stage.cy, projected.x - stage.cx));
  assert.equal(horizonPoint(undefined, { x: 0, y: 0, z: -1 }).theta, -Math.PI / 2);
});

test("bearings separate by at least 18 degrees across the seam without clipping or covering controls", () => {
  for (const frame of [stage, { cx: 180, cy: 218, r: 176, h: 250, w: 360, inset: 0 }]) {
    for (const theta of [-Math.PI / 2, Math.PI, 0, Math.PI / 2]) {
      const items = ["GB", "NL", "DE"].map((id, i) => ({ id, theta: theta + (i - 1) * 0.01 }));
      const controls = [frame.cx - 70, frame.h * 0.62, frame.cx + 70, frame.h];
      const placed = placeBearings(items, frame, [controls]);
      assert.equal(placed.length, items.length);
      for (const [i, p] of placed.entries()) {
        assert.ok(p.box[0] >= frame.inset && p.box[2] <= frame.w - frame.inset);
        assert.ok(p.box[1] >= 0 && p.box[3] < frame.h);
        assert.equal(intersects(p.box, controls), false);
        for (const q of placed.slice(0, i)) {
          assert.equal(intersects(p.box, q.box), false);
          assert.ok(Math.acos(Math.cos(p.angle - q.angle)) >= Math.PI / 10 - 1e-9);
        }
      }
    }
  }
});

test("a front-facing Honshu pin touching the meter stays on the globe", () => {
  const frame = { cx: 720, cy: 500, r: 450, w: 1440, h: 800, inset: 250, meter: [620, 330, 820, 450] };
  const pin = projectFlight([], { lat: 35.68, lng: 139.69 }, { lat: 24, lng: 156 }, frame);
  assert.ok(intersects(frame.meter, [pin.x - 17, pin.y - 17, pin.x + 17, pin.y + 17]));
  assert.ok(isPinVisible(pin, frame));
  assert.ok(isPinVisible({ ...pin, z: 0.08 }, frame));
  assert.ok(!isPinVisible({ ...pin, z: 0.079 }, frame));
  assert.ok(!isPinVisible({ ...pin, x: frame.inset }, frame));
  assert.ok(!isPinVisible({ ...pin, y: frame.h }, frame));
});

test("displaced adjacent rim beacons keep micro-anchors locked on true horizon cut points without piercing the globe", () => {
  const frame = { w: 1440, h: 530, cx: 720, cy: 460.7, r: 418.7, inset: 289.35 };
  const items = [
    { id: "GB", theta: -Math.PI / 2 },
    { id: "NL", theta: -Math.PI / 2 + 0.01 },
  ];
  const placed = placeBearings(items, frame, []);
  assert.equal(placed.length, 2);
  assert.equal(intersects(placed[0].box, placed[1].box), false);

  const chip = { w: 115, h: 26 };
  const chipBoxes = placed.map((m) => [
    m.x - chip.w / 2 - 2,
    m.y - chip.h / 2 - 2,
    m.x + chip.w / 2 + 2,
    m.y + chip.h / 2 + 2,
  ]);
  for (const [i, m] of placed.entries()) {
    const theta = items[i].theta;
    const expectedAx = frame.cx + frame.r * Math.cos(theta);
    const expectedAy = frame.cy + frame.r * Math.sin(theta);
    const tether = computeBearingTether(
      m,
      theta,
      frame,
      chip,
      chipBoxes.filter((_, j) => j !== i),
    );
    assert.ok(tether, `tether ${m.id} should exist`);
    assert.ok(Math.abs(tether.ax - expectedAx) < 1e-9, `anchor x for ${m.id} must stay on true limb cut`);
    assert.ok(Math.abs(tether.ay - expectedAy) < 1e-9, `anchor y for ${m.id} must stay on true limb cut`);
    assert.ok(tether.d && tether.d.startsWith("M"), `tether ${m.id} should connect to displaced capsule`);
    // Verify the rendered tether path stays outside the globe disc (never cuts through the Earth).
    const nums = tether.d.match(/-?\d+(?:\.\d+)?/g).map(Number);
    if (tether.d.includes("Q")) {
      const [ax, ay, qx, qy, ex, ey] = nums;
      for (let s = 0; s <= 16; s++) {
        const t = s / 16;
        const mt = 1 - t;
        const px = mt * mt * ax + 2 * mt * t * qx + t * t * ex;
        const py = mt * mt * ay + 2 * mt * t * qy + t * t * ey;
        assert.ok(Math.hypot(px - frame.cx, py - frame.cy) >= frame.r - 1);
      }
    } else {
      const [ax, ay, ex, ey] = nums;
      for (let s = 0; s <= 16; s++) {
        const t = s / 16;
        const px = ax + (ex - ax) * t;
        const py = ay + (ey - ay) * t;
        assert.ok(Math.hypot(px - frame.cx, py - frame.cy) >= frame.r - 1);
      }
    }
  }

  // Large angular displacement where a direct chord would cut into the globe must curve outside or omit the needle,
  // while still keeping the anchor strictly on the true horizon crossing.
  const farAngle = -Math.PI / 2 + 0.85;
  const farMarker = {
    x: frame.cx + (frame.r + 48) * Math.cos(farAngle),
    y: frame.cy + (frame.r + 48) * Math.sin(farAngle),
    angle: farAngle,
  };
  const farTheta = -Math.PI / 2 + 0.02;
  const farTether = computeBearingTether(farMarker, farTheta, frame, chip, []);
  assert.ok(farTether);
  assert.ok(Math.abs(farTether.ax - (frame.cx + frame.r * Math.cos(farTheta))) < 1e-9);
  assert.ok(Math.abs(farTether.ay - (frame.cy + frame.r * Math.sin(farTheta))) < 1e-9);
  if (farTether.d) {
    assert.ok(farTether.d.includes("Q"), "large angular wrap should use exterior curve instead of chord through Earth");
    const [ax, ay, qx, qy, ex, ey] = farTether.d.match(/-?\d+(?:\.\d+)?/g).map(Number);
    for (let s = 0; s <= 16; s++) {
      const t = s / 16;
      const mt = 1 - t;
      const px = mt * mt * ax + 2 * mt * t * qx + t * t * ex;
      const py = mt * mt * ay + 2 * mt * t * qy + t * t * ey;
      assert.ok(Math.hypot(px - frame.cx, py - frame.cy) >= frame.r - 1);
    }
  }
});
