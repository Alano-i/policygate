import test from "node:test";
import assert from "node:assert/strict";
import { projectPoint, hasValidCoords } from "../src/utils/globeProjection.ts";
import { originPresets, resolvePlace, clusterNodes, cameraFor, flagSrc } from "../src/utils/dashboardGeo.ts";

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
