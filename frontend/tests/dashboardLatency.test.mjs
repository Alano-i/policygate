import test from "node:test";
import assert from "node:assert/strict";
import {
  WAVE_MIN_PEAK_BPS,
  buildLatencySeriesGeometry,
  buildWavePaths,
  computeLatencyAxisTop,
  isValidLatencyPoint,
  monotoneCurvePath,
  smoothWaveSeries,
} from "../src/utils/dashboardLatency.ts";

function parsePathYCoords(path) {
  const nums = [];
  const tokens = path.match(/[MLC][^MLC]*/g) ?? [];
  for (const token of tokens) {
    const coords = token
      .slice(1)
      .trim()
      .split(/[\s,]+/)
      .map(Number);
    for (let i = 1; i < coords.length; i += 2) nums.push(coords[i]);
  }
  return nums;
}

test("computeLatencyAxisTop handles empty, normal, spike-capped, and clean 4-divisible scales", () => {
  assert.deepEqual(computeLatencyAxisTop([]), { top: 200, capped: false });
  assert.deepEqual(computeLatencyAxisTop([0, -10, NaN]), { top: 200, capped: false });

  // Small stable latency stays un-capped with clean ticks.
  const low = computeLatencyAxisTop([92, 95, 98, 101, 104, 99, 106, 97]);
  assert.equal(low.capped, false);
  assert.equal(low.top, 120);
  assert.equal(low.top % 40, 0);

  // Realistic 4-series dataset with 3 extreme spikes (1459 / 1577 / 3749 ms) caps around ~640.
  const baseline = [
    ...Array.from({ length: 40 }, (_, i) => 92 + (i % 7)),
    ...Array.from({ length: 40 }, (_, i) => 99 + (i % 6)),
    ...Array.from({ length: 40 }, (_, i) => 270 + (i % 18)),
    ...Array.from({ length: 40 }, (_, i) => 460 + (i % 38)),
  ];
  const withSpikes = [...baseline, 1459, 1577, 3749];
  const capped = computeLatencyAxisTop(withSpikes);
  assert.equal(capped.capped, true);
  assert.equal(capped.top, 640);
  assert.equal(capped.top % 4, 0);

  // Hiding the other 3 series and leaving only JP-CN2-GIA (~99 ms) shrinks axis to 120-200 ms.
  const jpOnly = computeLatencyAxisTop(Array.from({ length: 30 }, (_, i) => 94 + (i % 24)));
  assert.equal(jpOnly.capped, false);
  assert.ok(jpOnly.top >= 120 && jpOnly.top <= 200);

  // Moderate high latency without extreme outlier spike is not truncated.
  const highSteady = computeLatencyAxisTop([620, 680, 710, 750, 790, 820, 860, 890]);
  assert.equal(highSteady.capped, false);
  assert.equal(highSteady.top, 1000);
  assert.equal(highSteady.top % 200, 0);

  // Fewer than 6 samples never triggers outlier capping.
  const tinyWithSpike = computeLatencyAxisTop([90, 95, 98, 100, 1200]);
  assert.equal(tinyWithSpike.capped, false);
  assert.equal(tinyWithSpike.top, 1400);
});

test("monotoneCurvePath prevents overshoot and handles edge lengths", () => {
  assert.equal(monotoneCurvePath([], 10, 117), "");
  assert.equal(monotoneCurvePath([{ x: 40, y: 80 }], 10, 117), "");
  assert.equal(
    monotoneCurvePath(
      [
        { x: 40, y: 100 },
        { x: 80, y: 50 },
      ],
      10,
      117,
    ),
    "M40 100 L80 50",
  );

  // Sharp spike adjacent to baseline near the 0-line (maxY=117) must never dip below baseline or 0-line.
  const spikePts = [
    { x: 40, y: 112 },
    { x: 60, y: 111 },
    { x: 80, y: 10 },
    { x: 100, y: 111 },
    { x: 120, y: 112 },
  ];
  const path = monotoneCurvePath(spikePts, 10, 117);
  assert.match(path, /^M40 112 C/);
  const ys = parsePathYCoords(path);
  assert.ok(ys.length > 5);
  for (const y of ys) {
    assert.ok(y >= 10 && y <= 112, `control or endpoint y=${y} overshot [10, 112]`);
  }

  // Extreme non-uniform x spacing triggers Fritsch-Carlson alpha^2 + beta^2 <= 9 scaling and stays bounded.
  const nonUniform = [
    { x: 0, y: 115 },
    { x: 100, y: 114 },
    { x: 104, y: 10 },
    { x: 108, y: 114 },
    { x: 208, y: 115 },
  ];
  const nuPath = monotoneCurvePath(nonUniform, 10, 117);
  for (const y of parsePathYCoords(nuPath)) {
    assert.ok(y >= 10 && y <= 115, `non-uniform y=${y} overshot [10, 115]`);
  }
});

test("buildLatencySeriesGeometry strips 1-2 point isolated spikes, merges single timeout, and soft-bridges multi-point outage", () => {
  const top = 640;
  const x = (ts) => ts / 900;
  const y = (v) => 100 - (v / top) * 90;

  const points = [
    { ts: 0, delay_ms: 92, ok: true },
    { ts: 900, delay_ms: 96, ok: true },
    { ts: 1800, delay_ms: null, ok: false }, // Single timeout -> merges seamlessly into main segment
    { ts: 2700, delay_ms: 3749, ok: true }, // 1-point isolated spike -> stripped from main curve, preserved in spikes
    { ts: 3600, delay_ms: 94, ok: true },
    { ts: 4500, delay_ms: null, ok: false }, // 3 consecutive timeouts -> soft dashed bridge (no visual hole)
    { ts: 5400, delay_ms: null, ok: false },
    { ts: 6300, delay_ms: null, ok: false },
    { ts: 7200, delay_ms: 95, ok: true },
    { ts: 8100, delay_ms: 1459, ok: true }, // 2-point isolated spike -> also stripped from main curve
    { ts: 9000, delay_ms: 1577, ok: true },
    { ts: 9900, delay_ms: 98, ok: true },
    { ts: 10800, delay_ms: 102, ok: true },
  ];

  // Passing reversed points still produces identical sorted geometry.
  const geo = buildLatencySeriesGeometry([...points].reverse(), top, x, y);

  // Two continuous baseline segments (before and after the 3-point outage), connected by 1 dashed bridge.
  assert.equal(geo.segments.length, 2);
  assert.deepEqual(
    geo.segments.map((s) => s.length),
    [3, 3],
  );
  // Main curve stays entirely within normal baseline Y range (no vertical needles up to y(top)=10).
  for (const pt of geo.segments.flat()) {
    assert.ok(pt.y > 80 && pt.y < 90, `expected baseline y in (80, 90), got ${pt.y}`);
  }

  // 3-point outage produces a soft dashed bridge between ts=3600 and ts=7200; single timeout leaves zero gap.
  assert.equal(geo.bridges.length, 1);
  assert.deepEqual(geo.bridges[0], {
    x1: x(3600),
    y1: y(94),
    x2: x(7200),
    y2: y(95),
  });

  // All 3 isolated spikes preserve real delay_ms, top-rail y, and interpolated baselineY.
  assert.equal(geo.spikes.length, 3);
  assert.equal(geo.spikes[0].ts, 2700);
  assert.equal(geo.spikes[0].delay_ms, 3749);
  assert.equal(geo.spikes[0].x, x(2700));
  assert.equal(geo.spikes[0].y, y(top));
  assert.ok(geo.spikes[0].baselineY > 85 && geo.spikes[0].baselineY < 88);
  assert.deepEqual(
    geo.spikes.map((s) => s.delay_ms),
    [3749, 1459, 1577],
  );

  // Single endpoint at last baseline point, zero orphan isolated points.
  assert.deepEqual(geo.endpoint, {
    ts: 10800,
    delay_ms: 102,
    x: x(10800),
    y: y(102),
    isSpike: false,
  });
  assert.deepEqual(geo.isolatedPoints, []);
});

test("buildLatencySeriesGeometry keeps sustained >=3 over-top degradation on top rail and anchors endpoint on last baseline when trailing point is isolated spike", () => {
  const top = 640;
  const x = (ts) => ts / 900;
  const y = (v) => 100 - (v / top) * 90;

  // Sustained >= 3 over-top samples remain on the main curve as a flat top plateau.
  const sustained = buildLatencySeriesGeometry(
    [
      { ts: 0, delay_ms: 100, ok: true },
      { ts: 900, delay_ms: 1200, ok: true },
      { ts: 1800, delay_ms: 1350, ok: true },
      { ts: 2700, delay_ms: 1500, ok: true },
      { ts: 3600, delay_ms: 110, ok: true },
    ],
    top,
    x,
    y,
  );
  assert.equal(sustained.segments.length, 1);
  assert.equal(sustained.segments[0].length, 5);
  assert.equal(sustained.spikes.length, 0);
  assert.deepEqual(
    sustained.segments[0].slice(1, 4).map((p) => p.y),
    [y(top), y(top), y(top)],
  );

  // Entire series > top is also plotted along the top rail.
  const allHigh = buildLatencySeriesGeometry(
    [
      { ts: 0, delay_ms: 900, ok: true },
      { ts: 900, delay_ms: 1100, ok: true },
    ],
    top,
    x,
    y,
  );
  assert.equal(allHigh.segments.length, 1);
  assert.equal(allHigh.segments[0].length, 2);
  assert.equal(allHigh.spikes.length, 0);
  assert.equal(allHigh.endpoint?.isSpike, true);
  assert.equal(allHigh.endpoint?.y, y(top));

  // Trailing isolated spike leaves endpoint anchored at the last normal baseline point (no mid-air orphan dot).
  const trailingSpike = buildLatencySeriesGeometry(
    [
      { ts: 0, delay_ms: 96, ok: true },
      { ts: 900, delay_ms: 100, ok: true },
      { ts: 1800, delay_ms: 2100, ok: true },
    ],
    top,
    x,
    y,
  );
  assert.equal(trailingSpike.segments.length, 1);
  assert.equal(trailingSpike.segments[0].length, 2);
  assert.equal(trailingSpike.spikes.length, 1);
  assert.equal(trailingSpike.spikes[0].delay_ms, 2100);
  assert.equal(trailingSpike.spikes[0].baselineY, y(100));
  assert.deepEqual(trailingSpike.endpoint, {
    ts: 900,
    delay_ms: 100,
    x: x(900),
    y: y(100),
    isSpike: false,
  });

  // Two consecutive timeouts within 2400s still produce a soft dashed bridge; >6h historical blank stays unbridged.
  const twoTimeoutsAndHugeBlank = buildLatencySeriesGeometry(
    [
      { ts: 0, delay_ms: 100, ok: true },
      { ts: 600, delay_ms: null, ok: false },
      { ts: 1200, delay_ms: null, ok: false },
      { ts: 1800, delay_ms: 105, ok: true },
      { ts: 28800, delay_ms: 108, ok: true }, // 7.5h gap (> 6h) -> stays unbridged
      { ts: 57600, delay_ms: 110, ok: true }, // 8h gap (> 6h) -> ts=28800 is an unbridged isolated point
      { ts: 58500, delay_ms: 112, ok: true },
    ],
    top,
    x,
    y,
  );
  assert.equal(twoTimeoutsAndHugeBlank.segments.length, 4);
  assert.equal(twoTimeoutsAndHugeBlank.bridges.length, 1);
  assert.equal(twoTimeoutsAndHugeBlank.bridges[0].x1, x(0));
  assert.equal(twoTimeoutsAndHugeBlank.bridges[0].x2, x(1800));
  assert.deepEqual(twoTimeoutsAndHugeBlank.isolatedPoints, [{ x: x(28800), y: y(108) }]);
  assert.equal(isValidLatencyPoint({ ts: 0, delay_ms: 0, ok: true }), false);
});

test("buildWavePaths pins zeros to baseline, dampens idle noise, and keeps light flow visible during upload bursts", () => {
  // All zeros stay strictly pinned at bottom (y = 59) with no artificial lift.
  const allZero = buildWavePaths(
    Array.from({ length: 12 }, () => ({ down: 0, up: 0 })),
  );
  assert.equal(allZero.peak, WAVE_MIN_PEAK_BPS);
  for (const pt of [...allZero.down.points, ...allZero.up.points]) {
    assert.equal(pt.y, 59);
  }
  assert.match(allZero.down.area, /V60 H0 Z$/);

  // Idle 1-3 KB/s traffic stays calm and low under the 64 KB/s floor.
  const idle = buildWavePaths([
    { down: 1024, up: 512 },
    { down: 2048, up: 1024 },
    { down: 3072, up: 1536 },
    { down: 1536, up: 512 },
  ]);
  assert.equal(idle.peak, WAVE_MIN_PEAK_BPS);
  for (const pt of idle.down.points) {
    assert.ok(pt.y >= 52 && pt.y <= 59, `idle y=${pt.y} should stay low near baseline`);
  }

  // Smooth triangular filter preserves boundary weights and softens single-second spikes.
  const smoothed = smoothWaveSeries([0, 0, 100, 0, 0]).map((v) => Number(v.toFixed(6)));
  assert.deepEqual(smoothed, [0, 22, 56, 22, 0]);
  assert.deepEqual(
    smoothWaveSeries([100, 0, 0]).map((v) => Number(v.toFixed(6))),
    [75, 22, 0],
  );

  // Continuous ~66 KB/s download with 3 single-second ~2.8 MB/s upload bursts.
  const burstIndices = new Set([10, 24, 38]);
  const mixedRates = Array.from({ length: 48 }, (_, i) => ({
    down: (58 + Math.round(Math.sin(i * 0.45) * 14 + 8)) * 1024,
    up: burstIndices.has(i) ? 2.8 * 1024 * 1024 : 0,
  }));
  const wave = buildWavePaths(mixedRates);

  // Download (~66 KB/s) stays clearly visible at roughly 20%-35% height (y around 39-47).
  const downHeights = wave.down.points.map((p) => (59 - p.y) / 55);
  const avgDownRatio = downHeights.reduce((a, b) => a + b, 0) / downHeights.length;
  assert.ok(
    avgDownRatio >= 0.2 && avgDownRatio <= 0.36,
    `expected light download ratio in [0.20, 0.36], got ${avgDownRatio.toFixed(3)}`,
  );

  // Zero-upload samples far from bursts stay strictly on the baseline.
  assert.equal(wave.up.points[0].y, 59);
  assert.equal(wave.up.points[47].y, 59);

  // Zero overshoot on both line paths: every coordinate stays within [4, 59].
  for (const line of [wave.down.line, wave.up.line]) {
    const ys = parsePathYCoords(line);
    assert.ok(ys.length > 10);
    for (const y of ys) {
      assert.ok(y >= 4 && y <= 59, `wave control/endpoint y=${y} overshot [4, 59]`);
    }
  }
});
