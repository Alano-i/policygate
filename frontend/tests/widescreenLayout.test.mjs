import test from "node:test";
import assert from "node:assert/strict";
import { computeGlobeProjectionFrame } from "../src/utils/dashboardGeo.ts";

test("computeGlobeProjectionFrame scales cleanly across standard and ultrawide viewports without overlapping side rails or clipping focus top", () => {
  const cases = [
    { name: "1440x900", w: 1440, h: 530, inset: 285 },
    { name: "1920x1080", w: 1920, h: 710, inset: 373 },
    { name: "2560x1080", w: 2560, h: 710, inset: 461 },
    { name: "2560x1440", w: 2560, h: 1052, inset: 461 },
    { name: "3440x1440", w: 3440, h: 1052, inset: 464 },
    { name: "3840x2160", w: 3840, h: 1720, inset: 464 },
    { name: "5120x1440", w: 5120, h: 1052, inset: 464 },
  ];

  const byName = new Map();
  for (const c of cases) {
    const cx = c.w / 2;
    const global = computeGlobeProjectionFrame({ w: c.w, h: c.h, cx, inset: c.inset }, 0);
    const focus = computeGlobeProjectionFrame({ w: c.w, h: c.h, cx, inset: c.inset }, 1);
    byName.set(c.name, { global, focus });

    // Never collide with left/right rails.
    assert.ok(cx - global.r >= c.inset, `${c.name} global globe overlaps rail`);
    assert.ok(cx - focus.r >= c.inset, `${c.name} focus globe overlaps rail`);
    // Top ticks stay inside the viewport without clipping in both global and focus states.
    const globalTickReach = 27 * (global.r / 418);
    assert.ok(global.cy - global.r > globalTickReach, `${c.name} global top ticks clip outside scene`);
    const focusTopTickY = focus.cy - focus.r - 20 * (focus.r / 418);
    assert.ok(focusTopTickY >= 0, `${c.name} focus top tick clips outside scene: ${focusTopTickY}`);
    assert.ok(focus.r > global.r, `${c.name} focus mode should stay zoomed in beyond global radius`);
  }

  // Ultrawide high-res displays expand beyond the old 660/720 caps.
  assert.ok(byName.get("3440x1440").global.r > 660);
  assert.ok(byName.get("3440x1440").focus.r > 720);
  assert.ok(byName.get("3840x2160").global.r > byName.get("3440x1440").global.r);
  assert.ok(byName.get("3840x2160").global.r <= 980);
  assert.ok(byName.get("3840x2160").focus.r <= 1100);

  // Mobile narrow viewport keeps compact layout without rail inset.
  const mobile = computeGlobeProjectionFrame({ w: 390, h: 310, cx: 195, inset: 0 }, 0);
  assert.ok(mobile.r > 0 && mobile.r <= 210);
  assert.equal(mobile.cy, mobile.globalR + 32);

  // Focus mode on 4K expands beyond global radius while staying within side rail bounds and top viewport bounds.
  const uhdFocus = byName.get("3840x2160").focus;
  const uhdGlobal = byName.get("3840x2160").global;
  assert.ok(uhdFocus.r > uhdGlobal.r && uhdFocus.r <= 1100);
  assert.ok(1920 - uhdFocus.r >= 464);
  const uhdFocusTopTickY = uhdFocus.cy - uhdFocus.r - 20 * (uhdFocus.r / 418);
  assert.ok(uhdFocusTopTickY >= 0, `4K focus top tick clipped: ${uhdFocusTopTickY}`);

  // Non-negative lower bound protection against negative or zero dimensions.
  for (const edge of [
    { w: -1, h: 100, cx: -0.5, inset: 0 },
    { w: 100, h: -5, cx: 50, inset: 0 },
    { w: 0, h: 0, cx: 0, inset: 0 },
  ]) {
    const g = computeGlobeProjectionFrame(edge, 0);
    const f = computeGlobeProjectionFrame(edge, 1);
    assert.ok(Number.isFinite(g.r) && g.r >= 0);
    assert.ok(Number.isFinite(g.globalR) && g.globalR >= 0);
    assert.ok(Number.isFinite(f.r) && f.r >= 0);
    assert.ok(Number.isFinite(f.focusR) && f.focusR >= 0);
  }
});
