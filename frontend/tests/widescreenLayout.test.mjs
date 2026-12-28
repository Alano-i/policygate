import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { computeGlobeProjectionFrame } from "../src/utils/dashboardGeo.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const srcRoot = resolve(__dirname, "../src");

function readSrc(rel) {
  return readFileSync(resolve(srcRoot, rel), "utf8");
}

function extractClassTokenSets(source) {
  const sets = [];
  for (const m of source.matchAll(/className\s*=\s*(?:"([^"]*)"|'([^']*)'|\{`([^`]*)`\})/g)) {
    const raw = (m[1] ?? m[2] ?? m[3] ?? "").replace(/\$\{[^}]*\}/g, " ");
    const tokens = new Set(raw.split(/\s+/).filter(Boolean));
    if (tokens.size > 0) sets.push(tokens);
  }
  return sets;
}

function hasElementWithClasses(source, requiredTokens, forbiddenTokens = []) {
  return extractClassTokenSets(source).some(
    (tokens) =>
      requiredTokens.every((t) => tokens.has(t)) &&
      forbiddenTokens.every((t) => !tokens.has(t))
  );
}

function extractCssRuleDeclarations(css, selectorFragment) {
  const results = [];
  for (const m of css.matchAll(/([^{}]+)\{([^{}]+)\}/g)) {
    const selector = m[1].replace(/\s+/g, " ").trim();
    if (!selector.includes(selectorFragment)) continue;
    const decls = new Map();
    for (const part of m[2].split(";")) {
      const idx = part.indexOf(":");
      if (idx <= 0) continue;
      const prop = part.slice(0, idx).trim();
      const val = part.slice(idx + 1).replace(/\s+/g, "").trim();
      if (prop) decls.set(prop, val);
    }
    results.push({ selector, decls });
  }
  return results;
}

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

test("TrafficDashboard StackedTrendChart observes persistent container across empty-to-data transitions and prevents X-axis label overlap", () => {
  const traffic = readSrc("pages/TrafficDashboard.tsx");
  // Both empty state and data state share containerRef so ResizeObserver stays attached across transitions.
  const refMatches = traffic.match(/ref=\{containerRef\}/g) || [];
  assert.ok(refMatches.length >= 2, "containerRef must be attached in both empty and data branches");
  assert.match(traffic, /new ResizeObserver\(sync\)/);
  assert.match(traffic, /ro\.disconnect\(\)/);
  assert.match(traffic, /const minLabelGapPx = 72/);
  assert.match(traffic, /\(lastIdx - idx\) \* slotW >= minLabelGapPx/);
});

test("Dashboard.css uses fluid full-width widescreen container while preserving compact breakpoints", () => {
  const css = readSrc("pages/Dashboard.css");

  const rootRules = extractCssRuleDeclarations(css, ".pg-dashboard");
  const hasDecl = (prop, expected) => rootRules.some((r) => r.decls.get(prop) === expected);

  assert.ok(hasDecl("--pgd-max-w", "100%"), "Dashboard root must set --pgd-max-w: 100%");
  assert.ok(!hasDecl("--pgd-max-w", "2160px"), "Dashboard root must not hard-lock --pgd-max-w to 2160px");
  assert.ok(hasDecl("--pgd-edge-x", "var(--pgd-pad)"), "Dashboard root must set fluid --pgd-edge-x");
  assert.ok(
    hasDecl("--pgd-panel-h", "clamp(270px,20svh,340px)"),
    "Dashboard root must set fluid --pgd-panel-h"
  );

  const railRules = extractCssRuleDeclarations(css, ".pg-dashboard .rail");
  assert.ok(
    railRules.some((r) => r.decls.get("width") === "clamp(240px,16.5vw,390px)"),
    "Dashboard rail must use fluid clamp width"
  );

  const summaryRules = extractCssRuleDeclarations(css, ".pg-dashboard .summary.summary-2col");
  assert.ok(
    summaryRules.some((r) => (r.decls.get("grid-template-columns") || "").includes("760px")),
    "Dashboard 2-col summary must expand to 760px"
  );

  // Existing responsive breakpoints remain intact (whitespace-normalized).
  const normalizedCss = css.replace(/\s+/g, " ");
  for (const bp of [
    /@media\s*\(max-width:\s*1280px\)/,
    /@media\s*\(max-width:\s*1120px\)/,
    /@media\s*\(max-width:\s*970px\)/,
    /@media\s*\(max-width:\s*760px\)/,
    /@media\s*\(max-width:\s*580px\)/,
    /@media\s*\(max-width:\s*380px\)/,
    /@media\s*\(min-width:\s*971px\)\s*and\s*\(max-height:\s*899px\)/,
  ]) {
    assert.match(normalizedCss, bp, `missing preserved breakpoint: ${bp}`);
  }
});

test("Main console layout and key pages expand cleanly on widescreen while keeping compact auth and comfortable settings", () => {
  const app = readSrc("App.tsx");
  assert.ok(
    hasElementWithClasses(app, ["w-full", "max-w-[2400px]", "mx-auto"]),
    "App main container must expand to max-w-[2400px]"
  );
  assert.ok(
    !hasElementWithClasses(app, ["max-w-6xl", "mx-auto"]),
    "App main container must no longer be capped at max-w-6xl"
  );
  // Login & startup loading cards stay compact.
  assert.ok(
    hasElementWithClasses(app, ["pp-card", "max-w-sm", "w-full"]),
    "Auth/startup cards must stay compact at max-w-sm"
  );

  const topbar = readSrc("components/Topbar.tsx");
  assert.ok(
    hasElementWithClasses(topbar, ["max-w-md", "xl:max-w-lg", "2xl:max-w-2xl"]),
    "Topbar search/title container must scale across xl and 2xl"
  );

  const indexCss = readSrc("index.css");
  assert.match(indexCss, /--breakpoint-3xl:\s*131\.25rem/);

  const overview = readSrc("pages/Overview.tsx");
  assert.ok(
    hasElementWithClasses(overview, ["grid", "lg:grid-cols-3", "2xl:grid-cols-4", "3xl:grid-cols-5"]),
    "Overview scene/region grids must expand to 5 columns at 3xl"
  );
  assert.ok(
    hasElementWithClasses(overview, ["grid", "xl:grid-cols-3", "2xl:grid-cols-4", "3xl:grid-cols-5"]),
    "Overview utility groups grid must align at 5 columns at 3xl"
  );

  const scenes = readSrc("pages/ScenesRegions.tsx");
  assert.ok(
    hasElementWithClasses(scenes, ["grid", "xl:grid-cols-3", "2xl:grid-cols-4", "3xl:grid-cols-5"]),
    "ScenesRegions grid must expand to 5 columns at 3xl"
  );

  const nodes = readSrc("pages/NodesManager.tsx");
  assert.ok(
    hasElementWithClasses(nodes, ["grid", "lg:grid-cols-2", "2xl:grid-cols-3", "3xl:grid-cols-4"]),
    "NodesManager grid must expand to 4 columns at 3xl"
  );
  assert.ok(
    hasElementWithClasses(nodes, ["grid", "md:grid-cols-2", "2xl:grid-cols-3", "3xl:grid-cols-4"]),
    "NodesManager secondary grid must expand to 4 columns at 3xl"
  );

  const rules = readSrc("pages/RulesWorkbench.tsx");
  assert.ok(
    hasElementWithClasses(rules, ["truncate", "max-w-[16rem]", "lg:max-w-md", "xl:max-w-xl", "2xl:max-w-xl"], ["2xl:max-w-3xl"]),
    "RulesWorkbench detail cell must remain bounded at 2xl:max-w-xl"
  );

  const settings = readSrc("pages/SystemSettings.tsx");
  assert.ok(
    hasElementWithClasses(settings, ["space-y-5", "w-full", "max-w-[1680px]", "mx-auto"]),
    "SystemSettings must preserve comfortable max-w-[1680px] reading cap"
  );
});
