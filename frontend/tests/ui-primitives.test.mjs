import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  hasRenderableNode,
  isDrawerModal,
  MOBILE_DRAWER_MEDIA_QUERY,
  resolveOptionCardNextIndex,
  resolveSegmentedNextIndex,
} from "../src/components/ui/helpers.ts";

function readSrc(relPath) {
  return fs.readFileSync(new URL(`../src/${relPath}`, import.meta.url), "utf8");
}

function hexToRgb(hex) {
  const clean = hex.replace("#", "");
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function mixSrgb(c1, c2, ratio1) {
  return [
    c1[0] * ratio1 + c2[0] * (1 - ratio1),
    c1[1] * ratio1 + c2[1] * (1 - ratio1),
    c1[2] * ratio1 + c2[2] * (1 - ratio1),
  ];
}

function relativeLuminance(rgb) {
  const toLin = (v) => {
    const s = v / 255;
    return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  const [r, g, b] = rgb.map(toLin);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(c1, c2) {
  const l1 = relativeLuminance(c1);
  const l2 = relativeLuminance(c2);
  const [hi, lo] = l1 >= l2 ? [l1, l2] : [l2, l1];
  return (hi + 0.05) / (lo + 0.05);
}

test("App.tsx delegates shell chrome to dedicated Sidebar, MobileBottomNav, LoginView, and DirtyDraftBanner components", () => {
  const appSource = readSrc("App.tsx");
  const navItemsSource = readSrc("components/navItems.tsx");
  const sidebarSource = readSrc("components/Sidebar.tsx");
  const mobileNavSource = readSrc("components/MobileBottomNav.tsx");
  const loginViewSource = readSrc("components/LoginView.tsx");
  const dirtyBannerSource = readSrc("components/DirtyDraftBanner.tsx");

  // App.tsx imports and renders the extracted shell components without keeping inline nav/sidebar state.
  assert.match(appSource, /import \{ Sidebar \} from "\.\/components\/Sidebar";/);
  assert.match(appSource, /import \{ MobileBottomNav \} from "\.\/components\/MobileBottomNav";/);
  assert.match(appSource, /import \{ LoginView \} from "\.\/components\/LoginView";/);
  assert.match(appSource, /import \{ DirtyDraftBanner \} from "\.\/components\/DirtyDraftBanner";/);
  assert.match(appSource, /<Sidebar\b/);
  assert.match(appSource, /<MobileBottomNav\b/);
  assert.match(appSource, /<LoginView\b/);
  assert.match(appSource, /<DirtyDraftBanner\b/);
  assert.doesNotMatch(appSource, /\bconst NAV_ITEMS\b/);
  assert.doesNotMatch(appSource, /\basideRef\b/);
  assert.doesNotMatch(appSource, /\bhoverIndicator\b/);
  assert.doesNotMatch(appSource, /\bResizeObserver\b/);

  // Shared nav metadata is imported by both desktop and mobile navigation components.
  assert.match(navItemsSource, /export const NAV_ITEMS: NavItem\[\]/);
  assert.match(sidebarSource, /from "\.\/navItems"/);
  assert.match(mobileNavSource, /from "\.\/navItems"/);

  // Sidebar encapsulates scrollable aside, hover/active indicators, ResizeObserver, and version button.
  assert.match(sidebarSource, /overflow-y-auto/);
  assert.match(sidebarSource, /new ResizeObserver\(/);
  assert.match(sidebarSource, /pg-sidebar-hover-indicator/);
  assert.match(sidebarSource, /pg-sidebar-indicator/);
  assert.match(sidebarSource, /data-testid="sidebar-app-version"/);

  // LoginView and DirtyDraftBanner keep expected accessible and layout markers.
  assert.match(loginViewSource, /role="alert"/);
  assert.match(loginViewSource, /autoComplete="current-password"/);
  assert.match(dirtyBannerSource, /去预演并发布/);
  assert.match(dirtyBannerSource, /type="button"/);
});

test("Drawer base unifies portal, backdrop, top-most focus guard, and mobile modal containment while leaving DashboardDrawer isolated", () => {
  const drawerSource = readSrc("components/Drawer.tsx");
  const systemUpdateSource = readSrc("components/SystemUpdateDrawer.tsx");
  const exitProbeSource = readSrc("components/NodeExitProbeDrawer.tsx");
  const connInspectorSource = readSrc("components/ConnectionInspectorDrawer.tsx");
  const dashboardDrawerSource = readSrc("components/DashboardDrawer.tsx");

  // Shared Drawer base provides portal, modal focus containment, top-most guards, mobile modal mode, and Escape dismissal.
  assert.match(drawerSource, /export function Drawer\(/);
  assert.match(drawerSource, /createPortal\(content, document\.body\)/);
  assert.match(drawerSource, /e\.key !== "Escape"/);
  assert.match(drawerSource, /window\.addEventListener\("keydown", onKeyDown\)/);
  assert.match(drawerSource, /aria-modal=\{isModal \? "true" : undefined\}/);
  assert.match(drawerSource, /role=\{effectiveRole\}/);
  assert.match(drawerSource, /data-pg-drawer-backdrop="true"/);
  assert.match(drawerSource, /function getFocusableElements\(/);
  assert.match(drawerSource, /function hasHigherOpenDialog\(/);
  assert.match(drawerSource, /!hasHigherOpenDialog\(panelEl, effectiveRole\)\s*&&\s*!panelEl\.contains\(document\.activeElement\)/);
  assert.match(drawerSource, /window\.matchMedia\(MOBILE_DRAWER_MEDIA_QUERY\)/);
  assert.match(drawerSource, /DOCUMENT_POSITION_FOLLOWING/);
  assert.match(drawerSource, /document\.addEventListener\("focusin", onFocusIn, true\)/);
  assert.match(drawerSource, /e\.key !== "Tab"/);
  assert.match(drawerSource, /previousActive\.focus\(\)/);

  // All three console drawers consume Drawer and no longer duplicate createPortal shells.
  for (const [name, src] of [
    ["SystemUpdateDrawer", systemUpdateSource],
    ["NodeExitProbeDrawer", exitProbeSource],
    ["ConnectionInspectorDrawer", connInspectorSource],
  ]) {
    assert.match(src, /import \{ Drawer \} from "\.\/Drawer";/, `${name} must import Drawer`);
    assert.match(src, /<Drawer\b/, `${name} must render Drawer`);
    assert.doesNotMatch(src, /createPortal\(/, `${name} must not duplicate createPortal`);
  }

  // ConnectionInspectorDrawer preserves non-blocking desktop complementary behavior and outside-click data attribute.
  assert.match(connInspectorSource, /role="complementary"/);
  assert.match(connInspectorSource, /backdrop="mobile"/);
  assert.match(connInspectorSource, /closeOnEscape=\{!modalOpen\}/);
  assert.match(connInspectorSource, /"data-pg-conn-drawer": "true"/);

  // NodeExitProbeDrawer preserves abort cleanup on unmount.
  assert.match(exitProbeSource, /request\.current\?\.abort\(\)/);

  // DashboardDrawer remains an isolated fullscreen dashboard dialog.
  assert.doesNotMatch(dashboardDrawerSource, /import \{ Drawer \} from "\.\/Drawer"/);
  assert.match(dashboardDrawerSource, /<dialog\b/);
});

test("UI primitive pure helpers handle non-renderable nodes, drawer modal mode, and keyboard focus navigation", () => {
  // SectionCard / SubSection renderability guard
  assert.equal(hasRenderableNode(undefined), false);
  assert.equal(hasRenderableNode(null), false);
  assert.equal(hasRenderableNode(false), false);
  assert.equal(hasRenderableNode(true), false);
  assert.equal(hasRenderableNode(0), true);
  assert.equal(hasRenderableNode("Title"), true);
  assert.equal(hasRenderableNode({ type: "span" }), true);

  // Drawer mobile-modal resolution
  assert.equal(MOBILE_DRAWER_MEDIA_QUERY, "(max-width: 767px)");
  assert.equal(isDrawerModal("dialog", "always", false), true);
  assert.equal(isDrawerModal("dialog", "none", false), true);
  assert.equal(isDrawerModal("complementary", "mobile", false), false);
  assert.equal(isDrawerModal("complementary", "mobile", true), true);
  assert.equal(isDrawerModal("complementary", "none", true), false);

  // SegmentedControl keyboard navigation: skips disabled, wraps around, honors Home/End and focusedIndex
  const segOptions = [
    { value: "a" },
    { value: "b", disabled: true },
    { value: "c" },
    { value: "d" },
  ];
  assert.equal(resolveSegmentedNextIndex(segOptions, "a", 0, "ArrowRight"), 2);
  assert.equal(resolveSegmentedNextIndex(segOptions, "d", 3, "ArrowRight"), 0);
  assert.equal(resolveSegmentedNextIndex(segOptions, "a", 0, "ArrowLeft"), 3);
  assert.equal(resolveSegmentedNextIndex(segOptions, "c", 2, "Home"), 0);
  assert.equal(resolveSegmentedNextIndex(segOptions, "a", 0, "End"), 3);
  assert.equal(resolveSegmentedNextIndex(segOptions, "a", 3, "ArrowLeft"), 2);
  assert.equal(resolveSegmentedNextIndex(segOptions, "a", 0, "Enter"), -1);
  assert.equal(
    resolveSegmentedNextIndex([{ value: "x", disabled: true }], "x", -1, "ArrowRight"),
    -1
  );

  // OptionCardGrid radiogroup keyboard navigation: all 4 arrow keys, skips disabled, wraps around
  const cardOptions = [
    { value: "tun" },
    { value: "pbr", disabled: true },
    { value: "redirect" },
  ];
  assert.equal(resolveOptionCardNextIndex(cardOptions, "tun", 0, "ArrowRight"), 2);
  assert.equal(resolveOptionCardNextIndex(cardOptions, "tun", 0, "ArrowDown"), 2);
  assert.equal(resolveOptionCardNextIndex(cardOptions, "tun", 0, "ArrowLeft"), 2);
  assert.equal(resolveOptionCardNextIndex(cardOptions, "tun", 0, "ArrowUp"), 2);
  assert.equal(resolveOptionCardNextIndex(cardOptions, "redirect", 2, "ArrowRight"), 0);
  assert.equal(resolveOptionCardNextIndex(cardOptions, "tun", 0, "Home"), -1);
  assert.equal(
    resolveOptionCardNextIndex([{ value: "only", disabled: true }], "only", -1, "ArrowDown"),
    -1
  );
});

test("StatusBanner info variant achieves WCAG AA normal-text contrast (>= 4.5:1) in both light and dark themes", () => {
  const statusBannerSource = readSrc("components/ui/StatusBanner.tsx");
  const cssSource = readSrc("index.css");

  const mixMatch = statusBannerSource.match(
    /info:\s*\{[\s\S]*?color:\s*"color-mix\(in srgb,\s*var\(--accent\)\s*(\d+)%,\s*var\(--text-primary\)\)"/
  );
  assert.ok(mixMatch, "StatusBanner info tone must mix --accent with --text-primary for AA contrast");
  const pct = Number(mixMatch[1]) / 100;

  const [lightBlock, darkBlock] = cssSource.split(':root[data-theme="dark"]');
  assert.ok(lightBlock && darkBlock, "index.css must define both light and dark theme tokens");

  const readHex = (block, token) => {
    const m = block.match(new RegExp(`${token}:\\s*(#[0-9a-fA-F]{6})`));
    assert.ok(m, `Missing token ${token}`);
    return hexToRgb(m[1]);
  };

  const lightFg = mixSrgb(readHex(lightBlock, "--accent"), readHex(lightBlock, "--text-primary"), pct);
  const lightBg = readHex(lightBlock, "--accent-soft");
  const darkFg = mixSrgb(readHex(darkBlock, "--accent"), readHex(darkBlock, "--text-primary"), pct);
  const darkBg = readHex(darkBlock, "--accent-soft");

  assert.ok(contrastRatio(lightFg, lightBg) >= 4.5, `Light info contrast too low: ${contrastRatio(lightFg, lightBg)}`);
  assert.ok(contrastRatio(darkFg, darkBg) >= 4.5, `Dark info contrast too low: ${contrastRatio(darkFg, darkBg)}`);
});

test("ui primitives barrel exports all six flat primitives with accessible semantics and theme variables", () => {
  const barrelSource = readSrc("components/ui/index.ts");
  const sectionCardSource = readSrc("components/ui/SectionCard.tsx");
  const statusBannerSource = readSrc("components/ui/StatusBanner.tsx");
  const segmentedSource = readSrc("components/ui/SegmentedControl.tsx");
  const optionGridSource = readSrc("components/ui/OptionCardGrid.tsx");
  const secretInputSource = readSrc("components/ui/SecretInput.tsx");
  const emptyStateSource = readSrc("components/ui/EmptyState.tsx");

  for (const symbol of [
    "SectionCard",
    "SubSection",
    "StatusBanner",
    "SegmentedControl",
    "OptionCardGrid",
    "SecretInput",
    "EmptyState",
  ]) {
    assert.match(barrelSource, new RegExp(`\\b${symbol}\\b`), `index.ts must export ${symbol}`);
  }

  // SectionCard (L1 .pp-card) + SubSection (L2 borderless divider or surface-2 tint) + non-renderable guard
  assert.match(sectionCardSource, /pp-card/);
  assert.match(sectionCardSource, /hasRenderableNode\(/);
  assert.match(sectionCardSource, /borderTop: "1px solid var\(--grid\)"/);
  assert.match(sectionCardSource, /background: "var\(--surface-2\)"/);

  // StatusBanner tones + alert/status accessibility roles
  for (const tone of ["info", "good", "warning", "critical"]) {
    assert.match(statusBannerSource, new RegExp(`\\b${tone}:\\s*\\{`));
  }
  assert.match(statusBannerSource, /tone === "critical" \|\| tone === "warning" \? "alert" : "status"/);

  // SegmentedControl tablist/tab semantics + keyboard navigation helper with roving focus
  assert.match(segmentedSource, /role="tablist"/);
  assert.match(segmentedSource, /role="tab"/);
  assert.match(segmentedSource, /aria-selected=\{active\}/);
  assert.match(segmentedSource, /resolveSegmentedNextIndex\(/);
  assert.match(segmentedSource, /buttonRefs\.current\[nextIndex\]\?\.focus\(\)/);

  // OptionCardGrid radiogroup/radio semantics + phrasing content inside <button> + keyboard navigation helper
  assert.match(optionGridSource, /role="radiogroup"/);
  assert.match(optionGridSource, /role="radio"/);
  assert.match(optionGridSource, /aria-checked=\{selected\}/);
  assert.match(optionGridSource, /tabIndex=\{tabStop \? 0 : -1\}/);
  assert.match(optionGridSource, /resolveOptionCardNextIndex\(/);
  assert.match(optionGridSource, /buttonRefs\.current\[nextIndex\]\?\.focus\(\)/);
  assert.match(optionGridSource, /1\.5px solid var\(--accent\)/);
  const buttonInnerMatch = optionGridSource.match(/<button[\s\S]*?<\/button>/);
  assert.ok(buttonInnerMatch, "OptionCardGrid must render button elements");
  assert.doesNotMatch(buttonInnerMatch[0], /<div\b/, "OptionCardGrid button must only contain phrasing content");

  // SecretInput password/text toggle with Eye/EyeOff and accessible labels
  assert.match(secretInputSource, /type=\{revealed \? "text" : "password"\}/);
  assert.match(secretInputSource, /<EyeOff size=\{15\} \/>/);
  assert.match(secretInputSource, /<Eye size=\{15\} \/>/);
  assert.match(secretInputSource, /aria-label=\{revealed \? hideLabel : showLabel\}/);
  assert.match(secretInputSource, /aria-pressed=\{revealed\}/);

  // EmptyState single-layer surface-2 container with overflow-wrap:anywhere and no double-dashed outer frame
  assert.match(emptyStateSource, /background: "var\(--surface-2\)"/);
  assert.match(emptyStateSource, /\[overflow-wrap:anywhere\]/);
  assert.doesNotMatch(emptyStateSource, /border-dashed/);

  // None of the new shell or UI primitive files access localStorage directly or embed external URLs.
  const allNewFiles = [
    "components/navItems.tsx",
    "components/Sidebar.tsx",
    "components/MobileBottomNav.tsx",
    "components/LoginView.tsx",
    "components/DirtyDraftBanner.tsx",
    "components/Drawer.tsx",
    "components/ui/helpers.ts",
    "components/ui/SectionCard.tsx",
    "components/ui/StatusBanner.tsx",
    "components/ui/SegmentedControl.tsx",
    "components/ui/OptionCardGrid.tsx",
    "components/ui/SecretInput.tsx",
    "components/ui/EmptyState.tsx",
    "components/ui/index.ts",
  ];
  for (const rel of allNewFiles) {
    const src = readSrc(rel);
    assert.doesNotMatch(src, /\blocalStorage\b/, `${rel} must not access localStorage directly`);
    assert.doesNotMatch(src, /https?:\/\//, `${rel} must not embed external URLs`);
  }
});
