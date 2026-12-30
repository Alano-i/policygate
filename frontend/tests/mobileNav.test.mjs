import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

import {
  getMobileMoreNavItems,
  getMobilePrimaryNavItems,
  isMobileMoreActiveTab,
  MOBILE_MORE_SLOT_INDEX,
  MOBILE_MORE_TABS,
  MOBILE_NAV_SLOT_COUNT,
  MOBILE_PRIMARY_TABS,
  resolveMobileNavSlotIndex,
} from "../src/utils/mobileNav.ts";

function readSrc(relPath) {
  return fs.readFileSync(new URL(`../src/${relPath}`, import.meta.url), "utf8");
}

function parseNavItemIds(navItemsSource) {
  return [...navItemsSource.matchAll(/\{\s*id:\s*"([^"]+)"/g)].map((m) => m[1]);
}

test("mobile primary and more tab lists partition NAV_ITEMS with zero gaps or duplicates", () => {
  const navItemIds = parseNavItemIds(readSrc("components/navItems.tsx"));
  assert.equal(navItemIds.length, 9, "desktop NAV_ITEMS must retain all 9 items");

  const combined = [...MOBILE_PRIMARY_TABS, ...MOBILE_MORE_TABS];
  assert.equal(new Set(combined).size, combined.length, "primary and more tabs must not overlap or duplicate");
  assert.deepEqual(
    [...combined].sort(),
    [...navItemIds].sort(),
    "MOBILE_PRIMARY_TABS + MOBILE_MORE_TABS must exactly cover NAV_ITEMS"
  );
  assert.equal(MOBILE_PRIMARY_TABS.length, 5);
  assert.equal(MOBILE_MORE_TABS.length, 4);
  assert.equal(MOBILE_NAV_SLOT_COUNT, 6);
  assert.equal(MOBILE_MORE_SLOT_INDEX, 5);
});

test("getMobilePrimaryNavItems and getMobileMoreNavItems preserve curated order", () => {
  const mockItems = parseNavItemIds(readSrc("components/navItems.tsx")).map((id) => ({
    id,
    label: id,
  }));

  assert.deepEqual(
    getMobilePrimaryNavItems(mockItems).map((item) => item.id),
    ["overview", "connections", "rules", "nodes", "publish"]
  );
  assert.deepEqual(
    getMobileMoreNavItems(mockItems).map((item) => item.id),
    ["traffic", "devices", "dns", "scenes"]
  );
});

test("isMobileMoreActiveTab and resolveMobileNavSlotIndex handle all tabs and unknown values", () => {
  const primaryExpected = [
    ["overview", 0],
    ["connections", 1],
    ["rules", 2],
    ["nodes", 3],
    ["publish", 4],
  ];
  for (const [tab, expectedSlot] of primaryExpected) {
    assert.equal(isMobileMoreActiveTab(tab), false, `${tab} must not mark More active`);
    assert.equal(resolveMobileNavSlotIndex(tab), expectedSlot, `${tab} must map to slot ${expectedSlot}`);
  }

  const moreExpected = ["traffic", "devices", "dns", "scenes", "settings"];
  for (const tab of moreExpected) {
    assert.equal(isMobileMoreActiveTab(tab), true, `${tab} must mark More active`);
    assert.equal(resolveMobileNavSlotIndex(tab), MOBILE_MORE_SLOT_INDEX, `${tab} must map to More slot`);
  }

  for (const nonNavTab of ["dashboard", "unknown-tab"]) {
    assert.equal(isMobileMoreActiveTab(nonNavTab), false);
    assert.equal(resolveMobileNavSlotIndex(nonNavTab), -1);
  }
});

test("index.css enforces overflow-x clip, 100dvh, and top/bottom safe-area insets without breaking sticky or md:hidden", () => {
  const css = readSrc("index.css");

  assert.match(
    css,
    /html,\s*body,\s*#root\s*\{[^}]*width:\s*100%;[^}]*overflow-x:\s*clip;[^}]*\}/,
    "root containers must use overflow-x: clip rather than hidden to preserve position: sticky"
  );
  assert.doesNotMatch(
    css,
    /html,\s*body,\s*#root\s*\{[^}]*overflow-x:\s*hidden/,
    "root containers must never use overflow-x: hidden"
  );

  assert.match(
    css,
    /\.pg-viewport-shell\s*\{[^}]*min-height:\s*100vh;[^}]*min-height:\s*100dvh;[^}]*\}/,
    ".pg-viewport-shell must declare 100vh fallback and 100dvh dynamic viewport height"
  );
  assert.match(css, /--pg-mobile-nav-height:\s*5[68]px;/);
  assert.match(
    css,
    /\.pg-topbar\s*\{[^}]*padding-top:\s*env\(safe-area-inset-top,\s*0px\);[^}]*min-height:\s*calc\(3\.5rem\s*\+\s*env\(safe-area-inset-top,\s*0px\)\);[^}]*\}/
  );

  const mobileNavBlock = css.match(/\.pg-mobile-nav\s*\{([^}]*)\}/);
  assert.ok(mobileNavBlock, ".pg-mobile-nav CSS block must exist");
  assert.match(mobileNavBlock[1], /height:\s*calc\(var\(--pg-mobile-nav-height\)\s*\+\s*env\(safe-area-inset-bottom,\s*0px\)\);/);
  assert.match(mobileNavBlock[1], /padding:\s*0\s+4px\s+env\(safe-area-inset-bottom,\s*0px\);/);
  assert.doesNotMatch(
    mobileNavBlock[1],
    /\bdisplay\s*:/,
    ".pg-mobile-nav must not set unlayered display so Tailwind md:hidden continues to hide it on desktop"
  );

  assert.match(
    css,
    /\.pg-mobile-more-menu\s*\{[^}]*bottom:\s*calc\(100%\s*\+\s*8px\);[^}]*max-height:\s*calc\(100dvh\s*-\s*var\(--pg-mobile-nav-height\)\s*-\s*env\(safe-area-inset-bottom,\s*0px\)\s*-\s*76px\);[^}]*overflow-y:\s*auto;/
  );
  assert.match(
    css,
    /@media\s*\(max-width:\s*767px\)\s*\{[\s\S]*\.pg-dirty-draft-banner\s*\{[^}]*bottom:\s*calc\(var\(--pg-mobile-nav-height\)\s*\+\s*env\(safe-area-inset-bottom,\s*0px\)\s*\+\s*8px\);/
  );
  assert.match(
    css,
    /@media\s*\(max-width:\s*767px\)\s*\{[\s\S]*\.pg-main-mobile-pad\s*\{[^}]*padding-bottom:\s*calc\(var\(--pg-mobile-nav-height\)\s*\+\s*env\(safe-area-inset-bottom,\s*0px\)\s*\+\s*20px\);/
  );
  assert.match(
    css,
    /@media\s*\(max-width:\s*767px\)\s*\{[\s\S]*\.pg-main-mobile-pad-dirty\s*\{[^}]*padding-bottom:\s*calc\(var\(--pg-mobile-nav-height\)\s*\+\s*env\(safe-area-inset-bottom,\s*0px\)\s*\+\s*76px\);/
  );
});

test("MobileBottomNav renders 6-column layout with accessible upward More menu and close listeners", () => {
  const source = readSrc("components/MobileBottomNav.tsx");

  assert.match(source, /grid-cols-6/);
  assert.match(source, /pg-mobile-nav/);
  assert.match(source, /100 \/ MOBILE_NAV_SLOT_COUNT/);
  assert.match(source, /aria-label="更多"/);
  assert.match(source, /aria-haspopup="menu"/);
  assert.match(source, /aria-expanded=\{moreOpen\}/);
  assert.match(source, /role="menu"/);
  assert.match(source, /role="menuitem"/);
  assert.match(source, /aria-current=/);
  assert.match(source, /document\.addEventListener\("pointerdown"/);
  assert.match(source, /event\.key === "Escape"/);
  assert.match(source, /更多页面/);
  assert.match(source, /快捷工具与账号/);
  assert.match(source, /系统设置/);
  assert.match(source, /态势大屏/);
  assert.match(source, /去程路由追踪/);
  assert.match(source, /组网与排障手册/);
  assert.match(source, /退出登录/);
});

test("Topbar preserves standalone compatibility, hides moved mobile controls cleanly, and never clips desktop search popover", () => {
  const source = readSrc("components/Topbar.tsx");

  assert.match(source, /mobileActionsInBottomNav\?: boolean;/);
  assert.match(source, /mobileActionsInBottomNav = false,/);
  assert.match(source, /mobileActionsInBottomNav \? "!hidden md:!inline-flex" : ""/);

  const headerTagMatch = source.match(/<header\s+className="([^"]+)"/);
  assert.ok(headerTagMatch, "<header> tag must exist in Topbar");
  const headerClasses = new Set(headerTagMatch[1].split(/\s+/).filter(Boolean));
  assert.ok(headerClasses.has("sticky"));
  assert.ok(headerClasses.has("pg-topbar"));
  assert.ok(headerClasses.has("w-full"));
  assert.ok(headerClasses.has("max-w-full"));
  assert.ok(
    !headerClasses.has("overflow-x-clip") && !headerClasses.has("overflow-hidden"),
    "<header> must not clip overflow so the desktop search dropdown popover remains visible"
  );
  assert.match(source, /top-\[calc\(100%\+8px\)\]/);
  assert.match(source, /data-testid="topbar-dashboard-btn"/);
  assert.match(source, /data-testid="topbar-guide-btn"/);
  assert.match(source, /data-testid="topbar-mobile-trace-btn"/);
});

test("DirtyDraftBanner and App wire safe-area shells and mobile nav callbacks cleanly", () => {
  const banner = readSrc("components/DirtyDraftBanner.tsx");
  const app = readSrc("App.tsx");

  assert.match(banner, /pg-dirty-draft-banner/);
  assert.match(banner, /md:bottom-5 md:left-auto md:right-6/);

  assert.match(app, /min-h-screen pg-viewport-shell flex flex-col pg-app-shell/);
  assert.match(app, /overflow-y-auto overflow-x-clip/);
  assert.match(app, /pg-main-mobile-pad-dirty md:pb-20/);
  assert.match(app, /pg-main-mobile-pad md:pb-12/);
  assert.match(app, /mobileActionsInBottomNav/);
  assert.match(app, /externalTraceOpenKey=\{mobileTraceOpenSeq\}/);
  assert.match(app, /<MobileBottomNav[\s\S]*onGoDashboard=\{[\s\S]*onOpenGuide=\{[\s\S]*onOpenTrace=\{[\s\S]*onLogout=\{onLogout\}/);
});
