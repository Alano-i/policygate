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
