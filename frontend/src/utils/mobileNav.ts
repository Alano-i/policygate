import type { TabId } from "./router";

export interface MobileNavItemLike {
  id: TabId;
}

export const MOBILE_PRIMARY_TABS: readonly TabId[] = [
  "overview",
  "connections",
  "rules",
  "nodes",
  "publish",
];

export const MOBILE_MORE_TABS: readonly TabId[] = [
  "traffic",
  "devices",
  "dns",
  "scenes",
];

export const MOBILE_NAV_SLOT_COUNT = MOBILE_PRIMARY_TABS.length + 1;
export const MOBILE_MORE_SLOT_INDEX = MOBILE_PRIMARY_TABS.length;

const MOBILE_MORE_TAB_SET = new Set<TabId>(MOBILE_MORE_TABS);

export function getMobilePrimaryNavItems<T extends MobileNavItemLike>(items: readonly T[]): T[] {
  const byId = new Map<TabId, T>(items.map((item) => [item.id, item]));
  const result: T[] = [];
  for (const id of MOBILE_PRIMARY_TABS) {
    const found = byId.get(id);
    if (found) result.push(found);
  }
  return result;
}

export function getMobileMoreNavItems<T extends MobileNavItemLike>(items: readonly T[]): T[] {
  const byId = new Map<TabId, T>(items.map((item) => [item.id, item]));
  const result: T[] = [];
  for (const id of MOBILE_MORE_TABS) {
    const found = byId.get(id);
    if (found) result.push(found);
  }
  return result;
}

export function isMobileMoreActiveTab(tab: TabId): boolean {
  return tab === "settings" || MOBILE_MORE_TAB_SET.has(tab);
}

export function resolveMobileNavSlotIndex(tab: TabId): number {
  const primaryIdx = MOBILE_PRIMARY_TABS.indexOf(tab);
  if (primaryIdx >= 0) return primaryIdx;
  if (isMobileMoreActiveTab(tab)) return MOBILE_MORE_SLOT_INDEX;
  return -1;
}
