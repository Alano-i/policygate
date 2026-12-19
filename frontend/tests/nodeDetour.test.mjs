import { test } from "node:test";
import assert from "node:assert/strict";
import { detourBadge, detourChoices, detourPreview, detourReferences } from "../src/utils/nodeDetour.ts";

test("detour choices exclude the old and new name, reserved targets and repeated tags", () => {
  const option = (tag) => ({ tag, surge: true });
  const groups = detourChoices({
    manual: ["US", "US #2", "HK", "DIRECT", "reject", "GLOBAL"].map(option),
    groups: ["🎯 全球直连", "🚫 拦截", "🇭🇰 香港", "♻️ 自动选择", "🐸 手动选择", "专线"].map(option),
    subscriptions: [option("HK"), { tag: "HK #2", surge: false }],
  }, " US ", "US #2");
  assert.deepEqual(groups, [
    { label: "手动节点", items: [option("HK")] },
    { label: "地区与策略组", items: [option("🇭🇰 香港"), option("专线")] },
    { label: "订阅节点", items: [{ tag: "HK #2", surge: false }] },
  ]);
  assert.deepEqual(detourChoices(undefined, ""), []);
});

test("references include disabled landing nodes and distinguish resolved names", () => {
  const target = { id: "a", tag: "HK", enabled: true, effective_tag: "HK #2" };
  const via = { id: "b", tag: "US", detour: "HK #2", enabled: false };
  const nodes = [target, via, { id: "c", tag: "JP", detour: "HK" }];
  assert.deepEqual(detourReferences(nodes, target), [via]);
  assert.deepEqual(detourReferences(nodes, { ...target, enabled: false }), []);
});

test("relay precedes landing, with distinct Surge and unavailable notices", () => {
  assert.equal(detourPreview("US", ""), null);
  assert.equal(detourBadge({}), null);
  assert.deepEqual(detourPreview("US", "HK", { tag: "HK", surge: true }), {
    path: "中转：HK → 落地：US", hint: "",
  });
  assert.match(detourPreview("", "HK", { tag: "HK", surge: false }).hint, /Surge.*跳过/);
  assert.match(detourPreview("US", "HK").hint, /中转不可用/);
  assert.equal(detourBadge({ detour: "HK" }).text, "↳ 经 HK");
  assert.deepEqual(detourBadge({ detour: "HK", detour_status: { valid: false, message: "已禁用" } }), {
    text: "↳ 中转不可用", title: "已禁用", invalid: true,
  });
});
