import { test } from "node:test";
import assert from "node:assert/strict";
import {
  candidateGroups,
  enabledManualNodeTags,
  extractLeadingEmoji,
  preferredDefaultSceneTarget,
  searchRegion,
  summarizePolicyGroupRefs,
  validateNewGroupName,
  validateRenameGroupName,
} from "../src/utils/sceneRegions.ts";

const region = { name: "North", filter: "N|Zone", prefer: "Fast" };
const nodes = ["Alpha", "Bravo", "Charlie", "BRIDGE"];

test("region metadata uses literal, case-insensitive substrings without expanding", () => {
  for (const q of [" ", "north", "n|z", " FAST "]) {
    assert.deepEqual(searchRegion(region, nodes, q), { nodes, hitCount: 0 });
  }
  assert.equal(searchRegion(region, [], "Bravo"), null);
  assert.equal(searchRegion(region, nodes, ".*"), null);
});

test("node hits come first in preview order and preserve the original primary", () => {
  assert.deepEqual(searchRegion(region, nodes, " br "), {
    nodes: ["Bravo", "BRIDGE", "Alpha", "Charlie"], hitCount: 2,
  });
  assert.equal(nodes[0], "Alpha");
  assert.equal(searchRegion(region, nodes, "a").hitCount, 3);
});

test("candidate groups exclude self, duplicates and configured exits across searches", () => {
  const scene = { name: "Work", options: ["South", "DIRECT"] };
  const groups = (q) => candidateGroups([region, { name: "South" }],
    [scene, { name: "Music" }, { name: "North" }], scene, q);
  assert.deepEqual(groups(""), [
    { label: "地区组", options: ["North"] },
    { label: "场景组", options: ["Music"] },
    { label: "内置出口", options: ["REJECT", "🐸 手动选择", "♻️ 自动选择"] },
  ]);
  assert.deepEqual(groups(" REj "), [{ label: "内置出口", options: ["REJECT"] }]);
  assert.deepEqual(groups("work"), []);
});

test("extractLeadingEmoji handles standard emoji, flags and variation selectors", () => {
  assert.deepEqual(extractLeadingEmoji("🚀 默认代理"), { emoji: "🚀", cleanName: "默认代理" });
  assert.deepEqual(extractLeadingEmoji("🇭🇰 香港"), { emoji: "🇭🇰", cleanName: "香港" });
  assert.deepEqual(extractLeadingEmoji("⬇️ 下载"), { emoji: "⬇️", cleanName: "下载" });
  assert.deepEqual(extractLeadingEmoji("📞 VoWiFi-HK"), { emoji: "📞", cleanName: "VoWiFi-HK" });
  assert.equal(extractLeadingEmoji("Google"), null);
  assert.equal(extractLeadingEmoji("🚀"), null);
});

test("validateRenameGroupName rejects duplicates, reserved exits and unsafe Surge chars", () => {
  const regions = [{ name: "🇭🇰 香港", filter: "HK" }];
  const scenes = [{ name: "🚀 默认代理", options: ["🇭🇰 香港"] }, { name: "Google", options: ["🚀 默认代理"] }];
  assert.equal(validateRenameGroupName("默认代理", "🚀 默认代理", regions, scenes), null);
  assert.equal(validateRenameGroupName("🚀 默认代理", "🚀 默认代理", regions, scenes), null);
  assert.match(validateRenameGroupName("", "🚀 默认代理", regions, scenes) || "", /不能为空/);
  assert.match(validateRenameGroupName("Google", "🚀 默认代理", regions, scenes) || "", /已存在/);
  assert.match(validateRenameGroupName("🐸 手动选择", "🚀 默认代理", regions, scenes) || "", /系统保留/);
  assert.match(validateRenameGroupName("GLOBAL", "🚀 默认代理", regions, scenes) || "", /系统保留/);
  assert.match(validateRenameGroupName("Bad,Name", "🚀 默认代理", regions, scenes) || "", /逗号/);
  assert.match(validateRenameGroupName("Bad\u0085Name", "🚀 默认代理", regions, scenes) || "", /控制字符/);
  assert.deepEqual(
    candidateGroups([], [], { name: "🐸 手动选择", options: [] }, ""),
    [{ label: "内置出口", options: ["DIRECT", "REJECT", "♻️ 自动选择"] }]
  );

  const manualTags = enabledManualNodeTags(
    [
      { tag: "Ali-HK-vless", enabled: true },
      { tag: "HuaWei-SG-vless", effective_tag: "HuaWei-SG-vless", enabled: true },
      { tag: "Disabled-Node", enabled: false },
      { tag: "香港", enabled: true },
      { tag: "GLOBAL", enabled: true },
      { tag: "Bad,Node", enabled: true },
    ],
    [{ name: "香港", filter: "HK" }],
    []
  );
  assert.deepEqual(manualTags, ["Ali-HK-vless", "HuaWei-SG-vless"]);
  assert.match(validateRenameGroupName("Ali-HK-vless", "🚀 默认代理", regions, scenes, manualTags) || "", /自建节点重名/);
  assert.deepEqual(
    candidateGroups(
      [{ name: "香港", filter: "HK" }],
      [{ name: "默认代理", options: ["香港", "Ali-HK-vless"] }],
      { name: "默认代理", options: ["香港", "Ali-HK-vless"] },
      "",
      manualTags
    ),
    [
      { label: "自建节点", options: ["HuaWei-SG-vless"] },
      { label: "内置出口", options: ["DIRECT", "REJECT", "🐸 手动选择", "♻️ 自动选择"] },
    ]
  );
  assert.match(validateNewGroupName("Ali-HK-vless", [], [], manualTags) || "", /自建节点重名/);
  assert.match(validateNewGroupName("BLOCK", [], [], manualTags) || "", /系统保留/);
  assert.equal(validateNewGroupName("游戏加速", [], [], manualTags), null);
});

test("summarizePolicyGroupRefs and preferredDefaultSceneTarget inspect references cleanly", () => {
  const policy = {
    settings: { ruleset_download_detour: "🚀 默认代理" },
    regions: { list: [{ name: "香港", filter: "HK" }] },
    scenes: [
      { name: "🚀 默认代理", options: ["香港"] },
      { name: "Google", options: ["🚀 默认代理", "香港"] },
      { name: "漏网之鱼", options: ["🚀 默认代理", "DIRECT"] },
    ],
    routes: [{ geosite: "github", to: "🚀 默认代理" }],
    client_routes: [{ tag: "nas", to: "🚀 默认代理", match: { source_ip_cidr: ["198.51.100.10/32"] } }],
    final: "漏网之鱼",
  };
  assert.deepEqual(summarizePolicyGroupRefs(policy, "🚀 默认代理"), [
    "2 个场景候选",
    "1 条分流规则",
    "1 条设备分流",
    "规则集下载出口",
  ]);
  assert.deepEqual(summarizePolicyGroupRefs(policy, "漏网之鱼"), ["兜底出口 (final)"]);
  assert.equal(preferredDefaultSceneTarget([{ name: "默认代理", options: [] }], []), "默认代理");
});
