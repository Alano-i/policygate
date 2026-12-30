import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import {
  candidateGroups,
  computeSceneRowVisibleCount,
  enabledManualNodeTags,
  extractLeadingEmoji,
  preferredDefaultSceneTarget,
  searchRegion,
  summarizePolicyGroupRefs,
  validateNewGroupName,
  validateRenameGroupName,
} from "../src/utils/sceneRegions.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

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

test("computeSceneRowVisibleCount fits single-row pills without wrapping and reserves trailing +N badge", () => {
  // 模拟截图中的「节点选择」(17 项): ★ 自动切换(86) | (11) ♻️ 自动选择(84) 🐸 手动选择(84) 自建(46)，末尾 +14 按钮预留 44px
  const widths = [86, 84, 84, 46, 46, 46];
  // 卡片内容宽 325px: 前 3 项 (86 + 11 + 6 + 84 + 6 + 84 = 277) + gap(6) + badge(44) = 327 > 325 -> 仅能完整放 2 项 (+15)
  assert.equal(
    computeSceneRowVisibleCount(17, widths, 325, { reserveBadgeWidthPx: 44, hasDivider: true }),
    2
  );
  // 卡片内容宽 330px: 前 3 项 + +14 恰好 327 <= 330 -> 完整放 3 项 (+14)，第 4 项「自建」不会掉到第二行
  assert.equal(
    computeSceneRowVisibleCount(17, widths, 330, { reserveBadgeWidthPx: 44, hasDivider: true }),
    3
  );
  // 全部仅 3 项且无需 +N 按钮即可一行放下 (277 <= 290) -> 全部显示 3 项，不显示 +N
  assert.equal(
    computeSceneRowVisibleCount(3, [86, 84, 84], 290, { reserveBadgeWidthPx: 44, hasDivider: true }),
    3
  );
  // 极窄容器连第 1 个超长胶囊都放不下时，至少保留第 1 个胶囊（由 truncate 省略）并在末尾保留 +N
  assert.equal(
    computeSceneRowVisibleCount(5, [260, 80, 80], 200, { reserveBadgeWidthPx: 42, hasDivider: true }),
    1
  );
  // urltest 模式无竖线分隔符，省出 11px 可多容纳胶囊
  assert.equal(
    computeSceneRowVisibleCount(10, [86, 84, 84, 46], 320, { reserveBadgeWidthPx: 44, hasDivider: false }),
    3
  );

  // AST 校验：绑定了 sceneRowRefs 的场景卡片候选容器必须使用 flex-nowrap 且不含 flex-wrap（不依赖 class 字符串顺序）
  const require = createRequire(import.meta.url);
  const ts = require("typescript");
  const fullPath = path.resolve(__dirname, "../src/pages/ScenesRegions.tsx");
  const src = fs.readFileSync(fullPath, "utf8");
  const sf = ts.createSourceFile(fullPath, src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  let rowTokens = null;
  function findSceneRow(node) {
    if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
      let hasRowRef = false;
      let clsText = "";
      for (const prop of node.attributes.properties) {
        if (!ts.isJsxAttribute(prop) || !prop.initializer) continue;
        const propName = prop.name.getText(sf);
        if (propName === "ref" && prop.initializer.getText(sf).includes("sceneRowRefs")) {
          hasRowRef = true;
        }
        if (propName === "className") {
          clsText = prop.initializer.getText(sf).replace(/^["'`]|["'`]$/g, "");
        }
      }
      if (hasRowRef) {
        rowTokens = new Set(clsText.split(/\s+/).filter(Boolean));
      }
    }
    ts.forEachChild(node, findSceneRow);
  }
  findSceneRow(sf);
  assert.ok(rowTokens, "expected to locate sceneRowRefs container in ScenesRegions.tsx");
  assert.equal(rowTokens.has("flex-nowrap"), true);
  assert.equal(rowTokens.has("flex-wrap"), false);
});
