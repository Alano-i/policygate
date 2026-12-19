import { test } from "node:test";
import assert from "node:assert/strict";
import { candidateGroups, searchRegion } from "../src/utils/sceneRegions.ts";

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
