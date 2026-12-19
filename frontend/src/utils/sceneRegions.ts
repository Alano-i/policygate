import type { RegionConfig, SceneConfig } from "../types";

export const BUILTIN_EXITS = ["DIRECT", "REJECT", "🐸 手动选择", "♻️ 自动选择"];

export function candidateGroups(regions: RegionConfig[], scenes: SceneConfig[], scene: SceneConfig, query = "") {
  const excluded = new Set([scene.name, ...scene.options]);
  const term = query.trim().toLowerCase();
  return [
    { label: "地区组", options: regions.map((r) => r.name) },
    { label: "场景组", options: scenes.map((s) => s.name) },
    { label: "内置出口", options: BUILTIN_EXITS },
  ].map(({ label, options }) => ({
    label,
    options: options.filter((name) => {
      if (excluded.has(name) || !name.toLowerCase().includes(term)) return false;
      excluded.add(name);
      return true;
    }),
  })).filter((group) => group.options.length);
}

export function searchRegion(region: RegionConfig, nodes: string[], query: string) {
  const term = query.trim().toLowerCase();
  if (!term) return { nodes, hitCount: 0 };
  const matches = (value: string) => value.toLowerCase().includes(term);
  const hits: string[] = [];
  const others: string[] = [];
  for (const node of nodes) (matches(node) ? hits : others).push(node);
  if (!hits.length && ![region.name, region.filter, region.prefer || ""].some(matches)) return null;
  return { nodes: hits.concat(others), hitCount: hits.length };
}
