import type { MaskedNode, PolicyDocument, RegionConfig, SceneConfig } from "../types";

export const BUILTIN_EXITS = ["DIRECT", "REJECT", "🐸 手动选择", "♻️ 自动选择"];

const RESERVED_UPPER_NAMES = new Set([
  "DIRECT",
  "REJECT",
  "REJECT-DROP",
  "REJECT-TINYGIF",
  "REJECT-NO-DROP",
  "BLOCK",
  "COMPATIBLE",
  "PASS",
  "GLOBAL",
]);

const RESERVED_SYSTEM_NAMES = new Set(["🐸 手动选择", "♻️ 自动选择", "🍃 延迟辅助", "🎯 全球直连", "🚫 拦截"]);

const LEADING_EMOJI_RE =
  /^((?:[\u{1F1E6}-\u{1F1FF}]{2}|(?:\p{Extended_Pictographic}|\p{Emoji_Presentation})(?:\uFE0F|\u{1F3FB}|\u{1F3FC}|\u{1F3FD}|\u{1F3FE}|\u{1F3FF})?(?:\u200D(?:\p{Extended_Pictographic}|\p{Emoji_Presentation})(?:\uFE0F)?)*))\s+(.+)$/u;

export function extractLeadingEmoji(name: string): { emoji: string; cleanName: string } | null {
  const m = name.trim().match(LEADING_EMOJI_RE);
  if (!m) return null;
  const cleanName = m[2].trim();
  if (!cleanName) return null;
  return { emoji: m[1], cleanName };
}

export function validateRenameGroupName(
  newName: string,
  oldName: string,
  regions: RegionConfig[],
  scenes: SceneConfig[],
  manualNodes: string[] = []
): string | null {
  const trimmed = newName.trim();
  if (!trimmed) return "策略组名称不能为空";
  if ([...trimmed].length > 64) return "策略组名称最多 64 个字符";
  if (
    /[,=]/.test(trimmed) ||
    trimmed.startsWith('"') ||
    trimmed.endsWith('"') ||
    trimmed.startsWith("'") ||
    trimmed.endsWith("'") ||
    /\p{Cc}/u.test(trimmed)
  ) {
    return "策略组名称不能包含逗号、等号、首尾引号或控制字符";
  }
  if (RESERVED_SYSTEM_NAMES.has(trimmed) || RESERVED_UPPER_NAMES.has(trimmed.toUpperCase())) {
    return "不能使用系统保留策略组或出口名称";
  }
  if (trimmed !== oldName) {
    for (const g of [...regions, ...scenes]) {
      const existing = g.name.trim();
      if (existing === oldName) continue;
      if (existing === trimmed) {
        return "策略组名称已存在，请换用其他名称";
      }
    }
    if (manualNodes.includes(trimmed)) {
      return "该名称与现有自建节点重名，请换用其他名称";
    }
  }
  return null;
}

export function validateNewGroupName(
  name: string,
  regions: RegionConfig[],
  scenes: SceneConfig[],
  manualNodes: string[] = []
): string | null {
  return validateRenameGroupName(name, "", regions, scenes, manualNodes);
}

export function summarizePolicyGroupRefs(policy: PolicyDocument, targetName: string): string[] {
  const parts: string[] = [];
  const optionCount = (policy.scenes || []).filter((s) => (s.options || []).includes(targetName)).length;
  if (optionCount > 0) parts.push(`${optionCount} 个场景候选`);
  const routeCount = (policy.routes || []).filter((r) => r.to === targetName).length;
  if (routeCount > 0) parts.push(`${routeCount} 条分流规则`);
  const clientCount = (policy.client_routes || []).filter((r) => r.to === targetName).length;
  if (clientCount > 0) parts.push(`${clientCount} 条设备分流`);
  if (policy.final === targetName) parts.push("兜底出口 (final)");
  if (policy.settings?.ruleset_download_detour === targetName) parts.push("规则集下载出口");
  return parts;
}

export function preferredDefaultSceneTarget(scenes: SceneConfig[], regions: RegionConfig[]): string {
  const sceneNames = scenes.map((s) => s.name);
  for (const cand of ["默认代理", "🚀 默认代理", "节点选择"]) {
    if (sceneNames.includes(cand)) return cand;
  }
  return sceneNames[0] || regions[0]?.name || "🐸 手动选择";
}

export function enabledManualNodeTags(
  nodes: Pick<MaskedNode, "tag" | "effective_tag" | "enabled">[],
  regions: RegionConfig[] = [],
  scenes: SceneConfig[] = []
): string[] {
  const occupied = new Set<string>([
    ...regions.map((r) => r.name.trim()),
    ...scenes.map((s) => s.name.trim()),
  ]);
  const out: string[] = [];
  const seen = new Set<string>();
  for (const node of nodes || []) {
    if (node.enabled === false) continue;
    const tag = (node.effective_tag || node.tag || "").trim();
    if (!tag || seen.has(tag) || occupied.has(tag) || /[,=]/.test(tag) || /\p{Cc}/u.test(tag)) continue;
    if (RESERVED_SYSTEM_NAMES.has(tag) || RESERVED_UPPER_NAMES.has(tag.toUpperCase())) continue;
    seen.add(tag);
    out.push(tag);
  }
  return out;
}

export function candidateGroups(
  regions: RegionConfig[],
  scenes: SceneConfig[],
  scene: SceneConfig,
  query = "",
  manualNodes: string[] = []
) {
  const excluded = new Set([scene.name, ...scene.options]);
  const term = query.trim().toLowerCase();
  return [
    { label: "地区组", options: regions.map((r) => r.name) },
    { label: "自建节点", options: manualNodes },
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
