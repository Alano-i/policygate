import type { DetourOption, DetourOptions, MaskedNode } from "../types";

const reserved = new Set([
  "DIRECT", "REJECT", "GLOBAL", "全球直连", "🎯 全球直连", "🚫 拦截", "拦截", "延迟辅助", "🍃 延迟辅助",
  "自动选择", "♻️ 自动选择", "手动选择", "🐸 手动选择",
  "BLOCK", "PASS", "COMPATIBLE", "REJECT-DROP", "REJECT-TINYGIF", "REJECT-NO-DROP",
]);

export function detourChoices(options: DetourOptions | undefined, tag: string, originalTag?: string) {
  const seen = new Set(["", tag.trim(), originalTag]);
  const choices = [
    { label: "手动节点", items: options?.manual },
    { label: "地区与策略组", items: options?.groups },
    { label: "订阅节点", items: options?.subscriptions },
  ];
  return choices.map(({ label, items }) => ({
    label,
    items: (items ?? []).filter(({ tag }) => {
      if (seen.has(tag) || reserved.has(tag.toUpperCase())) return false;
      seen.add(tag);
      return true;
    }),
  })).filter(({ items }) => items.length);
}

export function detourReferences(nodes: MaskedNode[], target: MaskedNode) {
  const tag = target.effective_tag || target.tag;
  return target.enabled ? nodes.filter((n) => n.id !== target.id && n.detour === tag) : [];
}

export function detourPreview(tag: string, via: string, option?: DetourOption) {
  if (!via) return null;
  return {
    path: `中转：${via} → 落地：${tag.trim() || "当前节点"}`,
    hint: !option
      ? "中转不可用，请更换中转或选择「不使用中转」。"
      : !option.surge
      ? "该中转不支持 Surge，Surge 配置会跳过此落地节点。"
      : "",
  };
}

export function detourBadge(node: MaskedNode) {
  if (!node.detour) return null;
  const invalid = node.detour_status?.valid === false;
  return {
    invalid,
    text: invalid ? "↳ 中转不可用" : `↳ 经 ${node.detour}`,
    title: node.detour_status?.message || `前置中转：${node.detour}`,
  };
}
