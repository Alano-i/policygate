import type { SystemUpdateStatusResponse } from "../types";

export type MarkdownBlock =
  | { kind: "heading"; text: string }
  | { kind: "list"; items: string[] }
  | { kind: "paragraph"; text: string };

export interface UpdateBadgeInfo {
  label: string;
  tone: "good" | "warning" | "neutral";
}

/** 格式化展示版本号（确保带 v 前缀，dev 原样展示，避免重复 v 前缀）。 */
export function displayVer(ver?: string): string {
  if (!ver) return "";
  const v = ver.trim();
  if (!v || v === "dev") return v;
  if (v.startsWith("v")) return v;
  if (v.startsWith("V")) return `v${v.slice(1)}`;
  return `v${v}`;
}

/** 将 RFC3339 时间戳格式化为简短易读的检查时间（如 15:37 或 12-25 14:31）。 */
export function formatShortTime(iso?: string, nowInput?: Date): string {
  if (!iso) return "未检查";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "未检查";
  const now = nowInput ?? new Date();
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const sameDay =
    d.getFullYear() === now.getFullYear() &&
    d.getMonth() === now.getMonth() &&
    d.getDate() === now.getDate();
  if (sameDay) return `${hh}:${mm}`;
  const y = new Date(now);
  y.setDate(now.getDate() - 1);
  const isYesterday =
    d.getFullYear() === y.getFullYear() &&
    d.getMonth() === y.getMonth() &&
    d.getDate() === y.getDate();
  if (isYesterday) return `昨天 ${hh}:${mm}`;
  return `${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")} ${hh}:${mm}`;
}

/** 将 RFC3339 时间戳格式化为备份日期描述（如 今天 14:31 / 昨天 23:42）。 */
export function formatBackupTime(iso?: string, nowInput?: Date): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const now = nowInput ?? new Date();
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const sameDay =
    d.getFullYear() === now.getFullYear() &&
    d.getMonth() === now.getMonth() &&
    d.getDate() === now.getDate();
  if (sameDay) return `今天 ${hh}:${mm}`;
  return formatShortTime(iso, now);
}

/** 根据后端返回的系统更新状态解析抽屉顶栏状态徽章（未检查与检查失败绝不误标为「已是最新」）。 */
export function resolveUpdateBadge(
  data: Pick<SystemUpdateStatusResponse, "has_update" | "latest_tag" | "check_error">
): UpdateBadgeInfo {
  if (data.has_update && data.latest_tag) {
    return { label: `新版本 ${data.latest_tag}`, tone: "good" };
  }
  if (data.latest_tag) {
    return { label: "已是最新", tone: "neutral" };
  }
  if (data.check_error) {
    return { label: "检查失败", tone: "warning" };
  }
  return { label: "未检查", tone: "neutral" };
}

/** 将清洗后的 Release Markdown 原文拆分为标题、列表与段落块，原样展示不裁剪作者与文字。 */
export function parseMarkdownBlocks(body: string): MarkdownBlock[] {
  const blocks: MarkdownBlock[] = [];
  let listBuf: string[] = [];
  let inFence = false;
  const flushList = () => {
    if (listBuf.length > 0) {
      blocks.push({ kind: "list", items: listBuf });
      listBuf = [];
    }
  };
  for (const raw of body.replace(/\r\n/g, "\n").split("\n")) {
    const line = raw.trim();
    if (line.startsWith("```")) {
      flushList();
      inFence = !inFence;
      continue;
    }
    if (!line) {
      flushList();
      continue;
    }
    if (inFence) {
      blocks.push({ kind: "paragraph", text: `\`${line}\`` });
      continue;
    }
    const headingMatch = line.match(/^#{1,4}\s+(.+)$/);
    if (headingMatch) {
      flushList();
      blocks.push({ kind: "heading", text: headingMatch[1].trim() });
      continue;
    }
    const listMatch = line.match(/^[-*]\s+(.+)$/);
    if (listMatch) {
      listBuf.push(listMatch[1].trim());
      continue;
    }
    flushList();
    blocks.push({ kind: "paragraph", text: line });
  }
  flushList();
  return blocks;
}
