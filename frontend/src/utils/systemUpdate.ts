import type {
  KernelUpdateInfo,
  KernelUpdateSpan,
  SystemUpdateStatusResponse,
  SystemUpdateTask,
} from "../types";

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

/** 判断系统更新任务是否为 sing-box 内核升级或回滚。 */
export function isKernelTask(task?: Pick<SystemUpdateTask, "action"> | null): boolean {
  return task?.action === "kernel_upgrade" || task?.action === "kernel_rollback";
}

/** 仅当环境支持面板原地更新且未禁用内核检测时，才在右上角「系统更新」按钮点亮内核绿点与版本徽章（Docker/远端/禁用保持零打扰）。 */
export function shouldShowKernelUpdateBadge(
  kernel?: Pick<KernelUpdateInfo, "enabled" | "can_update" | "has_update" | "latest_tag"> | null
): boolean {
  return Boolean(kernel?.enabled && kernel?.can_update && kernel?.has_update && kernel?.latest_tag);
}

/** 将 sing-box 语义化升级跨度映射为轻量中文标签。 */
export function resolveKernelSpanBadge(span?: KernelUpdateSpan): UpdateBadgeInfo | null {
  if (span === "patch") return { label: "补丁更新", tone: "good" };
  if (span === "minor") return { label: "次版本更新", tone: "warning" };
  if (span === "major") return { label: "大版本更新", tone: "warning" };
  return null;
}

/** 解析 sing-box 内核区域的状态徽章。 */
export function resolveKernelUpdateBadge(
  kernel?: Pick<KernelUpdateInfo, "has_update" | "latest_tag" | "check_error" | "enabled"> | null
): UpdateBadgeInfo {
  if (!kernel) return { label: "未检查", tone: "neutral" };
  if (!kernel.enabled) return { label: "已禁用", tone: "neutral" };
  if (kernel.has_update && kernel.latest_tag) {
    return { label: `新版本 ${kernel.latest_tag}`, tone: "good" };
  }
  if (kernel.latest_tag) {
    return { label: "已是最新", tone: "neutral" };
  }
  if (kernel.check_error) {
    return { label: "检查失败", tone: "warning" };
  }
  return { label: "未检查", tone: "neutral" };
}

/** 生成 sing-box 手动升级前的二次确认提示文案（区分 stack/aio 重启范围以及补丁/次/大版本跨度）。 */
export function formatKernelUpgradeConfirm(
  current?: string,
  target?: string,
  span?: KernelUpdateSpan,
  restartsPanel = false
): { summary: string; caution?: string } {
  const curLabel = displayVer(current) || "当前版本";
  const targetLabel = displayVer(target) || "最新稳定版";
  const summary = restartsPanel
    ? `将把 sing-box 内核从 ${curLabel} 切换至 ${targetLabel}：当前为 AIO 一体化模式，切换内核将重启 policygate-aio（面板与代理连接均会短暂断连数秒后自动恢复）；若配置预检或健康检查未通过将自动回滚至原版本。`
    : `将把 sing-box 内核从 ${curLabel} 切换至 ${targetLabel}：当前为 stack 模式，仅重启 policygate-gateway（面板保持在线），当前代理连接会短暂中断数秒；若配置预检或健康检查未通过将自动回滚至原版本。`;
  if (span === "major") {
    return {
      summary,
      caution: "本次属于大版本更新，上游可能包含行为或配置变更。切换前会自动执行 sing-box check 预检，且保留最近 5 个历史版本供随时回滚。",
    };
  }
  if (span === "minor") {
    return {
      summary,
      caution: "本次属于次版本更新，切换前会自动执行 sing-box check 预检，并保留最近 5 个历史版本供一键回滚。",
    };
  }
  return { summary };
}

/** 生成 sing-box 内核操作按钮下方的重启影响说明（严格区分 stack 与 aio 模式）。 */
export function formatKernelRestartHint(restartsPanel = false): string {
  return restartsPanel
    ? "AIO 模式下切换内核将短暂重启一体化服务，面板会短暂断连数秒后自动恢复；异常自动回滚"
    : "stack 模式下仅重启网关服务，面板保持在线；异常自动回滚";
}

/** 生成 sing-box 内核升级/回滚启动时的提示文案（严格区分 stack 与 aio 模式）。 */
export function formatKernelTaskStartToast(
  action: "kernel_upgrade" | "kernel_rollback",
  version: string,
  restartsPanel = false
): string {
  const verb = action === "kernel_rollback" ? "回滚" : "更新";
  const ver = displayVer(version);
  return restartsPanel
    ? `已启动 sing-box 内核${verb}至 ${ver}（AIO 模式将重启一体化服务，面板会短暂断连数秒后自动恢复）`
    : `已启动 sing-box 内核${verb}至 ${ver}（仅重启网关，面板保持在线）`;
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
