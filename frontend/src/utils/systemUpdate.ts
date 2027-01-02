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

export const UPDATE_POLL_BASE_MS = 2000;
export const UPDATE_POLL_BACKOFF_MS = [2000, 3000, 5000] as const;
export const UPDATE_POLL_REQUEST_TIMEOUT_MS = 8000;
export const UPDATE_POLL_MAX_CONSECUTIVE_ERRORS = 13;
export const UPDATE_POLL_MAX_FAILURE_WINDOW_MS = 60_000;

export interface UpdatePollTimerEnv {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(id: unknown): void;
  now?(): number;
}

export interface UpdatePollDecision {
  action: "continue" | "stop";
  delayMs: number;
  errorMessage: string;
}

export interface UpdatePollErrorBudget {
  maxConsecutiveErrors?: number;
  elapsedMs?: number;
  maxFailureWindowMs?: number;
}

/** 单次更新状态 GET 超时错误（属于瞬断，与抽屉关闭/卸载主动取消严格区分）。 */
export class UpdateRequestTimeoutError extends Error {
  readonly isTimeout = true;
  constructor(timeoutMs: number) {
    super(`状态查询超时（>${Math.max(1, Math.round(timeoutMs / 1000))}s）`);
    this.name = "UpdateRequestTimeoutError";
  }
}

/** 失败后按 2s -> 3s -> 5s 轻量退避，正常轮询保持 2s。 */
export function getUpdatePollBackoffMs(consecutiveErrors: number): number {
  if (consecutiveErrors <= 0) return UPDATE_POLL_BASE_MS;
  const idx = Math.min(consecutiveErrors - 1, UPDATE_POLL_BACKOFF_MS.length - 1);
  return UPDATE_POLL_BACKOFF_MS[idx];
}

export function extractHttpStatus(error: unknown): number | null {
  if (!error || typeof error !== "object" || !("status" in error)) return null;
  const status = (error as { status?: unknown }).status;
  return typeof status === "number" && Number.isFinite(status) && status > 0 ? status : null;
}

export function formatUpdatePollError(error: unknown): string {
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  const status = extractHttpStatus(error);
  if (status !== null) return `HTTP ${status}`;
  if (typeof error === "string" && error.trim()) return error.trim();
  return "连接后端服务失败，请稍后手动刷新状态";
}

/** 判断轮询异常是否属于服务重启期间的瞬断（网络中断、请求超时或 408/429/500/502/503/504）；401/403/404 等立即退出。 */
export function isTransientUpdatePollError(error: unknown): boolean {
  const status = extractHttpStatus(error);
  if (status === null) return true;
  return (
    status === 408 ||
    status === 429 ||
    status === 500 ||
    status === 502 ||
    status === 503 ||
    status === 504
  );
}

export function evaluateUpdatePollError(
  error: unknown,
  consecutiveErrors: number,
  budget: UpdatePollErrorBudget = {}
): UpdatePollDecision {
  const errorMessage = formatUpdatePollError(error);
  if (!isTransientUpdatePollError(error)) {
    return { action: "stop", delayMs: 0, errorMessage };
  }
  const maxErrors = budget.maxConsecutiveErrors ?? UPDATE_POLL_MAX_CONSECUTIVE_ERRORS;
  const maxWindowMs = budget.maxFailureWindowMs ?? UPDATE_POLL_MAX_FAILURE_WINDOW_MS;
  const elapsedMs = Math.max(0, budget.elapsedMs ?? 0);
  const delayMs = getUpdatePollBackoffMs(consecutiveErrors);
  if (consecutiveErrors >= maxErrors || elapsedMs + delayMs >= maxWindowMs) {
    return {
      action: "stop",
      delayMs: 0,
      errorMessage: `多次重试仍无法获取更新进度（${errorMessage}），请手动刷新状态确认服务是否已恢复`,
    };
  }
  return { action: "continue", delayMs, errorMessage };
}

const DEFAULT_POLL_TIMER_ENV: UpdatePollTimerEnv = {
  setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: (id) => globalThis.clearTimeout(id as ReturnType<typeof setTimeout>),
  now: () => Date.now(),
};

/**
 * 为单次状态查询施加有限超时，并严格区分“请求超时”与“外部主动取消（parentSignal）”。
 * 无论成功、失败、超时还是主动取消，均会及时清理超时定时器与事件监听。
 */
export function runWithRequestTimeout<T>(
  fn: (signal: AbortSignal) => Promise<T>,
  opts: {
    timeoutMs?: number;
    parentSignal?: AbortSignal;
    timerEnv?: UpdatePollTimerEnv;
  } = {}
): Promise<T> {
  const timeoutMs = opts.timeoutMs ?? UPDATE_POLL_REQUEST_TIMEOUT_MS;
  const timerEnv = opts.timerEnv ?? DEFAULT_POLL_TIMER_ENV;
  const controller = new AbortController();

  if (opts.parentSignal?.aborted) {
    controller.abort();
    return Promise.reject(new DOMException("Aborted", "AbortError"));
  }

  return new Promise<T>((resolve, reject) => {
    let settled = false;
    let timedOut = false;
    let timerId: unknown = null;

    const cleanup = () => {
      if (timerId !== null) {
        timerEnv.clearTimeout(timerId);
        timerId = null;
      }
      opts.parentSignal?.removeEventListener("abort", onParentAbort);
    };

    const finishResolve = (value: T) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(value);
    };

    const finishReject = (err: unknown) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const onParentAbort = () => {
      controller.abort();
      finishReject(new DOMException("Aborted", "AbortError"));
    };

    opts.parentSignal?.addEventListener("abort", onParentAbort, { once: true });

    if (timeoutMs > 0) {
      timerId = timerEnv.setTimeout(() => {
        timerId = null;
        timedOut = true;
        controller.abort();
        finishReject(new UpdateRequestTimeoutError(timeoutMs));
      }, timeoutMs);
    }

    Promise.resolve()
      .then(() => fn(controller.signal))
      .then(
        (value) => {
          if (timedOut) return;
          if (opts.parentSignal?.aborted) {
            finishReject(new DOMException("Aborted", "AbortError"));
            return;
          }
          finishResolve(value);
        },
        (err) => {
          if (timedOut) {
            finishReject(new UpdateRequestTimeoutError(timeoutMs));
            return;
          }
          if (opts.parentSignal?.aborted) {
            finishReject(new DOMException("Aborted", "AbortError"));
            return;
          }
          finishReject(err);
        }
      );
  });
}

export interface SilentRefreshController<T> {
  run(fetcher: (signal: AbortSignal) => Promise<T>, onFresh: (data: T) => void): Promise<boolean>;
  cancel(): void;
}

/**
 * 管理抽屉非运行态打开时的静默刷新：
 * 新操作（升级/回滚/检查/手动刷新/关窗）调用 cancel() 后立即中止在途请求并递增代次，
 * 避免迟到的旧 idle 快照覆盖刚启动的 running 任务。
 */
export function createSilentRefreshController<T>(
  opts: { timeoutMs?: number; timerEnv?: UpdatePollTimerEnv } = {}
): SilentRefreshController<T> {
  let epoch = 0;
  let activeController: AbortController | null = null;

  const cancel = () => {
    epoch += 1;
    if (activeController) {
      activeController.abort();
      activeController = null;
    }
  };

  return {
    cancel,
    async run(fetcher, onFresh) {
      cancel();
      const currentEpoch = epoch;
      const controller = new AbortController();
      activeController = controller;
      try {
        const fresh = await runWithRequestTimeout(fetcher, {
          timeoutMs: opts.timeoutMs ?? UPDATE_POLL_REQUEST_TIMEOUT_MS,
          parentSignal: controller.signal,
          timerEnv: opts.timerEnv,
        });
        if (currentEpoch !== epoch || controller.signal.aborted) {
          return false;
        }
        onFresh(fresh);
        return true;
      } catch {
        return false;
      } finally {
        if (activeController === controller) {
          activeController = null;
        }
      }
    },
  };
}

export interface SerialUpdatePollerOptions<T> {
  fetchStatus: (signal: AbortSignal) => Promise<T>;
  onData: (data: T) => boolean;
  onReconnecting: () => void;
  onErrorExit: (message: string) => void;
  initialDelayMs?: number;
  requestTimeoutMs?: number;
  maxConsecutiveErrors?: number;
  maxFailureWindowMs?: number;
  timerEnv?: UpdatePollTimerEnv;
}

/**
 * 串行递归 setTimeout + 单次请求超时 + AbortController 轮询器：
 * - 任意时刻最多 1 个在途请求；单次挂起按 requestTimeoutMs 中止并作为瞬断退避；
 * - 连续失败受次数与总时间窗口双重约束，超时或遇 401/403/404 立即退出并交由用户手动刷新；
 * - stop() 立即中止在途请求、清除定时器并静默吞掉晚到回调。
 */
export function createSerialUpdatePoller<T>(opts: SerialUpdatePollerOptions<T>) {
  const timerEnv = opts.timerEnv ?? DEFAULT_POLL_TIMER_ENV;
  const now = () => (timerEnv.now ? timerEnv.now() : Date.now());
  const maxErrors = opts.maxConsecutiveErrors ?? UPDATE_POLL_MAX_CONSECUTIVE_ERRORS;
  const maxWindowMs = opts.maxFailureWindowMs ?? UPDATE_POLL_MAX_FAILURE_WINDOW_MS;
  const requestTimeoutMs = opts.requestTimeoutMs ?? UPDATE_POLL_REQUEST_TIMEOUT_MS;
  const initialDelayMs = opts.initialDelayMs ?? UPDATE_POLL_BASE_MS;

  let stopped = false;
  let inFlight = false;
  let timerId: unknown = null;
  let activeController: AbortController | null = null;
  let consecutiveErrors = 0;
  let firstFailureAt: number | null = null;

  const clearTimer = () => {
    if (timerId !== null) {
      timerEnv.clearTimeout(timerId);
      timerId = null;
    }
  };

  const schedule = (delayMs: number) => {
    if (stopped || inFlight) return;
    clearTimer();
    timerId = timerEnv.setTimeout(() => {
      timerId = null;
      void runOnce();
    }, delayMs);
  };

  const runOnce = async () => {
    if (stopped || inFlight) return;
    inFlight = true;
    const attemptStartedAt = now();
    const attemptController = new AbortController();
    activeController = attemptController;
    let nextDelayMs: number | null = null;
    try {
      const latest = await runWithRequestTimeout(opts.fetchStatus, {
        timeoutMs: requestTimeoutMs,
        parentSignal: attemptController.signal,
        timerEnv,
      });
      if (stopped) return;
      consecutiveErrors = 0;
      firstFailureAt = null;
      if (opts.onData(latest) && !stopped) {
        nextDelayMs = UPDATE_POLL_BASE_MS;
      }
    } catch (err) {
      if (stopped || attemptController.signal.aborted) return;
      consecutiveErrors += 1;
      if (firstFailureAt === null) {
        firstFailureAt = attemptStartedAt;
      }
      const decision = evaluateUpdatePollError(err, consecutiveErrors, {
        maxConsecutiveErrors: maxErrors,
        elapsedMs: now() - firstFailureAt,
        maxFailureWindowMs: maxWindowMs,
      });
      if (decision.action === "stop") {
        stopped = true;
        opts.onErrorExit(decision.errorMessage);
      } else {
        opts.onReconnecting();
        if (!stopped) {
          nextDelayMs = decision.delayMs;
        }
      }
    } finally {
      if (activeController === attemptController) {
        activeController = null;
      }
      inFlight = false;
      if (nextDelayMs !== null && !stopped) {
        schedule(nextDelayMs);
      }
    }
  };

  return {
    start() {
      if (stopped || inFlight || timerId !== null) return;
      if (initialDelayMs <= 0) {
        void runOnce();
        return;
      }
      schedule(initialDelayMs);
    },
    stop() {
      stopped = true;
      clearTimer();
      if (activeController) {
        activeController.abort();
        activeController = null;
      }
    },
  };
}
