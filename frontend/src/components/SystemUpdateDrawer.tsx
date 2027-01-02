import { Fragment, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Loader2 } from "lucide-react";
import { api } from "../api/client";
import { Drawer } from "./Drawer";
import { useToast } from "./ToastProvider";
import type { SystemUpdateStatusResponse } from "../types";
import { copyToClipboard } from "../utils/settingsMeta";
import {
  createSerialUpdatePoller,
  createSilentRefreshController,
  displayVer,
  formatBackupTime,
  formatKernelRestartHint,
  formatKernelTaskStartToast,
  formatKernelUpgradeConfirm,
  formatShortTime,
  formatUpdatePollError,
  isKernelTask,
  parseMarkdownBlocks,
  resolveKernelSpanBadge,
  resolveKernelUpdateBadge,
  resolveUpdateBadge,
  runWithRequestTimeout,
  UPDATE_POLL_BASE_MS,
} from "../utils/systemUpdate";

interface SystemUpdateDrawerProps {
  open: boolean;
  data: SystemUpdateStatusResponse | null;
  loading?: boolean;
  error?: string;
  onRetry?: () => void;
  onClose: () => void;
  onUpdated: (next: SystemUpdateStatusResponse) => void;
  onKernelChanged?: () => void;
}

/** 渲染单行行内 Markdown（仅支持行内代码与加粗，原样保留 @作者 与 #编号，绝不改写文案也不渲染外链）。 */
function renderInlineMarkdown(text: string) {
  const parts = text.split(/(`[^`]+`|\*\*[^*]+\*\*)/g);
  return parts.map((part, idx) => {
    if (part.startsWith("`") && part.endsWith("`") && part.length > 2) {
      return (
        <code
          key={idx}
          className="mono text-[11px] px-1 py-px rounded"
          style={{
            background: "var(--surface-1)",
            border: "1px solid var(--border)",
            color: "var(--text-primary)",
          }}
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    if (part.startsWith("**") && part.endsWith("**") && part.length > 4) {
      return (
        <strong key={idx} style={{ color: "var(--text-primary)", fontWeight: 600 }}>
          {part.slice(2, -2)}
        </strong>
      );
    }
    return <Fragment key={idx}>{part}</Fragment>;
  });
}

export function SystemUpdateDrawer({
  open,
  data,
  loading,
  error,
  onRetry,
  onClose,
  onUpdated,
  onKernelChanged,
}: SystemUpdateDrawerProps) {
  const { flash } = useToast();
  const [checking, setChecking] = useState(false);
  const [checkingKernel, setCheckingKernel] = useState(false);
  const [savingAuto, setSavingAuto] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submittingKernel, setSubmittingKernel] = useState(false);
  const [confirmRollback, setConfirmRollback] = useState(false);
  const [confirmKernelUpgrade, setConfirmKernelUpgrade] = useState(false);
  const [confirmKernelRollbackVer, setConfirmKernelRollbackVer] = useState<string>("");
  const [kernelActionError, setKernelActionError] = useState<string>("");
  const [kernelNotesExpanded, setKernelNotesExpanded] = useState(false);
  const [notesExpanded, setNotesExpanded] = useState(false);
  const [notesOverflow, setNotesOverflow] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  const [pollError, setPollError] = useState("");
  const [manualRefreshing, setManualRefreshing] = useState(false);
  const [pollRetrySeq, setPollRetrySeq] = useState(0);
  const notesBodyRef = useRef<HTMLDivElement | null>(null);
  const lastTerminalKeyRef = useRef<string>("");
  const silentRefreshRef = useRef(createSilentRefreshController<SystemUpdateStatusResponse>());
  const immediatePollOnNextStartRef = useRef(false);
  const manualRefreshControllerRef = useRef<AbortController | null>(null);
  const hasDataRef = useRef(Boolean(data));
  hasDataRef.current = Boolean(data);
  const loadingRef = useRef(Boolean(loading));
  loadingRef.current = Boolean(loading);
  const onUpdatedRef = useRef(onUpdated);
  onUpdatedRef.current = onUpdated;
  const onKernelChangedRef = useRef(onKernelChanged);
  onKernelChangedRef.current = onKernelChanged;

  const isRunning = data?.task?.state === "running";
  const isRunningRef = useRef(isRunning);
  isRunningRef.current = isRunning;
  const taskIsKernel = isKernelTask(data?.task);
  const hasUpdate = Boolean(data?.has_update);
  const isDocker = data?.deployment_kind === "docker";
  const kernel = data?.kernel || null;
  const kernelRestartsPanel = Boolean(kernel?.restarts_panel);
  const releaseNotes = data?.release_notes || null;
  const effectiveNotesBody = (releaseNotes?.body || "").trim();
  const markdownBlocks = effectiveNotesBody ? parseMarkdownBlocks(effectiveNotesBody) : [];
  const releaseDate = releaseNotes?.published_at ? releaseNotes.published_at.slice(0, 10) : "";
  const kernelNotesBody = (kernel?.release_notes?.body || "").trim();
  const kernelMarkdownBlocks = kernelNotesBody ? parseMarkdownBlocks(kernelNotesBody) : [];
  const kernelReleaseDate = kernel?.release_notes?.published_at
    ? kernel.release_notes.published_at.slice(0, 10)
    : "";

  // 仅在抽屉打开且缓存为非运行态数据时静默刷新一次；缓存已为 running 时统一交由串行轮询器立即首查，
  // 首次加载失败（无缓存）时由父级 onClick/onRetry 负责，避免双并发与旧响应回写。
  useEffect(() => {
    const silentRefresh = silentRefreshRef.current;
    if (!open) {
      setConfirmRollback(false);
      setConfirmKernelUpgrade(false);
      setConfirmKernelRollbackVer("");
      setKernelActionError("");
      setKernelNotesExpanded(false);
      setReconnecting(false);
      setPollError("");
      setManualRefreshing(false);
      immediatePollOnNextStartRef.current = false;
      silentRefresh.cancel();
      manualRefreshControllerRef.current?.abort();
      manualRefreshControllerRef.current = null;
      return;
    }
    setNotesExpanded(false);
    setKernelNotesExpanded(false);
    if (isRunningRef.current) {
      immediatePollOnNextStartRef.current = true;
      silentRefresh.cancel();
      return;
    }
    immediatePollOnNextStartRef.current = false;
    if (!hasDataRef.current || loadingRef.current) {
      silentRefresh.cancel();
      return;
    }
    void silentRefresh.run(
      (signal) => api.getSystemUpdate({ signal }),
      (fresh) => onUpdatedRef.current(fresh)
    );
    return () => {
      silentRefresh.cancel();
    };
  }, [open]);

  useEffect(() => {
    const silentRefresh = silentRefreshRef.current;
    return () => {
      silentRefresh.cancel();
      manualRefreshControllerRef.current?.abort();
      manualRefreshControllerRef.current = null;
    };
  }, []);

  useEffect(() => {
    setNotesExpanded(false);
  }, [releaseNotes?.tag]);

  // 检测更新日志渲染高度是否超过 10 行（20px × 10 = 200px）
  useLayoutEffect(() => {
    if (!open) return;
    const el = notesBodyRef.current;
    if (!el) {
      setNotesOverflow(false);
      return;
    }
    const measure = () => {
      if (notesExpanded) {
        setNotesOverflow(true);
        return;
      }
      setNotesOverflow(el.scrollHeight > el.clientHeight + 2);
    };
    measure();
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(measure) : null;
    ro?.observe(el);
    return () => ro?.disconnect();
  }, [open, notesExpanded, releaseNotes?.tag, effectiveNotesBody]);

  const handleTerminalTask = useCallback(
    (latest: SystemUpdateStatusResponse) => {
      const st = latest.task;
      if (!st || st.state === "running") return;
      const terminalKey = `${st.id}:${st.state}:${st.updated_at || ""}`;
      if (lastTerminalKeyRef.current === terminalKey) return;
      lastTerminalKeyRef.current = terminalKey;
      const completedKernel = isKernelTask(st);
      if (st.state === "succeeded") {
        if (st.action === "kernel_upgrade") {
          flash(
            "ok",
            `sing-box 内核已更新至 ${displayVer(latest.kernel?.current_version || st.target)}`
          );
        } else if (st.action === "kernel_rollback") {
          flash(
            "ok",
            `sing-box 内核已回滚至 ${displayVer(latest.kernel?.current_version || st.target)}`
          );
        } else {
          flash(
            "ok",
            st.action === "rollback"
              ? `已无损回退至 ${displayVer(latest.current_version)}`
              : `已成功更新至 ${displayVer(latest.current_version)}`
          );
        }
      } else if (st.state === "failed") {
        flash("error", st.message || st.error || "更新执行失败");
      }
      if (completedKernel) {
        onKernelChangedRef.current?.();
      }
    },
    [flash]
  );

  // 后台升级或回退进行中时串行轮询（最多 1 个在途请求 + 单次超时 + 退避 + 异常退出），关闭或卸载立即中止
  useEffect(() => {
    if (!open || !isRunning) return;
    silentRefreshRef.current.cancel();
    const initialDelayMs = immediatePollOnNextStartRef.current ? 0 : UPDATE_POLL_BASE_MS;
    const poller = createSerialUpdatePoller<SystemUpdateStatusResponse>({
      initialDelayMs,
      fetchStatus: (signal) => api.getSystemUpdate({ signal }),
      onData: (latest) => {
        immediatePollOnNextStartRef.current = false;
        setReconnecting(false);
        setPollError("");
        onUpdatedRef.current(latest);
        handleTerminalTask(latest);
        return latest.task?.state === "running";
      },
      onReconnecting: () => {
        setReconnecting(true);
      },
      onErrorExit: (message) => {
        setReconnecting(false);
        setPollError(message);
      },
    });
    poller.start();
    return () => {
      poller.stop();
    };
  }, [open, isRunning, pollRetrySeq, handleTerminalTask]);

  const handleManualRefreshStatus = useCallback(async () => {
    if (manualRefreshing) return;
    silentRefreshRef.current.cancel();
    immediatePollOnNextStartRef.current = false;
    manualRefreshControllerRef.current?.abort();
    const controller = new AbortController();
    manualRefreshControllerRef.current = controller;
    setManualRefreshing(true);
    try {
      const latest = await runWithRequestTimeout(
        (signal) => api.getSystemUpdate({ signal }),
        { parentSignal: controller.signal }
      );
      if (controller.signal.aborted) return;
      setPollError("");
      setReconnecting(false);
      onUpdatedRef.current(latest);
      handleTerminalTask(latest);
      if (latest.task?.state === "running") {
        setPollRetrySeq((seq) => seq + 1);
      }
    } catch (ex) {
      if (controller.signal.aborted) return;
      const msg = formatUpdatePollError(ex);
      setPollError(msg);
      flash("error", msg);
    } finally {
      if (manualRefreshControllerRef.current === controller) {
        manualRefreshControllerRef.current = null;
      }
      if (!controller.signal.aborted) {
        setManualRefreshing(false);
      }
    }
  }, [manualRefreshing, handleTerminalTask, flash]);

  const handleCheck = useCallback(async () => {
    silentRefreshRef.current.cancel();
    setChecking(true);
    try {
      const res = await api.checkSystemUpdate();
      onUpdatedRef.current(res);
      if (res.has_update && res.latest_tag) {
        flash("ok", `发现新稳定版本 ${res.latest_tag}`);
      } else if (res.latest_tag) {
        flash("ok", `当前已是最新稳定版 ${res.latest_tag}`);
      } else {
        flash("ok", "已完成更新检查");
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setChecking(false);
    }
  }, [flash]);

  const handleToggleAutoUpdate = async () => {
    if (!data || isDocker || savingAuto) return;
    silentRefreshRef.current.cancel();
    const next = !data.auto_update;
    setSavingAuto(true);
    try {
      const res = await api.updateSystemUpdateSettings(next);
      onUpdatedRef.current(res);
      const hh = String(res.auto_update_hour ?? 4).padStart(2, "0");
      flash("ok", next ? `已开启每天 ${hh}:00 自动更新` : "已关闭自动更新");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingAuto(false);
    }
  };

  const handleApplyUpgrade = async () => {
    if (!data || !data.latest_tag || submitting || isRunning) return;
    silentRefreshRef.current.cancel();
    immediatePollOnNextStartRef.current = false;
    setSubmitting(true);
    setPollError("");
    setReconnecting(false);
    try {
      const res = await api.applySystemUpdate(data.latest_tag);
      onUpdatedRef.current(res);
      flash("ok", `已启动更新至 ${data.latest_tag}，将平滑重启面板与网关服务，期间网络可能短暂中断数秒`);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSubmitting(false);
    }
  };

  const handleConfirmRollback = async () => {
    if (!data?.previous_backup || submitting || isRunning) return;
    silentRefreshRef.current.cancel();
    immediatePollOnNextStartRef.current = false;
    setSubmitting(true);
    setPollError("");
    setReconnecting(false);
    try {
      const res = await api.rollbackSystemUpdate(data.previous_backup.id);
      setConfirmRollback(false);
      onUpdatedRef.current(res);
      flash(
        "ok",
        `已启动回退至 ${displayVer(data.previous_backup.version)}，将平滑重启面板与网关服务，期间网络可能短暂中断数秒`
      );
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSubmitting(false);
    }
  };

  const handleCopyDockerCmd = async () => {
    const cmd = data?.docker_upgrade_cmd || "docker compose pull && docker compose up -d";
    try {
      const copied = await copyToClipboard(cmd);
      flash(copied ? "ok" : "error", copied ? "已复制升级命令" : "复制失败，请手动复制");
    } catch {
      flash("error", "复制失败，请手动复制");
    }
  };

  const handleCheckKernel = useCallback(async () => {
    silentRefreshRef.current.cancel();
    setCheckingKernel(true);
    setKernelActionError("");
    try {
      const res = await api.checkKernelUpdate();
      onUpdatedRef.current(res);
      const k = res.kernel;
      if (k?.has_update && k.latest_tag) {
        flash("ok", `发现 sing-box 新稳定版 ${k.latest_tag}`);
      } else if (k?.latest_tag) {
        flash("ok", `sing-box 已是最新稳定版 ${k.latest_tag}`);
      } else {
        flash("ok", "已完成 sing-box 内核检查");
      }
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      setKernelActionError(msg);
      flash("error", msg);
    } finally {
      setCheckingKernel(false);
    }
  }, [flash]);

  const handleConfirmKernelUpgrade = async () => {
    if (!kernel?.latest_version || submittingKernel || isRunning) return;
    silentRefreshRef.current.cancel();
    immediatePollOnNextStartRef.current = false;
    setSubmittingKernel(true);
    setKernelActionError("");
    setPollError("");
    setReconnecting(false);
    try {
      const res = await api.applyKernelUpdate(kernel.latest_version);
      setConfirmKernelUpgrade(false);
      onUpdatedRef.current(res);
      flash(
        "ok",
        formatKernelTaskStartToast(
          "kernel_upgrade",
          kernel.latest_version,
          Boolean(res.kernel?.restarts_panel ?? kernelRestartsPanel)
        )
      );
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      setKernelActionError(msg);
      flash("error", msg);
    } finally {
      setSubmittingKernel(false);
    }
  };

  const handleConfirmKernelRollback = async (version: string) => {
    if (!version || submittingKernel || isRunning) return;
    silentRefreshRef.current.cancel();
    immediatePollOnNextStartRef.current = false;
    setSubmittingKernel(true);
    setKernelActionError("");
    setPollError("");
    setReconnecting(false);
    try {
      const res = await api.rollbackKernelUpdate(version);
      setConfirmKernelRollbackVer("");
      onUpdatedRef.current(res);
      flash(
        "ok",
        formatKernelTaskStartToast(
          "kernel_rollback",
          version,
          Boolean(res.kernel?.restarts_panel ?? kernelRestartsPanel)
        )
      );
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      setKernelActionError(msg);
      flash("error", msg);
    } finally {
      setSubmittingKernel(false);
    }
  };

  const handleCopyKernelReadonlyCmd = async () => {
    const cmd = kernel?.upgrade_cmd || "";
    if (!cmd) return;
    try {
      const copied = await copyToClipboard(cmd);
      flash(copied ? "ok" : "error", copied ? "已复制网关镜像升级命令" : "复制失败，请手动复制");
    } catch {
      flash("error", "复制失败，请手动复制");
    }
  };

  if (!open) return null;

  const autoHourStr = `${String(data?.auto_update_hour ?? 4).padStart(2, "0")}:00`;
  const progress = Math.max(0, Math.min(100, data?.task?.progress ?? 0));
  const progressText = reconnecting
    ? "面板与网关正在平滑重启（网络可能短暂中断数秒），等待自动重连..."
    : data?.task?.message || "正在执行更新...";
  const badge = data ? resolveUpdateBadge(data) : null;
  const kernelBadge = resolveKernelUpdateBadge(kernel);
  const kernelSpanBadge = resolveKernelSpanBadge(kernel?.update_span);
  const kernelConfirmInfo = formatKernelUpgradeConfirm(
    kernel?.current_version,
    kernel?.latest_tag || kernel?.latest_version,
    kernel?.update_span,
    kernelRestartsPanel
  );

  const showAppTaskProgress = isRunning && !pollError && !taskIsKernel;
  const showAppPollError = isRunning && Boolean(pollError) && !taskIsKernel;
  const showKernelTaskProgress = isRunning && !pollError && taskIsKernel;
  const showKernelPollError = isRunning && Boolean(pollError) && taskIsKernel;
  const showTaskError =
    data?.task?.state === "failed" && !taskIsKernel && (data.task.message || data.task.error);
  const showKernelTaskError =
    data?.task?.state === "failed" && taskIsKernel && (data.task.message || data.task.error);

  return (
    <Drawer
      open={open}
      onClose={onClose}
      ariaLabel="系统更新"
      widthClass="max-w-[448px]"
      title={
        <>
          <span className="text-[15px] font-semibold">系统更新</span>
          {badge ? (
            <span
              className={`text-[11px] px-2 py-0.5 rounded-full ${
                badge.tone === "neutral" ? "font-medium" : "font-semibold"
              }`}
              style={
                badge.tone === "good"
                  ? {
                      background: "var(--good-soft)",
                      color: "var(--good-ink)",
                      border: "1px solid color-mix(in srgb, var(--good) 35%, transparent)",
                    }
                  : badge.tone === "warning"
                    ? { background: "var(--warning-soft)", color: "var(--warning-ink)" }
                    : { background: "var(--chip)", color: "var(--text-secondary)" }
              }
            >
              {badge.label}
            </span>
          ) : null}
        </>
      }
      subtitle={
        data
          ? `本机 ${displayVer(data.current_version)} · ${data.arch} · ${
              isDocker ? "Docker 容器" : "systemd 托管"
            } · 最后检查 ${formatShortTime(data.checked_at)}`
          : "正在获取本机版本信息..."
      }
      bodyClassName="flex-1 min-h-0 overflow-y-auto px-5 py-4 space-y-3.5"
    >
          {loading && !data ? (
            <div
              className="rounded-xl p-6 text-center text-xs flex items-center justify-center gap-2"
              style={{
                background: "var(--surface-2)",
                border: "1px solid var(--border)",
                color: "var(--text-secondary)",
              }}
            >
              <Loader2 size={14} className="animate-spin" /> 正在加载系统更新状态...
            </div>
          ) : !data ? (
            <div
              className="rounded-xl p-5 space-y-3 text-xs"
              style={{
                background: "var(--surface-2)",
                border: "1px solid var(--border)",
                color: "var(--text-secondary)",
              }}
            >
              <div className="font-semibold" style={{ color: "var(--critical-ink)" }}>
                无法获取系统更新状态
              </div>
              <div className="break-all">{error || "连接后端服务失败，请稍后重试。"}</div>
              {onRetry && (
                <button type="button" className="pp-btn text-xs" onClick={onRetry}>
                  重新加载
                </button>
              )}
            </div>
          ) : data ? (
            <>
              {/* 第一块：版本信息 + 卡片内直接裸排的更新日志 + 一键更新 */}
              <section
                className="rounded-xl p-4 space-y-3"
                style={{
                  background: "var(--surface-2)",
                  border: "1px solid var(--border)",
                }}
              >
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className="text-xs" style={{ color: "var(--text-secondary)" }}>
                      当前版本
                    </div>
                    <div className="mono text-lg font-bold mt-0.5 flex items-baseline gap-1.5 flex-wrap">
                      <span>{displayVer(data.current_version)}</span>
                      {(hasUpdate || isRunning) && data.latest_tag && (
                        <>
                          <span className="text-sm font-normal" style={{ color: "var(--text-muted)" }}>
                            →
                          </span>
                          <span style={{ color: "var(--good-ink)" }}>{data.latest_tag}</span>
                        </>
                      )}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="pp-btn text-xs shrink-0"
                    disabled={checking || isRunning}
                    onClick={() => void handleCheck()}
                  >
                    {checking ? <Loader2 size={12} className="animate-spin" /> : null}
                    检查更新
                  </button>
                </div>

                {/* 更新日志：直接裸排在第一张卡片内，升级前看新版、升级后看当前版，无内层卡片框、无外链跳转 */}
                {releaseNotes ? (
                  <div className="space-y-1.5">
                    <div
                      className="flex items-center justify-between gap-2 text-[11.5px]"
                      style={{ color: "var(--text-muted)" }}
                    >
                      <span>
                        {releaseNotes.tag} 更新日志
                        {releaseDate ? ` · ${releaseDate}` : ""}
                      </span>
                      {markdownBlocks.length > 0 && notesOverflow && (
                        <button
                          type="button"
                          className="pg-inline-action bg-transparent border-0 text-[11.5px] font-medium cursor-pointer"
                          style={{ color: "var(--accent)" }}
                          onClick={() => setNotesExpanded((v) => !v)}
                        >
                          {notesExpanded ? "收起" : "展开"}
                        </button>
                      )}
                    </div>

                    {markdownBlocks.length > 0 ? (
                      <div className="relative">
                        <div
                          ref={notesBodyRef}
                          className="text-xs break-words space-y-1.5"
                          style={{
                            color: "var(--text-secondary)",
                            lineHeight: "20px",
                            maxHeight: notesExpanded ? undefined : "200px",
                            overflow: notesExpanded ? "visible" : "hidden",
                          }}
                        >
                          {markdownBlocks.map((block, bIdx) => {
                            if (block.kind === "heading") {
                              return (
                                <div
                                  key={`${releaseNotes.tag}-h-${bIdx}`}
                                  className="font-semibold"
                                  style={{ color: "var(--text-primary)" }}
                                >
                                  {renderInlineMarkdown(block.text)}
                                </div>
                              );
                            }
                            if (block.kind === "list") {
                              return (
                                <ul
                                  key={`${releaseNotes.tag}-ul-${bIdx}`}
                                  className="m-0 pl-4 list-disc"
                                >
                                  {block.items.map((item, idx) => (
                                    <li key={`${releaseNotes.tag}-li-${bIdx}-${idx}`}>
                                      {renderInlineMarkdown(item)}
                                    </li>
                                  ))}
                                </ul>
                              );
                            }
                            return (
                              <p key={`${releaseNotes.tag}-p-${bIdx}`} className="m-0">
                                {renderInlineMarkdown(block.text)}
                              </p>
                            );
                          })}
                        </div>
                        {!notesExpanded && notesOverflow && (
                          <div
                            aria-hidden="true"
                            className="pointer-events-none absolute left-0 right-0 bottom-0 h-7"
                            style={{
                              background: "linear-gradient(to bottom, transparent, var(--surface-2))",
                            }}
                          />
                        )}
                      </div>
                    ) : (
                      <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                        该版本为维护补丁，未附带单独变更条目。
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                    {data.check_error
                      ? `暂未获取到更新日志：${data.check_error}`
                      : "点击右上角「检查更新」获取最新版本与更新日志。"}
                  </div>
                )}

                {/* 升级 / 回退进度条 */}
                {showAppTaskProgress && (
                  <div className="space-y-1.5 pt-1">
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-medium truncate" style={{ color: "var(--accent)" }}>
                        {progressText}
                      </span>
                      <span className="mono text-[11px] shrink-0" style={{ color: "var(--text-secondary)" }}>
                        {progress}%
                      </span>
                    </div>
                    <div
                      className="h-1.5 rounded-full overflow-hidden"
                      style={{ background: "var(--surface-3, var(--border))" }}
                    >
                      <div
                        className="h-full rounded-full transition-all duration-300"
                        style={{
                          width: `${Math.max(8, progress)}%`,
                          background: "var(--accent)",
                        }}
                      />
                    </div>
                  </div>
                )}

                {showAppPollError && (
                  <div
                    className="rounded-lg px-2.5 py-2 text-[11.5px] leading-relaxed space-y-2"
                    style={{
                      background: "var(--critical-soft)",
                      color: "var(--critical-ink)",
                    }}
                  >
                    <div className="font-medium">更新进度自动重连已暂停</div>
                    <div className="mono text-[10.5px] opacity-90 break-all">{pollError}</div>
                    <div>
                      <button
                        type="button"
                        className="pp-btn !py-1 !px-2.5 text-[11px]"
                        disabled={manualRefreshing}
                        onClick={() => void handleManualRefreshStatus()}
                      >
                        {manualRefreshing ? <Loader2 size={12} className="animate-spin" /> : null}
                        手动刷新状态
                      </button>
                    </div>
                  </div>
                )}

                {/* 最近一次失败 / 自动回退提示 */}
                {showTaskError && !isRunning && (
                  <div
                    className="rounded-lg px-2.5 py-2 text-[11.5px] leading-relaxed"
                    style={{
                      background: data.task.rolled_back ? "var(--warning-soft)" : "var(--critical-soft)",
                      color: data.task.rolled_back ? "var(--warning-ink)" : "var(--critical-ink)",
                    }}
                  >
                    <div className="font-medium">{data.task.message}</div>
                    {data.task.error && data.task.error !== data.task.message && (
                      <div className="mono text-[10.5px] mt-0.5 opacity-90 break-all">
                        {data.task.error}
                      </div>
                    )}
                  </div>
                )}

                {/* 主升级按钮（二进制 systemd 版）或升级命令（Docker 版） */}
                {!isDocker ? (
                  hasUpdate && !isRunning && data.latest_tag ? (
                    data.can_self_update ? (
                      <div className="space-y-1.5">
                        <button
                          type="button"
                          className="pp-btn pp-btn-primary w-full !py-2 text-xs"
                          disabled={submitting}
                          onClick={() => void handleApplyUpgrade()}
                        >
                          {submitting ? <Loader2 size={13} className="animate-spin" /> : null}
                          立即更新至 {data.latest_tag}
                        </button>
                        <div className="text-[11px] text-center" style={{ color: "var(--text-muted)" }}>
                          更新将平滑重启面板与网关服务，期间网络可能短暂中断数秒
                        </div>
                      </div>
                    ) : (
                      <div
                        className="text-[11.5px] leading-relaxed pt-1"
                        style={{ color: "var(--text-secondary)", borderTop: "1px solid var(--border)" }}
                      >
                        {data.self_update_reason || "请先通过 policygate-manage upgrade --full 启用在线更新守护单元。"}
                      </div>
                    )
                  ) : null
                ) : (
                  <div
                    className="pt-2 space-y-1.5"
                    style={{ borderTop: "1px solid var(--border)" }}
                  >
                    <div className="text-[11.5px]" style={{ color: "var(--text-secondary)" }}>
                      Docker 部署请在宿主机拉取最新镜像完成升级：
                    </div>
                    <div
                      className="rounded-lg px-2.5 py-1.5 flex items-center justify-between gap-2"
                      style={{
                        background: "var(--surface-1)",
                        border: "1px solid var(--border)",
                      }}
                    >
                      <code className="mono text-[11px] truncate">
                        {data.docker_upgrade_cmd || "docker compose pull && docker compose up -d"}
                      </code>
                      <button
                        type="button"
                        className="pp-btn pp-btn-primary !px-2.5 !py-1 text-[11px] shrink-0"
                        onClick={() => void handleCopyDockerCmd()}
                      >
                        复制
                      </button>
                    </div>
                  </div>
                )}
              </section>

              {/* 第二块：sing-box 内核独立更新与 5 版本回滚 */}
              {kernel && (
                <section
                  className="rounded-xl p-4 space-y-3"
                  style={{
                    background: "var(--surface-2)",
                    border: "1px solid var(--border)",
                  }}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="text-[13px] font-semibold">sing-box 内核</span>
                        <span
                          className="text-[10.5px] px-2 py-0.5 rounded-full font-medium"
                          style={
                            kernelBadge.tone === "good"
                              ? {
                                  background: "var(--good-soft)",
                                  color: "var(--good-ink)",
                                  border: "1px solid color-mix(in srgb, var(--good) 35%, transparent)",
                                }
                              : kernelBadge.tone === "warning"
                                ? { background: "var(--warning-soft)", color: "var(--warning-ink)" }
                                : { background: "var(--chip)", color: "var(--text-secondary)" }
                          }
                        >
                          {kernelBadge.label}
                        </span>
                        {kernel.has_update && kernelSpanBadge && (
                          <span
                            className="text-[10.5px] px-2 py-0.5 rounded-full font-medium"
                            style={
                              kernelSpanBadge.tone === "good"
                                ? { background: "var(--good-soft)", color: "var(--good-ink)" }
                                : { background: "var(--warning-soft)", color: "var(--warning-ink)" }
                            }
                          >
                            {kernelSpanBadge.label}
                          </span>
                        )}
                      </div>
                      <div className="mono text-base font-bold mt-1 flex items-baseline gap-1.5 flex-wrap">
                        <span>{displayVer(kernel.current_version) || "未检测到"}</span>
                        {kernel.has_update && kernel.latest_tag && (
                          <>
                            <span className="text-sm font-normal" style={{ color: "var(--text-muted)" }}>
                              →
                            </span>
                            <span style={{ color: "var(--good-ink)" }}>{kernel.latest_tag}</span>
                          </>
                        )}
                      </div>
                      <div className="text-[11px] mt-0.5" style={{ color: "var(--text-muted)" }}>
                        定期检查，仅手动安装 · 最后检查 {formatShortTime(kernel.checked_at)}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="pp-btn text-xs shrink-0"
                      disabled={!kernel.enabled || checkingKernel || isRunning}
                      onClick={() => void handleCheckKernel()}
                    >
                      {checkingKernel ? <Loader2 size={12} className="animate-spin" /> : null}
                      检查内核
                    </button>
                  </div>

                  {/* 内核发行说明（可展开，零外链） */}
                  {kernel.release_notes && kernelMarkdownBlocks.length > 0 && (
                    <div className="space-y-1">
                      <div
                        className="flex items-center justify-between gap-2 text-[11.5px]"
                        style={{ color: "var(--text-muted)" }}
                      >
                        <span>
                          {kernel.release_notes.tag} 发行说明
                          {kernelReleaseDate ? ` · ${kernelReleaseDate}` : ""}
                        </span>
                        <button
                          type="button"
                          className="pg-inline-action bg-transparent border-0 text-[11.5px] font-medium cursor-pointer"
                          style={{ color: "var(--accent)" }}
                          onClick={() => setKernelNotesExpanded((v) => !v)}
                        >
                          {kernelNotesExpanded ? "收起" : "展开"}
                        </button>
                      </div>
                      {kernelNotesExpanded && (
                        <div
                          className="text-xs break-words space-y-1.5 max-h-52 overflow-y-auto pr-1"
                          style={{ color: "var(--text-secondary)", lineHeight: "19px" }}
                        >
                          {kernelMarkdownBlocks.map((block, bIdx) => {
                            if (block.kind === "heading") {
                              return (
                                <div
                                  key={`kn-h-${bIdx}`}
                                  className="font-semibold"
                                  style={{ color: "var(--text-primary)" }}
                                >
                                  {renderInlineMarkdown(block.text)}
                                </div>
                              );
                            }
                            if (block.kind === "list") {
                              return (
                                <ul key={`kn-ul-${bIdx}`} className="m-0 pl-4 list-disc">
                                  {block.items.map((item, idx) => (
                                    <li key={`kn-li-${bIdx}-${idx}`}>{renderInlineMarkdown(item)}</li>
                                  ))}
                                </ul>
                              );
                            }
                            return (
                              <p key={`kn-p-${bIdx}`} className="m-0">
                                {renderInlineMarkdown(block.text)}
                              </p>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  )}

                  {kernel.check_error && !kernel.latest_tag && (
                    <div className="text-[11.5px]" style={{ color: "var(--warning-ink)" }}>
                      内核版本检查失败：{kernel.check_error}
                    </div>
                  )}

                  {/* 内核更新 / 回滚进度条 */}
                  {showKernelTaskProgress && (
                    <div className="space-y-1.5 pt-1">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-medium truncate" style={{ color: "var(--accent)" }}>
                          {reconnecting
                            ? kernelRestartsPanel
                              ? "AIO 一体化服务正在重启，等待面板自动重连..."
                              : "正在等待服务恢复连接..."
                            : data?.task?.message ||
                              (kernelRestartsPanel
                                ? "正在更新 sing-box 内核（AIO 模式将短暂重启一体化服务）..."
                                : "正在更新 sing-box 内核（仅重启网关，面板保持在线）...")}
                        </span>
                        <span className="mono text-[11px] shrink-0" style={{ color: "var(--text-secondary)" }}>
                          {progress}%
                        </span>
                      </div>
                      <div
                        className="h-1.5 rounded-full overflow-hidden"
                        style={{ background: "var(--surface-3, var(--border))" }}
                      >
                        <div
                          className="h-full rounded-full transition-all duration-300"
                          style={{
                            width: `${Math.max(8, progress)}%`,
                            background: "var(--accent)",
                          }}
                        />
                      </div>
                    </div>
                  )}

                  {showKernelPollError && (
                    <div
                      className="rounded-lg px-2.5 py-2 text-[11.5px] leading-relaxed space-y-2"
                      style={{
                        background: "var(--critical-soft)",
                        color: "var(--critical-ink)",
                      }}
                    >
                      <div className="font-medium">内核更新进度自动重连已暂停</div>
                      <div className="mono text-[10.5px] opacity-90 break-all">{pollError}</div>
                      <div>
                        <button
                          type="button"
                          className="pp-btn !py-1 !px-2.5 text-[11px]"
                          disabled={manualRefreshing}
                          onClick={() => void handleManualRefreshStatus()}
                        >
                          {manualRefreshing ? <Loader2 size={12} className="animate-spin" /> : null}
                          手动刷新状态
                        </button>
                      </div>
                    </div>
                  )}

                  {/* 内核任务失败 / 自动回滚提示或单次请求错误（如 sing-box check 预检失败） */}
                  {(showKernelTaskError || kernelActionError) && !showKernelTaskProgress && (
                    <div
                      className="rounded-lg px-2.5 py-2 text-[11.5px] leading-relaxed"
                      style={{
                        background:
                          showKernelTaskError && data?.task?.rolled_back
                            ? "var(--warning-soft)"
                            : "var(--critical-soft)",
                        color:
                          showKernelTaskError && data?.task?.rolled_back
                            ? "var(--warning-ink)"
                            : "var(--critical-ink)",
                      }}
                    >
                      <div className="font-medium">
                        {kernelActionError || data?.task?.message || "sing-box 内核操作失败"}
                      </div>
                      {!kernelActionError &&
                        data?.task?.error &&
                        data.task.error !== data.task.message && (
                          <div className="mono text-[10.5px] mt-0.5 opacity-90 break-all">
                            {data.task.error}
                          </div>
                        )}
                    </div>
                  )}

                  {/* 原生 systemd 一键更新及二次确认 */}
                  {kernel.can_update ? (
                    <>
                      {kernel.has_update && !isRunning && kernel.latest_tag && (
                        kernel.asset_ready ? (
                          confirmKernelUpgrade ? (
                            <div
                              className="rounded-lg p-3 space-y-2 text-[11.5px] leading-relaxed"
                              style={{
                                background: "var(--surface-1)",
                                border: "1px solid var(--border)",
                                color: "var(--text-secondary)",
                              }}
                            >
                              <div className="font-semibold" style={{ color: "var(--text-primary)" }}>
                                确认更新 sing-box 内核至 {kernel.latest_tag}
                              </div>
                              <div>{kernelConfirmInfo.summary}</div>
                              {kernelConfirmInfo.caution && (
                                <div style={{ color: "var(--warning-ink)" }}>
                                  {kernelConfirmInfo.caution}
                                </div>
                              )}
                              <div className="flex items-center justify-end gap-2 pt-1">
                                <button
                                  type="button"
                                  className="pp-btn text-[11.5px] !py-1 !px-2.5"
                                  disabled={submittingKernel}
                                  onClick={() => setConfirmKernelUpgrade(false)}
                                >
                                  取消
                                </button>
                                <button
                                  type="button"
                                  className="pp-btn pp-btn-primary text-[11.5px] !py-1 !px-3"
                                  disabled={submittingKernel || isRunning}
                                  onClick={() => void handleConfirmKernelUpgrade()}
                                >
                                  {submittingKernel ? <Loader2 size={12} className="animate-spin" /> : null}
                                  确认更新
                                </button>
                              </div>
                            </div>
                          ) : (
                            <div className="space-y-1.5">
                              <button
                                type="button"
                                className="pp-btn pp-btn-primary w-full !py-2 text-xs"
                                disabled={submittingKernel || isRunning}
                                onClick={() => {
                                  setKernelActionError("");
                                  setConfirmKernelUpgrade(true);
                                }}
                              >
                                更新 sing-box 至 {kernel.latest_tag}
                              </button>
                              <div className="text-[11px] text-center" style={{ color: "var(--text-muted)" }}>
                                {formatKernelRestartHint(kernelRestartsPanel)}
                              </div>
                            </div>
                          )
                        ) : (
                          <div className="text-[11.5px]" style={{ color: "var(--text-muted)" }}>
                            上游 {kernel.latest_tag} 尚未提供完整静态 musl 资产或官方 SHA256 摘要，暂不允许一键安装。
                          </div>
                        )
                      )}

                      {/* 最近 5 个去重历史版本槽位与任选回滚 */}
                      {kernel.slots && kernel.slots.length > 0 && (
                        <div className="pt-2 space-y-1.5" style={{ borderTop: "1px solid var(--border)" }}>
                          <div className="text-[11.5px] font-medium" style={{ color: "var(--text-secondary)" }}>
                            已保留历史版本（最多 {kernel.max_slots || 5} 个）
                          </div>
                          <div>
                            {kernel.slots.map((slot, idx) => {
                              const confirmingThis = confirmKernelRollbackVer === slot.version;
                              return (
                                <div
                                  key={slot.version}
                                  className="py-2 space-y-1.5"
                                  style={idx > 0 ? { borderTop: "1px solid var(--border)" } : undefined}
                                >
                                  <div className="flex items-center justify-between gap-2">
                                    <div className="min-w-0">
                                      <div className="flex items-center gap-1.5 flex-wrap">
                                        <span className="mono text-xs font-semibold">
                                          {displayVer(slot.version)}
                                        </span>
                                        {slot.active && (
                                          <span
                                            className="text-[10px] px-1.5 py-px rounded-full font-medium"
                                            style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                                          >
                                            当前运行
                                          </span>
                                        )}
                                      </div>
                                      <div className="text-[10.5px] mt-0.5 flex items-center gap-2 flex-wrap" style={{ color: "var(--text-muted)" }}>
                                        {slot.last_used_at && <span>使用于 {formatBackupTime(slot.last_used_at)}</span>}
                                        {slot.sha256_prefix && <span className="mono">#{slot.sha256_prefix}</span>}
                                      </div>
                                    </div>

                                    {!slot.active && (
                                      confirmingThis ? (
                                        <div className="flex items-center gap-1.5 shrink-0">
                                          <button
                                            type="button"
                                            className="pp-btn !px-2.5 !py-1 text-[11px] font-semibold"
                                            style={{
                                              background: "var(--warning)",
                                              borderColor: "var(--warning)",
                                              color: "#1c1400",
                                            }}
                                            disabled={submittingKernel || isRunning}
                                            onClick={() => void handleConfirmKernelRollback(slot.version)}
                                          >
                                            确认回滚
                                          </button>
                                          <button
                                            type="button"
                                            className="pp-btn !px-2 !py-1 text-[11px]"
                                            disabled={submittingKernel}
                                            onClick={() => setConfirmKernelRollbackVer("")}
                                          >
                                            取消
                                          </button>
                                        </div>
                                      ) : (
                                        <button
                                          type="button"
                                          className="pp-btn text-[11.5px] !px-2.5 !py-1 shrink-0"
                                          disabled={submittingKernel || isRunning}
                                          onClick={() => {
                                            setKernelActionError("");
                                            setConfirmKernelRollbackVer(slot.version);
                                          }}
                                        >
                                          回滚
                                        </button>
                                      )
                                    )}
                                  </div>
                                  {!slot.active && confirmingThis && (
                                    <div
                                      className="rounded-lg px-2.5 py-1.5 text-[11px] leading-relaxed"
                                      style={{
                                        background: kernelRestartsPanel ? "var(--warning-soft)" : "var(--surface-1)",
                                        border: kernelRestartsPanel
                                          ? "1px solid color-mix(in srgb, var(--warning) 42%, transparent)"
                                          : "1px solid var(--border)",
                                        color: kernelRestartsPanel ? "var(--warning-ink)" : "var(--text-secondary)",
                                      }}
                                    >
                                      {formatKernelRestartHint(kernelRestartsPanel)}
                                    </div>
                                  )}
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      )}
                    </>
                  ) : (
                    /* Docker / 远端分离网关 / 禁用模式只读边界提示与可复制宿主机命令 */
                    <div className="pt-2 space-y-2" style={{ borderTop: "1px solid var(--border)" }}>
                      <div className="text-[11.5px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                        {kernel.readonly_reason || "当前部署环境对 sing-box 内核保持只读边界。"}
                      </div>
                      {kernel.upgrade_cmd && (
                        <div
                          className="rounded-lg px-2.5 py-2 flex items-start justify-between gap-2"
                          style={{
                            background: "var(--surface-1)",
                            border: "1px solid var(--border)",
                          }}
                        >
                          <pre
                            className="mono text-[11px] leading-relaxed whitespace-pre-wrap break-all m-0 flex-1 min-w-0"
                            style={{ color: "var(--text-primary)" }}
                          >
                            {kernel.upgrade_cmd}
                          </pre>
                          <button
                            type="button"
                            className="pp-btn pp-btn-primary !px-2.5 !py-1 text-[11px] shrink-0"
                            onClick={() => void handleCopyKernelReadonlyCmd()}
                          >
                            复制
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </section>
              )}

              {/* 第三块：自动更新（仅二进制版显示，明确写清每天凌晨 04:00 且不含 sing-box 内核） */}
              {!isDocker && (
                <section
                  className="rounded-xl p-4"
                  style={{
                    background: "var(--surface-2)",
                    border: "1px solid var(--border)",
                  }}
                >
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-[13px] font-semibold">自动更新</div>
                      <div
                        className="text-[11.5px] mt-1 leading-relaxed"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        开启后每天凌晨{" "}
                        <span className="mono font-semibold" style={{ color: "var(--text-primary)" }}>
                          {autoHourStr}
                        </span>{" "}
                        自动检查并备份更新同主版本稳定版，异常自动回退。sing-box 内核始终仅支持手动更新。
                      </div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={data.auto_update}
                      aria-label="自动更新开关"
                      disabled={savingAuto || !data.can_self_update}
                      onClick={() => void handleToggleAutoUpdate()}
                      className="relative w-9 h-5 rounded-full shrink-0 cursor-pointer transition-colors border p-0 disabled:opacity-45 disabled:cursor-not-allowed"
                      style={{
                        background: data.auto_update ? "var(--accent)" : "var(--chip)",
                        borderColor: data.auto_update ? "var(--accent)" : "var(--border)",
                      }}
                    >
                      <span
                        className="block w-3.5 h-3.5 rounded-full bg-white shadow transition-transform duration-150"
                        style={{
                          transform: data.auto_update ? "translateX(17px)" : "translateX(2px)",
                        }}
                      />
                    </button>
                  </div>
                </section>
              )}

              {/* 第三块：版本回退（仅二进制版显示） */}
              {!isDocker && (
                <section
                  className="rounded-xl p-4"
                  style={{
                    background: "var(--surface-2)",
                    border: "1px solid var(--border)",
                  }}
                >
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-[13px] font-semibold">版本回退</div>
                      <div
                        className="text-[11.5px] mt-0.5"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        {data.previous_backup ? (
                          <>
                            上一备份版本：
                            <span
                              className="mono font-semibold"
                              style={{ color: "var(--text-primary)" }}
                            >
                              {displayVer(data.previous_backup.version)}
                            </span>
                            {data.previous_backup.created_at
                              ? `（${formatBackupTime(data.previous_backup.created_at)}）`
                              : ""}
                          </>
                        ) : (
                          "首次通过系统更新升级后，将自动保留上一版本供随时回退。"
                        )}
                      </div>
                    </div>

                    {data.previous_backup && data.can_self_update && (
                      confirmRollback ? (
                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            className="pp-btn !px-2.5 !py-1 text-[11.5px] font-semibold"
                            style={{
                              background: "var(--warning)",
                              borderColor: "var(--warning)",
                              color: "#1c1400",
                            }}
                            disabled={submitting || isRunning}
                            onClick={() => void handleConfirmRollback()}
                          >
                            确认
                          </button>
                          <button
                            type="button"
                            className="pp-btn !px-2 !py-1 text-[11.5px]"
                            disabled={submitting}
                            onClick={() => setConfirmRollback(false)}
                          >
                            取消
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className="pp-btn text-xs shrink-0"
                          disabled={isRunning || submitting}
                          onClick={() => setConfirmRollback(true)}
                        >
                          回退
                        </button>
                      )
                    )}
                  </div>
                </section>
              )}
            </>
          ) : null}
    </Drawer>
  );
}
