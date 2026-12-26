import { Fragment, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Loader2, X } from "lucide-react";
import { api } from "../api/client";
import { useToast } from "./ToastProvider";
import type { SystemUpdateStatusResponse } from "../types";
import { copyToClipboard } from "../utils/settingsMeta";

interface SystemUpdateDrawerProps {
  open: boolean;
  data: SystemUpdateStatusResponse | null;
  loading?: boolean;
  error?: string;
  onRetry?: () => void;
  onClose: () => void;
  onUpdated: (next: SystemUpdateStatusResponse) => void;
}

/** 将 RFC3339 时间戳格式化为简短易读的检查时间（如 15:37 或 12-25 14:31）。 */
function formatShortTime(iso?: string): string {
  if (!iso) return "未检查";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "未检查";
  const now = new Date();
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
function formatBackupTime(iso?: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const now = new Date();
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const sameDay =
    d.getFullYear() === now.getFullYear() &&
    d.getMonth() === now.getMonth() &&
    d.getDate() === now.getDate();
  if (sameDay) return `今天 ${hh}:${mm}`;
  return formatShortTime(iso);
}

/** 格式化展示版本号（确保带 v 前缀，dev 原样展示）。 */
function displayVer(ver?: string): string {
  if (!ver) return "";
  const v = ver.trim();
  if (!v || v === "dev" || v.startsWith("v")) return v;
  return `v${v}`;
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

type MarkdownBlock =
  | { kind: "heading"; text: string }
  | { kind: "list"; items: string[] }
  | { kind: "paragraph"; text: string };

/** 将清洗后的 Release Markdown 原文拆分为标题、列表与段落块，原样展示不裁剪作者与文字。 */
function parseMarkdownBlocks(body: string): MarkdownBlock[] {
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

export function SystemUpdateDrawer({
  open,
  data,
  loading,
  error,
  onRetry,
  onClose,
  onUpdated,
}: SystemUpdateDrawerProps) {
  const { flash } = useToast();
  const [checking, setChecking] = useState(false);
  const [savingAuto, setSavingAuto] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [confirmRollback, setConfirmRollback] = useState(false);
  const [notesExpanded, setNotesExpanded] = useState(false);
  const [notesOverflow, setNotesOverflow] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  const notesBodyRef = useRef<HTMLDivElement | null>(null);
  const lastTerminalKeyRef = useRef<string>("");

  const isRunning = data?.task?.state === "running";
  const hasUpdate = Boolean(data?.has_update);
  const isDocker = data?.deployment_kind === "docker";
  const releaseNotes = data?.release_notes || null;
  const effectiveNotesBody = (releaseNotes?.body || "").trim();
  const markdownBlocks = effectiveNotesBody ? parseMarkdownBlocks(effectiveNotesBody) : [];
  const releaseDate = releaseNotes?.published_at ? releaseNotes.published_at.slice(0, 10) : "";

  // 切换目标版本或打开抽屉时重置折叠与确认状态，并主动刷新一次最新状态（捕获后台凌晨自动更新进度）
  useEffect(() => {
    if (!open) {
      setConfirmRollback(false);
      return;
    }
    setNotesExpanded(false);
    let alive = true;
    void api
      .getSystemUpdate()
      .then((fresh) => {
        if (alive) onUpdated(fresh);
      })
      .catch(() => {
        // 打开时的静默刷新失败不覆盖已有内容
      });
    return () => {
      alive = false;
    };
  }, [open, onUpdated]);

  useEffect(() => {
    setNotesExpanded(false);
  }, [releaseNotes?.tag]);

  // ESC 关闭抽屉
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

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

  // 后台升级或回退进行中时持续静默轮询，兼容 panel 重启期间短暂断连并自动恢复
  useEffect(() => {
    if (!isRunning && !reconnecting) return;
    let alive = true;
    const timer = window.setInterval(async () => {
      try {
        const latest = await api.getSystemUpdate();
        if (!alive) return;
        setReconnecting(false);
        onUpdated(latest);
        const st = latest.task;
        if (st && st.state !== "running") {
          const terminalKey = `${st.id}:${st.state}:${st.updated_at || ""}`;
          if (lastTerminalKeyRef.current !== terminalKey) {
            lastTerminalKeyRef.current = terminalKey;
            if (st.state === "succeeded") {
              flash(
                "ok",
                st.action === "rollback"
                  ? `已无损回退至 ${displayVer(latest.current_version)}`
                  : `已成功更新至 ${displayVer(latest.current_version)}`
              );
            } else if (st.state === "failed") {
              flash("error", st.message || st.error || "更新执行失败");
            }
          }
        }
      } catch {
        // systemd 重启 policygate-panel 的 1~3 秒内会短暂网络中断，静默等待恢复
        if (alive) setReconnecting(true);
      }
    }, 2000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [isRunning, reconnecting, onUpdated, flash]);

  const handleCheck = useCallback(async () => {
    setChecking(true);
    try {
      const res = await api.checkSystemUpdate();
      onUpdated(res);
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
  }, [flash, onUpdated]);

  const handleToggleAutoUpdate = async () => {
    if (!data || isDocker || savingAuto) return;
    const next = !data.auto_update;
    setSavingAuto(true);
    try {
      const res = await api.updateSystemUpdateSettings(next);
      onUpdated(res);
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
    setSubmitting(true);
    try {
      const res = await api.applySystemUpdate(data.latest_tag);
      onUpdated(res);
      flash("ok", `已启动原子更新至 ${data.latest_tag}，期间面板将短暂重连`);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSubmitting(false);
    }
  };

  const handleConfirmRollback = async () => {
    if (!data?.previous_backup || submitting || isRunning) return;
    setSubmitting(true);
    try {
      const res = await api.rollbackSystemUpdate(data.previous_backup.id);
      setConfirmRollback(false);
      onUpdated(res);
      flash("ok", `已启动版本回退至 ${displayVer(data.previous_backup.version)}`);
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

  if (!open) return null;

  const autoHourStr = `${String(data?.auto_update_hour ?? 4).padStart(2, "0")}:00`;
  const progress = Math.max(0, Math.min(100, data?.task?.progress ?? 0));
  const progressText = reconnecting
    ? "服务正在平滑重启，等待面板自动重连..."
    : data?.task?.message || "正在执行更新...";

  const showTaskError =
    data?.task?.state === "failed" && (data.task.message || data.task.error);

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex justify-end"
      style={{
        background: "var(--glass-backdrop)",
        backdropFilter: "blur(3px)",
        WebkitBackdropFilter: "blur(3px)",
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside
        role="dialog"
        aria-modal="true"
        aria-label="系统更新"
        className="w-full max-w-[448px] h-full flex flex-col"
        style={{
          background: "var(--drawer-surface)",
          borderLeft: "1px solid var(--border)",
          boxShadow: "var(--drawer-shadow)",
        }}
      >
        {/* 顶栏 Header（含环境与最后检查副标题） */}
        <div
          className="px-5 py-4 flex items-center justify-between gap-3 shrink-0"
          style={{ borderBottom: "1px solid var(--border)" }}
        >
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-[15px] font-semibold">系统更新</span>
              {data ? (
                hasUpdate && data.latest_tag ? (
                  <span
                    className="text-[11px] font-semibold px-2 py-0.5 rounded-full"
                    style={{
                      background: "var(--good-soft)",
                      color: "var(--good-ink)",
                      border: "1px solid color-mix(in srgb, var(--good) 35%, transparent)",
                    }}
                  >
                    新版本 {data.latest_tag}
                  </span>
                ) : data.latest_tag ? (
                  <span
                    className="text-[11px] font-medium px-2 py-0.5 rounded-full"
                    style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                  >
                    已是最新
                  </span>
                ) : data.check_error ? (
                  <span
                    className="text-[11px] font-semibold px-2 py-0.5 rounded-full"
                    style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                  >
                    检查失败
                  </span>
                ) : (
                  <span
                    className="text-[11px] font-medium px-2 py-0.5 rounded-full"
                    style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                  >
                    未检查
                  </span>
                )
              ) : null}
            </div>
            <div className="text-[11px] mt-0.5 truncate" style={{ color: "var(--text-muted)" }}>
              {data
                ? `本机 ${displayVer(data.current_version)} · ${data.arch} · ${
                    isDocker ? "Docker 容器" : "systemd 托管"
                  } · 最后检查 ${formatShortTime(data.checked_at)}`
                : "正在获取本机版本信息..."}
            </div>
          </div>
          <button
            type="button"
            className="pp-btn !px-2 !py-1.5 shrink-0"
            onClick={onClose}
            aria-label="关闭"
          >
            <X size={14} />
          </button>
        </div>

        {/* 抽屉主体（严格极简三块：版本与卡片内裸排日志 / 自动更新 / 版本回退） */}
        <div className="flex-1 min-h-0 overflow-y-auto px-5 py-4 space-y-3.5">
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
                          className="bg-transparent border-0 p-0 text-[11.5px] font-medium cursor-pointer hover:underline"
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
                {(isRunning || reconnecting) && (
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
                      <button
                        type="button"
                        className="pp-btn pp-btn-primary w-full !py-2 text-xs"
                        disabled={submitting}
                        onClick={() => void handleApplyUpgrade()}
                      >
                        {submitting ? <Loader2 size={13} className="animate-spin" /> : null}
                        立即更新至 {data.latest_tag}
                      </button>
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

              {/* 第二块：自动更新（仅二进制版显示，明确写清每天凌晨 04:00） */}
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
                        自动检查并备份更新同主版本稳定版，异常自动回退。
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
                              color: "#ffffff",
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
        </div>
      </aside>
    </div>,
    document.body
  );
}
