import { useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, ChevronDown, ChevronRight, Cpu, FileCode2, History, Play, RotateCcw, Rocket, Undo2 } from "lucide-react";
import { previewKey } from "../utils/requestState";
import { useCopyFeedback } from "../components/useView";
import { useRequestGate, useUnsaved } from "../components/Guards";
import { api, HttpError, streamPublishSSE } from "../api/client";
import { formatKernelSourceBadge } from "../components/GatewayKernelCapabilitiesCard";
import { Modal } from "../components/Modal";
import { StatusBadge } from "../components/StatusBadge";
import { useToast } from "../components/ToastProvider";
import type {
  HistoryCommit,
  PipelineDegradation,
  PipelineLog,
  PipelineResult,
  PipelineStep,
  PipelineTargetKernel,
  StructuredDiff,
  SystemStatus,
} from "../types";

interface PublishHistoryProps {
  draftYaml: string;
  revision: number;
  status: SystemStatus;
  onRefreshAll: () => Promise<void>;
}

const LOG_LIMIT = 1000;
const logLine = (log: PipelineLog) => "[" + log.level.toUpperCase() + " · 步骤 " + log.step + "] " + log.message;

const INITIAL_STEPS: PipelineStep[] = [
  { step: 1, title: "编译策略", status: "pending", detail: "等待预演" },
  { step: 2, title: "生成三端与设备配置", status: "pending", detail: "等待预演" },
  { step: 3, title: "三端与设备校验", status: "pending", detail: "sing-box / mihomo / Surge" },
  { step: 4, title: "计算策略差异", status: "pending", detail: "草稿 vs 线上" },
  { step: 5, title: "发布与生效", status: "pending", detail: "备份 → Git → 原子切换线上版本" },
];

function summarizeDiffMessage(diff: StructuredDiff | null): string {
  if (!diff || !diff.has_changes) return "";
  if (!diff.has_live) return "初始化发布路由策略";
  const parts: string[] = [];
  const rAdd = diff.rules.added || [];
  const rRem = diff.rules.removed || [];
  if (rAdd.length === 1 && rRem.length === 0) {
    parts.push(`新增 1 条规则 (${rAdd[0]})`);
  } else if (rRem.length === 1 && rAdd.length === 0) {
    parts.push(`移除 1 条规则 (${rRem[0]})`);
  } else if (rAdd.length > 0 || rRem.length > 0) {
    const seg: string[] = [];
    if (rAdd.length > 0) seg.push(`+${rAdd.length}`);
    if (rRem.length > 0) seg.push(`-${rRem.length}`);
    parts.push(`${seg.join(" / ")} 规则`);
  }
  if (diff.rules.order_changed && rAdd.length === 0 && rRem.length === 0) {
    parts.push("调整规则顺序");
  }
  const gChg = diff.groups.changed || [];
  const gAdd = diff.groups.added || [];
  const gRem = diff.groups.removed || [];
  if (gAdd.length > 0 || gRem.length > 0 || gChg.length > 0) {
    if (gChg.length === 1 && gAdd.length === 0 && gRem.length === 0) {
      parts.push(`调整场景 ${gChg[0].id}`);
    } else {
      parts.push("调整场景分组");
    }
  }
  if (diff.final_changed) {
    parts.push(`修改兜底出口为 ${diff.final_changed.after}`);
  }
  if (diff.nodes_changed || ((diff.rendered_changed_targets?.length ?? 0) > 0 && !(diff.yaml_diff || "").trim())) {
    if (parts.length === 0) return "更新代理节点配置";
    parts.push("更新代理节点");
  }
  return parts.length > 0 ? parts.join("；") : "更新路由策略";
}

export function PublishHistory({ draftYaml, revision, status, onRefreshAll }: PublishHistoryProps) {
  const [steps, setSteps] = useState<PipelineStep[]>(INITIAL_STEPS);
  const [logs, setLogs] = useState<(PipelineLog & { id: number })[]>([]);
  const [paused, setPaused] = useState(false);
  const logArea = useRef<HTMLDivElement>(null);
  const logId = useRef(0);
  const { copy, copied } = useCopyFeedback();
  const errors = logs.filter(log => log.level === "error");
  function appendLog(log: PipelineLog) {
    const item = { ...log, id: ++logId.current };
    setLogs(prev => [...prev.slice(1 - LOG_LIMIT), item]);
  }
  useEffect(() => {
    const area = logArea.current;
    if (!paused && area) area.scrollTop = area.scrollHeight;
  }, [logs, paused]);
  const [running, setRunning] = useState(false);
  const [validated, setValidated] = useState("");
  const [notice, setNotice] = useState("");
  const [diffError, setDiffError] = useState("");
  const [historyError, setHistoryError] = useState("");
  const [diff, setDiff] = useState<StructuredDiff | null>(null);
  const [commits, setCommits] = useState<HistoryCommit[]>([]);
  const [lastTargetKernel, setLastTargetKernel] = useState<PipelineTargetKernel | null>(null);
  const [degradations, setDegradations] = useState<PipelineDegradation[]>([]);
  const [showDegradations, setShowDegradations] = useState(false);

  // Validation & publish defaults: full checks ON, gateway reload ON, advanced collapsed
  const [checkRemote, setCheckRemote] = useState(true);
  const [checkRouter, setCheckRouter] = useState(true);
  const [reloadMomo, setReloadMomo] = useState(true);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [commitMessage, setCommitMessage] = useState("");
  const { flash } = useToast();

  // Inspect commit modal
  const [inspectCommit, setInspectCommit] = useState<Awaited<ReturnType<typeof api.getHistoryDetail>> | null>(null);
  const detailGate = useRequestGate();
  const [loadingDetail, setLoadingDetail] = useState("");
  const [loadingDiff, setLoadingDiff] = useState(true);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const requestGeneration = useRef(0);
  const historyGeneration = useRef(0);

  function invalidatePreview() {
    setValidated("");
    setLastTargetKernel(null);
    setDegradations([]);
    setShowDegradations(false);
  }

  async function loadDiff() {
    const generation = ++requestGeneration.current;
    setLoadingDiff(true);
    setDiffError("");
    try {
      const d = await api.getPublishDiff();
      if (generation !== requestGeneration.current) return;
      setDiff(d.diff);
      if (d.compile_ok === false) setDiffError(d.compile_errors.join("，") || "草稿编译失败");
    } catch {
      if (generation === requestGeneration.current) setDiffError("差异读取失败");
    } finally {
      if (generation === requestGeneration.current) setLoadingDiff(false);
    }
  }

  async function loadHistory() {
    const generation = ++historyGeneration.current;
    setLoadingHistory(true);
    setHistoryError("");
    try {
      const h = await api.listHistory();
      if (generation === historyGeneration.current) setCommits(h.commits);
    } catch {
      if (generation === historyGeneration.current) setHistoryError("历史读取失败");
    } finally {
      if (generation === historyGeneration.current) setLoadingHistory(false);
    }
  }

  // A successful refresh supplies one new status snapshot even for an unchanged commit.
  useEffect(() => {
    invalidatePreview();
    setDiff(null);
    setInspectCommit(null);
    setLoadingDetail("");
    void loadDiff();
    void loadHistory();
    return () => { ++requestGeneration.current; ++historyGeneration.current; detailGate.cancel(); };
  }, [revision, status, detailGate]);

  useUnsaved(Boolean(commitMessage.trim()), running);
  const refresh = async () => {
    try { await onRefreshAll(); }
    catch {
      setNotice("状态刷新失败，请重新核对线上版本与草稿");
      await Promise.all([loadDiff(), loadHistory()]);
    }
  };
  const uncertain = async () => {
    invalidatePreview();
    await refresh();
    setNotice("结果待核对 · 未收到最终结果，请核对线上版本和草稿后再操作");
  };

  const autoSummary = useMemo(() => summarizeDiffMessage(diff), [diff]);
  const gatewayControlAvailable =
    status.capabilities.gateway_control_available ?? status.capabilities.router_ssh_configured;
  const isNativeAgent =
    (status.gateway?.driver_name ?? status.features?.gateway_driver) === "native_agent";
  const effectiveCheckRouter = gatewayControlAvailable ? checkRouter : false;
  const displayKernel = status.gateway_kernel ?? status.features?.gateway_kernel ?? null;
  const displayKernelSource = displayKernel
    ? formatKernelSourceBadge(displayKernel.source, displayKernel.stale)
    : null;
  const hasChanges = diff ? diff.has_changes : status.dirty || !status.live;
  const key = previewKey(revision, status.live?.commit_sha, status.settings_generation, checkRemote, effectiveCheckRouter);
  const previewPassed = validated === key;
  const canPublish = previewPassed && hasChanges && !running;

  const needsSync = diff?.gateway_out_of_sync || status.gateway_out_of_sync;
  const reapplyLive = async () => {
    if (!status.live) return;
    ++requestGeneration.current;
    setLoadingDiff(false);
    invalidatePreview();
    setNotice("");
    setRunning(true);
    try {
      const sync = await api.reapplyLive(status.live.commit_sha);
      flash(sync.ok ? "ok" : "error", sync.ok ? "网关已同步线上版本" : sync.error || "同步失败");
      await refresh();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setRunning(false);
    }
  };

  const runPreview = async () => {
    ++requestGeneration.current;
    setLoadingDiff(false);
    invalidatePreview();
    setNotice("");
    setRunning(true);
    setLogs([]);
    setPaused(false);
    setSteps(INITIAL_STEPS);
    try {
      const res: PipelineResult | null = await streamPublishSSE(
        "/api/publish/preview",
        { check_remote: checkRemote, check_router: effectiveCheckRouter },
        {
          onStep: (st) =>
            setSteps((prev) => prev.map((p) => (p.step === st.step ? st : p))),
          onLog: appendLog,
          onResult: (r) => {
            ++requestGeneration.current;
            if (r.diff) setDiff(r.diff);
            if (r.target_kernel) setLastTargetKernel(r.target_kernel);
            setDegradations(Array.isArray(r.degradations) ? r.degradations : []);
            setDiffError("");
          },
        }
      );
      if (!res) { await uncertain(); return; }
      setValidated(res.passed && res.diff ? key : "");
      if (res.passed && (res.diff?.gateway_out_of_sync || status.gateway_out_of_sync) && !res.diff?.has_changes) {
        flash("warn", "网关尚未同步，可重新下发线上版本。");
      } else if (res?.passed && res?.diff && !res.diff.has_changes) {
        flash("ok", "预演校验全部通过，策略与全部产物均与当前线上版本一致，无需发布。");
      } else if (res?.passed) {
        flash("ok", "预演校验通过，可以发布");
      } else {
        flash("error", `预演未通过：${res?.errors?.[0] || "请查看下方日志"}`);
      }
    } catch (ex) {
      await uncertain();
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setRunning(false);
    }
  };

  const runPublish = async () => {
    if (!canPublish) return;
    ++requestGeneration.current;
    setLoadingDiff(false);
    invalidatePreview();
    setNotice("");
    setRunning(true);
    setLogs([]);
    setPaused(false);
    setSteps(INITIAL_STEPS);
    try {
      // Detect changes from another tab even when the local draft was already dirty.
      const [draft, remote] = await Promise.all([api.getPolicy(), api.getStatus()]);
      const remoteChecks = remote.capabilities.gateway_control_available ?? remote.capabilities.router_ssh_configured;
      if (draft.raw_yaml !== draftYaml || key !== previewKey(revision, remote.live?.commit_sha,
        remote.settings_generation, checkRemote, remoteChecks && checkRouter)) {
        await refresh();
        setNotice("草稿、线上版本或运行设置已变化，请重新预演");
        return;
      }
      const res = await streamPublishSSE(
        "/api/publish/apply",
        {
          message: commitMessage.trim(),
          check_remote: checkRemote,
          check_router: effectiveCheckRouter,
          reload_momo: gatewayControlAvailable && reloadMomo,
        },
        {
          onStep: (st) =>
            setSteps((prev) => prev.map((p) => (p.step === st.step ? st : p))),
          onLog: appendLog,
          onResult: (r) => {
            ++requestGeneration.current;
            if (r.diff) setDiff(r.diff);
          },
        }
      );
      if (!res) { await uncertain(); return; }
      if (res.applied) {
        invalidatePreview();
        setCommitMessage("");
        const pending = res.diff?.gateway_out_of_sync || (reloadMomo && gatewayControlAvailable && !res.gateway_reloaded && !res.momo_reloaded);
        const warning = res.warnings?.join("，");
        const msg = `已发布 ${res.short_sha}${pending ? "，网关未同步" : res.gateway_reloaded || res.momo_reloaded ? "，网关已同步" : ""}`;
        if (pending || warning) setNotice([msg, warning].filter(Boolean).join(" · "));
        flash(pending || warning ? "warn" : "ok", msg);
        await refresh();
      } else if (res?.no_changes) {
        invalidatePreview();
        if (res.diff?.gateway_out_of_sync || needsSync) flash("warn", "草稿无变化，网关尚未同步");
        else flash("ok", "草稿无变化，已跳过发布");
      } else {
        flash("error", `发布中止：${res?.errors?.[0] || "校验未通过"}`);
      }
    } catch (ex) {
      await uncertain();
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setRunning(false);
    }
  };

  const handleResetDraft = async () => {
    if (!window.confirm("放弃当前所有未发布草稿改动，恢复为当前线上版本？")) return;
    setRunning(true);
    invalidatePreview();
    setNotice("");
    try {
      await api.resetDraft();
      await refresh();
      flash("ok", "草稿已重置为当前线上版本");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setRunning(false);
    }
  };

  const handleInspect = async (sha: string) => {
    const request = detailGate.begin(sha);
    setLoadingDetail(sha);
    try {
      const detail = await api.getHistoryDetail(sha);
      if (request.current()) setInspectCommit(detail);
    } catch (ex) {
      if (request.current()) flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (request.current()) setLoadingDetail("");
    }
  };

  const handleRollback = async (sha: string, autoPublish: boolean) => {
    const promptText = autoPublish
      ? `确定将版本 ${sha.slice(0, 7)} 立即校验并回滚发布到线上吗？`
      : `将版本 ${sha.slice(0, 7)} 恢复到草稿区（不会立即改动线上）？`;
    if (!window.confirm("此操作将覆盖当前草稿。" + promptText)) return;
    setInspectCommit(null);
    invalidatePreview();
    setNotice("");
    setRunning(true);
    try {
      const res = await api.rollbackHistory(sha, autoPublish, reloadMomo);
      await refresh();
      flash(
        "ok",
        res.published
          ? `已回滚并发布新提交 ${res.short_sha}`
          : res.message || `已将 ${sha.slice(0, 7)} 恢复到草稿区`
      );
    } catch (ex) {
      if (ex instanceof HttpError && ex.status === 422) {
        await refresh();
        setNotice("已恢复草稿，校验未通过，线上版本未变");
        flash("warn", "已恢复草稿，校验未通过，线上版本未变");
      } else flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setRunning(false);
    }
  };

  const stepBadgeState = (st: PipelineStep["status"]): "ok" | "warn" | "error" | null => {
    if (st === "ok") return "ok";
    if (st === "warn" || st === "skipped") return "warn";
    if (st === "error") return "error";
    return null;
  };

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold m-0">预演与发布</h2>
      </div>

      <div className="flex flex-wrap gap-2 text-xs">
        <span className="pp-chip">{loadingDiff ? "正在读取差异…" : diffError ? "差异待确认" : hasChanges ? "草稿有变更" : "无变更"}</span>
        {needsSync && <span className="pp-notice">网关未同步 · {status.gateway_sync?.error || (gatewayControlAvailable ? "可重新下发线上版本" : "请检查网关控制口配置")}</span>}
      </div>
      {notice && <p className="pp-notice" role="status">{notice}</p>}
      {diffError && <div className="pp-error" role="alert">{diffError}
        <button className="pp-btn ml-2" disabled={running || loadingDiff} onClick={loadDiff}>重试差异</button></div>}

      {/* 5-step Visual Pipeline */}
      <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
        {steps.map((st) => {
          const b = stepBadgeState(st.status);
          return (
            <div
              key={st.step}
              className="pp-card p-3 space-y-1"
              style={{
                borderColor:
                  st.status === "running"
                    ? "var(--accent)"
                    : st.status === "error"
                    ? "var(--critical)"
                    : st.status === "ok"
                    ? "var(--good)"
                    : "var(--border)",
              }}
            >
              <div className="flex items-center justify-between gap-1">
                <span className="font-semibold text-xs">
                  {st.step}. {st.title}
                </span>
                {b && <StatusBadge state={b} />}
                {st.status === "running" && (
                  <span className="text-[11px] font-medium" style={{ color: "var(--accent)" }}>
                    运行中...
                  </span>
                )}
              </div>
              <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                {st.detail}
              </div>
            </div>
          );
        })}
      </div>

      {/* Clean Action Controls Card */}
      <div className="pp-card p-4 space-y-3.5">
        <div className="pp-toolbar text-xs">
          <Cpu size={14} />
          <span className="pp-chip">当前目标 {displayKernel?.effective_version || "—"} {displayKernelSource?.label}</span>
          <span className="pp-chip">预演目标 {lastTargetKernel?.effective_version || "—"} {lastTargetKernel?.effective_profile}</span>
          <span className="pp-chip">线上提交 {status.live?.short_sha || "—"} {status.live?.target_kernel?.effective_version}</span>
        </div>

        <div className="space-y-1.5">
          <label htmlFor="publish-history-commitMessage" className="block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
            发布备注（可选，记入 Git 历史）
          </label>
          <input id="publish-history-commitMessage"
            className="pp-input w-full text-xs"
            placeholder={
              autoSummary
                ? `留空将自动记录：${autoSummary}`
                : "留空将自动按本次改动生成提交说明"
            }
            disabled={running} value={commitMessage}
            onChange={(e) => setCommitMessage(e.target.value)}
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex items-center gap-2 text-xs cursor-pointer select-none">
            <input
              type="checkbox"
              disabled={running || !gatewayControlAvailable}
              checked={gatewayControlAvailable && reloadMomo}
              onChange={(e) => setReloadMomo(e.target.checked)}
            />
            <span>发布后立即重载代理网关（断网约 1 秒）</span>
          </label>

          <div className="flex flex-wrap items-center gap-2">
            <span className="pp-subtle">{loadingDiff ? "正在读取差异…" : diffError || autoSummary || (hasChanges ? "草稿有变更" : "草稿无变更")}</span>
            {needsSync && gatewayControlAvailable && status.live && (
              <button className={hasChanges ? "pp-btn" : "pp-btn pp-btn-primary"} disabled={running} onClick={reapplyLive}
                title={status.gateway_sync?.error || "只校验并下发已发布制品，保留草稿"}>
                <RotateCcw size={14} /> 重新下发线上版本 {status.live.short_sha}（保留草稿）
              </button>
            )}
            {status.has_live && status.dirty && (
              <button className="pp-btn pp-btn-danger" onClick={handleResetDraft} disabled={running}>
                <Undo2 size={14} /> 放弃草稿
              </button>
            )}
            <button className="pp-btn" onClick={runPreview} disabled={running}>
              <Play size={14} /> {running ? "执行中..." : "1. 运行预演校验"}
            </button>
            <button
              className={needsSync && !hasChanges ? "pp-btn" : "pp-btn pp-btn-primary"}
              onClick={runPublish}
              disabled={!canPublish}
              title={
                !hasChanges
                  ? "草稿无变化，无需发布"
                  : !previewPassed
                  ? "需先通过预演校验"
                  : "原子发布到线上"
              }
            >
              <Rocket size={14} /> 2. 发布到线上
            </button>
            {!running && !loadingDiff && !diffError && !needsSync && !hasChanges && (
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                与线上一致，无需发布
              </span>
            )}
            {!running && hasChanges && !previewPassed && (
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                需先通过预演校验
              </span>
            )}
          </div>
        </div>

        {/* Subtle Collapsible Advanced Validation Footer */}
        <div className="pt-2.5 text-xs space-y-2" style={{ borderTop: "1px solid var(--grid)" }}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <button
              type="button"
              className="inline-flex items-center gap-1 text-xs font-medium cursor-pointer"
              style={{ color: "var(--text-secondary)" }}
              onClick={() => setShowAdvanced((v) => !v)}
            >
              {showAdvanced ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
              <span>高级校验选项</span>
            </button>
            {!showAdvanced && (
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                {checkRemote ? "联网校验" : "跳过联网校验"} · {effectiveCheckRouter ? "网关复验" : "跳过网关复验"}
              </span>
            )}
          </div>

          {showAdvanced && (
            <div
              className="rounded-lg px-3 py-2.5 flex flex-wrap items-center gap-5 text-xs"
              style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
            >
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  disabled={running}
                  checked={checkRemote}
                  onChange={(e) => { invalidatePreview(); setCheckRemote(e.target.checked); }}
                />
                <span>联网检查远端规则集 URL (HTTP 200)</span>
              </label>
              <label
                className="inline-flex items-center gap-1.5 cursor-pointer"
                style={{
                  color: gatewayControlAvailable
                    ? "var(--text-primary)"
                    : "var(--text-muted)",
                }}
              >
                <input
                  type="checkbox"
                  checked={effectiveCheckRouter}
                  disabled={running || !gatewayControlAvailable}
                  onChange={(e) => { invalidatePreview(); setCheckRouter(e.target.checked); }}
                />
                <span>
                  {isNativeAgent
                    ? "原生网关真机复验 sing-box（UDS/API /v1/validate）"
                    : "路由器真机 SSH 复验 sing-box（含真实证书路径）"}
                </span>
              </label>
            </div>
          )}
        </div>

        {degradations.length > 0 && (
          <div
            className="rounded-lg p-3 space-y-2 text-xs"
            style={{
              background: "var(--warning-soft)",
              color: "var(--warning-ink)",
              border: "1px solid var(--warning)",
            }}
          >
            <button
              type="button"
              className="w-full flex items-center justify-between gap-2 bg-transparent border-0 p-0 cursor-pointer text-left"
              style={{ color: "var(--warning-ink)" }}
              aria-expanded={showDegradations}
              onClick={() => setShowDegradations((v) => !v)}
            >
              <span className="inline-flex items-center gap-1.5 font-semibold">
                <AlertTriangle size={14} className="shrink-0" />
                版本能力降级提示（{degradations.length} 项 · 源配置完整保留）
              </span>
              <span className="inline-flex items-center gap-1 text-[11px]">
                {showDegradations ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                {showDegradations ? "收起详情" : "查看详情"}
              </span>
            </button>
            {showDegradations && (
              <div className="space-y-1.5 pt-1.5" style={{ borderTop: "1px solid var(--warning)" }}>
                {degradations.map((deg, idx) => (
                  <div
                    key={`${deg.capability_id}-${idx}`}
                    className="rounded px-2.5 py-1.5 space-y-0.5"
                    style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
                  >
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="mono font-semibold text-[11px]">{deg.capability_id}</span>
                      <span
                        className="px-1.5 py-0.5 rounded text-[10px] mono"
                        style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                      >
                        {deg.action}
                      </span>
                      {deg.target && (
                        <span className="mono text-[10px]" style={{ color: "var(--text-muted)" }}>
                          {deg.target}
                        </span>
                      )}
                    </div>
                    <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      {deg.message}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {logs.length > 0 && <>
          <div className="pp-toolbar pp-subtle">
            <span>执行日志 · 最近 {logs.length} / {LOG_LIMIT} 条</span>
            <button type="button" className="pp-btn pp-btn-sm" aria-pressed={paused} onClick={() => setPaused(p => !p)}>
              {paused ? "恢复跟随" : "暂停跟随"}
            </button>
            <button type="button" className="pp-btn pp-btn-sm" disabled={!errors.length}
              onClick={() => copy(errors.map(logLine).join("\n"))}>{copied ? "已复制" : "复制错误日志"}</button>
          </div>
          <div
            ref={logArea} className="rounded-lg p-3 mono text-xs max-h-60 overflow-y-auto break-all space-y-1"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
          >
            {logs.map(l => (
              <div
                key={l.id}
                style={{
                  color:
                    l.level === "error"
                      ? "var(--critical-ink)"
                      : l.level === "warn"
                      ? "var(--warning-ink)"
                      : l.level === "ok"
                      ? "var(--good-ink)"
                      : "var(--text-secondary)",
                }}
              >
                {logLine(l)}
              </div>
            ))}
          </div>
        </>}
      </div>

      {/* Structured Diff Viewer */}
      {diff && (
        <div className="pp-card p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold m-0">策略差异（草稿 vs 线上）</h3>
            {!diff.has_changes && (
              <span className="text-xs" style={{ color: "var(--text-muted)" }}>
                草稿与当前线上版本一致
              </span>
            )}
          </div>

          <div className="flex flex-wrap gap-2 text-xs">
            {diff.groups.added.map((g) => (
              <span key={`ga-${g.id}`} className="pp-chip" style={{ color: "var(--good-ink)", background: "var(--good-soft)" }}>
                + 分组 {g.id}
              </span>
            ))}
            {diff.groups.removed.map((g) => (
              <span key={`gr-${g.id}`} className="pp-chip" style={{ color: "var(--critical-ink)", background: "var(--critical-soft)" }}>
                - 分组 {g.id}
              </span>
            ))}
            {diff.groups.changed.map((g) => (
              <span key={`gc-${g.id}`} className="pp-chip" style={{ color: "var(--warning-ink)", background: "var(--warning-soft)" }}>
                ~ 分组 {g.id}: {g.before[0]} → {g.after[0]}
              </span>
            ))}
            {diff.rules.added.map((r, i) => (
              <span key={`ra-${i}`} className="pp-chip mono" style={{ color: "var(--good-ink)", background: "var(--good-soft)" }}>
                + {r}
              </span>
            ))}
            {diff.rules.removed.map((r, i) => (
              <span key={`rr-${i}`} className="pp-chip mono" style={{ color: "var(--critical-ink)", background: "var(--critical-soft)" }}>
                - {r}
              </span>
            ))}
            {diff.rules.order_changed && (
              <span className="pp-chip" style={{ color: "var(--warning-ink)", background: "var(--warning-soft)" }}>
                ~ 规则顺序有变化
              </span>
            )}
          </div>

          {diff.sizes && (diff.sizes.singbox || diff.sizes.clash || diff.sizes.surge) && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs">
              {(["singbox", "clash", "surge"] as const).map((tgt) => {
                const s = diff.sizes[tgt];
                if (!s) return null;
                return (
                  <div
                    key={tgt}
                    className="rounded-lg px-3 py-2 flex items-center justify-between"
                    style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                  >
                    <span className="uppercase font-semibold">{tgt}</span>
                    <span className="mono">
                      草稿 {s.draft.toLocaleString()} B
                      {s.live !== null ? ` / 线上 ${s.live.toLocaleString()} B` : " (首次)"}
                    </span>
                  </div>
                );
              })}
            </div>
          )}

          {!diff.yaml_diff && (diff.nodes_changed || (diff.rendered_changed_targets?.length ?? 0) > 0) && (
            <div
              className="rounded-lg px-3 py-2.5 text-xs space-y-1.5"
              style={{
                background: "var(--warning-soft)",
                color: "var(--warning-ink)",
                border: "1px solid var(--warning)",
              }}
            >
              <div className="font-medium">
                代理节点或下发配置有变更（policy.yaml 未变动，需预演发布以更新线上订阅）
              </div>
              {diff.rendered_changed_targets && diff.rendered_changed_targets.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {diff.rendered_changed_targets.map((t) => (
                    <span
                      key={t}
                      className="pp-chip mono text-[11px]"
                      style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
                    >
                      {t}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {diff.yaml_diff ? (
            <pre
              className="mono text-xs p-3 rounded-lg overflow-auto max-h-72 m-0 leading-relaxed"
              style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
            >
              {diff.yaml_diff.split("\n").map((line, i) => (
                <div
                  key={i}
                  style={{
                    color:
                      line.startsWith("+") && !line.startsWith("+++")
                        ? "var(--good-ink)"
                        : line.startsWith("-") && !line.startsWith("---")
                        ? "var(--critical-ink)"
                        : line.startsWith("@@")
                        ? "var(--accent)"
                        : "var(--text-secondary)",
                  }}
                >
                  {line || " "}
                </div>
              ))}
            </pre>
          ) : (
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>
              无 YAML 文本差异。
            </div>
          )}
        </div>
      )}

      {/* Git History & Rollback */}
      <div className="pp-card overflow-hidden">
        <div className="px-4 py-3 flex items-center gap-2" style={{ borderBottom: "1px solid var(--border)" }}>
          <History size={15} style={{ color: "var(--accent)" }} />
          <h3 className="text-sm font-semibold m-0">历史版本</h3>
          {loadingHistory && <span role="status" className="pp-subtle">正在读取历史…</span>}
        </div>
        {historyError && <div className="pp-error" role="alert">{historyError}
          <button className="pp-btn ml-2" disabled={running || loadingHistory} onClick={loadHistory}>重试历史</button></div>}
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--text-secondary)" }}>
                <th className="py-2.5 px-4 font-semibold w-28">版本</th>
                <th className="py-2.5 px-4 font-semibold w-44">时间</th>
                <th className="py-2.5 px-4 font-semibold">提交说明</th>
                <th className="py-2.5 px-4 font-semibold text-right w-56">操作</th>
              </tr>
            </thead>
            <tbody>
              {commits.map((c) => (
                <tr key={c.sha} style={{ borderBottom: "1px solid var(--grid)" }}>
                  <td className="py-2.5 px-4 mono">
                    <span className="font-semibold">{c.short_sha}</span>
                    {c.is_live && (
                      <span className="pp-chip pp-chip-scene ml-1.5 text-[10px]">当前线上</span>
                    )}
                  </td>
                  <td className="py-2.5 px-4 mono" style={{ color: "var(--text-secondary)" }}>
                    {c.timestamp.replace("T", " ").slice(0, 19)}
                  </td>
                  <td className="py-2.5 px-4">{c.message}</td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap">
                    <div className="inline-flex gap-1.5">
                      <button className="pp-btn pp-btn-sm" disabled={running || !!loadingDetail}
                        onClick={() => handleInspect(c.sha)}>
                        <FileCode2 size={12} /> {loadingDetail === c.sha ? "读取中…" : "与线上对比"}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {!historyError && !loadingHistory && commits.length === 0 && (
                <tr>
                  <td colSpan={4} className="py-6 text-center" style={{ color: "var(--text-muted)" }}>
                    暂无提交历史
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* View Historical YAML Modal */}
      <Modal
        open={inspectCommit !== null} dirty={false} busy={running}
        title={inspectCommit ? `历史版本 ${inspectCommit.sha.slice(0, 7)} · policy.yaml` : ""}
        onClose={() => setInspectCommit(null)}
        maxWidth="max-w-3xl"
      >
        {inspectCommit && <div className="space-y-3 text-xs">
          <strong>与线上 {status.live?.short_sha || "—"} 对比</strong>
          <p>{summarizeDiffMessage(inspectCommit.diff_vs_live) ||
            (inspectCommit.diff_vs_live.has_changes ? "策略内容有变化" : "策略无变化")}</p>
          {inspectCommit.diff_vs_live.yaml_diff && <pre className="mono p-3 rounded-lg overflow-auto max-h-64"
            style={{ background: "var(--surface-2)" }}>{inspectCommit.diff_vs_live.yaml_diff}</pre>}
          <details><summary>查看历史 YAML</summary><pre className="mono overflow-auto max-h-64">{inspectCommit.policy_yaml}</pre></details>
          <p className="pp-notice">两种操作均覆盖当前草稿。回滚发布将同时校验并更新线上版本。</p>
          <div className="pp-toolbar">
            <button className="pp-btn" disabled={running} onClick={() => handleRollback(inspectCommit.sha, false)}>恢复草稿</button>
            <button className="pp-btn pp-btn-danger" disabled={running || inspectCommit.sha === status.live?.commit_sha ||
              commits.some(c => c.sha === inspectCommit.sha && c.is_live)}
              onClick={() => handleRollback(inspectCommit.sha, true)}>回滚发布</button>
          </div>
        </div>}
      </Modal>
    </div>
  );
}
