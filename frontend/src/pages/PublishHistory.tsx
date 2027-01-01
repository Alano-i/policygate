import { useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, ChevronRight, Cpu, FileCode2, History, Loader2, Play, RotateCcw, Rocket, Shield, Undo2 } from "lucide-react";
import { ApiError, api, streamPublishSSE } from "../api/client";
import { formatKernelSourceBadge } from "../components/GatewayKernelCapabilitiesCard";
import { Modal } from "../components/Modal";
import { SmoothCollapse } from "../components/SmoothCollapse";
import { StatusBadge } from "../components/StatusBadge";
import { useToast } from "../components/ToastProvider";
import { SubSection } from "../components/ui";
import {
  formatArtifactBytes,
  formatArtifactDeltaBytes,
  formatRenderTargetName,
} from "../utils/uiHelpers";
import {
  PUBLISH_RECONNECT_DETAIL,
  hasEnteredPublishStep5,
  settlePublishStream,
  shouldRecoverPublishDisconnect,
  waitForPublishRecovery,
} from "../utils/publishRecovery";
import type {
  GatewayPoolResponse,
  GatewaySyncMap,
  HAStatus,
  HistoryCommit,
  PipelineDegradation,
  PipelineLog,
  PipelineResult,
  PipelineStep,
  PipelineTargetKernel,
  PolicyResponse,
  StructuredDiff,
  SystemStatus,
} from "../types";
import {
  REMOTE_ACCESS_OMITTED_TOOLTIP,
  formatPreviewValidationEntries,
  isMultiGatewayPool,
  resolveStep5GatewaySyncEntries,
} from "../utils/gatewayPool";
import { isHaPairActive } from "../utils/haCluster";
import {
  DRAFT_STALE_BLOCK_MESSAGE,
  POLICY_BUSY_BLOCK_MESSAGE,
  canAuthorizePublish,
  type RunPolicyMutation,
  type RunRollbackMutation,
} from "../utils/rulesetDownload";

interface PublishHistoryProps {
  status: SystemStatus;
  admin?: boolean;
  policyRevision?: number;
  onRefreshAll: () => Promise<void>;
  policyBusy?: boolean;
  draftStale?: boolean;
  runPolicyMutation?: RunPolicyMutation;
  runRollbackMutation?: RunRollbackMutation;
  onPolicyUpdated?: (next: PolicyResponse) => void;
}

const INITIAL_STEPS: PipelineStep[] = [
  { step: 1, title: "编译策略", status: "pending", detail: "等待预演" },
  { step: 2, title: "生成三端与设备配置", status: "pending", detail: "等待预演" },
  { step: 3, title: "三端与设备校验", status: "pending", detail: "sing-box / mihomo / Surge" },
  { step: 4, title: "计算策略差异", status: "pending", detail: "草稿 vs 线上" },
  { step: 5, title: "发布与生效", status: "pending", detail: "备份 → 记录快照 → 原子切换线上版本" },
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

export function PublishHistory({
  status,
  admin = true,
  policyRevision = 0,
  onRefreshAll,
  policyBusy = false,
  draftStale = false,
  runPolicyMutation,
  runRollbackMutation,
  onPolicyUpdated,
}: PublishHistoryProps) {
  const [steps, setSteps] = useState<PipelineStep[]>(INITIAL_STEPS);
  const [logs, setLogs] = useState<PipelineLog[]>([]);
  const [running, setRunning] = useState(false);
  const [previewPassed, setPreviewPassed] = useState(false);
  const [diff, setDiff] = useState<StructuredDiff | null>(null);
  const [commits, setCommits] = useState<HistoryCommit[]>([]);
  const [gatewayPool, setGatewayPool] = useState<GatewayPoolResponse | null>(null);
  const [haStatus, setHaStatus] = useState<HAStatus | null>(null);
  const [deliveryOverride, setDeliveryOverride] = useState<{
    sha: string;
    syncs: GatewaySyncMap;
  } | null>(null);
  const [previewValidationSyncs, setPreviewValidationSyncs] = useState<GatewaySyncMap | null>(null);
  const [diffGatewaySyncs, setDiffGatewaySyncs] = useState<GatewaySyncMap | null>(null);
  const [standbyAbort, setStandbyAbort] = useState<{
    error: string;
    installedSha: string;
    installedShortSha: string;
    panelAdvanced: boolean;
  } | null>(null);
  const [publishWarnings, setPublishWarnings] = useState<string[]>([]);
  const [retryingDnsSync, setRetryingDnsSync] = useState(false);
  const [reapplyingGatewayId, setReapplyingGatewayId] = useState<string | null>(null);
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
  const [inspectCommit, setInspectCommit] = useState<{ sha: string; yaml: string } | null>(null);

  const requestGeneration = useRef(0);
  const historyGeneration = useRef(0);
  const previewEpochRef = useRef(0);
  const publishEpochRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      publishEpochRef.current += 1;
    };
  }, []);

  const invalidatePreview = (clearDiff = false) => {
    previewEpochRef.current += 1;
    publishEpochRef.current += 1;
    setPreviewPassed(false);
    setPreviewValidationSyncs(null);
    if (clearDiff) {
      requestGeneration.current += 1;
      setDiff(null);
      setSteps(INITIAL_STEPS);
      setLogs([]);
      setDegradations([]);
      setDeliveryOverride(null);
      setPublishWarnings([]);
    }
  };

  const loadDiffAndHistory = async () => {
    const generation = ++requestGeneration.current;
    const historyRequest = ++historyGeneration.current;
    try {
      const [d, h, pool, ha] = await Promise.all([
        api.getPublishDiff(),
        api.listHistory(),
        admin ? api.getGateways().catch(() => null) : Promise.resolve(null),
        admin ? api.getHaStatus().catch(() => null) : Promise.resolve(null),
      ]);
      if (historyRequest === historyGeneration.current) setCommits(h.commits);
      if (generation !== requestGeneration.current) return;
      setDiff(d.diff);
      setDiffGatewaySyncs(d.gateway_syncs ?? null);
      const latestLiveSha = (d.live?.commit_sha || "").trim();
      setDeliveryOverride((prev) =>
        prev && latestLiveSha && prev.sha === latestLiveSha ? prev : null
      );
      if (pool) setGatewayPool(pool);
      setHaStatus(ha);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    previewEpochRef.current += 1;
    setPreviewPassed(false);
    setPreviewValidationSyncs(null);
    if (draftStale) {
      requestGeneration.current += 1;
      setDiff(null);
      return () => { ++requestGeneration.current; ++historyGeneration.current; };
    }
    void loadDiffAndHistory();
    return () => { ++requestGeneration.current; ++historyGeneration.current; };
  }, [
    admin,
    status.dirty,
    status.live?.commit_sha,
    status.gateway_out_of_sync,
    status.settings_generation,
    policyRevision,
    draftStale,
  ]);

  const autoSummary = useMemo(() => summarizeDiffMessage(diff), [diff]);
  const gatewayControlAvailable =
    status.capabilities.gateway_control_available ?? status.capabilities.router_ssh_configured;
  const isClientOnly = status.features?.deployment_mode === "client_only";
  const isNativeAgent =
    (status.gateway?.driver_name ?? status.features?.gateway_driver) === "native_agent";
  const effectiveCheckRouter = gatewayControlAvailable ? checkRouter : false;
  const displayKernel = lastTargetKernel ?? status.gateway_kernel ?? status.features?.gateway_kernel ?? null;
  const displayKernelSource = displayKernel
    ? formatKernelSourceBadge(displayKernel.source, displayKernel.stale)
    : null;
  const hasChanges = diff ? diff.has_changes : status.dirty || !status.live;
  const canPublish = canAuthorizePublish({
    previewPassed,
    hasChanges,
    running,
    policyBusy,
    draftStale,
  });

  const liveCommitSha = (status.live?.commit_sha || "").trim();
  const multiGatewayPool = isMultiGatewayPool(gatewayPool);
  const orderedSyncs = useMemo(
    () =>
      resolveStep5GatewaySyncEntries({
        pool: gatewayPool,
        liveCommitSha,
        liveSyncs: status.gateway_syncs ?? diffGatewaySyncs ?? null,
        overrideSyncs: deliveryOverride?.syncs ?? null,
        overrideSha: deliveryOverride?.sha ?? null,
      }),
    [gatewayPool, liveCommitSha, status.gateway_syncs, diffGatewaySyncs, deliveryOverride]
  );
  const previewValidationItems = useMemo(
    () => formatPreviewValidationEntries(previewValidationSyncs, gatewayPool),
    [previewValidationSyncs, gatewayPool]
  );
  const showMultiGatewaySync = multiGatewayPool && orderedSyncs.length > 0;
  const hasDnsSyncWarning = useMemo(
    () => publishWarnings.some((w) => /dns/i.test(w)),
    [publishWarnings]
  );

  const handleRetryPublishDnsSync = async () => {
    if (retryingDnsSync) return;
    setRetryingDnsSync(true);
    try {
      const res = await api.syncDns();
      if (res.partial_sync) {
        flash("warn", "部分网关内置 DNS 仍待同步，请前往「DNS 管理」查看详情");
      } else {
        flash("ok", "已完成全部网关的内置 DNS 同步");
        setPublishWarnings((prev) => prev.filter((w) => !/dns/i.test(w)));
      }
      await loadDiffAndHistory();
    } catch (ex) {
      flash("error", `DNS 同步失败：${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      if (mountedRef.current) setRetryingDnsSync(false);
    }
  };

  const handleReapplyStandby = async (gatewayId: string, name: string) => {
    if (reapplyingGatewayId !== null || running) return;
    setReapplyingGatewayId(gatewayId);
    try {
      const res = await api.reapplyGateway(gatewayId);
      await api.testGateway(gatewayId).catch(() => null);
      if (res.ok) {
        flash("ok", `「${name}」已补发当前线上配置与内置 DNS 规则`);
      } else {
        const detail = res.warnings?.length
          ? res.warnings.join("；")
          : "部分阶段未完成，请检查网关状态后重试";
        flash("warn", `「${name}」补发未完全成功：${detail}`);
      }
      setDeliveryOverride(null);
      await onRefreshAll();
      await loadDiffAndHistory();
    } catch (ex) {
      flash("error", `补发「${name}」失败：${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      if (mountedRef.current) setReapplyingGatewayId(null);
    }
  };

  const reapplyTargetSha =
    (standbyAbort?.panelAdvanced && standbyAbort.installedSha) || status.live?.commit_sha || "";
  const reapplyTargetShortSha =
    (standbyAbort?.panelAdvanced && standbyAbort.installedShortSha) ||
    status.live?.short_sha ||
    reapplyTargetSha.slice(0, 7);
  const needsSync =
    gatewayControlAvailable &&
    Boolean(reapplyTargetSha) &&
    Boolean(
      (diff?.gateway_out_of_sync ?? status.gateway_out_of_sync) ||
        standbyAbort?.panelAdvanced
    );

  const reapplyLive = async (explicitSha?: string) => {
    const targetSha = (explicitSha || reapplyTargetSha).trim();
    if (!targetSha) return;
    ++requestGeneration.current;
    publishEpochRef.current += 1;
    setRunning(true);
    try {
      const sync = await api.reapplyLive(targetSha);
      if (sync.gateway_syncs) {
        setDeliveryOverride({ sha: targetSha, syncs: sync.gateway_syncs });
      } else {
        setDeliveryOverride(null);
      }
      if (sync.ok) {
        setStandbyAbort(null);
        setPublishWarnings([]);
        flash("ok", `网关已同步线上版本 ${targetSha.slice(0, 7)}`);
      } else {
        flash("error", sync.error || "同步失败");
      }
      await onRefreshAll();
      await loadDiffAndHistory();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setRunning(false);
    }
  };

  const runPreview = async () => {
    if (policyBusy || running) {
      flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      return;
    }
    if (draftStale) {
      flash("warn", DRAFT_STALE_BLOCK_MESSAGE);
      return;
    }
    ++requestGeneration.current;
    publishEpochRef.current += 1;
    const myPreviewEpoch = ++previewEpochRef.current;
    setRunning(true);
    setPreviewPassed(false);
    setLogs([]);
    setDegradations([]);
    setPreviewValidationSyncs(null);
    setPublishWarnings([]);
    setSteps(INITIAL_STEPS);
    let deliveredResult: PipelineResult | null = null;
    try {
      const res = await settlePublishStream(
        () =>
          streamPublishSSE(
            "/api/publish/preview",
            { check_remote: checkRemote, check_router: effectiveCheckRouter },
            {
              onStep: (st) => {
                if (myPreviewEpoch !== previewEpochRef.current) return;
                setSteps((prev) => prev.map((p) => (p.step === st.step ? st : p)));
              },
              onLog: (lg) => {
                if (myPreviewEpoch !== previewEpochRef.current) return;
                setLogs((prev) => [...prev, lg]);
              },
              onResult: (r) => {
                if (myPreviewEpoch !== previewEpochRef.current) return;
                deliveredResult = r;
                ++requestGeneration.current;
                if (r.diff) setDiff(r.diff);
                if (r.target_kernel) setLastTargetKernel(r.target_kernel);
                // Keep dry-run validation records separate from live Step 5 delivery state
                setPreviewValidationSyncs(r.gateway_syncs ?? null);
                setDegradations(Array.isArray(r.degradations) ? r.degradations : []);
                setPreviewPassed(r.passed);
              },
            }
          ),
        () => deliveredResult
      );
      if (myPreviewEpoch !== previewEpochRef.current) return;
      if (res.passed && res.diff?.gateway_out_of_sync && !res.diff.has_changes) {
        flash("warn", "网关尚未同步，可重新下发线上版本。");
      } else if (res.passed && res.diff && !res.diff.has_changes) {
        flash("ok", "预演校验全部通过，策略与全部产物均与当前线上版本一致，无需发布。");
      } else if (res.passed) {
        flash("ok", "预演校验全部通过！现在可以点击「2. 发布到线上」。");
      } else {
        flash("error", `预演未通过：${res.errors?.[0] || "请查看下方日志"}`);
      }
    } catch (ex) {
      if (myPreviewEpoch !== previewEpochRef.current) return;
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setRunning(false);
    }
  };

  const runPublish = async () => {
    if (policyBusy || running) {
      flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      return;
    }
    if (draftStale) {
      flash("warn", DRAFT_STALE_BLOCK_MESSAGE);
      return;
    }
    if (!previewPassed) {
      flash("warn", "请先运行预演校验通过后再发布");
      return;
    }
    ++requestGeneration.current;
    const myPublishEpoch = ++publishEpochRef.current;
    const isCancelled = () => !mountedRef.current || myPublishEpoch !== publishEpochRef.current;
    const previousCommitSha = status.live?.commit_sha ?? null;
    const expectReload = !isClientOnly && reloadMomo && Boolean(gatewayControlAvailable);
    const hadChanges = hasChanges;
    let enteredStep5 = false;
    let deliveredResult: PipelineResult | null = null;
    setRunning(true);
    setLogs([]);
    setDegradations([]);
    setStandbyAbort(null);
    setPublishWarnings([]);
    setPreviewValidationSyncs(null);
    setSteps(INITIAL_STEPS);
    try {
      const res = await settlePublishStream(
        () =>
          streamPublishSSE(
            "/api/publish/apply",
            {
              message: commitMessage.trim(),
              check_remote: checkRemote,
              check_router: effectiveCheckRouter,
              reload_momo: isClientOnly ? false : reloadMomo,
            },
            {
              onStep: (st) => {
                if (isCancelled()) return;
                if (hasEnteredPublishStep5(st, hadChanges)) enteredStep5 = true;
                setSteps((prev) => prev.map((p) => (p.step === st.step ? st : p)));
              },
              onLog: (lg) => {
                if (isCancelled()) return;
                setLogs((prev) => [...prev, lg]);
              },
              onResult: (r) => {
                if (isCancelled()) return;
                deliveredResult = r;
                ++requestGeneration.current;
                if (r.diff) setDiff(r.diff);
                if (r.target_kernel) setLastTargetKernel(r.target_kernel);
                if (r.gateway_syncs && r.commit_sha) {
                  setDeliveryOverride({ sha: r.commit_sha, syncs: r.gateway_syncs });
                }
                setDegradations(Array.isArray(r.degradations) ? r.degradations : []);
              },
            }
          ),
        () => deliveredResult
      );
      if (isCancelled()) return;
      if (res.applied) {
        previewEpochRef.current += 1;
        setPreviewPassed(false);
        setCommitMessage("");
        setStandbyAbort(null);
        const warnings = Array.isArray(res.warnings) ? res.warnings.filter(Boolean) : [];
        setPublishWarnings(warnings);
        if (warnings.length > 0) {
          flash(
            "warn",
            `已发布版本 ${res.short_sha}，但存在 ${warnings.length} 项同步告警，请查看步骤 5 下方提示。`
          );
        } else {
          flash(
            "ok",
            `已发布版本 ${res.short_sha}，线上订阅已切换至最新版本${res.momo_reloaded ? "，代理网关已重载" : ""}。`
          );
        }
        await onRefreshAll();
        await loadDiffAndHistory();
      } else if (res.no_changes) {
        previewEpochRef.current += 1;
        setPreviewPassed(false);
        flash("ok", "策略与全部产物均与当前线上版本一致，已跳过发布与代理网关重载。");
      } else if (res.standby_error || res.gateway_out_of_sync) {
        previewEpochRef.current += 1;
        setPreviewPassed(false);
        setCommitMessage("");
        const installedSha = (res.commit_sha || "").trim();
        const installedShortSha = (res.short_sha || installedSha.slice(0, 7)).trim();
        const panelAdvanced =
          Boolean(installedSha) &&
          (res.gateway_out_of_sync === true || installedSha !== (previousCommitSha || ""));
        const errText = res.standby_error || res.errors?.[0] || "备用网关拒绝下发";
        setStandbyAbort({
          error: errText,
          installedSha,
          installedShortSha,
          panelAdvanced,
        });
        flash(
          "error",
          panelAdvanced
            ? `面板已写入新版本 ${installedShortSha}，但备用网关拒绝下发，主网关仍运行旧配置。请修正后重新下发 ${installedShortSha}。`
            : `备用网关未通过下发，已中止发布（主网关线上配置未改动）：${errText}`
        );
        await onRefreshAll();
        await loadDiffAndHistory();
      } else {
        previewEpochRef.current += 1;
        setPreviewPassed(false);
        flash("error", `发布中止：${res.errors?.[0] || "校验未通过"}`);
      }
    } catch (ex) {
      if (isCancelled()) return;
      if (
        shouldRecoverPublishDisconnect({
          endpoint: "/api/publish/apply",
          error: ex,
          isApiError: ex instanceof ApiError,
          receivedResult: deliveredResult !== null,
          enteredStep5,
        })
      ) {
        setSteps((prev) =>
          prev.map((p) =>
            p.step === 5
              ? { ...p, status: "running", detail: PUBLISH_RECONNECT_DETAIL }
              : p
          )
        );
        const outcome = await waitForPublishRecovery({
          previousCommitSha,
          expectReload,
          pollStatus: () => api.getStatus(),
          pollDiff: () => api.getPublishDiff(),
          isCancelled,
        });
        if (outcome.status === "cancelled" || isCancelled()) return;
        if (outcome.status === "committed") {
          const shortSha =
            outcome.nextStatus.live?.short_sha ||
            outcome.nextStatus.live?.commit_sha?.slice(0, 7) ||
            "";
          const needsSyncHint = expectReload && !outcome.reloaded;
          setSteps((prev) =>
            prev.map((p) =>
              p.step === 5
                ? {
                    ...p,
                    status: needsSyncHint ? "warn" : "ok",
                    detail: needsSyncHint ? `已发布 ${shortSha}（网关待同步）` : `已发布 ${shortSha}`,
                  }
                : p
            )
          );
          setDiff(outcome.nextDiff.diff);
          setPreviewPassed(false);
          setCommitMessage("");
          flash(
            needsSyncHint ? "warn" : "ok",
            needsSyncHint
              ? `已发布版本 ${shortSha}，但代理网关尚未确认同步，请检查或重新下发。`
              : `已发布版本 ${shortSha}，线上订阅已切换至最新版本${outcome.reloaded ? "，代理网关已重载" : ""}。`
          );
          await onRefreshAll();
          await loadDiffAndHistory();
        } else {
          setSteps((prev) =>
            prev.map((p) =>
              p.step === 5 ? { ...p, status: "error", detail: outcome.detail } : p
            )
          );
          if (outcome.nextDiff) setDiff(outcome.nextDiff.diff);
          flash("error", outcome.detail);
          await onRefreshAll();
          await loadDiffAndHistory();
        }
      } else {
        flash("error", ex instanceof Error ? ex.message : String(ex));
      }
    } finally {
      if (!isCancelled()) setRunning(false);
    }
  };

  const handleResetDraft = async () => {
    if (policyBusy) {
      flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      return;
    }
    if (draftStale) {
      flash("warn", DRAFT_STALE_BLOCK_MESSAGE);
      return;
    }
    if (!window.confirm("放弃当前所有未发布草稿改动，恢复为当前线上版本？")) return;
    try {
      const exec = runPolicyMutation
        ? await runPolicyMutation(() => api.resetDraft(), (res) => onPolicyUpdated?.(res))
        : { started: true as const, value: await api.resetDraft(), needsDeferredRefresh: false };
      if (!exec.started) {
        flash("warn", exec.draftStale ? DRAFT_STALE_BLOCK_MESSAGE : POLICY_BUSY_BLOCK_MESSAGE);
        return;
      }
      if (!runPolicyMutation) {
        onPolicyUpdated?.(exec.value);
      }
      invalidatePreview(true);
      await onRefreshAll();
      await loadDiffAndHistory();
      flash("ok", "草稿已重置为当前线上版本");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    }
  };

  const handleInspect = async (sha: string) => {
    try {
      const detail = await api.getHistoryDetail(sha);
      setInspectCommit({ sha: detail.sha, yaml: detail.policy_yaml });
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    }
  };

  const handleRollback = async (sha: string, autoPublish: boolean) => {
    if (policyBusy || running) {
      flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      return;
    }
    const promptText = autoPublish
      ? `确定将版本 ${sha.slice(0, 7)} 立即校验并回滚发布到线上吗？`
      : `将版本 ${sha.slice(0, 7)} 恢复到草稿区（不会立即改动线上）？`;
    if (!window.confirm(promptText)) return;
    invalidatePreview(true);
    setRunning(true);
    try {
      if (runRollbackMutation) {
        const exec = await runRollbackMutation(() =>
          api.rollbackHistory(sha, autoPublish, reloadMomo)
        );
        if (!exec.started) {
          flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
          return;
        }
        invalidatePreview(!exec.synced);
        if (exec.synced) {
          await loadDiffAndHistory();
          if (exec.rollbackError) {
            const errMsg =
              exec.rollbackError instanceof Error
                ? exec.rollbackError.message
                : String(exec.rollbackError);
            flash("error", errMsg);
          } else {
            const res = exec.rollbackResult;
            flash(
              "ok",
              res?.published
                ? `已回滚并发布新提交 ${res.short_sha}`
                : res?.message || `已将 ${sha.slice(0, 7)} 恢复到草稿区`
            );
          }
          return;
        }
        if (exec.syncError) {
          const rollbackHint = exec.rollbackError
            ? `（${exec.rollbackError instanceof Error ? exec.rollbackError.message : String(exec.rollbackError)}）`
            : "";
          const syncMsg =
            exec.syncError instanceof Error ? exec.syncError.message : String(exec.syncError);
          flash(
            "error",
            `回滚请求已完成${rollbackHint}，但同步最新策略草稿失败（${syncMsg}），请先点击顶部「重新同步策略」再继续编辑`
          );
          return;
        }
        if (exec.rollbackError) {
          flash(
            "error",
            exec.rollbackError instanceof Error
              ? exec.rollbackError.message
              : String(exec.rollbackError)
          );
        }
        return;
      }

      const res = await api.rollbackHistory(sha, autoPublish, reloadMomo);
      await onRefreshAll();
      await loadDiffAndHistory();
      setPreviewPassed(false);
      flash(
        "ok",
        res.published
          ? `已回滚并发布新提交 ${res.short_sha}`
          : res.message || `已将 ${sha.slice(0, 7)} 恢复到草稿区`
      );
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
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

      {/* 5-step Visual Pipeline */}
      <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
        {steps.map((st) => {
          const b = stepBadgeState(st.status);
          return (
            <div
              key={st.step}
              className={`pp-card p-3 space-y-1 ${st.status === "running" ? "pg-step-running" : ""}`}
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
                {b && (
                  <span key={`${st.step}-${st.status}`} className={b === "ok" ? "pg-pop-in inline-flex" : "inline-flex"}>
                    <StatusBadge state={b} />
                  </span>
                )}
                {st.status === "running" && (
                  <span className="inline-flex items-center gap-1.5 text-[11px] font-medium" style={{ color: "var(--accent)" }}>
                    <span className="w-1.5 h-1.5 rounded-full pg-sonar-dot" style={{ background: "var(--accent)" }} />
                    运行中...
                  </span>
                )}
              </div>
              <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                {st.detail}
              </div>
              {st.step === 3 && multiGatewayPool && previewValidationItems.length > 0 && (
                <div
                  className="pt-1.5 mt-1 space-y-1"
                  style={{ borderTop: "1px solid var(--grid)" }}
                  data-testid="publish-step3-preview-validation"
                >
                  <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                    备用网关预演校验
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {previewValidationItems.map((item) => (
                      <span
                        key={item.id}
                        className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md text-[10.5px] font-medium max-w-full"
                        style={{ background: item.bg, color: item.fg }}
                        title={[
                          `${item.name}：${item.label}`,
                          item.error,
                          item.remoteAccessOmittedNonUds ? REMOTE_ACCESS_OMITTED_TOOLTIP : "",
                        ]
                          .filter(Boolean)
                          .join(" · ")}
                      >
                        <span className="truncate max-w-[84px]">{item.name}</span>
                        <span className="opacity-85 shrink-0">{item.label}</span>
                      </span>
                    ))}
                  </div>
                </div>
              )}
              {st.step === 5 && showMultiGatewaySync && orderedSyncs.length > 0 && (
                <div
                  className="pt-1.5 mt-1 space-y-1.5"
                  style={{ borderTop: "1px solid var(--grid)" }}
                  data-testid="publish-step5-gateway-syncs"
                >
                  <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                    下发顺序：备用网关 → 主网关
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {orderedSyncs.map((item) => {
                      const tooltip = [
                        `${item.name}：${item.label}`,
                        item.error ? item.error : "",
                        item.remoteAccessOmittedNonUds ? REMOTE_ACCESS_OMITTED_TOOLTIP : "",
                      ]
                        .filter(Boolean)
                        .join(" · ");
                      const isReapplyingThis = reapplyingGatewayId === item.id;
                      return (
                        <span
                          key={item.id}
                          data-testid={`publish-sync-pill-${item.id}`}
                          className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md text-[10.5px] font-medium max-w-full"
                          style={{ background: item.bg, color: item.fg }}
                          title={tooltip}
                        >
                          <span className="truncate max-w-[84px]">{item.name}</span>
                          <span className="opacity-85 shrink-0">{item.label}</span>
                          {item.remoteAccessOmittedNonUds && (
                            <span
                              className="inline-flex shrink-0 opacity-85"
                              title={REMOTE_ACCESS_OMITTED_TOOLTIP}
                              aria-label={REMOTE_ACCESS_OMITTED_TOOLTIP}
                            >
                              <Shield size={10} />
                            </span>
                          )}
                          {item.canReapply && (
                            <button
                              type="button"
                              className="pg-inline-action ml-0.5 !px-1 !py-0 !m-0 text-[10px] font-semibold cursor-pointer bg-transparent border-0 shrink-0"
                              style={{ color: "var(--accent)" }}
                              disabled={running || reapplyingGatewayId !== null}
                              onClick={() => void handleReapplyStandby(item.id, item.name)}
                            >
                              {isReapplyingThis ? (
                                <Loader2 size={10} className="animate-spin inline" />
                              ) : (
                                "补发"
                              )}
                            </button>
                          )}
                        </span>
                      );
                    })}
                  </div>
                </div>
              )}
              {st.step === 5 && isHaPairActive(haStatus, gatewayPool) && (
                <div
                  data-testid="publish-step5-ha-hold-hint"
                  className={showMultiGatewaySync ? "text-[10px] leading-snug pt-0.5" : "pt-1.5 mt-1 text-[10px] leading-snug"}
                  style={{
                    borderTop: showMultiGatewaySync ? undefined : "1px solid var(--grid)",
                    color: "var(--good-ink)",
                  }}
                >
                  热重载保护已就绪，发布期间浮动 VIP 保持不切换
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Standby-First Abort & Recovery Explanation Banner */}
      {standbyAbort && (
        <div
          className="rounded-xl px-4 py-3 text-xs flex flex-wrap items-start justify-between gap-3"
          data-testid="publish-standby-abort-banner"
          style={{
            background: "var(--critical-soft)",
            color: "var(--critical-ink)",
            border: "1px solid var(--critical)",
          }}
        >
          <div className="flex items-start gap-2.5 min-w-0 flex-1">
            <AlertTriangle size={15} className="shrink-0 mt-0.5" />
            <div className="space-y-0.5 min-w-0">
              <div className="font-semibold">
                {standbyAbort.panelAdvanced
                  ? `面板已写入新版本 ${standbyAbort.installedShortSha}，但备用网关拒绝下发，主网关仍保持旧配置运行`
                  : "备用网关未通过校验或下发，发布已安全中止（主网关线上配置保持不变）"}
              </div>
              <div className="opacity-90 break-words">
                {standbyAbort.error}
                {standbyAbort.panelAdvanced
                  ? `。请修正备用网关配置或版本后，点击右侧按钮重新下发 ${standbyAbort.installedShortSha} 以完成主备同步。`
                  : ""}
              </div>
            </div>
          </div>
          {standbyAbort.panelAdvanced && standbyAbort.installedSha && gatewayControlAvailable && (
            <button
              type="button"
              className="pp-btn text-xs shrink-0"
              data-testid="publish-standby-recover-btn"
              disabled={running}
              onClick={() => void reapplyLive(standbyAbort.installedSha)}
            >
              <RotateCcw size={13} />
              重新下发 {standbyAbort.installedShortSha} 至全部网关
            </button>
          )}
        </div>
      )}

      {/* Partial Publish Warnings Banner (e.g. standby built-in DNS sync warning) */}
      {publishWarnings.length > 0 && (
        <div
          className="rounded-xl px-4 py-3 text-xs flex flex-wrap items-start justify-between gap-3"
          data-testid="publish-partial-warnings"
          style={{
            background: "var(--warning-soft)",
            color: "var(--warning-ink)",
            border: "1px solid var(--warning)",
          }}
        >
          <div className="flex items-start gap-2.5 min-w-0 flex-1">
            <AlertTriangle size={15} className="shrink-0 mt-0.5" />
            <div className="space-y-1 min-w-0">
              <div className="font-semibold">
                发布已完成，但有 {publishWarnings.length} 项同步告警需关注
              </div>
              <ul className="m-0 pl-4 space-y-0.5">
                {publishWarnings.map((w, idx) => (
                  <li key={idx} className="break-words">
                    {w}
                  </li>
                ))}
              </ul>
            </div>
          </div>
          {hasDnsSyncWarning && admin && (
            <button
              type="button"
              className="pp-btn text-xs shrink-0"
              data-testid="publish-retry-dns-sync-btn"
              disabled={retryingDnsSync}
              onClick={() => void handleRetryPublishDnsSync()}
            >
              {retryingDnsSync ? <Loader2 size={13} className="animate-spin" /> : <RotateCcw size={13} />}
              重试 DNS 同步
            </button>
          )}
        </div>
      )}

      {/* Clean Action Controls Card */}
      <div className="pp-card p-4 space-y-3.5">
        {displayKernel && displayKernelSource && (
          <SubSection
            variant="tinted"
            className="flex items-center justify-between gap-2 flex-wrap text-xs !py-2 !px-3 !space-y-0"
          >
            <div className="flex items-center gap-2 flex-wrap">
              <Cpu size={13} style={{ color: "var(--accent)" }} />
              <span style={{ color: "var(--text-secondary)" }}>目标渲染内核：</span>
              <span className="font-semibold mono" style={{ color: "var(--text-primary)" }}>
                sing-box {displayKernel.effective_version}
              </span>
              <span
                className="px-1.5 py-0.5 rounded text-[11px] mono"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                {displayKernel.effective_profile}
              </span>
              <span
                className="px-1.5 py-0.5 rounded text-[11px]"
                style={{ background: displayKernelSource.bg, color: displayKernelSource.fg }}
              >
                {displayKernelSource.label}
              </span>
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              {multiGatewayPool && displayKernel.version_drift_warning && (
                <span
                  className="px-2 py-0.5 rounded text-[11px] font-medium inline-flex items-center gap-1"
                  style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                  title={displayKernel.version_drift_warning}
                >
                  <AlertTriangle size={11} className="shrink-0" />
                  多网关版本不一致 · 按共同能力渲染
                </span>
              )}
              {degradations.length > 0 && (
                <span
                  className="px-2 py-0.5 rounded text-[11px] font-medium"
                  style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                >
                  {degradations.length} 项版本能力降级
                </span>
              )}
            </div>
          </SubSection>
        )}

        <div className="space-y-1.5">
          <label className="block text-xs font-medium" style={{ color: "var(--text-secondary)" }}>
            发布备注（可选，记入版本历史）
          </label>
          <input
            className="pp-input w-full text-xs"
            placeholder={
              autoSummary
                ? `留空将自动记录：${autoSummary}`
                : "留空将自动按本次改动生成提交说明"
            }
            value={commitMessage}
            onChange={(e) => setCommitMessage(e.target.value)}
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          {!isClientOnly ? (
            <div className="space-y-0.5">
              <label
                className="inline-flex items-center gap-2 text-xs cursor-pointer select-none"
                title={
                  isNativeAgent && !reloadMomo
                    ? "仅更新客户端订阅快照，不重载运行中的内置 sing-box"
                    : undefined
                }
              >
                <input
                  type="checkbox"
                  checked={reloadMomo}
                  onChange={(e) => setReloadMomo(e.target.checked)}
                />
                <span>
                  {isNativeAgent
                    ? "发布后立即应用到内置 sing-box（连接瞬断约 1 秒）"
                    : "发布后立即重载远端代理网关（断网约 1 秒）"}
                </span>
              </label>
              {isNativeAgent && !reloadMomo && (
                <div className="text-[11px] pl-5" style={{ color: "var(--text-muted)" }}>
                  仅更新客户端订阅快照，不重载运行中的内置 sing-box
                </div>
              )}
            </div>
          ) : (
            <div />
          )}

          <div className="flex flex-wrap items-center gap-2">
            {needsSync && reapplyTargetSha && (
              <button className="pp-btn" disabled={running} onClick={() => void reapplyLive(reapplyTargetSha)}
                title={standbyAbort?.error || status.gateway_sync?.error || "只校验并下发已发布制品，保留草稿"}>
                <RotateCcw size={14} /> 网关未同步 · 重新下发 {reapplyTargetShortSha}
              </button>
            )}
            {status.has_live && status.dirty && (
              <button className="pp-btn" onClick={handleResetDraft} disabled={running || policyBusy || draftStale}>
                <Undo2 size={14} /> 放弃草稿
              </button>
            )}
            <button className="pp-btn" onClick={runPreview} disabled={running || policyBusy || draftStale}>
              <Play size={14} /> {running ? "执行中..." : "1. 运行预演校验"}
            </button>
            <button
              className="pp-btn pp-btn-primary"
              onClick={runPublish}
              disabled={!canPublish}
              title={
                !hasChanges
                  ? "与线上一致，无需发布"
                  : !previewPassed
                  ? "需先通过预演校验"
                  : "原子发布到线上"
              }
            >
              <Rocket size={14} /> 2. 发布到线上
            </button>
            {!running && !needsSync && !hasChanges && (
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
        <div className="pt-2.5 text-xs" style={{ borderTop: "1px solid var(--grid)" }}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <button
              type="button"
              className="inline-flex items-center gap-1 text-xs font-medium cursor-pointer"
              style={{ color: "var(--text-secondary)" }}
              aria-expanded={showAdvanced}
              onClick={() => setShowAdvanced((v) => !v)}
            >
              <ChevronRight
                size={13}
                className={`transition-transform duration-200 ${showAdvanced ? "rotate-90" : ""}`}
              />
              <span>高级校验选项</span>
            </button>
            {!showAdvanced && (
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                默认全套校验
              </span>
            )}
          </div>

          <SmoothCollapse open={showAdvanced}>
            <div className="pt-2">
              <div
                className="rounded-lg px-3 py-2.5 flex flex-wrap items-center gap-5 text-xs"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
              >
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={checkRemote}
                    onChange={(e) => setCheckRemote(e.target.checked)}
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
                    disabled={!gatewayControlAvailable}
                    onChange={(e) => setCheckRouter(e.target.checked)}
                  />
                  <span>
                    {isNativeAgent
                      ? "原生网关真机复验 sing-box（UDS/API /v1/validate）"
                      : "路由器真机 SSH 复验 sing-box（含真实证书路径）"}
                  </span>
                </label>
              </div>
            </div>
          </SmoothCollapse>
        </div>

        {degradations.length > 0 && (
          <div
            className="rounded-lg p-3 text-xs"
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
                <ChevronRight
                  size={13}
                  className={`transition-transform duration-200 ${showDegradations ? "rotate-90" : ""}`}
                />
                {showDegradations ? "收起详情" : "查看详情"}
              </span>
            </button>
            <SmoothCollapse open={showDegradations}>
              <div className="space-y-1.5 pt-2 mt-2" style={{ borderTop: "1px solid var(--warning)" }}>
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
            </SmoothCollapse>
          </div>
        )}

        {logs.length > 0 && (
          <div
            className="rounded-lg p-3 mono text-xs max-h-60 overflow-y-auto space-y-1"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
          >
            {logs.map((l, i) => (
              <div
                key={i}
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
                <span style={{ color: "var(--text-muted)" }}>[步骤 {l.step}]</span> {l.message}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Structured Diff Viewer */}
      {diff && !diff.has_changes && (
        <div className="pp-card px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="inline-flex items-center gap-2 font-medium" style={{ color: "var(--text-primary)" }}>
            <CheckCircle2 size={15} style={{ color: "var(--good)" }} className="shrink-0" />
            <span>草稿与当前线上版本一致</span>
          </div>
          {diff.sizes && (diff.sizes.singbox || diff.sizes.clash || diff.sizes.surge) && (
            <div className="mono text-[11px] tabular-nums" style={{ color: "var(--text-muted)" }}>
              {(["singbox", "clash", "surge"] as const)
                .map((tgt) => {
                  const s = diff.sizes[tgt];
                  return s ? `${formatRenderTargetName(tgt)} ${formatArtifactBytes(s.draft)}` : null;
                })
                .filter(Boolean)
                .join(" · ")}
            </div>
          )}
        </div>
      )}

      {diff && diff.has_changes && (
        <div className="pp-card p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold m-0">策略差异（草稿 vs 线上）</h3>
          </div>

          {(diff.groups.added.length > 0 ||
            diff.groups.removed.length > 0 ||
            diff.groups.changed.length > 0 ||
            diff.rules.added.length > 0 ||
            diff.rules.removed.length > 0 ||
            diff.rules.order_changed) && (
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
                  ~ 分组 {g.id}：{g.before[0]} → {g.after[0]}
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
          )}

          {diff.sizes && (diff.sizes.singbox || diff.sizes.clash || diff.sizes.surge) && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
              {(["singbox", "clash", "surge"] as const).map((tgt) => {
                const s = diff.sizes[tgt];
                if (!s) return null;
                const delta = s.live === null ? null : s.draft - s.live;
                const deltaLabel = delta === null ? "首次" : formatArtifactDeltaBytes(delta);
                const deltaStyle =
                  delta === null
                    ? { background: "var(--accent-soft)", color: "var(--accent)" }
                    : delta > 0
                    ? { background: "var(--good-soft)", color: "var(--good-ink)" }
                    : delta < 0
                    ? { background: "var(--warning-soft)", color: "var(--warning-ink)" }
                    : { background: "var(--chip)", color: "var(--text-muted)" };
                return (
                  <div
                    key={tgt}
                    className="rounded-xl px-3.5 py-2.5 flex items-center justify-between gap-2"
                    style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                  >
                    <div className="min-w-0">
                      <div className="font-semibold text-xs">{formatRenderTargetName(tgt)}</div>
                      <div className="mono text-[11px] tabular-nums mt-0.5" style={{ color: "var(--text-secondary)" }}>
                        {formatArtifactBytes(s.draft)}
                      </div>
                    </div>
                    <span
                      className="px-2 py-0.5 rounded-full text-[10px] font-semibold mono tabular-nums shrink-0"
                      style={deltaStyle}
                    >
                      {deltaLabel}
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
                      {formatRenderTargetName(t)}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {diff.yaml_diff && (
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
          )}
        </div>
      )}

      {/* History & Rollback */}
      <div className="pp-card overflow-hidden">
        <div className="px-4 py-3 flex items-center gap-2" style={{ borderBottom: "1px solid var(--border)" }}>
          <History size={15} style={{ color: "var(--accent)" }} />
          <h3 className="text-sm font-semibold m-0">历史版本与回滚</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--text-secondary)" }}>
                <th className="py-2.5 px-4 font-semibold w-40 whitespace-nowrap">版本</th>
                <th className="py-2.5 px-4 font-semibold w-44 whitespace-nowrap">时间</th>
                <th className="py-2.5 px-4 font-semibold">提交说明</th>
                <th className="py-2.5 px-4 font-semibold text-right w-56 whitespace-nowrap">操作</th>
              </tr>
            </thead>
            <tbody>
              {commits.map((c) => (
                <tr key={c.sha} style={{ borderBottom: "1px solid var(--grid)" }}>
                  <td className="py-2.5 px-4 mono whitespace-nowrap">
                    <div className="inline-flex items-center gap-2 whitespace-nowrap">
                      <span className="font-semibold">{c.short_sha}</span>
                      {c.is_live && (
                        <span className="pp-chip pp-chip-scene text-[10px] whitespace-nowrap">当前线上</span>
                      )}
                    </div>
                  </td>
                  <td className="py-2.5 px-4 mono" style={{ color: "var(--text-secondary)" }}>
                    {c.timestamp.replace("T", " ").slice(0, 19)}
                  </td>
                  <td className="py-2.5 px-4">{c.message}</td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap">
                    <div className="inline-flex gap-1.5">
                      <button className="pp-btn !py-1 !px-2 text-xs" onClick={() => handleInspect(c.sha)}>
                        <FileCode2 size={12} /> 查看
                      </button>
                      <button
                        className="pp-btn !py-1 !px-2 text-xs"
                        disabled={running || policyBusy}
                        onClick={() => handleRollback(c.sha, false)}
                      >
                        恢复草稿
                      </button>
                      <button
                        className="pp-btn !py-1 !px-2 text-xs"
                        style={{ borderColor: "var(--accent)", color: "var(--accent)" }}
                        disabled={running || policyBusy || c.is_live}
                        onClick={() => handleRollback(c.sha, true)}
                      >
                        <RotateCcw size={12} /> 回滚发布
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {commits.length === 0 && (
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
        open={inspectCommit !== null}
        title={inspectCommit ? `历史版本 ${inspectCommit.sha.slice(0, 7)} · policy.yaml` : ""}
        onClose={() => setInspectCommit(null)}
        maxWidth="max-w-3xl"
      >
        {inspectCommit && (
          <pre
            className="mono text-xs p-3 rounded-lg overflow-auto max-h-[65vh] m-0"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
          >
            {inspectCommit.yaml}
          </pre>
        )}
      </Modal>
    </div>
  );
}
