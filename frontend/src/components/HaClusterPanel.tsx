import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowLeftRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Loader2,
  PauseCircle,
  Play,
  Plus,
  Power,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { SmoothCollapse } from "./SmoothCollapse";
import { StatusBadge } from "./StatusBadge";
import { useToast } from "./ToastProvider";
import type {
  GatewayNetworkInfo,
  GatewayPoolResponse,
  HADrill,
  HAPreflight,
  HAStatus,
  VIPBinding,
} from "../types";
import { PRIMARY_GATEWAY_ID } from "../utils/gatewayPool";
import {
  announceHaChanged,
  buildInitialHaDraft,
  canSwitchbackToPrimary,
  extractHaPreflightFromError,
  formatHaCheckRemediation,
  formatHaClusterBadge,
  formatHaGatewayLabel,
  formatHaStateLabel,
  formatPreflightStatusMeta,
  getConfirmedActiveHaNode,
  getStandbyCandidates,
  getStandbySelectionIssue,
  isDeactivationConfirmed,
  isHaEnabled,
  isHaStandbyHolding,
  needsActivationCleanup,
  validateHaDraft,
  type HaDraft,
} from "../utils/haCluster";

export interface HaClusterPanelProps {
  admin: boolean;
  pool: GatewayPoolResponse | null;
  gatewayNetwork?: GatewayNetworkInfo | null;
  onHaChanged?: () => void | Promise<void>;
  onStatusSync?: (status: HAStatus | null, activationUncertain: boolean) => void;
  onActivatingChange?: (activating: boolean, standbyId?: string) => void;
}

function formatCheckTime(iso?: string | null): string {
  if (!iso) return "";
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return dt.toLocaleTimeString("zh-CN", { hour12: false });
}

export function HaClusterPanel({
  admin,
  pool,
  gatewayNetwork,
  onHaChanged,
  onStatusSync,
  onActivatingChange,
}: HaClusterPanelProps) {
  const { flash } = useToast();
  const [haStatus, setHaStatus] = useState<HAStatus | null>(null);
  const [initialLoaded, setInitialLoaded] = useState(false);
  const [loadingStatus, setLoadingStatus] = useState(false);
  const [loadError, setLoadError] = useState("");

  const [draft, setDraft] = useState<HaDraft>(() =>
    buildInitialHaDraft(null, pool, gatewayNetwork)
  );
  const [draftDirty, setDraftDirty] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [formErrors, setFormErrors] = useState<string[]>([]);

  const [saving, setSaving] = useState(false);
  const [runningPreflight, setRunningPreflight] = useState(false);
  const [activating, setActivating] = useState(false);
  const [deactivating, setDeactivating] = useState(false);
  const [confirmDeactivate, setConfirmDeactivate] = useState(false);
  const [switchingBack, setSwitchingBack] = useState(false);
  const [runningDrill, setRunningDrill] = useState(false);
  const [nodeActionId, setNodeActionId] = useState<string | null>(null);

  const [activationUncertain, setActivationUncertain] = useState(false);
  const [pendingHandoffFromId, setPendingHandoffFromId] = useState<string | null>(null);

  const [preflight, setPreflight] = useState<HAPreflight | null>(null);
  const [drillResult, setDrillResult] = useState<HADrill | null>(null);
  const [opError, setOpError] = useState("");

  const mountedRef = useRef(true);
  const readSeqRef = useRef(0);
  const mutSeqRef = useRef(0);
  const draftDirtyRef = useRef(draftDirty);
  draftDirtyRef.current = draftDirty;
  const lastConfigSigRef = useRef("");

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      readSeqRef.current += 1;
      mutSeqRef.current += 1;
    };
  }, []);

  const loadHaStatus = useCallback(
    async (silent = false, syncDraft = false) => {
      if (!admin) return null;
      const reqSeq = ++readSeqRef.current;
      if (!silent) setLoadingStatus(true);
      try {
        const next = await api.getHaStatus();
        if (!mountedRef.current || reqSeq !== readSeqRef.current) return null;
        setHaStatus(next);
        setInitialLoaded(true);
        setLoadError("");
        // Always rebuild from server config when locked (enabled) or explicitly requested
        // or while the local draft is untouched.
        if (syncDraft || next.config.enabled || !draftDirtyRef.current) {
          setDraft(buildInitialHaDraft(next, pool, gatewayNetwork));
          if (syncDraft || next.config.enabled) setDraftDirty(false);
        }
        return next;
      } catch (ex) {
        if (!mountedRef.current || reqSeq !== readSeqRef.current) return null;
        const msg = ex instanceof Error ? ex.message : String(ex);
        setLoadError(msg);
        if (!silent) flash("error", `读取高可用状态失败：${msg}`);
        return null;
      } finally {
        if (mountedRef.current && reqSeq === readSeqRef.current) {
          setLoadingStatus(false);
        }
      }
    },
    [admin, flash, gatewayNetwork, pool]
  );

  useEffect(() => {
    if (!admin) return;
    void loadHaStatus(true, false);
  }, [admin, loadHaStatus, pool?.pool_revision]);

  const haEnabled = isHaEnabled(haStatus);
  const haSaved = Boolean(haStatus?.config && haStatus.config.revision > 0);
  const statusKnown = initialLoaded && haStatus !== null;
  const standbyHolding = isHaStandbyHolding(haStatus);
  const showRecoveryDeactivate = needsActivationCleanup(haStatus, activationUncertain);

  const canSwitchback = useMemo(
    () => canSwitchbackToPrimary(haStatus, pool),
    [haStatus, pool]
  );
  const clusterBadge = useMemo(
    () => formatHaClusterBadge(haStatus, pool),
    [haStatus, pool]
  );
  const standbys = useMemo(() => getStandbyCandidates(pool), [pool]);
  const standbyIssue = useMemo(
    () => (haEnabled ? null : getStandbySelectionIssue(draft.standby_gateway_id, pool)),
    [haEnabled, draft.standby_gateway_id, pool]
  );
  const validationPreview = useMemo(() => validateHaDraft(draft, pool), [draft, pool]);

  // Clear stale preflight and drill reports whenever server pair/revision/mode changes.
  const serverConfigSig = haStatus
    ? `${haStatus.config.revision}|${haStatus.config.enabled ? 1 : 0}|${haStatus.config.standby_gateway_id || ""}`
    : "";
  useEffect(() => {
    if (!serverConfigSig) return;
    if (lastConfigSigRef.current && lastConfigSigRef.current !== serverConfigSig) {
      setPreflight(null);
      setDrillResult(null);
      setPendingHandoffFromId(null);
    }
    lastConfigSigRef.current = serverConfigSig;
  }, [serverConfigSig]);

  // Clear stale preflight/drill if the selected standby disappears from the pool.
  const standbyMissing = Boolean(standbyIssue?.missing);
  useEffect(() => {
    if (standbyMissing && !haEnabled) {
      setPreflight(null);
      setDrillResult(null);
    }
  }, [standbyMissing, haEnabled]);

  // Sync status & cleanup state back to GatewayPoolCard so active HA members stay guarded.
  useEffect(() => {
    onStatusSync?.(haStatus, activationUncertain);
  }, [haStatus, activationUncertain, onStatusSync]);

  // Confirm drain handoff once an online active peer actually holds VIPs.
  useEffect(() => {
    if (!pendingHandoffFromId) return;
    if (!haEnabled) {
      setPendingHandoffFromId(null);
      return;
    }
    const owner = getConfirmedActiveHaNode(haStatus);
    if (owner && owner.gateway_id !== pendingHandoffFromId) {
      setPendingHandoffFromId(null);
      flash("ok", `「${formatHaGatewayLabel(owner.gateway_id, pool)}」已确认接管浮动 VIP`);
    }
  }, [pendingHandoffFromId, haEnabled, haStatus, pool, flash]);

  // Keep Settings live during active HA, pending drain handoff, or uncertain activation cleanup.
  // GET /api/ha/status reads Panel's in-memory cache with zero remote polling on hot paths.
  useEffect(() => {
    if (!admin) return;
    if (!haEnabled && !pendingHandoffFromId && !showRecoveryDeactivate) return;
    const intervalMs = pendingHandoffFromId ? 1500 : 5000;
    const timer = window.setInterval(() => {
      void loadHaStatus(true, false);
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [admin, haEnabled, pendingHandoffFromId, showRecoveryDeactivate, loadHaStatus]);

  const anyBusy =
    saving ||
    runningPreflight ||
    activating ||
    deactivating ||
    switchingBack ||
    runningDrill ||
    nodeActionId !== null;

  const formDisabled = !statusKnown || haEnabled || anyBusy || showRecoveryDeactivate;

  const notifyAfterMutation = useCallback(
    async (nextStatus?: HAStatus | null) => {
      if (nextStatus && mountedRef.current) {
        readSeqRef.current += 1;
        setHaStatus(nextStatus);
        setInitialLoaded(true);
        setLoadError("");
      }
      announceHaChanged();
      await onHaChanged?.();
    },
    [onHaChanged]
  );

  const updateDraft = (updater: (prev: HaDraft) => HaDraft) => {
    if (!statusKnown || haEnabled) return;
    setDraft((prev) => updater(prev));
    setDraftDirty(true);
    setPreflight(null);
    setDrillResult(null);
    setFormErrors([]);
    setOpError("");
  };

  const updateBindingRow = (index: number, patch: Partial<VIPBinding>) => {
    updateDraft((prev) => ({
      ...prev,
      vip_bindings: prev.vip_bindings.map((row, idx) =>
        idx === index ? { ...row, ...patch } : row
      ),
    }));
  };

  const addBindingRow = () => {
    const hasTransit = draft.vip_bindings.some((v) => v.role === "transit");
    const nextRow: VIPBinding = hasTransit
      ? { role: "lan", iface: "eth0", vip_cidr: "" }
      : {
          role: "transit",
          iface:
            gatewayNetwork?.transit_iface && gatewayNetwork.transit_iface !== "auto"
              ? gatewayNetwork.transit_iface
              : "eth0.90",
          vip_cidr: "10.0.0.250/24",
        };
    updateDraft((prev) => ({
      ...prev,
      vip_bindings: [...prev.vip_bindings, nextRow],
    }));
  };

  const removeBindingRow = (index: number) => {
    if (draft.vip_bindings.length <= 1) return;
    updateDraft((prev) => ({
      ...prev,
      vip_bindings: prev.vip_bindings.filter((_, idx) => idx !== index),
    }));
  };

  const handleSaveConfig = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (anyBusy || haEnabled || !statusKnown || showRecoveryDeactivate) return;
    const checked = validateHaDraft(draft, pool);
    if (!checked.ok || !checked.payload) {
      setFormErrors(checked.errors);
      flash("error", checked.errors[0] || "请检查高可用配置表单");
      return;
    }
    const seq = ++mutSeqRef.current;
    setFormErrors([]);
    setOpError("");
    setPreflight(null);
    setDrillResult(null);
    setSaving(true);
    try {
      const res = await api.saveHaConfig(checked.payload);
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      setDraft(buildInitialHaDraft(res.status, pool, gatewayNetwork));
      setDraftDirty(false);
      setPreflight(null);
      setDrillResult(null);
      await notifyAfterMutation(res.status);
      flash("ok", "高可用配置已保存并下发至影子热备模式，接下来请运行 13 类预检");
    } catch (ex) {
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      const msg = ex instanceof Error ? ex.message : String(ex);
      setOpError(msg);
      flash("error", msg);
      // Partial sync may have persisted a newer revision on Panel; immediately refresh server state.
      void loadHaStatus(true, false);
      announceHaChanged();
    } finally {
      if (mountedRef.current && seq === mutSeqRef.current) setSaving(false);
    }
  };

  const handleRunPreflight = async () => {
    if (anyBusy || !statusKnown) return;
    if (draftDirty && !haEnabled) {
      flash("warn", "配置有未保存改动，请先点击「保存高可用配置」再运行预检");
      return;
    }
    if (standbyIssue && !haEnabled) {
      flash("warn", standbyIssue.label);
      return;
    }
    const seq = ++mutSeqRef.current;
    setOpError("");
    setRunningPreflight(true);
    try {
      const report = await api.runHaPreflight();
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      setPreflight(report);
      if (report.ok) {
        flash(
          report.summary.warn > 0 ? "warn" : "ok",
          report.summary.warn > 0
            ? `预检通过（${report.summary.pass} 通过 / ${report.summary.warn} 警告），可按需启用高可用`
            : `全部 ${report.summary.pass} 项检查通过，可立即启用高可用`
        );
      } else {
        flash(
          "error",
          `预检发现 ${report.summary.fail} 项失败，请按下方修复建议处理后重试`
        );
      }
      await loadHaStatus(true, false);
    } catch (ex) {
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      const msg = ex instanceof Error ? ex.message : String(ex);
      const attached = extractHaPreflightFromError(ex);
      if (attached) setPreflight(attached);
      setOpError(msg);
      flash("error", msg);
    } finally {
      if (mountedRef.current && seq === mutSeqRef.current) setRunningPreflight(false);
    }
  };

  const handleActivate = async () => {
    if (anyBusy || haEnabled || !statusKnown || showRecoveryDeactivate) return;
    if (draftDirty) {
      flash("warn", "请先保存当前高可用配置后再启用");
      return;
    }
    if (standbyIssue) {
      flash("warn", standbyIssue.label);
      return;
    }
    const seq = ++mutSeqRef.current;
    const activeStandbyId = haStatus?.config?.standby_gateway_id || draft.standby_gateway_id;
    setOpError("");
    setDrillResult(null);
    setActivating(true);
    onActivatingChange?.(true, activeStandbyId);
    try {
      const res = await api.activateHa();
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      setConfirmDeactivate(false);
      setActivationUncertain(false);
      setDrillResult(null);
      setDraft(buildInitialHaDraft(res.status, pool, gatewayNetwork));
      setDraftDirty(false);
      await notifyAfterMutation(res.status);
      const owner = getConfirmedActiveHaNode(res.status);
      flash(
        "ok",
        owner
          ? `双机高可用已启用，「${formatHaGatewayLabel(owner.gateway_id, pool)}」已确认接管浮动 VIP`
          : "双机高可用已启用，正在确认主网关浮动 VIP 绑定状态"
      );
    } catch (ex) {
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      const msg = ex instanceof Error ? ex.message : String(ex);
      const attached = extractHaPreflightFromError(ex);
      if (attached) {
        setPreflight(attached);
      } else {
        // Activation failed past preflight: cleanup on one or both agents may be uncertain.
        setActivationUncertain(true);
      }
      setOpError(msg);
      flash("error", msg);
      await loadHaStatus(true, false);
      announceHaChanged();
    } finally {
      if (mountedRef.current && seq === mutSeqRef.current) {
        setActivating(false);
      }
      onActivatingChange?.(false);
    }
  };

  const handleDeactivate = async (isRecovery = false) => {
    if (anyBusy || !haSaved || (!haEnabled && !showRecoveryDeactivate && !isRecovery)) return;
    const seq = ++mutSeqRef.current;
    setOpError("");
    setDeactivating(true);
    try {
      const res = await api.deactivateHa();
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      setConfirmDeactivate(false);
      setPendingHandoffFromId(null);
      setDrillResult(null);
      setPreflight(null);
      await notifyAfterMutation(res.status);
      const fresh = (await loadHaStatus(true, true)) ?? res.status;
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      if (isDeactivationConfirmed(fresh)) {
        setActivationUncertain(false);
        flash("ok", "已停用高可用，两端均已确认释放浮动 VIP 并退回影子热备");
      } else {
        setActivationUncertain(true);
        const warnMsg =
          "已下发停用指令，但尚未确认两端全部释放浮动 VIP，请检查节点连接后点击「重试停用并释放 VIP」";
        setOpError(warnMsg);
        flash("warn", warnMsg);
      }
    } catch (ex) {
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      const msg = ex instanceof Error ? ex.message : String(ex);
      setActivationUncertain(true);
      setOpError(msg);
      flash("error", msg);
      void loadHaStatus(true, false);
      announceHaChanged();
    } finally {
      if (mountedRef.current && seq === mutSeqRef.current) setDeactivating(false);
    }
  };

  const handleSwitchback = async () => {
    if (anyBusy || !canSwitchback) return;
    const seq = ++mutSeqRef.current;
    setOpError("");
    setSwitchingBack(true);
    try {
      const res = await api.switchbackHa();
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      setPendingHandoffFromId(null);
      await notifyAfterMutation(res.status);
      const owner = getConfirmedActiveHaNode(res.status);
      flash(
        owner?.gateway_id === PRIMARY_GATEWAY_ID ? "ok" : "warn",
        owner?.gateway_id === PRIMARY_GATEWAY_ID
          ? "已将浮动 VIP 安全切回主网关"
          : "已发送切回主节点指令，正在确认主网关重新接管 VIP..."
      );
    } catch (ex) {
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      const msg = ex instanceof Error ? ex.message : String(ex);
      setOpError(msg);
      flash("error", msg);
      void loadHaStatus(true, false);
    } finally {
      if (mountedRef.current && seq === mutSeqRef.current) setSwitchingBack(false);
    }
  };

  const handleFailoverDrill = async () => {
    if (anyBusy || !haEnabled) return;
    const seq = ++mutSeqRef.current;
    setOpError("");
    // Always clear any earlier drill card before retrying so a failed retry cannot leave stale green state.
    setDrillResult(null);
    setRunningDrill(true);
    try {
      const res = await api.runHaFailoverTest({ revert_after_verify: true });
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      setDrillResult(res);
      if (res.ok && res.drill_passed) {
        flash(
          "ok",
          `切换演练通过（切备 ${res.failover_ms} ms · 回切 ${res.switchback_ms} ms）`
        );
      } else {
        flash(
          "error",
          `切换演练未通过：${res.error || "请检查节点健康状态与 DNS 响应"}`
        );
      }
      await loadHaStatus(true, false);
      announceHaChanged();
      await onHaChanged?.();
    } catch (ex) {
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      const msg = ex instanceof Error ? ex.message : String(ex);
      setOpError(msg);
      flash("error", msg);
      void loadHaStatus(true, false);
    } finally {
      if (mountedRef.current && seq === mutSeqRef.current) setRunningDrill(false);
    }
  };

  const handleNodeDrainOrResume = async (gatewayId: string, drained: boolean) => {
    if (anyBusy || !haEnabled) return;
    const seq = ++mutSeqRef.current;
    setOpError("");
    setNodeActionId(gatewayId);
    try {
      const res = drained ? await api.resumeHa(gatewayId) : await api.drainHa(gatewayId);
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      await notifyAfterMutation(res.status);
      const label = formatHaGatewayLabel(gatewayId, pool);
      if (drained) {
        setPendingHandoffFromId((prev) => (prev === gatewayId ? null : prev));
        flash("ok", `「${label}」已恢复参与高可用选举`);
      } else {
        const owner = getConfirmedActiveHaNode(res.status);
        if (owner && owner.gateway_id !== gatewayId) {
          setPendingHandoffFromId(null);
          flash(
            "ok",
            `「${label}」已进入维护排空，虚拟地址已由「${formatHaGatewayLabel(owner.gateway_id, pool)}」接管`
          );
        } else {
          setPendingHandoffFromId(gatewayId);
          flash("warn", "已发送维护排空指令，正在等待备用节点接管...");
        }
      }
    } catch (ex) {
      if (!mountedRef.current || seq !== mutSeqRef.current) return;
      const msg = ex instanceof Error ? ex.message : String(ex);
      setOpError(msg);
      flash("error", msg);
      void loadHaStatus(true, false);
    } finally {
      if (mountedRef.current && seq === mutSeqRef.current) setNodeActionId(null);
    }
  };

  const drainedNode = useMemo(
    () => haStatus?.gateways.find((g) => g.state === "maintenance_drain") ?? null,
    [haStatus]
  );

  const clusterNodes = haStatus?.gateways ?? [];
  const showStandbySelect = !haEnabled && (standbys.length > 1 || Boolean(standbyIssue));

  return (
    <div className="space-y-2.5 pt-2" data-testid="ha-cluster-panel">
      {/* Header Eyebrow */}
      <div className="pg-v3-eyebrow">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="inline-flex items-center gap-1.5" style={{ color: "var(--text-primary)" }}>
            <Shield size={13} style={{ color: "var(--accent)" }} />
            双机高可用（浮动 VIP）
          </span>
          <span
            data-testid="ha-cluster-badge"
            className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold whitespace-nowrap"
            style={{ background: clusterBadge.bg, color: clusterBadge.fg }}
            title={clusterBadge.detail}
          >
            <span className={`pg-status-dot ${clusterBadge.dotClass}`} />
            {statusKnown ? clusterBadge.label : "读取中..."}
          </span>
        </div>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            className="pg-text-btn"
            disabled={loadingStatus || anyBusy}
            onClick={() => void loadHaStatus(false, false)}
          >
            <RefreshCw size={12} className={loadingStatus ? "animate-spin" : ""} />
            刷新高可用状态
          </button>
        </div>
      </div>

      {/* Main Matrix Container (single flat L2 border surface) */}
      <div className="pg-matrix-box">
        {/* Per-Node Compact Status Pills Strip */}
        {clusterNodes.length > 0 && (
          <div
            className="px-4 py-3 space-y-2"
            style={{ background: "var(--surface-2)", borderBottom: "1px solid var(--border)" }}
            data-testid="ha-node-status-strip"
          >
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
              {clusterNodes.map((node) => {
                const isPrimary = node.gateway_id === PRIMARY_GATEWAY_ID;
                const name = formatHaGatewayLabel(node.gateway_id, pool);
                const boundCount = (node.vip_bindings || []).filter((v) => v.bound).length;
                const totalVips = Math.max(
                  node.vip_bindings?.length || 0,
                  haStatus?.config.vip_bindings.length || 0
                );
                const isDrained = node.state === "maintenance_drain";
                const isNodeBusy = nodeActionId === node.gateway_id;
                const stateTone =
                  !node.online
                    ? { bg: "var(--critical-soft)", fg: "var(--critical-ink)", dot: "pg-status-dot-error" }
                    : node.state === "active"
                    ? { bg: "var(--good-soft)", fg: "var(--good-ink)", dot: "pg-status-dot-good" }
                    : isDrained || !node.local_healthy || !node.witness_ok
                    ? { bg: "var(--warning-soft)", fg: "var(--warning-ink)", dot: "pg-status-dot-warn" }
                    : { bg: "var(--chip)", fg: "var(--text-secondary)", dot: "pg-status-dot-good" };

                return (
                  <div
                    key={node.gateway_id}
                    data-testid={`ha-node-pill-${node.gateway_id}`}
                    className="rounded-lg px-3 py-2.5 flex items-center justify-between gap-2 flex-wrap"
                    style={{ background: "var(--surface-1)" }}
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className={`pg-status-dot ${stateTone.dot}`} />
                        <span className="text-xs font-semibold" style={{ color: "var(--text-primary)" }}>
                          {name}
                        </span>
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                          style={
                            isPrimary
                              ? { background: "var(--accent-soft)", color: "var(--accent)" }
                              : { background: "var(--chip)", color: "var(--text-secondary)" }
                          }
                        >
                          {isPrimary ? "主网关" : "备用网关"}
                        </span>
                        <span
                          className="px-1.5 py-0.5 rounded-full text-[10.5px] font-semibold"
                          style={{ background: stateTone.bg, color: stateTone.fg }}
                        >
                          {node.online ? formatHaStateLabel(node.state) : "节点离线"}
                        </span>
                      </div>
                      <div
                        className="flex items-center gap-2 flex-wrap text-[11px] tabular-nums"
                        style={{ color: "var(--text-muted)" }}
                      >
                        <span
                          style={{
                            color: node.online && node.witness_ok ? "var(--good-ink)" : "var(--warning-ink)",
                          }}
                        >
                          {node.online
                            ? node.witness_ok
                              ? "仲裁正常"
                              : "仲裁异常"
                            : "控制通道离线"}
                        </span>
                        <span>·</span>
                        <span>
                          已绑定 {boundCount}/{totalVips} VIP
                        </span>
                        {node.online && node.reload_hold && (
                          <>
                            <span>·</span>
                            <span style={{ color: "var(--accent)" }}>热重载保护中</span>
                          </>
                        )}
                      </div>
                    </div>

                    {haEnabled && node.online && (
                      <button
                        type="button"
                        data-testid={`ha-node-${isDrained ? "resume" : "drain"}-${node.gateway_id}`}
                        className="pp-btn !h-[26px] !px-2.5 !text-[11px] shrink-0"
                        disabled={anyBusy}
                        onClick={() => void handleNodeDrainOrResume(node.gateway_id, isDrained)}
                      >
                        {isNodeBusy ? (
                          <Loader2 size={11} className="animate-spin" />
                        ) : isDrained ? (
                          <Play size={11} />
                        ) : (
                          <PauseCircle size={11} />
                        )}
                        {isDrained ? "恢复参与" : "维护排空"}
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Pending Drain Handoff Strip */}
        {pendingHandoffFromId && haEnabled && (
          <div
            className="px-4 py-2.5 flex items-center justify-between gap-2 flex-wrap text-xs"
            data-testid="ha-pending-handoff-strip"
            style={{
              background: "var(--warning-soft)",
              color: "var(--warning-ink)",
              borderBottom: "1px solid var(--grid)",
            }}
          >
            <div className="flex items-center gap-2 min-w-0">
              <Loader2 size={13} className="animate-spin shrink-0" />
              <span className="font-medium">
                已发送维护排空指令，正在等待对端节点确认接管浮动 VIP...
              </span>
            </div>
            <button
              type="button"
              className="pp-btn !h-[24px] !px-2 !text-[11px] shrink-0"
              disabled={loadingStatus}
              onClick={() => void loadHaStatus(false, false)}
            >
              立即检查
            </button>
          </div>
        )}

        {/* Recovery Deactivate Strip when Activation Cleanup is Uncertain or Lingering VIPs Remain */}
        {showRecoveryDeactivate && (
          <div
            className="px-4 py-3 flex items-start justify-between gap-3 flex-wrap text-xs"
            data-testid="ha-recovery-deactivate-strip"
            style={{
              background: "var(--critical-soft)",
              color: "var(--critical-ink)",
              borderBottom: "1px solid var(--grid)",
            }}
          >
            <div className="flex items-start gap-2 min-w-0 flex-1">
              <AlertTriangle size={14} className="shrink-0 mt-0.5" />
              <div className="space-y-0.5 min-w-0">
                <div className="font-semibold">
                  检测到高可用启用未完成或网关仍持有虚拟地址，请先确认两端释放后再重新配置或启用
                </div>
                <div className="text-[11px] opacity-90">
                  点击右侧按钮将向主备节点重新下发停用指令，并核验两端均已退回影子热备且虚拟地址绑定数为 0。
                </div>
              </div>
            </div>
            <button
              type="button"
              data-testid="ha-recovery-deactivate-btn"
              className="pp-btn pp-btn-danger !h-[28px] !px-3 !text-[11.5px] shrink-0"
              disabled={anyBusy}
              onClick={() => void handleDeactivate(true)}
            >
              {deactivating ? (
                <Loader2 size={12} className="animate-spin" />
              ) : (
                <Power size={12} />
              )}
              重试停用并释放 VIP
            </button>
          </div>
        )}

        {/* Explicit Chinese Cause & Recovery Strip for Degraded / Drained / Flap-Damped / Errors */}
        {(haStatus?.degraded || haStatus?.flap_damped || loadError || opError) && (
          <div
            className="px-4 py-2.5 flex items-start justify-between gap-3 flex-wrap text-xs"
            data-testid="ha-alert-strip"
            style={{
              background:
                loadError || opError || (haStatus?.degraded && !getConfirmedActiveHaNode(haStatus))
                  ? "var(--critical-soft)"
                  : "var(--warning-soft)",
              color:
                loadError || opError || (haStatus?.degraded && !getConfirmedActiveHaNode(haStatus))
                  ? "var(--critical-ink)"
                  : "var(--warning-ink)",
              borderBottom: "1px solid var(--grid)",
            }}
          >
            <div className="flex items-start gap-2 min-w-0 flex-1">
              <AlertTriangle size={14} className="shrink-0 mt-0.5" />
              <div className="space-y-0.5 min-w-0">
                <div className="font-semibold break-words">
                  {opError ||
                    loadError ||
                    haStatus?.degraded_reason ||
                    "近期主备切换较频繁，已进入防抖保护期（暂停自动抢回）"}
                </div>
                {haStatus?.flap_damped && haStatus?.degraded && (
                  <div className="text-[11px] opacity-90">
                    同时处于切换防抖保护期：已暂停自动抢回，但紧急接管与手动切回仍可用。
                  </div>
                )}
              </div>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              {!statusKnown && loadError && (
                <button
                  type="button"
                  className="pp-btn !h-[26px] !px-2.5 !text-[11px]"
                  disabled={loadingStatus}
                  onClick={() => void loadHaStatus(false, true)}
                >
                  <RefreshCw size={11} className={loadingStatus ? "animate-spin" : ""} /> 重试读取
                </button>
              )}
              {drainedNode && haEnabled && (
                <button
                  type="button"
                  className="pp-btn !h-[26px] !px-2.5 !text-[11px]"
                  disabled={anyBusy}
                  onClick={() => void handleNodeDrainOrResume(drainedNode.gateway_id, true)}
                >
                  <Play size={11} /> 恢复「{formatHaGatewayLabel(drainedNode.gateway_id, pool)}」
                </button>
              )}
              {canSwitchback && (
                <button
                  type="button"
                  className="pp-btn !h-[26px] !px-2.5 !text-[11px]"
                  disabled={anyBusy}
                  onClick={() => void handleSwitchback()}
                >
                  <RotateCcw size={11} /> 切回主节点
                </button>
              )}
              {haSaved && !showRecoveryDeactivate && !standbyIssue && (
                <button
                  type="button"
                  className="pp-btn !h-[26px] !px-2.5 !text-[11px]"
                  disabled={anyBusy || (draftDirty && !haEnabled)}
                  onClick={() => void handleRunPreflight()}
                >
                  <ShieldCheck size={11} /> 重新预检
                </button>
              )}
            </div>
          </div>
        )}

        {/* Essential Configuration Form */}
        <form onSubmit={handleSaveConfig} className="p-4 space-y-3.5 text-xs">
          {!statusKnown && (
            <div
              className="rounded-lg px-3 py-2 flex items-center gap-2 text-[11.5px]"
              data-testid="ha-loading-notice"
              style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
            >
              <Loader2 size={12} className="animate-spin shrink-0" />
              <span>正在读取当前集群高可用配置与节点状态，完成前已暂缓编辑...</span>
            </div>
          )}

          {haEnabled && (
            <div
              className="rounded-lg px-3 py-2 flex items-center justify-between gap-2 text-[11.5px]"
              data-testid="ha-locked-notice"
              style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
            >
              <span>停用高可用后可修改配置。常规热重载期间会自动保持浮动 VIP 不切换。</span>
            </div>
          )}

          {/* Standby Node Selector (shown when > 1 standby exists OR when saved/selected standby is missing/unavailable) */}
          {showStandbySelect && (
            <div className="space-y-1.5">
              <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                参与高可用的备用网关
              </label>
              <select
                className="pp-input w-full sm:max-w-sm"
                data-testid="ha-standby-select"
                disabled={formDisabled}
                value={draft.standby_gateway_id}
                onChange={(e) =>
                  updateDraft((prev) => ({ ...prev, standby_gateway_id: e.target.value }))
                }
              >
                {standbyIssue?.missing && draft.standby_gateway_id && (
                  <option value={draft.standby_gateway_id} disabled>
                    已移除的备用网关（请重新选择）
                  </option>
                )}
                {!draft.standby_gateway_id && (
                  <option value="" disabled>
                    请选择可用备用网关...
                  </option>
                )}
                {standbys.map((gw) => (
                  <option key={gw.id} value={gw.id} disabled={!gw.enabled || gw.maintenance}>
                    {gw.name}
                    {!gw.enabled ? "（已停用）" : gw.maintenance ? "（维护中）" : ""}
                  </option>
                ))}
              </select>
              {standbyIssue && (
                <div
                  data-testid="ha-standby-missing-warning"
                  className="text-[11px] flex items-start gap-1.5"
                  style={{ color: "var(--critical-ink)" }}
                >
                  <AlertTriangle size={12} className="shrink-0 mt-0.5" />
                  <span>{standbyIssue.label}</span>
                </div>
              )}
            </div>
          )}

          {/* Multi-NIC Floating VIP Bindings */}
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div>
                <div className="font-semibold" style={{ color: "var(--text-primary)" }}>
                  多网卡浮动 VIP 组
                </div>
                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  同一选举组原子接管或释放全部网卡 VIP，避免双网卡场景下 LAN DNS 与中转路由分裂在不同宿主机。
                </div>
              </div>
              {!haEnabled && (
                <button
                  type="button"
                  className="pp-btn !h-[26px] !px-2.5 !text-[11px] shrink-0"
                  data-testid="ha-add-vip-btn"
                  disabled={formDisabled}
                  onClick={addBindingRow}
                >
                  <Plus size={12} /> 添加网卡 VIP
                </button>
              )}
            </div>

            <div className="space-y-2">
              {draft.vip_bindings.map((row, idx) => (
                <div
                  key={idx}
                  data-testid={`ha-vip-row-${idx}`}
                  className="grid grid-cols-1 sm:grid-cols-[minmax(150px,1.05fr)_minmax(110px,0.75fr)_minmax(160px,1.1fr)_auto] gap-2 items-center rounded-lg p-2.5"
                  style={{ background: "var(--surface-2)" }}
                >
                  <select
                    aria-label={`第 ${idx + 1} 条 VIP 角色`}
                    className="pp-input w-full text-xs"
                    disabled={formDisabled}
                    value={row.role}
                    onChange={(e) =>
                      updateBindingRow(idx, {
                        role: e.target.value === "transit" ? "transit" : "lan",
                      })
                    }
                  >
                    <option value="lan">LAN（DNS / 旁路由）</option>
                    <option value="transit">Transit（中转透明代理）</option>
                  </select>

                  <input
                    type="text"
                    aria-label={`第 ${idx + 1} 条网卡名称`}
                    className="pp-input w-full mono text-xs"
                    placeholder={row.role === "transit" ? "eth0.90" : "eth0"}
                    disabled={formDisabled}
                    value={row.iface}
                    onChange={(e) => updateBindingRow(idx, { iface: e.target.value })}
                  />

                  <input
                    type="text"
                    aria-label={`第 ${idx + 1} 条浮动 VIP CIDR`}
                    className="pp-input w-full mono text-xs"
                    placeholder={row.role === "transit" ? "10.0.0.250/24" : "192.168.1.250/24"}
                    disabled={formDisabled}
                    value={row.vip_cidr}
                    onChange={(e) => updateBindingRow(idx, { vip_cidr: e.target.value })}
                  />

                  <button
                    type="button"
                    aria-label={`删除第 ${idx + 1} 条 VIP`}
                    className="pg-text-btn justify-center"
                    style={{
                      color:
                        draft.vip_bindings.length > 1 && !formDisabled
                          ? "var(--critical-ink)"
                          : "var(--text-muted)",
                    }}
                    disabled={formDisabled || draft.vip_bindings.length <= 1}
                    onClick={() => removeBindingRow(idx)}
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* Witness Router IPs */}
          <div className="space-y-1">
            <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
              仲裁主路由 IP（降低脑裂风险）
            </label>
            <input
              type="text"
              data-testid="ha-witness-input"
              className="pp-input w-full mono"
              placeholder="例如：192.168.1.1 或 192.168.1.1, 10.0.0.1"
              disabled={formDisabled}
              value={draft.witness_ips_text}
              onChange={(e) =>
                updateDraft((prev) => ({ ...prev, witness_ips_text: e.target.value }))
              }
            />
            <div className="text-[11px] leading-snug" style={{ color: "var(--text-muted)" }}>
              用于确认网关与主路由二层连通以降低脑裂风险；留空将停用仲裁检查（不建议在生产环境留空）。
            </div>
            {validationPreview.warnings.length > 0 && (
              <div className="text-[11px]" style={{ color: "var(--warning-ink)" }}>
                {validationPreview.warnings[0]}
              </div>
            )}
          </div>

          {/* Collapsed Advanced Protocol Knobs */}
          <div style={{ borderTop: "1px solid var(--grid)" }} className="pt-2.5">
            <button
              type="button"
              data-testid="ha-advanced-toggle"
              aria-expanded={showAdvanced}
              className="pg-text-btn !px-1 w-full justify-between"
              onClick={() => setShowAdvanced((prev) => !prev)}
            >
              <span className="inline-flex items-center gap-1.5 font-medium" style={{ color: "var(--text-secondary)" }}>
                {showAdvanced ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                高级协议参数
              </span>
              <span className="text-[11px] mono" style={{ color: "var(--text-muted)" }}>
                UDP {draft.heartbeat_port || "5394"} · {draft.advertise_interval_ms || "1000"}/
                {draft.dead_interval_ms || "3000"} ms ·{" "}
                {draft.preempt ? `延迟 ${draft.preempt_delay_sec}s 抢回` : "不自动抢回"}
              </span>
            </button>

            <SmoothCollapse open={showAdvanced}>
              <div className="pg-disclosure-tray mt-2 rounded-lg space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                      心跳 UDP 端口
                    </label>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      className="pp-input w-full mono"
                      disabled={formDisabled}
                      value={draft.heartbeat_port}
                      onChange={(e) =>
                        updateDraft((prev) => ({ ...prev, heartbeat_port: e.target.value }))
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                      心跳间隔（ms）
                    </label>
                    <input
                      type="number"
                      min={250}
                      max={5000}
                      className="pp-input w-full mono"
                      disabled={formDisabled}
                      value={draft.advertise_interval_ms}
                      onChange={(e) =>
                        updateDraft((prev) => ({ ...prev, advertise_interval_ms: e.target.value }))
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                      超时判定（ms）
                    </label>
                    <input
                      type="number"
                      min={1000}
                      max={30000}
                      className="pp-input w-full mono"
                      disabled={formDisabled}
                      value={draft.dead_interval_ms}
                      onChange={(e) =>
                        updateDraft((prev) => ({ ...prev, dead_interval_ms: e.target.value }))
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                      热重载保护（秒）
                    </label>
                    <input
                      type="number"
                      min={3}
                      max={15}
                      className="pp-input w-full mono"
                      disabled={formDisabled}
                      value={draft.reload_hold_sec}
                      onChange={(e) =>
                        updateDraft((prev) => ({ ...prev, reload_hold_sec: e.target.value }))
                      }
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                  <label
                    className="inline-flex items-center gap-2 cursor-pointer select-none"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    <input
                      type="checkbox"
                      disabled={formDisabled}
                      checked={draft.preempt}
                      onChange={(e) =>
                        updateDraft((prev) => ({ ...prev, preempt: e.target.checked }))
                      }
                    />
                    <span>主节点恢复后自动抢回 VIP（默认关闭：不自动抢回，推荐）</span>
                  </label>

                  {draft.preempt && (
                    <label className="inline-flex items-center gap-2" style={{ color: "var(--text-secondary)" }}>
                      <span>抢回等待</span>
                      <input
                        type="number"
                        min={10}
                        max={3600}
                        className="pp-input w-24 mono"
                        disabled={formDisabled}
                        value={draft.preempt_delay_sec}
                        onChange={(e) =>
                          updateDraft((prev) => ({ ...prev, preempt_delay_sec: e.target.value }))
                        }
                      />
                      <span>秒</span>
                    </label>
                  )}
                </div>
              </div>
            </SmoothCollapse>
          </div>

          {/* Client Validation Errors */}
          {formErrors.length > 0 && (
            <div
              className="rounded-lg px-3 py-2 space-y-1 text-[11.5px]"
              style={{ background: "var(--critical-soft)", color: "var(--critical-ink)" }}
            >
              {formErrors.map((errText, idx) => (
                <div key={idx} className="flex items-start gap-1.5">
                  <AlertTriangle size={13} className="shrink-0 mt-0.5" />
                  <span>{errText}</span>
                </div>
              ))}
            </div>
          )}

          {/* Guided Action Bar */}
          <div
            className="pt-3 flex flex-wrap items-center justify-between gap-2"
            style={{ borderTop: "1px solid var(--grid)" }}
            data-testid="ha-action-bar"
          >
            {!haEnabled ? (
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="submit"
                  data-testid="ha-save-config-btn"
                  className="pp-btn text-xs"
                  disabled={formDisabled}
                  title={
                    showRecoveryDeactivate
                      ? "请先点击「重试停用并释放 VIP」确认两端释放地址后再修改配置"
                      : undefined
                  }
                >
                  {saving ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                  保存高可用配置
                </button>
                <button
                  type="button"
                  data-testid="ha-preflight-btn"
                  className="pp-btn text-xs"
                  disabled={
                    anyBusy ||
                    !statusKnown ||
                    !haSaved ||
                    draftDirty ||
                    Boolean(standbyIssue) ||
                    showRecoveryDeactivate
                  }
                  title={
                    showRecoveryDeactivate
                      ? "请先点击「重试停用并释放 VIP」确认两端释放地址"
                      : standbyIssue
                      ? standbyIssue.label
                      : !haSaved || draftDirty
                      ? "请先保存高可用配置后再运行预检"
                      : "只读检查两端权限、网卡、地址冲突、心跳、仲裁与配置一致性（13 类预检项）"
                  }
                  onClick={() => void handleRunPreflight()}
                >
                  {runningPreflight ? (
                    <Loader2 size={13} className="animate-spin" />
                  ) : (
                    <ShieldCheck size={13} />
                  )}
                  运行预检 (13 类)
                </button>
                <button
                  type="button"
                  data-testid="ha-activate-btn"
                  className="pp-btn pp-btn-primary text-xs"
                  disabled={
                    anyBusy ||
                    !statusKnown ||
                    !haSaved ||
                    draftDirty ||
                    Boolean(standbyIssue) ||
                    showRecoveryDeactivate
                  }
                  title={
                    showRecoveryDeactivate
                      ? "请先点击「重试停用并释放 VIP」确认两端释放地址后再启用"
                      : standbyIssue
                      ? standbyIssue.label
                      : !haSaved || draftDirty
                      ? "请先保存高可用配置并运行预检"
                      : "在两端原子激活高可用选举并由主网关接管浮动 VIP"
                  }
                  onClick={() => void handleActivate()}
                >
                  {activating ? (
                    <Loader2 size={13} className="animate-spin" />
                  ) : (
                    <Power size={13} />
                  )}
                  启用高可用
                </button>
              </div>
            ) : (
              <div className="flex flex-wrap items-center justify-between gap-2 w-full">
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    data-testid="ha-drill-btn"
                    className="pp-btn pp-btn-primary text-xs"
                    disabled={anyBusy || standbyHolding}
                    title={
                      standbyHolding
                        ? "请先将 VIP 切回主节点后再执行切换演练"
                        : "模拟主节点交接至备用节点，验证 VIP DNS 与核心连通后自动切回主节点"
                    }
                    onClick={() => void handleFailoverDrill()}
                  >
                    {runningDrill ? (
                      <Loader2 size={13} className="animate-spin" />
                    ) : (
                      <ArrowLeftRight size={13} />
                    )}
                    {runningDrill ? "演练中..." : "切换演练"}
                  </button>

                  <button
                    type="button"
                    data-testid="ha-switchback-btn"
                    className="pp-btn text-xs"
                    style={
                      canSwitchback
                        ? { borderColor: "var(--accent)", color: "var(--accent)" }
                        : undefined
                    }
                    disabled={anyBusy || !canSwitchback}
                    title={
                      !standbyHolding
                        ? "当前未确认由备用网关承载浮动 VIP"
                        : canSwitchback
                        ? "将浮动 VIP 安全切回主网关"
                        : "需要主网关在线、处于热备待命、健康与仲裁正常且配置与 DNS 已同步"
                    }
                    onClick={() => void handleSwitchback()}
                  >
                    {switchingBack ? (
                      <Loader2 size={13} className="animate-spin" />
                    ) : (
                      <RotateCcw size={13} />
                    )}
                    切回主节点
                  </button>

                  <button
                    type="button"
                    className="pp-btn text-xs"
                    disabled={anyBusy}
                    onClick={() => void handleRunPreflight()}
                  >
                    {runningPreflight ? (
                      <Loader2 size={13} className="animate-spin" />
                    ) : (
                      <ShieldCheck size={13} />
                    )}
                    运行预检 (13 类)
                  </button>
                </div>

                <div className="flex items-center gap-1.5">
                  {confirmDeactivate ? (
                    <>
                      <button
                        type="button"
                        data-testid="ha-confirm-deactivate-btn"
                        className="pp-btn pp-btn-danger text-xs"
                        disabled={anyBusy}
                        onClick={() => void handleDeactivate(false)}
                      >
                        {deactivating ? (
                          <Loader2 size={13} className="animate-spin" />
                        ) : (
                          "确认停用高可用"
                        )}
                      </button>
                      <button
                        type="button"
                        className="pg-text-btn"
                        disabled={anyBusy}
                        onClick={() => setConfirmDeactivate(false)}
                      >
                        取消
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      data-testid="ha-deactivate-btn"
                      className="pp-btn text-xs"
                      style={{ color: "var(--critical-ink)" }}
                      disabled={anyBusy}
                      onClick={() => setConfirmDeactivate(true)}
                    >
                      <Power size={13} /> 停用高可用
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>
        </form>

        {/* Failover Drill Result Card */}
        {drillResult && (
          <div
            data-testid="ha-drill-result"
            className="px-4 py-3.5 space-y-2.5 text-xs"
            style={{
              background: drillResult.drill_passed ? "var(--good-soft)" : "var(--critical-soft)",
              borderTop: "1px solid var(--border)",
              color: drillResult.drill_passed ? "var(--good-ink)" : "var(--critical-ink)",
            }}
          >
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-2 flex-wrap">
                {drillResult.drill_passed ? (
                  <CheckCircle2 size={15} className="shrink-0" />
                ) : (
                  <AlertTriangle size={15} className="shrink-0" />
                )}
                <span className="font-semibold">
                  {drillResult.drill_passed ? "可控切换演练通过" : "可控切换演练未通过"}
                </span>
                <span
                  className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold"
                  style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
                >
                  {drillResult.reverted ? "已自动切回主节点" : "未自动切回主节点"}
                </span>
              </div>
              <button
                type="button"
                className="pg-text-btn !h-[22px] !px-1.5"
                aria-label="关闭演练结果"
                onClick={() => setDrillResult(null)}
              >
                <X size={13} />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <div
                className="rounded-lg px-3 py-2 flex items-center justify-between gap-2"
                style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
              >
                <span className="inline-flex items-center gap-1.5" style={{ color: "var(--text-secondary)" }}>
                  <Activity size={12} style={{ color: "var(--accent)" }} />
                  主 → 备接管耗时
                </span>
                <span className="mono font-semibold tabular-nums">
                  {drillResult.failover_ms} ms
                </span>
              </div>
              <div
                className="rounded-lg px-3 py-2 flex items-center justify-between gap-2"
                style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
              >
                <span className="inline-flex items-center gap-1.5" style={{ color: "var(--text-secondary)" }}>
                  <RotateCcw size={12} style={{ color: "var(--good)" }} />
                  备 → 主切回耗时
                </span>
                <span className="mono font-semibold tabular-nums">
                  {drillResult.switchback_ms} ms
                </span>
              </div>
            </div>

            {drillResult.error && (
              <div className="text-[11.5px] font-medium break-words">
                失败原因：{drillResult.error}
              </div>
            )}
          </div>
        )}

        {/* Structured Preflight Report Panel */}
        {preflight && (
          <div
            data-testid="ha-preflight-report"
            className="px-4 py-3.5 space-y-3 text-xs"
            style={{
              background: "var(--surface-2)",
              borderTop: "1px solid var(--border)",
            }}
          >
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-2 flex-wrap">
                <StatusBadge
                  state={
                    preflight.summary.fail > 0
                      ? "error"
                      : preflight.summary.warn > 0
                      ? "warn"
                      : "ok"
                  }
                  label={
                    preflight.summary.fail > 0
                      ? "预检未通过"
                      : preflight.ready_to_activate
                      ? "预检就绪 · 可启用高可用"
                      : "预检通过"
                  }
                />
                <span className="text-[11px] tabular-nums" style={{ color: "var(--text-secondary)" }}>
                  通过 {preflight.summary.pass} · 警告 {preflight.summary.warn} · 失败{" "}
                  {preflight.summary.fail}
                </span>
                {preflight.checked_at && (
                  <span className="text-[11px] mono" style={{ color: "var(--text-muted)" }}>
                    {formatCheckTime(preflight.checked_at)}
                  </span>
                )}
              </div>
              <button
                type="button"
                className="pg-text-btn !h-[22px] !px-1.5"
                aria-label="收起预检报告"
                onClick={() => setPreflight(null)}
              >
                <X size={13} />
              </button>
            </div>

            <div className="space-y-1" data-testid="ha-preflight-check-list">
              {preflight.checks.map((chk, idx) => {
                const statusMeta = formatPreflightStatusMeta(chk.status);
                const gwTag = formatHaGatewayLabel(chk.gateway_id, pool);
                const remediationText = formatHaCheckRemediation(chk);
                return (
                  <div
                    key={`${chk.code}-${chk.gateway_id || "cluster"}-${idx}`}
                    className="rounded-lg px-3 py-1.5 space-y-0.5"
                    style={{ background: "var(--surface-1)" }}
                  >
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <div className="flex items-center gap-2 min-w-0 flex-wrap">
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-semibold shrink-0"
                          style={
                            chk.gateway_id === PRIMARY_GATEWAY_ID
                              ? { background: "var(--accent-soft)", color: "var(--accent)" }
                              : { background: "var(--chip)", color: "var(--text-secondary)" }
                          }
                        >
                          {gwTag}
                        </span>
                        <span className="font-medium break-words" style={{ color: "var(--text-primary)" }}>
                          {chk.summary}
                        </span>
                      </div>
                      <span
                        className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold shrink-0"
                        style={{ background: statusMeta.bg, color: statusMeta.fg }}
                      >
                        {statusMeta.label}
                      </span>
                    </div>
                    {chk.status !== "pass" && remediationText && (
                      <div
                        className="text-[11px] leading-relaxed pl-0.5"
                        style={{
                          color:
                            chk.status === "fail"
                              ? "var(--critical-ink)"
                              : "var(--warning-ink)",
                        }}
                      >
                        修复建议：{remediationText}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
