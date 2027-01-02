import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  Clock,
  Copy,
  KeyRound,
  Loader2,
  Lock,
  Pencil,
  Plus,
  Radar,
  RefreshCw,
  RotateCcw,
  Server,
  Trash2,
  Wrench,
} from "lucide-react";
import { api } from "../api/client";
import { Modal } from "./Modal";
import { HaClusterPanel } from "./HaClusterPanel";
import type { GuideTabId } from "./NetworkingGuideModal";
import { useToast } from "./ToastProvider";
import { SecretInput, SegmentedControl } from "./ui";
import type {
  GatewayJoinTokenResponse,
  GatewayNetworkInfo,
  GatewayPoolEditInput,
  GatewayPoolEntry,
  GatewayPoolResponse,
  HAStatus,
} from "../types";
import {
  HA_CHANGED_EVENT,
  isGatewayLockedByHa,
  shouldRenderHaClusterPanel,
} from "../utils/haCluster";
import {
  PRIMARY_GATEWAY_ID,
  formatGatewayRoleLabel,
  formatGatewaySyncBadge,
  formatJoinTokenCountdown,
  isMultiGatewayPool,
  maskGatewayControlEndpoint,
  needsGatewayReapply,
  shouldAcceptPoolSnapshot,
} from "../utils/gatewayPool";
import { copyToClipboard } from "../utils/settingsMeta";

export interface GatewayPoolCardProps {
  admin: boolean;
  gatewayNetwork?: GatewayNetworkInfo | null;
  versionDriftWarning?: string | null;
  refreshSignal?: number;
  onOpenGuide?: (tab?: GuideTabId) => void;
  onPoolChanged?: () => void | Promise<void>;
}

type AddModalTab = "join" | "manual";

function gatewayOnlineDotClass(entry: GatewayPoolEntry): string {
  if (!entry.enabled || entry.maintenance) return "pg-status-dot-muted";
  if (!entry.status.reachable) return "pg-status-dot-error";
  if (!entry.status.singbox_running || Boolean(entry.status.last_error)) return "pg-status-dot-warn";
  return "pg-status-dot-good";
}

export function GatewayPoolCard({
  admin,
  gatewayNetwork,
  versionDriftWarning,
  refreshSignal = 0,
  onOpenGuide,
  onPoolChanged,
}: GatewayPoolCardProps) {
  const { flash } = useToast();
  const [pool, setPool] = useState<GatewayPoolResponse | null>(null);
  const [poolLoadError, setPoolLoadError] = useState("");
  const [refreshingPool, setRefreshingPool] = useState(false);
  const [haStatus, setHaStatus] = useState<HAStatus | null>(null);
  const [haActivating, setHaActivating] = useState(false);
  const [haActivatingStandbyId, setHaActivatingStandbyId] = useState<string>("");
  const [haActivationUncertain, setHaActivationUncertain] = useState(false);

  // Per-row action loading states
  const [probingId, setProbingId] = useState<string | null>(null);
  const [reapplyingId, setReapplyingId] = useState<string | null>(null);
  const [togglingMaintId, setTogglingMaintId] = useState<string | null>(null);
  const [confirmRemoveId, setConfirmRemoveId] = useState<string | null>(null);
  const [removingId, setRemovingId] = useState<string | null>(null);

  // Add Standby Modal state (secrets live strictly in memory while modal is open)
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [addTab, setAddTab] = useState<AddModalTab>("join");
  const [joinName, setJoinName] = useState("");
  const [joinPanelUrl, setJoinPanelUrl] = useState("");
  const [generatingJoin, setGeneratingJoin] = useState(false);
  const [joinTokenResult, setJoinTokenResult] = useState<GatewayJoinTokenResponse | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [copiedKey, setCopiedKey] = useState<"" | "command" | "token">("");

  const [manualName, setManualName] = useState("");
  const [manualCtlUrl, setManualCtlUrl] = useState("");
  const [manualCtlToken, setManualCtlToken] = useState("");
  const [manualApiUrl, setManualApiUrl] = useState("");
  const [manualApiSecret, setManualApiSecret] = useState("");
  const [manualProbe, setManualProbe] = useState(true);
  const [savingManual, setSavingManual] = useState(false);
  const [addError, setAddError] = useState("");

  // Edit Gateway Modal state
  const [editingGateway, setEditingGateway] = useState<GatewayPoolEntry | null>(null);
  const [editName, setEditName] = useState("");
  const [editCtlUrl, setEditCtlUrl] = useState("");
  const [editCtlToken, setEditCtlToken] = useState("");
  const [editApiUrl, setEditApiUrl] = useState("");
  const [editApiSecret, setEditApiSecret] = useState("");
  const [editEnabled, setEditEnabled] = useState(true);
  const [editMaintenance, setEditMaintenance] = useState(false);
  const [editPriority, setEditPriority] = useState("100");
  const [savingEdit, setSavingEdit] = useState(false);
  const [editError, setEditError] = useState("");

  const mountedRef = useRef(true);
  const poolReadSeqRef = useRef(0);
  const haReadSeqRef = useRef(0);
  const latestPoolRevisionRef = useRef(-1);
  const joinRequestSeqRef = useRef(0);
  const addModalOpenRef = useRef(false);
  addModalOpenRef.current = addModalOpen;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      poolReadSeqRef.current += 1;
      haReadSeqRef.current += 1;
      joinRequestSeqRef.current += 1;
      addModalOpenRef.current = false;
      setJoinTokenResult(null);
      setManualCtlToken("");
      setManualApiSecret("");
      setEditCtlToken("");
      setEditApiSecret("");
    };
  }, []);

  const loadHaSnapshot = useCallback(async () => {
    if (!admin) return null;
    const reqSeq = ++haReadSeqRef.current;
    try {
      const next = await api.getHaStatus();
      if (!mountedRef.current || reqSeq !== haReadSeqRef.current) return null;
      setHaStatus(next);
      return next;
    } catch {
      return null;
    }
  }, [admin]);

  const loadPool = useCallback(async (silent = false, allowLowerRevision = false) => {
    if (!admin) return null;
    const reqSeq = ++poolReadSeqRef.current;
    if (!silent) setRefreshingPool(true);
    try {
      const data = await api.getGateways();
      if (!mountedRef.current) return null;
      const accepted = shouldAcceptPoolSnapshot({
        requestSeq: reqSeq,
        latestSeq: poolReadSeqRef.current,
        incomingRevision: data.pool_revision,
        currentRevision: allowLowerRevision ? -1 : latestPoolRevisionRef.current,
        hasError: Boolean(data.error),
      });
      if (!accepted) return null;
      if (!data.error) {
        latestPoolRevisionRef.current = data.pool_revision;
      }
      setPool(data);
      setPoolLoadError("");
      return data;
    } catch (ex) {
      if (!mountedRef.current || reqSeq !== poolReadSeqRef.current) return null;
      const msg = ex instanceof Error ? ex.message : String(ex);
      setPoolLoadError(msg);
      if (!silent) {
        flash("error", `读取网关池失败：${msg}`);
      }
      return null;
    } finally {
      if (mountedRef.current && reqSeq === poolReadSeqRef.current) {
        setRefreshingPool(false);
      }
    }
  }, [admin, flash]);

  useEffect(() => {
    if (!admin) {
      poolReadSeqRef.current += 1;
      haReadSeqRef.current += 1;
      latestPoolRevisionRef.current = -1;
      setPool(null);
      setPoolLoadError("");
      setHaStatus(null);
      setHaActivating(false);
      setHaActivatingStandbyId("");
      setHaActivationUncertain(false);
      return;
    }
    void loadPool(true);
    void loadHaSnapshot();
    const onHaChanged = () => void loadHaSnapshot();
    window.addEventListener(HA_CHANGED_EVENT, onHaChanged);
    return () => window.removeEventListener(HA_CHANGED_EVENT, onHaChanged);
  }, [admin, loadPool, loadHaSnapshot, refreshSignal]);

  const handleHaStatusSync = useCallback(
    (next: HAStatus | null, uncertain: boolean) => {
      haReadSeqRef.current += 1;
      setHaStatus(next);
      setHaActivationUncertain(uncertain);
    },
    []
  );

  const handleHaActivatingChange = useCallback((active: boolean, standbyId?: string) => {
    setHaActivating(active);
    setHaActivatingStandbyId(active ? standbyId || "" : "");
  }, []);

  // Automatically exit inline remove confirmation if the targeted gateway becomes HA-locked.
  useEffect(() => {
    if (
      confirmRemoveId &&
      isGatewayLockedByHa(confirmRemoveId, haStatus, haActivating, haActivatingStandbyId)
    ) {
      setConfirmRemoveId(null);
    }
  }, [confirmRemoveId, haStatus, haActivating, haActivatingStandbyId]);

  // Countdown tick ONLY while add modal is open with an active join token
  useEffect(() => {
    if (!addModalOpen || !joinTokenResult) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, [addModalOpen, joinTokenResult]);

  const invalidateJoinAndClearSecrets = useCallback(() => {
    joinRequestSeqRef.current += 1;
    setGeneratingJoin(false);
    setJoinTokenResult(null);
    setCopiedKey("");
    setManualCtlToken("");
    setManualApiSecret("");
    setAddError("");
  }, []);

  const openAddModal = () => {
    invalidateJoinAndClearSecrets();
    setAddTab("join");
    setJoinName("");
    setJoinPanelUrl("");
    setManualName("");
    setManualCtlUrl("");
    setManualApiUrl("");
    setManualProbe(true);
    addModalOpenRef.current = true;
    setAddModalOpen(true);
  };

  const closeAddModal = (force = false) => {
    if (!force && (generatingJoin || savingManual)) return;
    addModalOpenRef.current = false;
    invalidateJoinAndClearSecrets();
    setAddModalOpen(false);
  };

  const handleAddTabChange = (next: AddModalTab) => {
    if (generatingJoin || savingManual || next === addTab) return;
    invalidateJoinAndClearSecrets();
    setAddTab(next);
  };

  const handleCompleteJoinAndRefresh = async () => {
    if (generatingJoin) return;
    closeAddModal(true);
    await loadPool(false);
    await onPoolChanged?.();
  };

  const handleGenerateJoinToken = async (e: React.FormEvent) => {
    e.preventDefault();
    if (generatingJoin) return;
    const reqSeq = ++joinRequestSeqRef.current;
    setAddError("");
    setGeneratingJoin(true);
    try {
      const payload: { name?: string; role: "standby"; panel_advertised_url?: string } = {
        role: "standby",
      };
      if (joinName.trim()) payload.name = joinName.trim();
      if (joinPanelUrl.trim()) payload.panel_advertised_url = joinPanelUrl.trim();
      const res = await api.createGatewayJoinToken(payload);
      if (
        !mountedRef.current ||
        !addModalOpenRef.current ||
        reqSeq !== joinRequestSeqRef.current
      ) {
        return;
      }
      setJoinTokenResult(res);
      setNowMs(Date.now());
      setCopiedKey("");
      flash("ok", "已生成接入令牌，请在过期前到备用网关执行命令");
    } catch (ex) {
      if (
        !mountedRef.current ||
        !addModalOpenRef.current ||
        reqSeq !== joinRequestSeqRef.current
      ) {
        return;
      }
      const msg = ex instanceof Error ? ex.message : String(ex);
      setAddError(msg);
      flash("error", msg);
    } finally {
      if (mountedRef.current && reqSeq === joinRequestSeqRef.current) {
        setGeneratingJoin(false);
      }
    }
  };

  const handleCopySecret = async (kind: "command" | "token", value: string) => {
    const ok = await copyToClipboard(value);
    if (!mountedRef.current) return;
    if (ok) {
      setCopiedKey(kind);
      flash("ok", kind === "command" ? "已复制接入命令" : "已复制接入令牌");
      window.setTimeout(() => {
        if (mountedRef.current) {
          setCopiedKey((prev) => (prev === kind ? "" : prev));
        }
      }, 2000);
    } else {
      flash("warn", "自动复制失败，请手动选中并复制下方内容");
    }
  };

  const handleManualAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (savingManual) return;
    const ctlUrl = manualCtlUrl.trim();
    const ctlToken = manualCtlToken.trim();
    if (!ctlUrl) {
      setAddError("请填写备用网关控制接口地址");
      return;
    }
    if (!ctlToken) {
      setAddError("请填写备用网关控制接口令牌");
      return;
    }
    setAddError("");
    setSavingManual(true);
    try {
      const res = await api.addGateway({
        name: manualName.trim() || undefined,
        ctl_url: ctlUrl,
        ctl_token: ctlToken,
        api_url: manualApiUrl.trim() || undefined,
        api_secret: manualApiSecret.trim() || undefined,
        probe: manualProbe,
        driver: "native_agent",
        role: "standby",
        transport: "http",
      });
      if (mountedRef.current) {
        closeAddModal(true);
        flash(
          "ok",
          `已添加「${res.gateway.name}」，请点「补发」同步线上配置和 DNS 规则`
        );
      }
      await loadPool(true);
      await onPoolChanged?.();
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      if (mountedRef.current) setAddError(msg);
      flash("error", msg);
    } finally {
      if (mountedRef.current) setSavingManual(false);
    }
  };

  const handleProbe = async (entry: GatewayPoolEntry) => {
    setProbingId(entry.id);
    try {
      const res = await api.testGateway(entry.id);
      if (mountedRef.current) {
        setPool((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            gateways: prev.gateways.map((g) =>
              g.id === entry.id ? { ...g, status: res.status } : g
            ),
          };
        });
        if (res.ok) {
          const ver = res.status.singbox_version ? ` · sing-box ${res.status.singbox_version}` : "";
          flash(
            res.status.last_error ? "warn" : "ok",
            res.status.last_error
              ? `「${entry.name}」控制口可达，但有告警：${res.status.last_error}`
              : `「${entry.name}」正常${ver}`
          );
        } else {
          flash("error", `「${entry.name}」探测失败：${res.status.last_error || "网关不可达"}`);
        }
      }
    } catch (ex) {
      flash("error", `探测「${entry.name}」失败：${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      if (mountedRef.current) setProbingId(null);
    }
  };

  const handleReapply = async (entry: GatewayPoolEntry) => {
    if (reapplyingId !== null) return;
    setReapplyingId(entry.id);
    try {
      const res = await api.reapplyGateway(entry.id);
      // Probe synchronously after reapply so pool cache reflects the updated config/DNS digests
      // immediately instead of racing the background 15s refresh queue.
      const probed = await api.testGateway(entry.id).catch(() => null);
      if (mountedRef.current) {
        if (probed) {
          setPool((prev) => {
            if (!prev) return prev;
            return {
              ...prev,
              gateways: prev.gateways.map((g) =>
                g.id === entry.id ? { ...g, status: probed.status } : g
              ),
            };
          });
        }
        if (res.ok) {
          flash("ok", `「${entry.name}」已补发线上配置和 DNS 规则`);
        } else {
          const detail = res.warnings?.length
            ? res.warnings.join("；")
            : "部分步骤未完成，检查网关状态后重试";
          flash("warn", `「${entry.name}」补发未完全成功：${detail}`);
        }
      }
      await loadPool(true);
      await onPoolChanged?.();
    } catch (ex) {
      flash("error", `补发「${entry.name}」失败：${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      if (mountedRef.current) setReapplyingId(null);
    }
  };

  const handleToggleMaintenance = async (entry: GatewayPoolEntry) => {
    if (isGatewayLockedByHa(entry.id, haStatus, haActivating, haActivatingStandbyId)) {
      flash("warn", "该网关正参与高可用，请先在下方「切走 VIP」或「停用高可用」");
      return;
    }
    const nextMaint = !entry.maintenance;
    setTogglingMaintId(entry.id);
    try {
      await api.updateGateway(entry.id, { maintenance: nextMaint });
      if (mountedRef.current) {
        flash(
          "ok",
          nextMaint
            ? `「${entry.name}」已进入维护（发布时跳过）`
            : `「${entry.name}」已恢复，若配置落后请点「补发」`
        );
      }
      await loadPool(true);
      await onPoolChanged?.();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (mountedRef.current) setTogglingMaintId(null);
    }
  };

  const handleRemove = async (entry: GatewayPoolEntry) => {
    if (entry.id === PRIMARY_GATEWAY_ID || entry.role === "primary") return;
    if (isGatewayLockedByHa(entry.id, haStatus, haActivating, haActivatingStandbyId)) {
      setConfirmRemoveId(null);
      flash("warn", "该网关正参与高可用，请先在下方「停用高可用」后再移除");
      return;
    }
    setRemovingId(entry.id);
    try {
      await api.deleteGateway(entry.id);
      if (mountedRef.current) {
        setConfirmRemoveId(null);
        flash("ok", `已移除备用网关「${entry.name}」`);
      }
      await loadPool(true);
      await onPoolChanged?.();
    } catch (ex) {
      flash("error", `移除失败：${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      if (mountedRef.current) setRemovingId(null);
    }
  };

  const openEditModal = (entry: GatewayPoolEntry) => {
    setEditError("");
    setEditingGateway(entry);
    setEditName(entry.name);
    setEditCtlUrl(entry.ctl_url || "");
    setEditCtlToken("");
    setEditApiUrl(entry.api_url || "");
    setEditApiSecret("");
    setEditEnabled(entry.enabled);
    setEditMaintenance(entry.maintenance);
    setEditPriority(String(entry.ha_priority || (entry.role === "primary" ? 120 : 100)));
  };

  const closeEditModal = () => {
    if (savingEdit) return;
    setEditCtlToken("");
    setEditApiSecret("");
    setEditError("");
    setEditingGateway(null);
  };

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingGateway) return;
    const prioNum = Number(editPriority.trim());
    if (!Number.isInteger(prioNum) || prioNum < 1 || prioNum > 254) {
      setEditError("优先级需为 1 至 254 的整数");
      return;
    }
    const editingHaLocked = isGatewayLockedByHa(
      editingGateway.id,
      haStatus,
      haActivating,
      haActivatingStandbyId
    );
    const payload: GatewayPoolEditInput = {
      name: editName.trim() || undefined,
      ha_priority: prioNum,
    };
    if (editingGateway.role === "standby") {
      if (!editingHaLocked) {
        if (!editCtlUrl.trim()) {
          setEditError("控制接口地址不能为空");
          return;
        }
        payload.ctl_url = editCtlUrl.trim();
        payload.enabled = editEnabled;
        payload.maintenance = editMaintenance;
      }
      if (editCtlToken.trim()) payload.ctl_token = editCtlToken.trim();
      payload.api_url = editApiUrl.trim();
      if (editApiSecret.trim()) payload.api_secret = editApiSecret.trim();
    }
    setEditError("");
    setSavingEdit(true);
    try {
      await api.updateGateway(editingGateway.id, payload);
      if (mountedRef.current) {
        setEditCtlToken("");
        setEditApiSecret("");
        setEditingGateway(null);
        flash("ok", `已更新网关「${payload.name || editingGateway.name}」配置`);
      }
      await loadPool(true);
      await onPoolChanged?.();
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      if (mountedRef.current) setEditError(msg);
      flash("error", msg);
    } finally {
      if (mountedRef.current) setSavingEdit(false);
    }
  };

  const multiGateway = isMultiGatewayPool(pool);
  const gateways = pool?.gateways ?? [];
  const maxGateways = pool?.max_gateways ?? 4;
  const reachedCap = gateways.length >= maxGateways;
  const inventoryError = pool?.error || poolLoadError;

  const countdown = useMemo(
    () => (joinTokenResult ? formatJoinTokenCountdown(joinTokenResult.expires_at, nowMs) : null),
    [joinTokenResult, nowMs]
  );

  if (!admin) {
    return (
      <div
        className="rounded-xl px-4 py-3 flex items-center justify-between gap-3 flex-wrap"
        data-testid="gateway-pool-admin-required"
        style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <span className="pg-role-icon">
            <Lock size={15} />
          </span>
          <div className="min-w-0 space-y-0.5">
            <div className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>
              多网关池
            </div>
            <div className="text-[11.5px] leading-snug" style={{ color: "var(--text-muted)" }}>
              请先登录管理员账号，再管理备用网关。
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-2.5" data-testid="gateway-pool-section">
      {!multiGateway ? (
        <div
          className="rounded-xl px-4 py-3 flex items-center justify-between gap-3 flex-wrap"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
        >
          <div className="flex items-center gap-2.5 min-w-0 flex-1">
            <span className="pg-role-icon">
              <Server size={15} />
            </span>
            <div className="min-w-0 space-y-0.5">
              <div className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>
                多网关池
              </div>
              <div className="text-[11.5px] leading-snug" style={{ color: "var(--text-muted)" }}>
                如需双机热备，在第二台机器部署纯备网关后点「添加备用网关」接入；运行时主备切换不依赖控制面。
              </div>
            </div>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            {inventoryError && (
              <button
                type="button"
                className="pg-text-btn"
                disabled={refreshingPool}
                onClick={() => void loadPool(false, true)}
              >
                <RefreshCw size={12} className={refreshingPool ? "animate-spin" : ""} />
                重试
              </button>
            )}
            {onOpenGuide && (
              <button
                type="button"
                className="pg-text-btn"
                data-testid="gateway-pool-guide-btn"
                onClick={() => onOpenGuide("routers")}
              >
                组网指南
              </button>
            )}
            <button
              type="button"
              className="pp-btn text-xs shrink-0"
              data-testid="add-standby-gateway-btn"
              onClick={openAddModal}
            >
              <Plus size={13} /> 添加备用网关
            </button>
          </div>
        </div>
      ) : (
        <>
          <div className="pg-v3-eyebrow">
            <div className="flex items-center gap-2 flex-wrap">
              <span>
                多网关池（{gateways.length}/{maxGateways}）
              </span>
              <span className="font-normal" style={{ color: "var(--text-muted)" }}>
                · 发布顺序：先备后主
              </span>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                className="pg-text-btn"
                disabled={refreshingPool}
                onClick={() => void loadPool(false)}
              >
                <RefreshCw size={12} className={refreshingPool ? "animate-spin" : ""} />
                刷新状态
              </button>
              <button
                type="button"
                className="pp-btn !h-[26px] !px-2.5 !text-[11.5px]"
                data-testid="add-standby-gateway-btn"
                disabled={reachedCap}
                title={reachedCap ? `最多支持 ${maxGateways} 台网关` : "接入新的备用原生网关"}
                onClick={openAddModal}
              >
                <Plus size={12} /> 添加备用网关
              </button>
            </div>
          </div>

          {versionDriftWarning && (
            <div
              className="rounded-lg px-3 py-2 text-xs flex items-center gap-2"
              data-testid="gateway-pool-version-drift"
              style={{
                background: "var(--warning-soft)",
                color: "var(--warning-ink)",
                border: "1px solid var(--warning)",
              }}
            >
              <AlertTriangle size={14} className="shrink-0" />
              <span className="leading-snug">{versionDriftWarning}</span>
            </div>
          )}

          <div className="pg-matrix-box" data-testid="gateway-pool-list">
            <div
              className="hidden lg:grid lg:grid-cols-[minmax(160px,1.15fr)_minmax(140px,1fr)_minmax(110px,0.8fr)_84px_330px] items-center gap-3 px-4 h-[34px] text-[11px] font-semibold"
              style={{
                background: "var(--surface-2)",
                borderBottom: "1px solid var(--border)",
                color: "var(--text-muted)",
              }}
            >
              <div>网关节点</div>
              <div>控制地址</div>
              <div>内核版本</div>
              <div>同步状态</div>
              <div className="text-right">操作</div>
            </div>

            {gateways.map((gw) => {
              const isPrimary = gw.id === PRIMARY_GATEWAY_ID || gw.role === "primary";
              const haLocked = isGatewayLockedByHa(
                gw.id,
                haStatus,
                haActivating,
                haActivatingStandbyId
              );
              const syncBadge = formatGatewaySyncBadge(gw);
              const showReapply = needsGatewayReapply(gw);
              const isProbing = probingId === gw.id;
              const isReapplying = reapplyingId === gw.id;
              const isTogglingMaint = togglingMaintId === gw.id;
              const isRemoving = removingId === gw.id;
              const isConfirmingRemove = confirmRemoveId === gw.id && !haLocked;
              const rowBusy = isProbing || isReapplying || isTogglingMaint || isRemoving;
              const endpointLabel = maskGatewayControlEndpoint(gw.ctl_url, gw.transport);
              const monitorEndpoint = gw.api_url
                ? maskGatewayControlEndpoint(gw.api_url, "http")
                : "";

              return (
                <div
                  key={gw.id}
                  className="pg-matrix-row-wrap"
                  data-testid={`gateway-pool-row-${gw.id}`}
                >
                  <div className="grid grid-cols-1 lg:grid-cols-[minmax(160px,1.15fr)_minmax(140px,1fr)_minmax(110px,0.8fr)_84px_330px] items-start lg:items-center gap-2.5 lg:gap-3 px-4 py-3">
                    {/* Gateway Identity & Role */}
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className={`pg-status-dot ${gatewayOnlineDotClass(gw)}`} />
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span
                            className="text-[13px] font-semibold truncate"
                            style={{ color: "var(--text-primary)" }}
                            title={gw.name}
                          >
                            {gw.name}
                          </span>
                          <span
                            className="px-1.5 py-0.5 rounded text-[10px] font-semibold shrink-0"
                            style={
                              isPrimary
                                ? { background: "var(--accent-soft)", color: "var(--accent)" }
                                : { background: "var(--chip)", color: "var(--text-secondary)" }
                            }
                          >
                            {formatGatewayRoleLabel(gw.role)}
                          </span>
                          {!gw.enabled && (
                            <span
                              className="px-1.5 py-0.5 rounded text-[10px] font-medium shrink-0"
                              style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                            >
                              已停用
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] flex items-center gap-2" style={{ color: "var(--text-muted)" }}>
                          <span className="tabular-nums">优先级 {gw.ha_priority}</span>
                          {gw.status.dns_enabled && (
                            <span style={{ color: "var(--text-secondary)" }}>· 内置 DNS</span>
                          )}
                        </div>
                      </div>
                    </div>

                    {/* Control Endpoint */}
                    <div className="min-w-0 space-y-0.5">
                      <div
                        className="text-[12px] font-medium mono truncate"
                        style={{ color: "var(--text-primary)" }}
                        title={endpointLabel}
                      >
                        {endpointLabel}
                      </div>
                      {monitorEndpoint && (
                        <div
                          className="text-[11px] mono truncate"
                          style={{ color: "var(--text-muted)" }}
                          title={monitorEndpoint}
                        >
                          监控 {monitorEndpoint}
                        </div>
                      )}
                    </div>

                    {/* Kernel Version */}
                    <div className="min-w-0">
                      <div
                        className="text-[12px] mono font-medium truncate"
                        style={{
                          color: gw.status.singbox_version
                            ? "var(--text-primary)"
                            : "var(--text-muted)",
                        }}
                      >
                        {gw.status.singbox_version
                          ? `sing-box ${gw.status.singbox_version}`
                          : "版本待探测"}
                      </div>
                      <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                        {!gw.status.reachable
                          ? "控制口未连"
                          : gw.status.singbox_running
                          ? gw.status.clash_reachable
                            ? "内核运行中"
                            : "内核运行 · 监控未连"
                          : "内核未运行"}
                      </div>
                    </div>

                    {/* Sync State Badge */}
                    <div>
                      <span
                        className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold whitespace-nowrap"
                        style={{ background: syncBadge.bg, color: syncBadge.fg }}
                      >
                        <span className={`pg-status-dot ${syncBadge.dotClass}`} />
                        {syncBadge.label}
                      </span>
                    </div>

                    {/* Compact Row Actions */}
                    <div className="flex items-center justify-start lg:justify-end gap-1 flex-wrap lg:flex-nowrap">
                      {isConfirmingRemove ? (
                        <>
                          <button
                            type="button"
                            className="pp-btn pp-btn-danger !h-[26px] !px-2.5 !text-[11.5px]"
                            disabled={isRemoving}
                            onClick={() => void handleRemove(gw)}
                          >
                            {isRemoving ? <Loader2 size={12} className="animate-spin" /> : "确认移除"}
                          </button>
                          <button
                            type="button"
                            className="pg-text-btn"
                            disabled={isRemoving}
                            onClick={() => setConfirmRemoveId(null)}
                          >
                            取消
                          </button>
                        </>
                      ) : (
                        <>
                          <button
                            type="button"
                            className="pp-btn !h-[26px] !px-2 !text-[11.5px]"
                            disabled={rowBusy}
                            onClick={() => void handleProbe(gw)}
                          >
                            {isProbing ? (
                              <Loader2 size={12} className="animate-spin" />
                            ) : (
                              <Radar size={12} />
                            )}
                            探测
                          </button>

                          {showReapply && (
                            <button
                              type="button"
                              className="pp-btn !h-[26px] !px-2 !text-[11.5px]"
                              style={{ borderColor: "var(--accent)", color: "var(--accent)" }}
                              disabled={rowBusy || reapplyingId !== null}
                              onClick={() => void handleReapply(gw)}
                              title="补发当前线上配置和内置 DNS 规则"
                            >
                              {isReapplying ? (
                                <Loader2 size={12} className="animate-spin" />
                              ) : (
                                <RotateCcw size={12} />
                              )}
                              {isReapplying ? "补发中..." : "补发"}
                            </button>
                          )}

                          {!isPrimary && (
                            <button
                              type="button"
                              className={`pg-text-btn${gw.maintenance ? " active" : ""}`}
                              data-testid={`gateway-pool-maint-${gw.id}`}
                              disabled={rowBusy || haLocked}
                              onClick={() => void handleToggleMaintenance(gw)}
                              title={
                                haLocked
                                  ? "该网关正参与高可用，请先在下方「切走 VIP」或「停用高可用」"
                                  : gw.maintenance
                                  ? "退出维护，恢复发布同步"
                                  : "进入维护，发布时跳过"
                              }
                            >
                              {isTogglingMaint ? (
                                <Loader2 size={12} className="animate-spin" />
                              ) : (
                                <Wrench size={12} />
                              )}
                              {gw.maintenance ? "恢复" : "维护"}
                            </button>
                          )}

                          <button
                            type="button"
                            className="pg-text-btn"
                            disabled={rowBusy}
                            onClick={() => openEditModal(gw)}
                          >
                            <Pencil size={12} />
                            编辑
                          </button>

                          {!isPrimary && (
                            <button
                              type="button"
                              className="pg-text-btn"
                              data-testid={`gateway-pool-remove-${gw.id}`}
                              style={{ color: haLocked ? "var(--text-muted)" : "var(--critical-ink)" }}
                              disabled={rowBusy || haLocked}
                              title={
                                haLocked
                                  ? "该网关正参与高可用，请先在下方「停用高可用」后再移除"
                                  : "移除该备用网关"
                              }
                              onClick={() => setConfirmRemoveId(gw.id)}
                            >
                              <Trash2 size={12} />
                              移除
                            </button>
                          )}
                        </>
                      )}
                    </div>
                  </div>

                  {/* Subtle last_error strip (rendered even when gateway is reachable) */}
                  {gw.status.last_error && (
                    <div
                      className="px-4 pb-2.5 -mt-1 flex items-start gap-1.5 text-[11px] leading-snug"
                      style={{
                        color: gw.status.reachable ? "var(--warning-ink)" : "var(--critical-ink)",
                      }}
                    >
                      <AlertTriangle size={12} className="shrink-0 mt-0.5" />
                      <span className="break-words">{gw.status.last_error}</span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </>
      )}

      {shouldRenderHaClusterPanel(pool, admin, haStatus, haActivationUncertain) && (
        <HaClusterPanel
          admin={admin}
          pool={pool}
          gatewayNetwork={gatewayNetwork}
          onStatusSync={handleHaStatusSync}
          onActivatingChange={handleHaActivatingChange}
          onHaChanged={async () => {
            await loadPool(true);
            await onPoolChanged?.();
          }}
        />
      )}

      {/* Pool inventory / persistence error surfaced even when gateways.length <= 1 */}
      {inventoryError && (
        <div
          className="rounded-lg px-3 py-2 text-xs flex items-center gap-2"
          data-testid="gateway-pool-error"
          style={{
            background: "var(--critical-soft)",
            color: "var(--critical-ink)",
            border: "1px solid var(--critical)",
          }}
        >
          <AlertTriangle size={14} className="shrink-0" />
          <span className="break-words">{inventoryError}</span>
        </div>
      )}

      {/* Add Standby Gateway Modal */}
      <Modal
        open={addModalOpen}
        title="添加备用网关"
        onClose={() => closeAddModal(false)}
        maxWidth="max-w-xl"
      >
        <div className="space-y-4">
          <SegmentedControl<AddModalTab>
            ariaLabel="添加备用网关方式"
            fullWidth
            value={addTab}
            onChange={handleAddTabChange}
            options={[
              {
                value: "join",
                label: "接入令牌（推荐）",
                icon: <KeyRound size={13} />,
                disabled: generatingJoin || savingManual,
              },
              {
                value: "manual",
                label: "手动填写",
                icon: <Server size={13} />,
                disabled: generatingJoin || savingManual,
              },
            ]}
          />

          {addError && (
            <div
              className="rounded-lg px-3 py-2 text-xs flex items-start gap-2"
              style={{
                background: "var(--critical-soft)",
                color: "var(--critical-ink)",
                border: "1px solid var(--critical)",
              }}
            >
              <AlertTriangle size={14} className="shrink-0 mt-0.5" />
              <span className="break-words">{addError}</span>
            </div>
          )}

          {addTab === "join" ? (
            <div className="space-y-3.5 text-xs">
              <p className="m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                在备用网关执行下方命令即可接入，无需手动复制密钥。
              </p>

              <form onSubmit={handleGenerateJoinToken} className="space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                      网关名称（可选）
                    </label>
                    <input
                      type="text"
                      className="pp-input w-full"
                      placeholder="例如：备用网关 B"
                      disabled={generatingJoin}
                      value={joinName}
                      onChange={(e) => setJoinName(e.target.value)}
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                      面板地址（可选覆盖）
                    </label>
                    <input
                      type="text"
                      className="pp-input w-full mono"
                      placeholder="留空使用当前面板地址"
                      disabled={generatingJoin}
                      value={joinPanelUrl}
                      onChange={(e) => setJoinPanelUrl(e.target.value)}
                    />
                  </div>
                </div>
                <div className="flex items-center justify-between gap-3">
                  <span className="text-[11px] leading-snug min-w-0" style={{ color: "var(--text-muted)" }}>
                    面板在反向代理后面时，请填备用网关能直连的地址（如 http://192.168.1.2:8080）。
                  </span>
                  <button
                    type="submit"
                    className="pp-btn pp-btn-primary text-xs shrink-0"
                    disabled={generatingJoin}
                    data-testid="generate-join-token-btn"
                  >
                    {generatingJoin ? (
                      <Loader2 size={13} className="animate-spin" />
                    ) : (
                      <KeyRound size={13} />
                    )}
                    {joinTokenResult ? "重新生成令牌" : "生成接入令牌"}
                  </button>
                </div>
              </form>

              {joinTokenResult && countdown && (
                <div
                  className="rounded-xl p-3.5 space-y-3"
                  data-testid="join-token-result-box"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                >
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <span className="font-semibold text-xs" style={{ color: "var(--text-primary)" }}>
                      接入命令
                    </span>
                    <span
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold mono tabular-nums"
                      data-testid="join-token-countdown"
                      style={
                        countdown.expired
                          ? { background: "var(--critical-soft)", color: "var(--critical-ink)" }
                          : { background: "var(--accent-soft)", color: "var(--accent)" }
                      }
                    >
                      <Clock size={11} />
                      {countdown.label}
                    </span>
                  </div>

                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                        在备用网关终端运行
                      </span>
                      <button
                        type="button"
                        className="pp-btn !h-[26px] !px-2.5 !text-[11px]"
                        disabled={generatingJoin}
                        onClick={() => void handleCopySecret("command", joinTokenResult.join_command)}
                      >
                        {copiedKey === "command" ? (
                          <Check size={12} style={{ color: "var(--good-ink)" }} />
                        ) : (
                          <Copy size={12} />
                        )}
                        {copiedKey === "command" ? "已复制命令" : "复制命令"}
                      </button>
                    </div>
                    <pre
                      className="m-0 p-2.5 rounded-lg mono text-[11.5px] overflow-x-auto whitespace-pre-wrap break-all leading-relaxed"
                      style={{
                        background: "var(--surface-1)",
                        border: "1px solid var(--border)",
                        color: "var(--text-primary)",
                      }}
                    >
                      {joinTokenResult.join_command}
                    </pre>
                  </div>

                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                        接入令牌
                      </span>
                      <button
                        type="button"
                        className="pp-btn !h-[26px] !px-2.5 !text-[11px]"
                        disabled={generatingJoin}
                        onClick={() => void handleCopySecret("token", joinTokenResult.join_token)}
                      >
                        {copiedKey === "token" ? (
                          <Check size={12} style={{ color: "var(--good-ink)" }} />
                        ) : (
                          <Copy size={12} />
                        )}
                        {copiedKey === "token" ? "已复制令牌" : "复制令牌"}
                      </button>
                    </div>
                    <div
                      className="px-2.5 py-2 rounded-lg mono text-[11.5px] break-all select-all"
                      style={{
                        background: "var(--surface-1)",
                        border: "1px solid var(--border)",
                        color: "var(--text-secondary)",
                      }}
                    >
                      {joinTokenResult.join_token}
                    </div>
                  </div>

                  <div className="text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
                    令牌单次有效，关闭窗口即清除。
                  </div>

                  <div
                    className="pt-2.5 flex items-center justify-end gap-2"
                    style={{ borderTop: "1px solid var(--grid)" }}
                  >
                    <button
                      type="button"
                      className="pp-btn text-xs"
                      disabled={generatingJoin}
                      onClick={() => closeAddModal(false)}
                    >
                      关闭
                    </button>
                    <button
                      type="button"
                      className="pp-btn pp-btn-primary text-xs"
                      disabled={generatingJoin}
                      onClick={() => void handleCompleteJoinAndRefresh()}
                    >
                      <RefreshCw size={12} /> 已完成，刷新列表
                    </button>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <form onSubmit={handleManualAdd} className="space-y-3 text-xs">
              <p className="m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                适合面板只监听 127.0.0.1、备机无法反向访问的场景。保存后在列表点「补发」同步配置。
              </p>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="sm:col-span-2 space-y-1">
                  <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                    备用网关名称（可选）
                  </label>
                  <input
                    type="text"
                    className="pp-input w-full"
                    placeholder="例如：备用网关 B"
                    value={manualName}
                    onChange={(e) => setManualName(e.target.value)}
                  />
                </div>

                <div className="sm:col-span-2 space-y-1">
                  <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                    控制接口地址 *
                  </label>
                  <input
                    type="text"
                    className="pp-input w-full mono"
                    placeholder="http://192.168.1.3:9096"
                    value={manualCtlUrl}
                    onChange={(e) => setManualCtlUrl(e.target.value)}
                    required
                  />
                </div>

                <div className="sm:col-span-2 space-y-1">
                  <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                    控制接口令牌 *
                  </label>
                  <SecretInput
                    className="mono"
                    placeholder="填写备用网关控制接口访问令牌"
                    value={manualCtlToken}
                    onChange={(e) => setManualCtlToken(e.target.value)}
                    required
                  />
                </div>

                <div className="space-y-1">
                  <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                    实时监控接口地址（可选）
                  </label>
                  <input
                    type="text"
                    className="pp-input w-full mono"
                    placeholder="http://192.168.1.3:9095"
                    value={manualApiUrl}
                    onChange={(e) => setManualApiUrl(e.target.value)}
                  />
                </div>

                <div className="space-y-1">
                  <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                    实时监控接口密钥（可选）
                  </label>
                  <SecretInput
                    className="mono"
                    placeholder="未开启鉴权可留空"
                    value={manualApiSecret}
                    onChange={(e) => setManualApiSecret(e.target.value)}
                  />
                </div>
              </div>

              <label
                className="inline-flex items-center gap-2 text-xs cursor-pointer select-none"
                style={{ color: "var(--text-secondary)" }}
              >
                <input
                  type="checkbox"
                  checked={manualProbe}
                  onChange={(e) => setManualProbe(e.target.checked)}
                />
                <span>保存后立即探测连通性</span>
              </label>

              <div
                className="pt-2.5 flex items-center justify-end gap-2"
                style={{ borderTop: "1px solid var(--grid)" }}
              >
                <button
                  type="button"
                  className="pp-btn text-xs"
                  disabled={savingManual}
                  onClick={() => closeAddModal(false)}
                >
                  取消
                </button>
                <button
                  type="submit"
                  className="pp-btn pp-btn-primary text-xs"
                  disabled={savingManual}
                >
                  {savingManual ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                  保存备用网关
                </button>
              </div>
            </form>
          )}
        </div>
      </Modal>

      {/* Edit Gateway Modal */}
      <Modal
        open={editingGateway !== null}
        title={
          editingGateway
            ? `编辑${formatGatewayRoleLabel(editingGateway.role)} · ${editingGateway.name}`
            : ""
        }
        onClose={closeEditModal}
        maxWidth="max-w-lg"
      >
        {editingGateway && (() => {
          const editingHaLocked = isGatewayLockedByHa(
            editingGateway.id,
            haStatus,
            haActivating,
            haActivatingStandbyId
          );
          return (
          <form onSubmit={handleSaveEdit} className="space-y-3.5 text-xs">
            {editError && (
              <div
                className="rounded-lg px-3 py-2 text-xs flex items-start gap-2"
                style={{
                  background: "var(--critical-soft)",
                  color: "var(--critical-ink)",
                  border: "1px solid var(--critical)",
                }}
              >
                <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                <span>{editError}</span>
              </div>
            )}

            {editingHaLocked && (
              <div
                data-testid="gateway-edit-ha-locked-notice"
                className="rounded-lg px-3 py-2 text-[11.5px] flex items-start gap-2"
                style={{
                  background: "var(--warning-soft)",
                  color: "var(--warning-ink)",
                  border: "1px solid var(--warning)",
                }}
              >
                <Lock size={13} className="shrink-0 mt-0.5" />
                <span>
                  该网关正参与高可用，控制地址、启用状态和维护开关已锁定。如需改动，请先在下方「切走 VIP」或「停用高可用」。
                </span>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="sm:col-span-2 space-y-1">
                <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                  网关名称
                </label>
                <input
                  type="text"
                  className="pp-input w-full"
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  required
                />
              </div>

              <div className="space-y-1">
                <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                  优先级（1–254）
                </label>
                <input
                  type="number"
                  min={1}
                  max={254}
                  step={1}
                  className="pp-input w-full mono"
                  value={editPriority}
                  onChange={(e) => setEditPriority(e.target.value)}
                  required
                />
              </div>
            </div>

            {editingGateway.role === "primary" ? (
              <div
                className="rounded-lg px-3 py-2 text-[11.5px]"
                style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
              >
                主网关的控制和监控地址请在上方连接配置中修改。
              </div>
            ) : (
              <>
                <div className="space-y-1">
                  <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                    控制接口地址
                  </label>
                  <input
                    type="text"
                    className="pp-input w-full mono"
                    placeholder="http://192.168.1.3:9096"
                    disabled={savingEdit || editingHaLocked}
                    title={
                      editingHaLocked
                        ? "高可用启用期间不能更换控制地址，请先停用高可用"
                        : undefined
                    }
                    value={editCtlUrl}
                    onChange={(e) => setEditCtlUrl(e.target.value)}
                    required
                  />
                </div>

                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                      更新控制接口令牌
                    </label>
                    {editingGateway.ctl_token_set && (
                      <span className="text-[11px]" style={{ color: "var(--good-ink)" }}>
                        已保存令牌（留空保留）
                      </span>
                    )}
                  </div>
                  <SecretInput
                    className="mono"
                    placeholder="留空则保持当前已保存令牌不变"
                    value={editCtlToken}
                    onChange={(e) => setEditCtlToken(e.target.value)}
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1">
                    <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                      实时监控接口地址
                    </label>
                    <input
                      type="text"
                      className="pp-input w-full mono"
                      placeholder="http://192.168.1.3:9095"
                      value={editApiUrl}
                      onChange={(e) => setEditApiUrl(e.target.value)}
                    />
                  </div>
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <label className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                        更新监控接口密钥
                      </label>
                      {editingGateway.api_secret_set && (
                        <span className="text-[11px]" style={{ color: "var(--good-ink)" }}>
                          已保存
                        </span>
                      )}
                    </div>
                    <SecretInput
                      className="mono"
                      placeholder="留空保留现有密钥"
                      value={editApiSecret}
                      onChange={(e) => setEditApiSecret(e.target.value)}
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-5 pt-1">
                  <label
                    className={`inline-flex items-center gap-2 select-none ${editingHaLocked ? "opacity-60 cursor-not-allowed" : "cursor-pointer"}`}
                    style={{ color: "var(--text-secondary)" }}
                    title={
                      editingHaLocked
                        ? "高可用启用期间不能禁用节点，请先停用高可用"
                        : undefined
                    }
                  >
                    <input
                      type="checkbox"
                      disabled={savingEdit || editingHaLocked}
                      checked={editEnabled}
                      onChange={(e) => setEditEnabled(e.target.checked)}
                    />
                    <span>启用该备用网关</span>
                  </label>
                  <label
                    className={`inline-flex items-center gap-2 select-none ${editingHaLocked ? "opacity-60 cursor-not-allowed" : "cursor-pointer"}`}
                    style={{ color: "var(--text-secondary)" }}
                    title={
                      editingHaLocked
                        ? "高可用启用期间请使用下方「切走 VIP」"
                        : undefined
                    }
                  >
                    <input
                      type="checkbox"
                      disabled={savingEdit || editingHaLocked}
                      checked={editMaintenance}
                      onChange={(e) => setEditMaintenance(e.target.checked)}
                    />
                    <span>维护模式（发布与同步时跳过）</span>
                  </label>
                </div>
              </>
            )}

            <div
              className="pt-2.5 flex items-center justify-end gap-2"
              style={{ borderTop: "1px solid var(--grid)" }}
            >
              <button
                type="button"
                className="pp-btn text-xs"
                disabled={savingEdit}
                onClick={closeEditModal}
              >
                取消
              </button>
              <button
                type="submit"
                className="pp-btn pp-btn-primary text-xs"
                disabled={savingEdit}
              >
                {savingEdit ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                保存修改
              </button>
            </div>
          </form>
          );
        })()}
      </Modal>
    </div>
  );
}
