import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Check,
  CheckCircle2,
  ClipboardPaste,
  CloudDownload,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  Gauge,
  Globe2,
  GripVertical,
  KeyRound,
  ListFilter,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  Shield,
  Trash2,
  Tv,
  Zap,
} from "lucide-react";
import { api } from "../api/client";
import { QuotaGuardCard } from "../components/QuotaGuardCard";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { NodeExitProbeDrawer } from "../components/NodeExitProbeDrawer";
import { exitBadge } from "../utils/exitProbe";
import { Modal } from "../components/Modal";
import { StatusBadge } from "../components/StatusBadge";
import { useToast } from "../components/ToastProvider";
import { EmptyState, StatusBanner } from "../components/ui";
import { useMoveFlash, useTouchOrCompact } from "../hooks/useUiMotion";
import { computeDragPreviewOrder, hasOrderChanged, moveItemByStep, reorderItemsByKeyOrder } from "../utils/uiHelpers";
import type {
  ExitProbeResult,
  TraceNode,
  ExternalSubscription,
  FeatureFlags,
  IPTVStatus,
  MaskedNode,
  NodesResponse,
  SubscriptionLinksResponse,
  SubscriptionNodePreview,
  CDTScope,
  VPSMonitor,
  VPSProvider,
  VPSTestResponse,
} from "../types";
import { formatGB, quotaColor, VPS_PROVIDER_LABELS } from "../utils/format";
import { detourBadge, detourChoices, detourPreview, detourReferences } from "../utils/nodeDetour";
import { formatServerEndpoint, maskNodeLabel, maskServerEndpoint, maskSni } from "../utils/serverMask";
import { copyToClipboard } from "../utils/settingsMeta";
import {
  CDT_FREE_GB,
  EMPTY_VPS_FORM,
  applyVpsProviderChange,
  buildVpsSavePayload,
  buildVpsTestPayload,
  type VpsFormState,
} from "../utils/vpsForm";
import {
  DEFAULT_SNELL_FIELDS,
  applySnellVersionChange,
  buildSnellPayloadFields,
  isSnellClashCompatible,
  isSnellSingboxCompatible,
  isSnellSurgeCompatible,
  normalizeSnellVersion,
  validateSnellForm,
  type SnellDnsIpPrefChoice,
  type SnellFormFields,
  type SnellModeChoice,
  type SnellObfsChoice,
  type SnellReuseChoice,
  type SnellVersion,
} from "../utils/snellForm";

interface NodesManagerProps {
  data: NodesResponse;
  features?: FeatureFlags;
  onUpdated: (next: NodesResponse) => void;
  onRefreshNodes?: () => Promise<void>;
  activeTab?: "subscriptions" | "manual";
  onTabChange?: (tab: "subscriptions" | "manual") => void;
  autoOpenVpsModal?: boolean;
  onConsumedVpsModal?: () => void;
  onGoSettings?: () => void;
}

const DEFAULT_EXCLUDE_REGEX =
  "(剩余|流量|到期|过期|官网|群组|频道|通知|重置|维护|客服|套餐|失效|失联|地址|Expire|Traffic|Reset|Website)";

interface SubFormState {
  name: string;
  url: string;
  enabled: boolean;
  user_agent: string;
  custom_ua: string;
  use_proxy: boolean;
  exclude_regex: string;
  include_regex: string;
  name_prefix: string;
  tier: "standard" | "premium" | "bulk";
  tags: string;
  refresh_interval_hours: number;
  auto_publish: boolean;
  sync_now: boolean;
}

const EMPTY_SUB_FORM: SubFormState = {
  name: "",
  url: "",
  enabled: true,
  user_agent: "clash-verge",
  custom_ua: "",
  use_proxy: false,
  exclude_regex: DEFAULT_EXCLUDE_REGEX,
  include_regex: "",
  name_prefix: "",
  tier: "bulk",
  tags: "",
  refresh_interval_hours: 12,
  auto_publish: false,
  sync_now: true,
};

interface NodeFormState extends SnellFormFields {
  tag: string;
  detour: string;
  type: "trojan" | "vless" | "shadowsocks" | "vmess" | "hysteria2" | "tuic" | "anytls" | "socks" | "snell";
  server: string;
  server_port: number;
  enabled: boolean;
  note: string;
  tier: "standard" | "premium" | "bulk";
  tags: string;
  username: string;
  password: string;
  uuid: string;
  method: string;
  flow: string;
  tls_enabled: boolean;
  sni: string;
  insecure: boolean;
  alpn: string;
  fingerprint: string;
  reality_enabled: boolean;
  reality_public_key: string;
  reality_short_id: string;
  transport_type: "" | "ws" | "grpc";
  ws_path: string;
  ws_host: string;
  grpc_service_name: string;
}

const EMPTY_FORM: NodeFormState = {
  ...DEFAULT_SNELL_FIELDS,
  tag: "",
  detour: "",
  type: "trojan",
  server: "",
  server_port: 443,
  enabled: true,
  note: "",
  tier: "standard",
  tags: "",
  username: "",
  password: "",
  uuid: "",
  method: "aes-256-gcm",
  flow: "",
  tls_enabled: true,
  sni: "",
  insecure: false,
  alpn: "",
  fingerprint: "",
  reality_enabled: false,
  reality_public_key: "",
  reality_short_id: "",
  transport_type: "",
  ws_path: "",
  ws_host: "",
  grpc_service_name: "",
};

const FORMAT_LABELS: Record<string, string> = {
  clash_yaml: "Clash YAML",
  singbox_json: "sing-box JSON",
  uri_list: "URI 列表",
};

function formatExpireTs(ts?: number): string {
  if (!ts || ts <= 0) return "长期有效";
  const dt = new Date(ts * 1000);
  if (Number.isNaN(dt.getTime())) return "-";
  const dateStr = dt.toLocaleDateString("zh-CN", { year: "numeric", month: "2-digit", day: "2-digit" });
  const daysLeft = Math.ceil((ts * 1000 - Date.now()) / 86400000);
  if (daysLeft < 0) return `已过期 (${dateStr})`;
  return `${dateStr}（剩余 ${daysLeft} 天）`;
}

export function NodesManager({
  data,
  features,
  onUpdated,
  onRefreshNodes,
  activeTab: activeTabProp,
  onTabChange,
  autoOpenVpsModal = false,
  onConsumedVpsModal,
  onGoSettings,
}: NodesManagerProps) {
  const defaultTab: "subscriptions" | "manual" =
    data.nodes.length === 0 ? "subscriptions" : "manual";
  const [localTab, setLocalTab] = useState<"subscriptions" | "manual">(defaultTab);
  const activeTab = onTabChange ? (activeTabProp ?? defaultTab) : localTab;
  const setActiveTab = (next: "subscriptions" | "manual") => {
    if (onTabChange) {
      if (next !== activeTab) onTabChange(next);
    } else {
      setLocalTab(next);
    }
  };
  const [busy, setBusy] = useState(false);
  const [nodeDrag, setNodeDrag] = useState<{
    draggedId: string;
    previewOrder: string[];
  } | null>(null);
  const nodeDragRef = useRef<{
    draggedId: string;
    initialOrder: string[];
    previewOrder: string[];
    rafId: number | null;
  } | null>(null);
  const [pendingDelete, setPendingDelete] = useState<
    | { kind: "sub"; sub: ExternalSubscription }
    | { kind: "node"; node: MaskedNode }
    | { kind: "vps"; monitor: VPSMonitor }
    | null
  >(null);
  const { flash } = useToast();
  const isTouchOrCompact = useTouchOrCompact();
  const { triggerFlash, getFlashClass } = useMoveFlash();

  // External Subscriptions state
  const [subscriptions, setSubscriptions] = useState<ExternalSubscription[]>([]);
  const [fetchProxyConfigured, setFetchProxyConfigured] = useState(false);
  const [syncingAllSubs, setSyncingAllSubs] = useState(false);
  const [syncingSubId, setSyncingSubId] = useState<string | null>(null);
  const [showSubModal, setShowSubModal] = useState(false);
  const [editingSubId, setEditingSubId] = useState<string | null>(null);
  const [subForm, setSubForm] = useState<SubFormState>(EMPTY_SUB_FORM);
  const [savingSub, setSavingSub] = useState(false);

  // Subscription nodes preview modal
  const [previewSub, setPreviewSub] = useState<ExternalSubscription | null>(null);
  const [previewNodes, setPreviewNodes] = useState<SubscriptionNodePreview[]>([]);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [previewQuery, setPreviewQuery] = useState("");

  // URI import modal
  const [showImport, setShowImport] = useState(false);
  const [uriText, setUriText] = useState("");

  // Structured add/edit modal
  const [showForm, setShowForm] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState<NodeFormState>(EMPTY_FORM);
  const [formError, setFormError] = useState("");
  const editing = data.nodes.find((node) => node.id === editingId);
  const choices = useMemo(
    () => detourChoices(data.detour_options, form.tag, editing?.effective_tag || editing?.tag),
    [data.detour_options, form.tag, editing]
  );
  const selected = choices.flatMap(({ items }) => items).find((item) => item.tag === form.detour);
  const preview = detourPreview(form.tag, form.detour, selected);
  const dependents = pendingDelete?.kind === "node" ? detourReferences(data.nodes, pendingDelete.node) : [];

  // Subscription links (masked by default)
  const [subLinks, setSubLinks] = useState<SubscriptionLinksResponse | null>(null);
  const [revealed, setRevealed] = useState(false);
  const [copiedUrl, setCopiedUrl] = useState("");

  // Node server & SNI visibility (always semi-masked on mount, never persisted)
  const [showServers, setShowServers] = useState(false);

  // Optional IPTV module
  const [iptvStatus, setIptvStatus] = useState<IPTVStatus | null>(null);
  const [refreshingIptv, setRefreshingIptv] = useState(false);

  // VPS Traffic Quota Monitors (KiwiVM / SolusVM / Aliyun CDT)
  const [vpsMonitors, setVpsMonitors] = useState<VPSMonitor[]>([]);
  const [savingVpsOrder, setSavingVpsOrder] = useState(false);
  const [vpsDrag, setVpsDrag] = useState<{ draggedId: string; previewOrder: string[] } | null>(null);
  const vpsDragRef = useRef<{
    draggedId: string;
    initialOrder: string[];
    previewOrder: string[];
    rafId: number | null;
  } | null>(null);
  const vpsCardRefs = useRef(new Map<string, HTMLDivElement>());
  const [refreshingVps, setRefreshingVps] = useState(false);
  const [clearingFuseId, setClearingFuseId] = useState<string | null>(null);
  const [drillingFuseId, setDrillingFuseId] = useState<string | null>(null);
  const [refreshingVpsId, setRefreshingVpsId] = useState<string | null>(null);
  const [showVpsModal, setShowVpsModal] = useState(false);
  const [editingVpsId, setEditingVpsId] = useState<string | null>(null);
  const [vpsForm, setVpsForm] = useState<VpsFormState>(EMPTY_VPS_FORM);
  const [savingVps, setSavingVps] = useState(false);
  const [testingVps, setTestingVps] = useState(false);
  const [vpsTestRes, setVpsTestRes] = useState<VPSTestResponse | null>(null);

  const [exitResults, setExitResults] = useState<Record<string, ExitProbeResult>>({});
  const [exitReason, setExitReason] = useState("");
  const [exitNode, setExitNode] = useState<{ name: string; displayName: string; source: TraceNode["source"]; protocol: string; detour?: string } | null>(null);

  useEffect(() => {
    let active = true;
    api.getNodeExitProbeCache().then((cache) => {
      if (!active) return;
      setExitResults((current) => ({ ...cache.results, ...current }));
      if (cache.supported === false) setExitReason(cache.reason || "当前网关不支持出口体检");
    }).catch(() => {});
    return () => { active = false; };
  }, []);

  const exitAction = (node: MaskedNode | SubscriptionNodePreview) => {
    const name = ("probe_tag" in node && node.probe_tag) || node.effective_tag || node.tag;
    const accessibleName = showServers
      ? name
      : maskNodeLabel(name, node.server, "sni" in node ? node.sni : undefined);
    const disabledFeed = !("enabled" in node) && previewSub?.enabled === false;
    const reason = disabledFeed
      ? "请先启用该订阅"
      : !node.client_compat.singbox
        ? node.type === "snell"
          ? "Snell 节点出口体检需网关 sing-box >= 1.14.0 且为标准 v4–v6 节点（不含独立 UDP 端口或 obfs-uri）"
          : "当前协议仅客户端（Surge / Mihomo）可用，不支持网关 sing-box 出口体检"
        : features?.nexttrace_available
          ? ""
          : exitReason;
    const cached = Object.prototype.hasOwnProperty.call(exitResults, name) && exitResults[name];
    const label = cached && !reason ? exitBadge(cached) : "";
    return (
      <span title={reason || "出口体检"} className="inline-flex align-middle">
        <button type="button" disabled={!!reason} aria-label={`出口体检 ${accessibleName}`}
          className="pp-btn !px-1.5 !py-1 !text-[11px] !gap-1 min-h-6"
          style={label ? { color: "var(--accent)", background: "var(--accent-soft)", borderColor: "transparent" } : undefined}
          onClick={() => setExitNode({
            name, displayName: accessibleName, source: "enabled" in node ? "manual" : "subscription",
            protocol: node.proto_label, detour: node.detour,
          })}>
          <Globe2 size={13} /> {label}
        </button>
      </span>
    );
  };

  const loadSubscriptions = async () => {
    try {
      const res = await api.listSubscriptions();
      setSubscriptions(res.subscriptions || []);
      setFetchProxyConfigured(Boolean(res.fetch_proxy_configured));
    } catch {
      // ignore
    }
  };

  const loadVpsMonitors = async () => {
    try {
      const res = await api.listVpsMonitors();
      setVpsMonitors(res.monitors || []);
    } catch {
      // ignore
    }
  };

  const orderVpsMonitors = (ids: string[]) =>
    reorderItemsByKeyOrder(vpsMonitors, vpsMonitors.map((m) => m.id), ids);
  const displayedVpsMonitors = vpsDrag ? orderVpsMonitors(vpsDrag.previewOrder) : vpsMonitors;

  const clearVpsDrag = () => {
    if (vpsDragRef.current?.rafId != null) window.cancelAnimationFrame(vpsDragRef.current.rafId);
    vpsDragRef.current = null;
    setVpsDrag(null);
  };

  const saveVpsOrder = async (ids: string[]): Promise<boolean> => {
    setSavingVpsOrder(true);
    // Show the new order at once; the reply or a reload settles it.
    setVpsMonitors(orderVpsMonitors(ids));
    try {
      const res = await api.reorderVpsMonitors(ids);
      setVpsMonitors(res.monitors || []);
      return true;
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
      setVpsMonitors(vpsMonitors);
      await loadVpsMonitors();
      return false;
    } finally {
      setSavingVpsOrder(false);
    }
  };

  const commitVpsDragDrop = () => {
    const active = vpsDragRef.current;
    clearVpsDrag();
    if (active && hasOrderChanged(active.initialOrder, active.previewOrder)) {
      void saveVpsOrder(active.previewOrder);
    }
  };

  const stepVpsOrder = async (id: string, index: number, delta: -1 | 1) => {
    const { next, moved } = moveItemByStep(vpsMonitors.map((m) => m.id), index, delta);
    if (!savingVpsOrder && moved && (await saveVpsOrder(next))) triggerFlash(id);
  };

  const monitorByNodeName = useMemo(() => {
    const map = new Map<string, VPSMonitor>();
    for (const m of vpsMonitors) {
      if (!m.node_name || !m.enabled) continue;
      // Show the most used quota when several share a node, whatever the card order.
      const cur = map.get(m.node_name);
      if (!cur || (m.usage?.used_pct ?? -1) > (cur.usage?.used_pct ?? -1)) map.set(m.node_name, m);
    }
    return map;
  }, [vpsMonitors]);

  const loadLinks = async (rev: boolean) => {
    try {
      const res = await api.getSubscriptionLinks(rev);
      setSubLinks(res);
      setRevealed(rev);
    } catch {
      // ignore
    }
  };

  const loadIptv = async () => {
    if (features && !features.iptv_enabled) {
      setIptvStatus(null);
      return;
    }
    try {
      const st = await api.getIptvStatus();
      setIptvStatus(st);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void loadSubscriptions();
    void loadLinks(false);
    void loadIptv();
    void loadVpsMonitors();
  }, [data.devices, features?.iptv_enabled]);

  useEffect(() => {
    if (autoOpenVpsModal) {
      setActiveTab("manual");
      openCreateVps();
      onConsumedVpsModal?.();
    }
  }, [autoOpenVpsModal]);

  // ---------------- External Subscriptions Handlers ----------------

  const totalSubActiveNodes = useMemo(
    () => subscriptions.filter((s) => s.enabled).reduce((acc, s) => acc + (s.enabled_count || 0), 0),
    [subscriptions]
  );

  const openCreateSub = () => {
    setEditingSubId(null);
    setSubForm(EMPTY_SUB_FORM);
    setShowSubModal(true);
  };

  const openEditSub = (s: ExternalSubscription) => {
    setEditingSubId(s.id);
    const isPreset = ["clash-verge", "mihomo", "sing-box"].includes((s.user_agent || "").toLowerCase());
    setSubForm({
      name: s.name,
      url: "",
      enabled: s.enabled,
      user_agent: isPreset ? s.user_agent.toLowerCase() : "custom",
      custom_ua: isPreset ? "" : s.user_agent,
      use_proxy: s.use_proxy,
      exclude_regex: s.exclude_regex,
      include_regex: s.include_regex,
      name_prefix: s.name_prefix,
      tier: s.tier || "bulk",
      tags: (s.tags || []).join(", "),
      refresh_interval_hours: s.refresh_interval_hours ?? 12,
      auto_publish: Boolean(s.auto_publish),
      sync_now: false,
    });
    setShowSubModal(true);
  };

  const handleSaveSub = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingSub(true);
    try {
      const effectiveUa =
        subForm.user_agent === "custom" ? subForm.custom_ua.trim() || "clash-verge" : subForm.user_agent;
      const payload: Record<string, unknown> = {
        name: subForm.name.trim(),
        enabled: subForm.enabled,
        user_agent: effectiveUa,
        use_proxy: subForm.use_proxy,
        exclude_regex: subForm.exclude_regex,
        include_regex: subForm.include_regex,
        name_prefix: subForm.name_prefix,
        tier: subForm.tier,
        tags: subForm.tags
          .split(/[,，]/)
          .map((x) => x.trim())
          .filter(Boolean),
        refresh_interval_hours: Math.max(0, Number(subForm.refresh_interval_hours) || 0),
        auto_publish: subForm.auto_publish,
        sync_now: subForm.sync_now,
      };
      if (subForm.url.trim()) {
        payload.url = subForm.url.trim();
      }
      const res = editingSubId
        ? await api.updateSubscription(editingSubId, payload)
        : await api.createSubscription(payload);
      setSubscriptions(res.subscriptions || []);
      setFetchProxyConfigured(Boolean(res.fetch_proxy_configured));
      setShowSubModal(false);
      if (onRefreshNodes) await onRefreshNodes();

      if (res.sync_result) {
        if (res.sync_result.auto_publish_error) {
          flash("warn", `订阅已保存并同步，但自动发布失败：${res.sync_result.auto_publish_error}`);
        } else if (res.sync_result.ok) {
          flash(
            "ok",
            `订阅「${res.subscription?.name || subForm.name}」已保存并同步 ${res.subscription?.enabled_count ?? 0} 个有效节点` +
              (res.sync_result.auto_published ? "（已自动发布）" : "")
          );
        } else {
          flash("error", `订阅已保存，但首次同步失败：${res.sync_result.error || "未知错误"}`);
        }
      } else {
        flash("ok", editingSubId ? "订阅配置已更新" : "订阅已添加");
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingSub(false);
    }
  };

  const handleToggleSub = async (s: ExternalSubscription) => {
    setBusy(true);
    try {
      const res = await api.updateSubscription(s.id, { enabled: !s.enabled });
      setSubscriptions(res.subscriptions || []);
      if (onRefreshNodes) await onRefreshNodes();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteSub = (s: ExternalSubscription) => {
    setPendingDelete({ kind: "sub", sub: s });
  };

  const confirmDeleteSub = async (s: ExternalSubscription) => {
    setBusy(true);
    try {
      const res = await api.deleteSubscription(s.id);
      setSubscriptions(res.subscriptions || []);
      setPendingDelete(null);
      if (onRefreshNodes) {
        try {
          await onRefreshNodes();
        } catch (refreshEx) {
          const msg = refreshEx instanceof Error ? refreshEx.message : String(refreshEx);
          flash("warn", `已删除订阅「${s.name}」，但刷新节点列表失败：${msg}`);
          return;
        }
      }
      flash("ok", `已删除订阅「${s.name}」`);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  const handleSyncSub = async (s: ExternalSubscription) => {
    setSyncingSubId(s.id);
    try {
      const res = await api.syncSubscription(s.id);
      setSubscriptions(res.subscriptions || []);
      if (onRefreshNodes) await onRefreshNodes();
      if (res.auto_publish_error) {
        flash("warn", `订阅「${s.name}」已同步，但自动发布失败：${res.auto_publish_error}`);
      } else if (res.ok) {
        flash(
          "ok",
          `同步「${s.name}」成功：有效 ${res.subscription.enabled_count} 个节点` +
            (res.auto_published ? " · 已自动发布" : res.changed ? "（检测到节点变更，请前往「预演与发布」生效）" : "（节点无变化）")
        );
      } else {
        flash("error", `同步「${s.name}」失败：${res.error || "未知错误"}`);
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSyncingSubId(null);
    }
  };

  const handleSyncAllSubs = async () => {
    setSyncingAllSubs(true);
    try {
      const res = await api.syncAllSubscriptions();
      setSubscriptions(res.subscriptions || []);
      if (onRefreshNodes) await onRefreshNodes();
      const results = res.results || [];
      const okCount = results.filter((r) => r.ok).length;
      const failCount = results.length - okCount;
      const failedPublish = results.find((r) => r.auto_publish_error);
      if (failedPublish) {
        flash(failCount ? "error" : "warn",
          `同步完成：成功 ${okCount} 个，失败 ${failCount} 个。「${failedPublish.subscription.name}」自动发布失败：${failedPublish.auto_publish_error}`);
      } else if (failCount === 0) {
        flash("ok", `全部订阅同步完成（成功 ${okCount} 个）`);
      } else {
        flash("error", `同步完成：成功 ${okCount} 个，失败 ${failCount} 个`);
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSyncingAllSubs(false);
    }
  };

  const handlePreviewSubNodes = async (s: ExternalSubscription) => {
    setPreviewSub(s);
    setPreviewNodes([]);
    setPreviewQuery("");
    setLoadingPreview(true);
    try {
      const res = await api.previewSubscriptionNodes(s.id);
      setPreviewNodes(res.nodes || []);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setLoadingPreview(false);
    }
  };

  const filteredPreviewNodes = useMemo(() => {
    const q = previewQuery.trim().toLowerCase();
    if (!q) return previewNodes;
    return previewNodes.filter(
      (n) =>
        n.tag.toLowerCase().includes(q) ||
        n.proto_label.toLowerCase().includes(q) ||
        n.server.toLowerCase().includes(q) ||
        n.matched_regions.some((r) => r.toLowerCase().includes(q))
    );
  }, [previewNodes, previewQuery]);

  // ---------------- VPS & Manual Nodes Handlers ----------------

  const openCreateVps = () => {
    setEditingVpsId(null);
    setVpsForm(EMPTY_VPS_FORM);
    setVpsTestRes(null);
    setShowVpsModal(true);
  };

  const openEditVps = (m: VPSMonitor) => {
    setEditingVpsId(m.id);
    setVpsForm({
      name: m.name,
      node_name: m.node_name || "",
      provider: m.provider,
      veid: m.veid || "",
      api_key: "",
      api_hash: "",
      api_host: m.api_host || "",
      cdt_scope: m.cdt_scope || "overseas",
      quota_gb: m.quota_gb || CDT_FREE_GB[m.cdt_scope || "overseas"],
      fuse_enabled: m.fuse?.enabled ?? false,
      fuse_region: m.fuse?.region || "",
      fuse_instance_id: m.fuse?.instance_id || "",
      fuse_threshold_pct: m.fuse?.threshold_pct || 95,
      warn_threshold_pct: m.warn_threshold_pct || 80,
      enabled: m.enabled,
    });
    setVpsTestRes(null);
    setShowVpsModal(true);
  };

  const editingVps = useMemo(
    () => (editingVpsId ? vpsMonitors.find((m) => m.id === editingVpsId) ?? null : null),
    [vpsMonitors, editingVpsId]
  );
  const canKeepVpsSecrets = Boolean(editingVps && editingVps.provider === vpsForm.provider);

  const handleTestVps = async () => {
    setTestingVps(true);
    setVpsTestRes(null);
    try {
      const res = await api.testVpsMonitor(buildVpsTestPayload(vpsForm, editingVpsId));
      setVpsTestRes(res);
    } catch (ex) {
      setVpsTestRes({ ok: false, error: ex instanceof Error ? ex.message : String(ex) });
    } finally {
      setTestingVps(false);
    }
  };

  const handleSaveVps = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingVps(true);
    try {
      const payload = buildVpsSavePayload(vpsForm);
      const res = editingVpsId
        ? await api.updateVpsMonitor(editingVpsId, payload)
        : await api.createVpsMonitor(payload);
      setVpsMonitors(res.monitors || []);
      setShowVpsModal(false);
      flash("ok", editingVpsId ? "VPS 监控配置已更新" : "VPS 监控已添加并刷新配额");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingVps(false);
    }
  };

  const handleDrillFuse = async (m: VPSMonitor) => {
    setDrillingFuseId(m.id);
    try {
      const res = await api.drillVpsFuse(m.id);
      if (res.ok) flash("ok", `${m.name} 熔断演练通过：规则可以正常添加和删除`);
      else flash("error", `熔断演练失败：${res.error || "未知错误"}`);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setDrillingFuseId(null);
    }
  };

  const handleClearFuse = async (m: VPSMonitor) => {
    if (!window.confirm(
      "此操作不会调用阿里云删除安全组规则，仅清除面板本地熔断状态并关闭该监控的自动熔断开关。\n\n仅当您已在阿里云控制台手动清理规则（或密钥/实例已失效）时使用，确认继续？",
    )) return;
    setClearingFuseId(m.id);
    try {
      const res = await api.clearVpsFuse(m.id);
      setVpsMonitors(res.monitors);
      flash("ok", `${m.name} 本地熔断状态已清除，自动熔断已关闭`);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setClearingFuseId(null);
    }
  };

  const handleRefreshVps = async (monitorId?: string) => {
    if (monitorId) setRefreshingVpsId(monitorId);
    else setRefreshingVps(true);
    try {
      const res = await api.refreshVpsMonitors(monitorId);
      setVpsMonitors(res.monitors || []);
      flash("ok", "VPS 流量配额已刷新");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setRefreshingVpsId(null);
      setRefreshingVps(false);
    }
  };

  const handleDeleteVps = (m: VPSMonitor) => {
    setPendingDelete({ kind: "vps", monitor: m });
  };

  const confirmDeleteVps = async (m: VPSMonitor) => {
    setBusy(true);
    try {
      const res = await api.deleteVpsMonitor(m.id);
      setVpsMonitors(res.monitors || []);
      setPendingDelete(null);
      flash("ok", `已删除监控 ${m.name}`);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  const handleRefreshIptv = async () => {
    setRefreshingIptv(true);
    try {
      const next = await api.refreshIptv();
      setIptvStatus(next);
      flash(
        "ok",
        next.cache === "stale_fallback"
          ? `上游暂不可用，继续使用本地缓存（${next.channel_count} 频道）`
          : `IPTV 播放列表已刷新（共 ${next.channel_count} 频道）`
      );
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setRefreshingIptv(false);
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!uriText.trim()) return;
    setBusy(true);
    try {
      const next = await api.importNodeUris(uriText);
      onUpdated(next);
      setUriText("");
      setShowImport(false);
      flash("ok", "节点导入成功");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  const openCreate = () => {
    setEditingId(null);
    setFormError("");
    setForm(EMPTY_FORM);
    setShowForm(true);
  };

  const openEdit = (n: MaskedNode) => {
    setEditingId(n.id);
    setFormError("");
    const snellVer = n.type === "snell" ? normalizeSnellVersion(n.snell_version, 1) : 6;
    const snellReuse: SnellReuseChoice =
      n.type === "snell"
        ? typeof n.reuse === "boolean"
          ? n.reuse
            ? "true"
            : "false"
          : ""
        : "true";
    setForm({
      tag: n.tag,
      detour: n.detour || "",
      type: n.type,
      server: n.server,
      server_port: n.server_port,
      enabled: n.enabled,
      note: n.note || "",
      tier: n.tier || "standard",
      tags: (n.tags || []).join(", "),
      username: "",
      password: "",
      uuid: "",
      method: n.method || "aes-256-gcm",
      flow: n.flow || "",
      tls_enabled: n.tls_enabled,
      sni: n.sni || "",
      insecure: n.insecure,
      alpn: (n.alpn || []).join(", "),
      fingerprint: n.fingerprint || "",
      reality_enabled: n.reality_enabled,
      reality_public_key: "",
      reality_short_id: n.reality_short_id || "",
      transport_type: n.transport_type || "",
      ws_path: n.ws_path || "",
      ws_host: n.ws_host || "",
      grpc_service_name: n.grpc_service_name || "",
      psk: "",
      snell_version: snellVer,
      snell_reuse: snellReuse,
      tfo: Boolean(n.tfo),
      udp_port: n.udp_port && n.udp_port > 0 ? String(n.udp_port) : "",
      snell_obfs: ((n.snell_obfs || "") as SnellObfsChoice),
      obfs_host: n.obfs_host || "",
      obfs_uri: n.obfs_uri || "",
      snell_mode: ((n.snell_mode || "") as SnellModeChoice),
      dns_ip_preference: ((n.dns_ip_preference || "") as SnellDnsIpPrefChoice),
    });
    setShowForm(true);
  };

  const handleSaveForm = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError("");
    if (form.type === "snell") {
      const snellErr = validateSnellForm(
        form,
        Boolean(editingId),
        Boolean(editing && editing.type === "snell" && editing.has_secret)
      );
      if (snellErr) {
        setFormError(snellErr);
        return;
      }
    }
    setBusy(true);
    try {
      const snellPayload = form.type === "snell" ? buildSnellPayloadFields(form) : {};
      const payload = {
        tag: form.tag,
        detour: form.detour,
        type: form.type,
        server: form.server,
        server_port: Number(form.server_port),
        enabled: form.enabled,
        note: form.note,
        tier: form.tier,
        tags: form.tags
          .split(/[,，]/)
          .map((x) => x.trim())
          .filter(Boolean),
        username: form.username || undefined,
        password: form.password || undefined,
        uuid: form.uuid || undefined,
        method: form.method || undefined,
        flow: form.flow || undefined,
        tls_enabled:
          form.type === "shadowsocks" || form.type === "snell"
            ? false
            : form.type === "socks"
              ? editingId
                ? form.tls_enabled
                : false
              : form.tls_enabled,
        sni: form.sni || undefined,
        insecure: form.insecure,
        alpn: form.alpn
          .split(",")
          .map((x) => x.trim())
          .filter(Boolean),
        fingerprint: form.fingerprint || undefined,
        reality_enabled: form.reality_enabled,
        reality_public_key: form.reality_public_key || undefined,
        reality_short_id: form.reality_short_id || undefined,
        transport_type: form.transport_type,
        ws_path: form.ws_path || undefined,
        ws_host: form.ws_host || undefined,
        grpc_service_name: form.grpc_service_name || undefined,
        ...snellPayload,
      };
      const next = editingId ? await api.updateNode(editingId, payload) : await api.createNode(payload);
      onUpdated(next);
      setShowForm(false);
      flash("ok", editingId ? "节点已更新" : "节点已创建");
    } catch (ex) {
      setFormError(ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  const handleToggle = async (n: MaskedNode) => {
    const refs = detourReferences(data.nodes, n);
    if (refs.length) {
      flash("error", `请先修改「${refs.map((item) => item.effective_tag || item.tag).join("」「")}」的前置中转，再停用此节点。`);
      return;
    }
    setBusy(true);
    try {
      onUpdated(await api.toggleNode(n.id, !n.enabled));
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  const clearNodeDrag = () => {
    if (nodeDragRef.current?.rafId != null) {
      window.cancelAnimationFrame(nodeDragRef.current.rafId);
    }
    nodeDragRef.current = null;
    setNodeDrag(null);
  };

  const handleCommitNodeOrder = async (ids: string[]): Promise<boolean> => {
    setBusy(true);
    try {
      onUpdated(await api.reorderNodes(ids));
      return true;
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
      return false;
    } finally {
      setBusy(false);
    }
  };

  const handleStepNodeOrder = async (nodeId: string, index: number, delta: -1 | 1) => {
    if (busy) return;
    const ids = data.nodes.map((item) => item.id);
    const { next, moved } = moveItemByStep(ids, index, delta);
    if (!moved) return;
    const ok = await handleCommitNodeOrder(next);
    if (ok) {
      triggerFlash(nodeId);
    }
  };

  const commitNodeDragDrop = () => {
    const active = nodeDragRef.current;
    clearNodeDrag();
    if (!active) return;
    if (hasOrderChanged(active.initialOrder, active.previewOrder)) {
      void handleCommitNodeOrder(active.previewOrder);
    }
  };

  const displayedManualNodes = useMemo(() => {
    if (!nodeDrag) return data.nodes;
    const byId = new Map(data.nodes.map((n) => [n.id, n]));
    const ordered: MaskedNode[] = [];
    for (const id of nodeDrag.previewOrder) {
      const item = byId.get(id);
      if (item) {
        ordered.push(item);
        byId.delete(id);
      }
    }
    for (const leftover of byId.values()) {
      ordered.push(leftover);
    }
    return ordered;
  }, [data.nodes, nodeDrag]);

  const handleDelete = (n: MaskedNode) => {
    setPendingDelete({ kind: "node", node: n });
  };

  const confirmDeleteNode = async (n: MaskedNode) => {
    setBusy(true);
    try {
      onUpdated(await api.deleteNode(n.id));
      setPendingDelete(null);
      flash("ok", `已删除节点 ${n.tag}`);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  const copyText = async (url: string) => {
    if (await copyToClipboard(url)) {
      setCopiedUrl(url);
      window.setTimeout(() => setCopiedUrl(""), 2000);
    } else {
      flash("error", "复制失败，请手动选中复制");
    }
  };

  const iptvEnabled = Boolean(features?.iptv_enabled && iptvStatus?.enabled);

  return (
    <div className="space-y-5">
      {/* Header + Segmented Tab Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="text-xl font-semibold m-0">节点与订阅</h2>
          <div className="inline-flex items-center rounded-lg p-0.5 text-xs" style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}>
            <button
              type="button"
              onClick={() => setActiveTab("subscriptions")}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md cursor-pointer transition"
              style={{
                background: activeTab === "subscriptions" ? "var(--surface-1)" : "transparent",
                color: activeTab === "subscriptions" ? "var(--accent)" : "var(--text-secondary)",
                fontWeight: activeTab === "subscriptions" ? 600 : 400,
                boxShadow: activeTab === "subscriptions" ? "0 1px 2px rgba(0,0,0,0.08)" : "none",
              }}
            >
              <CloudDownload size={13} />
              外部订阅
              <span className="pp-chip !py-0 !px-1.5 text-[10px]">{subscriptions.length}</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("manual")}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md cursor-pointer transition"
              style={{
                background: activeTab === "manual" ? "var(--surface-1)" : "transparent",
                color: activeTab === "manual" ? "var(--accent)" : "var(--text-secondary)",
                fontWeight: activeTab === "manual" ? 600 : 400,
                boxShadow: activeTab === "manual" ? "0 1px 2px rgba(0,0,0,0.08)" : "none",
              }}
            >
              <Server size={13} />
              自建节点
              <span className="pp-chip !py-0 !px-1.5 text-[10px]">{data.nodes.length}</span>
            </button>
          </div>
        </div>

        <div className="flex gap-2">
          {activeTab === "subscriptions" ? (
            <>
              {subscriptions.length > 0 && (
                <button className="pp-btn" disabled={syncingAllSubs} onClick={() => void handleSyncAllSubs()}>
                  <RefreshCw size={14} className={syncingAllSubs ? "animate-spin" : ""} />
                  {syncingAllSubs ? "同步中..." : "全部同步"}
                </button>
              )}
              <button className="pp-btn pp-btn-primary" onClick={openCreateSub}>
                <Plus size={14} /> 添加订阅
              </button>
            </>
          ) : (
            <>
              <button className="pp-btn" onClick={() => setShowImport(true)}>
                <ClipboardPaste size={14} /> 粘贴 URI 导入
              </button>
              <button className="pp-btn pp-btn-primary" onClick={openCreate}>
                <Plus size={14} /> 手动添加节点
              </button>
            </>
          )}
        </div>
      </div>

      {/* ==================== TAB 1: 外部订阅 ==================== */}
      {activeTab === "subscriptions" && (
        <div className="space-y-4">
          {/* Summary Strip */}
          <div className="pp-card px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex flex-wrap items-center gap-3">
              <span>
                已配置 <strong>{subscriptions.length}</strong> 个订阅源
              </span>
              <span style={{ color: "var(--text-muted)" }}>·</span>
              <span>
                启用中有效节点 <strong>{totalSubActiveNodes}</strong> 个
              </span>
              <span style={{ color: "var(--text-muted)" }}>·</span>
              <span style={{ color: "var(--text-secondary)" }}>
                支持 Clash/Mihomo YAML、sing-box JSON、Base64/明文 URI（含 Hysteria2 / TUIC / AnyTLS / VLESS / Trojan / Shadowsocks / VMess / SOCKS5 / Snell）
              </span>
            </div>
            {fetchProxyConfigured && (
              <span className="pp-chip text-[11px]">已配置代理拉取通道</span>
            )}
          </div>

          {subscriptions.length === 0 ? (
            <EmptyState
              className="pp-card"
              icon={<CloudDownload size={26} style={{ color: "var(--accent)" }} />}
              title="尚未添加外部订阅"
              description="添加第三方外部订阅链接后，PolicyGate 会自动解析节点、过滤剩余流量/到期提示等无效条目，并按地区正则自动归类，实现自建节点与外部订阅整合，统一编译下发至 sing-box、Mihomo 与 Surge。"
              action={
                <button className="pp-btn pp-btn-primary text-xs" onClick={openCreateSub}>
                  <Plus size={14} /> 添加第一个外部订阅
                </button>
              }
            />
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 2xl:grid-cols-3 3xl:grid-cols-4 gap-3.5">
              {subscriptions.map((sub) => {
                const isSyncing = syncingSubId === sub.id;
                const ui = sub.userinfo;
                const usedBytes = ui ? (ui.upload || 0) + (ui.download || 0) : 0;
                const totalBytes = ui?.total || 0;
                const usedPct = totalBytes > 0 ? Math.min(100, Math.round((usedBytes / totalBytes) * 1000) / 10) : 0;
                const barColor =
                  usedPct >= 90 ? "var(--critical)" : usedPct >= 75 ? "var(--warning)" : "var(--good)";

                return (
                  <div
                    key={sub.id}
                    className="pp-card p-4 space-y-3 text-xs flex flex-col"
                    style={{
                      opacity: sub.enabled ? 1 : 0.65,
                      borderColor: sub.last_status === "error" ? "var(--critical)" : undefined,
                    }}
                  >
                    {/* Card Header */}
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0 space-y-1">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-semibold text-sm">{sub.name}</span>
                          <StatusBadge
                            state={
                              sub.last_status === "ok"
                                ? "ok"
                                : sub.last_status === "error"
                                ? "error"
                                : "warn"
                            }
                            label={
                              sub.last_status === "ok"
                                ? "同步正常"
                                : sub.last_status === "error"
                                ? "同步失败"
                                : "待同步"
                            }
                          />
                          {sub.format && (
                            <span className="pp-chip !py-0 !px-1.5 text-[10px]">
                              {FORMAT_LABELS[sub.format] || sub.format}
                            </span>
                          )}
                          <span className="pp-chip !py-0 !px-1.5 text-[10px]">
                            {sub.refresh_interval_hours > 0 ? `每 ${sub.refresh_interval_hours}h` : "仅手动"}
                          </span>
                          {sub.use_proxy && <span className="pp-chip !py-0 !px-1.5 text-[10px]">代理拉取</span>}
                          {sub.auto_publish && (
                            <span
                              className="px-1.5 py-0 rounded text-[10px] font-medium"
                              style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                            >
                              自动发布
                            </span>
                          )}
                        </div>
                        <div className="mono text-[11px] truncate" style={{ color: "var(--text-muted)" }}>
                          {sub.url_masked}
                          {sub.name_prefix ? ` · 前缀：${sub.name_prefix}` : ""}
                        </div>
                      </div>

                      <button
                        type="button"
                        className="pp-btn !py-1 !px-2 text-[11px] shrink-0"
                        disabled={busy}
                        onClick={() => void handleToggleSub(sub)}
                        style={{
                          borderColor: sub.enabled ? "var(--good)" : "var(--border)",
                          color: sub.enabled ? "var(--good-ink)" : "var(--text-muted)",
                        }}
                      >
                        {sub.enabled ? "已启用" : "已停用"}
                      </button>
                    </div>

                    {/* Node counts & protocol breakdown */}
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="pp-chip pp-chip-scene text-[11px] font-medium">
                        有效 {sub.enabled_count}
                      </span>
                      {sub.filtered_out_count > 0 && (
                        <span className="pp-chip text-[11px]">过滤 {sub.filtered_out_count}</span>
                      )}
                      {sub.skipped_unsupported_count > 0 && (
                        <span
                          className="px-2 py-0.5 rounded-full text-[11px]"
                          style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                          title={Object.entries(sub.skipped_reasons || {})
                            .map(([k, v]) => `${k} (${v})`)
                            .join("\n")}
                        >
                          跳过不支持 {sub.skipped_unsupported_count}
                        </span>
                      )}
                      {Object.entries(sub.protocol_counts || {}).map(([proto, cnt]) => (
                        <span key={proto} className="pp-chip mono text-[10px]">
                          {proto}: {cnt}
                        </span>
                      ))}
                    </div>

                    {/* Subscription-Userinfo Traffic Bar */}
                    {ui && totalBytes > 0 && (
                      <div className="space-y-1 p-2.5 rounded-lg" style={{ background: "var(--surface-2)" }}>
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                          <span className="mono font-medium">
                            已用 {formatGB(usedBytes)} / {formatGB(totalBytes)} ({usedPct}%)
                          </span>
                          <span style={{ color: "var(--text-secondary)" }}>
                            到期：{formatExpireTs(ui.expire)}
                          </span>
                        </div>
                        <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--surface-1)" }}>
                          <div
                            className="h-full rounded-full"
                            style={{ width: `${usedPct}%`, background: barColor }}
                          />
                        </div>
                      </div>
                    )}

                    {/* Error banner */}
                    {sub.last_error && (
                      <div
                        className="px-2.5 py-1.5 rounded-lg text-[11px] break-all"
                        style={{
                          background: "var(--critical-soft)",
                          color: "var(--critical-ink)",
                          border: "1px solid var(--critical)",
                        }}
                      >
                        最近错误：{sub.last_error}
                      </div>
                    )}

                    {/* Footer metadata & actions */}
                    <div
                      className="flex flex-wrap items-center justify-between gap-2 pt-2 mt-auto"
                      style={{ borderTop: "1px solid var(--grid)" }}
                    >
                      <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                        {sub.last_sync_at
                          ? `同步于 ${new Date(sub.last_sync_at).toLocaleString("zh-CN", { hour12: false })}`
                          : "尚未同步"}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          className="pp-btn !py-1 !px-2 text-[11px]"
                          disabled={isSyncing}
                          onClick={() => void handleSyncSub(sub)}
                        >
                          <RefreshCw size={12} className={isSyncing ? "animate-spin" : ""} />
                          {isSyncing ? "同步中..." : "立即同步"}
                        </button>
                        <button
                          type="button"
                          className="pp-btn !py-1 !px-2 text-[11px]"
                          onClick={() => void handlePreviewSubNodes(sub)}
                        >
                          <ListFilter size={12} /> 预览节点
                        </button>
                        <button
                          type="button"
                          className="pp-btn !p-1"
                          onClick={() => openEditSub(sub)}
                          title="编辑订阅"
                        >
                          <Pencil size={12} />
                        </button>
                        <button
                          type="button"
                          className="pp-btn !p-1 pp-btn-danger"
                          disabled={busy}
                          onClick={() => void handleDeleteSub(sub)}
                          title="删除订阅"
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {exitReason && (
        <div role="status" className="rounded-lg px-3 py-2 text-xs text-[var(--text-secondary)] bg-[var(--surface-2)]">
          {exitReason}
        </div>
      )}
      {exitNode && (
        <NodeExitProbeDrawer
          key={`${exitNode.source}:${exitNode.name}`}
          {...exitNode}
          traceAvailable={features?.nexttrace_available}
          maskTarget={!showServers}
          reason={exitReason}
          result={Object.prototype.hasOwnProperty.call(exitResults, exitNode.name) ? exitResults[exitNode.name] : undefined}
          onClose={() => setExitNode(null)}
          onResult={(result) => setExitResults((current) => ({ ...current, [exitNode.name]: result }))}
        />
      )}

      {/* ==================== TAB 2: 自建节点 ==================== */}
      {activeTab === "manual" && (
        <div className="space-y-5">
          {/* Nodes Table */}
          <div className="pp-card overflow-hidden">
            <div className="pg-node-list overflow-x-auto">
              {data.nodes.length > 0 && (
                <div className="pg-node-mobile-bar">
                  <span className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                    服务器地址
                  </span>
                  <button
                    type="button"
                    onClick={() => setShowServers((prev) => !prev)}
                    aria-pressed={showServers}
                    aria-label={showServers ? "隐藏服务器地址" : "显示服务器地址"}
                    title={showServers ? "点击隐藏服务器地址" : "点击显示服务器地址"}
                    data-testid="toggle-server-visibility-mobile-manual"
                    className="pp-btn !py-1 !px-2 text-[11px]"
                  >
                    {showServers ? <EyeOff size={12} /> : <Eye size={12} />}
                    <span>{showServers ? "隐藏地址" : "显示地址"}</span>
                  </button>
                </div>
              )}
              <table className="pg-node-manual w-full min-w-[880px] text-left border-collapse text-[13px]">
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--text-secondary)" }}>
                    <th className="pg-desktop-only py-2.5 pl-2.5 pr-1 w-8 text-xs font-semibold whitespace-nowrap" aria-label="排序" />
                    <th className="py-2.5 px-3 text-xs font-semibold whitespace-nowrap">节点名称</th>
                    <th className="py-2.5 px-3 text-xs font-semibold whitespace-nowrap">协议</th>
                    <th className="py-2.5 px-3 text-xs font-semibold whitespace-nowrap">
                      <span className="inline-flex items-center gap-1.5">
                        <span>服务器</span>
                        <button
                          type="button"
                          onClick={() => setShowServers((prev) => !prev)}
                          aria-pressed={showServers}
                          aria-label={showServers ? "隐藏服务器地址" : "显示服务器地址"}
                          title={showServers ? "点击隐藏服务器地址" : "点击显示服务器地址"}
                          data-testid="toggle-server-visibility-manual"
                          className="pg-header-eye-btn"
                        >
                          {showServers ? <EyeOff size={13} /> : <Eye size={13} />}
                        </button>
                      </span>
                    </th>
                    <th className="py-2.5 px-3 text-xs font-semibold whitespace-nowrap">命中地区</th>
                    <th className="py-2.5 px-3 text-xs font-semibold whitespace-nowrap">客户端兼容</th>
                    <th className="py-2.5 px-3 text-xs font-semibold whitespace-nowrap">状态</th>
                    <th className="py-2.5 px-3 text-xs font-semibold text-right whitespace-nowrap">操作</th>
                  </tr>
                </thead>
                <tbody
                  onDragOver={(e) => {
                    if (!nodeDragRef.current) return;
                    e.preventDefault();
                    e.dataTransfer.dropEffect = "move";
                  }}
                  onDrop={(e) => {
                    if (!nodeDragRef.current) return;
                    e.preventDefault();
                    commitNodeDragDrop();
                  }}
                >
                  {displayedManualNodes.map((n, nIdx) => {
                    const badge = detourBadge(n);
                    const isPlaceholder = nodeDrag?.draggedId === n.id;
                    const moveFlashClass = getFlashClass(n.id);
                    const rawTag = n.effective_tag || n.tag;
                    const displayTag = showServers ? rawTag : maskNodeLabel(rawTag, n.server, n.sni);
                    return (
                    <tr
                      key={n.id}
                      draggable={!busy && !isTouchOrCompact}
                      onDragStart={(e) => {
                        if (busy || isTouchOrCompact) {
                          e.preventDefault();
                          return;
                        }
                        const targetEl = e.target as HTMLElement | null;
                        if (targetEl && targetEl.closest("button, a, input, select, textarea")) {
                          e.preventDefault();
                          return;
                        }
                        e.dataTransfer.effectAllowed = "move";
                        e.dataTransfer.setData("text/plain", n.id);
                        const initialOrder = data.nodes.map((item) => item.id);
                        const rafId = window.requestAnimationFrame(() => {
                          const cur = nodeDragRef.current;
                          if (!cur || cur.draggedId !== n.id) return;
                          cur.rafId = null;
                          setNodeDrag({
                            draggedId: n.id,
                            previewOrder: [...cur.previewOrder],
                          });
                        });
                        nodeDragRef.current = {
                          draggedId: n.id,
                          initialOrder,
                          previewOrder: [...initialOrder],
                          rafId,
                        };
                      }}
                      onDragOver={(e) => {
                        const cur = nodeDragRef.current;
                        if (!cur) return;
                        e.preventDefault();
                        e.dataTransfer.dropEffect = "move";
                        if (cur.draggedId === n.id) return;
                        const rect = e.currentTarget.getBoundingClientRect();
                        const nextPreview = computeDragPreviewOrder(
                          cur.previewOrder,
                          cur.draggedId,
                          n.id,
                          e.clientY,
                          rect.top + rect.height / 2
                        );
                        if (nextPreview !== cur.previewOrder) {
                          if (cur.rafId != null) {
                            window.cancelAnimationFrame(cur.rafId);
                            cur.rafId = null;
                          }
                          cur.previewOrder = nextPreview;
                          setNodeDrag({
                            draggedId: cur.draggedId,
                            previewOrder: nextPreview,
                          });
                        }
                      }}
                      onDrop={(e) => {
                        if (!nodeDragRef.current) return;
                        e.preventDefault();
                        e.stopPropagation();
                        commitNodeDragDrop();
                      }}
                      onDragEnd={() => {
                        clearNodeDrag();
                      }}
                      className={`transition-colors duration-150 motion-reduce:transition-none ${
                        isPlaceholder ? "pg-drag-placeholder-row" : ""
                      } ${moveFlashClass}`}
                      style={{
                        borderBottom: "1px solid var(--grid)",
                        opacity: isPlaceholder ? 1 : n.enabled ? 1 : 0.55,
                      }}
                    >
                      <td
                        className={`pg-desktop-only py-2.5 pl-2.5 pr-1 align-middle ${
                          busy ? "cursor-default" : "cursor-grab active:cursor-grabbing"
                        } ${isPlaceholder ? "opacity-55 select-none" : ""}`}
                        style={{
                          color: isPlaceholder ? "var(--accent)" : "var(--text-muted)",
                        }}
                        title="拖拽调整节点顺序"
                      >
                        <GripVertical size={14} className={isPlaceholder ? "opacity-80" : "opacity-55 hover:opacity-100"} />
                      </td>
                      <td className={`py-2.5 px-3 ${isPlaceholder ? "opacity-25 select-none" : ""}`}>
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-medium">{displayTag}</span>
                          {exitAction(n)}
                          {badge && (
                            <span
                              className="max-w-[13rem] 2xl:max-w-[18rem] truncate rounded-md px-1.5 py-0.5 text-[11px]"
                              title={badge.title}
                              style={badge.invalid
                                ? { color: "var(--warning-ink)", background: "var(--warning-soft)" }
                                : { color: "var(--accent)", background: "var(--accent-soft)" }}
                            >
                              {badge.text}
                            </span>
                          )}
                          {n.tier === "premium" && (
                            <span
                              className="px-1.5 py-0 rounded text-[10px] font-semibold"
                              style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                            >
                              优质
                            </span>
                          )}
                          {n.tier === "bulk" && (
                            <span
                              className="px-1.5 py-0 rounded text-[10px] font-semibold"
                              style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                            >
                              大流量
                            </span>
                          )}
                          {(n.tags || []).map((t) => (
                            <span key={t} className="pp-chip !py-0 !px-1.5 text-[10px]">
                              #{t}
                            </span>
                          ))}
                        </div>
                        {n.note && (
                          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                            {n.note}
                          </div>
                        )}
                        {(() => {
                          const mon = monitorByNodeName.get(n.tag);
                          if (!mon || !mon.usage) return null;
                          const u = mon.usage;
                          const bar = quotaColor(u.used_pct, mon.warn_threshold_pct, u.suspended);
                          return (
                            <div className="mt-1.5 max-w-[230px] 2xl:max-w-[320px] space-y-0.5">
                              <div className="flex items-center justify-between gap-2 text-[10px] mono">
                                <span style={{ color: "var(--text-secondary)" }}>
                                  {formatGB(u.used_bytes)} / {formatGB(u.plan_bytes)}
                                </span>
                                <span
                                  className="font-semibold"
                                  style={{
                                    color:
                                      bar === "var(--good)"
                                        ? "var(--good-ink)"
                                        : bar === "var(--warning)"
                                        ? "var(--warning-ink)"
                                        : "var(--critical-ink)",
                                  }}
                                >
                                  {u.used_pct}%{u.multiplier !== 1 ? ` · ×${u.multiplier}` : ""}
                                </span>
                              </div>
                              <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--surface-2)" }}>
                                <div
                                  className="h-full rounded-full"
                                  style={{ width: `${Math.min(100, u.used_pct)}%`, background: bar }}
                                />
                              </div>
                            </div>
                          );
                        })()}
                      </td>
                      <td className={`py-2.5 px-3 whitespace-nowrap ${isPlaceholder ? "opacity-25 select-none" : ""}`}>
                        <span className="pp-chip mono text-[11px]">{n.proto_label}</span>
                      </td>
                      <td className={`py-2.5 px-3 mono tabular-nums text-xs whitespace-nowrap ${isPlaceholder ? "opacity-25 select-none" : ""}`}>
                        <div>
                          {showServers
                            ? formatServerEndpoint(n.server, n.server_port)
                            : maskServerEndpoint(n.server, n.server_port)}
                        </div>
                        {n.sni && (
                          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                            sni: {showServers ? n.sni : maskSni(n.sni)}
                          </div>
                        )}
                      </td>
                      <td className={`py-2.5 px-3 ${isPlaceholder ? "opacity-25 select-none" : ""}`}>
                        {n.matched_regions.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {n.matched_regions.map((r) => (
                              <span key={r} className="pp-chip pp-chip-region text-[11px]">
                                {r}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-xs" style={{ color: "var(--text-muted)" }}>
                            未归类
                          </span>
                        )}
                      </td>
                      <td className={`py-2.5 px-3 whitespace-nowrap ${isPlaceholder ? "opacity-25 select-none" : ""}`}>
                        <div className="flex items-center gap-2">
                          <StatusBadge state={n.client_compat.singbox ? "ok" : "warn"} label="sing-box" />
                          <StatusBadge state={n.client_compat.clash ? "ok" : "warn"} label="Mihomo" />
                          <StatusBadge state={n.client_compat.surge ? "ok" : "warn"} label="Surge" />
                        </div>
                      </td>
                      <td className={`py-2.5 px-3 whitespace-nowrap ${isPlaceholder ? "opacity-25 select-none" : ""}`}>
                        <button
                          className={`pp-btn !py-1 !px-2.5 text-xs ${isPlaceholder ? "pointer-events-none" : ""}`}
                          disabled={busy}
                          onClick={() => handleToggle(n)}
                          style={{
                            borderColor: n.enabled ? "var(--good)" : "var(--border)",
                            color: n.enabled ? "var(--good-ink)" : "var(--text-muted)",
                          }}
                        >
                          {n.enabled ? "已启用" : "已停用"}
                        </button>
                      </td>
                      <td className={`py-2.5 px-3 whitespace-nowrap text-right ${isPlaceholder ? "opacity-25 select-none" : ""}`}>
                        <div className={`inline-flex items-center gap-1 ${isPlaceholder ? "pointer-events-none" : ""}`}>
                          <span className="pg-touch-only items-center gap-1 mr-0.5">
                            <button
                              type="button"
                              className="pp-btn !p-1.5 min-w-[28px] min-h-[28px]"
                              disabled={busy || nIdx === 0}
                              onClick={() => void handleStepNodeOrder(n.id, nIdx, -1)}
                              title="上移节点"
                              aria-label={`上移节点 ${displayTag}`}
                            >
                              <ArrowUp size={13} />
                            </button>
                            <button
                              type="button"
                              className="pp-btn !p-1.5 min-w-[28px] min-h-[28px]"
                              disabled={busy || nIdx >= displayedManualNodes.length - 1}
                              onClick={() => void handleStepNodeOrder(n.id, nIdx, 1)}
                              title="下移节点"
                              aria-label={`下移节点 ${displayTag}`}
                            >
                              <ArrowDown size={13} />
                            </button>
                          </span>
                          <button className="pp-btn !p-1" onClick={() => openEdit(n)} title="编辑">
                            <Pencil size={13} />
                          </button>
                          <button
                            className="pp-btn !p-1 pp-btn-danger"
                            onClick={() => handleDelete(n)}
                            disabled={busy}
                            title="删除"
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </td>
                    </tr>
                    );
                  })}
                  {data.nodes.length === 0 && (
                    <tr>
                      <td colSpan={8} className="py-10 text-center text-xs" style={{ color: "var(--text-muted)" }}>
                        暂无自建节点。点击右上角「粘贴 URI 导入」添加节点，或切换到「外部订阅」标签接入订阅源。
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* VPS Traffic Quota Monitor Card (KiwiVM / SolusVM / Aliyun CDT) */}
          <div className="pp-card p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold m-0 flex items-center gap-1.5">
                <Gauge size={15} style={{ color: "var(--accent)" }} /> VPS 流量配额监控
              </h3>
              <div className="flex items-center gap-2">
                {vpsMonitors.length > 0 && (
                  <button
                    type="button"
                    className="pp-btn text-xs"
                    disabled={refreshingVps}
                    onClick={() => void handleRefreshVps()}
                  >
                    <RefreshCw size={13} className={refreshingVps ? "animate-spin" : ""} /> 全部刷新
                  </button>
                )}
                <button type="button" className="pp-btn pp-btn-primary text-xs" onClick={openCreateVps}>
                  <Plus size={13} /> 添加监控
                </button>
              </div>
            </div>

            {vpsMonitors.length === 0 ? (
              <div
                className="rounded-lg p-5 text-center text-xs space-y-2"
                style={{ background: "var(--surface-2)", border: "1px dashed var(--border)", color: "var(--text-muted)" }}
              >
                <div>尚未配置 VPS 流量监控。支持 KiwiVM（VEID + API Key）、SolusVM 控制面板 API、阿里云 CDT（AccessKey）、哪吒探针与 DStatus 探针。</div>
              </div>
            ) : (
              <div
                className="grid grid-cols-1 md:grid-cols-2 2xl:grid-cols-3 3xl:grid-cols-4 gap-3"
                onDragOver={(e) => {
                  if (!vpsDragRef.current) return;
                  e.preventDefault();
                  e.dataTransfer.dropEffect = "move";
                }}
                onDrop={(e) => {
                  if (!vpsDragRef.current) return;
                  e.preventDefault();
                  commitVpsDragDrop();
                }}
              >
                {displayedVpsMonitors.map((m, mIdx) => {
                  const canDrag = vpsMonitors.length > 1 && !savingVpsOrder && !isTouchOrCompact;
                  const isPlaceholder = vpsDrag?.draggedId === m.id;
                  const u = m.usage;
                  const bar = u ? quotaColor(u.used_pct, m.warn_threshold_pct, u.suspended) : "var(--border)";
                  const isBusy = refreshingVpsId === m.id;
                  return (
                    <div
                      key={m.id}
                      ref={(el) => {
                        if (el) vpsCardRefs.current.set(m.id, el);
                        else vpsCardRefs.current.delete(m.id);
                      }}
                      draggable={canDrag}
                      onDragStart={(e) => {
                        if (!canDrag) {
                          e.preventDefault();
                          return;
                        }
                        e.dataTransfer.effectAllowed = "move";
                        e.dataTransfer.setData("text/plain", m.name);
                        const initialOrder = vpsMonitors.map((item) => item.id);
                        // Restyle after the browser has captured the drag image.
                        const rafId = window.requestAnimationFrame(() => {
                          const cur = vpsDragRef.current;
                          if (cur?.draggedId !== m.id) return;
                          cur.rafId = null;
                          setVpsDrag({ draggedId: m.id, previewOrder: cur.previewOrder });
                        });
                        vpsDragRef.current = { draggedId: m.id, initialOrder, previewOrder: initialOrder, rafId };
                      }}
                      onDragOver={(e) => {
                        const cur = vpsDragRef.current;
                        if (!cur || cur.draggedId === m.id) return;
                        const rect = e.currentTarget.getBoundingClientRect();
                        const from = vpsCardRefs.current.get(cur.draggedId)?.getBoundingClientRect();
                        // Cards in one grid row share a top edge whatever their height. Rows need a
                        // midpoint check too, or the preview flickers when their heights differ.
                        const crossRow = Boolean(from && Math.abs(rect.top - from.top) > 4);
                        const next = computeDragPreviewOrder(
                          cur.previewOrder,
                          cur.draggedId,
                          m.id,
                          crossRow ? e.clientY : e.clientX,
                          crossRow ? rect.top + rect.height / 2 : rect.left + rect.width / 2
                        );
                        if (next === cur.previewOrder) return;
                        if (cur.rafId != null) window.cancelAnimationFrame(cur.rafId);
                        cur.rafId = null;
                        cur.previewOrder = next;
                        setVpsDrag({ draggedId: cur.draggedId, previewOrder: next });
                      }}
                      onDragEnd={clearVpsDrag}
                      className={`rounded-xl p-3 space-y-2 text-xs ${
                        canDrag ? "cursor-grab active:cursor-grabbing" : ""
                      } ${getFlashClass(m.id)}`}
                      style={{
                        background: isPlaceholder
                          ? "color-mix(in srgb, var(--accent) 10%, transparent)"
                          : "var(--surface-2)",
                        border: isPlaceholder ? "1px dashed var(--accent)" : `1px solid ${
                          m.status === "critical" || m.status === "suspended"
                            ? "var(--critical)"
                            : m.status === "warn"
                            ? "var(--warning)"
                            : "var(--border)"
                        }`,
                        opacity: isPlaceholder ? 0.55 : m.enabled ? 1 : 0.6,
                      }}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            {vpsMonitors.length > 1 && (
                              <span
                                className="pg-desktop-only shrink-0 -ml-1"
                                style={{ color: "var(--text-muted)" }}
                                title="拖拽调整顺序"
                              >
                                <GripVertical size={14} />
                              </span>
                            )}
                            <span className="font-semibold text-[13px]">{m.name}</span>
                            <span className="pp-chip text-[10px]">{VPS_PROVIDER_LABELS[m.provider] ?? m.provider}</span>
                            {m.node_name && <span className="pp-chip pp-chip-scene text-[10px]">{m.node_name}</span>}
                            {!m.enabled && <span className="pp-chip text-[10px]">已停用</span>}
                          </div>
                          <div className="mono text-[11px] mt-0.5" style={{ color: "var(--text-muted)" }}>
                            {m.provider === "kiwivm"
                              ? `VEID: ${m.veid}`
                              : m.provider === "aliyun_cdt"
                              ? `月额度 ${m.quota_gb} GB`
                              : m.provider === "nezha"
                              ? `${m.api_host} · 服务器 ${m.veid}`
                              : m.provider === "dstatus"
                              ? `${m.api_host} · 节点 ${m.veid}`
                              : m.api_host}{" "}
                            {m.provider !== "dstatus" && `· Key: ${m.api_key_masked || "-"} `}· 告警阈值{" "}
                            {m.warn_threshold_pct}%
                          </div>
                        </div>
                        <div className="inline-flex items-center gap-1 shrink-0">
                          {vpsMonitors.length > 1 && (
                            <span className="pg-touch-only items-center gap-1">
                              <button
                                type="button"
                                className="pp-btn !p-1.5 min-w-[28px] min-h-[28px]"
                                disabled={savingVpsOrder || mIdx === 0}
                                onClick={() => void stepVpsOrder(m.id, mIdx, -1)}
                                title="上移"
                                aria-label={`上移 ${m.name}`}
                              >
                                <ArrowUp size={13} />
                              </button>
                              <button
                                type="button"
                                className="pp-btn !p-1.5 min-w-[28px] min-h-[28px]"
                                disabled={savingVpsOrder || mIdx >= vpsMonitors.length - 1}
                                onClick={() => void stepVpsOrder(m.id, mIdx, 1)}
                                title="下移"
                                aria-label={`下移 ${m.name}`}
                              >
                                <ArrowDown size={13} />
                              </button>
                            </span>
                          )}
                          <button
                            type="button"
                            className="pp-btn !p-1"
                            disabled={isBusy}
                            onClick={() => void handleRefreshVps(m.id)}
                            title="刷新"
                          >
                            <RefreshCw size={12} className={isBusy ? "animate-spin" : ""} />
                          </button>
                          <button type="button" className="pp-btn !p-1" onClick={() => openEditVps(m)} title="编辑">
                            <Pencil size={12} />
                          </button>
                          <button
                            type="button"
                            className="pp-btn !p-1 pp-btn-danger"
                            onClick={() => void handleDeleteVps(m)}
                            title="删除"
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </div>

                      {u ? (
                        <>
                          <div className="h-2 rounded-full overflow-hidden" style={{ background: "var(--surface-1)" }}>
                            <div
                              className="h-full rounded-full"
                              style={{ width: `${Math.min(100, u.used_pct)}%`, background: bar }}
                            />
                          </div>
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                            <span className="mono font-medium">
                              {formatGB(u.used_bytes)} / {formatGB(u.plan_bytes)} ({u.used_pct}%)
                              {u.multiplier !== 1 && (
                                <span
                                  className="ml-1.5 px-1 py-0.5 rounded text-[10px]"
                                  style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                                >
                                  ×{u.multiplier} 倍率
                                </span>
                              )}
                            </span>
                            <span style={{ color: "var(--text-secondary)" }}>
                              {u.days_until_reset !== null ? `还有 ${u.days_until_reset} 天重置` : `剩余 ${formatGB(u.remaining_bytes)}`}
                            </span>
                          </div>
                          {(u.datacenter || u.plan || u.location) && (
                            <div className="text-[11px] truncate" style={{ color: "var(--text-muted)" }}>
                              {[u.datacenter, u.location, u.plan].filter(Boolean).join(" · ")}
                            </div>
                          )}
                        </>
                      ) : (
                        <div className="text-[11px]" style={{ color: m.last_error ? "var(--critical-ink)" : "var(--text-muted)" }}>
                          {m.last_error ? `获取失败：${m.last_error}` : "暂无用量数据"}
                        </div>
                      )}

                      {(m.fuse?.enabled || m.fuse?.tripped) && (
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                          <span
                            className="inline-flex items-center gap-1"
                            style={{
                              color:
                                m.fuse.tripped || m.fuse.error ? "var(--critical-ink)" : "var(--text-secondary)",
                            }}
                          >
                            <Shield size={11} className="shrink-0" />
                            <span>
                              {m.fuse.tripped
                                ? m.fuse.error
                                  ? "熔断状态待确认，请检查安全组"
                                  : "已熔断：外部 IPv4 访问已阻断，仅留 SSH 22"
                                : `熔断待命：达到 ${m.fuse.threshold_pct}% 时阻断外部 IPv4 访问`}
                              {m.fuse.error && `（${m.fuse.error}）`}
                            </span>
                          </span>
                          <div className="flex items-center gap-1">
                            <button
                              type="button"
                              className="pp-btn !py-0.5 !px-2 text-[11px]"
                              disabled={drillingFuseId === m.id}
                              onClick={() => void handleDrillFuse(m)}
                              title="添加并立即删除一组只针对测试地址的规则，不影响真实访问"
                            >
                              {drillingFuseId === m.id ? "演练中..." : "演练"}
                            </button>
                            {m.fuse.tripped && (
                              <button
                                type="button"
                                className="pp-btn !py-0.5 !px-2 text-[11px]"
                                disabled={clearingFuseId === m.id}
                                onClick={() => void handleClearFuse(m)}
                              >
                                {clearingFuseId === m.id ? "清除中..." : "强制清除"}
                              </button>
                            )}
                          </div>
                        </div>
                      )}

                      {u && m.last_error && (
                        <div className="text-[10px] inline-flex items-center gap-1" style={{ color: "var(--warning-ink)" }}>
                          <AlertTriangle size={11} className="shrink-0" />
                          <span>最近刷新失败（保留缓存）：{m.last_error}</span>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
          <QuotaGuardCard monitors={vpsMonitors} />
        </div>
      )}

      {/* Client Subscription Links Section (always visible below active tab) */}
      <div className="pp-card p-4 space-y-3" data-testid="subscription-links-card">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 flex-wrap">
            <h3 className="text-sm font-semibold m-0 flex items-center gap-1.5">
              <Shield size={15} style={{ color: "var(--accent)" }} /> 客户端订阅链接
            </h3>
            {subLinks?.remote_access_enabled && (
              <span
                className="pp-chip text-[11px] font-medium"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                远程接入已启用
              </span>
            )}
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <button
              type="button"
              className="inline-flex items-center gap-1 text-xs font-medium cursor-pointer bg-transparent border-0 px-1.5 py-1 transition hover:opacity-75"
              style={{ color: "var(--accent)" }}
              onClick={() => {
                if (onGoSettings) onGoSettings();
                else window.location.assign("/settings");
              }}
              data-testid="nodes-go-settings-tokens-btn"
            >
              <span>管理订阅设置</span>
              <ArrowRight size={12} />
            </button>
            <button className="pp-btn text-xs" onClick={() => loadLinks(!revealed)}>
              {revealed ? <EyeOff size={13} /> : <Eye size={13} />}
              {revealed ? "隐藏令牌" : "显示真实令牌"}
            </button>
          </div>
        </div>

        <p className="text-[11px] m-0" style={{ color: "var(--text-muted)" }}>
          通用订阅地址与令牌可在系统设置调整；按设备生成的专属链接来自 <code className="mono">policy.yaml</code> 的 <code className="mono">devices</code> 配置。
        </p>

        {subLinks?.remote_access_enabled && (
          <div
            className="rounded-lg px-3 py-2 text-xs flex flex-wrap items-center justify-between gap-2"
            style={{ background: "var(--accent-soft)", border: "1px solid var(--border)", color: "var(--text-primary)" }}
            data-testid="nodes-ra-enabled-banner"
          >
            <span>
              远程接入已启用：已隐藏通用网关 <span className="mono">sing-box</span> 订阅链接；已授权设备须使用专属设备令牌拉取，明文令牌仅在系统设置签发时单次展示。
            </span>
          </div>
        )}

        {subLinks && (
          <div className="space-y-2">
            {(subLinks.remote_access_enabled
              ? subLinks.links.filter((item) => item.target !== "singbox")
              : subLinks.links
            ).map((item) => {
              const isDeviceTokenRow = Boolean(item.requires_device_token);
              const activeCount = item.active_token_count ?? 0;
              return (
                <div
                  key={`${item.label}-${item.device}-${item.target}`}
                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                  data-testid={isDeviceTokenRow ? `nodes-device-link-${item.device}-${item.target}` : undefined}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="font-medium">{item.label}</span>
                      {isDeviceTokenRow && (
                        <>
                          <span
                            className="pp-chip text-[10px] font-semibold"
                            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                          >
                            需专属令牌
                          </span>
                          {item.has_active_token && activeCount > 0 ? (
                            <span
                              className="pp-chip text-[10px] font-semibold"
                              style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                            >
                              已签发 {activeCount} 枚令牌
                            </span>
                          ) : (
                            <span
                              className="pp-chip text-[10px] font-semibold"
                              style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                            >
                              尚未签发令牌
                            </span>
                          )}
                        </>
                      )}
                    </div>
                    <div className="mono truncate mt-0.5" style={{ color: "var(--text-secondary)" }}>
                      {item.url}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0 flex-wrap">
                    {isDeviceTokenRow ? (
                      <button
                        type="button"
                        className="pp-btn pp-btn-primary !py-1 !px-2.5 text-xs shrink-0"
                        onClick={() => {
                          if (onGoSettings) onGoSettings();
                          else window.location.assign("/settings");
                        }}
                      >
                        <KeyRound size={12} /> 前往系统设置管理令牌
                      </button>
                    ) : (
                      <button className="pp-btn !py-1 !px-2.5 text-xs shrink-0" onClick={() => copyText(item.url)}>
                        {copiedUrl === item.url ? <Check size={12} /> : <Copy size={12} />}
                        {copiedUrl === item.url ? "已复制" : "复制"}
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
            {subLinks.legacy_url && (
              <div
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs"
                style={{ background: "var(--accent-soft)", border: "1px solid var(--border)" }}
              >
                <div className="min-w-0">
                  <div className="font-medium">旧路径兼容地址（无需修改已有客户端链接）</div>
                  <div className="mono truncate mt-0.5">{subLinks.legacy_url}</div>
                </div>
                <button className="pp-btn !py-1 !px-2.5 text-xs shrink-0" onClick={() => copyText(subLinks.legacy_url)}>
                  {copiedUrl === subLinks.legacy_url ? <Check size={12} /> : <Copy size={12} />}
                  {copiedUrl === subLinks.legacy_url ? "已复制" : "复制"}
                </button>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Optional IPTV Card (strictly hidden when unconfigured) */}
      {iptvEnabled && iptvStatus && (
        <div className="pp-card p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold m-0 flex items-center gap-1.5">
              <Tv size={15} style={{ color: "var(--accent)" }} /> IPTV 组播播放列表（{iptvStatus.playlist_name || "playlist.m3u"}）
            </h3>
            <button className="pp-btn text-xs" onClick={handleRefreshIptv} disabled={refreshingIptv}>
              <RefreshCw size={13} className={refreshingIptv ? "animate-spin" : ""} />
              {refreshingIptv ? "刷新中..." : "刷新列表"}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <StatusBadge
              state={iptvStatus.cached ? (iptvStatus.last_error ? "warn" : "ok") : "warn"}
              label={iptvStatus.cached ? (iptvStatus.last_error ? "使用缓存降级" : "已缓存就绪") : "暂未更新"}
            />
            <span className="pp-chip">{iptvStatus.channel_count ?? 0} 频道</span>
            {iptvStatus.msd && <span className="pp-chip mono">msd: {iptvStatus.msd}</span>}
            {iptvStatus.updated_at && (
              <span style={{ color: "var(--text-muted)" }}>
                更新于 {new Date(iptvStatus.updated_at).toLocaleString("zh-CN", { hour12: false })}
              </span>
            )}
          </div>

          {iptvStatus.playlist_url && (
            <div
              className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs"
              style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
            >
              <div className="min-w-0">
                <div className="font-medium">M3U 播放列表订阅地址</div>
                <div className="mono truncate mt-0.5" style={{ color: "var(--text-secondary)" }}>
                  {iptvStatus.playlist_url}
                </div>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <a
                  href={`/iptv/${iptvStatus.playlist_name || "playlist.m3u"}`}
                  target="_blank"
                  rel="noreferrer"
                  className="pp-btn !py-1 !px-2.5 text-xs no-underline"
                >
                  <ExternalLink size={12} /> 预览
                </a>
                <button className="pp-btn !py-1 !px-2.5 text-xs" onClick={() => copyText(iptvStatus.playlist_url || "")}>
                  {copiedUrl === iptvStatus.playlist_url ? <Check size={12} /> : <Copy size={12} />}
                  {copiedUrl === iptvStatus.playlist_url ? "已复制" : "复制 M3U 链接"}
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ==================== MODAL: Add/Edit External Subscription ==================== */}
      <Modal
        open={showSubModal}
        title={editingSubId ? "编辑外部订阅（URL 留空则保留原链接）" : "添加外部订阅"}
        onClose={() => setShowSubModal(false)}
        maxWidth="max-w-2xl"
      >
        <form onSubmit={handleSaveSub} className="space-y-3 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block mb-1 font-medium">订阅名称</label>
              <input
                className="pp-input w-full"
                placeholder="例如：主订阅 / 备用线路"
                value={subForm.name}
                onChange={(e) => setSubForm({ ...subForm, name: e.target.value })}
                required
              />
            </div>
            <div>
              <label className="block mb-1 font-medium">节点名称前缀（可选）</label>
              <input
                className="pp-input w-full"
                placeholder="例如：[外部订阅 A] "
                value={subForm.name_prefix}
                onChange={(e) => setSubForm({ ...subForm, name_prefix: e.target.value })}
              />
            </div>
            <div className="sm:col-span-2">
              <label className="block mb-1 font-medium">
                订阅链接 URL {editingSubId ? "（留空保持原链接不变）" : ""}
              </label>
              <input
                type="password"
                className="pp-input w-full mono"
                placeholder={editingSubId ? "留空则不修改已保存的订阅 URL" : "https://sub.example.com/api/v1/client/subscribe?token=..."}
                value={subForm.url}
                onChange={(e) => setSubForm({ ...subForm, url: e.target.value })}
                required={!editingSubId}
              />
            </div>

            <div>
              <label className="block mb-1 font-medium">拉取 User-Agent</label>
              <select
                className="pp-input w-full"
                value={subForm.user_agent}
                onChange={(e) => setSubForm({ ...subForm, user_agent: e.target.value })}
              >
                <option value="clash-verge">clash-verge（推荐，获取完整 Clash YAML）</option>
                <option value="mihomo">mihomo</option>
                <option value="sing-box">sing-box</option>
                <option value="custom">自定义 User-Agent</option>
              </select>
            </div>

            {subForm.user_agent === "custom" ? (
              <div>
                <label className="block mb-1 font-medium">自定义 User-Agent 字符串</label>
                <input
                  className="pp-input w-full mono"
                  placeholder="ClashMeta/1.19.0"
                  value={subForm.custom_ua}
                  onChange={(e) => setSubForm({ ...subForm, custom_ua: e.target.value })}
                />
              </div>
            ) : (
              <div>
                <label className="block mb-1 font-medium">自动刷新周期（小时，0 表示仅手动）</label>
                <input
                  type="number"
                  min={0}
                  max={720}
                  className="pp-input w-full mono"
                  value={subForm.refresh_interval_hours}
                  onChange={(e) => setSubForm({ ...subForm, refresh_interval_hours: Number(e.target.value) })}
                />
              </div>
            )}

            {subForm.user_agent === "custom" && (
              <div>
                <label className="block mb-1 font-medium">自动刷新周期（小时，0 表示仅手动）</label>
                <input
                  type="number"
                  min={0}
                  max={720}
                  className="pp-input w-full mono"
                  value={subForm.refresh_interval_hours}
                  onChange={(e) => setSubForm({ ...subForm, refresh_interval_hours: Number(e.target.value) })}
                />
              </div>
            )}

            <div>
              <label className="block mb-1 font-medium">节点等级（用于流量统计分类）</label>
              <select
                className="pp-input w-full"
                value={subForm.tier}
                onChange={(e) => setSubForm({ ...subForm, tier: e.target.value as SubFormState["tier"] })}
              >
                <option value="bulk">大流量 (bulk)</option>
                <option value="standard">标准 (standard)</option>
                <option value="premium">优质 (premium)</option>
              </select>
            </div>
            <div>
              <label className="block mb-1 font-medium">自定义标签（逗号分隔，自动附加 sub:名称）</label>
              <input
                className="pp-input w-full"
                placeholder="例如：iepl, streaming"
                value={subForm.tags}
                onChange={(e) => setSubForm({ ...subForm, tags: e.target.value })}
              />
            </div>

            <div className="sm:col-span-2">
              <label className="block mb-1 font-medium">排除节点正则（默认过滤流量/到期/官网等提示节点）</label>
              <input
                className="pp-input w-full mono"
                value={subForm.exclude_regex}
                onChange={(e) => setSubForm({ ...subForm, exclude_regex: e.target.value })}
              />
            </div>
            <div className="sm:col-span-2">
              <label className="block mb-1 font-medium">仅保留节点正则（可选，留空表示不过滤）</label>
              <input
                className="pp-input w-full mono"
                placeholder="例如：香港|日本|新加坡|美国|台湾"
                value={subForm.include_regex}
                onChange={(e) => setSubForm({ ...subForm, include_regex: e.target.value })}
              />
            </div>
          </div>

          <div className="space-y-2 pt-1">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={subForm.enabled}
                onChange={(e) => setSubForm({ ...subForm, enabled: e.target.checked })}
              />
              <span>启用该订阅（参与三端配置生成与地区匹配）</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={subForm.use_proxy}
                onChange={(e) => setSubForm({ ...subForm, use_proxy: e.target.checked })}
              />
              <span>
                通过代理网关拉取（需配置 <code className="mono">SUB_FETCH_PROXY</code>
                {fetchProxyConfigured ? "，当前已就绪" : "，当前未配置"}）
              </span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={subForm.auto_publish}
                onChange={(e) => setSubForm({ ...subForm, auto_publish: e.target.checked })}
              />
              <span>同步检测到节点变化时自动校验并发布上线（默认关闭，建议先手动预演确认）</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={subForm.sync_now}
                onChange={(e) => setSubForm({ ...subForm, sync_now: e.target.checked })}
              />
              <span>保存后立即拉取并解析节点</span>
            </label>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="pp-btn" onClick={() => setShowSubModal(false)}>
              取消
            </button>
            <button type="submit" className="pp-btn pp-btn-primary" disabled={savingSub}>
              {savingSub ? "处理中..." : editingSubId ? "保存修改" : "保存订阅"}
            </button>
          </div>
        </form>
      </Modal>

      {/* ==================== MODAL: Preview Subscription Nodes ==================== */}
      <Modal
        open={previewSub !== null}
        title={previewSub ? `节点预览 · ${previewSub.name}（共 ${previewNodes.length} 个）` : "节点预览"}
        onClose={() => setPreviewSub(null)}
        maxWidth="max-w-4xl"
      >
        <div className="space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="relative flex-1 min-w-[200px]">
              <Search size={13} className="absolute left-2.5 top-2.5" style={{ color: "var(--text-muted)" }} />
              <input
                className="pp-input w-full !pl-8 text-xs"
                placeholder="按节点名、协议、服务器或命中地区筛选..."
                value={previewQuery}
                onChange={(e) => setPreviewQuery(e.target.value)}
              />
            </div>
            <span style={{ color: "var(--text-muted)" }}>
              显示 {filteredPreviewNodes.length} / {previewNodes.length} 个节点（已脱敏，不含密钥）
            </span>
          </div>

          {loadingPreview ? (
            <div className="py-8 text-center" style={{ color: "var(--text-muted)" }}>
              正在加载节点预览...
            </div>
          ) : filteredPreviewNodes.length === 0 ? (
            <div className="py-8 text-center" style={{ color: "var(--text-muted)" }}>
              {previewNodes.length === 0 ? "尚未同步节点，请先点击「立即同步」" : "无匹配节点"}
            </div>
          ) : (
            <div className="pg-node-list max-h-[440px] overflow-auto rounded-lg" style={{ border: "1px solid var(--border)" }}>
              <div className="pg-node-mobile-bar">
                <span className="text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  服务器地址
                </span>
                <button
                  type="button"
                  onClick={() => setShowServers((prev) => !prev)}
                  aria-pressed={showServers}
                  aria-label={showServers ? "隐藏服务器地址" : "显示服务器地址"}
                  title={showServers ? "点击隐藏服务器地址" : "点击显示服务器地址"}
                  data-testid="toggle-server-visibility-mobile-sub"
                  className="pp-btn !py-1 !px-2 text-[11px]"
                >
                  {showServers ? <EyeOff size={12} /> : <Eye size={12} />}
                  <span>{showServers ? "隐藏地址" : "显示地址"}</span>
                </button>
              </div>
              <table className="pg-node-feed w-full table-fixed min-w-[800px] text-left border-collapse text-xs">
                <colgroup>
                  <col className="w-[24%]" />
                  <col className="w-[100px]" />
                  <col className="w-[24%]" />
                  <col className="w-auto" />
                  <col className="w-[252px]" />
                </colgroup>
                <thead>
                  <tr style={{ background: "var(--surface-2)", borderBottom: "1px solid var(--border)", color: "var(--text-secondary)" }}>
                    <th className="py-2 px-3 font-semibold whitespace-nowrap">节点名称</th>
                    <th className="py-2 px-3 font-semibold whitespace-nowrap">协议</th>
                    <th className="py-2 px-3 font-semibold whitespace-nowrap">
                      <span className="inline-flex items-center gap-1.5">
                        <span>地址</span>
                        <button
                          type="button"
                          onClick={() => setShowServers((prev) => !prev)}
                          aria-pressed={showServers}
                          aria-label={showServers ? "隐藏服务器地址" : "显示服务器地址"}
                          title={showServers ? "点击隐藏服务器地址" : "点击显示服务器地址"}
                          data-testid="toggle-server-visibility-sub"
                          className="pg-header-eye-btn"
                        >
                          {showServers ? <EyeOff size={13} /> : <Eye size={13} />}
                        </button>
                      </span>
                    </th>
                    <th className="py-2 px-3 font-semibold whitespace-nowrap">命中地区</th>
                    <th className="py-2 px-3 font-semibold whitespace-nowrap">三端兼容</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredPreviewNodes.map((n, i) => {
                    const displayEndpoint = showServers
                      ? formatServerEndpoint(n.server, n.server_port)
                      : maskServerEndpoint(n.server, n.server_port);
                    const rawTag = n.effective_tag || n.tag;
                    const displayTag = showServers ? rawTag : maskNodeLabel(rawTag, n.server);
                    const displayTitle = showServers ? n.tag : maskNodeLabel(n.tag, n.server);
                    return (
                    <tr key={`${n.tag}-${i}`} style={{ borderBottom: "1px solid var(--grid)" }}>
                      <td className="py-2 px-3 align-middle min-w-0 font-medium">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="truncate" title={displayTitle}>{displayTag}</span>
                          {exitAction(n)}
                        </div>
                      </td>
                      <td className="py-2 px-3 align-middle whitespace-nowrap">
                        <span className="pp-chip mono text-[10px]">{n.proto_label}</span>
                      </td>
                      <td
                        className="py-2 px-3 align-middle min-w-0 mono tabular-nums text-[11px]"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        <span className="block truncate" title={displayEndpoint}>
                          {displayEndpoint}
                        </span>
                      </td>
                      <td className="py-2 px-3 align-middle min-w-0">
                        {n.matched_regions.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {n.matched_regions.map((r) => (
                              <span key={r} className="pp-chip pp-chip-region text-[10px]">
                                {r}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span style={{ color: "var(--text-muted)" }}>未归类</span>
                        )}
                      </td>
                      <td className="py-2 px-3 align-middle whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          <StatusBadge state={n.client_compat.singbox ? "ok" : "warn"} label="sing-box" />
                          <StatusBadge state={n.client_compat.clash ? "ok" : "warn"} label="Mihomo" />
                          <StatusBadge state={n.client_compat.surge ? "ok" : "warn"} label="Surge" />
                        </div>
                      </td>
                    </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </Modal>

      {/* ==================== MODAL: URI Paste Import ==================== */}
      <Modal open={showImport} title="粘贴代理 URI 批量导入" onClose={() => setShowImport(false)}>
        <form onSubmit={handleImport} className="space-y-3 text-xs">
          <p className="m-0" style={{ color: "var(--text-secondary)" }}>
            支持每行一条 <span className="mono">trojan://</span>、<span className="mono">vless://</span>（含 Reality）、
            <span className="mono">ss://</span>、<span className="mono">vmess://</span>、<span className="mono">hysteria2://</span>、
            <span className="mono">tuic://</span>、<span className="mono">anytls://</span>、<span className="mono">socks5://</span>、
            <span className="mono">snell://</span>、原生 Surge <span className="mono">Tag = snell, ...</span> 配置行，或直接粘贴 Base64 订阅内容。
          </p>
          <textarea
            className="pp-input w-full mono"
            rows={6}
            placeholder={"trojan://password@us.example.com:443?sni=us.example.com#🇺🇸US-Node-1\nvless://uuid@jp.example.com:443?security=reality&sni=...&fp=chrome&pbk=...&sid=...#🇯🇵JP-Node-1\n🇭🇰HK-Snell = snell, hk.example.com, 6160, psk=your-12plus-byte-psk, version=6, reuse=true"}
            value={uriText}
            onChange={(e) => setUriText(e.target.value)}
            required
          />
          <div className="flex justify-end gap-2">
            <button type="button" className="pp-btn" onClick={() => setShowImport(false)}>
              取消
            </button>
            <button type="submit" className="pp-btn pp-btn-primary" disabled={busy || !uriText.trim()}>
              解析并导入
            </button>
          </div>
        </form>
      </Modal>

      {/* ==================== MODAL: Structured Add/Edit Manual Node ==================== */}
      <Modal
        open={showForm}
        title={editingId ? "编辑节点（留空密钥则保留原值）" : "手动添加节点"}
        onClose={() => setShowForm(false)}
        maxWidth="max-w-2xl"
      >
        <form onSubmit={handleSaveForm} onChange={() => setFormError("")} className="space-y-3 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block mb-1 font-medium">节点名称 (tag)</label>
              <input
                className="pp-input w-full"
                value={form.tag}
                onChange={(e) => setForm({ ...form, tag: e.target.value })}
                placeholder="例如：🇭🇰 香港-节点1"
                required
              />
            </div>
            <div>
              <label className="block mb-1 font-medium">协议类型</label>
              <select
                className="pp-input w-full"
                value={form.type}
                onChange={(e) => {
                  const nextType = e.target.value as NodeFormState["type"];
                  const switchingSocks = (form.type === "socks") !== (nextType === "socks");
                  const switchingSnell = (form.type === "snell") !== (nextType === "snell");
                  setForm({
                    ...form,
                    type: nextType,
                    username: switchingSocks || switchingSnell ? "" : form.username,
                    password: switchingSocks || switchingSnell ? "" : form.password,
                    uuid: switchingSnell ? "" : form.uuid,
                    psk: switchingSnell ? "" : form.psk,
                    tls_enabled: nextType === "shadowsocks" || nextType === "socks" || nextType === "snell" ? false : true,
                  });
                }}
              >
                <option value="trojan">trojan</option>
                <option value="vless">vless (TLS / Reality)</option>
                <option value="shadowsocks">shadowsocks</option>
                <option value="vmess">vmess</option>
                <option value="hysteria2">hysteria2</option>
                <option value="tuic">tuic</option>
                <option value="anytls">anytls</option>
                <option value="socks">socks5</option>
                <option value="snell">snell (Surge v1-v6)</option>
              </select>
            </div>
            <div>
              <label className="block mb-1 font-medium">服务器地址</label>
              <input
                className="pp-input w-full mono"
                value={form.server}
                onChange={(e) => setForm({ ...form, server: e.target.value })}
                required
              />
            </div>
            <div>
              <label className="block mb-1 font-medium">端口</label>
              <input
                type="number"
                className="pp-input w-full mono"
                value={form.server_port}
                onChange={(e) => setForm({ ...form, server_port: Number(e.target.value) })}
                min={1}
                max={65535}
                required
              />
            </div>
            <div className="min-w-0 sm:col-span-2">
              <label className="block mb-1 font-medium" htmlFor="node-detour">前置中转（链式代理，可选）</label>
              <select
                id="node-detour"
                className="pp-input w-full truncate"
                value={form.detour}
                onChange={(e) => setForm({ ...form, detour: e.target.value })}
              >
                <option value="">不使用中转</option>
                {form.detour && !selected && (
                  <option value={form.detour} disabled>{form.detour}（中转不可用）</option>
                )}
                {choices.map(({ label, items }) => (
                  <optgroup label={label} key={label}>
                    {items.map((item) => <option key={item.tag} value={item.tag}>{item.tag}</option>)}
                  </optgroup>
                ))}
              </select>
              {preview && (
                <div
                  aria-live="polite"
                  className="mt-2 rounded-lg px-3 py-2 text-[11px] leading-relaxed [overflow-wrap:anywhere]"
                  style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                >
                  {preview.path}
                  {preview.hint && <div style={{ color: "var(--warning-ink)" }}>{preview.hint}</div>}
                </div>
              )}
            </div>
            {form.type === "socks" && (
              <div>
                <label className="block mb-1 font-medium">
                  用户名 {editingId ? "（可选，留空保持不变）" : "（可选，需与密码成对填写）"}
                </label>
                <input
                  className="pp-input w-full mono"
                  value={form.username}
                  onChange={(e) => setForm({ ...form, username: e.target.value })}
                />
              </div>
            )}
            {(form.type === "trojan" || form.type === "shadowsocks" || form.type === "hysteria2" || form.type === "anytls" || form.type === "tuic" || form.type === "socks") && (
              <div>
                <label className="block mb-1 font-medium">
                  密码 {editingId ? "（留空保持不变）" : form.type === "tuic" || form.type === "socks" ? "（可选）" : ""}
                </label>
                <input
                  type="password"
                  className="pp-input w-full mono"
                  value={form.password}
                  onChange={(e) => setForm({ ...form, password: e.target.value })}
                  required={!editingId && form.type !== "tuic" && form.type !== "socks"}
                />
              </div>
            )}
            {form.type === "shadowsocks" && (
              <div>
                <label className="block mb-1 font-medium">加密方式 (method)</label>
                <input
                  className="pp-input w-full mono"
                  value={form.method}
                  onChange={(e) => setForm({ ...form, method: e.target.value })}
                />
              </div>
            )}
            {(form.type === "vless" || form.type === "vmess" || form.type === "tuic") && (
              <div>
                <label className="block mb-1 font-medium">
                  UUID {editingId ? "（留空保持不变）" : ""}
                </label>
                <input
                  type="password"
                  className="pp-input w-full mono"
                  value={form.uuid}
                  onChange={(e) => setForm({ ...form, uuid: e.target.value })}
                  required={!editingId}
                />
              </div>
            )}
            {form.type === "vless" && (
              <div>
                <label className="block mb-1 font-medium">Flow（如 xtls-rprx-vision）</label>
                <input
                  className="pp-input w-full mono"
                  value={form.flow}
                  onChange={(e) => setForm({ ...form, flow: e.target.value })}
                />
              </div>
            )}
            {form.type === "snell" && (
              <>
                <div>
                  <label className="block mb-1 font-medium">Snell 协议版本</label>
                  <select
                    className="pp-input w-full"
                    value={form.snell_version}
                    onChange={(e) =>
                      setForm(applySnellVersionChange(form, normalizeSnellVersion(e.target.value, 6) as SnellVersion))
                    }
                  >
                    <option value={6}>v6（最新，三端通用：sing-box 1.14+ / Mihomo / Surge）</option>
                    <option value={5}>v5（三端通用：sing-box 1.14+ / Mihomo / Surge）</option>
                    <option value={4}>v4（三端通用：sing-box 1.14+ / Mihomo / Surge）</option>
                    <option value={3}>v3（兼容 Mihomo / Surge）</option>
                    <option value={2}>v2（兼容 Mihomo / Surge）</option>
                    <option value={1}>v1（兼容 Mihomo / Surge）</option>
                  </select>
                </div>
                <div>
                  <label className="block mb-1 font-medium">
                    预共享密钥 (PSK) {editingId && editing?.type === "snell" ? "（留空保持不变）" : ""}
                  </label>
                  <input
                    type="password"
                    className="pp-input w-full mono"
                    placeholder={
                      form.snell_version === 6
                        ? editingId && editing?.type === "snell"
                          ? "留空保留原密钥（v6 需 12～255 字节）"
                          : "Snell v6 要求 12～255 字节密钥"
                        : editingId && editing?.type === "snell"
                          ? "留空保留原密钥"
                          : "输入 Snell PSK"
                    }
                    value={form.psk}
                    onChange={(e) => setForm({ ...form, psk: e.target.value })}
                    required={!(editingId && editing?.type === "snell" && editing.has_secret)}
                  />
                </div>
                <div>
                  <label className="block mb-1 font-medium">连接复用 (reuse)</label>
                  <select
                    className="pp-input w-full"
                    value={form.snell_reuse}
                    onChange={(e) => setForm({ ...form, snell_reuse: e.target.value as SnellReuseChoice })}
                  >
                    <option value="true">开启 (reuse=true)</option>
                    <option value="false">关闭 (reuse=false)</option>
                    <option value="">客户端默认（不显式指定）</option>
                  </select>
                </div>
                <div>
                  <label className="block mb-1 font-medium">独立 UDP 端口（可选）</label>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    className="pp-input w-full mono"
                    placeholder="留空则复用主端口"
                    value={form.udp_port}
                    onChange={(e) => setForm({ ...form, udp_port: e.target.value })}
                  />
                </div>
                {form.snell_version <= 5 ? (
                  <>
                    <div>
                      <label className="block mb-1 font-medium">混淆模式 (obfs)</label>
                      <select
                        className="pp-input w-full"
                        value={form.snell_obfs}
                        onChange={(e) => {
                          const nextObfs = e.target.value as SnellObfsChoice;
                          setForm({
                            ...form,
                            snell_obfs: nextObfs,
                            obfs_host: nextObfs ? form.obfs_host : "",
                            obfs_uri: nextObfs === "http" ? form.obfs_uri : "",
                          });
                        }}
                      >
                        <option value="">无混淆</option>
                        <option value="http">HTTP (obfs=http)</option>
                        {form.snell_version <= 3 && <option value="tls">TLS (obfs=tls)</option>}
                      </select>
                    </div>
                    {form.snell_obfs !== "" && (
                      <div>
                        <label className="block mb-1 font-medium">混淆 Host (obfs-host，可选)</label>
                        <input
                          className="pp-input w-full mono"
                          placeholder="例如：bing.com"
                          value={form.obfs_host}
                          onChange={(e) => setForm({ ...form, obfs_host: e.target.value })}
                        />
                      </div>
                    )}
                    {form.snell_obfs === "http" && (
                      <div className="sm:col-span-2">
                        <label className="block mb-1 font-medium">混淆 URI (obfs-uri，可选)</label>
                        <input
                          className="pp-input w-full mono"
                          placeholder="例如：/"
                          value={form.obfs_uri}
                          onChange={(e) => setForm({ ...form, obfs_uri: e.target.value })}
                        />
                      </div>
                    )}
                  </>
                ) : (
                  <>
                    <div>
                      <label className="block mb-1 font-medium">v6 传输模式 (mode)</label>
                      <select
                        className="pp-input w-full"
                        value={form.snell_mode}
                        onChange={(e) => setForm({ ...form, snell_mode: e.target.value as SnellModeChoice })}
                      >
                        <option value="">默认（不显式指定）</option>
                        <option value="default">default（标准流量整形）</option>
                        <option value="unshaped">unshaped（关闭长度整形）</option>
                        <option value="unsafe-raw">unsafe-raw（原始帧）</option>
                      </select>
                    </div>
                    <div>
                      <label className="block mb-1 font-medium">DNS IP 偏好（v6 可选）</label>
                      <select
                        className="pp-input w-full"
                        value={form.dns_ip_preference}
                        onChange={(e) =>
                          setForm({ ...form, dns_ip_preference: e.target.value as SnellDnsIpPrefChoice })
                        }
                      >
                        <option value="">默认（不显式指定）</option>
                        <option value="default">default</option>
                        <option value="prefer-ipv4">prefer-ipv4</option>
                        <option value="prefer-ipv6">prefer-ipv6</option>
                        <option value="ipv4-only">ipv4-only</option>
                        <option value="ipv6-only">ipv6-only</option>
                      </select>
                    </div>
                  </>
                )}
                <div className="sm:col-span-2 flex items-center pt-0.5">
                  <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
                    <input
                      type="checkbox"
                      checked={form.tfo}
                      onChange={(e) => setForm({ ...form, tfo: e.target.checked })}
                    />
                    启用 TCP Fast Open (tfo=true)
                  </label>
                </div>
              </>
            )}
            {form.type !== "shadowsocks" && form.type !== "snell" && (form.type !== "socks" || form.tls_enabled) && (
              <>
                <div>
                  <label className="block mb-1 font-medium">SNI / Server Name</label>
                  <input
                    className="pp-input w-full mono"
                    value={form.sni}
                    onChange={(e) => setForm({ ...form, sni: e.target.value })}
                  />
                </div>
                <div>
                  <label className="block mb-1 font-medium">ALPN（逗号分隔）</label>
                  <input
                    className="pp-input w-full mono"
                    placeholder="h2, http/1.1"
                    value={form.alpn}
                    onChange={(e) => setForm({ ...form, alpn: e.target.value })}
                  />
                </div>
              </>
            )}
          </div>

          {form.type === "snell" && (() => {
            const gwKernel = features?.gateway_kernel;
            const gwSupportsSnell =
              features?.deployment_mode !== "client_only" &&
              Boolean(gwKernel && (gwKernel.unlocked_features || []).includes("snell_outbound"));
            const sbOk = isSnellSingboxCompatible(form, gwSupportsSnell);
            const clashOk = isSnellClashCompatible(form);
            const surgeOk = isSnellSurgeCompatible(form);
            return (
              <StatusBanner tone="info" compact>
                {sbOk && clashOk && surgeOk
                  ? "当前 Snell v4–v6 节点兼容 sing-box 1.14+、Mihomo 与 Surge 三端，发布后将在代理网关与各客户端订阅同步生效。"
                  : !surgeOk && (sbOk || clashOk)
                    ? "Surge 官方 Snell v4–v5 不支持 TLS 混淆（仅支持无混淆或 HTTP 混淆）；当前配置仅兼容 sing-box 1.14+ 与 Mihomo，Surge 编译时会自动跳过。"
                    : clashOk && surgeOk
                      ? form.snell_version <= 3
                        ? "Snell v1–v3 节点将同步下发至 Surge 与 Mihomo 订阅；代理网关 sing-box 1.14+ 仅支持 Snell v4–v6，网关侧会自动安全跳过。"
                        : "当前网关尚未确认 sing-box >= 1.14.0（或处于仅客户端模式），节点将下发至 Surge 与 Mihomo 订阅，网关侧自动安全跳过。"
                      : surgeOk
                        ? "配置了独立 UDP 端口或自定义 obfs-uri 时为 Surge 专属参数，将原样下发至 Surge 订阅，网关 sing-box 与 Mihomo 编译时会自动安全跳过。"
                        : "当前 Snell 参数组合无效，请检查版本专属混淆参数或独立 UDP 端口范围（1–65535）。"}
              </StatusBanner>
            );
          })()}

          {form.type === "vless" && (
            <div className="p-3 rounded-lg space-y-2.5" style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}>
              <label className="inline-flex items-center gap-2 font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.reality_enabled}
                  onChange={(e) => setForm({ ...form, reality_enabled: e.target.checked, tls_enabled: true })}
                />
                启用 Reality
              </label>
              {form.reality_enabled && (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <div>
                    <label className="block mb-1">Public Key (pbk){editingId ? " 留空保留" : ""}</label>
                    <input
                      className="pp-input w-full mono"
                      value={form.reality_public_key}
                      onChange={(e) => setForm({ ...form, reality_public_key: e.target.value })}
                    />
                  </div>
                  <div>
                    <label className="block mb-1">Short ID (sid)</label>
                    <input
                      className="pp-input w-full mono"
                      value={form.reality_short_id}
                      onChange={(e) => setForm({ ...form, reality_short_id: e.target.value })}
                    />
                  </div>
                  <div>
                    <label className="block mb-1">uTLS Fingerprint</label>
                    <input
                      className="pp-input w-full mono"
                      placeholder="chrome"
                      value={form.fingerprint}
                      onChange={(e) => setForm({ ...form, fingerprint: e.target.value })}
                    />
                  </div>
                </div>
              )}
            </div>
          )}

          {(form.type === "trojan" || form.type === "vless" || form.type === "vmess") && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <div>
                <label className="block mb-1 font-medium">传输层 (transport)</label>
                <select
                  className="pp-input w-full"
                  value={form.transport_type}
                  onChange={(e) => setForm({ ...form, transport_type: e.target.value as "" | "ws" | "grpc" })}
                >
                  <option value="">TCP (默认)</option>
                  <option value="ws">WebSocket (ws)</option>
                  <option value="grpc">gRPC</option>
                </select>
              </div>
              {form.transport_type === "ws" && (
                <>
                  <div>
                    <label className="block mb-1 font-medium">WS Path</label>
                    <input
                      className="pp-input w-full mono"
                      value={form.ws_path}
                      onChange={(e) => setForm({ ...form, ws_path: e.target.value })}
                    />
                  </div>
                  <div>
                    <label className="block mb-1 font-medium">WS Host</label>
                    <input
                      className="pp-input w-full mono"
                      value={form.ws_host}
                      onChange={(e) => setForm({ ...form, ws_host: e.target.value })}
                    />
                  </div>
                </>
              )}
              {form.transport_type === "grpc" && (
                <div className="sm:col-span-2">
                  <label className="block mb-1 font-medium">gRPC Service Name</label>
                  <input
                    className="pp-input w-full mono"
                    value={form.grpc_service_name}
                    onChange={(e) => setForm({ ...form, grpc_service_name: e.target.value })}
                  />
                </div>
              )}
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block mb-1 font-medium">节点等级</label>
              <select
                className="pp-input w-full"
                value={form.tier}
                onChange={(e) => setForm({ ...form, tier: e.target.value as NodeFormState["tier"] })}
              >
                <option value="standard">标准 (standard)</option>
                <option value="premium">优质 (premium)</option>
                <option value="bulk">大流量 (bulk)</option>
              </select>
            </div>
            <div>
              <label className="block mb-1 font-medium">自定义标签（逗号分隔）</label>
              <input
                className="pp-input w-full"
                placeholder="例如：low-latency, streaming-offload"
                value={form.tags}
                onChange={(e) => setForm({ ...form, tags: e.target.value })}
              />
            </div>
          </div>

          <div>
            <label className="block mb-1 font-medium">备注</label>
            <input
              className="pp-input w-full"
              value={form.note}
              onChange={(e) => setForm({ ...form, note: e.target.value })}
            />
          </div>

          {formError && (
            <div role="alert" className="rounded-lg px-3 py-2 leading-relaxed [overflow-wrap:anywhere]"
              style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}>
              {formError}
            </div>
          )}
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="pp-btn" onClick={() => setShowForm(false)}>
              取消
            </button>
            <button type="submit" className="pp-btn pp-btn-primary" disabled={busy}>
              {editingId ? "保存修改" : "添加节点"}
            </button>
          </div>
        </form>
      </Modal>

      {/* ==================== MODAL: VPS Traffic Quota Monitor ==================== */}
      <Modal
        open={showVpsModal}
        title={
          editingVpsId
            ? canKeepVpsSecrets
              ? "编辑 VPS 流量监控（密钥留空则保留原值）"
              : "编辑 VPS 流量监控（切换类型后需重新填写密钥）"
            : "添加 VPS 流量监控"
        }
        onClose={() => setShowVpsModal(false)}
        maxWidth="max-w-xl"
      >
        <form onSubmit={handleSaveVps} className="space-y-3 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block mb-1 font-medium">显示名称</label>
              <input
                className="pp-input w-full"
                placeholder="例如：美国洛杉矶 VPS"
                value={vpsForm.name}
                onChange={(e) => setVpsForm({ ...vpsForm, name: e.target.value })}
                required
              />
            </div>
            <div>
              <label className="block mb-1 font-medium">监控类型</label>
              <select
                className="pp-input w-full"
                value={vpsForm.provider}
                onChange={(e) => {
                  const nextProvider = e.target.value as VPSProvider;
                  setVpsForm((prev) => applyVpsProviderChange(prev, nextProvider));
                  setVpsTestRes(null);
                }}
              >
                <option value="kiwivm">KiwiVM API</option>
                <option value="solusvm">SolusVM API</option>
                <option value="aliyun_cdt">阿里云 CDT</option>
                <option value="nezha">哪吒探针</option>
                <option value="dstatus">DStatus 探针</option>
              </select>
            </div>
            <div>
              <label className="block mb-1 font-medium">关联代理节点（可选，在节点行显示配额条）</label>
              <select
                className="pp-input w-full"
                value={vpsForm.node_name}
                onChange={(e) => setVpsForm({ ...vpsForm, node_name: e.target.value })}
              >
                <option value="">不关联节点</option>
                {data.nodes.map((n) => (
                  <option key={n.id} value={n.tag}>
                    {n.tag}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block mb-1 font-medium">告警阈值 (%)</label>
              <input
                type="number"
                min={1}
                max={100}
                className="pp-input w-full mono"
                value={vpsForm.warn_threshold_pct}
                onChange={(e) => setVpsForm({ ...vpsForm, warn_threshold_pct: Number(e.target.value) })}
              />
            </div>

            {vpsForm.provider === "kiwivm" ? (
              <>
                <div>
                  <label className="block mb-1 font-medium">KiwiVM VEID</label>
                  <input
                    className="pp-input w-full mono"
                    placeholder="例如：1234567"
                    value={vpsForm.veid}
                    onChange={(e) => setVpsForm({ ...vpsForm, veid: e.target.value })}
                    required
                  />
                </div>
                <div>
                  <label className="block mb-1 font-medium">
                    KiwiVM API Key {canKeepVpsSecrets ? "（留空保持不变）" : ""}
                  </label>
                  <input
                    type="password"
                    className="pp-input w-full mono"
                    placeholder={canKeepVpsSecrets ? "留空保留现有 API Key" : "private_xxxxxxxx"}
                    value={vpsForm.api_key}
                    onChange={(e) => setVpsForm({ ...vpsForm, api_key: e.target.value })}
                    required={!canKeepVpsSecrets}
                  />
                </div>
              </>
            ) : vpsForm.provider === "nezha" ? (
              <>
                <div>
                  <label className="block mb-1 font-medium">哪吒面板地址（域名）</label>
                  <input
                    className="pp-input w-full mono"
                    placeholder="例如：nezha.example.com"
                    value={vpsForm.api_host}
                    onChange={(e) => setVpsForm({ ...vpsForm, api_host: e.target.value })}
                    required
                  />
                </div>
                <div>
                  <label className="block mb-1 font-medium">服务器 ID</label>
                  <input
                    className="pp-input w-full mono"
                    inputMode="numeric"
                    pattern="[1-9][0-9]*"
                    title="哪吒后台服务器列表中的数字 ID"
                    placeholder="例如：44"
                    value={vpsForm.veid}
                    onChange={(e) => setVpsForm({ ...vpsForm, veid: e.target.value })}
                    required
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="block mb-1 font-medium">
                    API Token（{canKeepVpsSecrets ? "留空保持不变，更换面板地址后需重填" : "可选，面板公开时不用填"}）
                  </label>
                  <input
                    type="password"
                    autoComplete="off"
                    className="pp-input w-full mono"
                    value={vpsForm.api_key}
                    onChange={(e) => setVpsForm({ ...vpsForm, api_key: e.target.value })}
                  />
                </div>
                <p className="sm:col-span-2 m-0 text-[11px]" style={{ color: "var(--text-muted)" }}>
                  额度、用量和重置日取自哪吒的周期流量告警规则，请先在哪吒为该服务器添加；有多条时取额度最大的一条。统计的是网卡流量，可能与商家账单略有出入。
                </p>
              </>
            ) : vpsForm.provider === "dstatus" ? (
              <>
                <div>
                  <label className="block mb-1 font-medium">DStatus 面板地址（域名）</label>
                  <input
                    className="pp-input w-full mono"
                    placeholder="例如：dstatus.example.com"
                    value={vpsForm.api_host}
                    onChange={(e) => setVpsForm({ ...vpsForm, api_host: e.target.value })}
                    required
                  />
                </div>
                <div>
                  <label className="block mb-1 font-medium">节点 ID（SID）</label>
                  <input
                    className="pp-input w-full mono"
                    maxLength={128}
                    pattern="[A-Za-z0-9][A-Za-z0-9._:-]{0,127}"
                    title="DStatus 后台服务器列表速览中显示的节点 SID（最多 128 个字符）"
                    placeholder="例如：node-a"
                    value={vpsForm.veid}
                    onChange={(e) => setVpsForm({ ...vpsForm, veid: e.target.value })}
                    required
                  />
                </div>
                <p className="sm:col-span-2 m-0 text-[11px]" style={{ color: "var(--text-muted)" }}>
                  额度、用量和重置日取自 DStatus 公开接口（/api/allnode_status），无需密钥；请保持面板为公开模式、该节点设为公开，并在「账单与流量」中配置周期流量上限。统计的是网卡流量，可能与商家账单略有出入。
                </p>
              </>
            ) : vpsForm.provider === "aliyun_cdt" ? (
              <>
                <div>
                  <label className="block mb-1 font-medium">统计区域</label>
                  <select
                    className="pp-input w-full"
                    value={vpsForm.cdt_scope}
                    onChange={(e) => {
                      const scope = e.target.value as CDTScope;
                      // Follow the free allowance unless the user typed their own.
                      const untouched = vpsForm.quota_gb === CDT_FREE_GB[vpsForm.cdt_scope];
                      setVpsForm({
                        ...vpsForm,
                        cdt_scope: scope,
                        quota_gb: untouched ? CDT_FREE_GB[scope] : vpsForm.quota_gb,
                      });
                    }}
                  >
                    <option value="overseas">非中国内地（含香港）</option>
                    <option value="mainland">中国内地</option>
                  </select>
                </div>
                <div>
                  <label className="block mb-1 font-medium">月额度 (GB)</label>
                  <input
                    type="number"
                    min={1}
                    max={1048576}
                    step="any"
                    className="pp-input w-full mono"
                    value={vpsForm.quota_gb || ""}
                    onChange={(e) => setVpsForm({ ...vpsForm, quota_gb: Number(e.target.value) })}
                    required
                  />
                </div>
                <div>
                  <label className="block mb-1 font-medium">
                    AccessKey ID {canKeepVpsSecrets ? "（留空保持不变）" : ""}
                  </label>
                  <input
                    type="password"
                    autoComplete="off"
                    className="pp-input w-full mono"
                    value={vpsForm.api_key}
                    onChange={(e) => setVpsForm({ ...vpsForm, api_key: e.target.value })}
                    required={!canKeepVpsSecrets}
                  />
                </div>
                <div>
                  <label className="block mb-1 font-medium">
                    AccessKey Secret {canKeepVpsSecrets ? "（留空保持不变）" : ""}
                  </label>
                  <input
                    type="password"
                    autoComplete="new-password"
                    className="pp-input w-full mono"
                    value={vpsForm.api_hash}
                    onChange={(e) => setVpsForm({ ...vpsForm, api_hash: e.target.value })}
                    required={!canKeepVpsSecrets}
                  />
                </div>
                <p className="sm:col-span-2 m-0 text-[11px]" style={{ color: "var(--text-muted)" }}>
                  统计该账号在所选区域的全部公网出站流量，每月 1 日重置。建议使用专用 RAM 子账号密钥；只看用量给只读权限即可。
                </p>
                <div
                  className="sm:col-span-2 rounded-lg p-3 space-y-3"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                >
                  <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                    <input
                      type="checkbox"
                      checked={vpsForm.fuse_enabled}
                      onChange={(e) => setVpsForm({ ...vpsForm, fuse_enabled: e.target.checked })}
                    />
                    超额自动熔断
                  </label>
                  {vpsForm.fuse_enabled && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block mb-1 font-medium">实例地域</label>
                        <input
                          className="pp-input w-full mono"
                          placeholder={vpsForm.cdt_scope === "mainland" ? "cn-chengdu" : "cn-hongkong"}
                          value={vpsForm.fuse_region}
                          onChange={(e) => setVpsForm({ ...vpsForm, fuse_region: e.target.value })}
                          required
                        />
                      </div>
                      <div>
                        <label className="block mb-1 font-medium">熔断阈值 (%)</label>
                        <input
                          type="number"
                          min={1}
                          max={100}
                          className="pp-input w-full mono"
                          value={vpsForm.fuse_threshold_pct || ""}
                          onChange={(e) => setVpsForm({ ...vpsForm, fuse_threshold_pct: Number(e.target.value) })}
                          required
                        />
                      </div>
                      <div className="sm:col-span-2">
                        <label className="block mb-1 font-medium">实例 ID</label>
                        <input
                          className="pp-input w-full mono"
                          placeholder="i-..."
                          value={vpsForm.fuse_instance_id}
                          onChange={(e) => setVpsForm({ ...vpsForm, fuse_instance_id: e.target.value })}
                          required
                        />
                      </div>
                    </div>
                  )}
                  <p className="m-0 text-[11px]" style={{ color: "var(--text-muted)" }}>
                    默认关闭。达到阈值后阻断外部 IPv4 访问该实例，只保留 SSH 22 端口（IPv6 不受影响）；重置后自动恢复，关闭此开关会立即恢复。不拦截实例主动向外发送的流量。同一安全组内的其他实例也会受影响。密钥需有修改安全组的权限。
                  </p>
                </div>
              </>
            ) : (
              <>
                <div className="sm:col-span-2">
                  <label className="block mb-1 font-medium">SolusVM API Host（域名）</label>
                  <input
                    className="pp-input w-full mono"
                    placeholder="例如：ctrl.example.com"
                    value={vpsForm.api_host}
                    onChange={(e) => setVpsForm({ ...vpsForm, api_host: e.target.value })}
                    required
                  />
                </div>
                <div>
                  <label className="block mb-1 font-medium">
                    API Key {canKeepVpsSecrets ? "（留空保持不变）" : ""}
                  </label>
                  <input
                    type="password"
                    className="pp-input w-full mono"
                    value={vpsForm.api_key}
                    onChange={(e) => setVpsForm({ ...vpsForm, api_key: e.target.value })}
                    required={!canKeepVpsSecrets}
                  />
                </div>
                <div>
                  <label className="block mb-1 font-medium">
                    API Hash {canKeepVpsSecrets ? "（留空保持不变）" : ""}
                  </label>
                  <input
                    type="password"
                    className="pp-input w-full mono"
                    value={vpsForm.api_hash}
                    onChange={(e) => setVpsForm({ ...vpsForm, api_hash: e.target.value })}
                    required={!canKeepVpsSecrets}
                  />
                </div>
              </>
            )}
          </div>

          <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
            <input
              type="checkbox"
              checked={vpsForm.enabled}
              onChange={(e) => setVpsForm({ ...vpsForm, enabled: e.target.checked })}
            />
            启用定时监控（每 30 分钟自动后台刷新）
          </label>

          {vpsTestRes && (
            <div
              className="rounded-lg p-3 space-y-1 text-xs"
              style={{
                background: vpsTestRes.ok ? "var(--good-soft)" : "var(--critical-soft)",
                border: `1px solid ${vpsTestRes.ok ? "var(--good)" : "var(--critical)"}`,
                color: vpsTestRes.ok ? "var(--good-ink)" : "var(--critical-ink)",
              }}
            >
              {vpsTestRes.ok && vpsTestRes.usage ? (
                <>
                  <div className="font-semibold flex items-center gap-1.5">
                    <CheckCircle2 size={13} className="shrink-0" />
                    <span>连接成功 · 获取到实时配额</span>
                  </div>
                  <div className="mono">
                    已用 {formatGB(vpsTestRes.usage.used_bytes)} / {formatGB(vpsTestRes.usage.plan_bytes)} (
                    {vpsTestRes.usage.used_pct}%)
                    {vpsTestRes.usage.multiplier !== 1 ? ` · 倍率 ×${vpsTestRes.usage.multiplier}` : ""}
                  </div>
                  <div className="opacity-90">
                    {[
                      vpsTestRes.usage.datacenter,
                      vpsTestRes.usage.location,
                      vpsTestRes.usage.plan,
                      vpsTestRes.usage.days_until_reset !== null
                        ? `还有 ${vpsTestRes.usage.days_until_reset} 天重置`
                        : "",
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </div>
                </>
              ) : (
                <div className="flex items-center gap-1.5">
                  <AlertTriangle size={13} className="shrink-0" />
                  <span>测试失败：{vpsTestRes.error || "未知错误"}</span>
                </div>
              )}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <button
              type="button"
              className="pp-btn"
              disabled={testingVps}
              onClick={() => void handleTestVps()}
            >
              <Zap size={13} className={testingVps ? "animate-pulse" : ""} />
              {testingVps ? "测试中..." : "测试连接"}
            </button>
            <div className="flex items-center gap-2">
              <button type="button" className="pp-btn" onClick={() => setShowVpsModal(false)}>
                取消
              </button>
              <button type="submit" className="pp-btn pp-btn-primary" disabled={savingVps}>
                {savingVps ? "保存中..." : editingVpsId ? "保存修改" : "保存并刷新"}
              </button>
            </div>
          </div>
        </form>
      </Modal>
      {/* Confirm Delete Node / Subscription / VPS Monitor */}
      <ConfirmDialog
        open={pendingDelete !== null}
        title={
          pendingDelete?.kind === "sub"
            ? "确认删除外部订阅"
            : pendingDelete?.kind === "vps"
            ? "确认删除 VPS 流量监控"
            : dependents.length ? "此节点正在用作前置中转" : "确认删除自建节点"
        }
        targetName={
          pendingDelete?.kind === "sub"
            ? pendingDelete.sub.name
            : pendingDelete?.kind === "vps"
            ? pendingDelete.monitor.name
            : pendingDelete?.node.effective_tag || pendingDelete?.node.tag
        }
        description={
          pendingDelete?.kind === "sub"
            ? "将移除该外部订阅及其本地缓存节点，后续发布后从三端配置中生效。"
            : pendingDelete?.kind === "vps"
            ? "将删除该 VPS 配额监控条目及本地保存的凭据，不影响节点本身。"
            : dependents.length
            ? `落地节点「${dependents.map((node) => node.effective_tag || node.tag).join("」「")}」正在使用此中转。请先修改这些节点的前置中转，再删除此节点。`
            : "删除后该自建节点将从节点列表中移除，需在「预演与发布」发布后同步至线上。"
        }
        confirmLabel={dependents.length ? "修改中转" : "确认删除"}
        tone={dependents.length ? "warning" : "danger"}
        confirmVariant={dependents.length ? "primary" : "danger"}
        busy={busy}
        onCancel={() => setPendingDelete(null)}
        onConfirm={() => {
          if (!pendingDelete) return;
          if (dependents.length) {
            setPendingDelete(null);
            openEdit(dependents[0]);
          } else if (pendingDelete.kind === "sub") {
            void confirmDeleteSub(pendingDelete.sub);
          } else if (pendingDelete.kind === "vps") {
            void confirmDeleteVps(pendingDelete.monitor);
          } else {
            void confirmDeleteNode(pendingDelete.node);
          }
        }}
      />
    </div>
  );
}
