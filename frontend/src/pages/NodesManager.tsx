import { useCopyFeedback } from "../components/useView";
import { syncOutcome } from "../utils/viewState";
import { SubscriptionLinks, persistSubscription } from "../components/Subscriptions";
import { useRequestGate } from "../components/Guards";
import React, { useEffect, useMemo, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  Check,
  ClipboardPaste,
  CloudDownload,
  Copy,
  ExternalLink,
  Gauge,
  ListFilter,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  Trash2,
  Tv,
  Zap,
} from "lucide-react";
import { api } from "../api/client";
import { Modal } from "../components/Modal";
import { ClientSupport, StatusBadge } from "../components/StatusBadge";
import { useToast } from "../components/ToastProvider";
import type {
  ExternalSubscription,
  FeatureFlags,
  IPTVStatus,
  MaskedNode,
  NodesResponse,
  SubscriptionNodePreview,
  SubscriptionSyncResult,
  VPSMonitor,
  VPSTestResponse,
} from "../types";
import { formatGB, quotaColor } from "../utils/format";

interface NodesManagerProps {
  data: NodesResponse;
  features?: FeatureFlags;
  onUpdated: (next: NodesResponse) => void;
  onRefreshNodes?: () => Promise<void>;
  autoOpenVpsModal?: boolean;
  onConsumedVpsModal?: () => void;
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

interface VpsFormState {
  name: string;
  node_name: string;
  provider: "kiwivm" | "solusvm";
  veid: string;
  api_key: string;
  api_hash: string;
  api_host: string;
  warn_threshold_pct: number;
  enabled: boolean;
}

const EMPTY_VPS_FORM: VpsFormState = {
  name: "",
  node_name: "",
  provider: "kiwivm",
  veid: "",
  api_key: "",
  api_hash: "",
  api_host: "",
  warn_threshold_pct: 80,
  enabled: true,
};

interface NodeFormState {
  tag: string;
  type: "trojan" | "vless" | "shadowsocks" | "vmess" | "hysteria2" | "tuic" | "anytls";
  server: string;
  server_port: number;
  enabled: boolean;
  note: string;
  tier: "standard" | "premium" | "bulk";
  tags: string;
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
  tag: "",
  type: "trojan",
  server: "",
  server_port: 443,
  enabled: true,
  note: "",
  tier: "standard",
  tags: "",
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
  autoOpenVpsModal = false,
  onConsumedVpsModal,
}: NodesManagerProps) {
  const [activeTab, setActiveTab] = useState<"subscriptions" | "manual">(
    data.nodes.length === 0 ? "subscriptions" : "manual"
  );
  const [busy, setBusy] = useState(false);
  const { flash } = useToast();

  // External Subscriptions state
  const [subscriptions, setSubscriptions] = useState<ExternalSubscription[]>([]);
  const [fetchProxyConfigured, setFetchProxyConfigured] = useState(false);
  const [syncingAllSubs, setSyncingAllSubs] = useState(false);
  const [syncingIds, setSyncingIds] = useState<string[]>([]);
  const [syncResults, setSyncResults] = useState<Record<string, ReturnType<typeof syncOutcome>>>({});
  const [subscriptionsError, setSubscriptionsError] = useState("");
  const [loadingSubs, setLoadingSubs] = useState(true);
  const subsBusy = syncingAllSubs || syncingIds.length > 0 || busy || loadingSubs;
  const [showSubModal, setShowSubModal] = useState(false);
  const [editingSubId, setEditingSubId] = useState<string | null>(null);
  const [subForm, setSubForm] = useState<SubFormState>(EMPTY_SUB_FORM);
  const [savingSub, setSavingSub] = useState(false);

  // Subscription nodes preview modal
  const [previewSub, setPreviewSub] = useState<ExternalSubscription | null>(null);
  const [previewNodes, setPreviewNodes] = useState<SubscriptionNodePreview[]>([]);
  const [previewError, setPreviewError] = useState(false);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [previewQuery, setPreviewQuery] = useState("");

  // URI import modal
  const [showImport, setShowImport] = useState(false);
  const [uriText, setUriText] = useState("");

  // Structured add/edit modal
  const [showForm, setShowForm] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState<NodeFormState>(EMPTY_FORM);

  // Subscription links (masked by default)
  const subscriptionsGate = useRequestGate();
  const previewGate = useRequestGate();
  const vpsGate = useRequestGate();
  const iptvGate = useRequestGate();
  const { copied: copiedUrl, copy } = useCopyFeedback();
  const [formError, setFormError] = useState("");
  const needsUuid = ["vless", "vmess", "tuic"].includes(form.type);
  const advanced = [
    form.tls_enabled && form.type !== "shadowsocks" && "TLS", form.sni && "SNI", form.alpn && "ALPN",
    form.flow && "Flow", form.insecure && "证书校验已关闭", form.reality_enabled && "Reality", form.transport_type,
    form.fingerprint && "uTLS",
  ].filter(Boolean);

  // Optional IPTV module
  const [iptvStatus, setIptvStatus] = useState<IPTVStatus | null>(null);
  const [refreshingIptv, setRefreshingIptv] = useState(false);

  // VPS Traffic Quota Monitors (KiwiVM / SolusVM)
  const [vpsMonitors, setVpsMonitors] = useState<VPSMonitor[]>([]);
  const [refreshingVps, setRefreshingVps] = useState(false);
  const [refreshingVpsId, setRefreshingVpsId] = useState<string | null>(null);
  const [showVpsModal, setShowVpsModal] = useState(false);
  const [editingVpsId, setEditingVpsId] = useState<string | null>(null);
  const [vpsForm, setVpsForm] = useState<VpsFormState>(EMPTY_VPS_FORM);
  const [savingVps, setSavingVps] = useState(false);
  const [testingVps, setTestingVps] = useState(false);
  const [vpsTestRes, setVpsTestRes] = useState<VPSTestResponse | null>(null);

  const loadSubscriptions = async () => {
    const ticket = subscriptionsGate.begin("subscriptions");
    setLoadingSubs(true);
    try {
      const res = await api.listSubscriptions(ticket.signal);
      if (!ticket.current()) return;
      if (!Array.isArray(res.subscriptions)) throw Error("订阅列表格式无效");
      setSubscriptions(res.subscriptions);
      setFetchProxyConfigured(Boolean(res.fetch_proxy_configured));
      setSubscriptionsError("");
    } catch (err) {
      if (ticket.current()) setSubscriptionsError(err instanceof Error ? err.message : "读取失败");
    } finally {
      if (ticket.current()) setLoadingSubs(false);
    }
  };

  const loadVpsMonitors = async () => {
    const ticket = vpsGate.begin("vps");
    try {
      const res = await api.listVpsMonitors(ticket.signal);
      if (!ticket.current()) return;
      setVpsMonitors(res.monitors || []);
    } catch {
      // ignore
    }
  };

  const monitorByNodeName = useMemo(() => {
    const map = new Map<string, VPSMonitor>();
    for (const m of vpsMonitors) {
      if (m.node_name && m.enabled) {
        map.set(m.node_name, m);
      }
    }
    return map;
  }, [vpsMonitors]);

  const loadIptv = async () => {
    const ticket = iptvGate.begin("iptv");
    if (features && !features.iptv_enabled) {
      setIptvStatus(null);
      return;
    }
    try {
      const st = await api.getIptvStatus(ticket.signal);
      if (!ticket.current()) return;
      setIptvStatus(st);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void loadSubscriptions();
    void loadVpsMonitors();
  }, []);
  useEffect(() => { void loadIptv(); }, [features?.iptv_enabled]);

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
      const res = await persistSubscription(editingSubId, payload);
      subscriptionsGate.cancel();
      setSubscriptions(res.subscriptions || []);
      setFetchProxyConfigured(Boolean(res.fetch_proxy_configured));
      setShowSubModal(false);
      if (res.sync_result) recordSync(res.sync_result);
      else {
        if (editingSubId) setSyncResults(prev => {
          const next = { ...prev };
          delete next[editingSubId];
          return next;
        });
        flash("ok", editingSubId ? "订阅配置已更新" : "订阅已添加");
      }
      await refreshAfterSync();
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
      subscriptionsGate.cancel();
      setSubscriptions(res.subscriptions || []);
      if (onRefreshNodes) await onRefreshNodes();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteSub = async (s: ExternalSubscription) => {
    if (!window.confirm(`确定删除外部订阅「${s.name}」及其缓存节点吗？`)) return;
    setBusy(true);
    try {
      const res = await api.deleteSubscription(s.id);
      subscriptionsGate.cancel();
      setSubscriptions(res.subscriptions || []);
      if (onRefreshNodes) await onRefreshNodes();
      flash("ok", `已删除订阅「${s.name}」`);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  async function refreshAfterSync() {
    try { await onRefreshNodes?.(); }
    catch { flash("warn", "操作完成，但节点状态刷新失败"); }
  }

  function recordSync(result: SubscriptionSyncResult) {
    const item = result.subscription;
    const outcome = syncOutcome(result);
    setSyncResults(prev => ({ ...prev, [item.id]: outcome }));
    flash(outcome.error ? "error" : "ok", item.name + " · " + outcome.label);
  }

  const handleSyncSub = async (sub: ExternalSubscription) => {
    if (syncingAllSubs || syncingIds.includes(sub.id) || busy) return;
    setSyncingIds(ids => [...ids, sub.id]);
    try {
      const result = await api.syncSubscription(sub.id);
      // Other rows may have completed since this request began.
      setSubscriptions(rows => rows.map(row => row.id === sub.id ? result.subscription : row));
      recordSync(result);
      await refreshAfterSync();
    } catch (err) {
      const error = err instanceof Error ? err.message : "同步失败";
      setSyncResults(prev => ({ ...prev, [sub.id]: { label: "拉取失败", error } }));
      flash("error", sub.name + " · " + error);
    } finally {
      setSyncingIds(ids => ids.filter(id => id !== sub.id));
    }
  };

  const handleSyncAllSubs = async () => {
    if (subsBusy) return;
    setSyncingAllSubs(true);
    try {
      const res = await api.syncAllSubscriptions();
      setSubscriptions(res.subscriptions);
      const results = res.results || [];
      const outcomes = Object.fromEntries(results.map(r => [r.subscription.id, syncOutcome(r)]));
      setSyncResults(prev => ({ ...prev, ...outcomes }));
      const failed = Object.values(outcomes).filter(item => item.error).length;
      flash(failed ? "warn" : "ok", "已同步 " + results.length + " 个订阅，失败 " + failed + " 个");
      await refreshAfterSync();
    } catch (err) {
      flash("error", err instanceof Error ? err.message : "全部同步失败，请重试");
    } finally {
      setSyncingAllSubs(false);
    }
  };

  const handlePreviewSubNodes = async (s: ExternalSubscription) => {
    const ticket = previewGate.begin(s.id);
    setPreviewSub(s);
    setPreviewNodes([]);
    setPreviewQuery("");
    setPreviewError(false);
    setLoadingPreview(true);
    try {
      const res = await api.previewSubscriptionNodes(s.id, ticket.signal);
      if (!ticket.current()) return;
      setPreviewNodes(res.nodes || []);
    } catch (ex) {
      if (!ticket.current()) return;
      setPreviewError(true);
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (ticket.current()) setLoadingPreview(false);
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
      warn_threshold_pct: m.warn_threshold_pct || 80,
      enabled: m.enabled,
    });
    setVpsTestRes(null);
    setShowVpsModal(true);
  };

  const handleTestVps = async () => {
    setTestingVps(true);
    setVpsTestRes(null);
    try {
      const res = await api.testVpsMonitor({
        id: editingVpsId || undefined,
        provider: vpsForm.provider,
        veid: vpsForm.veid.trim(),
        api_key: vpsForm.api_key.trim(),
        api_hash: vpsForm.api_hash.trim(),
        api_host: vpsForm.api_host.trim(),
      });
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
      const payload: Record<string, unknown> = {
        name: vpsForm.name.trim(),
        node_name: vpsForm.node_name,
        provider: vpsForm.provider,
        veid: vpsForm.veid.trim(),
        api_host: vpsForm.api_host.trim(),
        warn_threshold_pct: Number(vpsForm.warn_threshold_pct) || 80,
        enabled: vpsForm.enabled,
      };
      if (vpsForm.api_key.trim()) payload.api_key = vpsForm.api_key.trim();
      if (vpsForm.api_hash.trim()) payload.api_hash = vpsForm.api_hash.trim();

      const res = editingVpsId
        ? await api.updateVpsMonitor(editingVpsId, payload)
        : await api.createVpsMonitor(payload);
      vpsGate.cancel();
      setVpsMonitors(res.monitors || []);
      setShowVpsModal(false);
      flash("ok", editingVpsId ? "VPS 监控配置已更新" : "VPS 监控已添加并刷新配额");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingVps(false);
    }
  };

  const handleRefreshVps = async (monitorId?: string) => {
    if (monitorId) setRefreshingVpsId(monitorId);
    else setRefreshingVps(true);
    try {
      const res = await api.refreshVpsMonitors(monitorId);
      vpsGate.cancel();
      setVpsMonitors(res.monitors || []);
      flash("ok", "VPS 流量配额已刷新");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setRefreshingVpsId(null);
      setRefreshingVps(false);
    }
  };

  const handleDeleteVps = async (m: VPSMonitor) => {
    if (!window.confirm(`确定删除 VPS 流量监控「${m.name}」吗？`)) return;
    try {
      const res = await api.deleteVpsMonitor(m.id);
      vpsGate.cancel();
      setVpsMonitors(res.monitors || []);
      flash("ok", `已删除监控 ${m.name}`);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    }
  };

  const handleRefreshIptv = async () => {
    setRefreshingIptv(true);
    try {
      const next = await api.refreshIptv();
      iptvGate.cancel();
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
    setForm(EMPTY_FORM);
    setFormError("");
    setShowForm(true);
  };

  const openEdit = (n: MaskedNode) => {
    setEditingId(n.id);
    setForm({
      tag: n.tag,
      type: n.type,
      server: n.server,
      server_port: n.server_port,
      enabled: n.enabled,
      note: n.note || "",
      tier: n.tier || "standard",
      tags: (n.tags || []).join(", "),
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
    });
    setFormError("");
    setShowForm(true);
  };

  const handleSaveForm = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const payload: Record<string, unknown> = {
        tag: form.tag,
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
        password: form.password || undefined,
        uuid: form.uuid || undefined,
        method: form.method || undefined,
        flow: form.flow || undefined,
        tls_enabled: form.tls_enabled,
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
      };
      const next = editingId ? await api.updateNode(editingId, payload) : await api.createNode(payload);
      onUpdated(next);
      setShowForm(false);
      flash("ok", editingId ? "节点已更新" : "节点已创建");
    } catch (ex) {
      setFormError(ex instanceof Error ? ex.message : "保存失败");
    } finally {
      setBusy(false);
    }
  };

  const handleToggle = async (n: MaskedNode) => {
    setBusy(true);
    try {
      onUpdated(await api.toggleNode(n.id, !n.enabled));
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  const handleMove = async (idx: number, delta: number) => {
    const target = idx + delta;
    if (target < 0 || target >= data.nodes.length) return;
    const ids = data.nodes.map((n) => n.id);
    const [moved] = ids.splice(idx, 1);
    ids.splice(target, 0, moved);
    setBusy(true);
    try {
      onUpdated(await api.reorderNodes(ids));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (n: MaskedNode) => {
    if (!window.confirm(`确定删除节点「${n.tag}」吗？`)) return;
    setBusy(true);
    try {
      onUpdated(await api.deleteNode(n.id));
      flash("ok", `已删除节点 ${n.tag}`);
    } finally {
      setBusy(false);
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

              }}
            >
              <CloudDownload size={13} />
              外部订阅
              <span className="pp-chip !py-0 !px-1.5 text-[10px]">{subscriptionsError || loadingSubs ? "—" : subscriptions.length}</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("manual")}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md cursor-pointer transition"
              style={{
                background: activeTab === "manual" ? "var(--surface-1)" : "transparent",
                color: activeTab === "manual" ? "var(--accent)" : "var(--text-secondary)",
                fontWeight: activeTab === "manual" ? 600 : 400,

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
                <button className="pp-btn" disabled={subsBusy || !subscriptions.some(s => s.enabled)} onClick={() => void handleSyncAllSubs()}>
                  <RefreshCw size={14} className={syncingAllSubs ? "animate-spin" : ""} />
                  {syncingAllSubs ? "同步中..." : "全部同步"}
                </button>
              )}
              <button className="pp-btn pp-btn-primary" disabled={subsBusy || !!subscriptionsError} onClick={openCreateSub}>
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
          {loadingSubs ? <div role="status">正在读取订阅…</div> : subscriptionsError ?
            <div role="alert" className="pp-error">订阅读取失败 · {subscriptionsError}
              <button className="pp-btn pp-btn-sm ml-2" onClick={loadSubscriptions}>重试</button>
            </div> : <>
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
                支持 Clash/Mihomo YAML、sing-box JSON、Base64/明文 URI（含 Hysteria2 / TUIC / AnyTLS / VLESS / Trojan / Shadowsocks / VMess）
              </span>
            </div>
            {fetchProxyConfigured && (
              <span className="pp-chip text-[11px]">已配置代理拉取通道</span>
            )}
          </div>

          {subscriptions.length === 0 ? (
            <div
              className="pp-card p-8 text-center space-y-3 text-xs"
              style={{ color: "var(--text-secondary)" }}
            >
              <CloudDownload size={26} className="mx-auto opacity-60" style={{ color: "var(--accent)" }} />
              <div className="font-medium text-sm" style={{ color: "var(--text-primary)" }}>
                尚未添加外部订阅
              </div>
              <p>使用上方“添加订阅”导入节点。</p>
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
              {subscriptions.map((sub) => {
                const isSyncing = (syncingAllSubs && sub.enabled) || syncingIds.includes(sub.id);
                const outcome = syncResults[sub.id];
                const error = outcome ? outcome.error : sub.last_error;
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
                      borderColor: error ? "var(--critical)" : undefined,
                    }}
                  >
                    {/* Card Header */}
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0 space-y-1">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-semibold text-sm">{sub.name}</span>
                          <StatusBadge state={isSyncing ? "warn" : error ? "error" : outcome || sub.last_status === "ok" ? "ok" : "warn"}
                            label={isSyncing ? "同步中" : outcome?.label || (error ? "拉取失败" : sub.last_status === "ok" ? "上次拉取成功" : "待同步")} />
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
                          {sub.name_prefix ? ` · 前缀: ${sub.name_prefix}` : ""}
                        </div>
                      </div>

                      <button
                        type="button"
                        className="pp-btn pp-btn-sm shrink-0"
                        disabled={subsBusy}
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
                    {!isSyncing && error && (
                      <div
                        className="px-2.5 py-1.5 rounded-lg text-[11px] break-all"
                        style={{
                          background: "var(--critical-soft)",
                          color: "var(--critical-ink)",
                          border: "1px solid var(--critical)",
                        }}
                      >
                        {error}
                        {outcome?.label === "自动发布失败" && <p>重试同步仅在内容变化时触发自动发布，也可前往预演与发布。</p>}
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
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          className="pp-btn pp-btn-sm"
                          disabled={syncingAllSubs || isSyncing || busy}
                          onClick={() => void handleSyncSub(sub)}
                        >
                          <RefreshCw size={12} className={isSyncing ? "animate-spin" : ""} />
                          {isSyncing ? "同步中…" : error ? "重试同步" : "立即同步"}
                        </button>
                        <button
                          type="button"
                          className="pp-btn pp-btn-sm"
                          onClick={() => void handlePreviewSubNodes(sub)}
                        >
                          <ListFilter size={12} /> 预览节点
                        </button>
                        <button
                          type="button"
                          className="pp-btn pp-btn-icon"
                          disabled={subsBusy} onClick={() => openEditSub(sub)}
                          title="编辑订阅"
                        >
                          <Pencil size={12} />
                        </button>
                        <button
                          type="button"
                          className="pp-btn pp-btn-icon pp-btn-danger"
                          disabled={subsBusy}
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
          </>}
        </div>
      )}

      {/* ==================== TAB 2: 自建节点 ==================== */}
      {activeTab === "manual" && (
        <div className="space-y-5">
          {/* Nodes Table */}
          <div className="pp-card overflow-hidden">
            <div className="pp-node-list">
              <table className="w-full text-left border-collapse text-[13px]">
                <thead>
                  <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--text-secondary)" }}>
                    <th className="py-2.5 px-3 text-xs font-semibold whitespace-nowrap">节点名称</th>
                    <th className="py-2.5 px-3 text-xs font-semibold whitespace-nowrap">协议</th>
                    <th className="py-2.5 px-3 text-xs font-semibold whitespace-nowrap">服务器</th>
                    <th className="py-2.5 px-3 text-xs font-semibold whitespace-nowrap">命中地区</th>
                    <th className="py-2.5 px-3 text-xs font-semibold whitespace-nowrap">客户端兼容</th>
                    <th className="py-2.5 px-3 text-xs font-semibold whitespace-nowrap">状态</th>
                    <th className="py-2.5 px-3 text-xs font-semibold text-right whitespace-nowrap">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {data.nodes.map((n, idx) => (
                    <tr
                      key={n.id}
                      style={{
                        borderBottom: "1px solid var(--grid)",
                        color: n.enabled ? undefined : "var(--text-muted)",
                      }}
                    >
                      <td className="py-2.5 px-3">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-medium">{n.tag}</span>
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
                            <div className="mt-1.5 max-w-[230px] space-y-0.5">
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
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className="pp-chip mono text-[11px]">{n.proto_label}</span>
                      </td>
                      <td className="py-2.5 px-3 mono text-xs whitespace-nowrap">
                        <div>
                          {n.server}:{n.server_port}
                        </div>
                        {n.sni && (
                          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                            sni: {n.sni}
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-3">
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
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <ClientSupport compat={n.client_compat} />
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <button
                          className="pp-btn pp-btn-sm"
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
                      <td className="py-2.5 px-3 whitespace-nowrap text-right">
                        <div className="inline-flex items-center gap-1">
                          <button
                            className="pp-btn pp-btn-icon"
                            disabled={idx === 0 || busy}
                            onClick={() => handleMove(idx, -1)}
                            title="上移"
                          >
                            <ArrowUp size={13} />
                          </button>
                          <button
                            className="pp-btn pp-btn-icon"
                            disabled={idx === data.nodes.length - 1 || busy}
                            onClick={() => handleMove(idx, 1)}
                            title="下移"
                          >
                            <ArrowDown size={13} />
                          </button>
                          <button className="pp-btn pp-btn-icon" onClick={() => openEdit(n)} title="编辑">
                            <Pencil size={13} />
                          </button>
                          <button
                            className="pp-btn pp-btn-icon pp-btn-danger"
                            onClick={() => handleDelete(n)}
                            disabled={busy}
                            title="删除"
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {data.nodes.length === 0 && (
                    <tr>
                      <td colSpan={7} className="py-10 text-center text-xs" style={{ color: "var(--text-muted)" }}>
                        暂无自建节点。点击右上角「粘贴 URI 导入」添加节点，或切换到「外部订阅」标签接入订阅源。
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* VPS Traffic Quota Monitor Card (KiwiVM / SolusVM) */}
          <div className="pp-card p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold m-0 flex items-center gap-1.5">
                <Gauge size={15} style={{ color: "var(--accent)" }} /> VPS 流量配额监控
              </h3>
              <div className="flex items-center gap-2">
                {vpsMonitors.length > 0 && (
                  <button
                    type="button"
                    className="pp-btn pp-btn-sm"
                    disabled={refreshingVps}
                    onClick={() => void handleRefreshVps()}
                  >
                    <RefreshCw size={13} className={refreshingVps ? "animate-spin" : ""} /> 全部刷新
                  </button>
                )}
                <button type="button" className="pp-btn pp-btn-sm pp-btn-primary" onClick={openCreateVps}>
                  <Plus size={13} /> 添加监控
                </button>
              </div>
            </div>

            {vpsMonitors.length === 0 ? (
              <div
                className="rounded-lg p-5 text-center text-xs space-y-2"
                style={{ background: "var(--surface-2)", border: "1px dashed var(--border)", color: "var(--text-muted)" }}
              >
                <div>尚未配置 VPS 流量监控。支持 KiwiVM（VEID + API Key）与 SolusVM 控制面板 API。</div>
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {vpsMonitors.map((m) => {
                  const u = m.usage;
                  const bar = u ? quotaColor(u.used_pct, m.warn_threshold_pct, u.suspended) : "var(--border)";
                  const isBusy = refreshingVpsId === m.id;
                  return (
                    <div
                      key={m.id}
                      className="rounded-xl p-3 space-y-2 text-xs"
                      style={{
                        background: "var(--surface-2)",
                        border: `1px solid ${
                          m.status === "critical" || m.status === "suspended"
                            ? "var(--critical)"
                            : m.status === "warn"
                            ? "var(--warning)"
                            : "var(--border)"
                        }`,
                        opacity: m.enabled ? 1 : 0.6,
                      }}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span className="font-semibold text-[13px]">{m.name}</span>
                            <span className="pp-chip text-[10px] uppercase">{m.provider}</span>
                            {m.node_name && <span className="pp-chip pp-chip-scene text-[10px]">{m.node_name}</span>}
                            {!m.enabled && <span className="pp-chip text-[10px]">已停用</span>}
                          </div>
                          <div className="mono text-[11px] mt-0.5" style={{ color: "var(--text-muted)" }}>
                            {m.provider === "kiwivm" ? `VEID: ${m.veid}` : m.api_host} · Key: {m.api_key_masked || "-"} · 告警阈值{" "}
                            {m.warn_threshold_pct}%
                          </div>
                        </div>
                        <div className="inline-flex items-center gap-1 shrink-0">
                          <button
                            type="button"
                            className="pp-btn pp-btn-icon"
                            disabled={isBusy}
                            onClick={() => void handleRefreshVps(m.id)}
                            title="刷新"
                          >
                            <RefreshCw size={12} className={isBusy ? "animate-spin" : ""} />
                          </button>
                          <button type="button" className="pp-btn pp-btn-icon" onClick={() => openEditVps(m)} title="编辑">
                            <Pencil size={12} />
                          </button>
                          <button
                            type="button"
                            className="pp-btn pp-btn-icon pp-btn-danger"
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
                          {m.last_error ? `获取失败: ${m.last_error}` : "暂无用量数据"}
                        </div>
                      )}

                      {u && m.last_error && (
                        <div className="text-[10px]" style={{ color: "var(--warning-ink)" }}>
                          ⚠️ 最近刷新失败（保留缓存）: {m.last_error}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      <SubscriptionLinks />

      {/* Optional IPTV Card (strictly hidden when unconfigured) */}
      {iptvEnabled && iptvStatus && (
        <div className="pp-card p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold m-0 flex items-center gap-1.5">
              <Tv size={15} style={{ color: "var(--accent)" }} /> IPTV 组播播放列表（{iptvStatus.playlist_name || "playlist.m3u"}）
            </h3>
            <button className="pp-btn pp-btn-sm" onClick={handleRefreshIptv} disabled={refreshingIptv}>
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
                  className="pp-btn pp-btn-sm no-underline"
                >
                  <ExternalLink size={12} /> 预览
                </a>
                <button className="pp-btn pp-btn-sm" onClick={() => copy(iptvStatus.playlist_url || "", "playlist")}>
                  {copiedUrl === "playlist" ? <Check size={12} /> : <Copy size={12} />}
                  {copiedUrl === "playlist" ? "已复制" : "复制 M3U 链接"}
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ==================== MODAL: Add/Edit External Subscription ==================== */}
      <Modal
        busy={savingSub} open={showSubModal}
        title={editingSubId ? "编辑外部订阅（URL 留空则保留原链接）" : "添加外部订阅"}
        onClose={() => setShowSubModal(false)}
        maxWidth="max-w-2xl"
      >
        <form onSubmit={handleSaveSub} className="space-y-3 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="nodes-manager-subForm-name" className="block mb-1 font-medium">订阅名称</label>
              <input id="nodes-manager-subForm-name"
                className="pp-input w-full"
                placeholder="例如：主订阅 / 备用线路"
                value={subForm.name}
                onChange={(e) => setSubForm({ ...subForm, name: e.target.value })}
                required
              />
            </div>
            <div>
              <label htmlFor="nodes-manager-subForm-name_prefix" className="block mb-1 font-medium">节点名称前缀（可选）</label>
              <input id="nodes-manager-subForm-name_prefix"
                className="pp-input w-full"
                placeholder="例如：[外部订阅 A] "
                value={subForm.name_prefix}
                onChange={(e) => setSubForm({ ...subForm, name_prefix: e.target.value })}
              />
            </div>
            <div className="sm:col-span-2">
              <label htmlFor="nodes-manager-subForm-url" className="block mb-1 font-medium">
                订阅链接 URL {editingSubId ? "（留空保持原链接不变）" : ""}
              </label>
              <input id="nodes-manager-subForm-url"
                type="password"
                className="pp-input w-full mono"
                placeholder={editingSubId ? "留空则不修改已保存的订阅 URL" : "https://sub.example.com/api/v1/client/subscribe?token=..."}
                value={subForm.url}
                onChange={(e) => setSubForm({ ...subForm, url: e.target.value })}
                required={!editingSubId}
              />
            </div>

            <div>
              <label htmlFor="nodes-manager-subForm-user_agent" className="block mb-1 font-medium">拉取 User-Agent</label>
              <select id="nodes-manager-subForm-user_agent"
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
                <label htmlFor="nodes-manager-subForm-custom_ua" className="block mb-1 font-medium">自定义 User-Agent 字符串</label>
                <input id="nodes-manager-subForm-custom_ua"
                  className="pp-input w-full mono"
                  placeholder="ClashMeta/1.19.0"
                  value={subForm.custom_ua}
                  onChange={(e) => setSubForm({ ...subForm, custom_ua: e.target.value })}
                />
              </div>
            ) : (
              <div>
                <label htmlFor="nodes-manager-subForm-refresh_interval_hours" className="block mb-1 font-medium">自动刷新周期（小时，0 表示仅手动）</label>
                <input id="nodes-manager-subForm-refresh_interval_hours"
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
                <label htmlFor="nodes-manager-subForm-refresh_interval_hours-2" className="block mb-1 font-medium">自动刷新周期（小时，0 表示仅手动）</label>
                <input id="nodes-manager-subForm-refresh_interval_hours-2"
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
              <label htmlFor="nodes-manager-subForm-tier" className="block mb-1 font-medium">节点等级（用于流量统计分类）</label>
              <select id="nodes-manager-subForm-tier"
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
              <label htmlFor="nodes-manager-subForm-tags" className="block mb-1 font-medium">自定义标签（逗号分隔，自动附加 sub:名称）</label>
              <input id="nodes-manager-subForm-tags"
                className="pp-input w-full"
                placeholder="例如：iepl, streaming"
                value={subForm.tags}
                onChange={(e) => setSubForm({ ...subForm, tags: e.target.value })}
              />
            </div>

            <div className="sm:col-span-2">
              <label htmlFor="nodes-manager-subForm-exclude_regex" className="block mb-1 font-medium">排除节点正则（默认过滤流量/到期/官网等提示节点）</label>
              <input id="nodes-manager-subForm-exclude_regex"
                className="pp-input w-full mono"
                value={subForm.exclude_regex}
                onChange={(e) => setSubForm({ ...subForm, exclude_regex: e.target.value })}
              />
            </div>
            <div className="sm:col-span-2">
              <label htmlFor="nodes-manager-subForm-include_regex" className="block mb-1 font-medium">仅保留节点正则（可选，留空表示不过滤）</label>
              <input id="nodes-manager-subForm-include_regex"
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
            <button data-dialog-cancel type="button" className="pp-btn" onClick={() => setShowSubModal(false)}>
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
        dirty={false} onClose={() => { previewGate.cancel(); setPreviewSub(null); }}
        maxWidth="max-w-4xl"
      >
        <div className="space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="relative flex-1 min-w-[200px]">
              <Search size={13} className="absolute left-2.5 top-2.5" style={{ color: "var(--text-muted)" }} />
              <input aria-label="筛选订阅节点"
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
          ) : previewError ? (
            <p className="pp-error">预览读取失败 <button className="pp-btn" onClick={() => previewSub && handlePreviewSubNodes(previewSub)}>重试</button></p>
          ) : filteredPreviewNodes.length === 0 ? (
            <div className="py-8 text-center" style={{ color: "var(--text-muted)" }}>
              {previewNodes.length === 0 ? "尚未同步节点，请先点击「立即同步」" : "无匹配节点"}
            </div>
          ) : (
            <div className="pp-node-list max-h-[440px] overflow-auto rounded-lg" style={{ border: "1px solid var(--border)" }}>
              <table className="w-full table-fixed text-left border-collapse text-xs">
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
                    <th className="py-2 px-3 font-semibold whitespace-nowrap">地址</th>
                    <th className="py-2 px-3 font-semibold whitespace-nowrap">命中地区</th>
                    <th className="py-2 px-3 font-semibold whitespace-nowrap">三端兼容</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredPreviewNodes.map((n, i) => (
                    <tr key={`${n.tag}-${i}`} style={{ borderBottom: "1px solid var(--grid)" }}>
                      <td className="py-2 px-3 align-middle min-w-0 font-medium">
                        <span className="block truncate" title={n.tag}>
                          {n.tag}
                        </span>
                      </td>
                      <td className="py-2 px-3 align-middle whitespace-nowrap">
                        <span className="pp-chip mono text-[10px]">{n.proto_label}</span>
                      </td>
                      <td
                        className="py-2 px-3 align-middle min-w-0 mono text-[11px]"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        <span className="block truncate" title={`${n.server}:${n.server_port}`}>
                          {n.server}:{n.server_port}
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
                        <ClientSupport compat={n.client_compat} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </Modal>

      {/* ==================== MODAL: URI Paste Import ==================== */}
      <Modal busy={busy} open={showImport} title="粘贴代理 URI 批量导入" onClose={() => setShowImport(false)}>
        <form onSubmit={handleImport} className="space-y-3 text-xs">
          <p className="m-0" style={{ color: "var(--text-secondary)" }}>
            支持每行一条 <span className="mono">trojan://</span>、<span className="mono">vless://</span>（含 Reality）、
            <span className="mono">ss://</span>、<span className="mono">vmess://</span>、<span className="mono">hysteria2://</span>、
            <span className="mono">tuic://</span>、<span className="mono">anytls://</span>，或直接粘贴 Base64 订阅内容。
          </p>
          <textarea aria-label="代理链接"
            className="pp-input w-full mono"
            rows={6}
            placeholder={"trojan://password@us.example.com:443?sni=us.example.com#🇺🇸US-Node-1\nvless://uuid@jp.example.com:443?security=reality&sni=...&fp=chrome&pbk=...&sid=...#🇯🇵JP-Node-1\nhysteria2://password@hk.example.com:443?sni=hk.example.com#🇭🇰HK-Hy2-1"}
            value={uriText}
            onChange={(e) => setUriText(e.target.value)}
            required
          />
          <div className="flex justify-end gap-2">
            <button data-dialog-cancel type="button" className="pp-btn" onClick={() => setShowImport(false)}>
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
        busy={busy} open={showForm}
        title={editingId ? "编辑节点（留空密钥则保留原值）" : "手动添加节点"}
        onClose={() => setShowForm(false)}
        maxWidth="max-w-2xl"
      >
        <form onSubmit={handleSaveForm} className="space-y-3 text-xs">
          <div className="pp-subtle">必填 · 节点名称、服务器、端口、{needsUuid ? "UUID" : "密码"}{editingId && "（已有密钥可留空保留）"}</div>
          {formError && <p role="alert" className="pp-error">{formError}</p>}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="nodes-manager-form-tag" className="block mb-1 font-medium">节点名称 (tag)</label>
              <input id="nodes-manager-form-tag"
                className="pp-input w-full"
                value={form.tag}
                onChange={(e) => setForm({ ...form, tag: e.target.value })}
                placeholder="例如：🇭🇰 香港-节点1"
                required
              />
            </div>
            <div>
              <label htmlFor="nodes-manager-form-type" className="block mb-1 font-medium">协议类型</label>
              <select id="nodes-manager-form-type"
                className="pp-input w-full"
                value={form.type}
                onChange={(e) => setForm({ ...form, type: e.target.value as NodeFormState["type"] })}
              >
                <option value="trojan">trojan</option>
                <option value="vless">vless (TLS / Reality)</option>
                <option value="shadowsocks">shadowsocks</option>
                <option value="vmess">vmess</option>
                <option value="hysteria2">hysteria2</option>
                <option value="tuic">tuic</option>
                <option value="anytls">anytls</option>
              </select>
            </div>
            <div>
              <label htmlFor="nodes-manager-form-server" className="block mb-1 font-medium">服务器地址</label>
              <input id="nodes-manager-form-server"
                className="pp-input w-full mono"
                value={form.server}
                onChange={(e) => setForm({ ...form, server: e.target.value })}
                required
              />
            </div>
            <div>
              <label htmlFor="nodes-manager-form-server_port" className="block mb-1 font-medium">端口</label>
              <input id="nodes-manager-form-server_port"
                type="number"
                className="pp-input w-full mono"
                value={form.server_port}
                onChange={(e) => setForm({ ...form, server_port: Number(e.target.value) })}
                min={1}
                max={65535}
                required
              />
            </div>
            {(form.type === "trojan" || form.type === "shadowsocks" || form.type === "hysteria2" || form.type === "anytls" || form.type === "tuic") && (
              <div>
                <label htmlFor="nodes-manager-form-password" className="block mb-1 font-medium">
                  密码 {editingId ? "（留空保持不变）" : form.type === "tuic" ? "（可选）" : ""}
                </label>
                <input id="nodes-manager-form-password"
                  type="password"
                  className="pp-input w-full mono"
                  value={form.password}
                  onChange={(e) => setForm({ ...form, password: e.target.value })}
                  required={!editingId && form.type !== "tuic"}
                />
              </div>
            )}
            {form.type === "shadowsocks" && (
              <div>
                <label htmlFor="nodes-manager-form-method" className="block mb-1 font-medium">加密方式 (method)</label>
                <input id="nodes-manager-form-method"
                  className="pp-input w-full mono"
                  value={form.method}
                  onChange={(e) => setForm({ ...form, method: e.target.value })}
                />
              </div>
            )}
            {(form.type === "vless" || form.type === "vmess" || form.type === "tuic") && (
              <div>
                <label htmlFor="nodes-manager-form-uuid" className="block mb-1 font-medium">
                  UUID {editingId ? "（留空保持不变）" : ""}
                </label>
                <input id="nodes-manager-form-uuid"
                  type="password"
                  className="pp-input w-full mono"
                  value={form.uuid}
                  onChange={(e) => setForm({ ...form, uuid: e.target.value })}
                  required={!editingId}
                />
              </div>
            )}
          </div>
          {form.type !== "shadowsocks" && <details className="space-y-3 rounded-lg p-3" style={{ border: "1px solid var(--border)" }}>
            <summary>传输与 TLS 设置
              {advanced.map(label => <span className="pp-chip ml-1" key={String(label)}>{label}</span>)}
              {formError && <span className="pp-notice ml-1">请核对参数</span>}
            </summary>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {form.type === "vless" && (
                <div>
                  <label htmlFor="nodes-manager-form-flow" className="block mb-1 font-medium">Flow（如 xtls-rprx-vision）</label>
                  <input id="nodes-manager-form-flow"
                    className="pp-input w-full mono"
                    value={form.flow}
                    onChange={(e) => setForm({ ...form, flow: e.target.value })}
                  />
                </div>
              )}
              <div>
                <label htmlFor="nodes-manager-form-sni" className="block mb-1 font-medium">SNI / Server Name</label>
                <input id="nodes-manager-form-sni"
                  className="pp-input w-full mono"
                  value={form.sni}
                  onChange={(e) => setForm({ ...form, sni: e.target.value })}
                />
              </div>
              <div>
                <label htmlFor="nodes-manager-form-alpn" className="block mb-1 font-medium">ALPN（逗号分隔）</label>
                <input id="nodes-manager-form-alpn"
                  className="pp-input w-full mono"
                  placeholder="h2, http/1.1"
                  value={form.alpn}
                  onChange={(e) => setForm({ ...form, alpn: e.target.value })}
                />
              </div>
            </div>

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
                      <label htmlFor="nodes-manager-form-reality_public_key" className="block mb-1">Public Key (pbk){editingId ? " 留空保留" : ""}</label>
                      <input id="nodes-manager-form-reality_public_key"
                        className="pp-input w-full mono"
                        value={form.reality_public_key}
                        onChange={(e) => setForm({ ...form, reality_public_key: e.target.value })}
                      />
                    </div>
                    <div>
                      <label htmlFor="nodes-manager-form-reality_short_id" className="block mb-1">Short ID (sid)</label>
                      <input id="nodes-manager-form-reality_short_id"
                        className="pp-input w-full mono"
                        value={form.reality_short_id}
                        onChange={(e) => setForm({ ...form, reality_short_id: e.target.value })}
                      />
                    </div>
                    <div>
                      <label htmlFor="nodes-manager-form-fingerprint" className="block mb-1">uTLS Fingerprint</label>
                      <input id="nodes-manager-form-fingerprint"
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
                  <label htmlFor="nodes-manager-form-transport_type" className="block mb-1 font-medium">传输层 (transport)</label>
                  <select id="nodes-manager-form-transport_type"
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
                      <label htmlFor="nodes-manager-form-ws_path" className="block mb-1 font-medium">WS Path</label>
                      <input id="nodes-manager-form-ws_path"
                        className="pp-input w-full mono"
                        value={form.ws_path}
                        onChange={(e) => setForm({ ...form, ws_path: e.target.value })}
                      />
                    </div>
                    <div>
                      <label htmlFor="nodes-manager-form-ws_host" className="block mb-1 font-medium">WS Host</label>
                      <input id="nodes-manager-form-ws_host"
                        className="pp-input w-full mono"
                        value={form.ws_host}
                        onChange={(e) => setForm({ ...form, ws_host: e.target.value })}
                      />
                    </div>
                  </>
                )}
                {form.transport_type === "grpc" && (
                  <div className="sm:col-span-2">
                    <label htmlFor="nodes-manager-form-grpc_service_name" className="block mb-1 font-medium">gRPC Service Name</label>
                    <input id="nodes-manager-form-grpc_service_name"
                      className="pp-input w-full mono"
                      value={form.grpc_service_name}
                      onChange={(e) => setForm({ ...form, grpc_service_name: e.target.value })}
                    />
                  </div>
                )}
              </div>
            )}
          </details>}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="nodes-manager-form-tier" className="block mb-1 font-medium">节点等级</label>
              <select id="nodes-manager-form-tier"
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
              <label htmlFor="nodes-manager-form-tags" className="block mb-1 font-medium">自定义标签（逗号分隔）</label>
              <input id="nodes-manager-form-tags"
                className="pp-input w-full"
                placeholder="例如：low-latency, streaming-offload"
                value={form.tags}
                onChange={(e) => setForm({ ...form, tags: e.target.value })}
              />
            </div>
          </div>

          <div>
            <label htmlFor="nodes-manager-form-note" className="block mb-1 font-medium">备注</label>
            <input id="nodes-manager-form-note"
              className="pp-input w-full"
              value={form.note}
              onChange={(e) => setForm({ ...form, note: e.target.value })}
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button data-dialog-cancel type="button" className="pp-btn" onClick={() => setShowForm(false)}>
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
        busy={savingVps} open={showVpsModal}
        title={editingVpsId ? "编辑 VPS 流量监控（密钥留空则保留原值）" : "添加 VPS 流量监控"}
        onClose={() => setShowVpsModal(false)}
        maxWidth="max-w-xl"
      >
        <form onSubmit={handleSaveVps} className="space-y-3 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="nodes-manager-vpsForm-name" className="block mb-1 font-medium">显示名称</label>
              <input id="nodes-manager-vpsForm-name"
                className="pp-input w-full"
                placeholder="例如：美国洛杉矶 VPS"
                value={vpsForm.name}
                onChange={(e) => setVpsForm({ ...vpsForm, name: e.target.value })}
                required
              />
            </div>
            <div>
              <label htmlFor="nodes-manager-vpsForm-provider" className="block mb-1 font-medium">监控类型</label>
              <select id="nodes-manager-vpsForm-provider"
                className="pp-input w-full"
                value={vpsForm.provider}
                onChange={(e) =>
                  setVpsForm({
                    ...vpsForm,
                    provider: e.target.value as "kiwivm" | "solusvm",
                  })
                }
              >
                <option value="kiwivm">KiwiVM API</option>
                <option value="solusvm">SolusVM API</option>
              </select>
            </div>
            <div>
              <label htmlFor="nodes-manager-vpsForm-node_name" className="block mb-1 font-medium">关联代理节点（可选，在节点行显示配额条）</label>
              <select id="nodes-manager-vpsForm-node_name"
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
              <label htmlFor="nodes-manager-vpsForm-warn_threshold_pct" className="block mb-1 font-medium">告警阈值 (%)</label>
              <input id="nodes-manager-vpsForm-warn_threshold_pct"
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
                  <label htmlFor="nodes-manager-vpsForm-veid" className="block mb-1 font-medium">KiwiVM VEID</label>
                  <input id="nodes-manager-vpsForm-veid"
                    className="pp-input w-full mono"
                    placeholder="例如：1234567"
                    value={vpsForm.veid}
                    onChange={(e) => setVpsForm({ ...vpsForm, veid: e.target.value })}
                    required
                  />
                </div>
                <div>
                  <label htmlFor="nodes-manager-vpsForm-api_key" className="block mb-1 font-medium">
                    KiwiVM API Key {editingVpsId ? "（留空保持不变）" : ""}
                  </label>
                  <input id="nodes-manager-vpsForm-api_key"
                    type="password"
                    className="pp-input w-full mono"
                    placeholder={editingVpsId ? "留空保留现有 API Key" : "private_xxxxxxxx"}
                    value={vpsForm.api_key}
                    onChange={(e) => setVpsForm({ ...vpsForm, api_key: e.target.value })}
                    required={!editingVpsId}
                  />
                </div>
              </>
            ) : (
              <>
                <div className="sm:col-span-2">
                  <label htmlFor="nodes-manager-vpsForm-api_host" className="block mb-1 font-medium">SolusVM API Host（域名）</label>
                  <input id="nodes-manager-vpsForm-api_host"
                    className="pp-input w-full mono"
                    placeholder="例如：ctrl.example.com"
                    value={vpsForm.api_host}
                    onChange={(e) => setVpsForm({ ...vpsForm, api_host: e.target.value })}
                    required
                  />
                </div>
                <div>
                  <label htmlFor="nodes-manager-vpsForm-api_key-2" className="block mb-1 font-medium">
                    API Key {editingVpsId ? "（留空保持不变）" : ""}
                  </label>
                  <input id="nodes-manager-vpsForm-api_key-2"
                    type="password"
                    className="pp-input w-full mono"
                    value={vpsForm.api_key}
                    onChange={(e) => setVpsForm({ ...vpsForm, api_key: e.target.value })}
                    required={!editingVpsId}
                  />
                </div>
                <div>
                  <label htmlFor="nodes-manager-vpsForm-api_hash" className="block mb-1 font-medium">
                    API Hash {editingVpsId ? "（留空保持不变）" : ""}
                  </label>
                  <input id="nodes-manager-vpsForm-api_hash"
                    type="password"
                    className="pp-input w-full mono"
                    value={vpsForm.api_hash}
                    onChange={(e) => setVpsForm({ ...vpsForm, api_hash: e.target.value })}
                    required={!editingVpsId}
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
                  <div className="font-semibold">✅ 连接成功 · 获取到实时配额</div>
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
                <div>❌ 测试失败：{vpsTestRes.error || "未知错误"}</div>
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
              <button data-dialog-cancel type="button" className="pp-btn" onClick={() => setShowVpsModal(false)}>
                取消
              </button>
              <button type="submit" className="pp-btn pp-btn-primary" disabled={savingVps}>
                {savingVps ? "保存中..." : editingVpsId ? "保存修改" : "保存并刷新"}
              </button>
            </div>
          </div>
        </form>
      </Modal>
    </div>
  );
}
