import { hostCidr } from "../utils/viewState";
import { useCapabilities } from "./Capabilities";
import { capabilityState } from "../utils/requestState";
import { useRequestGate, useUnsaved } from "./Guards";
import { clientTarget, clientTargets, compileError, draftWarning } from "../utils/policyForms";
import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Cpu,
  Laptop,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { api } from "../api/client";
import { Modal } from "./Modal";
import { useToast } from "./ToastProvider";
import type {
  ClientRouteRule,
  GatewayCapabilitiesResponse,
  PolicyDocument,
  PolicyResponse,
  TrafficDeviceItem,
} from "../types";

export interface ClientRoutesPanelProps {
  data: PolicyResponse;
  onUpdated: (next: PolicyResponse) => void;
  allTargets: string[];
}

const MAC_REGEX = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;

function splitListInput(raw: string): string[] {
  return raw
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function slugifyTag(name: string): string {
  const cleaned = name
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 28);
  return cleaned ? `dev-${cleaned}` : "dev-client";
}

function formatTargetLabel(target: string): string {
  if (target === "DIRECT" || target === "direct") return "🎯 直连 (DIRECT)";
  if (target === "REJECT" || target === "reject") return "🚫 拦截 (REJECT)";
  return target;
}

function topologyLabel(netMode: string, depMode: string): string {
  if (depMode === "client_only") return "纯客户端模式";
  if (netMode === "side_router") return "旁路由 L2";
  if (netMode === "pbr_return") return "跨三层 PBR";
  return netMode || "网关模式";
}

export function ClientRoutesPanel({
  data,
  onUpdated,
  allTargets,
}: ClientRoutesPanelProps) {
  const { flash } = useToast();
  const policy = data.policy;
  const targets = clientTargets(allTargets);
  const errors = compileError(data);
  const clientRoutes = useMemo(
    () => (Array.isArray(policy.client_routes) ? policy.client_routes : []),
    [policy.client_routes]
  );

  const { caps, loadingCaps, capabilityNotice } = useCapabilities();
  const [devices, setDevices] = useState<TrafficDeviceItem[]>([]);
  const [loadingDevices, setLoadingDevices] = useState(false);
  const [saving, setSaving] = useState(false);

  // Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingIndex, setEditingIndex] = useState<number | null>(null);
  const [formTag, setFormTag] = useState("");
  const [formEnabled, setFormEnabled] = useState(true);
  const [formTo, setFormTo] = useState(allTargets[0] || "DIRECT");
  const [formIps, setFormIps] = useState("");
  const [formMacs, setFormMacs] = useState("");
  const [formHostnames, setFormHostnames] = useState("");
  const [formStrict, setFormStrict] = useState(false);
  const [formWhy, setFormWhy] = useState("");
  const [showHostnameInput, setShowHostnameInput] = useState(false);
  const [deviceFilter, setDeviceFilter] = useState("");


  const [deviceError, setDeviceError] = useState(false);
  const deviceGate = useRequestGate();
  const loadDevices = async () => {
    const ticket = deviceGate.begin("devices");
    setLoadingDevices(true);
    setDeviceError(false);
    try {
      const res = await api.listTrafficDevices(ticket.signal);
      if (!ticket.current()) return;
      setDevices(res.devices || []);
    } catch {
      if (ticket.current()) setDeviceError(true);
    } finally {
      if (ticket.current()) setLoadingDevices(false);
    }
  };

  useEffect(() => {
    void loadDevices();
  }, []);

  const capById = useMemo(() => {
    const out: Record<string, GatewayCapabilitiesResponse["capabilities"][number]> = {};
    for (const c of caps?.capabilities || []) {
      out[c.id] = c;
    }
    return out;
  }, [caps]);

  const effectiveVersion = caps?.effective_version || "未知";
  const effectiveProfile = caps?.effective_profile || "";
  const networkMode = caps?.network_mode || "pbr_return";
  const deploymentMode = caps?.deployment_mode || "pbr_router";
  const macSupported = capById.source_mac_rule?.version_supported;
  const hostSupported = capById.source_hostname_rule?.version_supported;
  const ge114 = Boolean(macSupported);
  const isSideRouterL2 = networkMode === "side_router";
  const isPbrReturn = networkMode === "pbr_return";
  const dhcpReady = Boolean(capById.source_hostname_rule?.runtime_supported);

  const hasDowngradedMacOrHostRules = caps && clientRoutes.some(rule =>
    (!macSupported && rule.match?.source_mac_address?.length) ||
    (!hostSupported && rule.match?.source_hostname?.length));

  const filteredDevices = useMemo(() => {
    const q = deviceFilter.trim().toLowerCase();
    if (!q) return devices;
    return devices
      .filter(
        (d) =>
          d.display_name.toLowerCase().includes(q) ||
          d.ip.toLowerCase().includes(q) ||
          (d.mac || "").toLowerCase().includes(q) ||
          (d.unifi_hostname || "").toLowerCase().includes(q)
      );
  }, [devices, deviceFilter]);

  const persistClientRoutes = async (
    nextList: ClientRouteRule[],
    successMsg: string
  ) => {
    const nextPolicy: PolicyDocument = {
      ...policy,
      client_routes: nextList,
    };
    setSaving(true);
    try {
      const res = await api.savePolicy(nextPolicy);
      onUpdated(res);
      if (compileError(res)) {
        // PUT persists invalid drafts. A retry must edit the saved row instead of adding it again.
        if (modalOpen && editingIndex === null) setEditingIndex(nextList.length - 1);
        flash("warn", draftWarning);
        return false;
      }
      flash("ok", successMsg);
      return true;
    } catch (ex) {
      flash("error", `保存失败：${ex instanceof Error ? ex.message : String(ex)}`);
      return false;
    } finally {
      setSaving(false);
    }
  };

  const [formDirty, setFormDirty] = useState(false);
  const [existing, setExisting] = useState({ mac: false, host: false });
  useUnsaved(false, saving);
  const openCreateModal = () => {
    const defaultTarget =
      allTargets.find((t) => t !== "DIRECT" && t !== "REJECT") || allTargets[0] || "DIRECT";
    setExisting({ mac: false, host: false });
    setEditingIndex(null);
    setFormTag("");
    setFormEnabled(true);
    setFormTo(defaultTarget);
    setFormIps("");
    setFormMacs("");
    setFormHostnames("");
    setFormStrict(false);
    setFormWhy("");
    setShowHostnameInput(false);
    setDeviceFilter("");
    setFormDirty(false);
    setModalOpen(true);
  };

  const openEditModal = (idx: number) => {
    const item = clientRoutes[idx];
    if (!item) return;
    setExisting({ mac: Boolean(item.match?.source_mac_address?.length), host: Boolean(item.match?.source_hostname?.length) });
    setEditingIndex(idx);
    setFormTag(item.tag || "");
    setFormEnabled(item.enabled !== false);
    setFormTo(clientTarget(item.to || ""));
    setFormIps((item.match?.source_ip_cidr || []).join(", "));
    setFormMacs((item.match?.source_mac_address || []).join(", "));
    setFormHostnames((item.match?.source_hostname || []).join(", "));
    setFormStrict(Boolean(item.strict));
    setFormWhy(item.why || "");
    setShowHostnameInput((item.match?.source_hostname?.length || 0) > 0);
    setDeviceFilter("");
    setFormDirty(false);
    setModalOpen(true);
  };

  const handleToggleEnabled = async (idx: number) => {
    const next = clientRoutes.map((item, i) =>
      i === idx ? { ...item, enabled: item.enabled === false } : item
    );
    const target = next[idx];
    await persistClientRoutes(
      next,
      `已${target.enabled !== false ? "启用" : "停用"}设备分流规则 ${target.tag}`
    );
  };

  const handleDelete = async (idx: number) => {
    const item = clientRoutes[idx];
    if (!item) return;
    if (!window.confirm(`确定删除设备分流规则「${item.tag}」？`)) return;
    const next = clientRoutes.filter((_, i) => i !== idx);
    await persistClientRoutes(next, `已删除设备分流规则 ${item.tag}`);
  };

  const selectedIps = new Set(splitListInput(formIps).map(hostCidr));
  const selectedMacs = new Set(splitListInput(formMacs.toLowerCase()));

  const handlePickDeviceIp = (dev: TrafficDeviceItem) => {
    setFormDirty(true);
    setFormIps([...selectedIps, hostCidr(dev.ip)].join(", "));
    if (!formTag.trim()) {
      setFormTag(slugifyTag(dev.display_name || dev.ip));
    }
  };

  const handlePickDeviceMac = (dev: TrafficDeviceItem) => {
    setFormDirty(true);
    if (!dev.mac) return;
    setFormMacs([...selectedMacs, dev.mac.toLowerCase()].join(", "));
    if (!formTag.trim()) {
      setFormTag(slugifyTag(dev.display_name || dev.ip));
    }
  };

  const handleSubmitModal = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanTag = formTag.trim();
    if (!cleanTag) {
      flash("error", "规则标签 (tag) 不能为空");
      return;
    }
    const duplicate = clientRoutes.some(
      (r, idx) => idx !== editingIndex && r.tag.trim() === cleanTag
    );
    if (duplicate) {
      flash("error", `设备分流标签「${cleanTag}」已存在，请使用唯一标签`);
      return;
    }

    const ips = Array.from(selectedIps);
    const macs = Array.from(selectedMacs);
    const hosts = Array.from(new Set(splitListInput(formHostnames)));

    for (const m of macs) {
      if (!MAC_REGEX.test(m)) {
        flash("error", `MAC 地址格式无效：${m}（应为 aa:bb:cc:dd:ee:ff）`);
        return;
      }
    }

    if (ips.length === 0 && macs.length === 0 && hosts.length === 0) {
      flash("error", "请至少填写一项匹配条件（源 IP/CIDR、MAC 地址或设备主机名）");
      return;
    }

    const matchObj: ClientRouteRule["match"] = {};
    if (ips.length > 0) matchObj.source_ip_cidr = ips;
    if (macs.length > 0) matchObj.source_mac_address = macs;
    if (hosts.length > 0) matchObj.source_hostname = hosts;

    const entry: ClientRouteRule = {
      tag: cleanTag,
      enabled: formEnabled,
      match: matchObj,
      to: formTo,
      ...(formStrict ? { strict: true } : {}),
      ...(formWhy.trim() ? { why: formWhy.trim() } : {}),
    };

    const next =
      editingIndex === null
        ? [...clientRoutes, entry]
        : clientRoutes.map((item, idx) => (idx === editingIndex ? entry : item));

    const ok = await persistClientRoutes(
      next,
      editingIndex === null
        ? `已新增设备分流规则 ${cleanTag}（草稿）`
        : `已更新设备分流规则 ${cleanTag}（草稿）`
    );
    if (ok) {
      setModalOpen(false);
    }
  };

  const macState = capabilityState(macSupported, existing.mac);
  const hostState = capabilityState(hostSupported, existing.host);
  const macLockedAndUnconfigured = macState === "locked" || macState === "unknown";
  const hostLockedAndUnconfigured = hostState === "locked" || hostState === "unknown";
  const downgradeHint = !caps ? "能力未知，已保存的条件仍可编辑" : formStrict && !splitListInput(formIps).length
    ? "已配置，本次不生效。严格模式无源 IP 回退，将阻止发布"
    : "已配置，本次不生效。保留原配置，有源 IP 时按 IP 匹配";

  return (
    <div className="space-y-3.5 text-xs">
      {capabilityNotice}
      {errors && <p role="alert" style={{ color: "var(--critical-ink)" }}>{errors}</p>}
      {/* Header Summary Card */}
      <div className="pp-card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <Laptop size={16} style={{ color: "var(--accent)" }} />
              <h3 className="text-sm font-semibold m-0">局域网设备分流（仅网关 sing-box）</h3>
              <span
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium mono"
                style={{
                  background: ge114 ? "var(--good-soft)" : "var(--chip)",
                  color: ge114 ? "var(--good-ink)" : "var(--text-secondary)",
                }}
              >
                <Cpu size={11} />
                {loadingCaps ? "探测中..." : `sing-box ${effectiveVersion} · ${effectiveProfile}`}
              </span>
              <span
                className="px-2 py-0.5 rounded-md text-[11px] font-medium"
                style={{
                  background: isSideRouterL2 ? "var(--accent-soft)" : "var(--chip)",
                  color: isSideRouterL2 ? "var(--accent)" : "var(--text-secondary)",
                }}
              >
                {topologyLabel(networkMode, deploymentMode)}
              </span>
            </div>
            <p className="text-[11px] m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              按局域网终端源 IP/网段（全版本通用）或 MAC / 主机名（1.14+）固定指定出口；优先级高于通用域名/Geosite 规则，且自动保留内网直连与 DNS 劫持。Clash 与 Surge 订阅会自动跳过本节。
            </p>
          </div>

          <button
            type="button"
            className="pp-btn pp-btn-sm pp-btn-primary shrink-0"
            onClick={openCreateModal}
          >
            <Plus size={14} /> 新增设备分流
          </button>
        </div>

        {/* Global non-destructive downgrade banner */}
        {hasDowngradedMacOrHostRules && (
          <div
            className="rounded-xl px-3 py-2 text-[11px] flex items-start gap-2"
            style={{
              background: "var(--warning-soft)",
              color: "var(--warning-ink)",
              border: "1px solid var(--warning)",
            }}
          >
            <AlertTriangle size={14} className="shrink-0 mt-0.5" />
            <div>
              当前目标内核为 <span className="mono font-semibold">{effectiveVersion}</span>：已配置的 MAC / 主机名规则完整保留在 <span className="mono">policy.yaml</span> 中；发布时若同条规则包含 <span className="mono">source_ip_cidr</span> 将自动回退为源 IP 匹配，无 IP 回退的非严格规则将跳过，严格模式规则将阻止发布。
            </div>
          </div>
        )}

        {/* pbr_return topology note */}
        {isPbrReturn && (
          <div
            className="rounded-xl px-3 py-2 text-[11px] flex items-start gap-2"
            style={{
              background: "var(--surface-2)",
              color: "var(--text-secondary)",
              border: "1px solid var(--border)",
            }}
          >
            <AlertTriangle size={13} className="shrink-0 mt-0.5" style={{ color: "var(--warning)" }} />
            <div>
              当前网关处于 <span className="mono font-semibold">pbr_return</span> 跨三层转发模式：经主路由转发后数据包以太网源 MAC 会被改写，同条规则按 AND 匹配，建议仅使用 <span className="mono font-semibold">source_ip_cidr</span>（支持从已同步设备表一键填入固定 IP）。
            </div>
          </div>
        )}
      </div>

      {/* Rules List */}
      {clientRoutes.length === 0 ? (
        <div className="pp-card p-8 text-center space-y-2.5">
          <div className="text-sm font-medium" style={{ color: "var(--text-primary)" }}>
            尚未配置局域网设备分流规则
          </div>
          <p className="text-xs max-w-md mx-auto m-0" style={{ color: "var(--text-muted)" }}>
            可为客厅电视、游戏机、测试终端等局域网设备单独指定出口场景、直连或拦截，而不影响局域网内其他设备。
          </p>
          <div className="pt-1">
            <button
              type="button"
              className="pp-btn pp-btn-sm pp-btn-primary"
              onClick={openCreateModal}
            >
              <Plus size={14} /> 创建第一条设备分流规则
            </button>
          </div>
        </div>
      ) : (
        <div className="space-y-2.5">
          {clientRoutes.map((rule, idx) => {
            const isEnabled = rule.enabled !== false;
            const ips = rule.match?.source_ip_cidr || [];
            const macs = rule.match?.source_mac_address || [];
            const hosts = rule.match?.source_hostname || [];
            const isDowngraded = caps && ((!macSupported && macs.length > 0) || (!hostSupported && hosts.length > 0));
            const pbrMacWarn = ge114 && isPbrReturn && macs.length > 0;

            return (
              <div
                key={`${rule.tag}-${idx}`}
                className={`pp-card p-3.5 space-y-2 transition ${isEnabled ? "" : "opacity-60"}`}
                style={{
                  borderColor: isDowngraded ? "var(--warning)" : undefined,
                }}
              >
                <div className="flex flex-wrap items-start justify-between gap-2.5">
                  <div className="flex items-start gap-2.5 min-w-0 flex-1">
                    <input
                      type="checkbox"
                      className="accent-[var(--accent)] w-4 h-4 mt-0.5 cursor-pointer shrink-0"
                      checked={isEnabled}
                      disabled={saving}
                      aria-label={`切换启用 ${rule.tag}`}
                      onChange={() => void handleToggleEnabled(idx)}
                    />
                    <div className="space-y-1.5 min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-semibold mono text-[13px]">{rule.tag}</span>
                        <span
                          className="px-2 py-0.5 rounded-md text-[11px] font-semibold"
                          style={{
                            background:
                              rule.to === "REJECT" || rule.to === "reject"
                                ? "var(--critical-soft)"
                                : "var(--accent-soft)",
                            color:
                              rule.to === "REJECT" || rule.to === "reject"
                                ? "var(--critical-ink)"
                                : "var(--accent)",
                          }}
                        >
                          → {formatTargetLabel(rule.to)}
                        </span>
                        {rule.strict && (
                          <span
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-medium"
                            style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                            title="降级到 < 1.14.0 且无 source_ip_cidr 回退时将阻止发布"
                          >
                            <ShieldAlert size={10} /> 严格模式
                          </span>
                        )}
                        {!isEnabled && (
                          <span className="pp-chip text-[10px]">已停用</span>
                        )}
                      </div>

                      {/* Match Chips */}
                      <div className="flex flex-wrap items-center gap-1.5">
                        {ips.map((ip) => (
                          <span
                            key={`ip-${ip}`}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md mono text-[11px]"
                            style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                          >
                            <span style={{ color: "var(--text-muted)" }}>IP</span>
                            <span>{ip}</span>
                          </span>
                        ))}
                        {macs.map((mac) => (
                          <span
                            key={`mac-${mac}`}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md mono text-[11px]"
                            style={{
                              background: isDowngraded || pbrMacWarn ? "var(--warning-soft)" : "var(--surface-2)",
                              color: isDowngraded || pbrMacWarn ? "var(--warning-ink)" : "var(--text-primary)",
                              border: `1px solid ${isDowngraded || pbrMacWarn ? "var(--warning)" : "var(--border)"}`,
                            }}
                          >
                            <span>MAC</span>
                            <span>{mac}</span>
                            <span className="text-[9px] opacity-80">1.14+</span>
                          </span>
                        ))}
                        {hosts.map((h) => (
                          <span
                            key={`host-${h}`}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md mono text-[11px]"
                            style={{
                              background: isDowngraded ? "var(--warning-soft)" : "var(--surface-2)",
                              color: isDowngraded ? "var(--warning-ink)" : "var(--text-primary)",
                              border: `1px solid ${isDowngraded ? "var(--warning)" : "var(--border)"}`,
                            }}
                          >
                            <span>Host</span>
                            <span>{h}</span>
                            <span className="text-[9px] opacity-80">1.14+</span>
                          </span>
                        ))}
                      </div>

                      {rule.why && (
                        <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                          {rule.why}
                        </div>
                      )}

                      {isDowngraded && (
                        <div
                          className="inline-flex items-center gap-1.5 px-2 py-1 rounded-lg text-[11px]"
                          style={{
                            background: "var(--warning-soft)",
                            color: "var(--warning-ink)",
                          }}
                        >
                          <AlertTriangle size={12} className="shrink-0" />
                          <span>
                            {ips.length > 0
                              ? `当前内核 ${effectiveVersion} 暂不支持 MAC/主机名 · 发布时将回退为源 IP，原配置完整保留`
                              : rule.strict
                                ? `当前内核 ${effectiveVersion} 暂不生效 · 严格模式无 IP 回退将阻止发布（原配置完整保留）`
                                : `当前内核 ${effectiveVersion} 暂不生效 · 发布时将跳过，原配置完整保留`}
                          </span>
                        </div>
                      )}

                      {pbrMacWarn && (
                        <div
                          className="inline-flex items-center gap-1.5 px-2 py-1 rounded-lg text-[11px]"
                          style={{
                            background: "var(--warning-soft)",
                            color: "var(--warning-ink)",
                          }}
                        >
                          <AlertTriangle size={12} className="shrink-0" />
                          <span>
                            pbr_return 跨三层模式下终端 MAC 不可见，建议仅使用 source_ip_cidr
                          </span>
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      className="pp-btn pp-btn-sm"
                      onClick={() => openEditModal(idx)}
                    >
                      <Pencil size={12} /> 编辑
                    </button>
                    <button
                      type="button"
                      className="pp-btn pp-btn-sm"
                      style={{ color: "var(--critical-ink)" }}
                      disabled={saving}
                      onClick={() => void handleDelete(idx)}
                    >
                      <Trash2 size={12} /> 删除
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Add / Edit Modal */}
      <Modal
        dirty={formDirty} busy={saving} open={modalOpen}
        title={editingIndex === null ? "新增局域网设备分流规则" : `编辑设备分流 · ${formTag}`}
        onClose={() => setModalOpen(false)}
      >
        <form onChangeCapture={e => { if (!(e.target as HTMLInputElement).hasAttribute("data-filter")) setFormDirty(true); }} onSubmit={handleSubmitModal} className="space-y-3.5 text-xs">
          {errors && <p role="alert" style={{ color: "var(--critical-ink)" }}>{errors}</p>}
          <p>sing-box 1.14 及以上按 AND 匹配同条规则的 IP、MAC 和主机名，任一条件不满足都不会回退到 IP。pbr_return 模式建议仅填写源 IP。</p>
          {/* DeviceRegistry 1-click Picker */}
          <div
            className="rounded-xl p-3 space-y-2"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
                设备快选
              </span>
              <button
                type="button"
                className="inline-flex items-center gap-1 text-[11px] cursor-pointer"
                style={{ color: "var(--accent)" }}
                disabled={loadingDevices}
                onClick={() => void loadDevices()}
              >
                <RefreshCw size={11} className={loadingDevices ? "animate-spin" : ""} />
                刷新设备表
              </button>
            </div>

            <p className="pp-subtle">IPv4 自动补 /32，IPv6 自动补 /128。</p>
            {loadingDevices ? <p role="status">正在读取设备…</p> : deviceError ?
              <p role="alert" className="pp-error">读取失败，可刷新重试或手动填写。</p> : devices.length > 0 ? (
              <>
                <input data-filter aria-label="查找设备"
                  type="text"
                  className="pp-input w-full text-xs !py-1"
                  placeholder="按设备名 / IP / MAC 筛选..."
                  value={deviceFilter}
                  onChange={(e) => setDeviceFilter(e.target.value)}
                />
                <div className="pp-subtle">匹配 {filteredDevices.length} / {devices.length} 台{filteredDevices.length > 20 && "，仅显示前 20 台，请缩小筛选范围"}</div>
                <div className="max-h-36 overflow-y-auto space-y-1 pr-0.5">
                  {filteredDevices.slice(0, 20).map((dev) => (
                    <div
                      key={dev.ip}
                      className="flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg"
                      style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                    >
                      <div className="min-w-0">
                        <div className="font-medium truncate">{dev.display_name}</div>
                        <div className="text-[10px] mono truncate" style={{ color: "var(--text-muted)" }}>
                          {dev.ip}
                          {dev.mac ? ` · ${dev.mac}` : ""}
                          {dev.source ? ` · ${dev.source}` : ""}
                        </div>
                      </div>
                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          className="pp-btn pp-btn-sm"
                          disabled={selectedIps.has(hostCidr(dev.ip))}
                          onClick={() => handlePickDeviceIp(dev)}
                        >
                          {selectedIps.has(hostCidr(dev.ip)) ? "已选 IP" : "+ IP"}
                        </button>
                        {dev.mac && (
                          <button
                            type="button"
                            className="pp-btn pp-btn-sm"
                            disabled={macLockedAndUnconfigured || selectedMacs.has(dev.mac.toLowerCase())}
                            title={
                              !ge114
                                ? `1.14+（当前 ${effectiveVersion}）`
                                : isPbrReturn
                                  ? "pbr_return 跨三层模式下 MAC 不可靠，建议仅使用 IP"
                                  : "填入该设备 MAC"
                            }
                            onClick={() => handlePickDeviceMac(dev)}
                          >
                            {selectedMacs.has(dev.mac.toLowerCase()) ? "已选 MAC" : "+ MAC"}
                          </button>
                        )}
                      </div>
                    </div>
                  ))}
                  {filteredDevices.length === 0 && (
                    <div className="text-center py-2 text-[11px]" style={{ color: "var(--text-muted)" }}>
                      无匹配设备
                    </div>
                  )}
                </div>
              </>
            ) : (
              <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                暂无已同步设备记录（配置 UniFi 集成或产生局域网流量后会自动出现在此列表中），可直接手动填写下方匹配条件。
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="client-routes-panel-formTag" className="block mb-1 font-medium">规则标签 (tag)</label>
              <input id="client-routes-panel-formTag"
                type="text"
                className="pp-input w-full mono"
                placeholder="例如 dev-media-box"
                value={formTag}
                onChange={(e) => setFormTag(e.target.value)}
                required
              />
            </div>

            <div>
              <label htmlFor="client-routes-panel-formTo" className="block mb-1 font-medium">出口目标 (to)</label>
              <select id="client-routes-panel-formTo"
                className="pp-input w-full"
                value={formTo}
                onChange={(e) => setFormTo(e.target.value)}
              >
                {!targets.includes(formTo) && <option value={formTo}>未知或自定义目标（{formTo || "空"}）</option>}
                {targets.map((t) => (
                  <option key={t} value={t}>
                    {formatTargetLabel(t)}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* source_ip_cidr (all versions & topologies) */}
          <div>
            <div className="flex items-center justify-between mb-1">
              <label htmlFor="client-routes-panel-formIps" className="font-medium">源 IP / 网段 (source_ip_cidr)</label>
              <span
                className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
              >
                全版本 &amp; 全拓扑可用
              </span>
            </div>
            <input id="client-routes-panel-formIps"
              type="text"
              className="pp-input w-full mono"
              placeholder="例如 198.51.100.50/32（多个用逗号分隔，裸 IP 自动补掩码）"
              value={formIps}
              onChange={(e) => setFormIps(e.target.value)}
            />
          </div>

          {/* source_mac_address (1.14+ gated + topology-aware) */}
          <div
            className={`rounded-xl p-3 space-y-2 ${macLockedAndUnconfigured ? "opacity-60" : ""}`}
            style={{
              background: "var(--surface-2)",
              border: `1px solid ${
                (macState === "configured") || (ge114 && isPbrReturn)
                  ? "var(--warning)"
                  : "var(--border)"
              }`,
            }}
          >
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="font-medium">源 MAC 地址 (source_mac_address)</span>
                {ge114 && isSideRouterL2 ? (
                  <span
                    className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                    style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                  >
                    1.14+ · 旁路由 L2
                  </span>
                ) : !ge114 ? (
                  <span
                    className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                    style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                    title={`当前目标内核 ${effectiveVersion}，1.14+`}
                  >
                    1.14+
                  </span>
                ) : (
                  <span
                    className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                    style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                  >
                    仅旁路由 L2 可靠
                  </span>
                )}
              </div>
            </div>

            {macState === "configured" && (
              <div
                className="rounded-lg px-2.5 py-1.5 text-[11px] flex items-center gap-1.5"
                style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
              >
                <AlertTriangle size={12} className="shrink-0" />
                <span>
                  {downgradeHint}
                </span>
              </div>
            )}

            {ge114 && isPbrReturn && (
              <div
                className="rounded-lg px-2.5 py-1.5 text-[11px] flex items-center gap-1.5"
                style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
              >
                <AlertTriangle size={12} className="shrink-0" />
                <span>
                  当前为 pbr_return 跨三层模式，主路由转发会改写以太网源 MAC 导致 MAC 规则难以命中，强烈建议改用上方的 source_ip_cidr。
                </span>
              </div>
            )}

            {!macLockedAndUnconfigured && (
              <input aria-label="源 MAC 地址"
                type="text"
                className="pp-input w-full mono"
                placeholder="例如 aa:bb:cc:dd:ee:ff（多个用逗号分隔）"
                value={formMacs}
                onChange={(e) => setFormMacs(e.target.value)}
              />
            )}
          </div>

          {/* Optional source_hostname (collapsible, 1.14+ gated) */}
          <div
            className={`rounded-xl p-3 space-y-2 ${hostLockedAndUnconfigured ? "opacity-60" : ""}`}
            style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
          >
            <button
              type="button"
              className="flex items-center justify-between w-full text-left cursor-pointer"
              disabled={hostLockedAndUnconfigured}
              onClick={() => setShowHostnameInput((v) => !v)}
            >
              <div className="flex items-center gap-1.5 flex-wrap">
                {showHostnameInput && !hostLockedAndUnconfigured ? (
                  <ChevronDown size={13} />
                ) : (
                  <ChevronRight size={13} />
                )}
                <span className="font-medium">设备主机名匹配（可选 · source_hostname）</span>
                <span
                  className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                  style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                >
                  {hostSupported ? (dhcpReady ? "1.14+ · DHCP 就绪" : "1.14+ · 需 DHCP 租约文件") : "1.14+"}
                </span>
              </div>
            </button>

            {showHostnameInput && !hostLockedAndUnconfigured && (
              <div className="space-y-1.5">
                {hostState === "configured" && (
                  <div
                    className="rounded-lg px-2.5 py-1.5 text-[11px] flex items-center gap-1.5"
                    style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                  >
                    <AlertTriangle size={12} className="shrink-0" />
                    <span>
                      {downgradeHint}
                    </span>
                  </div>
                )}
                <input aria-label="源主机名"
                  type="text"
                  className="pp-input w-full mono"
                  placeholder="例如 living-room-tv（多个用逗号分隔）"
                  value={formHostnames}
                  onChange={(e) => setFormHostnames(e.target.value)}
                />
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-center">
            <div>
              <label htmlFor="client-routes-panel-formWhy" className="block mb-1 font-medium">备注说明 (why)</label>
              <input id="client-routes-panel-formWhy"
                type="text"
                className="pp-input w-full"
                placeholder="例如 客厅媒体设备固定走流媒体出口"
                value={formWhy}
                onChange={(e) => setFormWhy(e.target.value)}
              />
            </div>

            <div className="space-y-1.5 pt-2 sm:pt-4">
              <label
                className="inline-flex items-center gap-2 cursor-pointer"
                title="降级至 sing-box < 1.14.0 且该规则仅含 MAC/主机名、没有 source_ip_cidr 回退时，勾选此项将阻止发布以防策略意图被静默跳过"
              >
                <input
                  type="checkbox"
                  className="accent-[var(--accent)]"
                  checked={formStrict}
                  onChange={(e) => setFormStrict(e.target.checked)}
                />
                <span className="font-medium">严格模式（无 IP 回退时降级阻断发布）</span>
              </label>
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button data-dialog-cancel
              type="button"
              className="pp-btn"
              onClick={() => setModalOpen(false)}
            >
              取消
            </button>
            <button
              type="submit"
              className="pp-btn pp-btn-primary"
              disabled={saving}
            >
              {saving ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
              <span>{saving ? "保存中..." : "保存规则"}</span>
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
