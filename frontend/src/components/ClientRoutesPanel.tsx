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
import { ConfirmDialog } from "./ConfirmDialog";
import { Modal } from "./Modal";
import { useToast } from "./ToastProvider";
import type {
  ClientRouteRule,
  GatewayCapabilitiesResponse,
  PolicyDocument,
  PolicyResponse,
  TrafficDeviceItem,
} from "../types";
import { DRAFT_STALE_BLOCK_MESSAGE, POLICY_BUSY_BLOCK_MESSAGE, type RunPolicyMutation } from "../utils/rulesetDownload";

export interface ClientRoutesPanelProps {
  data: PolicyResponse;
  onUpdated: (next: PolicyResponse) => void;
  allTargets: string[];
  policyBusy?: boolean;
  runPolicyMutation?: RunPolicyMutation;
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
  policyBusy = false,
  runPolicyMutation,
}: ClientRoutesPanelProps) {
  const { flash } = useToast();
  const policy = data.policy;
  const targets = clientTargets(allTargets);
  const errors = compileError(data);
  const clientRoutes = useMemo(
    () => (Array.isArray(policy.client_routes) ? policy.client_routes : []),
    [policy.client_routes]
  );

  const [caps, setCaps] = useState<GatewayCapabilitiesResponse | null>(null);
  const [loadingCaps, setLoadingCaps] = useState(true);
  const [devices, setDevices] = useState<TrafficDeviceItem[]>([]);
  const [loadingDevices, setLoadingDevices] = useState(false);
  const [localSaving, setLocalSaving] = useState(false);
  const saving = Boolean(policyBusy || localSaving);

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
  const [deleteTarget, setDeleteTarget] = useState<{ idx: number; tag: string } | null>(null);

  useEffect(() => {
    let active = true;
    setLoadingCaps(true);
    api
      .getGatewayCapabilities(false)
      .then((res) => {
        if (active) setCaps(res);
      })
      .catch(() => {})
      .finally(() => {
        if (active) setLoadingCaps(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const loadDevices = async () => {
    setLoadingDevices(true);
    try {
      const res = await api.listTrafficDevices();
      setDevices(res.devices || []);
    } catch {
      // Non-blocking: user can still enter IP/MAC manually
    } finally {
      setLoadingDevices(false);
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

  const effectiveVersion = caps?.effective_version || "1.12.0";
  const effectiveProfile = caps?.effective_profile || "v1.12";
  const networkMode = caps?.network_mode || "pbr_return";
  const deploymentMode = caps?.deployment_mode || "pbr_router";
  const ge114 = Boolean(capById.source_mac_rule?.version_supported);
  const isSideRouterL2 = networkMode === "side_router";
  const isPbrReturn = networkMode === "pbr_return";
  const dhcpReady = Boolean(capById.source_hostname_rule?.runtime_supported);

  const hasDowngradedMacOrHostRules = useMemo(
    () =>
      !ge114 &&
      clientRoutes.some(
        (r) =>
          (r.match?.source_mac_address?.length || 0) > 0 ||
          (r.match?.source_hostname?.length || 0) > 0
      ),
    [ge114, clientRoutes]
  );

  const filteredDevices = useMemo(() => {
    const q = deviceFilter.trim().toLowerCase();
    if (!q) return devices.slice(0, 20);
    return devices
      .filter(
        (d) =>
          d.display_name.toLowerCase().includes(q) ||
          d.ip.toLowerCase().includes(q) ||
          (d.mac || "").toLowerCase().includes(q) ||
          (d.unifi_hostname || "").toLowerCase().includes(q) ||
          (d.ikuai_name || "").toLowerCase().includes(q) ||
          (d.ikuai_hostname || "").toLowerCase().includes(q) ||
          (d.openwrt_name || "").toLowerCase().includes(q) ||
          (d.openwrt_hostname || "").toLowerCase().includes(q) ||
          (d.asus_name || "").toLowerCase().includes(q) ||
          (d.asus_hostname || "").toLowerCase().includes(q)
      )
      .slice(0, 20);
  }, [devices, deviceFilter]);

  const persistClientRoutes = async (
    nextList: ClientRouteRule[],
    successMsg: string
  ) => {
    if (saving) {
      flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      return false;
    }
    const nextPolicy: PolicyDocument = {
      ...policy,
      client_routes: nextList,
    };
    setLocalSaving(true);
    try {
      const exec = runPolicyMutation
        ? await runPolicyMutation(() => api.savePolicy(nextPolicy), onUpdated)
        : { started: true as const, value: await api.savePolicy(nextPolicy), needsDeferredRefresh: false };
      if (!exec.started) {
        flash("warn", exec.draftStale ? DRAFT_STALE_BLOCK_MESSAGE : POLICY_BUSY_BLOCK_MESSAGE);
        return false;
      }
      const res = exec.value;
      if (!runPolicyMutation) {
        onUpdated(res);
      }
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
      setLocalSaving(false);
    }
  };

  const openCreateModal = () => {
    const defaultTarget =
      allTargets.find((t) => t !== "DIRECT" && t !== "REJECT") || allTargets[0] || "DIRECT";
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
    setModalOpen(true);
  };

  const openEditModal = (idx: number) => {
    const item = clientRoutes[idx];
    if (!item) return;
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

  const handleDelete = (idx: number) => {
    const item = clientRoutes[idx];
    if (!item) return;
    setDeleteTarget({ idx, tag: item.tag });
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    const item = clientRoutes[deleteTarget.idx];
    if (!item) {
      setDeleteTarget(null);
      return;
    }
    const next = clientRoutes.filter((_, i) => i !== deleteTarget.idx);
    await persistClientRoutes(next, `已删除设备分流规则 ${item.tag}`);
    setDeleteTarget(null);
  };

  const appendUniqueToken = (current: string, value: string): string => {
    const items = splitListInput(current);
    if (!items.includes(value)) items.push(value);
    return items.join(", ");
  };

  const handlePickDeviceIp = (dev: TrafficDeviceItem) => {
    const cidr = dev.ip.includes("/") ? dev.ip : `${dev.ip}${dev.ip.includes(":") ? "/128" : "/32"}`;
    setFormIps((prev) => appendUniqueToken(prev, cidr));
    if (!formTag.trim()) {
      setFormTag(slugifyTag(dev.display_name || dev.ip));
    }
  };

  const handlePickDeviceMac = (dev: TrafficDeviceItem) => {
    if (!dev.mac) return;
    setFormMacs((prev) => appendUniqueToken(prev, dev.mac.toLowerCase()));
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

    const ips = splitListInput(formIps);
    const macs = splitListInput(formMacs).map((m) => m.toLowerCase());
    const hosts = splitListInput(formHostnames);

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

  const macHasValue = splitListInput(formMacs).length > 0;
  const hostHasValue = splitListInput(formHostnames).length > 0;
  const macLockedAndUnconfigured = !loadingCaps && !ge114 && !macHasValue;
  const hostLockedAndUnconfigured = !loadingCaps && !ge114 && !hostHasValue;

  return (
    <div className="space-y-3.5 text-xs">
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
            className="pp-btn pp-btn-primary text-xs shrink-0"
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
              当前目标内核为 <span className="mono font-semibold">{effectiveVersion}</span>（低于 1.14.0）：MAC / 主机名规则会保留在配置中；发布时有源 IP 的规则回退为 IP 匹配，无 IP 的非严格规则跳过，严格模式规则将阻断发布。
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
              当前处于策略路由模式：主路由转发会改写源 MAC，且同条规则按 AND 匹配，建议仅填源 IP（可从已发现设备直接填入）。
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
              className="pp-btn pp-btn-primary text-xs"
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
            const usesV114Matcher = macs.length > 0 || hosts.length > 0;
            const isDowngraded = !ge114 && usesV114Matcher;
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
                            title="内核低于 1.14.0 且无源 IP 回退时阻断发布"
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
                              ? `当前内核 ${effectiveVersion} 暂不支持 MAC/主机名 · 发布时将回退为源 IP`
                              : rule.strict
                                ? `当前内核 ${effectiveVersion} 暂不生效 · 严格模式无 IP 回退将阻断发布`
                                : `当前内核 ${effectiveVersion} 暂不生效 · 发布时将跳过此规则`}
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
                            策略路由模式下无法获取终端真实 MAC，建议仅使用源 IP
                          </span>
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      className="pp-btn !py-1 !px-2 text-[11px]"
                      onClick={() => openEditModal(idx)}
                    >
                      <Pencil size={12} /> 编辑
                    </button>
                    <button
                      type="button"
                      className="pp-btn !py-1 !px-2 text-[11px]"
                      style={{ color: "var(--critical-ink)" }}
                      disabled={saving}
                      onClick={() => handleDelete(idx)}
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
        open={modalOpen}
        title={editingIndex === null ? "新增局域网设备分流规则" : `编辑设备分流 · ${formTag}`}
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={handleSubmitModal} className="space-y-3.5 text-xs">
          {errors && <p role="alert" style={{ color: "var(--critical-ink)" }}>{errors}</p>}
          <p>sing-box 1.14 及以上按 AND 匹配同条规则的 IP、MAC 和主机名，任一条件不满足都不会回退到 IP。策略路由模式建议仅填源 IP。</p>
          {/* Discovered Devices Picker */}
          <div
            className="rounded-xl p-3 space-y-2"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
                从已发现设备选择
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

            {devices.length > 0 ? (
              <>
                <input
                  type="text"
                  className="pp-input w-full text-xs !py-1"
                  placeholder="按设备名 / IP / MAC 筛选..."
                  value={deviceFilter}
                  onChange={(e) => setDeviceFilter(e.target.value)}
                />
                <div className="max-h-36 overflow-y-auto space-y-1 pr-0.5">
                  {filteredDevices.map((dev) => (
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
                          className="pp-btn !py-0.5 !px-2 text-[10px]"
                          onClick={() => handlePickDeviceIp(dev)}
                        >
                          + IP
                        </button>
                        {dev.mac && (
                          <button
                            type="button"
                            className="pp-btn !py-0.5 !px-2 text-[10px]"
                            disabled={!ge114 && !macHasValue}
                            title={
                              !ge114
                                ? `需 sing-box >= 1.14.0（当前 ${effectiveVersion}）`
                                : isPbrReturn
                                  ? "策略路由模式下 MAC 不可靠，建议仅使用源 IP"
                                  : "填入该设备 MAC"
                            }
                            onClick={() => handlePickDeviceMac(dev)}
                          >
                            + MAC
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
                暂无已同步设备记录（配置 UniFi / 爱快 / OpenWrt / 华硕设备名同步或产生局域网流量后会自动出现在此列表中），可直接手动填写下方匹配条件。
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block mb-1 font-medium">规则标签 (tag)</label>
              <input
                type="text"
                className="pp-input w-full mono"
                placeholder="例如 dev-media-box"
                value={formTag}
                onChange={(e) => setFormTag(e.target.value)}
                required
              />
            </div>

            <div>
              <label className="block mb-1 font-medium">出口目标 (to)</label>
              <select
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
              <label className="font-medium">源 IP / 网段</label>
              <span
                className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
              >
                全版本 &amp; 全拓扑可用
              </span>
            </div>
            <input
              type="text"
              className="pp-input w-full mono"
              placeholder="例如 198.51.100.50/32（多个用逗号分隔，支持裸 IP 自动补 /32）"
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
                (!ge114 && macHasValue) || (ge114 && isPbrReturn)
                  ? "var(--warning)"
                  : "var(--border)"
              }`,
            }}
          >
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="font-medium">MAC 地址</span>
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
                    title={`当前目标内核 ${effectiveVersion}，需 sing-box >= 1.14.0`}
                  >
                    需 sing-box &gt;= 1.14.0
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

            {!ge114 && macHasValue && (
              <div
                className="rounded-lg px-2.5 py-1.5 text-[11px] flex items-center gap-1.5"
                style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
              >
                <AlertTriangle size={12} className="shrink-0" />
                <span>
                  当前目标内核 {effectiveVersion} 暂不生效（需 &gt;= 1.14.0）· 发布时将跳过或回退，已填项会保留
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
                  策略路由模式下主路由转发会改写源 MAC，可能导致规则不命中，建议改用上方的源 IP。
                </span>
              </div>
            )}

            {!macLockedAndUnconfigured && (
              <input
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
                <span className="font-medium">主机名（可选）</span>
                <span
                  className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                  style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                >
                  {ge114 ? (dhcpReady ? "1.14+ · DHCP 就绪" : "1.14+ · 需 DHCP 租约文件") : "需 sing-box >= 1.14.0"}
                </span>
              </div>
            </button>

            {showHostnameInput && !hostLockedAndUnconfigured && (
              <div className="space-y-1.5">
                {!ge114 && hostHasValue && (
                  <div
                    className="rounded-lg px-2.5 py-1.5 text-[11px] flex items-center gap-1.5"
                    style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                  >
                    <AlertTriangle size={12} className="shrink-0" />
                    <span>
                      当前目标内核 {effectiveVersion} 暂不生效（需 &gt;= 1.14.0），已填项会保留
                    </span>
                  </div>
                )}
                <input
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
              <label className="block mb-1 font-medium">备注说明 (why)</label>
              <input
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
                title="内核低于 1.14.0 且规则仅含 MAC/主机名、没有源 IP 回退时，勾选此项将阻断发布"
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
            <button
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
      <ConfirmDialog
        open={deleteTarget !== null}
        title="确认删除设备分流规则"
        targetName={deleteTarget?.tag}
        description="删除后该设备的专属分流规则将从草稿中移除，发布后该设备将恢复按全局规则分流。"
        confirmLabel="确认删除"
        busy={saving}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => void confirmDelete()}
      />
    </div>
  );
}
