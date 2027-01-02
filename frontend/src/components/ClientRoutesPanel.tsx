import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  ChevronRight,
  Code2,
  Cpu,
  Globe,
  Laptop,
  Layers,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  ShieldAlert,
  SlidersHorizontal,
  Trash2,
} from "lucide-react";
import { api } from "../api/client";
import { ConfirmDialog } from "./ConfirmDialog";
import { Modal } from "./Modal";
import { useToast } from "./ToastProvider";
import {
  OptionCardGrid,
  SegmentedControl,
  StatusBanner,
  type OptionCardItem,
  type SegmentedOption,
} from "./ui";
import {
  POPULAR_CLIENT_GEOSITES,
  appendUniqueListToken,
  collectKnownRuleSetTags,
  createDefaultClientRouteForm,
  evaluateClientRouteWriteGuard,
  formatClientRouteTargetChips,
  getClientRouteMode,
  getClientRouteModeMeta,
  inspectClientRoutesDraft,
  moveClientRoute,
  readClientRouteForm,
  splitDelimitedTokens,
  splitUniqueTokens,
  switchClientRouteMode,
  switchClientRouteTargetKind,
  validateAndBuildClientRoute,
  type ClientRouteFormState,
  type ClientRouteMode,
  type ClientRouteTargetKind,
} from "../utils/clientRoutes";
import { VISUAL_WRITE_DIRTY_YAML_MESSAGE } from "../utils/domainTest";
import { clientTarget, clientTargets, compileError, draftWarning } from "../utils/policyForms";
import type {
  ClientRouteRule,
  GatewayCapabilitiesResponse,
  PolicyDocument,
  PolicyResponse,
  TrafficDeviceItem,
} from "../types";
import {
  DRAFT_STALE_BLOCK_MESSAGE,
  POLICY_BUSY_BLOCK_MESSAGE,
  type RunPolicyMutation,
} from "../utils/rulesetDownload";

export interface ClientRoutesPanelProps {
  data: PolicyResponse;
  onUpdated: (next: PolicyResponse) => void;
  allTargets: string[];
  policyBusy?: boolean;
  yamlDirty?: boolean;
  onOpenYaml?: () => void;
  runPolicyMutation?: RunPolicyMutation;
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

function modeBadgeStyle(mode: ClientRouteMode): React.CSSProperties {
  if (mode === "non_direct") {
    return {
      background: "var(--accent-soft)",
      color: "var(--accent)",
      border: "1px solid color-mix(in srgb, var(--accent) 26%, transparent)",
    };
  }
  if (mode === "all") {
    return {
      background: "var(--warning-soft)",
      color: "var(--warning-ink)",
      border: "1px solid color-mix(in srgb, var(--warning) 32%, transparent)",
    };
  }
  return {
    background: "var(--proto-udp-bg)",
    color: "var(--proto-udp-fg)",
    border: "1px solid var(--proto-udp-border)",
  };
}

const TARGET_KIND_OPTIONS: readonly SegmentedOption<ClientRouteTargetKind>[] = [
  { value: "ruleset", label: "按规则集（Geosite / Rule Set）" },
  { value: "domain", label: "按域名（Domain）" },
];

const NETWORK_OPTIONS: readonly SegmentedOption<"" | "tcp" | "udp">[] = [
  { value: "", label: "全部" },
  { value: "tcp", label: "TCP" },
  { value: "udp", label: "UDP" },
];

export function ClientRoutesPanel({
  data,
  onUpdated,
  allTargets,
  policyBusy = false,
  yamlDirty = false,
  onOpenYaml,
  runPolicyMutation,
}: ClientRoutesPanelProps) {
  const { flash } = useToast();
  const policy = data.policy;
  const targets = clientTargets(allTargets);
  const errors = compileError(data);
  const draftInspection = useMemo(
    () => inspectClientRoutesDraft(policy.client_routes),
    [policy.client_routes]
  );
  const draftNonArray = !draftInspection.isArray;
  // Preserve original raw rows and indexes; never filter out malformed rows before writeback.
  const clientRoutes = draftInspection.items as ClientRouteRule[];
  const knownRuleSetTags = useMemo(() => collectKnownRuleSetTags(policy), [policy]);

  const [caps, setCaps] = useState<GatewayCapabilitiesResponse | null>(null);
  const [loadingCaps, setLoadingCaps] = useState(true);
  const [devices, setDevices] = useState<TrafficDeviceItem[]>([]);
  const [loadingDevices, setLoadingDevices] = useState(false);
  const [localSaving, setLocalSaving] = useState(false);
  const localSavingRef = useRef(false);
  const saving = Boolean(policyBusy || localSaving);

  // Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingIndex, setEditingIndex] = useState<number | null>(null);
  const [form, setForm] = useState<ClientRouteFormState>(() =>
    createDefaultClientRouteForm(allTargets[0] || "DIRECT")
  );
  const [formError, setFormError] = useState("");
  const [showAdvancedSource, setShowAdvancedSource] = useState(false);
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
          Boolean(r) &&
          typeof r === "object" &&
          ((Array.isArray(r.match?.source_mac_address) && r.match.source_mac_address.length > 0) ||
            (Array.isArray(r.match?.source_hostname) && r.match.source_hostname.length > 0))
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

  const modeOptions: readonly OptionCardItem<ClientRouteMode>[] = useMemo(
    () => [
      {
        value: "non_direct",
        title: "海外代理（仅保直连）",
        icon: <Globe size={15} />,
        badge: (
          <span
            className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold shrink-0"
            style={{
              background: "var(--surface-1)",
              color: "var(--accent)",
            }}
          >
            推荐
          </span>
        ),
        description: "保留全局直连规则，其余流量走指定出口",
      },
      {
        value: "all",
        title: "全流量（含国内）",
        icon: <Layers size={15} />,
        description: "该设备全部公网流量固定走指定出口",
      },
      {
        value: "conditional",
        title: "按条件分流",
        icon: <SlidersHorizontal size={15} />,
        description: "设备 × 目标组合，按域名、规则集或端口分流",
      },
    ],
    []
  );

  const patchForm = (patch: Partial<ClientRouteFormState>) => {
    setFormError("");
    setForm((prev) => ({ ...prev, ...patch }));
  };

  const isWriteLocked = () => Boolean(policyBusy || localSaving || localSavingRef.current);

  const persistClientRoutes = async (
    nextList: ClientRouteRule[],
    successMsg: string
  ) => {
    const guard = evaluateClientRouteWriteGuard({
      yamlDirty,
      saving: isWriteLocked(),
      draftNonArray,
    });
    if (!guard.allowed) {
      if (guard.reason === "yaml_dirty") {
        flash("warn", VISUAL_WRITE_DIRTY_YAML_MESSAGE);
      } else if (guard.reason === "saving") {
        flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      } else {
        flash("warn", "当前草稿的 client_routes 格式异常，请先前往 YAML 修复");
      }
      return false;
    }

    const nextPolicy: PolicyDocument = {
      ...policy,
      client_routes: nextList,
    };
    localSavingRef.current = true;
    setLocalSaving(true);
    try {
      const exec = runPolicyMutation
        ? await runPolicyMutation(() => api.savePolicy(nextPolicy), onUpdated)
        : {
            started: true as const,
            value: await api.savePolicy(nextPolicy),
            needsDeferredRefresh: false,
          };
      if (!exec.started) {
        flash("warn", exec.draftStale ? DRAFT_STALE_BLOCK_MESSAGE : POLICY_BUSY_BLOCK_MESSAGE);
        return false;
      }
      const res = exec.value;
      if (!runPolicyMutation) {
        onUpdated(res);
      }
      if (compileError(res)) {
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
      localSavingRef.current = false;
      setLocalSaving(false);
    }
  };

  const openCreateModal = () => {
    if (isWriteLocked()) {
      flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      return;
    }
    if (draftNonArray) {
      flash("warn", "当前草稿的 client_routes 格式异常，请先前往 YAML 修复");
      return;
    }
    const defaultTarget =
      allTargets.find((t) => t !== "DIRECT" && t !== "REJECT") || allTargets[0] || "DIRECT";
    setEditingIndex(null);
    setForm(createDefaultClientRouteForm(defaultTarget));
    setFormError("");
    setShowAdvancedSource(false);
    setShowHostnameInput(false);
    setDeviceFilter("");
    setModalOpen(true);
  };

  const openEditModal = (idx: number) => {
    if (isWriteLocked()) {
      flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      return;
    }
    const inspection = draftInspection.inspections[idx];
    const item = clientRoutes[idx];
    if (!item || !inspection?.valid) return;
    const nextForm = readClientRouteForm(item, clientTarget(item.to || ""));
    const hasMac =
      Array.isArray(item.match?.source_mac_address) && item.match.source_mac_address.length > 0;
    const hasHost =
      Array.isArray(item.match?.source_hostname) && item.match.source_hostname.length > 0;
    setEditingIndex(idx);
    setForm(nextForm);
    setFormError("");
    setShowAdvancedSource(hasMac || hasHost);
    setShowHostnameInput(hasHost);
    setDeviceFilter("");
    setModalOpen(true);
  };

  const handleToggleEnabled = async (idx: number) => {
    const inspection = draftInspection.inspections[idx];
    if (!inspection?.valid) return;
    const next = clientRoutes.map((item, i) =>
      i === idx ? { ...item, enabled: item.enabled === false } : item
    );
    const target = next[idx];
    await persistClientRoutes(
      next,
      `已${target.enabled !== false ? "启用" : "停用"}设备分流规则 ${target.tag}`
    );
  };

  const handleMoveRule = async (idx: number, delta: -1 | 1) => {
    const target = clientRoutes[idx];
    if (!target) return;
    const next = moveClientRoute(clientRoutes, idx, delta);
    if (next[idx] === target) return;
    const label = draftInspection.inspections[idx]?.tagLabel || `#${idx + 1}`;
    await persistClientRoutes(
      next,
      `已${delta < 0 ? "上移" : "下移"}设备分流规则 ${label}`
    );
  };

  const handleDelete = (idx: number) => {
    if (isWriteLocked()) {
      flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      return;
    }
    const item = clientRoutes[idx];
    if (!item) return;
    const label = draftInspection.inspections[idx]?.tagLabel || `#${idx + 1}`;
    setDeleteTarget({ idx, tag: label });
  };

  const confirmDelete = async () => {
    if (!deleteTarget || isWriteLocked()) return;
    const item = clientRoutes[deleteTarget.idx];
    if (!item) {
      setDeleteTarget(null);
      return;
    }
    const next = clientRoutes.filter((_, i) => i !== deleteTarget.idx);
    await persistClientRoutes(next, `已删除设备分流规则 ${deleteTarget.tag}`);
    setDeleteTarget(null);
  };

  const handlePickDeviceIp = (dev: TrafficDeviceItem) => {
    const cidr = dev.ip.includes("/")
      ? dev.ip
      : `${dev.ip}${dev.ip.includes(":") ? "/128" : "/32"}`;
    setFormError("");
    setForm((prev) => ({
      ...prev,
      sourceIps: appendUniqueListToken(prev.sourceIps, cidr, "whitespace"),
      tag: prev.tag.trim() ? prev.tag : slugifyTag(dev.display_name || dev.ip),
    }));
  };

  const handlePickDeviceMac = (dev: TrafficDeviceItem) => {
    if (!dev.mac) return;
    setFormError("");
    setShowAdvancedSource(true);
    setForm((prev) => ({
      ...prev,
      sourceMacs: appendUniqueListToken(prev.sourceMacs, dev.mac!.toLowerCase(), "whitespace"),
      tag: prev.tag.trim() ? prev.tag : slugifyTag(dev.display_name || dev.ip),
    }));
  };

  const handleSubmitModal = async (e: React.FormEvent) => {
    e.preventDefault();
    const guard = evaluateClientRouteWriteGuard({
      yamlDirty,
      saving: isWriteLocked(),
      draftNonArray,
    });
    if (!guard.allowed) {
      const msg =
        guard.reason === "yaml_dirty"
          ? VISUAL_WRITE_DIRTY_YAML_MESSAGE
          : guard.reason === "saving"
            ? POLICY_BUSY_BLOCK_MESSAGE
            : "当前草稿的 client_routes 格式异常，请先前往 YAML 修复";
      setFormError(msg);
      flash("warn", msg);
      return;
    }

    const validated = validateAndBuildClientRoute(form, clientRoutes, editingIndex);
    if (!validated.ok) {
      setFormError(validated.error);
      flash("error", validated.error);
      return;
    }

    const entry = validated.rule;
    const next =
      editingIndex === null
        ? [...clientRoutes, entry]
        : clientRoutes.map((item, idx) => (idx === editingIndex ? entry : item));

    const ok = await persistClientRoutes(
      next,
      editingIndex === null
        ? `已新增设备分流规则 ${entry.tag}（草稿）`
        : `已更新设备分流规则 ${entry.tag}（草稿）`
    );
    if (ok) {
      setModalOpen(false);
    }
  };

  const macHasValue = splitUniqueTokens(form.sourceMacs).length > 0;
  const hostHasValue = splitUniqueTokens(form.sourceHostnames).length > 0;
  const macLockedAndUnconfigured = !loadingCaps && !ge114 && !macHasValue;
  const hostLockedAndUnconfigured = !loadingCaps && !ge114 && !hostHasValue;
  const activeGeosites = useMemo(() => new Set(splitUniqueTokens(form.geosites)), [form.geosites]);
  const activeRuleSets = useMemo(() => new Set(splitDelimitedTokens(form.ruleSets)), [form.ruleSets]);

  return (
    <div className="space-y-3.5 text-xs">
      {errors && (
        <StatusBanner
          tone="critical"
          compact
          actions={
            onOpenYaml ? (
              <button type="button" className="pp-btn !py-1 !px-2 text-[11px]" onClick={onOpenYaml}>
                <Code2 size={12} /> 前往 YAML 修复
              </button>
            ) : undefined
          }
        >
          {errors}
        </StatusBanner>
      )}

      {yamlDirty && (
        <StatusBanner
          tone="warning"
          compact
          actions={
            onOpenYaml ? (
              <button type="button" className="pp-btn !py-1 !px-2 text-[11px]" onClick={onOpenYaml}>
                <Code2 size={12} /> 返回 YAML
              </button>
            ) : undefined
          }
        >
          {VISUAL_WRITE_DIRTY_YAML_MESSAGE}
        </StatusBanner>
      )}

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
              先匹配条件分流，再匹配全流量，最后匹配海外代理。同一模式按列表顺序生效。海外代理保留全局直连规则，其余流量走指定出口。Clash 和 Surge 仍按全局规则分流。
            </p>
          </div>

          <button
            type="button"
            className="pp-btn pp-btn-primary text-xs shrink-0"
            disabled={saving || draftNonArray}
            onClick={openCreateModal}
          >
            <Plus size={14} /> 新增设备分流
          </button>
        </div>

        {/* Global non-destructive downgrade banner */}
        {hasDowngradedMacOrHostRules && (
          <StatusBanner tone="warning" compact>
            当前目标内核为 <span className="mono font-semibold">{effectiveVersion}</span>（低于 1.14.0）：MAC / 主机名规则会保留在配置中；发布时有源 IP 的规则回退为 IP 匹配，无 IP 的非严格规则跳过，严格模式规则将阻断发布。
          </StatusBanner>
        )}

        {/* pbr_return topology note */}
        {isPbrReturn && (
          <div
            className="rounded-xl px-3 py-2 text-[11px] flex items-start gap-2"
            style={{
              background: "var(--surface-2)",
              color: "var(--text-secondary)",
            }}
          >
            <AlertTriangle size={13} className="shrink-0 mt-0.5" style={{ color: "var(--warning)" }} />
            <div>
              当前处于策略路由模式：主路由转发会改写源 MAC，且同条规则按 AND 匹配，建议仅填源 IP（可从已发现设备直接填入）。
            </div>
          </div>
        )}
      </div>

      {/* Malformed Top-Level client_routes Guard */}
      {draftNonArray ? (
        <div className="pp-card p-6 space-y-3">
          <div className="flex items-center gap-2 font-semibold text-sm" style={{ color: "var(--critical-ink)" }}>
            <AlertTriangle size={16} />
            <span>当前草稿中的 client_routes 格式无法可视化展示</span>
          </div>
          <p className="text-xs m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
            检测到 <span className="mono">client_routes</span> 不是有效的规则列表（可能来自包含编译错误的 YAML 草稿）。为避免覆盖原始草稿，已暂时停用可视化写入，请前往 <span className="mono">policy.yaml</span> 原文修复。
          </p>
          {onOpenYaml && (
            <div>
              <button type="button" className="pp-btn pp-btn-primary text-xs" onClick={onOpenYaml}>
                <Code2 size={14} /> 前往 policy.yaml 修复
              </button>
            </div>
          )}
        </div>
      ) : clientRoutes.length === 0 ? (
        <div className="pp-card p-8 text-center space-y-2.5">
          <div className="text-sm font-medium" style={{ color: "var(--text-primary)" }}>
            尚未配置局域网设备分流规则
          </div>
          <p className="text-xs max-w-md mx-auto m-0" style={{ color: "var(--text-muted)" }}>
            可为客厅电视、游戏机、测试终端等局域网设备单独指定海外代理、全流量或按域名/规则集的条件分流，而不影响局域网内其他设备。
          </p>
          <div className="pt-1">
            <button
              type="button"
              className="pp-btn pp-btn-primary text-xs"
              disabled={saving}
              onClick={openCreateModal}
            >
              <Plus size={14} /> 创建第一条设备分流规则
            </button>
          </div>
        </div>
      ) : (
        <div className="space-y-2.5">
          {clientRoutes.map((rule, idx) => {
            const inspection = draftInspection.inspections[idx];
            if (!inspection?.valid) {
              return (
                <div
                  key={`malformed-${idx}`}
                  className="pp-card p-3.5 space-y-2"
                  style={{ borderColor: "var(--critical)" }}
                >
                  <div className="flex flex-wrap items-start justify-between gap-2.5">
                    <div className="space-y-1 min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-semibold mono text-[13px]">
                          #{idx + 1} · {inspection?.tagLabel || `client_routes[${idx}]`}
                        </span>
                        <span
                          className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold"
                          style={{
                            background: "var(--critical-soft)",
                            color: "var(--critical-ink)",
                          }}
                        >
                          格式异常 · 需在 YAML 修复
                        </span>
                      </div>
                      <div className="text-[11px]" style={{ color: "var(--critical-ink)" }}>
                        {(inspection?.issues || ["结构无法解析"]).join("；")}
                      </div>
                    </div>
                    {onOpenYaml && (
                      <button
                        type="button"
                        className="pp-btn !py-1 !px-2 text-[11px] shrink-0"
                        onClick={onOpenYaml}
                      >
                        <Code2 size={12} /> 前往 YAML 修复
                      </button>
                    )}
                  </div>
                </div>
              );
            }

            const isEnabled = rule.enabled !== false;
            const mode = getClientRouteMode(rule);
            const modeMeta = getClientRouteModeMeta(mode);
            const ips = Array.isArray(rule.match?.source_ip_cidr) ? rule.match.source_ip_cidr : [];
            const macs = Array.isArray(rule.match?.source_mac_address)
              ? rule.match.source_mac_address
              : [];
            const hosts = Array.isArray(rule.match?.source_hostname)
              ? rule.match.source_hostname
              : [];
            const targetChips = formatClientRouteTargetChips(rule.match);
            const usesV114Matcher = macs.length > 0 || hosts.length > 0;
            const isDowngraded = !ge114 && usesV114Matcher;
            const pbrMacWarn = ge114 && isPbrReturn && macs.length > 0;
            const ruleTag = typeof rule.tag === "string" ? rule.tag : "";
            const ruleTo = typeof rule.to === "string" ? rule.to : "";

            return (
              <div
                key={`${ruleTag || idx}-${idx}`}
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
                      aria-label={`切换启用 ${ruleTag || `#${idx + 1}`}`}
                      onChange={() => void handleToggleEnabled(idx)}
                    />
                    <div className="space-y-1.5 min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-semibold mono text-[13px]">{ruleTag || `#${idx + 1}`}</span>
                        <span
                          className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold"
                          style={modeBadgeStyle(mode)}
                          title={modeMeta.description}
                        >
                          {modeMeta.badge}
                        </span>
                        <span
                          className="px-2 py-0.5 rounded-md text-[11px] font-semibold"
                          style={{
                            background:
                              ruleTo === "REJECT" || ruleTo === "reject"
                                ? "var(--critical-soft)"
                                : "var(--accent-soft)",
                            color:
                              ruleTo === "REJECT" || ruleTo === "reject"
                                ? "var(--critical-ink)"
                                : "var(--accent)",
                          }}
                        >
                          → {formatTargetLabel(ruleTo)}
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
                        {!isEnabled && <span className="pp-chip text-[10px]">已停用</span>}
                      </div>

                      {/* Source & Target Chips */}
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
                              background:
                                isDowngraded || pbrMacWarn ? "var(--warning-soft)" : "var(--surface-2)",
                              color:
                                isDowngraded || pbrMacWarn
                                  ? "var(--warning-ink)"
                                  : "var(--text-primary)",
                              border: `1px solid ${
                                isDowngraded || pbrMacWarn ? "var(--warning)" : "var(--border)"
                              }`,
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
                              border: `1px solid ${
                                isDowngraded ? "var(--warning)" : "var(--border)"
                              }`,
                            }}
                          >
                            <span>Host</span>
                            <span>{h}</span>
                            <span className="text-[9px] opacity-80">1.14+</span>
                          </span>
                        ))}

                        {targetChips.length > 0 && (
                          <>
                            <span
                              className="text-[11px] px-0.5 select-none"
                              style={{ color: "var(--text-muted)" }}
                              aria-hidden="true"
                            >
                              ×
                            </span>
                            {targetChips.map((chip, chipIdx) => (
                              <span
                                key={`${chip.kind}-${chip.label}-${chipIdx}`}
                                className="inline-flex items-center px-2 py-0.5 rounded-md mono text-[11px]"
                                style={{
                                  background: "var(--proto-udp-bg)",
                                  color: "var(--proto-udp-fg)",
                                  border: "1px solid var(--proto-udp-border)",
                                }}
                              >
                                {chip.label}
                              </span>
                            ))}
                          </>
                        )}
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
                          <span>策略路由模式下无法获取终端真实 MAC，建议仅使用源 IP</span>
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-1 shrink-0">
                    {clientRoutes.length > 1 && (
                      <>
                        <button
                          type="button"
                          className="pp-btn !py-1 !px-1.5 text-[11px]"
                          disabled={saving || idx === 0}
                          aria-label={`上移 ${ruleTag || `#${idx + 1}`}`}
                          title="上移"
                          onClick={() => void handleMoveRule(idx, -1)}
                        >
                          <ArrowUp size={12} />
                        </button>
                        <button
                          type="button"
                          className="pp-btn !py-1 !px-1.5 text-[11px]"
                          disabled={saving || idx === clientRoutes.length - 1}
                          aria-label={`下移 ${ruleTag || `#${idx + 1}`}`}
                          title="下移"
                          onClick={() => void handleMoveRule(idx, 1)}
                        >
                          <ArrowDown size={12} />
                        </button>
                      </>
                    )}
                    <button
                      type="button"
                      className="pp-btn !py-1 !px-2 text-[11px]"
                      disabled={saving}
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
        maxWidth="max-w-3xl"
        closeDisabled={saving}
        title={editingIndex === null ? "新增局域网设备分流规则" : `编辑设备分流 · ${form.tag}`}
        onClose={() => {
          if (!saving) setModalOpen(false);
        }}
      >
        <form onSubmit={handleSubmitModal} className="space-y-4 text-xs">
          {errors && (
            <StatusBanner tone="critical" compact>
              {errors}
            </StatusBanner>
          )}

          {/* Step 1: 3-Mode Selector */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
                分流模式
              </span>
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                条件分流 → 全流量 → 海外代理
              </span>
            </div>
            <OptionCardGrid<ClientRouteMode>
              ariaLabel="选择设备分流模式"
              columns={3}
              value={form.mode}
              options={modeOptions}
              onChange={(nextMode) => {
                setFormError("");
                setForm((prev) => switchClientRouteMode(prev, nextMode));
              }}
            />
          </div>

          {/* Step 2: Tag & Outbound Target */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block mb-1 font-medium">规则标签 (tag)</label>
              <input
                type="text"
                className="pp-input w-full mono"
                placeholder="例如 dev-media-box"
                value={form.tag}
                onChange={(e) => patchForm({ tag: e.target.value })}
                required
              />
            </div>

            <div>
              <label className="block mb-1 font-medium">出口目标 (to)</label>
              <select
                className="pp-input w-full"
                value={form.to}
                onChange={(e) => patchForm({ to: e.target.value })}
              >
                {!targets.includes(form.to) && (
                  <option value={form.to}>未知或自定义目标（{form.to || "空"}）</option>
                )}
                {targets.map((t) => (
                  <option key={t} value={t}>
                    {formatTargetLabel(t)}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Step 3: Conditional Target Matchers (Mode C only) */}
          {form.mode === "conditional" && (
            <div
              className="rounded-xl p-3.5 space-y-3"
              style={{ background: "var(--surface-2)" }}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
                  目标条件（设备 × 目标）
                </span>
                <SegmentedControl<ClientRouteTargetKind>
                  ariaLabel="选择目标匹配类型"
                  size="sm"
                  className="ring-1 ring-[var(--border)]"
                  value={form.targetKind}
                  options={TARGET_KIND_OPTIONS}
                  onChange={(nextKind) => {
                    setFormError("");
                    setForm((prev) => switchClientRouteTargetKind(prev, nextKind));
                  }}
                />
              </div>

              {form.targetKind === "ruleset" ? (
                <div className="space-y-2.5">
                  <div>
                    <label className="block mb-1 font-medium">Geosite 分类</label>
                    <input
                      type="text"
                      className="pp-input w-full mono"
                      placeholder="例如 netflix, openai, disney（填原始分类名，多个用逗号分隔）"
                      value={form.geosites}
                      onChange={(e) => patchForm({ geosites: e.target.value })}
                    />
                    <div className="flex flex-wrap items-center gap-1.5 mt-1.5">
                      <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                        常用：
                      </span>
                      {POPULAR_CLIENT_GEOSITES.map((cat) => {
                        const selected = activeGeosites.has(cat);
                        return (
                          <button
                            key={cat}
                            type="button"
                            className="px-2 py-0.5 rounded-md mono text-[11px] cursor-pointer transition-colors"
                            style={
                              selected
                                ? {
                                    background: "var(--accent-soft)",
                                    color: "var(--accent)",
                                    border: "1px solid color-mix(in srgb, var(--accent) 32%, transparent)",
                                  }
                                : {
                                    background: "var(--surface-1)",
                                    color: "var(--text-secondary)",
                                    border: "1px solid var(--border)",
                                  }
                            }
                            onClick={() =>
                              patchForm({
                                geosites: appendUniqueListToken(form.geosites, cat, "whitespace"),
                              })
                            }
                          >
                            + {cat}
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  <div>
                    <label className="block mb-1 font-medium">
                      引用已有 Rule Set（可选）
                    </label>
                    <input
                      type="text"
                      className="pp-input w-full mono"
                      placeholder="例如 geosite-netflix, Video Sites（多个用逗号分隔，保留标签内空格）"
                      value={form.ruleSets}
                      onChange={(e) => patchForm({ ruleSets: e.target.value })}
                    />
                    {knownRuleSetTags.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5 mt-1.5">
                        <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                          策略已有：
                        </span>
                        {knownRuleSetTags.slice(0, 8).map((rsTag) => {
                          const selected = activeRuleSets.has(rsTag);
                          return (
                            <button
                              key={rsTag}
                              type="button"
                              className="px-2 py-0.5 rounded-md mono text-[11px] cursor-pointer transition-colors"
                              style={
                                selected
                                  ? {
                                      background: "var(--accent-soft)",
                                      color: "var(--accent)",
                                      border: "1px solid color-mix(in srgb, var(--accent) 32%, transparent)",
                                    }
                                  : {
                                      background: "var(--surface-1)",
                                      color: "var(--text-secondary)",
                                      border: "1px solid var(--border)",
                                    }
                              }
                              onClick={() =>
                                patchForm({
                                  ruleSets: appendUniqueListToken(form.ruleSets, rsTag, "delimited"),
                                })
                              }
                            >
                              + {rsTag}
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div>
                    <label className="block mb-1 font-medium">
                      域名后缀 domain_suffix（含子域；前导点仅子域）
                    </label>
                    <input
                      type="text"
                      className="pp-input w-full mono"
                      placeholder="例如 netflix.com, .example.com"
                      value={form.domainSuffixes}
                      onChange={(e) => patchForm({ domainSuffixes: e.target.value })}
                    />
                  </div>
                  <div>
                    <label className="block mb-1 font-medium">
                      精确域名 domain（可选）
                    </label>
                    <input
                      type="text"
                      className="pp-input w-full mono"
                      placeholder="例如 api.example.com"
                      value={form.domains}
                      onChange={(e) => patchForm({ domains: e.target.value })}
                    />
                  </div>
                </div>
              )}

              {/* Compact optional target constraints: target IP, ports, protocol */}
              <div
                className="pt-2.5 space-y-2"
                style={{ borderTop: "1px solid var(--border)" }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium" style={{ color: "var(--text-secondary)" }}>
                    附加目标条件（目标 IP / 端口 / 协议，可选）
                  </span>
                  <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    域名或目标 IP 命中其一即可
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] gap-2.5 items-end">
                  <div>
                    <label className="block mb-1 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      目标 IP / CIDR
                    </label>
                    <input
                      type="text"
                      className="pp-input w-full mono"
                      placeholder="如 198.51.100.0/24"
                      value={form.targetIpCidrs}
                      onChange={(e) => patchForm({ targetIpCidrs: e.target.value })}
                    />
                  </div>
                  <div>
                    <label className="block mb-1 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      端口 / 端口范围
                    </label>
                    <input
                      type="text"
                      className="pp-input w-full mono"
                      placeholder="如 443, 6881:6889"
                      value={form.targetPorts}
                      onChange={(e) => patchForm({ targetPorts: e.target.value })}
                    />
                  </div>
                  <div>
                    <span className="block mb-1 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      协议
                    </span>
                    <SegmentedControl<"" | "tcp" | "udp">
                      ariaLabel="选择传输层协议"
                      size="sm"
                      className="ring-1 ring-[var(--border)]"
                      value={form.targetNetwork}
                      options={NETWORK_OPTIONS}
                      onChange={(net) => patchForm({ targetNetwork: net })}
                    />
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Step 4: Device Source Matchers */}
          <div className="space-y-3">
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
                placeholder="例如 192.168.1.50/32（多个用逗号分隔，支持裸 IP 自动补 /32）"
                value={form.sourceIps}
                onChange={(e) => patchForm({ sourceIps: e.target.value })}
              />
            </div>

            {/* Discovered Devices Picker */}
            <div
              className="rounded-xl p-3 space-y-2"
              style={{ background: "var(--surface-2)" }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
                  从已发现设备快捷填入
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
                  <div className="max-h-32 overflow-y-auto space-y-1 pr-0.5">
                    {filteredDevices.map((dev) => (
                      <div
                        key={dev.ip}
                        className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg"
                        style={{ background: "var(--surface-1)" }}
                      >
                        <div className="min-w-0">
                          <div className="font-medium truncate">{dev.display_name}</div>
                          <div
                            className="text-[10px] mono truncate"
                            style={{ color: "var(--text-muted)" }}
                          >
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
                      <div
                        className="text-center py-2 text-[11px]"
                        style={{ color: "var(--text-muted)" }}
                      >
                        无匹配设备
                      </div>
                    )}
                  </div>
                </>
              ) : (
                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  暂无已同步设备记录（配置路由器设备名同步或产生局域网流量后会自动出现在此列表中），可直接手动填写上方源 IP。
                </div>
              )}
            </div>

            {/* Collapsible 1.14+ MAC / Hostname Matchers */}
            <div
              className="rounded-xl p-3 space-y-2.5"
              style={{ background: "var(--surface-2)" }}
            >
              <button
                type="button"
                className="flex items-center justify-between w-full text-left cursor-pointer"
                onClick={() => setShowAdvancedSource((v) => !v)}
              >
                <div className="flex items-center gap-1.5 flex-wrap">
                  {showAdvancedSource ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                  <span className="font-medium">进阶设备标识（MAC / 主机名）</span>
                  <span
                    className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                    style={{
                      background: ge114 ? "var(--good-soft)" : "var(--chip)",
                      color: ge114 ? "var(--good-ink)" : "var(--text-muted)",
                    }}
                  >
                    {ge114
                      ? isSideRouterL2
                        ? "1.14+ · 旁路由 L2 可用"
                        : "1.14+ · 仅旁路由 L2 推荐"
                      : `需 sing-box >= 1.14.0`}
                  </span>
                </div>
              </button>

              {showAdvancedSource && (
                <div className="space-y-2.5 pt-1">
                  <p className="m-0 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    sing-box 1.14+ 按 AND 匹配同条规则的 IP、MAC 和主机名；策略路由模式建议仅填源 IP。
                  </p>

                  {/* MAC Address */}
                  <div className={`space-y-1.5 ${macLockedAndUnconfigured ? "opacity-60" : ""}`}>
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="font-medium">MAC 地址</span>
                      {!ge114 && (
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px]"
                          style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                        >
                          当前 {effectiveVersion} 暂不支持
                        </span>
                      )}
                    </div>

                    {!ge114 && macHasValue && (
                      <StatusBanner tone="warning" compact>
                        当前目标内核 {effectiveVersion} 暂不生效（需 &gt;= 1.14.0）· 发布时将跳过或回退，已填项会保留
                      </StatusBanner>
                    )}

                    {ge114 && isPbrReturn && (
                      <StatusBanner tone="warning" compact>
                        策略路由模式下主路由转发会改写源 MAC，可能导致规则不命中，建议改用上方的源 IP。
                      </StatusBanner>
                    )}

                    {!macLockedAndUnconfigured && (
                      <input
                        type="text"
                        className="pp-input w-full mono"
                        placeholder="例如 aa:bb:cc:dd:ee:ff（多个用逗号分隔）"
                        value={form.sourceMacs}
                        onChange={(e) => patchForm({ sourceMacs: e.target.value })}
                      />
                    )}
                  </div>

                  {/* Hostname */}
                  <div className={`space-y-1.5 ${hostLockedAndUnconfigured ? "opacity-60" : ""}`}>
                    <button
                      type="button"
                      className="flex items-center gap-1.5 text-left cursor-pointer"
                      disabled={hostLockedAndUnconfigured}
                      onClick={() => setShowHostnameInput((v) => !v)}
                    >
                      {showHostnameInput && !hostLockedAndUnconfigured ? (
                        <ChevronDown size={12} />
                      ) : (
                        <ChevronRight size={12} />
                      )}
                      <span className="font-medium">主机名（可选）</span>
                      <span
                        className="px-1.5 py-0.5 rounded text-[10px]"
                        style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                      >
                        {ge114
                          ? dhcpReady
                            ? "1.14+ · DHCP 就绪"
                            : "1.14+ · 需 DHCP 租约文件"
                          : "需 sing-box >= 1.14.0"}
                      </span>
                    </button>

                    {showHostnameInput && !hostLockedAndUnconfigured && (
                      <div className="space-y-1.5">
                        {!ge114 && hostHasValue && (
                          <StatusBanner tone="warning" compact>
                            当前目标内核 {effectiveVersion} 暂不生效（需 &gt;= 1.14.0），已填项会保留
                          </StatusBanner>
                        )}
                        <input
                          type="text"
                          className="pp-input w-full mono"
                          placeholder="例如 living-room-tv（多个用逗号分隔）"
                          value={form.sourceHostnames}
                          onChange={(e) => patchForm({ sourceHostnames: e.target.value })}
                        />
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Step 5: Note & Strict */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-center">
            <div>
              <label className="block mb-1 font-medium">备注说明 (why)</label>
              <input
                type="text"
                className="pp-input w-full"
                placeholder="例如 客厅电视默认海外走美国，保留国内直连"
                value={form.why}
                onChange={(e) => patchForm({ why: e.target.value })}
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
                  checked={form.strict}
                  onChange={(e) => patchForm({ strict: e.target.checked })}
                />
                <span className="font-medium">严格模式（无 IP 回退时降级阻断发布）</span>
              </label>
            </div>
          </div>

          {formError && (
            <StatusBanner tone="critical" compact>
              {formError}
            </StatusBanner>
          )}

          <div className="flex justify-end gap-2 pt-1">
            <button
              type="button"
              className="pp-btn"
              disabled={saving}
              onClick={() => {
                if (!saving) setModalOpen(false);
              }}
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
        description="删除后，流量将继续匹配其余规则。"
        confirmLabel="确认删除"
        busy={saving}
        onCancel={() => {
          if (!saving) setDeleteTarget(null);
        }}
        onConfirm={() => void confirmDelete()}
      />
    </div>
  );
}
