import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  CheckCircle2,
  Cpu,
  Gauge,
  HardDrive,
  Info,
  Loader2,
  Network,
  Plus,
  RefreshCw,
  Settings2,
  Shield,
  Stethoscope,
  Terminal,
  WifiOff,
  Zap,
} from "lucide-react";
import { retryDelay } from "../utils/viewState";
import { useLiveFeed } from "../components/useLiveFeed";
import { api } from "../api/client";
import { ChainDiagnosticsPanel } from "../components/ChainDiagnosticsPanel";
import { formatKernelSourceBadge } from "../components/GatewayKernelCapabilitiesCard";
import { RuntimeLogsPanel } from "../components/RuntimeLogsPanel";
import { useToast } from "../components/ToastProvider";
import type {
  ClashMemoryFrame,
  ClashTrafficFrame,
  DiagnosticsRunResponse,
  DnsStatusResponse,
  FeatureFlags,
  RuntimeGroup,
  RuntimeOverview,
  VPSMonitor,
} from "../types";
import {
  buildClashWsUrl,
  delayColor,
  formatBytes,
  formatGB,
  formatSpeed,
  quotaColor,
} from "../utils/format";

interface OverviewProps {
  features?: FeatureFlags;
  onGoConnections: () => void;
  onGoScenes: () => void;
  onGoDns: () => void;
  onGoSettings?: () => void;
  onGoPublish?: () => void;
  onGoVpsConfig: (openModal?: boolean) => void;
}

const HISTORY_POINTS = 48;
const NON_TESTABLE_MEMBER_NAMES = new Set(["DIRECT", "REJECT", "🎯 全球直连"]);
const NON_TESTABLE_PROXY_TYPES = new Set(["direct", "reject", "block"]);

function TrafficSparkline({ samples }: { samples: ClashTrafficFrame[] }) {
  const width = 220;
  const height = 46;
  const pad = 2;

  const { downLine, downArea, upLine } = useMemo(() => {
    const pts = samples.length >= 2 ? samples : [{ up: 0, down: 0 }, { up: 0, down: 0 }];
    const maxVal = Math.max(
      1024,
      ...pts.map((p) => Math.max(p.up || 0, p.down || 0))
    );
    const stepX = (width - pad * 2) / Math.max(1, pts.length - 1);

    const toCoords = (getter: (p: ClashTrafficFrame) => number) =>
      pts.map((p, idx) => {
        const x = pad + idx * stepX;
        const ratio = Math.min(1, Math.max(0, getter(p) / maxVal));
        const y = height - pad - ratio * (height - pad * 2);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      });

    const dCoords = toCoords((p) => p.down || 0);
    const uCoords = toCoords((p) => p.up || 0);
    const dLine = dCoords.join(" ");
    const dArea = `${pad},${height - pad} ${dLine} ${(width - pad).toFixed(1)},${height - pad}`;
    return { downLine: dLine, downArea: dArea, upLine: uCoords.join(" ") };
  }, [samples]);

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      className="w-full h-11 overflow-visible"
      preserveAspectRatio="none"
      aria-label="实时速率走势"
    >
      <defs>
        <linearGradient id="pp-dl-grad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="var(--good)" stopOpacity="0.28" />
          <stop offset="100%" stopColor="var(--good)" stopOpacity="0.02" />
        </linearGradient>
      </defs>
      <polygon points={downArea} fill="url(#pp-dl-grad)" />
      <polyline
        fill="none"
        stroke="var(--good)"
        strokeWidth="1.7"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={downLine}
      />
      <polyline
        fill="none"
        stroke="var(--accent)"
        strokeWidth="1.4"
        strokeDasharray="3 2"
        strokeLinecap="round"
        strokeLinejoin="round"
        points={upLine}
      />
    </svg>
  );
}

export function Overview({
  features,
  onGoConnections,
  onGoScenes,
  onGoDns,
  onGoSettings,
  onGoPublish,
  onGoVpsConfig,
}: OverviewProps) {
  const [subView, setSubView] = useState<"overview" | "logs">("overview");
  const [overview, setOverview] = useState<RuntimeOverview | null>(null);
  const [dnsStatus, setDnsStatus] = useState<DnsStatusResponse | null>(null);
  const [quotaError, setQuotaError] = useState(false);
  const [vpsMonitors, setVpsMonitors] = useState<VPSMonitor[]>([]);
  const [showDiagnostics, setShowDiagnostics] = useState(false);
  const [diagRunning, setDiagRunning] = useState(false);
  const [diagResult, setDiagResult] = useState<DiagnosticsRunResponse | null>(null);
  const [diagError, setDiagError] = useState("");
  const [loading, setLoading] = useState(true);
  const [refreshingOverview, setRefreshingOverview] = useState(false);
  const [refreshingVpsId, setRefreshingVpsId] = useState<string | null>(null);
  const [refreshingAllVps, setRefreshingAllVps] = useState(false);
  const [switchingGroup, setSwitchingGroup] = useState<string | null>(null);
  const [testingDelays, setTestingDelays] = useState<Record<string, boolean>>({});
  const [testingAll, setTestingAll] = useState(false);
  const [showUtilityGroups, setShowUtilityGroups] = useState(false);
  const { flash } = useToast();

  // Live WS states
  const [traffic, setTraffic] = useState<ClashTrafficFrame>({ up: 0, down: 0 });
  const [trafficHistory, setTrafficHistory] = useState<ClashTrafficFrame[]>(() =>
    Array.from({ length: HISTORY_POINTS }, () => ({ up: 0, down: 0 }))
  );
  const [memoryBytes, setMemoryBytes] = useState<number>(0);
  const [streamGeneration, reconnect] = useState(0);
  const [updatedAt, setUpdatedAt] = useState("");
  const [pollFailed, setPollFailed] = useState(false);
  const pollTimer = useRef<number>();
  const failures = useRef(0);

  const mountedRef = useRef(true);
  const vpsBoardRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const [gatewayKernel, setGatewayKernel] = useState(features?.gateway_kernel ?? null);
  const pollController = useRef<AbortController>();
  const fetchOverview = useCallback(async function poll(silent = false) {
    if (!mountedRef.current) return;
    pollController.current?.abort();
    const controller = new AbortController();
    pollController.current = controller;
    const deadline = window.setTimeout(() => controller.abort(), 30000);
    window.clearTimeout(pollTimer.current);
    if (!silent) {
      setRefreshingOverview(true);
      failures.current = 0;
      reconnect(n => n + 1);
    }
    const [runtime, flags] = await Promise.allSettled([
      api.getRuntimeOverview(controller.signal), api.getFeatures(controller.signal),
    ]);
    window.clearTimeout(deadline);
    if (!mountedRef.current || controller !== pollController.current) return;
    if (runtime.status === "fulfilled") {
      const ov = runtime.value;
      setOverview(ov);
      setMemoryBytes(ov.memory_bytes);
      setUpdatedAt(new Date().toLocaleTimeString("zh-CN", { hour12: false }));
    } else {
      setOverview(null);
      if (!silent) flash("error", "运行状态读取失败，将自动重试");
    }
    if (flags.status === "fulfilled") setGatewayKernel(flags.value.gateway_kernel ?? null);
    else setGatewayKernel(prev => prev && { ...prev, stale: true });
    setPollFailed(runtime.status === "rejected");
    setRefreshingOverview(false);
    setLoading(false);
    const offline = runtime.status === "fulfilled" && runtime.value.gateway_configured && !runtime.value.online;
    const failed = offline || runtime.status === "rejected" || flags.status === "rejected";
    if (!failed) failures.current = 0;
    pollTimer.current = window.setTimeout(() => void poll(true), failed ? retryDelay(failures.current++) : 15000);
  }, [flash]);

  const fetchVps = useCallback(async () => {
    try {
      const res = await api.listVpsMonitors();
      if (mountedRef.current) {
        setVpsMonitors(res.monitors || []);
        setQuotaError(false);
      }
    } catch {
      if (mountedRef.current) setQuotaError(true);
    }
  }, []);

  const fetchDns = useCallback(async () => {
    try {
      const res = await api.getDnsStatus();
      if (mountedRef.current) setDnsStatus(res);
    } catch {
      // ignore initial DNS load error
    }
  }, []);

  const handleRunDiagnostics = useCallback(async () => {
    setSubView("overview");
    setShowDiagnostics(true);
    setDiagRunning(true);
    setDiagError("");
    try {
      const res = await api.runDiagnostics();
      if (mountedRef.current) setDiagResult(res);
    } catch (ex) {
      if (mountedRef.current) {
        setDiagError(ex instanceof Error ? ex.message : String(ex));
      }
    } finally {
      if (mountedRef.current) setDiagRunning(false);
    }
  }, []);

  useEffect(() => {
    void Promise.all([fetchOverview(false), fetchVps(), fetchDns()]);
    return () => {
      pollController.current?.abort();
      pollController.current = undefined;
      window.clearTimeout(pollTimer.current);
    };
  }, [fetchOverview, fetchVps, fetchDns]);

  const isClientOnly =
    features?.deployment_mode === "client_only" || overview?.deployment_mode === "client_only";
  const gatewayConfigured =
    overview?.gateway_configured ?? features?.gateway_configured ?? Boolean(overview?.momo_api_url);
  const gatewayActive = !isClientOnly && gatewayConfigured;
  const kernelHasNotice = Boolean(
    gatewayKernel && (gatewayKernel.stale || gatewayKernel.version_mismatch_with_local)
  );
  const kernelSourceBadge = gatewayKernel
    ? formatKernelSourceBadge(gatewayKernel.source, gatewayKernel.stale)
    : null;

  const online = gatewayActive && Boolean(overview?.online);
  const feed = useLiveFeed(online ? buildClashWsUrl("traffic") : null, raw => {
    const frame = JSON.parse(raw) as ClashTrafficFrame;
    if (!Number.isFinite(frame.up) || !Number.isFinite(frame.down)) return false;
    setTraffic(frame);
    setTrafficHistory(prev => [...prev.slice(-(HISTORY_POINTS - 1)), frame]);
    return true;
  }, streamGeneration);
  const wsLive = online && feed === "connected";
  useLiveFeed(online ? buildClashWsUrl("memory") : null, raw => {
    const frame = JSON.parse(raw) as ClashMemoryFrame;
    if (!(frame.inuse > 0)) return false;
    setMemoryBytes(frame.inuse);
    return true;
  }, streamGeneration);

  const handleSelectMember = async (group: RuntimeGroup, target: string) => {
    if (!group.selectable || group.now === target) return;
    setSwitchingGroup(group.name);
    try {
      await api.selectClashProxy(group.name, target);
      flash("ok", `已临时切换「${group.name}」→ ${target}`);
      await fetchOverview(true);
    } catch (ex) {
      flash("error", `切换失败: ${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      if (mountedRef.current) setSwitchingGroup(null);
    }
  };

  const isTestableMember = useCallback(
    (memberName: string): boolean => {
      if (NON_TESTABLE_MEMBER_NAMES.has(memberName)) return false;
      const leaf = overview?.proxies[memberName];
      if (leaf && NON_TESTABLE_PROXY_TYPES.has((leaf.type || "").toLowerCase())) {
        return false;
      }
      return true;
    },
    [overview]
  );

  const handleTestGroupDelays = async (group: RuntimeGroup) => {
    if (testingDelays[group.name] || testingAll) return;
    const names = group.all.filter(isTestableMember);
    if (names.length === 0) return;
    setTestingDelays((prev) => ({ ...prev, [group.name]: true }));
    try {
      const res = await api.testProxyDelays(names);
      const okCount = Object.values(res.results).filter((r) => r.delay_ms !== null).length;
      flash("ok", `「${group.name}」测速完成（${okCount}/${names.length} 可达）`);
      await fetchOverview(true);
    } catch (ex) {
      flash("error", `测速失败: ${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      if (mountedRef.current) {
        setTestingDelays((prev) => {
          const next = { ...prev };
          delete next[group.name];
          return next;
        });
      }
    }
  };

  const handleTestAllNodes = async () => {
    if (!overview || testingAll) return;
    const leafNames = Object.values(overview.proxies)
      .filter((p) => !NON_TESTABLE_PROXY_TYPES.has((p.type || "").toLowerCase()))
      .map((p) => p.name);
    if (leafNames.length === 0) return;
    setTestingAll(true);
    try {
      const res = await api.testProxyDelays(leafNames);
      const okCount = Object.values(res.results).filter((r) => r.delay_ms !== null).length;
      flash("ok", `全量节点测速完成（${okCount}/${leafNames.length} 可达）`);
      await fetchOverview(true);
    } catch (ex) {
      flash("error", `全量测速失败: ${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      if (mountedRef.current) setTestingAll(false);
    }
  };

  const handleRefreshVps = async (monitorId?: string) => {
    if (monitorId) setRefreshingVpsId(monitorId);
    else setRefreshingAllVps(true);
    try {
      const res = await api.refreshVpsMonitors(monitorId);
      if (mountedRef.current) {
        setVpsMonitors(res.monitors || []);
        flash("ok", "VPS 流量配额已刷新");
      }
    } catch (ex) {
      flash("error", `刷新 VPS 配额失败: ${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      if (mountedRef.current) {
        setRefreshingVpsId(null);
        setRefreshingAllVps(false);
      }
    }
  };

  // Helper to resolve display delay for any member (could be a leaf node or nested group)
  const getMemberDelay = useCallback(
    (memberName: string): number | null => {
      if (!overview) return null;
      const leaf = overview.proxies[memberName];
      if (leaf && leaf.delay !== null) return leaf.delay;
      const grp = overview.groups.find((g) => g.name === memberName);
      if (grp && grp.delay !== null) return grp.delay;
      return null;
    },
    [overview]
  );

  const sceneGroups = useMemo(
    () => (overview?.groups || []).filter((g) => g.category === "scene"),
    [overview]
  );
  const regionGroups = useMemo(
    () => (overview?.groups || []).filter((g) => g.category === "region"),
    [overview]
  );
  const utilityGroups = useMemo(
    () => (overview?.groups || []).filter((g) => g.category === "utility"),
    [overview]
  );

  // Sort VPS monitors by risk: suspended -> fetch error -> over warn threshold -> descending used_pct (disabled last)
  const sortedVpsMonitors = useMemo(() => {
    const riskTier = (m: VPSMonitor): number => {
      if (!m.enabled) return 5;
      if (m.usage?.suspended || m.status === "suspended") return 0;
      if (m.status === "error" || Boolean(m.last_error)) return 1;
      if (
        m.status === "critical" ||
        m.status === "warn" ||
        (m.usage !== null && m.usage.used_pct >= m.warn_threshold_pct)
      ) {
        return 2;
      }
      if (m.usage !== null) return 3;
      return 4;
    };

    return [...vpsMonitors].sort((a, b) => {
      const ta = riskTier(a);
      const tb = riskTier(b);
      if (ta !== tb) return ta - tb;
      const pa = a.usage?.used_pct ?? -1;
      const pb = b.usage?.used_pct ?? -1;
      if (pa !== pb) return pb - pa;
      return a.name.localeCompare(b.name, "zh-CN");
    });
  }, [vpsMonitors]);

  // Compute featured VPS summary for top KPI tile (suspended -> error -> highest used_pct -> first enabled)
  const vpsSummary = useMemo(() => {
    const enabled = vpsMonitors.filter((m) => m.enabled);
    if (enabled.length === 0) return null;

    const byPctDesc = (a: VPSMonitor, b: VPSMonitor) =>
      (b.usage?.used_pct ?? -1) - (a.usage?.used_pct ?? -1);

    const suspendedList = enabled.filter((m) => m.usage?.suspended || m.status === "suspended").sort(byPctDesc);
    const errorList = enabled.filter((m) => m.status === "error" || Boolean(m.last_error)).sort(byPctDesc);
    const withUsageList = enabled.filter((m) => m.usage !== null).sort(byPctDesc);

    let featured: VPSMonitor;
    let reasonLabel: string;
    let reasonKind: "critical" | "warn" | "neutral";

    if (suspendedList.length > 0) {
      featured = suspendedList[0];
      reasonLabel = "已暂停";
      reasonKind = "critical";
    } else if (errorList.length > 0) {
      featured = errorList[0];
      reasonLabel = "异常";
      reasonKind = "critical";
    } else if (withUsageList.length > 0) {
      featured = withUsageList[0];
      reasonLabel = "用量最高";
      reasonKind =
        featured.status === "critical"
          ? "critical"
          : featured.status === "warn" || (featured.usage?.used_pct ?? 0) >= featured.warn_threshold_pct
          ? "warn"
          : "neutral";
    } else {
      featured = enabled[0];
      reasonLabel = "待刷新";
      reasonKind = "neutral";
    }

    const warnCount = enabled.filter(
      (m) => m.status === "warn" || m.status === "critical" || m.status === "suspended"
    ).length;

    return {
      total: enabled.length,
      featured,
      reasonLabel,
      reasonKind,
      anySuspended: suspendedList.length > 0,
      errorCount: errorList.length,
      warnCount,
    };
  }, [vpsMonitors]);

  const scrollToVpsBoard = () => {
    vpsBoardRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  const renderGroupCard = (g: RuntimeGroup) => {
    const hasTestableMembers = g.all.some(isTestableMember);
    const isTesting = Boolean(testingDelays[g.name]) || (testingAll && hasTestableMembers);
    const isSwitching = switchingGroup === g.name;
    return (
      <div
        key={g.name}
        className="rounded-xl p-3 space-y-2.5 flex flex-col justify-between"
        style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
      >
        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 min-w-0">
              <span className="font-semibold text-[13px] truncate">{g.name}</span>
              <span className="text-[10px] px-1.5 py-0.5 rounded mono" style={{ background: "var(--chip)", color: "var(--text-muted)" }}>
                {g.type}
              </span>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              {isTesting ? (
                <span
                  className="inline-flex items-center justify-end min-w-[36px]"
                  style={{ color: "var(--accent)" }}
                  aria-label="测速中"
                  title="测速中..."
                >
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                </span>
              ) : (
                g.delay !== null && (
                  <span
                    className="mono text-[11px] font-semibold inline-block text-right min-w-[36px] tabular-nums"
                    style={{ color: delayColor(g.delay) }}
                  >
                    {g.delay}ms
                  </span>
                )
              )}
              <button
                type="button"
                className="pp-btn pp-btn-icon"
                disabled={isTesting || !overview?.online}
                onClick={() => void handleTestGroupDelays(g)}
                title={isTesting ? `正在测速 ${g.name}...` : `测速 ${g.name}`}
              >
                <Zap size={12} className={isTesting ? "animate-pulse" : ""} />
              </button>
            </div>
          </div>

          <div className="flex items-center gap-1 text-[11px] flex-wrap" style={{ color: "var(--text-secondary)" }}>
            <span>当前:</span>
            <span className="font-medium" style={{ color: "var(--text-primary)" }}>
              {g.now || "-"}
            </span>
            {g.resolved_node && g.resolved_node !== g.now && (
              <>
                <ArrowRight size={10} style={{ color: "var(--text-muted)" }} />
                <span className="mono truncate" style={{ color: "var(--accent)" }}>
                  {g.resolved_node}
                </span>
              </>
            )}
          </div>
        </div>

        <div className="flex flex-wrap gap-1.5 pt-1" style={{ borderTop: "1px solid var(--grid)" }}>
          {g.all.map((member) => {
            const active = g.now === member;
            const d = getMemberDelay(member);
            const testable = isTestableMember(member);
            return (
              <button
                key={member}
                type="button"
                disabled={!g.selectable || isSwitching}
                onClick={() => void handleSelectMember(g, member)}
                className="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-[11px] transition"
                style={{
                  background: active ? "var(--primary-fill)" : "var(--surface-1)",
                  color: active ? "#ffffff" : "var(--text-primary)",
                  border: `1px solid ${active ? "var(--accent)" : "var(--border)"}`,
                  fontWeight: active ? 600 : 400,
                  cursor: g.selectable ? "pointer" : "default",
                  opacity: isSwitching && !active ? 0.65 : 1,
                }}
                title={g.selectable ? `临时切换至 ${member}` : `${g.type} 自动选择`}
              >
                <span className="truncate max-w-[140px]">{member}</span>
                {isTesting && testable ? (
                  <span
                    className="inline-flex items-center justify-center min-w-[28px]"
                    style={{ color: "currentColor", opacity: active ? 0.9 : 0.72 }}
                    aria-label="测速中"
                  >
                    <Loader2 className="w-3 h-3 animate-spin" />
                  </span>
                ) : (
                  d !== null && (
                    <span
                      className="mono text-[10px] inline-block text-right min-w-[28px] tabular-nums"
                      style={{ color: active ? "rgba(255,255,255,0.88)" : delayColor(d) }}
                    >
                      {d}ms
                    </span>
                  )
                )}
              </button>
            );
          })}
        </div>
      </div>
    );
  };

  return (
    <div className="space-y-4 sm:space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-3 flex-wrap">
          <h2 className="text-lg sm:text-xl font-semibold m-0">实时总览</h2>
          <div
            className="inline-flex items-center p-0.5 rounded-lg"
            style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
          >
            <button
              type="button"
              onClick={() => setSubView("overview")}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs cursor-pointer transition"
              style={{
                background: subView === "overview" ? "var(--accent-soft)" : "transparent",
                color: subView === "overview" ? "var(--accent)" : "var(--text-secondary)",
                fontWeight: subView === "overview" ? 600 : 400,
              }}
            >
              <Activity size={12} /> 运行面板
            </button>
            <button
              type="button"
              onClick={() => setSubView("logs")}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs cursor-pointer transition"
              style={{
                background: subView === "logs" ? "var(--accent-soft)" : "transparent",
                color: subView === "logs" ? "var(--accent)" : "var(--text-secondary)",
                fontWeight: subView === "logs" ? 600 : 400,
              }}
            >
              <Terminal size={12} /> 实时日志
            </button>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="pp-btn pp-btn-sm pp-btn-primary"
            disabled={diagRunning}
            onClick={() => void handleRunDiagnostics()}
          >
            <Stethoscope size={13} className={diagRunning ? "animate-pulse" : ""} />
            {diagRunning ? "体检中..." : "链路体检"}
          </button>
          <button
            className="pp-btn pp-btn-sm"
            onClick={() => void Promise.all([fetchOverview(false), fetchVps(), fetchDns()])}
            disabled={refreshingOverview}
          >
            <RefreshCw size={13} className={refreshingOverview ? "animate-spin" : ""} /> 刷新
          </button>
        </div>
      </div>

      {subView === "logs" ? (
        <RuntimeLogsPanel />
      ) : (
        <>

      {/* Client-Only Mode / Unconfigured Gateway Guidance OR Offline Banner */}
      {!loading && isClientOnly ? (
        <div
          className="pp-card p-4 flex flex-wrap items-center justify-between gap-3 text-xs"
          style={{ borderColor: "var(--accent)", background: "var(--accent-soft)" }}
        >
          <div className="space-y-1 min-w-0 flex-1">
            <div className="font-semibold text-sm" style={{ color: "var(--accent)" }}>
              仅订阅模式
            </div>
            <div style={{ color: "var(--text-secondary)" }}>
              网关监控和策略组切换已停用。可继续管理节点、预演和发布订阅。
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            {onGoPublish && (
              <button className="pp-btn pp-btn-sm" onClick={onGoPublish}>
                预演与发布
              </button>
            )}
            {onGoSettings && (
              <button className="pp-btn pp-btn-sm pp-btn-primary" onClick={onGoSettings}>
                配置网关
              </button>
            )}
          </div>
        </div>
      ) : !loading && !gatewayConfigured ? (
        <div
          className="pp-card p-4 flex flex-wrap items-center justify-between gap-3 text-xs"
          style={{ borderColor: "var(--warning)", background: "var(--warning-soft)", color: "var(--warning-ink)" }}
        >
          <div className="space-y-0.5">
            <div className="font-semibold">尚未配置代理网关 Clash API 地址</div>
            <div className="opacity-90">
              填写网关地址后可查看实时连接和测速结果。
            </div>
          </div>
          {onGoSettings && (
            <button className="pp-btn pp-btn-sm pp-btn-primary" onClick={onGoSettings}>
              前往系统设置
            </button>
          )}
        </div>
      ) : (
        !loading && overview && !overview.online && (
          <div
            className="pp-card p-4 flex flex-wrap items-center justify-between gap-3 text-xs"
            style={{ borderColor: "var(--critical)", background: "var(--critical-soft)", color: "var(--critical-ink)" }}
          >
            <div className="flex items-center gap-2">
              <WifiOff size={16} />
              <div>
                <div className="font-semibold">无法连接到网关 Clash API ({overview.momo_api_url})</div>
                {overview.error && <div className="mono break-all mt-0.5">{overview.error}</div>}
              </div>
            </div>
            <div className="flex items-center gap-2">
              {onGoSettings && (
                <button className="pp-btn pp-btn-sm" onClick={onGoSettings}>
                  修改网关设置
                </button>
              )}
              <button className="pp-btn pp-btn-sm" onClick={() => void fetchOverview(false)}>
                重新连接
              </button>
            </div>
          </div>
        )
      )}

      {pollFailed && <div className="pp-notice pp-toolbar" role="alert">
        运行状态读取失败，正在自动重试。
        <button className="pp-btn pp-btn-sm" disabled={refreshingOverview} onClick={() => void fetchOverview()}>立即重试</button>
      </div>}
      <div className="pp-card p-3.5 pp-toolbar justify-between">
        <div className="pp-toolbar">
          <Cpu size={16} style={{ color: "var(--accent)" }} />
          <strong>{loading ? "检测中" : pollFailed ? "状态未知" : !gatewayActive ? "网关未启用" : online ? "网关在线" : "网关离线"}</strong>
          <span className="pp-chip">检测 {(online && overview?.version) || gatewayKernel?.detected_version || "—"}</span>
          <span className="pp-chip">目标 {gatewayKernel?.effective_version || "—"}</span>
          {kernelSourceBadge && <span className="pp-subtle">{kernelSourceBadge.label}</span>}
          {kernelHasNotice && <span className="pp-notice">{gatewayKernel?.stale ? "探测已过期" : "与本地校验版本不同"}</span>}
        </div>
        <div className="pp-toolbar pp-subtle">
          <span>内存 {online && memoryBytes > 0 ? formatBytes(memoryBytes) : "—"}</span>
          <span>上次更新 {updatedAt || "—"}</span>
          {online && feed === "disconnected" && <button className="pp-btn pp-btn-sm" onClick={() => reconnect(n => n + 1)}>恢复实时流</button>}
          <button className="pp-btn pp-btn-sm" onClick={onGoSettings}>网关设置</button>
        </div>
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
        {/* Tile 2: Live Throughput + Sparkline */}
        <div className="pp-card p-3.5 flex flex-col justify-between gap-1.5">
          <div className="flex items-center justify-between text-xs" style={{ color: "var(--text-secondary)" }}>
            <span className="inline-flex items-center gap-1.5 font-medium">
              <Activity size={14} style={{ color: "var(--good)" }} /> 实时速率
            </span>
            <span className="text-[10px] mono" style={{ color: wsLive ? "var(--good-ink)" : "var(--text-muted)" }}>
              {loading ? "—" : !gatewayActive ? "未启用" : wsLive ? "实时" : feed === "connecting" ? "连接中" : "已断开"}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2 text-xs mono">
            <span className="inline-flex items-center gap-1 font-semibold" style={{ color: "var(--good-ink)" }}>
              <ArrowDown size={12} /> {wsLive ? formatSpeed(traffic.down) : "—"}
            </span>
            <span className="inline-flex items-center gap-1 font-semibold" style={{ color: "var(--accent)" }}>
              <ArrowUp size={12} /> {wsLive ? formatSpeed(traffic.up) : "—"}
            </span>
          </div>
          {wsLive && <TrafficSparkline samples={trafficHistory} />}
        </div>

        {/* Tile 3: Active Connections & Session Traffic */}
        <div
          className="pp-card p-3.5 flex flex-col justify-between gap-2 cursor-pointer transition hover:opacity-95"
          onClick={onGoConnections}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") onGoConnections();
          }}
        >
          <div className="flex items-center justify-between text-xs" style={{ color: "var(--text-secondary)" }}>
            <span className="inline-flex items-center gap-1.5 font-medium">
              <Network size={14} style={{ color: "var(--accent)" }} /> 活跃连接
            </span>
            <span className="inline-flex items-center gap-0.5 text-[11px]" style={{ color: "var(--accent)" }}>
              详情 <ArrowRight size={11} />
            </span>
          </div>
          <div>
            <div className="text-2xl font-bold mono leading-tight">
              {online ? overview?.connections_count ?? "—" : "—"}
            </div>
            <div className="flex items-center gap-3 text-[11px] mono mt-1" style={{ color: "var(--text-secondary)" }}>
              <span>↓ {online && overview?.download_total != null ? formatBytes(overview.download_total) : "—"}</span>
              <span>↑ {online && overview?.upload_total != null ? formatBytes(overview.upload_total) : "—"}</span>
            </div>
          </div>
        </div>

        {/* Tile 4: VPS Quota Summary */}
        <div
          className={`pp-card p-3.5 flex flex-col justify-between gap-2 ${
            vpsSummary ? "cursor-pointer transition hover:opacity-95" : ""
          }`}
          onClick={vpsSummary ? scrollToVpsBoard : undefined}
          role={vpsSummary ? "button" : undefined}
          tabIndex={vpsSummary ? 0 : undefined}
          onKeyDown={
            vpsSummary
              ? (e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    scrollToVpsBoard();
                  }
                }
              : undefined
          }
          title={vpsSummary ? "点击定位至下方 VPS 流量配额看板" : undefined}
        >
          <div className="flex items-center justify-between gap-2 text-xs" style={{ color: "var(--text-secondary)" }}>
            <span className="inline-flex items-center gap-1.5 font-medium">
              <Gauge size={14} style={{ color: "var(--accent)" }} /> VPS 流量配额
            </span>
            {vpsSummary && (
              <span className="inline-flex items-center gap-1 text-[11px]" style={{ color: "var(--accent)" }}>
                <span>{vpsSummary.total} 台</span>
                <ArrowDown size={11} />
              </span>
            )}
          </div>
          {vpsSummary ? (
            (() => {
              const feat = vpsSummary.featured;
              const u = feat.usage;
              const pctColor =
                vpsSummary.reasonKind === "critical" || (u?.used_pct ?? 0) >= 95
                  ? "var(--critical-ink)"
                  : vpsSummary.reasonKind === "warn" || (u?.used_pct ?? 0) >= feat.warn_threshold_pct
                  ? "var(--warning-ink)"
                  : "var(--good-ink)";
              const tagBg =
                vpsSummary.reasonKind === "critical"
                  ? "var(--critical-soft)"
                  : vpsSummary.reasonKind === "warn"
                  ? "var(--warning-soft)"
                  : "var(--chip)";
              const tagFg =
                vpsSummary.reasonKind === "critical"
                  ? "var(--critical-ink)"
                  : vpsSummary.reasonKind === "warn"
                  ? "var(--warning-ink)"
                  : "var(--text-secondary)";
              return (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-1.5">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span
                        className="px-1.5 py-0.5 rounded text-[10px] font-semibold shrink-0"
                        style={{ background: tagBg, color: tagFg }}
                      >
                        {vpsSummary.reasonLabel}
                      </span>
                      <span className="text-xs font-medium truncate" title={feat.name}>
                        {feat.name}
                      </span>
                    </div>
                    <span className="text-base font-bold mono shrink-0" style={{ color: pctColor }}>
                      {u ? `${u.used_pct}%` : vpsSummary.reasonLabel === "异常" ? "异常" : "—"}
                    </span>
                  </div>
                  {u ? (
                    <>
                      <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--surface-2)" }}>
                        <div
                          className="h-full rounded-full transition-all"
                          style={{
                            width: `${Math.min(100, u.used_pct)}%`,
                            background: quotaColor(u.used_pct, feat.warn_threshold_pct, u.suspended),
                          }}
                        />
                      </div>
                      <div className="flex items-center justify-between gap-2 text-[11px]">
                        <span className="mono truncate" style={{ color: "var(--text-secondary)" }}>
                          {formatGB(u.used_bytes)} / {formatGB(u.plan_bytes)}
                        </span>
                        <span
                          className="shrink-0"
                          style={{
                            color:
                              vpsSummary.anySuspended || vpsSummary.errorCount > 0
                                ? "var(--critical-ink)"
                                : vpsSummary.warnCount > 0
                                ? "var(--warning-ink)"
                                : "var(--text-muted)",
                          }}
                        >
                          {vpsSummary.anySuspended
                            ? "实例暂停"
                            : vpsSummary.errorCount > 0
                            ? `${vpsSummary.errorCount} 台异常`
                            : vpsSummary.warnCount > 0
                            ? `${vpsSummary.warnCount} 台预警`
                            : "配额健康"}
                        </span>
                      </div>
                    </>
                  ) : (
                    <div className="text-[11px] truncate" style={{ color: feat.last_error ? "var(--critical-ink)" : "var(--text-muted)" }}>
                      {feat.last_error ? `获取失败: ${feat.last_error}` : "暂无配额数据，点击查看"}
                    </div>
                  )}
                </div>
              );
            })()
          ) : (
            <div className="space-y-2">
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                {quotaError ? "— 配额读取失败" : "尚未配置 VPS 配额监控"}
              </div>
              <button
                className="pp-btn pp-btn-sm w-full"
                onClick={() => quotaError ? void fetchVps() : onGoVpsConfig(true)}
              >
                {quotaError ? "重试" : <><Plus size={12} /> 配置 VPS 监控</>}
              </button>
            </div>
          )}
        </div>
      </div>

      {/* One-Click Chain Diagnostics Panel */}
      {showDiagnostics && (
        <ChainDiagnosticsPanel
          result={diagResult}
          running={diagRunning}
          error={diagError}
          onRerun={() => void handleRunDiagnostics()}
          onClose={() => setShowDiagnostics(false)}
        />
      )}

      {/* AdGuard Home DNS Summary Card */}
      <div
        className="pp-card p-3.5 flex flex-wrap items-center justify-between gap-3 cursor-pointer transition hover:opacity-95"
        onClick={onGoDns}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            onGoDns();
          }
        }}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <div
            className="w-8 h-8 rounded-lg grid place-items-center shrink-0"
            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
          >
            <Shield size={16} />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-sm font-semibold">AdGuard Home DNS</span>
              {!dnsStatus ? (
                <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  检测中...
                </span>
              ) : !dnsStatus.configured ? (
                <span className="pp-chip text-[10px]">未配置</span>
              ) : dnsStatus.reachable ? (
                <>
                  <span
                    className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                    style={{
                      background: dnsStatus.protection_enabled ? "var(--good-soft)" : "var(--warning-soft)",
                      color: dnsStatus.protection_enabled ? "var(--good-ink)" : "var(--warning-ink)",
                    }}
                  >
                    {dnsStatus.protection_enabled ? "保护已开启" : "保护已关闭"}
                  </span>
                  {dnsStatus.cache_optimistic && (
                    <span
                      className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                      style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                    >
                      乐观缓存
                    </span>
                  )}
                </>
              ) : (
                <span
                  className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                  style={{ background: "var(--critical-soft)", color: "var(--critical-ink)" }}
                >
                  不可达
                </span>
              )}
            </div>
            <div className="text-xs mt-0.5 truncate" style={{ color: "var(--text-secondary)" }}>
              {!dnsStatus || !dnsStatus.configured
                ? "尚未连接已有 AdGuard Home，点击前往网页端配置"
                : dnsStatus.reachable
                ? `总查询 ${dnsStatus.num_dns_queries.toLocaleString()} 次 · 平均耗时 ${dnsStatus.avg_processing_time_ms} ms · 上游 ${dnsStatus.upstream_dns.length} 组 / 备用 ${dnsStatus.fallback_dns.length} 组`
                : `连接异常：${dnsStatus.error || "请检查 AdGuard Home 服务状态"}`}
            </div>
          </div>
        </div>
        <span className="inline-flex items-center gap-1 text-xs font-medium shrink-0" style={{ color: "var(--accent)" }}>
          {!dnsStatus || !dnsStatus.configured ? "前往配置" : "DNS 管理"} <ArrowRight size={13} />
        </span>
      </div>

      {/* Scene & Region Quick Switch Section */}
      <div className="pp-card p-3.5 sm:p-4 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold m-0">策略组实时切换</h3>
            <p className="text-xs mt-0.5 m-0 inline-flex flex-wrap items-center gap-1" style={{ color: "var(--text-secondary)" }}>
              <Info size={12} style={{ color: "var(--accent)" }} />
              修改默认策略
              <button
                type="button"
                className="underline font-medium cursor-pointer"
                style={{ color: "var(--accent)" }}
                onClick={onGoScenes}
              >
                场景与地区
              </button>
            </p>
          </div>
          <div className="flex items-center gap-2">
            {utilityGroups.length > 0 && (
              <button
                type="button"
                className="pp-btn pp-btn-sm"
                onClick={() => setShowUtilityGroups((v) => !v)}
              >
                {showUtilityGroups ? "隐藏手动/自动组" : `展开工具组 (${utilityGroups.length})`}
              </button>
            )}
            <button
              type="button"
              className="pp-btn pp-btn-sm pp-btn-primary"
              disabled={testingAll || !overview?.online}
              onClick={() => void handleTestAllNodes()}
            >
              {testingAll ? <Loader2 size={13} className="animate-spin" /> : <Zap size={13} />}
              {testingAll ? "测速中..." : "批量测速"}
            </button>
          </div>
        </div>

        {sceneGroups.length > 0 && (
          <div className="space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              场景策略组 ({sceneGroups.length})
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {sceneGroups.map(renderGroupCard)}
            </div>
          </div>
        )}

        {regionGroups.length > 0 && (
          <div className="space-y-2 pt-1">
            <div className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              地区节点组 ({regionGroups.length})
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {regionGroups.map(renderGroupCard)}
            </div>
          </div>
        )}

        {showUtilityGroups && utilityGroups.length > 0 && (
          <div className="space-y-2 pt-1">
            <div className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              手动与自动选择组 ({utilityGroups.length})
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
              {utilityGroups.map(renderGroupCard)}
            </div>
          </div>
        )}

        {overview?.online && sceneGroups.length === 0 && regionGroups.length === 0 && (
          <div className="text-xs py-4 text-center" style={{ color: "var(--text-muted)" }}>
            暂未读取到代理分组信息
          </div>
        )}
      </div>

      {/* Bottom Grid: VPS Quota Board (shown only when monitors exist) + Gateway Failover Logs */}
      <div className={`grid grid-cols-1 ${vpsMonitors.length > 0 ? "lg:grid-cols-2" : ""} gap-4`}>
        {/* VPS Traffic Quota Board */}
        {vpsMonitors.length > 0 && (
        <div
          ref={vpsBoardRef}
          className="pp-card p-3.5 sm:p-4 space-y-3 flex flex-col scroll-mt-16"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold m-0 inline-flex items-center gap-1.5">
              <HardDrive size={15} style={{ color: "var(--accent)" }} /> VPS 流量配额看板
            </h3>
            <div className="flex items-center gap-1.5">
              {vpsMonitors.length > 0 && (
                <button
                  type="button"
                  className="pp-btn pp-btn-sm"
                  disabled={refreshingAllVps}
                  onClick={() => void handleRefreshVps()}
                >
                  <RefreshCw size={12} className={refreshingAllVps ? "animate-spin" : ""} /> 刷新
                </button>
              )}
              <button
                type="button"
                className="pp-btn pp-btn-sm"
                onClick={() => onGoVpsConfig(vpsMonitors.length === 0)}
              >
                <Settings2 size={12} /> {vpsMonitors.length === 0 ? "添加监控" : "管理监控"}
              </button>
            </div>
          </div>

          {vpsMonitors.length === 0 ? (
            <div
              className="rounded-xl p-6 text-center space-y-2.5 text-xs"
              style={{ background: "var(--surface-2)", border: "1px dashed var(--border)" }}
            >
              <div style={{ color: "var(--text-secondary)" }}>
                接入 BandwagonHost (KiwiVM) 或 SolusVM API，实时追踪每月计费流量（自动计入倍率）、重置倒计时与超限预警。
              </div>
              <button className="pp-btn pp-btn-sm pp-btn-primary" onClick={() => onGoVpsConfig(true)}>
                <Plus size={13} /> 配置 VPS 监控
              </button>
            </div>
          ) : (
            <div className="space-y-2.5 max-h-[360px] overflow-y-auto pr-1">
              {sortedVpsMonitors.map((m) => {
                const u = m.usage;
                const barColor = u
                  ? quotaColor(u.used_pct, m.warn_threshold_pct, u.suspended)
                  : "var(--border)";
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
                          {u && u.multiplier !== 1 && (
                            <span
                              className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                              style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                              title={`原始计数 ${formatGB(u.raw_used_bytes)} × ${u.multiplier} 倍率`}
                            >
                              ×{u.multiplier} 倍率
                            </span>
                          )}
                          {u?.suspended && (
                            <span
                              className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                              style={{ background: "var(--critical-soft)", color: "var(--critical-ink)" }}
                            >
                              已暂停
                            </span>
                          )}
                        </div>
                        {u && (u.datacenter || u.plan || u.location) && (
                          <div className="text-[11px] mt-0.5 truncate" style={{ color: "var(--text-muted)" }}>
                            {[u.datacenter, u.location, u.plan].filter(Boolean).join(" · ")}
                          </div>
                        )}
                      </div>
                      <button
                        type="button"
                        className="pp-btn pp-btn-icon shrink-0"
                        disabled={isBusy}
                        onClick={() => void handleRefreshVps(m.id)}
                        title="刷新该 VPS 配额"
                      >
                        <RefreshCw size={12} className={isBusy ? "animate-spin" : ""} />
                      </button>
                    </div>

                    {u ? (
                      <>
                        <div className="h-2 rounded-full overflow-hidden" style={{ background: "var(--surface-1)" }}>
                          <div
                            className="h-full rounded-full transition-all"
                            style={{ width: `${Math.min(100, u.used_pct)}%`, background: barColor }}
                          />
                        </div>
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                          <span className="mono font-medium">
                            已用 {formatGB(u.used_bytes)} / {formatGB(u.plan_bytes)}{" "}
                            <span style={{ color: barColor === "var(--good)" ? "var(--good-ink)" : barColor === "var(--warning)" ? "var(--warning-ink)" : "var(--critical-ink)" }}>
                              ({u.used_pct}%)
                            </span>
                          </span>
                          <span style={{ color: "var(--text-secondary)" }}>
                            {u.days_until_reset !== null
                              ? `还有 ${u.days_until_reset} 天重置`
                              : `剩余 ${formatGB(u.remaining_bytes)}`}
                          </span>
                        </div>
                      </>
                    ) : (
                      <div className="text-[11px]" style={{ color: m.last_error ? "var(--critical-ink)" : "var(--text-muted)" }}>
                        {m.last_error ? `获取失败: ${m.last_error}` : "暂无配额数据，点击右侧刷新"}
                      </div>
                    )}

                    {u && m.last_error && (
                      <div className="text-[10px]" style={{ color: "var(--warning-ink)" }}>
                        刷新失败，保留上次数据。 {m.last_error}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
        )}

        {/* Gateway Failover Logs Card */}
        <div className="pp-card p-3.5 sm:p-4 space-y-3 flex flex-col">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold m-0 inline-flex items-center gap-1.5">
              <AlertTriangle size={15} style={{ color: "var(--warning)" }} /> 网关故障切换日志
            </h3>
            <button
              type="button"
              className="pp-btn pp-btn-sm"
              disabled={refreshingOverview}
              onClick={() => void fetchOverview(false)}
            >
              <RefreshCw size={12} className={refreshingOverview ? "animate-spin" : ""} /> 刷新
            </button>
          </div>

          {overview && overview.failover_logs.length > 0 ? (
            <div className="space-y-1.5 max-h-[360px] overflow-y-auto pr-1">
              {overview.failover_logs.slice(0, 20).map((entry, idx) => {
                const badgeStyle =
                  entry.level === "up"
                    ? { bg: "var(--good-soft)", fg: "var(--good-ink)", label: "UP" }
                    : entry.level === "down"
                    ? { bg: "var(--critical-soft)", fg: "var(--critical-ink)", label: "DOWN" }
                    : entry.level === "switch"
                    ? { bg: "var(--accent-soft)", fg: "var(--accent)", label: "切换" }
                    : { bg: "var(--chip)", fg: "var(--text-secondary)", label: "信息" };
                return (
                  <div
                    key={`${entry.timestamp}-${idx}`}
                    className="flex items-start gap-2 px-2.5 py-1.5 rounded-lg text-xs"
                    style={{ background: "var(--surface-2)", border: "1px solid var(--grid)" }}
                  >
                    <span
                      className="px-1.5 py-0.5 rounded text-[10px] font-bold shrink-0 mt-0.5"
                      style={{ background: badgeStyle.bg, color: badgeStyle.fg }}
                    >
                      {badgeStyle.label}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="break-all leading-snug">{entry.message}</div>
                      {entry.timestamp && (
                        <div className="mono text-[10px] mt-0.5" style={{ color: "var(--text-muted)" }}>
                          {entry.timestamp}
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <div
              className="rounded-xl p-6 text-center text-xs flex-1 flex flex-col items-center justify-center gap-1.5"
              style={{ background: "var(--surface-2)", color: "var(--text-muted)" }}
            >
              <CheckCircle2 size={20} style={{ color: "var(--good)" }} />
              <div>暂无近期网关故障切换事件（或未启用网关 SSH 日志采集）</div>
            </div>
          )}
        </div>
      </div>
        </>
      )}
    </div>
  );
}
