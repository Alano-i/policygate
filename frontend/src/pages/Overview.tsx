import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  CheckCircle2,
  ChevronRight,
  Cpu,
  Gauge,
  HardDrive,
  Info,
  Loader2,
  Network,
  Plus,
  RefreshCw,
  RotateCcw,
  ScrollText,
  Search,
  Settings2,
  Shield,
  Stethoscope,
  Terminal,
  WifiOff,
  Zap,
} from "lucide-react";
import { api, recheckSession } from "../api/client";
import { ChainDiagnosticsPanel } from "../components/ChainDiagnosticsPanel";
import { formatKernelSourceBadge } from "../components/GatewayKernelCapabilitiesCard";
import { GroupIconPreview, iconStatus } from "../components/GroupIconPreview";
import { ModeSwitch, type ModeControl } from "../components/ModeSwitch";
import { RuntimeLogsPanel } from "../components/RuntimeLogsPanel";
import { SmoothCollapse } from "../components/SmoothCollapse";
import { useToast } from "../components/ToastProvider";
import { StatusBanner, SegmentedControl } from "../components/ui";
import { spotlightCardHandlers } from "../hooks/useUiMotion";
import type {
  ClashMemoryFrame,
  ClashTrafficFrame,
  DiagnosticsRunResponse,
  DnsConfigResponse,
  DnsStatusResponse,
  FeatureFlags,
  GatewayPoolResponse,
  HAStatus,
  RuntimeFallbackState,
  RuntimeGroup,
  RuntimeOverview,
  VPSMonitor,
} from "../types";
import {
  PRIMARY_GATEWAY_ID,
  isGatewayRuntimeWsEligible,
  isMultiGatewayPool,
  maskGatewayControlEndpoint,
} from "../utils/gatewayPool";
import {
  HA_CHANGED_EVENT,
  announceHaChanged,
  canSwitchbackToPrimary,
  formatHaClusterBadge,
  getConfirmedActiveHaNode,
  isHaPairActive,
  isHaStandbyHolding,
} from "../utils/haCluster";
import { formatLatencyMs, resolveDnsViewMode } from "../utils/dnsMode";
import { formatGroupDisplayName, stripLeadingGroupEmoji, systemGroups, type GroupKind } from "../utils/groupIcons";
import {
  buildClashWsUrl,
  delayColor,
  formatBytes,
  formatGB,
  formatSpeed,
  quotaColor,
  VPS_PROVIDER_LABELS,
} from "../utils/format";
import {
  classifyLatencyBucket,
  formatGatewayLogDisplay,
  formatRuntimeGroupTypeLabel,
  isGatewayWarnOrError,
  summarizeLatencyBuckets,
} from "../utils/uiHelpers";
import { resolveOverviewKpiCardClassName } from "../utils/startup";

interface OverviewProps {
  admin?: boolean;
  modeControl: ModeControl;
  animateEntrance?: boolean;
  features?: FeatureFlags;
  onFeaturesRefreshed?: (features: FeatureFlags) => void;
  onGoConnections: () => void;
  onGoScenes: () => void;
  onGoDns: () => void;
  onGoSettings?: () => void;
  onGoPublish?: () => void;
  onGoVpsConfig: (openModal?: boolean) => void;
}

const HISTORY_POINTS = 48;
const NON_TESTABLE_MEMBER_NAMES = new Set(["REJECT"]);
const NON_TESTABLE_PROXY_TYPES = new Set(["reject", "rejectdrop", "block"]);

const LATENCY_COLORS = {
  good: "var(--good)",
  warn: "var(--warning)",
  bad: "var(--critical)",
  untested: "color-mix(in srgb, var(--text-muted) 42%, transparent)",
};

function formatFallbackReason(reason?: string): string {
  const raw = (reason || "").trim();
  if (!raw) return "";
  const failMatch = /^primary_probe_failed_(\d+)_of_(\d+)$/.exec(raw);
  if (failMatch) {
    return `主节点连续探测失败 ${failMatch[1]}/${failMatch[2]} 次`;
  }
  switch (raw) {
    case "initialized":
      return "已初始化";
    case "reconciled_primary":
      return "启动对齐主节点";
    case "reconciled_new_config":
      return "新配置已重置至主节点";
    case "reconciled_cached_backup":
      return "沿用缓存中的备用节点";
    case "startup_primary_unhealthy":
      return "启动时主节点不可用，已切换备用";
    case "primary_healthy":
      return "主节点探测正常";
    case "primary_failed":
      return "主节点连续失败，已切换备用";
    case "backup_failed":
      return "当前备用节点不可用，已切换下一候选";
    case "primary_recovered":
      return "主节点恢复，已自动回切";
    case "higher_priority_backup_recovered":
      return "更高优先级备用节点恢复，已回切";
    case "all_members_unhealthy":
      return "候选节点均不可用";
    case "recovered_from_degraded":
      return "主节点已从全组不可用恢复";
    case "recovered_to_backup":
      return "备用节点已从全组不可用恢复";
    case "manual_override":
      return "检测到手动切换节点";
    case "manual_override_rescue":
      return "手动选中节点不可用，已自动兜底";
    case "manual_resumed":
      return "已恢复自动故障转移";
    default:
      return raw;
  }
}

function formatFallbackBadge(fb?: RuntimeFallbackState): { label: string; color: string; bg: string; title: string } | null {
  if (!fb) return null;
  const reasonText = formatFallbackReason(fb.last_reason);
  const reason = reasonText ? ` · ${reasonText}` : "";
  switch (fb.mode) {
    case "auto":
      return {
        label: "主节点",
        color: "var(--good)",
        bg: "color-mix(in srgb, var(--good) 14%, transparent)",
        title: `故障转移运行中（主节点：${fb.primary}，周期 ${fb.interval}${reason}）`,
      };
    case "failover":
      return {
        label: "已自动切备",
        color: "var(--warning)",
        bg: "color-mix(in srgb, var(--warning) 16%, transparent)",
        title: `主节点 ${fb.primary} 异常，已自动切备至 ${fb.expected_now}${reason}`,
      };
    case "degraded":
      return {
        label: "全组不可用",
        color: "var(--critical)",
        bg: "color-mix(in srgb, var(--critical) 16%, transparent)",
        title: `组内所有候选均不可用，等待探测恢复${reason}`,
      };
    case "manual_override":
      return {
        label: "手动接管",
        color: "var(--accent)",
        bg: "color-mix(in srgb, var(--accent) 14%, transparent)",
        title: `已手动接管为 ${fb.actual_now}（当前手动选中节点不可用时自动兜底，点击「恢复自动」切回自动故障转移）`,
      };
    default:
      return null;
  }
}

function LatencyBar({ delays }: { delays: (number | null)[] }) {
  const counts = summarizeLatencyBuckets(delays);
  const summary = `低延迟 ${counts.good} · 中等 ${counts.warn} · 较慢 ${counts.bad} · 未测 ${counts.untested}`;
  return (
    <div
      className="h-2 w-full rounded-full overflow-hidden flex"
      style={{ background: "var(--chip)" }}
      role="img"
      aria-label={summary}
      title={summary}
    >
      {(["good", "warn", "bad", "untested"] as const).map((bucket) =>
        counts[bucket] > 0 && (
          <span key={bucket} style={{ flex: counts[bucket], background: LATENCY_COLORS[bucket] }} />
        )
      )}
    </div>
  );
}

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
  admin = true,
  modeControl,
  animateEntrance = true,
  features,
  onFeaturesRefreshed,
  onGoConnections,
  onGoScenes,
  onGoDns,
  onGoSettings,
  onGoPublish,
  onGoVpsConfig,
}: OverviewProps) {
  const [subView, setSubView] = useState<"overview" | "logs">("overview");
  const [overview, setOverview] = useState<RuntimeOverview | null>(null);
  const [loadError, setLoadError] = useState("");
  const [dnsStatus, setDnsStatus] = useState<DnsStatusResponse | null>(null);
  const [dnsConfig, setDnsConfig] = useState<DnsConfigResponse | null>(null);
  const [vpsMonitors, setVpsMonitors] = useState<VPSMonitor[]>([]);
  const [gatewayPool, setGatewayPool] = useState<GatewayPoolResponse | null>(null);
  const [haStatus, setHaStatus] = useState<HAStatus | null>(null);
  const [switchingHaBack, setSwitchingHaBack] = useState(false);
  const [selectedGatewayId, setSelectedGatewayId] = useState<string>("");
  const [showDiagnostics, setShowDiagnostics] = useState(false);
  const [diagRunning, setDiagRunning] = useState(false);
  const [diagResultsByGw, setDiagResultsByGw] = useState<Record<string, DiagnosticsRunResponse>>({});
  const [diagErrorsByGw, setDiagErrorsByGw] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [refreshingOverview, setRefreshingOverview] = useState(false);
  const [refreshingVpsId, setRefreshingVpsId] = useState<string | null>(null);
  const [refreshingAllVps, setRefreshingAllVps] = useState(false);
  const [switchingGroup, setSwitchingGroup] = useState<string | null>(null);
  const [resumingFallbackGroup, setResumingFallbackGroup] = useState<string | null>(null);
  const [testingDelays, setTestingDelays] = useState<Record<string, boolean>>({});
  const [testingAll, setTestingAll] = useState(false);
  const [showUtilityGroups, setShowUtilityGroups] = useState(false);
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});
  const [searchExpansion, setSearchExpansion] = useState<Record<string, boolean>>({});
  const [groupMemberQueries, setGroupMemberQueries] = useState<Record<string, string>>({});
  const [globalGroupQuery, setGlobalGroupQuery] = useState("");
  const [sceneSectionOpen, setSceneSectionOpen] = useState(true);
  const [regionSectionOpen, setRegionSectionOpen] = useState(true);
  const [logFilter, setLogFilter] = useState<"all" | "warn">("all");
  const { flash } = useToast();

  // Live WS states
  const [traffic, setTraffic] = useState<ClashTrafficFrame>({ up: 0, down: 0 });
  const [trafficHistory, setTrafficHistory] = useState<ClashTrafficFrame[]>(() =>
    Array.from({ length: HISTORY_POINTS }, () => ({ up: 0, down: 0 }))
  );
  const [memoryBytes, setMemoryBytes] = useState<number>(0);
  const [wsLive, setWsLive] = useState<boolean>(false);

  const mountedRef = useRef(true);
  const vpsBoardRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const [gatewayKernel, setGatewayKernel] = useState(features?.gateway_kernel ?? null);
  const { loadOverview } = modeControl;
  const overviewGeneration = useRef(0);
  const dnsGeneration = useRef(0);
  const poolGeneration = useRef(0);
  const haGeneration = useRef(0);
  const prevAutoActiveIdRef = useRef("");
  const diagGenerationByGw = useRef<Record<string, number>>({});
  const selectedGatewayIdRef = useRef(selectedGatewayId);
  selectedGatewayIdRef.current = selectedGatewayId;

  const multiGateway = isMultiGatewayPool(gatewayPool);
  const effectiveAutoGatewayId = useMemo(() => {
    if (!multiGateway || !gatewayPool) return "";
    if (isHaPairActive(haStatus, gatewayPool)) {
      const confirmedOwner = getConfirmedActiveHaNode(haStatus);
      if (confirmedOwner && gatewayPool.gateways.some((g) => g.id === confirmedOwner.gateway_id)) {
        return confirmedOwner.gateway_id;
      }
    }
    return gatewayPool.active_gateway_id || gatewayPool.gateways[0]?.id || PRIMARY_GATEWAY_ID;
  }, [multiGateway, gatewayPool, haStatus]);
  const activePoolGatewayId = useMemo(() => {
    if (!multiGateway || !gatewayPool) return "";
    if (selectedGatewayId && gatewayPool.gateways.some((g) => g.id === selectedGatewayId)) {
      return selectedGatewayId;
    }
    return effectiveAutoGatewayId;
  }, [multiGateway, gatewayPool, selectedGatewayId, effectiveAutoGatewayId]);
  const selectedGateway = useMemo(
    () => (activePoolGatewayId ? gatewayPool?.gateways.find((g) => g.id === activePoolGatewayId) ?? null : null),
    [activePoolGatewayId, gatewayPool]
  );
  const isInspectingStandby = Boolean(multiGateway && selectedGateway && selectedGateway.role === "standby");
  const scopedGatewayParam = multiGateway && selectedGatewayId ? selectedGatewayId : undefined;
  const diagKey = activePoolGatewayId || PRIMARY_GATEWAY_ID;
  const diagResult = diagResultsByGw[diagKey] ?? null;
  const diagError = diagErrorsByGw[diagKey] ?? "";

  const refreshGatewayKernel = useCallback(
    (generation: number) => {
      void api.getFeatures()
        .then((latest) => {
          if (mountedRef.current && generation === overviewGeneration.current) {
            setGatewayKernel(latest.gateway_kernel ?? null);
            onFeaturesRefreshed?.(latest);
          }
        })
        .catch(() => {
          if (mountedRef.current && generation === overviewGeneration.current) {
            setGatewayKernel((prev) => prev && { ...prev, stale: true });
          }
        });
    },
    [onFeaturesRefreshed]
  );

  const fetchOverview = useCallback(async (silent = false, explicitGatewayId?: string) => {
    const generation = ++overviewGeneration.current;
    const gwId = explicitGatewayId !== undefined ? explicitGatewayId : selectedGatewayIdRef.current;
    if (!silent) setRefreshingOverview(true);
    try {
      const ov = gwId ? await api.getRuntimeOverview(gwId) : await loadOverview();
      if (!mountedRef.current || generation !== overviewGeneration.current) return;
      setOverview(ov);
      setLoadError("");
      if (ov.memory_bytes > 0) {
        setMemoryBytes((prev) => (prev > 0 ? prev : ov.memory_bytes));
      }
    } catch (ex) {
      if (!mountedRef.current || generation !== overviewGeneration.current) return;
      const msg = ex instanceof Error ? ex.message : String(ex);
      setLoadError(msg);
      if (!silent) {
        flash("error", msg);
      }
    } finally {
      if (mountedRef.current && generation === overviewGeneration.current) {
        refreshGatewayKernel(generation);
        setRefreshingOverview(false);
        setLoading(false);
      }
    }
  }, [loadOverview, flash, refreshGatewayKernel]);

  const fetchVps = useCallback(async () => {
    try {
      const res = await api.listVpsMonitors();
      if (mountedRef.current) setVpsMonitors(res.monitors || []);
    } catch {
      // ignore initial VPS load error
    }
  }, []);

  const fetchDns = useCallback(async (explicitGatewayId?: string) => {
    const gen = ++dnsGeneration.current;
    const gwId = explicitGatewayId !== undefined ? explicitGatewayId : selectedGatewayIdRef.current;
    try {
      const [res, cfg] = await Promise.all([
        api.getDnsStatus(gwId || undefined),
        api.getDnsConfig(),
      ]);
      if (!mountedRef.current || gen !== dnsGeneration.current) return;
      setDnsStatus(res);
      setDnsConfig(cfg);
    } catch {
      if (!mountedRef.current || gen !== dnsGeneration.current) return;
      setDnsStatus(null);
    }
  }, []);

  const fetchHaStatus = useCallback(async () => {
    if (!admin) return;
    const gen = ++haGeneration.current;
    try {
      const next = await api.getHaStatus();
      if (mountedRef.current && gen === haGeneration.current) {
        setHaStatus(next);
      }
    } catch {
      // ignore HA status errors on overview
    }
  }, [admin]);

  const fetchGatewayPool = useCallback(async () => {
    if (!admin) return;
    const gen = ++poolGeneration.current;
    try {
      const pool = await api.getGateways();
      if (!mountedRef.current || gen !== poolGeneration.current) return;
      setGatewayPool(pool);
      if (isMultiGatewayPool(pool)) {
        void fetchHaStatus();
      } else {
        haGeneration.current += 1;
        setHaStatus(null);
      }
      if (
        selectedGatewayIdRef.current &&
        !pool.gateways.some((g) => g.id === selectedGatewayIdRef.current)
      ) {
        overviewGeneration.current += 1;
        dnsGeneration.current += 1;
        selectedGatewayIdRef.current = "";
        setSelectedGatewayId("");
        setOverview(null);
        setLoadError("");
        setDnsStatus(null);
        setTraffic({ up: 0, down: 0 });
        setTrafficHistory(Array.from({ length: HISTORY_POINTS }, () => ({ up: 0, down: 0 })));
        setMemoryBytes(0);
        setWsLive(false);
        setLoading(true);
        void Promise.all([fetchOverview(false, ""), fetchDns("")]);
      }
    } catch {
      // ignore pool read errors on overview boot
    }
  }, [admin, fetchOverview, fetchDns, fetchHaStatus]);

  // Follow automatic HA failover seamlessly when the user has not explicitly pinned a gateway.
  useEffect(() => {
    if (!multiGateway || !effectiveAutoGatewayId) {
      prevAutoActiveIdRef.current = "";
      return;
    }
    const prev = prevAutoActiveIdRef.current;
    prevAutoActiveIdRef.current = effectiveAutoGatewayId;
    if (prev && prev !== effectiveAutoGatewayId && !selectedGatewayIdRef.current) {
      overviewGeneration.current += 1;
      dnsGeneration.current += 1;
      setTraffic({ up: 0, down: 0 });
      setTrafficHistory(Array.from({ length: HISTORY_POINTS }, () => ({ up: 0, down: 0 })));
      setMemoryBytes(0);
      setWsLive(false);
      void Promise.all([fetchOverview(true, ""), fetchDns("")]);
    }
  }, [multiGateway, effectiveAutoGatewayId, fetchOverview, fetchDns]);

  const handleOverviewHaSwitchback = useCallback(async () => {
    if (switchingHaBack) return;
    setSwitchingHaBack(true);
    try {
      const res = await api.switchbackHa();
      if (mountedRef.current) {
        haGeneration.current += 1;
        setHaStatus(res.status);
        flash("ok", "已将浮动 VIP 安全切回主网关");
      }
      announceHaChanged();
      await Promise.all([fetchOverview(true), fetchGatewayPool()]);
    } catch (ex) {
      flash("error", `切回主节点失败：${ex instanceof Error ? ex.message : String(ex)}`);
      void fetchHaStatus();
    } finally {
      if (mountedRef.current) setSwitchingHaBack(false);
    }
  }, [switchingHaBack, flash, fetchOverview, fetchGatewayPool, fetchHaStatus]);

  const handleSelectGateway = useCallback((nextId: string) => {
    if (!nextId || nextId === activePoolGatewayId) return;
    overviewGeneration.current += 1;
    dnsGeneration.current += 1;
    selectedGatewayIdRef.current = nextId;
    setSelectedGatewayId(nextId);
    setOverview(null);
    setLoadError("");
    setDnsStatus(null);
    setTraffic({ up: 0, down: 0 });
    setTrafficHistory(Array.from({ length: HISTORY_POINTS }, () => ({ up: 0, down: 0 })));
    setMemoryBytes(0);
    setWsLive(false);
    setLoading(true);
    void Promise.all([fetchOverview(false, nextId), fetchDns(nextId)]);
  }, [activePoolGatewayId, fetchOverview, fetchDns]);

  const handleRunDiagnostics = useCallback(async () => {
    const targetId = multiGateway ? activePoolGatewayId : undefined;
    const resultKey = targetId || PRIMARY_GATEWAY_ID;
    const gen = (diagGenerationByGw.current[resultKey] || 0) + 1;
    diagGenerationByGw.current[resultKey] = gen;
    setSubView("overview");
    setShowDiagnostics(true);
    setDiagRunning(true);
    setDiagErrorsByGw((prev) => ({ ...prev, [resultKey]: "" }));
    try {
      const res = await api.runDiagnostics(targetId);
      if (mountedRef.current && diagGenerationByGw.current[resultKey] === gen) {
        setDiagResultsByGw((prev) => ({ ...prev, [resultKey]: res }));
      }
    } catch (ex) {
      if (mountedRef.current && diagGenerationByGw.current[resultKey] === gen) {
        setDiagErrorsByGw((prev) => ({
          ...prev,
          [resultKey]: ex instanceof Error ? ex.message : String(ex),
        }));
      }
    } finally {
      if (mountedRef.current && diagGenerationByGw.current[resultKey] === gen) {
        setDiagRunning(false);
      }
    }
  }, [multiGateway, activePoolGatewayId]);

  useEffect(() => {
    void Promise.all([fetchOverview(false), fetchVps(), fetchDns()]);
    void fetchGatewayPool();
    const onHaChanged = () => {
      if (admin) void fetchGatewayPool();
    };
    window.addEventListener(HA_CHANGED_EVENT, onHaChanged);
    const poll = window.setInterval(() => {
      void fetchOverview(true);
      if (admin) void fetchGatewayPool();
    }, 15000);
    return () => {
      window.removeEventListener(HA_CHANGED_EVENT, onHaChanged);
      window.clearInterval(poll);
    };
  }, [admin, fetchOverview, fetchVps, fetchDns, fetchGatewayPool]);

  const isClientOnly =
    features?.deployment_mode === "client_only" || overview?.deployment_mode === "client_only";
  const primaryGatewayConfigured =
    features?.gateway_configured ?? overview?.gateway_configured ?? Boolean(overview?.momo_api_url);
  const gatewayConfigured =
    multiGateway && selectedGateway
      ? Boolean(selectedGateway.api_url.trim())
      : primaryGatewayConfigured;
  const gatewayActive = isGatewayRuntimeWsEligible({
    isClientOnly,
    multiGateway,
    selectedGateway,
    fallbackGatewayConfigured: primaryGatewayConfigured,
  });
  const kernelHasNotice = Boolean(
    gatewayKernel && (gatewayKernel.stale || gatewayKernel.version_mismatch_with_local)
  );
  const kernelSourceBadge = gatewayKernel
    ? formatKernelSourceBadge(gatewayKernel.source, gatewayKernel.stale)
    : null;

  const wsGatewayQuery = scopedGatewayParam
    ? `gateway_id=${encodeURIComponent(scopedGatewayParam)}`
    : "";
  const wsTargetKey = scopedGatewayParam || activePoolGatewayId || PRIMARY_GATEWAY_ID;

  // Connect /api/clash/traffic WebSocket for real-time speed + sparkline
  useEffect(() => {
    if (!gatewayActive) {
      setWsLive(false);
      return;
    }
    let ws: WebSocket | null = null;
    let retryTimer: number | null = null;
    let closedByCleanup = false;

    const connect = () => {
      if (closedByCleanup) return;
      try {
        ws = new WebSocket(buildClashWsUrl("traffic", wsGatewayQuery));
      } catch {
        return;
      }
      ws.onopen = () => {
        if (mountedRef.current) setWsLive(true);
      };
      ws.onmessage = (ev) => {
        if (!mountedRef.current) return;
        try {
          const frame = JSON.parse(ev.data) as ClashTrafficFrame;
          const next = { up: Number(frame.up || 0), down: Number(frame.down || 0) };
          setTraffic(next);
          setTrafficHistory((prev) => [...prev.slice(-(HISTORY_POINTS - 1)), next]);
        } catch {
          // ignore malformed frames
        }
      };
      ws.onclose = (event) => {
        if (!mountedRef.current || closedByCleanup) return;
        if (event.code === 1006 || event.code === 1008) void recheckSession().catch(() => {});
        setWsLive(false);
        retryTimer = window.setTimeout(connect, 3000);
      };
      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();
    return () => {
      closedByCleanup = true;
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      ws?.close();
    };
  }, [gatewayActive, wsGatewayQuery, wsTargetKey]);

  // Connect /api/clash/memory WebSocket for live memory updates
  useEffect(() => {
    if (!gatewayActive) return;
    let ws: WebSocket | null = null;
    let retryTimer: number | null = null;
    let closedByCleanup = false;

    const connect = () => {
      if (closedByCleanup) return;
      try {
        ws = new WebSocket(buildClashWsUrl("memory", wsGatewayQuery));
      } catch {
        return;
      }
      ws.onmessage = (ev) => {
        if (!mountedRef.current) return;
        try {
          const frame = JSON.parse(ev.data) as ClashMemoryFrame;
          // sing-box emits {inuse:0} on the very first frame; ignore 0
          if (typeof frame.inuse === "number" && frame.inuse > 0) {
            setMemoryBytes(frame.inuse);
          }
        } catch {
          // ignore
        }
      };
      ws.onclose = () => {
        if (!closedByCleanup && mountedRef.current) {
          retryTimer = window.setTimeout(connect, 5000);
        }
      };
      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();
    return () => {
      closedByCleanup = true;
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      ws?.close();
    };
  }, [gatewayActive, wsGatewayQuery, wsTargetKey]);

  const handleSelectMember = async (group: RuntimeGroup, target: string) => {
    if (!group.selectable || group.now === target) return;
    setSwitchingGroup(group.name);
    try {
      await api.selectClashProxy(group.name, target);
      flash("ok", `已临时切换「${formatOverviewTargetName(group.name)}」→ ${formatOverviewTargetName(target)}`);
      await fetchOverview(true);
    } catch (ex) {
      flash("error", `切换失败：${ex instanceof Error ? ex.message : String(ex)}`);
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
      const res = await api.testProxyDelays(names, undefined, undefined, scopedGatewayParam);
      const okCount = Object.values(res.results).filter((r) => r.delay_ms !== null).length;
      flash("ok", `「${formatOverviewTargetName(group.name)}」测速完成（${okCount}/${names.length} 可达）`);
      await fetchOverview(true);
    } catch (ex) {
      flash("error", `测速失败：${ex instanceof Error ? ex.message : String(ex)}`);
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
      const res = await api.testProxyDelays(leafNames, undefined, undefined, scopedGatewayParam);
      const okCount = Object.values(res.results).filter((r) => r.delay_ms !== null).length;
      flash("ok", `全量节点测速完成（${okCount}/${leafNames.length} 可达）`);
      await fetchOverview(true);
    } catch (ex) {
      flash("error", `全量测速失败：${ex instanceof Error ? ex.message : String(ex)}`);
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
      flash("error", `刷新 VPS 配额失败：${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      if (mountedRef.current) {
        setRefreshingVpsId(null);
        setRefreshingAllVps(false);
      }
    }
  };

  const groupsByName = useMemo(
    () => new Map(overview?.groups.map((group) => [group.name, group])),
    [overview]
  );
  const getMember = (name: string) => overview?.proxies[name] ?? groupsByName.get(name);
  const getMemberDelay = (name: string) => getMember(name)?.delay ?? null;

  const globalGroup = modeControl.mode === "global" ? groupsByName.get("GLOBAL") : undefined;
  const sceneGroups = useMemo(
    () => (overview?.groups || []).filter((g) => g.name !== "GLOBAL" && g.category === "scene"),
    [overview]
  );
  const regionGroups = useMemo(
    () => (overview?.groups || []).filter((g) => g.name !== "GLOBAL" && g.category === "region"),
    [overview]
  );
  const utilityGroups = useMemo(
    () => (overview?.groups || []).filter((g) => g.name !== "GLOBAL" && g.category === "utility"),
    [overview]
  );

  // 复用后端从已发布 live 策略透传的图标配置与原名映射，兼容 Clash 端已剥离前缀 Emoji 的运行时组名。
  const liveIconsCfg = overview?.group_icons;
  const stripEmojiEnabled = liveIconsCfg?.strip_emoji === true;

  const strippedSystemGroupMap = useMemo(() => {
    const map = new Map<string, string>();
    const leaves = overview?.proxies || {};
    for (const sysName of systemGroups) {
      const stripped = stripLeadingGroupEmoji(sysName);
      if (stripped && stripped !== sysName && !Object.prototype.hasOwnProperty.call(leaves, stripped)) {
        map.set(stripped, sysName);
      }
    }
    return map;
  }, [overview]);

  const groupsByStrippedName = useMemo(() => {
    const map = new Map<string, RuntimeGroup>();
    const leaves = overview?.proxies || {};
    for (const grp of overview?.groups || []) {
      const stripped = stripLeadingGroupEmoji(grp.name);
      if (
        stripped &&
        stripped !== grp.name &&
        !groupsByName.has(stripped) &&
        !Object.prototype.hasOwnProperty.call(leaves, stripped) &&
        !map.has(stripped)
      ) {
        map.set(stripped, grp);
      }
      if (
        grp.policy_name &&
        !groupsByName.has(grp.policy_name) &&
        !Object.prototype.hasOwnProperty.call(leaves, grp.policy_name) &&
        !map.has(grp.policy_name)
      ) {
        map.set(grp.policy_name, grp);
      }
    }
    return map;
  }, [overview, groupsByName]);

  // 与导出层一致的重名碰撞保护：若剥离前缀 Emoji 后的名称已被现有其他策略组、节点或前序组占用，则保留原名 Emoji。
  const allowedStripGroupNames = useMemo(() => {
    const allowed = new Set<string>();
    if (!stripEmojiEnabled) return allowed;
    const taken = new Set<string>([
      "DIRECT",
      "REJECT",
      "REJECT-DROP",
      "REJECT-TINYGIF",
      "REJECT-NO-DROP",
      "COMPATIBLE",
      "PASS",
      "GLOBAL",
    ]);
    for (const leafName of Object.keys(overview?.proxies || {})) {
      taken.add(leafName);
    }
    for (const grp of overview?.groups || []) {
      taken.add(grp.name);
    }
    const candidates = [
      ...(overview?.groups || []).map((g) => g.name),
      ...systemGroups,
    ];
    for (const orig of candidates) {
      if (!orig || allowed.has(orig)) continue;
      const stripped = stripLeadingGroupEmoji(orig);
      if (!stripped || stripped === orig || taken.has(stripped)) continue;
      taken.add(stripped);
      allowed.add(orig);
    }
    return allowed;
  }, [overview, stripEmojiEnabled]);

  const resolveGroupIconByName = useCallback(
    (name: string, fallbackCategory?: RuntimeGroup["category"]): string => {
      if (!name) return "";
      const grp = groupsByName.get(name) ?? groupsByStrippedName.get(name);
      const canonicalName = grp?.policy_name || strippedSystemGroupMap.get(name) || name;
      const category = grp?.category ?? fallbackCategory;
      const kind: GroupKind = category === "region" ? "region" : "service";
      return iconStatus({
        name: canonicalName,
        kind,
        icon: grp?.icon,
        config: liveIconsCfg,
      }).clashIcon;
    },
    [groupsByName, groupsByStrippedName, strippedSystemGroupMap, liveIconsCfg]
  );

  const resolveRuntimeGroupIcon = useCallback(
    (g: RuntimeGroup): string => {
      const canonicalName = g.policy_name || strippedSystemGroupMap.get(g.name) || g.name;
      const kind: GroupKind = g.category === "region" ? "region" : "service";
      return iconStatus({
        name: canonicalName,
        kind,
        icon: g.icon,
        config: liveIconsCfg,
      }).clashIcon;
    },
    [strippedSystemGroupMap, liveIconsCfg]
  );

  // 仅对已知策略组（含内置系统组及其剥离名）在开启 strip_emoji、无重名碰撞且 Clash 端配备有效图标时剥离前缀 Emoji，保留真实代理节点的国旗。
  const formatOverviewTargetName = useCallback(
    (name: string): string => {
      if (!name) return name;
      const isGroup =
        groupsByName.has(name) ||
        groupsByStrippedName.has(name) ||
        systemGroups.includes(name) ||
        strippedSystemGroupMap.has(name);
      if (!isGroup) return name;
      return formatGroupDisplayName(
        name,
        Boolean(resolveGroupIconByName(name)),
        stripEmojiEnabled && allowedStripGroupNames.has(name)
      );
    },
    [
      groupsByName,
      groupsByStrippedName,
      strippedSystemGroupMap,
      resolveGroupIconByName,
      stripEmojiEnabled,
      allowedStripGroupNames,
    ]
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

  const gq = globalGroupQuery.trim().toLowerCase();
  const matchesMember = (name: string) => name.toLowerCase().includes(gq);
  const isGroupExpanded = (g: RuntimeGroup) =>
    gq
      ? searchExpansion[g.name] ?? (expandedGroups[g.name] || g.all.some(matchesMember))
      : !!expandedGroups[g.name];

  const changeExpansion = (groups: RuntimeGroup[], open: boolean) => {
    const update = gq ? setSearchExpansion : setExpandedGroups;
    update((prev) => ({ ...prev, ...Object.fromEntries(groups.map((g) => [g.name, open])) }));
    // Keep the filtered list height stable until the closing animation finishes.
    if (open) {
      setGroupMemberQueries((prev) => {
        const next = { ...prev };
        for (const g of groups) delete next[g.name];
        return next;
      });
    }
  };

  const renderGroupCard = (g: RuntimeGroup) => {
    const hasTestableMembers = g.all.some(isTestableMember);
    const isTesting = Boolean(testingDelays[g.name]) || (testingAll && hasTestableMembers);
    const isSwitching = switchingGroup === g.name;
    const effectiveExpanded = isGroupExpanded(g);
    const aliveCount = g.all.filter((name) => {
      const member = getMember(name);
      return isTestableMember(name) && member && (member.delay !== null || member.alive);
    }).length;
    const showMemberSearch = g.all.length > 12;
    const memberQuery = showMemberSearch && groupMemberQueries[g.name]?.trim().toLowerCase();
    const filteredMembers = memberQuery
      ? g.all.filter((m) => m.toLowerCase().includes(memberQuery))
      : g.all;

    // Keep global matches in view even when the member list scrolls.
    const displayedMembers = gq && effectiveExpanded && !memberQuery
      ? [...g.all.filter(matchesMember), ...g.all.filter((m) => !matchesMember(m))]
      : filteredMembers;

    const renderDot = (member: string) => {
      const delay = getMemberDelay(member);
      const active = member === g.now;
      const memberLabel = formatOverviewTargetName(member);
      const title = memberLabel + (delay !== null ? ` · ${delay}ms` : "");
      const style = { background: LATENCY_COLORS[classifyLatencyBucket(delay)] };
      const dot = "w-3 h-3 rounded-full inline-flex items-center justify-center";
      const center = active && <span className="w-[5px] h-[5px] rounded-full bg-white" />;
      if (!g.selectable || isSwitching) {
        return <span key={member} title={title} className={dot} style={style}>{center}</span>;
      }
      return (
        <button
          key={member}
          type="button"
          className={`${dot} cursor-pointer motion-safe:transition-transform duration-150 motion-safe:hover:scale-125`}
          style={style}
          title={`${title}（点击切换）`}
          aria-label={title}
          aria-pressed={active}
          onClick={(e) => {
            e.stopPropagation();
            void handleSelectMember(g, member);
          }}
        >
          {center}
        </button>
      );
    };

    const renderMemberButton = (member: string) => {
      const active = g.now === member;
      const d = getMemberDelay(member);
      const testable = isTestableMember(member);
      const memberLabel = formatOverviewTargetName(member);
      const groupTypeText = formatRuntimeGroupTypeLabel(g.type, g.policy_type);
      return (
        <button
          key={member}
          type="button"
          disabled={!g.selectable || isSwitching}
          onClick={(e) => {
            e.stopPropagation();
            void handleSelectMember(g, member);
          }}
          data-active={active ? "true" : "false"}
          className="pg-member-btn inline-flex items-center gap-1 px-2 h-[28px] rounded-lg font-sans text-[11px] leading-none"
          style={{
            background: active ? "var(--accent)" : "var(--surface-1)",
            color: active ? "#ffffff" : "var(--text-primary)",
            border: `1px solid ${active ? "var(--accent)" : "var(--border)"}`,
            fontWeight: active ? 600 : 400,
            cursor: g.selectable ? "pointer" : "default",
            opacity: isSwitching && !active ? 0.65 : 1,
          }}
          title={g.selectable ? `临时切换至 ${memberLabel}` : `${groupTypeText} 自动选择`}
        >
          <span className="inline-block truncate max-w-[140px] 2xl:max-w-[200px] leading-none">{memberLabel}</span>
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
                className="inline-flex items-center justify-end leading-none min-w-[28px] tabular-nums transition-colors duration-300"
                style={{ color: active ? "rgba(255,255,255,0.88)" : delayColor(d) }}
              >
                {d}ms
              </span>
            )
          )}
        </button>
      );
    };

    const groupIconUrl = resolveRuntimeGroupIcon(g);
    const displayName = formatGroupDisplayName(
      g.name,
      Boolean(groupIconUrl),
      stripEmojiEnabled && allowedStripGroupNames.has(g.name)
    );
    const groupTypeLabel = formatRuntimeGroupTypeLabel(g.type, g.policy_type);
    const fallbackBadge = formatFallbackBadge(g.fallback);
    const isResumingFallback = resumingFallbackGroup === g.name;
    const displayNow = g.now ? formatOverviewTargetName(g.now) : "-";
    const displayResolved = g.resolved_node ? formatOverviewTargetName(g.resolved_node) : "";

    return (
      <div
        key={g.name}
        {...spotlightCardHandlers}
        className="pg-spotlight-card min-w-0 rounded-xl p-3 transition-colors duration-150"
        style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
      >
        <div className="relative space-y-1.5 select-none">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 min-w-0">
              {groupIconUrl && (
                <span className="size-[18px] shrink-0 grid place-items-center pointer-events-none">
                  <GroupIconPreview url={groupIconUrl} size={18} />
                </span>
              )}
              <button
                type="button"
                aria-expanded={effectiveExpanded}
                title={displayName}
                onClick={() => changeExpansion([g], !effectiveExpanded)}
                className="font-semibold text-[13px] leading-none truncate cursor-pointer after:absolute after:inset-0"
              >
                {displayName}
              </button>
              <span
                className="shrink-0 text-[10px] tabular-nums"
                style={{ color: "var(--text-muted)" }}
                title={
                  (g.policy_type || "").trim().toLowerCase() === "smart" &&
                  (g.type || "").trim().toLowerCase() !== "smart"
                    ? `策略配置为智能选路 · 当前网关按 ${g.type} 运行`
                    : undefined
                }
              >
                {groupTypeLabel} · {aliveCount}/{g.all.length}
              </span>
              {fallbackBadge && (
                <span
                  className="shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium leading-none"
                  style={{ color: fallbackBadge.color, background: fallbackBadge.bg }}
                  title={fallbackBadge.title}
                >
                  {fallbackBadge.label}
                </span>
              )}
              {g.fallback?.mode === "manual_override" && (
                <button
                  type="button"
                  disabled={isResumingFallback || !overview?.online}
                  onClick={async (e) => {
                    e.stopPropagation();
                    setResumingFallbackGroup(g.name);
                    try {
                      await api.resumeFallbackGroup(g.fallback?.tag || g.name);
                      flash("ok", `已恢复「${displayName}」自动故障转移`);
                      await fetchOverview(true);
                    } catch (ex) {
                      flash("error", ex instanceof Error ? ex.message : String(ex));
                    } finally {
                      if (mountedRef.current) setResumingFallbackGroup(null);
                    }
                  }}
                  className="relative z-10 shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium leading-none cursor-pointer transition hover:opacity-85 disabled:opacity-50"
                  style={{ color: "var(--accent)", background: "var(--surface-1)", border: "1px solid var(--border)" }}
                  title="退出手动接管，恢复按主备顺序自动故障转移"
                >
                  {isResumingFallback ? "恢复中..." : "恢复自动"}
                </button>
              )}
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
                    className="font-sans text-[11px] font-semibold leading-none tabular-nums px-1.5 py-0.5 rounded-md transition-colors duration-300"
                    style={{ color: delayColor(g.delay), background: "var(--surface-1)" }}
                  >
                    {g.delay}ms
                  </span>
                )
              )}
              <button
                type="button"
                className="pp-btn relative !p-1"
                disabled={isTesting || !hasTestableMembers || !overview?.online}
                onClick={(e) => {
                  e.stopPropagation();
                  void handleTestGroupDelays(g);
                }}
                title={isTesting ? `正在测速 ${displayName}...` : `测速 ${displayName}`}
              >
                <Zap size={12} className={isTesting ? "animate-pulse" : ""} />
              </button>
              <ChevronRight
                size={13}
                className={`motion-safe:transition-transform duration-200 ${effectiveExpanded ? "rotate-90" : ""}`}
                style={{ color: "var(--text-muted)" }}
              />
            </div>
          </div>

          <div className="flex items-center gap-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
            <ArrowRight size={11} className="shrink-0" />
            <span className="font-medium truncate" style={{ color: "var(--text-primary)" }}>
              {displayNow}
            </span>
            {g.resolved_node && g.resolved_node !== g.now && (
              <>
                <ArrowRight size={10} style={{ color: "var(--text-muted)" }} />
                <span className="mono truncate" style={{ color: "var(--accent)" }}>
                  {displayResolved}
                </span>
              </>
            )}
          </div>
        </div>

        <SmoothCollapse open={!effectiveExpanded} className="pg-group-preview -mx-1" innerClassName="px-1">
          <div className="pt-2 pb-1">
            {g.all.length <= 16 ? (
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">{g.all.map(renderDot)}</div>
            ) : (
              <LatencyBar delays={g.all.map(getMemberDelay)} />
            )}
          </div>
        </SmoothCollapse>
        <SmoothCollapse open={effectiveExpanded} lazy={g.all.length > 24}>
          <div className="pt-2">
            <div className="space-y-2 pt-2" style={{ borderTop: "1px solid var(--grid)" }}>
              {showMemberSearch && (
                <div className="relative">
                  <Search
                    size={11}
                    className="absolute left-2 top-1/2 -translate-y-1/2 pointer-events-none"
                    style={{ color: "var(--text-muted)" }}
                  />
                  <input
                    type="text"
                    className="pp-input w-full !py-1 !pl-6 !pr-2 text-[11px]"
                    placeholder={`筛选 ${g.all.length} 个候选项...`}
                    value={groupMemberQueries[g.name] || ""}
                    onClick={(e) => e.stopPropagation()}
                    onChange={(e) =>
                      setGroupMemberQueries((prev) => ({ ...prev, [g.name]: e.target.value }))
                    }
                  />
                </div>
              )}
              <div
                key={gq}
                className={`flex flex-wrap gap-1.5 ${showMemberSearch ? "max-h-56 overflow-y-auto pr-0.5" : ""}`}
              >
                {displayedMembers.map(renderMemberButton)}
                {displayedMembers.length === 0 && (
                  <span className="text-[11px] py-1" style={{ color: "var(--text-muted)" }}>
                    无匹配候选项
                  </span>
                )}
              </div>
            </div>
          </div>
        </SmoothCollapse>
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
          {multiGateway && gatewayPool && subView === "overview" && (
            <div data-testid="overview-gateway-selector">
              <SegmentedControl<string>
                ariaLabel="选择查看网关"
                size="sm"
                value={activePoolGatewayId}
                onChange={handleSelectGateway}
                options={gatewayPool.gateways.map((gw) => ({
                  value: gw.id,
                  label: gw.name,
                  icon: (
                    <span
                      className={`pg-status-dot ${
                        !gw.enabled || gw.maintenance
                          ? "pg-status-dot-muted"
                          : gw.status.reachable
                          ? "pg-status-dot-good"
                          : "pg-status-dot-error"
                      }`}
                    />
                  ),
                }))}
              />
            </div>
          )}
          {multiGateway && subView === "overview" && isHaPairActive(haStatus, gatewayPool) && (() => {
            const badge = formatHaClusterBadge(haStatus, gatewayPool);
            const canBack = canSwitchbackToPrimary(haStatus, gatewayPool);
            const onStandby = isHaStandbyHolding(haStatus);
            return (
              <div className="inline-flex items-center gap-1.5 flex-wrap" data-testid="overview-ha-strip">
                <span
                  data-testid="overview-ha-badge"
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold whitespace-nowrap"
                  style={{ background: badge.bg, color: badge.fg }}
                  title={badge.detail}
                >
                  <span className={`pg-status-dot ${badge.dotClass}`} />
                  {badge.shortLabel}
                </span>
                {onStandby && canBack && (
                  <button
                    type="button"
                    data-testid="overview-ha-switchback-btn"
                    className="pp-btn !h-[26px] !px-2.5 !text-[11px]"
                    style={{ borderColor: "var(--accent)", color: "var(--accent)" }}
                    disabled={switchingHaBack}
                    onClick={() => void handleOverviewHaSwitchback()}
                  >
                    {switchingHaBack ? (
                      <Loader2 size={11} className="animate-spin" />
                    ) : (
                      <RotateCcw size={11} />
                    )}
                    切回主节点
                  </button>
                )}
              </div>
            );
          })()}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="pp-btn pp-btn-primary text-xs"
            disabled={diagRunning}
            onClick={() => void handleRunDiagnostics()}
          >
            <Stethoscope size={13} className={diagRunning ? "animate-pulse" : ""} />
            {diagRunning ? "体检中..." : "链路体检"}
          </button>
          <button
            className="pp-btn text-xs"
            onClick={() => void Promise.all([fetchOverview(false), fetchVps(), fetchDns(), fetchGatewayPool()])}
            disabled={refreshingOverview}
          >
            <RefreshCw size={13} className={refreshingOverview ? "animate-spin" : ""} /> 刷新
          </button>
        </div>
      </div>

      {subView === "overview" && isInspectingStandby && selectedGateway && (
        <div
          className="rounded-xl px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 text-xs"
          data-testid="overview-standby-banner"
          style={{
            background: "var(--accent-soft)",
            border: "1px solid color-mix(in srgb, var(--accent) 26%, transparent)",
          }}
        >
          <div className="flex items-center gap-2 flex-wrap min-w-0">
            <span
              className="px-1.5 py-0.5 rounded text-[10.5px] font-semibold shrink-0"
              style={{ background: "var(--accent)", color: "#ffffff" }}
            >
              备用网关视图
            </span>
            <span className="font-medium truncate" style={{ color: "var(--text-primary)" }}>
              正在查看「{selectedGateway.name}」（{maskGatewayControlEndpoint(selectedGateway.ctl_url, selectedGateway.transport)}）的实时状态、节点测速与独立链路体检
            </span>
          </div>
          <span className="text-[11px] shrink-0" style={{ color: "var(--text-secondary)" }}>
            运行模式与策略组节点切换仍同步应用至全部在线网关
          </span>
        </div>
      )}

      {subView === "logs" ? (
        <RuntimeLogsPanel />
      ) : (
        <>

      {/* Top 4 Status Tiles */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {/* Tile 1: Proxy Core Status */}
        <div
          {...spotlightCardHandlers}
          className={resolveOverviewKpiCardClassName(
            "pp-card pg-spotlight-card p-3.5 flex flex-col justify-between gap-2",
            animateEntrance
          )}
          style={{ "--stagger-idx": 0 } as React.CSSProperties}
        >
          <div className="flex items-center justify-between text-xs" style={{ color: "var(--text-secondary)" }}>
            <span className="inline-flex items-center gap-1.5 font-medium">
              <Cpu size={14} style={{ color: "var(--accent)" }} /> 代理内核状态
            </span>
            <span
              className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold"
              style={{
                background: isClientOnly
                  ? "var(--accent-soft)"
                  : !gatewayConfigured
                  ? "var(--chip)"
                  : overview?.online
                  ? "var(--good-soft)"
                  : "var(--critical-soft)",
                color: isClientOnly
                  ? "var(--accent)"
                  : !gatewayConfigured
                  ? "var(--text-muted)"
                  : overview?.online
                  ? "var(--good-ink)"
                  : "var(--critical-ink)",
              }}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  !isClientOnly && gatewayConfigured && overview?.online ? "pg-sonar-dot" : ""
                }`}
                style={{
                  background: isClientOnly
                    ? "var(--accent)"
                    : !gatewayConfigured
                    ? "var(--text-muted)"
                    : overview?.online
                    ? "var(--good)"
                    : "var(--critical)",
                }}
              />
              {loading
                ? "检测中"
                : isClientOnly
                ? "纯客户端模式"
                : !gatewayConfigured
                ? "未配置网关"
                : overview?.online
                ? "在线"
                : "离线"}
            </span>
          </div>
          <ModeSwitch control={modeControl} className="inline-flex self-start lg:hidden" />
          <div>
            <div className="flex items-center justify-between gap-2">
              <div className="text-[15px] font-semibold mono whitespace-nowrap">
                {isClientOnly
                  ? "仅多端订阅模式"
                  : !gatewayConfigured
                  ? "待配置代理网关"
                  : overview?.version || (loading ? "..." : "未连接")}
              </div>
              {gatewayKernel && (
                <button
                  type="button"
                  onClick={onGoSettings}
                  className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-[10px] mono shrink-0 cursor-pointer transition hover:opacity-85"
                  style={{
                    background: "var(--surface-2)",
                    color: "var(--text-secondary)",
                    border: "1px solid var(--border)",
                  }}
                  title={`目标渲染内核：sing-box ${gatewayKernel.effective_version}（${
                    kernelSourceBadge?.label || gatewayKernel.source
                  }）· 已解锁 ${gatewayKernel.summary.tier_c_supported}/${
                    gatewayKernel.summary.tier_c_total
                  } 项高阶特性${
                    gatewayKernel.version_mismatch_with_local
                      ? " · 与面板本地校验版本不同"
                      : ""
                  }${gatewayKernel.stale ? " · 探测缓存已过期" : ""} · 点击前往系统设置`}
                >
                  {kernelHasNotice && (
                    <span
                      className="w-1.5 h-1.5 rounded-full shrink-0"
                      style={{ background: "var(--warning)" }}
                    />
                  )}
                  <span>{gatewayKernel.effective_profile}</span>
                </button>
              )}
            </div>
            <div className="flex items-center justify-between text-xs mt-1" style={{ color: "var(--text-muted)" }}>
              <span>内存占用</span>
              <span className="mono font-medium" style={{ color: "var(--text-primary)" }}>
                {memoryBytes > 0 ? formatBytes(memoryBytes) : "-"}
              </span>
            </div>
          </div>
        </div>

        {/* Tile 2: Live Throughput + Sparkline */}
        <div
          {...spotlightCardHandlers}
          className={resolveOverviewKpiCardClassName(
            "pp-card pg-spotlight-card p-3.5 flex flex-col justify-between gap-1.5",
            animateEntrance
          )}
          style={{ "--stagger-idx": 1 } as React.CSSProperties}
        >
          <div className="flex items-center justify-between text-xs" style={{ color: "var(--text-secondary)" }}>
            <span className="inline-flex items-center gap-1.5 font-medium">
              <Activity size={14} style={{ color: "var(--good)" }} /> 实时速率
            </span>
            <span
              className="inline-flex items-center gap-1.5 text-[10px] mono font-medium"
              style={{ color: wsLive ? "var(--good-ink)" : "var(--text-muted)" }}
            >
              {wsLive ? (
                <>
                  <span className="w-1.5 h-1.5 rounded-full pg-sonar-dot" style={{ background: "var(--good)" }} />
                  LIVE
                </>
              ) : (
                "○ 连接中"
              )}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2 text-xs mono">
            <span className="inline-flex items-center gap-1 font-semibold" style={{ color: "var(--good-ink)" }}>
              <ArrowDown size={12} /> {formatSpeed(traffic.down)}
            </span>
            <span className="inline-flex items-center gap-1 font-semibold" style={{ color: "var(--accent)" }}>
              <ArrowUp size={12} /> {formatSpeed(traffic.up)}
            </span>
          </div>
          <TrafficSparkline samples={trafficHistory} />
        </div>

        {/* Tile 3: Active Connections & Session Traffic */}
        <div
          {...spotlightCardHandlers}
          className={resolveOverviewKpiCardClassName(
            "pp-card pg-spotlight-card p-3.5 flex flex-col justify-between gap-2 cursor-pointer",
            animateEntrance
          )}
          style={{ "--stagger-idx": 2 } as React.CSSProperties}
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
              {overview?.connections_count ?? 0}
            </div>
            <div className="flex items-center gap-3 text-[11px] mono mt-1" style={{ color: "var(--text-secondary)" }}>
              <span>↓ {formatBytes(overview?.download_total)}</span>
              <span>↑ {formatBytes(overview?.upload_total)}</span>
            </div>
          </div>
        </div>

        {/* Tile 4: VPS Quota Summary */}
        <div
          {...spotlightCardHandlers}
          className={resolveOverviewKpiCardClassName(
            `pp-card pg-spotlight-card p-3.5 flex flex-col justify-between gap-2 ${
              vpsSummary ? "cursor-pointer" : ""
            }`,
            animateEntrance
          )}
          style={{ "--stagger-idx": 3 } as React.CSSProperties}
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
                      {u ? `${u.used_pct}%` : vpsSummary.reasonLabel === "异常" ? "异常" : "-"}
                    </span>
                  </div>
                  {u ? (
                    <>
                      <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--surface-2)" }}>
                        <div
                          className="h-full rounded-full transition-[width] duration-300 ease-out motion-reduce:transition-none"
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
                      {feat.last_error ? `获取失败：${feat.last_error}` : "暂无配额数据，点击查看"}
                    </div>
                  )}
                </div>
              );
            })()
          ) : (
            <div className="space-y-2">
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                尚未配置 VPS 配额监控
              </div>
              <button
                className="pp-btn pp-btn-primary !py-1 !px-2.5 text-xs w-full"
                onClick={() => onGoVpsConfig(true)}
              >
                <Plus size={12} /> 配置 VPS 监控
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
          gatewayLabel={multiGateway && selectedGateway ? selectedGateway.name : undefined}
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
          {(() => {
            const dnsMode = resolveDnsViewMode(dnsConfig, dnsStatus);
            return (
              <div className="min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-sm font-semibold">
                    {dnsMode.isBuiltin
                      ? "内置 DNS 服务"
                      : dnsMode.isAdguard
                      ? "AdGuard Home DNS"
                      : "DNS 管理"}
                  </span>
                  {!dnsStatus ? (
                    <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                      检测中...
                    </span>
                  ) : dnsMode.isDisabled || !dnsStatus.configured ? (
                    <span className="pp-chip text-[10px]">
                      {dnsConfig?.dns_provider === "disabled" ? "已停用" : "未配置"}
                    </span>
                  ) : dnsStatus.reachable ? (
                    dnsMode.isBuiltin ? (
                      <span
                        className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                        style={{
                          background: dnsStatus.running ? "var(--good-soft)" : "var(--warning-soft)",
                          color: dnsStatus.running ? "var(--good-ink)" : "var(--warning-ink)",
                        }}
                      >
                        {dnsStatus.running ? "运行中" : "已停止"}
                      </span>
                    ) : (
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
                    )
                  ) : (
                    <span
                      className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                      style={{ background: "var(--critical-soft)", color: "var(--critical-ink)" }}
                    >
                      {dnsMode.isBuiltin ? "未开启" : "不可达"}
                    </span>
                  )}
                </div>
                <div className="text-xs mt-0.5 truncate" style={{ color: "var(--text-secondary)" }}>
                  {!dnsStatus || dnsMode.isDisabled || !dnsStatus.configured
                    ? "尚未启用内置 DNS 服务或外接 AdGuard Home，点击前往配置"
                    : dnsStatus.reachable
                    ? dnsMode.isBuiltin
                      ? `总查询 ${dnsStatus.num_dns_queries.toLocaleString()} 次 · 重写命中 ${(dnsStatus.num_rewritten ?? 0).toLocaleString()} 次 · 平均耗时 ${formatLatencyMs(dnsStatus.avg_processing_time_ms)} ms · 监听 ${dnsStatus.listen || ":53"}`
                      : `总查询 ${dnsStatus.num_dns_queries.toLocaleString()} 次 · 平均耗时 ${dnsStatus.avg_processing_time_ms} ms · 上游 ${dnsStatus.upstream_dns.length} 组 / 备用 ${dnsStatus.fallback_dns.length} 组`
                    : dnsMode.isBuiltin
                    ? dnsStatus.error || "内置 DNS 尚未在网关开启，点击查看开启指引"
                    : `连接异常：${dnsStatus.error || "请检查 AdGuard Home 服务状态"}`}
                </div>
              </div>
            );
          })()}
        </div>
        <span className="inline-flex items-center gap-1 text-xs font-medium shrink-0" style={{ color: "var(--accent)" }}>
          {!dnsStatus || !dnsStatus.configured ? "前往配置" : "DNS 管理"} <ArrowRight size={13} />
        </span>
      </div>

      {/* Client-Only Mode / Unconfigured Gateway Guidance OR Offline Banner */}
      {!loading && isClientOnly ? (
        <StatusBanner
          tone="info"
          title="当前运行在「仅多端订阅与外部订阅整合」模式"
          actions={
            <>
              {onGoPublish && (
                <button className="pp-btn text-xs" onClick={onGoPublish}>
                  前往预演与发布
                </button>
              )}
              {onGoSettings && (
                <button className="pp-btn pp-btn-primary text-xs" onClick={onGoSettings}>
                  前往系统设置启用网关
                </button>
              )}
            </>
          }
        >
          透明代理网关监控与策略组实时切换处于待机状态。你可以在「节点与订阅」和「预演与发布」中管理并下发 sing-box、Mihomo 与 Surge 订阅，或随时在「系统设置」中切换为网关模式。
        </StatusBanner>
      ) : !loading &&
        ((!multiGateway && features?.gateway_configured === false) ||
          (multiGateway && selectedGateway && !selectedGateway.api_url.trim()) ||
          (!gatewayConfigured && !(overview === null && Boolean(loadError)))) ? (
        <StatusBanner
          tone="warning"
          title="尚未配置代理网关 Clash API 地址"
          actions={
            onGoSettings && (
              <button className="pp-btn pp-btn-primary text-xs" onClick={onGoSettings}>
                前往系统设置
              </button>
            )
          }
        >
          前往「系统设置」填写网关地址即可启用实时监控、延迟测速与流量归因，或切换为纯客户端订阅模式。
        </StatusBanner>
      ) : (
        !loading &&
        ((overview && !overview.online) || (overview === null && Boolean(loadError))) && (
          <StatusBanner
            tone="critical"
            icon={<WifiOff size={16} />}
            title={
              overview
                ? `无法连接到网关 Clash API (${overview.momo_api_url})`
                : selectedGateway
                  ? `读取「${selectedGateway.name}」实时状态失败`
                  : "无法获取网关实时状态（网关离线或服务异常）"
            }
            actions={
              <>
                {onGoSettings && (
                  <button className="pp-btn text-xs" onClick={onGoSettings}>
                    修改网关设置
                  </button>
                )}
                <button className="pp-btn text-xs" onClick={() => void fetchOverview(false)}>
                  重新连接
                </button>
              </>
            }
          >
            {(overview?.error || loadError) && (
              <span className="mono">{overview?.error || loadError}</span>
            )}
          </StatusBanner>
        )
      )}

      {/* Scene & Region Quick Switch Section */}
      {(() => {
        const totalGroupCount = sceneGroups.length + regionGroups.length + utilityGroups.length + (globalGroup ? 1 : 0);
        const matchesGroup = (g: RuntimeGroup) =>
          !gq ||
          g.name.toLowerCase().includes(gq) ||
          g.now.toLowerCase().includes(gq) ||
          g.all.some(matchesMember);
        const visibleGlobal = globalGroup && matchesGroup(globalGroup) ? globalGroup : undefined;
        const visibleScenes = sceneGroups.filter(matchesGroup);
        const visibleRegions = regionGroups.filter(matchesGroup);
        const visibleUtilities = utilityGroups.filter(matchesGroup);
        const visibleGroups = [
          ...(visibleGlobal ? [visibleGlobal] : []),
          ...(sceneSectionOpen ? visibleScenes : []),
          ...(regionSectionOpen ? visibleRegions : []),
          ...(showUtilityGroups ? visibleUtilities : []),
        ];
        const anyExpanded = visibleGroups.some(isGroupExpanded);
        return (
      <div className="pp-card p-3.5 sm:p-4 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold m-0">策略组实时切换</h3>
            <p className="text-xs mt-0.5 m-0 inline-flex flex-wrap items-center gap-1" style={{ color: "var(--text-secondary)" }}>
              <Info size={12} style={{ color: "var(--accent)" }} />
              临时生效 · 改永久默认 →
              <button
                type="button"
                className="pg-inline-action font-medium cursor-pointer"
                style={{ color: "var(--accent)" }}
                onClick={onGoScenes}
              >
                场景与地区
              </button>
            </p>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            {(totalGroupCount > 8 || globalGroupQuery) && (
              <div className="relative">
                <Search
                  size={12}
                  className="absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  style={{ color: "var(--text-muted)" }}
                />
                <input
                  type="text"
                  className="pp-input !py-1 !pl-7 !pr-2.5 text-xs w-44"
                  placeholder="筛选策略组 / 节点..."
                  value={globalGroupQuery}
                  onChange={(e) => {
                    setGlobalGroupQuery(e.target.value);
                    setSearchExpansion({});
                    setGroupMemberQueries({});
                  }}
                />
              </div>
            )}
            {utilityGroups.length > 0 && (
              <button
                type="button"
                className="pp-btn text-xs"
                onClick={() => setShowUtilityGroups((v) => !v)}
              >
                {showUtilityGroups ? "隐藏手动/自动组" : `展开工具组 (${utilityGroups.length})`}
              </button>
            )}
            <button
              type="button"
              className="pp-btn text-xs"
              disabled={!visibleGroups.length}
              onClick={() => changeExpansion(visibleGroups, !anyExpanded)}
            >
              {anyExpanded ? "全部折叠" : "全部展开"}
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-primary text-xs"
              disabled={testingAll || !overview?.online}
              onClick={() => void handleTestAllNodes()}
            >
              {testingAll ? <Loader2 size={13} className="animate-spin" /> : <Zap size={13} />}
              {testingAll ? "测速中..." : "全部测速"}
            </button>
          </div>
        </div>

        {visibleGlobal && renderGroupCard(visibleGlobal)}

        {visibleScenes.length > 0 && (
          <div>
            <button
              type="button"
              className="inline-flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider cursor-pointer bg-transparent border-0 p-0"
              style={{ color: "var(--text-muted)" }}
              aria-expanded={sceneSectionOpen}
              onClick={() => setSceneSectionOpen((v) => !v)}
            >
              <ChevronRight
                size={12}
                className={`transition-transform duration-200 ${sceneSectionOpen ? "rotate-90" : ""}`}
              />
              <span>场景策略组 ({visibleScenes.length})</span>
            </button>
            <SmoothCollapse open={sceneSectionOpen}>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4 3xl:grid-cols-5 items-start gap-2.5 pt-2">
                {visibleScenes.map(renderGroupCard)}
              </div>
            </SmoothCollapse>
          </div>
        )}

        {visibleRegions.length > 0 && (
          <div className="pt-1">
            <button
              type="button"
              className="inline-flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider cursor-pointer bg-transparent border-0 p-0"
              style={{ color: "var(--text-muted)" }}
              aria-expanded={regionSectionOpen}
              onClick={() => setRegionSectionOpen((v) => !v)}
            >
              <ChevronRight
                size={12}
                className={`transition-transform duration-200 ${regionSectionOpen ? "rotate-90" : ""}`}
              />
              <span>地区节点组 ({visibleRegions.length})</span>
            </button>
            <SmoothCollapse open={regionSectionOpen}>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4 3xl:grid-cols-5 items-start gap-2.5 pt-2">
                {visibleRegions.map(renderGroupCard)}
              </div>
            </SmoothCollapse>
          </div>
        )}

        {visibleUtilities.length > 0 && (
          <SmoothCollapse open={showUtilityGroups} lazy>
            <div className="space-y-2 pt-1">
              <div className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
                手动与自动选择组 ({visibleUtilities.length})
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4 3xl:grid-cols-5 items-start gap-2.5">
                {visibleUtilities.map(renderGroupCard)}
              </div>
            </div>
          </SmoothCollapse>
        )}

        {gq && !visibleGlobal && visibleScenes.length === 0 && visibleRegions.length === 0 && (!showUtilityGroups || visibleUtilities.length === 0) && (
          <div className="text-xs py-4 text-center" style={{ color: "var(--text-muted)" }}>
            没有匹配「{globalGroupQuery.trim()}」的策略组或节点
          </div>
        )}

        {overview?.online && !globalGroup && sceneGroups.length === 0 && regionGroups.length === 0 && (
          <div className="text-xs py-4 text-center" style={{ color: "var(--text-muted)" }}>
            暂未读取到代理分组信息
          </div>
        )}
      </div>
        );
      })()}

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
                  className="pp-btn !py-1 !px-2.5 text-xs"
                  disabled={refreshingAllVps}
                  onClick={() => void handleRefreshVps()}
                >
                  <RefreshCw size={12} className={refreshingAllVps ? "animate-spin" : ""} /> 刷新
                </button>
              )}
              <button
                type="button"
                className="pp-btn !py-1 !px-2.5 text-xs"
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
                接入 BandwagonHost (KiwiVM)、SolusVM、阿里云 CDT API、哪吒探针或 DStatus 探针，实时追踪每月计费流量（自动计入倍率）、重置倒计时与超限预警。
              </div>
              <button className="pp-btn pp-btn-primary text-xs" onClick={() => onGoVpsConfig(true)}>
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
                          <span className="pp-chip text-[10px]">{VPS_PROVIDER_LABELS[m.provider] ?? m.provider}</span>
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
                        className="pp-btn !p-1 shrink-0"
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
                            className="h-full rounded-full transition-[width] duration-300 ease-out motion-reduce:transition-none"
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
                        {m.last_error ? `获取失败：${m.last_error}` : "暂无配额数据，点击右侧刷新"}
                      </div>
                    )}

                    {u && m.last_error && (
                      <div className="text-[10px] inline-flex items-center gap-1" style={{ color: "var(--warning-ink)" }}>
                        <AlertTriangle size={11} className="shrink-0" />
                        <span>最近刷新失败（保留上次缓存）：{m.last_error}</span>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
        )}

        {/* Gateway Runtime / Failover Logs Card */}
        {(() => {
          const rawLogs = overview?.failover_logs || [];
          const isNativeLogs =
            gatewayKernel?.driver === "native_agent" ||
            features?.gateway_driver === "native_agent" ||
            rawLogs.some((e) => /\b(INFO|DEBUG|WARN|ERROR|FATAL)\b/.test(e.message));
          const displayLogs = rawLogs
            .map((entry) => {
              const formatted = formatGatewayLogDisplay(entry.message, entry.timestamp);
              const warnOrErr = isGatewayWarnOrError(formatted.message, entry.level);
              return { entry, formatted, warnOrErr };
            })
            .filter((item) => logFilter === "all" || item.warnOrErr);

          return (
            <div className="pp-card p-3.5 sm:p-4 space-y-3 flex flex-col">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold m-0 inline-flex items-center gap-1.5">
                  {isNativeLogs ? (
                    <>
                      <ScrollText size={15} style={{ color: "var(--accent)" }} /> 网关运行日志
                    </>
                  ) : (
                    <>
                      <AlertTriangle size={15} style={{ color: "var(--warning)" }} /> 网关故障切换日志
                    </>
                  )}
                </h3>
                <div className="flex items-center gap-2 flex-wrap">
                  {isNativeLogs && (
                    <div
                      className="inline-flex items-center p-0.5 rounded-lg text-[11px]"
                      style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                    >
                      <button
                        type="button"
                        onClick={() => setLogFilter("all")}
                        className="px-2 py-0.5 rounded-md cursor-pointer transition"
                        style={{
                          background: logFilter === "all" ? "var(--surface-1)" : "transparent",
                          color: logFilter === "all" ? "var(--text-primary)" : "var(--text-secondary)",
                          fontWeight: logFilter === "all" ? 600 : 400,
                        }}
                      >
                        全部
                      </button>
                      <button
                        type="button"
                        onClick={() => setLogFilter("warn")}
                        className="px-2 py-0.5 rounded-md cursor-pointer transition"
                        style={{
                          background: logFilter === "warn" ? "var(--surface-1)" : "transparent",
                          color: logFilter === "warn" ? "var(--warning-ink)" : "var(--text-secondary)",
                          fontWeight: logFilter === "warn" ? 600 : 400,
                        }}
                      >
                        仅告警与错误
                      </button>
                    </div>
                  )}
                  <button
                    type="button"
                    className="pp-btn !py-1 !px-2.5 text-xs"
                    disabled={refreshingOverview}
                    onClick={() => void fetchOverview(false)}
                  >
                    <RefreshCw size={12} className={refreshingOverview ? "animate-spin" : ""} /> 刷新
                  </button>
                </div>
              </div>

              {displayLogs.length > 0 ? (
                <div className="space-y-1.5 max-h-[360px] overflow-y-auto pr-1">
                  {displayLogs.slice(0, 20).map(({ entry, formatted, warnOrErr }, idx) => {
                    const isErr = /\b(ERROR|FATAL|PANIC)\b/i.test(formatted.message) || entry.level === "down";
                    const badgeStyle =
                      entry.level === "up"
                        ? { bg: "var(--good-soft)", fg: "var(--good-ink)", label: "UP" }
                        : isErr
                        ? { bg: "var(--critical-soft)", fg: "var(--critical-ink)", label: entry.level === "down" ? "DOWN" : "错误" }
                        : warnOrErr
                        ? { bg: "var(--warning-soft)", fg: "var(--warning-ink)", label: "告警" }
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
                          <div className="break-all leading-snug">{formatted.message}</div>
                          {formatted.time && (
                            <div className="mono text-[10px] mt-0.5 tabular-nums" style={{ color: "var(--text-muted)" }}>
                              {formatted.time}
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
                  <div>
                    {rawLogs.length > 0 && logFilter === "warn"
                      ? "近期日志中无告警或错误记录"
                      : isNativeLogs
                      ? "暂无近期网关运行日志"
                      : "暂无近期网关故障切换事件（或未启用网关 SSH 日志采集）"}
                  </div>
                </div>
              )}
            </div>
          );
        })()}
      </div>
        </>
      )}
    </div>
  );
}
