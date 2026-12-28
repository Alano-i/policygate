import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Box,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Copy,
  Loader2,
  Lock,
  PanelRight,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Rows3,
  Search,
  Trash2,
  X,
} from "lucide-react";
import { validDeviceIP } from "../utils/deviceCenter";
import { api, recheckSession } from "../api/client";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ConnectionInspectorDrawer } from "../components/ConnectionInspectorDrawer";
import { DeviceIcon } from "../components/DeviceIcon";
import { SmoothCollapse, SmoothCollapseRow } from "../components/SmoothCollapse";
import { useToast } from "../components/ToastProvider";
import type {
  ClashConnectionItem,
  ClashConnectionsSnapshot,
  ConnectionEnrichmentItem,
} from "../types";
import {
  DEFAULT_CONNECTION_SORT,
  DEVICES_REFRESH_MS,
  ENRICH_BATCH_LIMIT,
  ENRICH_DEBOUNCE_MS,
  ENRICH_POLL_MS,
  MAX_VISIBLE_SOURCE_CHIPS,
  aggregateSourcePills,
  captureDisconnected,
  describeConnection,
  enrichHistory,
  filterConnections,
  formatClockTime,
  formatConnectionDuration,
  fromClosedConnection,
  mergeHistory,
  type HistoryConnection,
  computeAggregateSpeeds,
  encodeSortOption,
  findUnenrichedConnectionIds,
  formatDeviceSourceLabel,
  formatExactTimestamp,
  formatFiveTuple,
  getColumnAriaSort,
  learnIpDevicesFromEnrichment,
  loadDetailModePreference,
  parseSortOption,
  pruneAndMergeEnrichment,
  reconcileDrawerSelection,
  reconcileIpDeviceMapFromDevices,
  resolveRenderedConnections,
  saveDetailModePreference,
  shouldAutoFreezeInline,
  sortConnections,
  toggleConnectionSort,
  toggleTrafficColumnSort,
  transitionInlineFreezeState,
  type ConnectionDetailMode,
  type ConnectionSortState,
  type DrawerSelectionState,
  type EnrichedConn,
  type ExitKind,
  type InlineFreezeState,
  type IpDeviceMap,
  type ParsedRule,
  type SortDirection,
  type SplitChain,
  type TrafficTypeFilter,
} from "../utils/connectionHelpers";
import {
  buildClashWsUrl,
  formatBytes,
  formatSpeed,
} from "../utils/format";
import { copyToClipboard } from "../utils/settingsMeta";
import { getSafeLocalStorage } from "../utils/startup";
import { sliceWithPinnedItem } from "../utils/uiHelpers";

interface ConnectionsProps {
  initialSearch?: string;
  onAddRule: (domainOrIp: string) => void;
}

const EMPTY_DRAWER_STATE: DrawerSelectionState<EnrichedConn> = {
  selectedId: null,
  snapshot: null,
  closedAt: null,
  isLive: false,
};

const EMPTY_INLINE_FREEZE_STATE: InlineFreezeState<EnrichedConn> = {
  expandedId: null,
  frozenRows: null,
};

function readInitialDetailMode(): ConnectionDetailMode {
  return loadDetailModePreference(getSafeLocalStorage());
}

function SortIndicator({
  active,
  dir,
}: {
  active: boolean;
  dir: SortDirection;
}) {
  return (
    <span className="pg-conn-sort-icon" aria-hidden="true">
      {active ? (
        dir === "asc" ? (
          <ArrowUp size={11} />
        ) : (
          <ArrowDown size={11} />
        )
      ) : (
        <ArrowUpDown size={11} />
      )}
    </span>
  );
}

function exitPillStyle(kind: ExitKind): React.CSSProperties {
  if (kind === "direct") {
    return {
      background: "var(--good-soft)",
      color: "var(--good-ink)",
      border: "1px solid color-mix(in srgb, var(--good) 24%, transparent)",
    };
  }
  if (kind === "reject") {
    return {
      background: "var(--critical-soft)",
      color: "var(--critical-ink)",
      border: "1px solid color-mix(in srgb, var(--critical) 26%, transparent)",
    };
  }
  return {
    background: "var(--accent-soft)",
    color: "var(--accent)",
    border: "1px solid color-mix(in srgb, var(--accent) 24%, transparent)",
  };
}

function RuleCell({
  parsed,
  rawTitle,
  layout,
}: {
  parsed: ParsedRule;
  rawTitle: string;
  layout: "stacked" | "inline";
}) {
  if (parsed.isFinal) {
    return (
      <div className={layout === "inline" ? "inline-flex items-center" : "min-w-0"} title={rawTitle}>
        <span
          className="inline-block px-1.5 py-0.5 rounded text-[10px] font-semibold mono leading-tight"
          style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
        >
          final
        </span>
      </div>
    );
  }

  if (parsed.kind) {
    if (layout === "inline") {
      return (
        <div className="inline-flex items-center gap-1 min-w-0 max-w-full" title={rawTitle}>
          <span
            className="px-1 py-0 rounded text-[9px] uppercase mono leading-[14px] shrink-0"
            style={{ background: "var(--chip)", color: "var(--text-muted)" }}
          >
            {parsed.kind}
          </span>
          <span
            className="mono text-[11px] font-medium leading-snug [overflow-wrap:anywhere]"
            style={{ color: "var(--text-primary)" }}
          >
            {parsed.value}
          </span>
        </div>
      );
    }

    return (
      <div className="flex flex-col items-start gap-0.5 min-w-0" title={rawTitle}>
        <span
          className="px-1 py-0 rounded text-[9px] uppercase mono leading-[14px]"
          style={{ background: "var(--chip)", color: "var(--text-muted)" }}
        >
          {parsed.kind}
        </span>
        <div
          className="mono text-[11px] font-medium leading-snug [overflow-wrap:anywhere] max-w-full"
          style={{ color: "var(--text-primary)" }}
        >
          {parsed.value}
        </div>
      </div>
    );
  }

  return (
    <div
      className={`${
        layout === "inline" ? "inline-block max-w-full" : "min-w-0"
      } mono text-[11px] font-medium leading-snug [overflow-wrap:anywhere]`}
      style={{ color: "var(--text-primary)" }}
      title={rawTitle}
    >
      {parsed.value}
    </div>
  );
}

function ChainCell({ split, compact = false }: { split: SplitChain; compact?: boolean }) {
  if (!split.exitNode) {
    return (
      <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
        -
      </span>
    );
  }

  const fullTitle = split.fullPath.join(" › ");

  return (
    <div className="min-w-0" title={fullTitle}>
      <div className="flex items-center min-w-0">
        <span
          className={`inline-flex items-center rounded-md font-semibold max-w-full min-w-0 ${
            compact ? "px-1.5 py-0 text-[10.5px] leading-[18px]" : "px-2 py-0.5 text-[11px] leading-tight"
          }`}
          style={exitPillStyle(split.exitKind)}
        >
          <span className="truncate">{split.exitNode}</span>
        </span>
      </div>
      {split.breadcrumbs.length > 0 && (
        <div
          className="text-[11px] leading-tight mt-0.5 truncate"
          style={{ color: "var(--text-muted)" }}
        >
          {split.breadcrumbs.map((hop, idx) => (
            <React.Fragment key={`${hop}-${idx}`}>
              <span>{hop}</span>
              {idx < split.breadcrumbs.length - 1 && (
                <span className="mx-1 opacity-60" aria-hidden="true">
                  ›
                </span>
              )}
            </React.Fragment>
          ))}
        </div>
      )}
    </div>
  );
}

function ConnectionDetailPanel({
  conn,
  closing,
  closedInBackground = false,
  onCopy,
  onAddRule,
  onCloseOne,
}: {
  conn: EnrichedConn;
  closing: boolean;
  closedInBackground?: boolean;
  onCopy: (text: string, label: string) => void;
  onAddRule: (target: string) => void;
  onCloseOne: (id: string) => void;
}) {
  const addTarget = (conn.metadata?.host || conn.metadata?.destinationIP || "").trim();
  const fiveTuple = formatFiveTuple(conn.metadata);
  const srcTag = formatDeviceSourceLabel(conn.deviceSource);
  const extraMeta = [
    conn.metadata?.type ? `入站：${conn.metadata.type}` : "",
    conn.metadata?.dnsMode ? `DNS：${conn.metadata.dnsMode}` : "",
    conn.metadata?.processPath ? `进程：${conn.metadata.processPath}` : "",
  ].filter(Boolean);

  return (
    <div className="px-3.5 py-2.5">
      <div
        className="rounded-xl p-3.5 space-y-3 text-[11px]"
        style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
      >
        {/* Top target + quick actions */}
        <div
          className="flex flex-wrap items-start justify-between gap-2 pb-2.5"
          style={{ borderBottom: "1px solid var(--grid)" }}
        >
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex items-center gap-1.5 flex-wrap">
              <span className={`pg-proto-badge pg-proto-${conn.protocol.kind}`}>
                {conn.protocol.label}
              </span>
              <span
                className="mono font-semibold text-xs break-all"
                style={{ color: "var(--text-primary)" }}
              >
                {conn.targetHost}
              </span>
              {conn.metadata?.destinationPort && (
                <span className="mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                  :{conn.metadata.destinationPort}
                </span>
              )}
              {closedInBackground && (
                <span
                  className="inline-flex items-center gap-1 px-1.5 py-0 rounded-full text-[10px] font-medium"
                  style={{
                    background: "var(--surface-2)",
                    color: "var(--text-secondary)",
                    border: "1px solid var(--border)",
                  }}
                >
                  <span
                    className="w-1.5 h-1.5 rounded-full"
                    style={{ background: "var(--text-muted)" }}
                  />
                  后台已断开
                </span>
              )}
            </div>
            <div className="mono text-[11px] tabular-nums break-all" style={{ color: "var(--text-secondary)" }}>
              {fiveTuple}
            </div>
          </div>

          <div className="flex items-center gap-1.5 flex-wrap shrink-0">
            {addTarget && (
              <button
                type="button"
                className="pp-btn !py-1 !px-2 text-[11px]"
                onClick={() => onCopy(addTarget, conn.metadata?.host ? "域名" : "目标地址")}
              >
                <Copy size={11} /> {conn.metadata?.host ? "复制域名" : "复制目标"}
              </button>
            )}
            {addTarget && (
              <button
                type="button"
                className="pp-btn pp-btn-primary !py-1 !px-2 text-[11px]"
                onClick={() => onAddRule(addTarget)}
              >
                <Plus size={11} /> 加入分流规则
              </button>
            )}
            {conn.closedAt == null && <span
              className="inline-flex"
              title={closedInBackground ? "连接已在后台断开" : "断开此连接"}
            >
              <button
                type="button"
                className="pp-btn pp-btn-danger !py-1 !px-2 text-[11px]"
                disabled={closing || closedInBackground}
                title={closedInBackground ? "连接已在后台断开" : "断开此连接"}
                onClick={() => onCloseOne(conn.id)}
              >
                {closing ? <Loader2 size={11} className="animate-spin" /> : <X size={11} />}
                断开连接
              </button>
            </span>}
          </div>
        </div>

        {/* Structured metadata grid */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-5 gap-y-2">
          <div className="space-y-0.5 min-w-0">
            <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
              源设备 / 容器
            </div>
            <div className="flex items-center gap-1.5 flex-wrap">
              {conn.isContainer ? (
                <span
                  className="inline-flex items-center gap-1.5 font-semibold"
                  style={{ color: "var(--text-primary)" }}
                >
                  <DeviceIcon
                    iconUrl={conn.containerIconUrl}
                    alt=""
                    size={22}
                    fallback={<Box size={12} style={{ color: "var(--accent)" }} />}
                  />
                  <span className="break-all">
                    {conn.containerHost} · {conn.containerName}
                  </span>
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 min-w-0">
                  <DeviceIcon iconUrl={conn.deviceIconUrl} alt="" size={22} />
                  <span className="font-medium break-all" style={{ color: "var(--text-primary)" }}>
                    {conn.deviceName}
                  </span>
                </span>
              )}
              {srcTag && (
                <span
                  className="px-1.5 py-0 rounded text-[10px]"
                  style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                >
                  {srcTag}
                </span>
              )}
              {conn.isContainer && conn.containerMode && (
                <span
                  className="px-1.5 py-0 rounded text-[10px] mono"
                  style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                >
                  {conn.containerMode}
                </span>
              )}
            </div>
            <div className="mono text-[10.5px] tabular-nums" style={{ color: "var(--text-muted)" }}>
              {conn.sourceIp || "-"}
              {conn.isContainer && conn.deviceName && conn.deviceName !== conn.sourceIp
                ? ` · 宿主机 ${conn.deviceName}`
                : ""}
            </div>
          </div>

          <div className="space-y-0.5 min-w-0">
            <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
              命中规则与载荷
            </div>
            <div
              className="mono font-medium break-all"
              style={{ color: "var(--text-primary)" }}
            >
              {conn.rawRuleTitle}
            </div>
            {extraMeta.length > 0 && (
              <div className="mono text-[10.5px] break-all" style={{ color: "var(--text-muted)" }}>
                {extraMeta.join(" · ")}
              </div>
            )}
          </div>

          <div className="space-y-0.5 min-w-0">
            <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
              {conn.closedAt != null ? "断开时间与累计流量" : "建立时间与实时流量"}
            </div>
            <div className="mono tabular-nums" style={{ color: "var(--text-primary)" }}>
              {formatExactTimestamp(conn.closedAt ?? conn.start)}{" "}
              <span style={{ color: "var(--text-muted)" }}>
                ({formatConnectionDuration(conn.start, conn.closedAt)})
              </span>
            </div>
            <div className="mono tabular-nums flex items-center gap-2.5 flex-wrap text-[10.5px]">
              <span style={{ color: "var(--good-ink)" }}>
                ↓ {formatBytes(conn.download)}
                {conn.downSpeed > 0 ? ` (${formatSpeed(conn.downSpeed)})` : ""}
              </span>
              <span style={{ color: "var(--accent)" }}>
                ↑ {formatBytes(conn.upload)}
                {conn.upSpeed > 0 ? ` (${formatSpeed(conn.upSpeed)})` : ""}
              </span>
            </div>
          </div>
        </div>

        {/* Full routing chain hops */}
        {conn.chainSplit.fullPath.length > 0 && (
          <div className="space-y-1 pt-1" style={{ borderTop: "1px solid var(--grid)" }}>
            <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
              完整代理链路（{conn.chainSplit.fullPath.length} 跳）
            </div>
            <div className="flex items-center gap-1 flex-wrap">
              {conn.chainSplit.fullPath.map((hop, idx) => {
                const isExit = idx === conn.chainSplit.fullPath.length - 1;
                return (
                  <React.Fragment key={`${hop}-${idx}`}>
                    {idx > 0 && (
                      <span className="text-[11px] opacity-60" style={{ color: "var(--text-muted)" }}>
                        ›
                      </span>
                    )}
                    <span
                      className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] ${
                        isExit ? "font-semibold" : "font-medium"
                      }`}
                      style={
                        isExit
                          ? exitPillStyle(conn.chainSplit.exitKind)
                          : {
                              background: "var(--surface-2)",
                              color: "var(--text-secondary)",
                              border: "1px solid var(--border)",
                            }
                      }
                    >
                      {hop}
                    </span>
                  </React.Fragment>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export function Connections({ onAddRule, initialSearch = "" }: ConnectionsProps) {
  const [snapshot, setSnapshot] = useState<ClashConnectionsSnapshot | null>(null);
  const [showHistory, setShowHistory] = useState(false);
  const [history, setHistory] = useState<HistoryConnection[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearing, setClearing] = useState(false);
  const historyRequest = useRef(0);
  const observed = useRef<ClashConnectionItem[]>([]);
  const [paused, setPaused] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [search, setSearch] = useState(initialSearch);
  const [trafficType, setTrafficType] = useState<TrafficTypeFilter>("all");
  const [sourceFilter, setSourceFilter] = useState<string>("ALL");
  const [showAllSources, setShowAllSources] = useState(false);
  const [activeSort, setActiveSort] = useState<ConnectionSortState>(DEFAULT_CONNECTION_SORT);
  const [historySort, setHistorySort] = useState<ConnectionSortState>({ key: "closed", dir: "desc" });
  const sort = showHistory ? historySort : activeSort;
  const setSort = showHistory ? setHistorySort : setActiveSort;
  const [detailMode, setDetailMode] = useState<ConnectionDetailMode>(readInitialDetailMode);
  const [drawerState, setDrawerState] =
    useState<DrawerSelectionState<EnrichedConn>>(EMPTY_DRAWER_STATE);
  const [inlineState, setInlineState] =
    useState<InlineFreezeState<EnrichedConn>>(EMPTY_INLINE_FREEZE_STATE);
  const [closingId, setClosingId] = useState<string | null>(null);
  const [confirmCloseAll, setConfirmCloseAll] = useState(false);
  const [closingAll, setClosingAll] = useState(false);
  const { flash } = useToast();

  const [enrichmentMap, setEnrichmentMap] = useState<Record<string, ConnectionEnrichmentItem>>({});
  const [ipDeviceMap, setIpDeviceMap] = useState<IpDeviceMap>({});

  // Track previous byte counters for live per-connection speed computation
  const prevBytesRef = useRef<Map<string, { dl: number; ul: number; ts: number }>>(new Map());
  const [speeds, setSpeeds] = useState<Map<string, { down: number; up: number }>>(new Map());

  const pausedRef = useRef(paused);
  pausedRef.current = paused;
  const latestConnsRef = useRef<ClashConnectionItem[]>([]);
  const enrichmentMapRef = useRef<Record<string, ConnectionEnrichmentItem>>({});
  const enrichInFlightRef = useRef(false);
  const inFlightIdsRef = useRef<Set<string>>(new Set());
  const pendingEnrichRef = useRef(false);
  const debounceTimerRef = useRef<number | null>(null);
  const scheduleDebouncedEnrichRef = useRef<() => void>(() => {});

  const loadHistory = useCallback(async (silent = false) => {
    const request = ++historyRequest.current;
    setRefreshing(true);
    try {
      const data = await api.getClosedConnections();
      if (request !== historyRequest.current) return;
      const incoming = data.connections.map(fromClosedConnection);
      setHistory((prev) => mergeHistory(prev, incoming));
    } catch (error) {
      if (!silent && request === historyRequest.current) {
        flash("error", error instanceof Error ? error.message : "无法加载断开历史");
      }
    } finally {
      if (request === historyRequest.current) setRefreshing(false);
    }
  }, [flash]);

  useEffect(() => {
    void loadHistory(true);
    return () => { historyRequest.current++; };
  }, [loadHistory]);

  const switchView = (closed: boolean) => {
    if (closed === showHistory) return;
    setDrawerState(EMPTY_DRAWER_STATE);
    setInlineState(EMPTY_INLINE_FREEZE_STATE);
    setShowHistory(closed);
    if (closed) void loadHistory();
  };

  const clearHistory = async () => {
    setClearing(true);
    historyRequest.current++;
    setRefreshing(false);
    try {
      await api.clearClosedConnections();
      setHistory([]);
      setDrawerState(EMPTY_DRAWER_STATE);
      setInlineState(EMPTY_INLINE_FREEZE_STATE);
      setConfirmClear(false);
      flash("ok", "已清空断开历史");
    } catch (error) {
      flash("error", error instanceof Error ? error.message : "清空历史失败");
    } finally {
      setClearing(false);
    }
  };

  // Track every frame independently of paused or frozen display rows.
  const observeConnections = useCallback((conns: ClashConnectionItem[], now: number) => {
    const closed = captureDisconnected(observed.current, conns, enrichmentMapRef.current, now);
    observed.current = conns;
    if (closed.length) setHistory((prev) => mergeHistory(prev, closed));
  }, []);

  // Pre-load IP -> Device directory on mount + quiet periodic refresh so known devices never flash bare IP
  useEffect(() => {
    let cancelled = false;
    const loadDevices = async () => {
      try {
        const res = await api.listTrafficDevices();
        if (!cancelled && Array.isArray(res?.devices)) {
          setIpDeviceMap((prev) => reconcileIpDeviceMapFromDevices(prev, res.devices));
        }
      } catch {
        // ignore transient device lookup failures
      }
    };
    void loadDevices();
    const timer = window.setInterval(() => void loadDevices(), DEVICES_REFRESH_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, []);

  // Single-flight enrichment controller: 250ms debounced on new connection IDs + 3s safety refresh
  useEffect(() => {
    let cancelled = false;

    const scheduleDebounced = () => {
      if (cancelled) return;
      if (enrichInFlightRef.current) {
        pendingEnrichRef.current = true;
        return;
      }
      if (debounceTimerRef.current !== null) return;
      debounceTimerRef.current = window.setTimeout(() => {
        debounceTimerRef.current = null;
        void runEnrich();
      }, ENRICH_DEBOUNCE_MS);
    };

    const runEnrich = async () => {
      if (cancelled || enrichInFlightRef.current) return;
      const conns = latestConnsRef.current;
      if (!conns || conns.length === 0) return;

      if (debounceTimerRef.current !== null) {
        window.clearTimeout(debounceTimerRef.current);
        debounceTimerRef.current = null;
      }

      const batch = conns.slice(0, ENRICH_BATCH_LIMIT);
      enrichInFlightRef.current = true;
      pendingEnrichRef.current = false;
      inFlightIdsRef.current = new Set(batch.map((c) => c.id));

      try {
        const payload = batch.map((c) => ({
          id: c.id,
          network: c.metadata?.network || "tcp",
          sourceIP: c.metadata?.sourceIP || "",
          sourcePort: c.metadata?.sourcePort || "",
          destinationIP: c.metadata?.destinationIP || "",
          destinationPort: c.metadata?.destinationPort || "",
        }));
        const res = await api.enrichConnections(payload);
        if (!cancelled && res?.results) {
          setHistory((prev) => enrichHistory(prev, res.results));
          const activeIds = new Set(latestConnsRef.current.map((c) => c.id));
          const merged = pruneAndMergeEnrichment(
            enrichmentMapRef.current,
            res.results,
            activeIds
          );
          enrichmentMapRef.current = merged;
          setEnrichmentMap(merged);
          setIpDeviceMap((prev) => learnIpDevicesFromEnrichment(prev, res.results));
        }
      } catch {
        // ignore transient enrichment errors; periodic safety refresh will recover
      } finally {
        enrichInFlightRef.current = false;
        inFlightIdsRef.current = new Set();
        if (!cancelled && pendingEnrichRef.current) {
          pendingEnrichRef.current = false;
          const remaining = findUnenrichedConnectionIds(
            latestConnsRef.current,
            enrichmentMapRef.current,
            undefined,
            ENRICH_BATCH_LIMIT
          );
          if (remaining.length > 0) {
            scheduleDebounced();
          }
        }
      }
    };

    scheduleDebouncedEnrichRef.current = scheduleDebounced;

    const interval = window.setInterval(() => {
      if (pausedRef.current) {
        const missing = findUnenrichedConnectionIds(
          latestConnsRef.current,
          enrichmentMapRef.current,
          inFlightIdsRef.current,
          ENRICH_BATCH_LIMIT
        );
        if (missing.length === 0) return;
      }
      void runEnrich();
    }, ENRICH_POLL_MS);

    if (
      findUnenrichedConnectionIds(
        latestConnsRef.current,
        enrichmentMapRef.current,
        inFlightIdsRef.current,
        ENRICH_BATCH_LIMIT
      ).length > 0
    ) {
      scheduleDebounced();
    }

    return () => {
      cancelled = true;
      if (debounceTimerRef.current !== null) {
        window.clearTimeout(debounceTimerRef.current);
        debounceTimerRef.current = null;
      }
      window.clearInterval(interval);
      enrichInFlightRef.current = false;
      inFlightIdsRef.current = new Set();
      pendingEnrichRef.current = false;
    };
  }, []);

  // WebSocket live connection stream + immediate HTTP bootstrap
  useEffect(() => {
    let ws: WebSocket | null = null;
    let retryTimer: number | null = null;
    let closedByCleanup = false;

    let receivedFrame = false;
    const applySnapshot = (data: ClashConnectionsSnapshot) => {
      if (data.connections !== null && !Array.isArray(data.connections)) return;
      const now = Date.now();
      const conns = data.connections || [];
      observeConnections(conns, now);
      receivedFrame = true;
      if (pausedRef.current) return;
      latestConnsRef.current = conns;
      const nextPrev = new Map<string, { dl: number; ul: number; ts: number }>();
      const nextSpeeds = new Map<string, { down: number; up: number }>();

      for (const c of conns) {
        const old = prevBytesRef.current.get(c.id);
        if (old) {
          const dt = Math.max(0.25, (now - old.ts) / 1000);
          const down = Math.max(0, (c.download - old.dl) / dt);
          const up = Math.max(0, (c.upload - old.ul) / dt);
          nextSpeeds.set(c.id, { down, up });
        } else {
          nextSpeeds.set(c.id, { down: 0, up: 0 });
        }
        nextPrev.set(c.id, { dl: c.download, ul: c.upload, ts: now });
      }
      prevBytesRef.current = nextPrev;
      setSpeeds(nextSpeeds);
      setSnapshot(data);

      if (conns.length === 0) {
        if (Object.keys(enrichmentMapRef.current).length > 0) {
          enrichmentMapRef.current = {};
          setEnrichmentMap({});
        }
        return;
      }

      const missingIds = findUnenrichedConnectionIds(
        conns,
        enrichmentMapRef.current,
        inFlightIdsRef.current,
        ENRICH_BATCH_LIMIT
      );
      if (missingIds.length > 0) {
        scheduleDebouncedEnrichRef.current();
      }
    };

    const connect = () => {
      if (closedByCleanup) return;
      try {
        ws = new WebSocket(buildClashWsUrl("connections", "interval=500"));
      } catch {
        return;
      }
      ws.onopen = () => {
        if (!closedByCleanup) setWsConnected(true);
      };
      ws.onmessage = (ev) => {
        if (closedByCleanup) return;
        try {
          const parsed = JSON.parse(ev.data) as ClashConnectionsSnapshot;
          applySnapshot(parsed);
        } catch {
          // ignore malformed WS frames
        }
      };
      ws.onclose = (event) => {
        if (closedByCleanup) return;
        if (event.code === 1008) void recheckSession().catch(() => {});
        setWsConnected(false);
        retryTimer = window.setTimeout(connect, 2500);
      };
      ws.onerror = () => {
        ws?.close();
      };
    };

    void api
      .getClashConnections()
      .then((snap) => {
        if (!closedByCleanup && !receivedFrame) applySnapshot(snap);
      })
      .catch(() => {});

    connect();
    return () => {
      closedByCleanup = true;
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      ws?.close();
    };
  }, [observeConnections]);

  const liveRows = useMemo(
    () => showHistory ? [] : (snapshot?.connections ?? []).map((c) =>
      describeConnection(c, enrichmentMap[c.id], ipDeviceMap, speeds.get(c.id))
    ),
    [showHistory, snapshot, speeds, enrichmentMap, ipDeviceMap]
  );
  const historyRows = useMemo(
    () => showHistory ? history.map((c) => describeConnection(c, c.attribution, ipDeviceMap)) : [],
    [showHistory, history, ipDeviceMap]
  );
  const enriched = showHistory ? historyRows : liveRows;

  const aggSpeed = useMemo(() => computeAggregateSpeeds(speeds.values()), [speeds]);

  // Reconcile right-side drawer selection against live enriched connections so active
  // connections update at 1Hz and disconnected ones stay open as frozen snapshots
  useEffect(() => {
    if (detailMode !== "drawer") return;
    setDrawerState((prev) => {
      if (!prev.selectedId) return prev;
      const next = reconcileDrawerSelection(
        prev.selectedId,
        prev.snapshot,
        prev.closedAt,
        enriched,
        Date.now()
      );
      if (
        next.selectedId === prev.selectedId &&
        next.snapshot === prev.snapshot &&
        next.closedAt === prev.closedAt &&
        next.isLive === prev.isLive
      ) {
        return prev;
      }
      return next;
    });
  }, [detailMode, enriched]);

  const isInlineAutoFrozen = shouldAutoFreezeInline(detailMode, inlineState.expandedId);

  const displayEnriched = useMemo(
    () => resolveRenderedConnections(detailMode, inlineState, enriched),
    [detailMode, inlineState, enriched]
  );

  const liveConnIds = useMemo(() => new Set(liveRows.map((c) => c.id)), [liveRows]);

  // Stable source chips aggregated via rendered device/container labels (stays motionless while inline detail is frozen)
  const sourcePills = useMemo(() => aggregateSourcePills(displayEnriched), [displayEnriched]);

  const sourceSlice = useMemo(
    () =>
      sliceWithPinnedItem(
        sourcePills,
        MAX_VISIBLE_SOURCE_CHIPS,
        (p) => p.key === sourceFilter
      ),
    [sourcePills, sourceFilter]
  );

  const visibleSourcePills = showAllSources ? sourcePills : sourceSlice.visible;

  // Traffic-type counts scoped to the current source filter
  const trafficTypeCounts = useMemo(() => {
    let all = 0;
    let proxy = 0;
    let direct = 0;
    for (const c of displayEnriched) {
      if (sourceFilter !== "ALL" && c.sourceKey !== sourceFilter) continue;
      all += 1;
      if (c.chainSplit.exitKind === "proxy") proxy += 1;
      else if (c.chainSplit.exitKind === "direct") direct += 1;
    }
    return { all, proxy, direct };
  }, [displayEnriched, sourceFilter]);

  const filtered = useMemo(
    () => {
      const scoped = initialSearch && search === initialSearch && validDeviceIP(search) && !search.includes("/")
        ? displayEnriched.filter((c) => c.metadata?.sourceIP === search)
        : displayEnriched;
      return sortConnections(filterConnections(scoped, search, sourceFilter, trafficType), sort);
    },
    [displayEnriched, search, sourceFilter, trafficType, sort, initialSearch]
  );

  const activeExpandedId = useMemo(
    () =>
      detailMode === "inline-freeze" &&
      inlineState.expandedId &&
      filtered.some((c) => c.id === inlineState.expandedId)
        ? inlineState.expandedId
        : null,
    [detailMode, inlineState.expandedId, filtered]
  );

  // If the user explicitly changes filters in inline mode so the expanded row is hidden, collapse & unfreeze
  useEffect(() => {
    if (!isInlineAutoFrozen || !inlineState.expandedId) return;
    if (!filtered.some((c) => c.id === inlineState.expandedId)) {
      setInlineState((prev) => transitionInlineFreezeState(prev, { type: "collapse" }));
    }
  }, [isInlineAutoFrozen, inlineState.expandedId, filtered]);

  const handleCloseDrawer = useCallback(() => {
    setDrawerState(EMPTY_DRAWER_STATE);
  }, []);

  const handleCollapseInline = useCallback(() => {
    setInlineState((prev) => transitionInlineFreezeState(prev, { type: "collapse" }));
  }, []);

  const handleSwitchDetailMode = useCallback((nextMode: ConnectionDetailMode) => {
    setDetailMode((prev) => {
      if (prev === nextMode) return prev;
      saveDetailModePreference(getSafeLocalStorage(), nextMode);
      return nextMode;
    });
    setDrawerState(EMPTY_DRAWER_STATE);
    setInlineState((prev) =>
      transitionInlineFreezeState(prev, { type: "mode-change", mode: nextMode })
    );
  }, []);

  const hasOpenDetail =
    (detailMode === "drawer" && Boolean(drawerState.selectedId)) ||
    (detailMode === "inline-freeze" && Boolean(activeExpandedId));

  // Close open drawer or inline detail cleanly with Escape when no modal is open
  useEffect(() => {
    if (!hasOpenDetail || confirmCloseAll) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (
        typeof document !== "undefined" &&
        document.querySelector('[role="dialog"], [aria-modal="true"]')
      ) {
        return;
      }
      if (detailMode === "drawer") {
        setDrawerState(EMPTY_DRAWER_STATE);
      } else {
        setInlineState((prev) => transitionInlineFreezeState(prev, { type: "collapse" }));
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [hasOpenDetail, confirmCloseAll, detailMode]);

  const handleCopyText = useCallback(
    (text: string, label: string) => {
      if (!text) return;
      void copyToClipboard(text);
      flash("ok", `已复制${label}：${text}`);
    },
    [flash]
  );

  const handleCloseOne = useCallback(
    async (id: string) => {
      setClosingId(id);
      try {
        await api.closeClashConnection(id);
        observeConnections(observed.current.filter((c) => c.id !== id), Date.now());
        latestConnsRef.current = latestConnsRef.current.filter((c) => c.id !== id);
        setSnapshot((prev) =>
          prev && Array.isArray(prev.connections)
            ? {
                ...prev,
                connections: prev.connections.filter((c) => c.id !== id),
              }
            : prev
        );
        setInlineState((prev) =>
          transitionInlineFreezeState(prev, { type: "disconnect", id })
        );
        flash("ok", "已断开该连接");
      } catch (ex) {
        flash("error", `断开失败：${ex instanceof Error ? ex.message : String(ex)}`);
      } finally {
        setClosingId(null);
      }
    },
    [flash, observeConnections]
  );

  const handleCloseAll = useCallback(async () => {
    setClosingAll(true);
    try {
      await api.closeAllClashConnections();
      observeConnections([], Date.now());
      setConfirmCloseAll(false);
      latestConnsRef.current = [];
      setSnapshot((prev) => (prev ? { ...prev, connections: [] } : prev));
      setInlineState((prev) => transitionInlineFreezeState(prev, { type: "collapse" }));
      flash("ok", "已请求断开全部连接");
    } catch (ex) {
      flash("error", `操作失败：${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      setClosingAll(false);
    }
  }, [flash, observeConnections]);

  const handleToggleRow = useCallback(
    (conn: EnrichedConn) => {
      if (typeof window !== "undefined" && window.getSelection()?.toString()) return;
      if (detailMode === "drawer") {
        setDrawerState((prev) => {
          if (prev.selectedId === conn.id) {
            return EMPTY_DRAWER_STATE;
          }
          return {
            selectedId: conn.id,
            snapshot: conn,
            closedAt: conn.closedAt ?? null,
            isLive: conn.closedAt == null,
          };
        });
        return;
      }
      setInlineState((prev) =>
        transitionInlineFreezeState(prev, {
          type: "toggle",
          id: conn.id,
          currentLiveRows: enriched,
        })
      );
    },
    [detailMode, enriched]
  );

  const emptyMessage = displayEnriched.length > 0
    ? "没有符合筛选条件的连接"
    : showHistory ? "暂无断开历史" : "当前没有活跃连接";

  const hasActiveFilters =
    search.trim() !== "" || sourceFilter !== "ALL" || trafficType !== "all";

  const resetFilters = () => {
    setSearch("");
    setSourceFilter("ALL");
    setTrafficType("all");
  };

  const staleSourceFilterActive =
    sourceFilter !== "ALL" && !sourcePills.some((p) => p.key === sourceFilter);

  const trafficSegments: {
    value: TrafficTypeFilter;
    label: string;
    count: number;
    activeColor: string;
  }[] = [
    { value: "all", label: "全部", count: trafficTypeCounts.all, activeColor: "var(--accent)" },
    { value: "proxy", label: "代理", count: trafficTypeCounts.proxy, activeColor: "var(--accent)" },
    { value: "direct", label: "直连", count: trafficTypeCounts.direct, activeColor: "var(--good-ink)" },
  ];

  return (
    <div className="space-y-3.5 sm:space-y-4">
      {/* Header KPI & Live Controls */}
      <div className="flex flex-wrap items-end justify-between gap-2.5">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-lg sm:text-xl font-semibold m-0">实时连接</h2>
            <div
              role="group"
              aria-label="连接视图"
              className="inline-flex items-center rounded-full p-0.5"
              style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
            >
              {[false, true].map((closed) => (
                <button
                  key={String(closed)}
                  type="button"
                  aria-pressed={closed === showHistory}
                  onClick={() => switchView(closed)}
                  className="rounded-full px-2.5 py-1 text-xs cursor-pointer tabular-nums whitespace-nowrap transition"
                  style={{
                    background: closed === showHistory ? "var(--surface-1)" : "transparent",
                    color: closed === showHistory ? "var(--accent)" : "var(--text-secondary)",
                    fontWeight: closed === showHistory ? 600 : 400,
                    boxShadow: closed === showHistory ? "0 1px 2px rgba(0,0,0,0.08)" : "none",
                  }}
                >
                  {closed ? "已断开历史" : "活跃连接"} ({closed ? history.length : snapshot?.connections?.length ?? 0})
                </button>
              ))}
            </div>
          </div>
          <div
            className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs mt-1"
            style={{ color: "var(--text-secondary)" }}
          >
            <span className="tabular-nums">
              {showHistory ? "已断开" : "活跃"}{" "}
              <span className="mono font-semibold" style={{ color: "var(--text-primary)" }}>
                {enriched.length}
              </span>{" "}
              条
              {filtered.length !== displayEnriched.length && (
                <span>
                  （筛选{" "}
                  <span className="mono font-semibold" style={{ color: "var(--accent)" }}>
                    {filtered.length}
                  </span>
                  ）
                </span>
              )}
            </span>

            <span aria-hidden="true" style={{ color: "var(--border)" }}>
              |
            </span>

            {showHistory ? (
              <span style={{ color: "var(--text-muted)" }}>仅保留最近 500 条记录</span>
            ) : <>
            <span className="inline-flex items-center gap-1.5 mono tabular-nums">
              <span
                className={aggSpeed.down > 0 ? "font-semibold" : "font-normal"}
                style={{ color: aggSpeed.down > 0 ? "var(--good-ink)" : "var(--text-muted)" }}
                title="当前活跃连接实时总下载速率"
              >
                ↓ {formatSpeed(aggSpeed.down)}
              </span>
              <span style={{ color: "var(--text-muted)" }}>·</span>
              <span
                className={aggSpeed.up > 0 ? "font-semibold" : "font-normal"}
                style={{ color: aggSpeed.up > 0 ? "var(--accent)" : "var(--text-muted)" }}
                title="当前活跃连接实时总上传速率"
              >
                ↑ {formatSpeed(aggSpeed.up)}
              </span>
            </span>

            <span aria-hidden="true" className="hidden sm:inline" style={{ color: "var(--border)" }}>
              |
            </span>

            <span className="mono tabular-nums text-[11px]" style={{ color: "var(--text-muted)" }}>
              累计 ↓ {formatBytes(snapshot?.downloadTotal)} / ↑ {formatBytes(snapshot?.uploadTotal)}
            </span>
            </>}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 max-w-full">
          {/* Detail View Mode Preference */}
          <div
            role="group"
            aria-label="详情视图模式"
            className="inline-flex items-center rounded-lg p-0.5 shrink-0"
            style={{
              background: "var(--surface-2)",
              border: "1px solid color-mix(in srgb, var(--border) 72%, transparent)",
            }}
          >
            <button
              type="button"
              aria-pressed={detailMode === "drawer"}
              onClick={() => handleSwitchDetailMode("drawer")}
              title="右侧抽屉：点击行在右侧抽屉查看实时详情与断开快照"
              className="inline-flex items-center gap-1 px-2 py-1 rounded-md text-[11px] cursor-pointer transition border-0 whitespace-nowrap"
              style={{
                background: detailMode === "drawer" ? "var(--surface-1)" : "transparent",
                color: detailMode === "drawer" ? "var(--accent)" : "var(--text-secondary)",
                fontWeight: detailMode === "drawer" ? 600 : 400,
                boxShadow: detailMode === "drawer" ? "0 1px 2px rgba(0, 0, 0, 0.09)" : "none",
              }}
            >
              <PanelRight size={12} />
              <span>右侧抽屉</span>
            </button>
            <button
              type="button"
              aria-pressed={detailMode === "inline-freeze"}
              onClick={() => handleSwitchDetailMode("inline-freeze")}
              title="行内展开：展开行内详情并自动暂停列表刷新以固定位置"
              className="inline-flex items-center gap-1 px-2 py-1 rounded-md text-[11px] cursor-pointer transition border-0 whitespace-nowrap"
              style={{
                background: detailMode === "inline-freeze" ? "var(--surface-1)" : "transparent",
                color: detailMode === "inline-freeze" ? "var(--accent)" : "var(--text-secondary)",
                fontWeight: detailMode === "inline-freeze" ? 600 : 400,
                boxShadow:
                  detailMode === "inline-freeze" ? "0 1px 2px rgba(0, 0, 0, 0.09)" : "none",
              }}
            >
              <Rows3 size={12} />
              <span>行内展开</span>
            </button>
          </div>

          {showHistory ? (
            <>
              <button type="button" className="pp-btn text-xs" disabled={refreshing || clearing} onClick={() => void loadHistory()}>
                <RefreshCw size={13} className={refreshing ? "animate-spin" : ""} /> 刷新
              </button>
              <button type="button" className="pp-btn text-xs" disabled={!history.length || clearing} onClick={() => setConfirmClear(true)}>
                <Trash2 size={13} /> 清空历史
              </button>
            </>
          ) : <>
          <span
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-medium"
            style={{
              background: paused
                ? "var(--warning-soft)"
                : wsConnected
                ? "var(--good-soft)"
                : "var(--surface-2)",
              color: paused
                ? "var(--warning-ink)"
                : wsConnected
                ? "var(--good-ink)"
                : "var(--text-muted)",
            }}
          >
            <span
              className={`w-1.5 h-1.5 rounded-full ${!paused && wsConnected ? "pg-sonar-dot" : ""}`}
              style={{
                background: paused
                  ? "var(--warning)"
                  : wsConnected
                  ? "var(--good)"
                  : "var(--text-muted)",
              }}
            />
            {paused ? "已暂停" : wsConnected ? "实时流" : "连接中"}
          </span>

          <button type="button" className="pp-btn text-xs" onClick={() => setPaused((p) => !p)}>
            {paused ? <Play size={13} /> : <Pause size={13} />}
            {paused ? "恢复" : "暂停"}
          </button>

          <button
            type="button"
            className="pp-btn pp-btn-danger text-xs"
            disabled={closingAll || enriched.length === 0}
            onClick={() => setConfirmCloseAll(true)}
          >
            <Trash2 size={13} /> 断开全部
          </button>
          </>}
        </div>
      </div>

      {/* Filter Bar: Search, Traffic-Type Segmented Control, Sort & Source Chips */}
      <div className="pp-card p-3 space-y-2.5">
        <div className="flex flex-col lg:flex-row lg:items-center gap-2">
          <div className="relative flex-1 min-w-0">
            <Search
              size={14}
              className="absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
              style={{ color: "var(--text-muted)" }}
            />
            <input
              type="text"
              className="pp-input w-full !pl-8 !pr-7 text-xs"
              placeholder="筛选域名 / 目标 IP / 容器名 / 设备名 / 源 IP / 规则 / 出口节点..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            {search && (
              <button
                type="button"
                className="absolute right-1.5 top-1/2 -translate-y-1/2 w-5 h-5 inline-flex items-center justify-center rounded cursor-pointer border-0 bg-transparent hover:opacity-80"
                style={{ color: "var(--text-muted)" }}
                onClick={() => setSearch("")}
                aria-label="清空搜索"
                title="清空搜索"
              >
                <X size={12} />
              </button>
            )}
          </div>

          <div className="flex flex-wrap sm:flex-nowrap items-center gap-2 shrink-0">
            {/* Quick Traffic-Type Segmented Filter */}
            <div
              role="group"
              aria-label="按流量类型筛选"
              className="inline-flex items-center rounded-lg p-0.5 shrink-0"
              style={{
                background: "var(--surface-2)",
                border: "1px solid color-mix(in srgb, var(--border) 72%, transparent)",
              }}
            >
              {trafficSegments.map((seg) => {
                const active = trafficType === seg.value;
                return (
                  <button
                    key={seg.value}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setTrafficType(seg.value)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs cursor-pointer transition border-0"
                    style={{
                      background: active ? "var(--surface-1)" : "transparent",
                      color: active ? seg.activeColor : "var(--text-secondary)",
                      fontWeight: active ? 600 : 400,
                      boxShadow: active ? "0 1px 2px rgba(0, 0, 0, 0.09)" : "none",
                    }}
                  >
                    <span>{seg.label}</span>
                    <span className="mono tabular-nums text-[10px] opacity-75">{seg.count}</span>
                  </button>
                );
              })}
            </div>

            <select
              className="pp-input text-xs sm:w-44 shrink-0"
              value={encodeSortOption(sort)}
              onChange={(e) => setSort(parseSortOption(e.target.value))}
              aria-label="排序方式"
            >
              <optgroup label="时间与流量">
                {showHistory && <>
                  <option value="closed:desc">按最新断开（默认）</option>
                  <option value="closed:asc">按最早断开</option>
                </>}
                <option value="duration:asc">{showHistory ? "按连接时长（最短）" : "按最新连接（默认）"}</option>
                <option value="duration:desc">按连接时长（最长）</option>
                {!showHistory && <>
                  <option value="speed:desc">按实时速率（高 → 低）</option>
                  <option value="speed:asc">按实时速率（低 → 高）</option>
                </>}
                <option value="traffic:desc">按累计流量（高 → 低）</option>
                <option value="traffic:asc">按累计流量（低 → 高）</option>
                <option value="download:desc">按下载量（高 → 低）</option>
                <option value="download:asc">按下载量（低 → 高）</option>
                <option value="upload:desc">按上传量（高 → 低）</option>
                <option value="upload:asc">按上传量（低 → 高）</option>
              </optgroup>
              <optgroup label="按列排序">
                <option value="host:asc">目标域名（A → Z）</option>
                <option value="host:desc">目标域名（Z → A）</option>
                <option value="source:asc">源设备（A → Z）</option>
                <option value="source:desc">源设备（Z → A）</option>
                <option value="rule:asc">命中规则（A → Z）</option>
                <option value="rule:desc">命中规则（Z → A）</option>
                <option value="exit:asc">代理链路（A → Z）</option>
                <option value="exit:desc">代理链路（Z → A）</option>
              </optgroup>
            </select>
          </div>
        </div>

        {(sourcePills.length > 0 || staleSourceFilterActive) && (
          <div className="flex items-center gap-1.5 flex-wrap text-xs pt-0.5">
            <span className="text-[11px] mr-0.5 shrink-0" style={{ color: "var(--text-muted)" }}>
              源设备 / 容器：
            </span>
            <button
              type="button"
              className="pg-source-chip"
              data-active={sourceFilter === "ALL" ? "true" : "false"}
              aria-pressed={sourceFilter === "ALL"}
              onClick={() => setSourceFilter("ALL")}
            >
              <span>全部</span>
              <span className="mono tabular-nums text-[10px] opacity-80">
                {displayEnriched.length}
              </span>
            </button>

            {visibleSourcePills.map((p) => {
              const active = sourceFilter === p.key;
              return (
                <button
                  key={p.key}
                  type="button"
                  className="pg-source-chip"
                  data-active={active ? "true" : "false"}
                  aria-pressed={active}
                  title={`${p.label} (${p.count} 条连接)`}
                  onClick={() => setSourceFilter(active ? "ALL" : p.key)}
                >
                  {p.isContainer ? (
                    <DeviceIcon
                      iconUrl={p.iconUrl}
                      alt=""
                      size={16}
                      fallback={
                        <Box
                          size={12}
                          className="shrink-0"
                          style={{ color: active ? "rgba(255, 255, 255, 0.92)" : "var(--accent)" }}
                        />
                      }
                    />
                  ) : (
                    <DeviceIcon iconUrl={p.iconUrl} alt="" size={16} />
                  )}
                  <span className="truncate max-w-[168px] 2xl:max-w-[240px]">{p.label}</span>
                  <span className="mono tabular-nums text-[10px] opacity-75">{p.count}</span>
                </button>
              );
            })}

            {staleSourceFilterActive && (
              <button
                type="button"
                className="pg-source-chip"
                data-active="true"
                onClick={() => setSourceFilter("ALL")}
                title="该设备当前无活跃连接，点击取消筛选"
              >
                <span className="truncate max-w-[168px] 2xl:max-w-[240px]">
                  {sourceFilter.startsWith("container:")
                    ? sourceFilter.replace(/^container:/, "").replace(":", " · ")
                    : ipDeviceMap[sourceFilter]?.displayName || sourceFilter}
                </span>
                <span className="mono tabular-nums text-[10px] opacity-80">0</span>
                <X size={10} />
              </button>
            )}

            {sourceSlice.hiddenCount > 0 && (
              <button
                type="button"
                className="inline-flex items-center gap-0.5 px-2 py-0.5 rounded-full text-[11px] font-medium cursor-pointer transition bg-transparent"
                style={{
                  border: "1px dashed var(--border)",
                  color: "var(--text-secondary)",
                }}
                onClick={() => setShowAllSources((prev) => !prev)}
              >
                {showAllSources ? (
                  <>
                    <span>收起</span>
                    <ChevronUp size={12} />
                  </>
                ) : (
                  <>
                    <span>展开全部 (+{sourceSlice.hiddenCount})</span>
                    <ChevronDown size={12} />
                  </>
                )}
              </button>
            )}
          </div>
        )}
      </div>

      {/* Inline Detail Auto-Freeze Slim Banner */}
      {isInlineAutoFrozen && (
        <div
          role="status"
          className="pg-conn-freeze-banner sticky top-[60px] z-20 rounded-xl px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 text-xs"
        >
          <div className="flex items-center gap-2 min-w-0 flex-wrap">
            <span
              className="inline-flex items-center justify-center w-5 h-5 rounded-md shrink-0"
              style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
            >
              <Lock size={12} />
            </span>
            <span className="font-medium" style={{ color: "var(--text-primary)" }}>
              查看详情中 · 已自动暂停列表刷新以固定位置
            </span>
            <span
              className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] mono tabular-nums"
              style={{
                background: "var(--surface-1)",
                border: "1px solid var(--border)",
                color: "var(--text-secondary)",
              }}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${!paused && wsConnected ? "pg-sonar-dot" : ""}`}
                style={{
                  background: paused
                    ? "var(--warning)"
                    : wsConnected
                    ? "var(--good)"
                    : "var(--text-muted)",
                }}
              />
              {showHistory ? `历史 ${enriched.length} 条` : paused ? `手动已暂停 · ${enriched.length} 条` : `后台实时 ${enriched.length} 条`}
            </span>
          </div>

          <button
            type="button"
            className="pp-btn pp-btn-primary !py-1 !px-2.5 text-[11px] shrink-0"
            onClick={handleCollapseInline}
          >
            收起并恢复
          </button>
        </div>
      )}

      {/* Desktop Table (lg+ >= 1024px): fixed pixel widths for compact columns so actions never clip */}
      <div className="hidden lg:block pp-card overflow-clip">
        <table
          className="w-full table-fixed text-left text-xs"
          style={{ borderCollapse: "separate", borderSpacing: 0 }}
        >
          <colgroup>
            <col />
            <col className="w-[13%] xl:w-[15%]" />
            <col className="w-[12.5%] xl:w-[14%]" />
            <col className="w-[15%] xl:w-[18%]" />
            <col className="w-[116px] xl:w-[144px]" />
            <col className={showHistory ? "w-[96px]" : "w-[68px]"} />
            <col className={showHistory ? "w-[60px]" : "w-[88px]"} />
          </colgroup>
          <thead>
            <tr style={{ color: "var(--text-secondary)" }}>
              <th
                className="pg-conn-thead-cell py-2.5 pl-3 pr-2 font-semibold whitespace-nowrap"
                aria-sort={getColumnAriaSort(sort, "host")}
              >
                <button
                  type="button"
                  className="pg-conn-sort-btn"
                  data-active={sort.key === "host" ? "true" : "false"}
                  onClick={() => setSort((prev) => toggleConnectionSort(prev, "host"))}
                  title="按目标域名 / 地址排序"
                >
                  <span className="truncate">目标域名 / 地址</span>
                  <SortIndicator active={sort.key === "host"} dir={sort.dir} />
                </button>
              </th>
              <th
                className="pg-conn-thead-cell py-2.5 px-2 font-semibold whitespace-nowrap"
                aria-sort={getColumnAriaSort(sort, "source")}
              >
                <button
                  type="button"
                  className="pg-conn-sort-btn"
                  data-active={sort.key === "source" ? "true" : "false"}
                  onClick={() => setSort((prev) => toggleConnectionSort(prev, "source"))}
                  title="按源设备 / 容器排序"
                >
                  <span className="truncate">源设备/容器</span>
                  <SortIndicator active={sort.key === "source"} dir={sort.dir} />
                </button>
              </th>
              <th
                className="pg-conn-thead-cell py-2.5 px-2 font-semibold whitespace-nowrap"
                aria-sort={getColumnAriaSort(sort, "rule")}
              >
                <button
                  type="button"
                  className="pg-conn-sort-btn"
                  data-active={sort.key === "rule" ? "true" : "false"}
                  onClick={() => setSort((prev) => toggleConnectionSort(prev, "rule"))}
                  title="按命中规则排序"
                >
                  <span className="truncate">命中规则</span>
                  <SortIndicator active={sort.key === "rule"} dir={sort.dir} />
                </button>
              </th>
              <th
                className="pg-conn-thead-cell py-2.5 px-2 font-semibold whitespace-nowrap"
                aria-sort={getColumnAriaSort(sort, "exit")}
              >
                <button
                  type="button"
                  className="pg-conn-sort-btn"
                  data-active={sort.key === "exit" ? "true" : "false"}
                  onClick={() => setSort((prev) => toggleConnectionSort(prev, "exit"))}
                  title="按代理链路出口节点排序"
                >
                  <span className="truncate">代理链路</span>
                  <SortIndicator active={sort.key === "exit"} dir={sort.dir} />
                </button>
              </th>
              <th
                className="pg-conn-thead-cell py-2.5 px-2 font-semibold text-right whitespace-nowrap"
                aria-sort={getColumnAriaSort(sort, ["traffic", "speed", "download", "upload"])}
              >
                {(() => {
                  const isTrafficActive =
                    sort.key === "traffic" ||
                    sort.key === "download" ||
                    sort.key === "upload";
                  const isSpeedActive = sort.key === "speed";
                  return (
                    <div className="inline-flex items-center justify-end gap-0.5 max-w-full">
                      <button
                        type="button"
                        className="pg-conn-sort-btn"
                        data-active={isTrafficActive ? "true" : "false"}
                        onClick={() => setSort((prev) => toggleTrafficColumnSort(prev))}
                        title={
                          sort.key === "download"
                            ? "当前按下载量排序，点击切换升降序"
                            : sort.key === "upload"
                            ? "当前按上传量排序，点击切换升降序"
                            : "按累计总流量排序"
                        }
                      >
                        <span>流量</span>
                        {isTrafficActive && <SortIndicator active dir={sort.dir} />}
                      </button>
                      {!showHistory && <>
                      <span
                        className="text-[11px] opacity-40 select-none px-0.5"
                        aria-hidden="true"
                      >
                        /
                      </span>
                      <button
                        type="button"
                        className="pg-conn-sort-btn"
                        data-active={isSpeedActive ? "true" : "false"}
                        onClick={() => setSort((prev) => toggleConnectionSort(prev, "speed"))}
                        title="按实时速率排序"
                      >
                        <span>速率</span>
                        {(isSpeedActive || !isTrafficActive) && (
                          <SortIndicator active={isSpeedActive} dir={sort.dir} />
                        )}
                      </button>
                      </>}
                    </div>
                  );
                })()}
              </th>
              <th
                className="pg-conn-thead-cell py-2.5 px-2 font-semibold text-right whitespace-nowrap"
                aria-sort={getColumnAriaSort(sort, showHistory ? ["closed", "duration"] : "duration")}
              >
                <div className="flex justify-end">
                  {showHistory && (
                    <button
                      type="button"
                      className="pg-conn-sort-btn"
                      data-active={sort.key === "closed"}
                      onClick={() => setSort((prev) => toggleConnectionSort(prev, "closed"))}
                      title="按断开时间排序"
                    >
                      断开{sort.key === "closed" ? <SortIndicator active dir={sort.dir} /> : " / "}
                    </button>
                  )}
                  <button
                    type="button"
                    className="pg-conn-sort-btn"
                    data-active={sort.key === "duration" ? "true" : "false"}
                    onClick={() => setSort((prev) => toggleConnectionSort(prev, "duration"))}
                    title="按连接时长排序"
                  >
                    <span>时长</span>
                    {(!showHistory || sort.key === "duration") && <SortIndicator active={sort.key === "duration"} dir={sort.dir} />}
                  </button>
                </div>
              </th>
              <th className="pg-conn-thead-cell py-2.5 pl-2 pr-3 font-semibold text-right whitespace-nowrap">
                操作
              </th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((c) => {
              const addTarget = (c.metadata?.host || c.metadata?.destinationIP || "").trim();
              const isExpanded = activeExpandedId === c.id;
              const isDrawerSelected =
                detailMode === "drawer" &&
                (showHistory || drawerState.isLive) &&
                drawerState.selectedId === c.id;
              const isActiveRate = c.totalSpeed > 0;
              const isClosedInBg =
                !showHistory && isInlineAutoFrozen && !paused && wsConnected && !liveConnIds.has(c.id);
              return (
                <React.Fragment key={c.id}>
                  <tr
                    data-conn-row="true"
                    className="pg-conn-row"
                    data-expanded={isExpanded ? "true" : "false"}
                    data-selected={isDrawerSelected ? "true" : "false"}
                    aria-expanded={detailMode === "inline-freeze" ? isExpanded : undefined}
                    aria-selected={detailMode === "drawer" ? isDrawerSelected : undefined}
                    tabIndex={0}
                    onClick={() => handleToggleRow(c)}
                    onKeyDown={(e) => {
                      if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) {
                        e.preventDefault();
                        handleToggleRow(c);
                      }
                    }}
                  >
                    {/* Target Host & Protocol */}
                    <td className="py-2 pl-3 pr-2 align-middle">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <ChevronRight
                          size={11}
                          className={`shrink-0 transition-transform duration-150 ${
                            isExpanded
                              ? "rotate-90"
                              : isDrawerSelected
                              ? "translate-x-0.5"
                              : ""
                          }`}
                          style={{
                            color:
                              isExpanded || isDrawerSelected
                                ? "var(--accent)"
                                : "var(--text-muted)",
                          }}
                          aria-hidden="true"
                        />
                        <span className={`pg-proto-badge pg-proto-${c.protocol.kind}`}>
                          {c.protocol.label}
                        </span>
                        <span
                          className="mono font-medium truncate text-[12px]"
                          style={{ color: "var(--text-primary)" }}
                          title={c.targetHost}
                        >
                          {c.targetHost}
                        </span>
                        {c.metadata?.destinationPort && (
                          <span
                            className="mono text-[11px] shrink-0 tabular-nums"
                            style={{ color: "var(--text-muted)" }}
                          >
                            :{c.metadata.destinationPort}
                          </span>
                        )}
                        {addTarget && (
                          <button
                            type="button"
                            className="pg-conn-copy-hover pg-conn-action-btn pg-conn-action-copy !w-5 !h-5 !rounded ml-auto"
                            onClick={(e) => {
                              e.stopPropagation();
                              handleCopyText(addTarget, c.metadata?.host ? "域名" : "目标地址");
                            }}
                            title={`复制 ${addTarget}`}
                            aria-label={`复制 ${addTarget}`}
                          >
                            <Copy size={11} />
                          </button>
                        )}
                      </div>
                      {c.metadata?.host && c.metadata?.destinationIP && (
                        <div
                          className="mono text-[11px] mt-0.5 pl-[18px] truncate tabular-nums"
                          style={{ color: "var(--text-muted)" }}
                          title={c.metadata.destinationIP}
                        >
                          {c.metadata.destinationIP}
                        </div>
                      )}
                    </td>

                    {/* Source Device / Container */}
                    <td className="py-2 px-2 align-middle">
                      {c.isContainer ? (
                        <div className="flex items-center gap-2 min-w-0">
                          <DeviceIcon
                            iconUrl={c.containerIconUrl}
                            alt=""
                            size={26}
                            fallback={
                              <Box
                                size={12}
                                className="shrink-0"
                                style={{ color: "var(--accent)" }}
                              />
                            }
                          />
                          <div className="min-w-0 flex-1">
                            <div
                              className="font-medium truncate text-[11.5px]"
                              style={{ color: "var(--text-primary)" }}
                              title={`${c.containerHost} · ${c.containerName} (${c.sourceIp || "-"}:${
                                c.metadata?.sourcePort || ""
                              })`}
                            >
                              {c.containerHost} · {c.containerName}
                            </div>
                            {c.sourceIp && (
                              <div
                                className="mono text-[10.5px] mt-0.5 truncate tabular-nums"
                                style={{ color: "var(--text-muted)" }}
                              >
                                {c.sourceIp}
                              </div>
                            )}
                          </div>
                        </div>
                      ) : (
                        <div className="flex items-center gap-2 min-w-0">
                          <DeviceIcon iconUrl={c.deviceIconUrl} alt="" size={26} />
                          <div className="min-w-0 flex-1">
                            <div
                              className="font-medium truncate text-[11.5px]"
                              style={{ color: "var(--text-primary)" }}
                              title={
                                c.sourceIp && c.deviceName !== c.sourceIp
                                  ? `${c.deviceName} (${c.sourceIp})`
                                  : c.deviceName
                              }
                            >
                              {c.deviceName}
                            </div>
                            {c.sourceIp && c.deviceName !== c.sourceIp && (
                              <div
                                className="mono text-[10.5px] mt-0.5 truncate tabular-nums"
                                style={{ color: "var(--text-muted)" }}
                              >
                                {c.sourceIp}
                              </div>
                            )}
                          </div>
                        </div>
                      )}
                    </td>

                    {/* Matched Rule */}
                    <td className="py-2 px-2 align-middle">
                      <RuleCell parsed={c.parsedRule} rawTitle={c.rawRuleTitle} layout="stacked" />
                    </td>

                    {/* Routing Chain (2-tier: exit pill + intermediate breadcrumb) */}
                    <td className="py-2 px-2 align-middle">
                      <ChainCell split={c.chainSplit} />
                    </td>

                    {/* Traffic & Live Speed */}
                    <td className="py-2 px-2 align-middle mono tabular-nums text-right">
                      {!showHistory && <div className="flex justify-end items-center min-h-[18px]">
                        {isActiveRate ? (
                          <span
                            className="inline-flex items-center gap-1.5 px-1.5 py-0 rounded text-[10.5px] font-semibold leading-[17px] max-w-full truncate"
                            title={`下载 ${formatSpeed(c.downSpeed)} · 上传 ${formatSpeed(c.upSpeed)}`}
                            style={{
                              background:
                                c.downSpeed >= c.upSpeed ? "var(--good-soft)" : "var(--accent-soft)",
                              border:
                                c.downSpeed >= c.upSpeed
                                  ? "1px solid color-mix(in srgb, var(--good) 24%, transparent)"
                                  : "1px solid color-mix(in srgb, var(--accent) 24%, transparent)",
                            }}
                          >
                            {c.downSpeed > 0 && (
                              <span style={{ color: "var(--good-ink)" }}>
                                ↓{formatSpeed(c.downSpeed)}
                              </span>
                            )}
                            {c.upSpeed > 0 && (
                              <span style={{ color: "var(--accent)" }}>
                                ↑{formatSpeed(c.upSpeed)}
                              </span>
                            )}
                          </span>
                        ) : (
                          <span
                            className="text-[10.5px] opacity-65"
                            style={{ color: "var(--text-muted)" }}
                          >
                            0 B/s
                          </span>
                        )}
                      </div>}
                      <div
                        className={showHistory ? "text-[11px] leading-4" : "text-[10.5px] mt-0.5 truncate"}
                        style={{ color: "var(--text-secondary)" }}
                      >
                        <span style={{ color: "var(--good-ink)" }}>↓</span>
                        {formatBytes(c.download)}
                        {showHistory ? <br /> : <span className="mx-1 opacity-45">/</span>}
                        <span style={{ color: "var(--accent)" }}>↑</span>
                        {formatBytes(c.upload)}
                      </div>
                    </td>

                    {/* Duration */}
                    <td
                      className="py-2 px-2 align-middle mono tabular-nums text-right text-[11px] whitespace-nowrap"
                      style={{ color: "var(--text-muted)" }}
                      title={formatExactTimestamp(c.closedAt ?? c.start)}
                    >
                      {c.closedAt != null && <div style={{ color: "var(--text-primary)" }}>{formatClockTime(c.closedAt)}</div>}
                      {formatConnectionDuration(c.start, c.closedAt)}
                    </td>

                    {/* Quiet Compact Actions */}
                    <td
                      className="py-2 pl-2 pr-3 align-middle whitespace-nowrap text-right"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="pg-conn-actions inline-flex items-center justify-end gap-0.5">
                        {addTarget && (
                          <button
                            type="button"
                            className="pg-conn-action-btn pg-conn-action-add"
                            onClick={() => onAddRule(addTarget)}
                            title="快速加入分流规则"
                            aria-label="快速加入分流规则"
                          >
                            <Plus size={14} />
                          </button>
                        )}
                        {!showHistory && <button
                          type="button"
                          className="pg-conn-action-btn pg-conn-action-close"
                          disabled={closingId === c.id}
                          onClick={() => void handleCloseOne(c.id)}
                          title="断开此连接"
                          aria-label="断开此连接"
                        >
                          {closingId === c.id ? (
                            <Loader2 size={13} className="animate-spin" />
                          ) : (
                            <X size={14} />
                          )}
                        </button>}
                      </div>
                    </td>
                  </tr>

                  {detailMode === "inline-freeze" && (
                    <SmoothCollapseRow
                      open={isExpanded}
                      colSpan={7}
                      rowStyle={{
                        borderBottom: "1px solid var(--grid)",
                        background: "var(--surface-2)",
                      }}
                    >
                      <ConnectionDetailPanel
                        conn={c}
                        closing={closingId === c.id}
                        closedInBackground={isClosedInBg}
                        onCopy={handleCopyText}
                        onAddRule={onAddRule}
                        onCloseOne={(id) => void handleCloseOne(id)}
                      />
                    </SmoothCollapseRow>
                  )}
                </React.Fragment>
              );
            })}
            {filtered.length === 0 && (
              <tr>
                <td
                  colSpan={7}
                  className="py-10 text-center text-xs"
                  style={{ color: "var(--text-muted)" }}
                >
                  <div className="space-y-2">
                    <div>
                      {emptyMessage}
                    </div>
                    {displayEnriched.length > 0 && hasActiveFilters && (
                      <button
                        type="button"
                        className="pp-btn !py-1 !px-2.5 text-xs"
                        onClick={resetFilters}
                      >
                        重置筛选
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Mobile & Tablet Cards (< 1024px) */}
      <div className="lg:hidden space-y-2">
        {filtered.map((c) => {
          const addTarget = (c.metadata?.host || c.metadata?.destinationIP || "").trim();
          const isExpanded = activeExpandedId === c.id;
          const isDrawerSelected =
            detailMode === "drawer" &&
            (showHistory || drawerState.isLive) &&
            drawerState.selectedId === c.id;
          const isClosedInBg =
            !showHistory && isInlineAutoFrozen && !paused && wsConnected && !liveConnIds.has(c.id);
          return (
            <div
              key={c.id}
              data-conn-row="true"
              className="pp-card overflow-hidden text-xs"
              style={{
                borderColor: isExpanded || isDrawerSelected ? "var(--accent)" : undefined,
              }}
            >
              <div
                className="p-3 space-y-2 cursor-pointer"
                onClick={() => handleToggleRow(c)}
                role="button"
                tabIndex={0}
                aria-expanded={detailMode === "inline-freeze" ? isExpanded : undefined}
                aria-pressed={detailMode === "drawer" ? isDrawerSelected : undefined}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    handleToggleRow(c);
                  }
                }}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className={`pg-proto-badge pg-proto-${c.protocol.kind}`}>
                        {c.protocol.label}
                      </span>
                      <span
                        className="mono font-semibold truncate text-[12px]"
                        style={{ color: "var(--text-primary)" }}
                      >
                        {c.targetHost}
                      </span>
                      {c.metadata?.destinationPort && (
                        <span
                          className="mono text-[10.5px] shrink-0 tabular-nums"
                          style={{ color: "var(--text-muted)" }}
                        >
                          :{c.metadata.destinationPort}
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5 flex-wrap text-[11px] mt-1">
                      {c.isContainer ? (
                        <span
                          className="inline-flex items-center gap-1.5 font-medium"
                          style={{ color: "var(--text-primary)" }}
                        >
                          <DeviceIcon
                            iconUrl={c.containerIconUrl}
                            alt=""
                            size={20}
                            fallback={<Box size={11} style={{ color: "var(--accent)" }} />}
                          />
                          <span>
                            {c.containerHost} · {c.containerName}
                          </span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 font-medium" style={{ color: "var(--text-primary)" }}>
                          <DeviceIcon iconUrl={c.deviceIconUrl} alt="" size={20} />
                          <span>{c.deviceName}</span>
                        </span>
                      )}
                      <span
                        className="mono text-[10.5px] tabular-nums"
                        style={{ color: "var(--text-muted)" }}
                      >
                        {c.sourceIp && c.deviceName !== c.sourceIp ? `(${c.sourceIp}) · ` : "· "}
                        {c.closedAt != null && `${formatClockTime(c.closedAt)} 断开 · `}
                        {formatConnectionDuration(c.start, c.closedAt)}
                      </span>
                    </div>
                  </div>

                  <div
                    className="flex items-center gap-1 shrink-0"
                    onClick={(e) => e.stopPropagation()}
                  >
                    {addTarget && (
                      <button
                        type="button"
                        className="pg-conn-action-btn pg-conn-action-add"
                        style={{
                          background: "var(--surface-2)",
                          borderColor: "var(--border)",
                        }}
                        onClick={() => onAddRule(addTarget)}
                        title="快速加入分流规则"
                        aria-label="快速加入分流规则"
                      >
                        <Plus size={14} />
                      </button>
                    )}
                    {!showHistory && <button
                      type="button"
                      className="pg-conn-action-btn pg-conn-action-close"
                      style={{
                        background: "var(--surface-2)",
                        borderColor: "var(--border)",
                      }}
                      disabled={closingId === c.id}
                      onClick={() => void handleCloseOne(c.id)}
                      title="断开此连接"
                      aria-label="断开此连接"
                    >
                      {closingId === c.id ? (
                        <Loader2 size={13} className="animate-spin" />
                      ) : (
                        <X size={14} />
                      )}
                    </button>}
                  </div>
                </div>

                <div className="flex flex-col gap-1.5">
                  <RuleCell parsed={c.parsedRule} rawTitle={c.rawRuleTitle} layout="inline" />
                  <ChainCell split={c.chainSplit} compact />
                </div>

                <div
                  className="flex items-center justify-between text-[11px] mono tabular-nums pt-1.5"
                  style={{ borderTop: "1px solid var(--grid)" }}
                >
                  <span className="inline-flex items-center gap-1" style={{ color: "var(--good-ink)" }}>
                    <ArrowDown size={11} /> {formatBytes(c.download)}
                    {c.downSpeed > 0 && (
                      <span
                        className="px-1 py-0 rounded text-[10px] font-semibold"
                        style={{ background: "var(--good-soft)" }}
                      >
                        {formatSpeed(c.downSpeed)}
                      </span>
                    )}
                  </span>
                  <span className="inline-flex items-center gap-1" style={{ color: "var(--accent)" }}>
                    <ArrowUp size={11} /> {formatBytes(c.upload)}
                    {c.upSpeed > 0 && (
                      <span
                        className="px-1 py-0 rounded text-[10px] font-semibold"
                        style={{ background: "var(--accent-soft)" }}
                      >
                        {formatSpeed(c.upSpeed)}
                      </span>
                    )}
                  </span>
                </div>
              </div>

              {detailMode === "inline-freeze" && (
                <SmoothCollapse open={isExpanded} lazy>
                  <div style={{ background: "var(--surface-2)", borderTop: "1px solid var(--grid)" }}>
                    <ConnectionDetailPanel
                      conn={c}
                      closing={closingId === c.id}
                      closedInBackground={isClosedInBg}
                      onCopy={handleCopyText}
                      onAddRule={onAddRule}
                      onCloseOne={(id) => void handleCloseOne(id)}
                    />
                  </div>
                </SmoothCollapse>
              )}
            </div>
          );
        })}

        {filtered.length === 0 && (
          <div className="pp-card p-8 text-center text-xs space-y-2" style={{ color: "var(--text-muted)" }}>
            <div>
              {emptyMessage}
            </div>
            {displayEnriched.length > 0 && hasActiveFilters && (
              <button
                type="button"
                className="pp-btn !py-1 !px-2.5 text-xs"
                onClick={resetFilters}
              >
                重置筛选
              </button>
            )}
          </div>
        )}
      </div>

      {/* Right-Side Inspector Drawer */}
      {detailMode === "drawer" && (
        <ConnectionInspectorDrawer
          conn={drawerState.snapshot}
          isLive={drawerState.isLive}
          closedAt={drawerState.closedAt}
          streamPaused={paused}
          closing={Boolean(drawerState.selectedId && closingId === drawerState.selectedId)}
          modalOpen={confirmCloseAll || confirmClear}
          onClose={handleCloseDrawer}
          onCopy={handleCopyText}
          onAddRule={onAddRule}
          onDisconnect={(id) => void handleCloseOne(id)}
        />
      )}

      <ConfirmDialog
        open={confirmClear}
        title="清空断开历史"
        description="确定清空全部断开记录吗？清空后无法恢复，活跃连接不受影响。"
        confirmLabel="确认清空"
        busy={clearing}
        onConfirm={clearHistory}
        onCancel={() => setConfirmClear(false)}
      />

      {/* Disconnect All Confirm Dialog */}
      <ConfirmDialog
        open={confirmCloseAll}
        title="断开全部活跃连接"
        targetName={`当前共 ${enriched.length} 条活跃连接`}
        description="确定立即断开代理网关上全部活跃连接吗？正在进行的下载、会话或长连接会短暂中断并自动重连。"
        confirmLabel="确认断开全部"
        busy={closingAll}
        onConfirm={handleCloseAll}
        onCancel={() => setConfirmCloseAll(false)}
      />
    </div>
  );
}
