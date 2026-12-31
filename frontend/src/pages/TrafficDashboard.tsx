import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Box,
  CheckCircle2,
  Cpu,
  Filter,
  Gauge,
  Globe,
  Laptop,
  Pencil,
  Plus,
  RefreshCw,
  Server,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { DeviceIcon, isSafeDeviceIconUrl } from "../components/DeviceIcon";
import { Modal } from "../components/Modal";
import { useToast } from "../components/ToastProvider";
import { SectionCard } from "../components/ui";
import { spotlightCardHandlers } from "../hooks/useUiMotion";
import type {
  ConnAgentHealth,
  FeatureFlags,
  QuotaForecastMonitor,
  TrafficClientRow,
  TrafficDevicesResponse,
  TrafficLeaksResponse,
  TrafficRange,
  TrafficScope,
  TrafficSummaryResponse,
  TrafficTrendPoint,
} from "../types";
import { formatBytes, formatGB } from "../utils/format";
import { hasAnyTrendTraffic, hasTrendPointTraffic, resolveTrendHoverIndex } from "../utils/uiHelpers";

interface TrafficDashboardProps {
  features?: FeatureFlags;
  onAddRule: (domainOrIp: string) => void;
  onGoOverview: () => void;
}

const RANGE_OPTIONS: { value: TrafficRange; label: string }[] = [
  { value: "24h", label: "24 小时" },
  { value: "7d", label: "7 天" },
  { value: "30d", label: "30 天" },
];

const SCOPE_OPTIONS: { value: TrafficScope; label: string }[] = [
  { value: "all", label: "全部" },
  { value: "proxy", label: "代理" },
  { value: "direct", label: "直连" },
  { value: "metered", label: "配额节点" },
];

const TIER_OPTIONS: { value: string; label: string }[] = [
  { value: "", label: "全部等级" },
  { value: "premium", label: "优质" },
  { value: "standard", label: "标准" },
  { value: "bulk", label: "大流量" },
];

function formatFullTs(ts: number, bucketSec: number): string {
  const d = new Date(ts * 1000);
  if (bucketSec >= 86400) {
    return d.toLocaleDateString("zh-CN", { month: "2-digit", day: "2-digit", weekday: "short" });
  }
  return d.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function tierLabel(tier: string): string {
  if (tier === "premium") return "优质";
  if (tier === "bulk") return "大流量";
  if (tier === "direct") return "直连";
  return "标准";
}

function StackedTrendChart({
  points,
  bucketSec,
}: {
  points: TrafficTrendPoint[];
  bucketSec: number;
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const [containerWidth, setContainerWidth] = useState(760);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const sync = () => {
      const next = Math.round(el.getBoundingClientRect().width);
      if (Number.isFinite(next) && next > 0) {
        setContainerWidth((prev) => (Math.abs(prev - next) >= 4 ? next : prev));
      }
    };
    sync();
    const ro = new ResizeObserver(sync);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const width = Math.max(480, Number.isFinite(containerWidth) && containerWidth > 0 ? containerWidth : 760);
  const height = 190;
  const padL = 54;
  const padR = 14;
  const padT = 14;
  const padB = 26;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const hasAnyData = useMemo(() => hasAnyTrendTraffic(points), [points]);

  const maxTotal = useMemo(() => {
    const mx = Math.max(0, ...points.map((p) => p.total_bytes));
    return mx > 0 ? mx * 1.12 : 1024;
  }, [points]);

  const yTicks = useMemo(() => {
    return [0, 0.5, 1].map((ratio) => ({
      ratio,
      val: maxTotal * ratio,
      y: padT + plotH * (1 - ratio),
    }));
  }, [maxTotal, plotH]);

  if (points.length === 0) {
    return (
      <div ref={containerRef} className="relative">
        <div
          className="h-44 rounded-lg flex flex-col items-center justify-center text-xs gap-1.5"
          style={{ background: "var(--surface-2)", color: "var(--text-muted)" }}
        >
          <Activity size={18} />
          <span>暂无该筛选条件下的趋势样本（采集器每 30 秒落盘一次）</span>
        </div>
      </div>
    );
  }

  const slotW = plotW / points.length;
  const barW = Math.max(4, Math.min(28, slotW * 0.68));
  const minLabelGapPx = 72;
  const labelEvery = Math.max(1, Math.ceil(minLabelGapPx / Math.max(1, slotW)));
  const lastIdx = points.length - 1;
  const activeHoverIdx = resolveTrendHoverIndex(points, hoverIdx);
  const hovered = activeHoverIdx !== null ? points[activeHoverIdx] : null;

  return (
    <div ref={containerRef} className="relative">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-48 select-none"
        onMouseLeave={() => setHoverIdx(null)}
        role="img"
        aria-label="流量趋势堆叠柱状图"
      >
        {/* Horizontal grid lines + Y-axis labels */}
        {yTicks.map((t, i) => (
          <g key={i}>
            <line
              x1={padL}
              y1={t.y}
              x2={width - padR}
              y2={t.y}
              stroke="var(--grid)"
              strokeWidth="1"
              strokeDasharray={i === 0 ? undefined : "3 3"}
            />
            <text
              x={padL - 6}
              y={t.y + 3.5}
              textAnchor="end"
              fontSize="10"
              fill="var(--text-muted)"
              className="mono"
            >
              {t.val === 0 ? "0" : formatBytes(t.val, 0)}
            </text>
          </g>
        ))}

        {/* Stacked bars: bottom = metered, middle = other_proxy, top = direct */}
        {points.map((p, idx) => {
          const cx = padL + idx * slotW + slotW / 2;
          const x = cx - barW / 2;
          const hasData = hasAnyData && hasTrendPointTraffic(p);
          const isHover = hasData && activeHoverIdx === idx;

          const hMetered = (p.metered_bytes / maxTotal) * plotH;
          const hOther = (p.other_proxy_bytes / maxTotal) * plotH;
          const hDirect = (p.direct_bytes / maxTotal) * plotH;

          const yMetered = padT + plotH - hMetered;
          const yOther = yMetered - hOther;
          const yDirect = yOther - hDirect;

          return (
            <g
              key={p.ts}
              onMouseEnter={() => setHoverIdx(hasData ? idx : null)}
              onMouseLeave={hasData ? () => setHoverIdx((cur) => (cur === idx ? null : cur)) : undefined}
              className={hasData ? "cursor-pointer pg-chart-col" : "pg-chart-col"}
            >
              {/* Full-slot hit zone + crisp subtle hover highlight (only for buckets with traffic) */}
              {hasData && (
                <rect
                  x={padL + idx * slotW}
                  y={padT}
                  width={slotW}
                  height={plotH}
                  fill="var(--accent-soft)"
                  opacity={isHover ? 0.42 : 0}
                  rx={3}
                  className="pg-chart-slot"
                />
              )}
              {hasData && (
                <g
                  className="pg-chart-bars"
                  style={{
                    filter: isHover
                      ? "drop-shadow(0 0 4px color-mix(in srgb, var(--accent) 42%, transparent))"
                      : undefined,
                  }}
                >
                  {hMetered > 0.5 && (
                    <rect
                      x={x}
                      y={yMetered}
                      width={barW}
                      height={hMetered}
                      fill="var(--warning)"
                      opacity={isHover ? 1 : 0.9}
                      rx={1.5}
                      className="pg-chart-bar"
                    />
                  )}
                  {hOther > 0.5 && (
                    <rect
                      x={x}
                      y={yOther}
                      width={barW}
                      height={hOther}
                      fill="var(--accent)"
                      opacity={isHover ? 1 : 0.85}
                      rx={1.5}
                      className="pg-chart-bar"
                    />
                  )}
                  {hDirect > 0.5 && (
                    <rect
                      x={x}
                      y={yDirect}
                      width={barW}
                      height={hDirect}
                      fill="var(--good)"
                      opacity={isHover ? 0.92 : 0.55}
                      rx={1.5}
                      className="pg-chart-bar"
                    />
                  )}
                </g>
              )}
              {(idx === lastIdx ||
                (idx % labelEvery === 0 && (lastIdx - idx) * slotW >= minLabelGapPx)) && (
                <text
                  x={cx}
                  y={height - 7}
                  textAnchor="middle"
                  fontSize="10"
                  fill={isHover ? "var(--text-primary)" : "var(--text-muted)"}
                  className="mono"
                >
                  {p.label}
                </text>
              )}
            </g>
          );
        })}
      </svg>

      {/* Fixed-Height Interactive Summary Bar (0px layout shift on hover) */}
      <div
        className="mt-1.5 px-3 py-2 rounded-lg text-[11px] h-[58px] overflow-hidden flex flex-col justify-center gap-1 transition-colors"
        style={{
          background: "var(--surface-2)",
          border: `1px solid ${hovered ? "color-mix(in srgb, var(--accent) 32%, var(--border))" : "var(--border)"}`,
        }}
      >
        {hovered && activeHoverIdx !== null ? (
          <div key={hovered.ts} className="pg-fade-swap flex flex-col justify-center gap-1 min-w-0">
            <div className="flex items-center justify-between gap-3 min-w-0 whitespace-nowrap overflow-hidden font-sans">
              <div className="flex items-center gap-2 min-w-0 truncate">
                <span className="font-mono tabular-nums font-semibold">{formatFullTs(hovered.ts, bucketSec)}</span>
                <span className="font-semibold">
                  总计 <span className="font-mono tabular-nums">{formatBytes(hovered.total_bytes)}</span>
                </span>
                <span className="font-mono tabular-nums hidden sm:inline" style={{ color: "var(--text-secondary)" }}>
                  (↓ {formatBytes(hovered.download_bytes)} / ↑ {formatBytes(hovered.upload_bytes)})
                </span>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <span style={{ color: "var(--warning-ink)" }}>
                  ● 配额 <span className="font-mono tabular-nums">{formatBytes(hovered.metered_bytes)}</span>
                </span>
                <span style={{ color: "var(--accent)" }}>
                  ● 代理 <span className="font-mono tabular-nums">{formatBytes(hovered.other_proxy_bytes)}</span>
                </span>
                <span style={{ color: "var(--good-ink)" }}>
                  ● 直连 <span className="font-mono tabular-nums">{formatBytes(hovered.direct_bytes)}</span>
                </span>
              </div>
            </div>
            <div
              className="flex items-center gap-1.5 text-[10px] font-sans whitespace-nowrap overflow-hidden"
              style={{ color: "var(--text-muted)" }}
            >
              {Object.keys(hovered.by_outbound || {}).length > 0 ? (
                <>
                  <span className="shrink-0">Top 出口：</span>
                  {Object.entries(hovered.by_outbound)
                    .slice(0, 4)
                    .map(([ob, bytes]) => (
                      <span key={ob} className="pp-chip !py-0 !px-1.5 text-[10px] shrink-0">
                        <span>{ob}</span>
                        <span className="font-mono tabular-nums">{formatBytes(bytes)}</span>
                      </span>
                    ))}
                </>
              ) : (
                <span>该时段无额外出口明细</span>
              )}
            </div>
          </div>
        ) : (
          <div key="idle" className="pg-fade-swap text-[11px] text-center" style={{ color: "var(--text-muted)" }}>
            {hasAnyData ? "悬停柱状图查看各时段流量与 Top 出口明细" : "当前筛选范围内各时段暂无流量数据"}
          </div>
        )}
      </div>
    </div>
  );
}

export function TrafficDashboard({ features, onAddRule, onGoOverview }: TrafficDashboardProps) {
  const [range, setRange] = useState<TrafficRange>("24h");
  const [scope, setScope] = useState<TrafficScope>("all");
  const [tier, setTier] = useState<string>("");
  const [tag, setTag] = useState<string>("");
  const [outbound, setOutbound] = useState<string>("");
  const [clientKey, setClientKey] = useState<string>("");
  const [clientLabel, setClientLabel] = useState<string>("");
  const [scene, setScene] = useState<string>("");

  const [summary, setSummary] = useState<TrafficSummaryResponse | null>(null);
  const [leaks, setLeaks] = useState<TrafficLeaksResponse | null>(null);
  const [forecast, setForecast] = useState<QuotaForecastMonitor[]>([]);
  const [agents, setAgents] = useState<ConnAgentHealth[]>([]);
  const [devicesInfo, setDevicesInfo] = useState<TrafficDevicesResponse | null>(null);

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [syncingUnifi, setSyncingUnifi] = useState(false);
  const [syncingIkuai, setSyncingIkuai] = useState(false);
  const [syncingOpenwrt, setSyncingOpenwrt] = useState(false);
  const [syncingAsus, setSyncingAsus] = useState(false);
  const { flash } = useToast();

  // Alias modal state
  const [aliasModalIp, setAliasModalIp] = useState<string | null>(null);
  const [aliasValue, setAliasValue] = useState("");
  const [aliasNote, setAliasNote] = useState("");
  const [aliasHasManual, setAliasHasManual] = useState(false);
  const [savingAlias, setSavingAlias] = useState(false);

  const fetchSummary = useCallback(async () => {
    const s = await api.getTrafficSummary({
      range,
      scope,
      tier: tier || undefined,
      tag: tag || undefined,
      outbound: outbound || undefined,
      client_key: clientKey || undefined,
      scene: scene || undefined,
    });
    setSummary(s);
  }, [range, scope, tier, tag, outbound, clientKey, scene]);

  const fetchAux = useCallback(async () => {
    const leakRange: "24h" | "7d" = range === "24h" ? "24h" : "7d";
    const [lk, fc, ag, dev] = await Promise.all([
      api.getTrafficLeaks(leakRange).catch(() => null),
      api.getQuotaForecast().catch(() => null),
      api.getConnAgents().catch(() => null),
      api.listTrafficDevices().catch(() => null),
    ]);
    if (lk) setLeaks(lk);
    if (fc) setForecast(fc.monitors || []);
    if (ag) setAgents(ag.agents || []);
    if (dev) setDevicesInfo(dev);
  }, [range]);

  const refreshAll = useCallback(
    async (silent = false) => {
      if (!silent) setRefreshing(true);
      try {
        await Promise.all([fetchSummary(), fetchAux()]);
      } catch (ex) {
        if (!silent) {
          flash("error", `加载流量统计失败：${ex instanceof Error ? ex.message : String(ex)}`);
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [fetchSummary, fetchAux]
  );

  useEffect(() => {
    void refreshAll(false);
  }, [refreshAll]);

  // Light auto-refresh every 30s to align with SQLite flush cadence
  useEffect(() => {
    const timer = window.setInterval(() => {
      void refreshAll(true);
    }, 30000);
    return () => window.clearInterval(timer);
  }, [refreshAll]);

  const openAliasEditor = (row: TrafficClientRow, e: React.MouseEvent) => {
    e.stopPropagation();
    if (!row.source_ip) return;
    const existing = devicesInfo?.devices.find((d) => d.ip === row.source_ip);
    setAliasModalIp(row.source_ip);
    setAliasValue(existing?.manual_alias || (row.device_source === "manual" ? row.device_name : "") || "");
    setAliasNote(existing?.manual_note || "");
    setAliasHasManual(Boolean(existing?.manual_alias));
  };

  const handleSaveAlias = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!aliasModalIp || !aliasValue.trim()) return;
    setSavingAlias(true);
    try {
      const nextDev = await api.setDeviceAlias(aliasModalIp, aliasValue.trim(), aliasNote.trim());
      setDevicesInfo(nextDev);
      setAliasModalIp(null);
      flash("ok", `已保存 ${aliasModalIp} 的自定义设备名「${aliasValue.trim()}」`);
      await fetchSummary();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingAlias(false);
    }
  };

  const handleDeleteAlias = async () => {
    if (!aliasModalIp) return;
    setSavingAlias(true);
    try {
      const nextDev = await api.deleteDeviceAlias(aliasModalIp);
      setDevicesInfo(nextDev);
      setAliasModalIp(null);
      flash("ok", `已清除 ${aliasModalIp} 的手动别名`);
      await fetchSummary();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingAlias(false);
    }
  };

  const handleSyncUnifi = async () => {
    setSyncingUnifi(true);
    try {
      const res = await api.syncUnifiDevices();
      if (res.ok) {
        flash("ok", `UniFi 设备名同步完成（共同步 ${res.synced_count} 条 IP 映射）`);
        await refreshAll(true);
      } else {
        flash("error", res.error || "UniFi 同步失败");
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSyncingUnifi(false);
    }
  };

  const handleSyncIkuai = async () => {
    setSyncingIkuai(true);
    try {
      const res = await api.syncIkuaiDevices();
      if (res.ok) {
        flash("ok", `爱快设备名同步完成（共同步 ${res.synced_count} 条 IP 映射）`);
        await refreshAll(true);
      } else {
        flash("error", res.error || "爱快同步失败");
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSyncingIkuai(false);
    }
  };

  const handleSyncOpenwrt = async () => {
    setSyncingOpenwrt(true);
    try {
      const res = await api.syncOpenwrtDevices();
      if (res.ok) {
        flash("ok", `OpenWrt 设备名同步完成（共同步 ${res.synced_count} 条 IP 映射）`);
        await refreshAll(true);
      } else {
        flash("error", res.error || "OpenWrt 同步失败");
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSyncingOpenwrt(false);
    }
  };

  const handleSyncAsus = async () => {
    setSyncingAsus(true);
    try {
      const res = await api.syncAsusDevices();
      if (res.ok) {
        flash("ok", `华硕路由器设备名同步完成（共同步 ${res.synced_count} 条 IP 映射）`);
        await refreshAll(true);
      } else {
        flash("error", res.error || "华硕路由器同步失败");
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSyncingAsus(false);
    }
  };

  const hasActiveDrilldown = Boolean(clientKey || outbound || scene || tier || tag);

  const clearAllFilters = () => {
    setTier("");
    setTag("");
    setOutbound("");
    setClientKey("");
    setClientLabel("");
    setScene("");
  };

  const kpis = summary?.kpis;
  const collector = summary?.collector;
  const maxClientBytes = Math.max(1, ...(summary?.clients || []).map((c) => c.total_bytes));
  const maxDomainBytes = Math.max(1, ...(summary?.domains || []).map((d) => d.total_bytes));

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-lg sm:text-xl font-semibold m-0">流量大盘</h2>

        <div className="flex items-center gap-2 flex-wrap">
          {collector && (
            <span
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-medium"
              style={{
                background: collector.connected ? "var(--good-soft)" : "var(--surface-2)",
                color: collector.connected ? "var(--good-ink)" : "var(--text-muted)",
              }}
              title={
                collector.last_flush_at
                  ? `最近落盘：${new Date(collector.last_flush_at).toLocaleString("zh-CN", { hour12: false })} · DB ${formatBytes(collector.db_size_bytes)}`
                  : "等待首次落盘"
              }
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${collector.connected ? "pg-sonar-dot" : ""}`}
                style={{ background: collector.connected ? "var(--good)" : "var(--warning)" }}
              />
              {collector.connected
                ? `采集中 (${collector.active_connections} 连接)`
                : collector.enabled
                ? "等待代理网关连接流"
                : "采集已停用"}
            </span>
          )}
          <button
            type="button"
            className="pp-btn text-xs"
            disabled={refreshing}
            onClick={() => void refreshAll(false)}
          >
            <RefreshCw size={13} className={refreshing ? "animate-spin" : ""} /> 刷新
          </button>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="pp-card p-3 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          {/* Time Range */}
          <div className="inline-flex items-center rounded-lg p-0.5" style={{ background: "var(--surface-2)" }}>
            {RANGE_OPTIONS.map((opt) => {
              const active = range === opt.value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setRange(opt.value)}
                  className="px-2.5 py-1 rounded-md text-xs cursor-pointer transition"
                  style={{
                    background: active ? "var(--surface-1)" : "transparent",
                    color: active ? "var(--accent)" : "var(--text-secondary)",
                    fontWeight: active ? 600 : 400,
                    boxShadow: active ? "0 1px 2px rgba(0,0,0,0.08)" : "none",
                  }}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>

          {/* Generic Scope */}
          <div className="flex items-center gap-1.5 flex-wrap">
            {SCOPE_OPTIONS.map((opt) => {
              const active = scope === opt.value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setScope(opt.value)}
                  className="px-2.5 py-1 rounded-full text-xs cursor-pointer transition"
                  style={{
                    background: active
                      ? opt.value === "metered"
                        ? "var(--warning)"
                        : "var(--accent)"
                      : "var(--surface-2)",
                    color: active
                      ? opt.value === "metered"
                        ? "#2b1d00"
                        : "#ffffff"
                      : "var(--text-secondary)",
                    fontWeight: active ? 600 : 400,
                  }}
                >
                  {opt.label}
                  {opt.value === "metered" && summary && summary.metered_nodes.length > 0 && (
                    <span className="ml-1 opacity-80">({summary.metered_nodes.length})</span>
                  )}
                </button>
              );
            })}
          </div>
        </div>

        {/* Secondary node metadata filters (Tier / Tags / Specific Outbound) */}
        <div className="flex flex-wrap items-center gap-2 text-xs pt-1" style={{ borderTop: "1px solid var(--grid)" }}>
          <span className="inline-flex items-center gap-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
            <Filter size={12} /> 节点筛选：
          </span>

          <div className="flex items-center gap-1 flex-wrap">
            {TIER_OPTIONS.map((opt) => {
              const active = tier === opt.value;
              return (
                <button
                  key={opt.value || "all-tier"}
                  type="button"
                  onClick={() => setTier(active ? "" : opt.value)}
                  className="px-2 py-0.5 rounded-md text-[11px] cursor-pointer transition"
                  style={{
                    background: active ? "var(--accent-soft)" : "var(--surface-2)",
                    color: active ? "var(--accent)" : "var(--text-secondary)",
                    border: active ? "1px solid var(--accent)" : "1px solid transparent",
                    fontWeight: active ? 600 : 400,
                  }}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>

          {(summary?.available_tags || []).length > 0 && (
            <div className="flex items-center gap-1 flex-wrap">
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                标签：
              </span>
              {summary?.available_tags.map((t) => {
                const active = tag === t;
                return (
                  <button
                    key={t}
                    type="button"
                    onClick={() => setTag(active ? "" : t)}
                    className="px-2 py-0.5 rounded-full text-[11px] cursor-pointer transition"
                    style={{
                      background: active ? "var(--accent)" : "var(--chip)",
                      color: active ? "#ffffff" : "var(--text-secondary)",
                    }}
                  >
                    #{t}
                  </button>
                );
              })}
            </div>
          )}

          {(summary?.available_outbounds || []).length > 0 && (
            <select
              className="pp-input !py-1 text-[11px] ml-auto"
              value={outbound}
              onChange={(e) => setOutbound(e.target.value)}
              aria-label="按出口节点筛选"
            >
              <option value="">全部出口节点</option>
              {summary?.available_outbounds.map((ob) => (
                <option key={ob} value={ob}>
                  {ob}
                </option>
              ))}
            </select>
          )}
        </div>

        {/* Active Drill-Down Chip Bar */}
        {hasActiveDrilldown && (
          <div className="flex items-center gap-1.5 flex-wrap pt-1.5 text-xs" style={{ borderTop: "1px solid var(--grid)" }}>
            <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
              当前筛选：
            </span>
            {clientKey && (
              <span className="pp-chip pp-chip-scene text-[11px]">
                客户端：{clientLabel || clientKey}
                <button
                  type="button"
                  className="ml-1 cursor-pointer bg-transparent border-0 p-0 text-inherit"
                  onClick={() => {
                    setClientKey("");
                    setClientLabel("");
                  }}
                >
                  <X size={11} />
                </button>
              </span>
            )}
            {outbound && (
              <span className="pp-chip pp-chip-scene text-[11px]">
                出口：{outbound}
                <button
                  type="button"
                  className="ml-1 cursor-pointer bg-transparent border-0 p-0 text-inherit"
                  onClick={() => setOutbound("")}
                >
                  <X size={11} />
                </button>
              </span>
            )}
            {scene && (
              <span className="pp-chip pp-chip-scene text-[11px]">
                场景：{scene}
                <button
                  type="button"
                  className="ml-1 cursor-pointer bg-transparent border-0 p-0 text-inherit"
                  onClick={() => setScene("")}
                >
                  <X size={11} />
                </button>
              </span>
            )}
            {tier && (
              <span className="pp-chip pp-chip-scene text-[11px]">
                等级：{tierLabel(tier)}
                <button
                  type="button"
                  className="ml-1 cursor-pointer bg-transparent border-0 p-0 text-inherit"
                  onClick={() => setTier("")}
                >
                  <X size={11} />
                </button>
              </span>
            )}
            {tag && (
              <span className="pp-chip pp-chip-scene text-[11px]">
                标签：#{tag}
                <button
                  type="button"
                  className="ml-1 cursor-pointer bg-transparent border-0 p-0 text-inherit"
                  onClick={() => setTag("")}
                >
                  <X size={11} />
                </button>
              </span>
            )}
            <button
              type="button"
              className="pg-inline-action pg-inline-action-muted text-[11px] cursor-pointer bg-transparent border-0 !ml-auto"
              style={{ color: "var(--text-secondary)" }}
              onClick={clearAllFilters}
            >
              清空筛选
            </button>
          </div>
        )}
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 font-sans">
        {/* KPI 1: Total Traffic */}
        <div
          {...spotlightCardHandlers}
          className="pp-card pg-spotlight-card pg-kpi-stagger p-3.5 flex flex-col justify-between gap-1.5"
          style={{ "--stagger-idx": 0 } as React.CSSProperties}
        >
          <div className="flex items-center justify-between gap-2 text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
            <span>总流量（{RANGE_OPTIONS.find((r) => r.value === range)?.label}）</span>
            <span className="pp-chip !py-0 !px-1.5 text-[10px] tabular-nums shrink-0">
              {kpis?.conn_count ?? 0} 连接
            </span>
          </div>
          <div className="text-xl font-bold mono tabular-nums">{loading ? "..." : formatBytes(kpis?.total_bytes)}</div>
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] tabular-nums" style={{ color: "var(--text-muted)" }}>
              <span className="mono">↓ {formatBytes(kpis?.download_bytes)} · ↑ {formatBytes(kpis?.upload_bytes)}</span>
              <span className="font-medium" style={{ color: "var(--accent)" }}>代理 {kpis?.proxy_ratio_pct ?? 0}%</span>
            </div>
            <div className="h-1.5 rounded-full overflow-hidden flex" style={{ background: "var(--surface-2)" }}>
              <div
                className="transition-[width] duration-300 ease-out motion-reduce:transition-none"
                style={{ width: `${Math.min(100, kpis?.proxy_ratio_pct ?? 0)}%`, background: "var(--accent)" }}
              />
              <div
                className="transition-[width] duration-300 ease-out motion-reduce:transition-none"
                style={{ width: `${Math.max(0, 100 - (kpis?.proxy_ratio_pct ?? 0))}%`, background: "var(--good)", opacity: 0.5 }}
              />
            </div>
          </div>
        </div>

        {/* KPI 2: Metered Nodes */}
        <button
          type="button"
          {...spotlightCardHandlers}
          onClick={() => setScope(scope === "metered" ? "all" : "metered")}
          className="pp-card pg-spotlight-card pg-kpi-stagger p-3.5 flex flex-col justify-between gap-1.5 text-left cursor-pointer"
          style={
            {
              borderColor: scope === "metered" ? "var(--warning)" : "var(--border)",
              "--stagger-idx": 1,
            } as React.CSSProperties
          }
        >
          <div className="flex items-center justify-between gap-2 text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
            <span className="inline-flex items-center gap-1">
              <Gauge size={12} style={{ color: "var(--warning-ink)" }} /> 配额节点流量
            </span>
            <span className="pp-chip !py-0 !px-1.5 text-[10px] tabular-nums shrink-0">
              {summary?.metered_nodes.length ?? 0} 节点
            </span>
          </div>
          <div className="text-xl font-bold mono tabular-nums" style={{ color: "var(--warning-ink)" }}>
            {loading ? "..." : formatBytes(kpis?.metered_bytes)}
          </div>
          <div className="text-[11px] flex items-center justify-between gap-2" style={{ color: "var(--text-muted)" }}>
            <span className="tabular-nums">占当前视图 {kpis?.metered_ratio_pct ?? 0}%</span>
            <span
              className="text-[11px] font-medium transition hover:opacity-75 shrink-0"
              style={{ color: "var(--accent)" }}
            >
              {scope === "metered" ? "查看全部" : "仅看配额节点"}
            </span>
          </div>
        </button>

        {/* KPI 3: Top Client / Container */}
        <div
          {...spotlightCardHandlers}
          className="pp-card pg-spotlight-card pg-kpi-stagger p-3.5 flex flex-col justify-between gap-1.5 cursor-pointer"
          style={{ "--stagger-idx": 2 } as React.CSSProperties}
          onClick={() => {
            if (kpis?.top_client) {
              setClientKey(kpis.top_client.client_key);
              setClientLabel(kpis.top_client.display_name);
            }
          }}
        >
          <div className="flex items-center justify-between gap-2 text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
            <span>最高流量客户端 / 容器</span>
            {kpis?.top_client?.container_name ? (
              <Box size={12} style={{ color: "var(--accent)" }} />
            ) : (
              <Laptop size={12} style={{ color: "var(--text-muted)" }} />
            )}
          </div>
          <div className="flex items-center gap-2 min-w-0">
            <DeviceIcon
              iconUrl={kpis?.top_client?.device_icon_url}
              alt=""
              size={26}
            />
            <div className="text-[15px] font-semibold truncate" title={kpis?.top_client?.display_name || "-"}>
              {kpis?.top_client?.display_name || "暂无数据"}
            </div>
          </div>
          <div className="flex items-center justify-between gap-2 text-[11px]" style={{ color: "var(--text-muted)" }}>
            <span className="mono tabular-nums">{kpis?.top_client ? formatBytes(kpis.top_client.total_bytes) : "-"}</span>
            {kpis?.top_client && (
              <span
                className="text-[11px] font-medium transition hover:opacity-75 shrink-0"
                style={{ color: "var(--accent)" }}
              >
                筛选此项 →
              </span>
            )}
          </div>
        </div>

        {/* KPI 4: Top Domain */}
        <div
          {...spotlightCardHandlers}
          className="pp-card pg-spotlight-card pg-kpi-stagger p-3.5 flex flex-col justify-between gap-1.5"
          style={{ "--stagger-idx": 3 } as React.CSSProperties}
        >
          <div className="flex items-center justify-between gap-2 text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
            <span>最高流量域名</span>
            <Globe size={12} style={{ color: "var(--text-muted)" }} />
          </div>
          <div className="text-[15px] font-semibold mono truncate" title={kpis?.top_domain?.sample_host || "-"}>
            {kpis?.top_domain?.domain_root || "暂无数据"}
          </div>
          <div className="flex items-center justify-between gap-2 text-[11px]">
            <span className="mono tabular-nums" style={{ color: "var(--text-muted)" }}>
              {kpis?.top_domain ? formatBytes(kpis.top_domain.total_bytes) : "-"}
            </span>
            {kpis?.top_domain && (
              <button
                type="button"
                className="text-[11px] font-medium cursor-pointer bg-transparent border-0 p-0 transition hover:opacity-75 shrink-0"
                style={{ color: "var(--accent)" }}
                onClick={() => onAddRule(kpis.top_domain!.domain_root)}
              >
                + 加规则
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Interactive Trend Chart */}
      <SectionCard
        title="流量趋势分布"
        className="!p-4 !space-y-2"
        actions={
          <div className="flex items-center gap-3 text-[11px]" style={{ color: "var(--text-secondary)" }}>
            <span className="inline-flex items-center gap-1">
              <span className="w-2.5 h-2.5 rounded-sm inline-block" style={{ background: "var(--warning)" }} />
              配额节点
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="w-2.5 h-2.5 rounded-sm inline-block" style={{ background: "var(--accent)" }} />
              其他代理
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="w-2.5 h-2.5 rounded-sm inline-block" style={{ background: "var(--good)", opacity: 0.6 }} />
              直连
            </span>
          </div>
        }
      >
        <StackedTrendChart points={summary?.trend || []} bucketSec={summary?.bucket_sec || 3600} />
      </SectionCard>

      {/* Main 2-Column Drill-Down: Clients/Containers & Domains */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Clients / Containers Ranking */}
        <div className="pp-card p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold m-0">客户端 / 容器排行</h3>
            <span className="pp-chip text-[11px]">{summary?.clients.length ?? 0} 项</span>
          </div>

          <div className="space-y-1.5 max-h-[380px] overflow-y-auto pr-0.5">
            {(summary?.clients || []).map((c) => {
              const isSelected = clientKey === c.client_key;
              const isContainer = Boolean(c.container_host && c.container_name);
              const barPct = Math.max(2, Math.round((c.total_bytes / maxClientBytes) * 100));
              return (
                <div
                  key={c.client_key}
                  onClick={() => {
                    if (isSelected) {
                      setClientKey("");
                      setClientLabel("");
                    } else {
                      setClientKey(c.client_key);
                      setClientLabel(c.display_name);
                    }
                  }}
                  className="p-2.5 rounded-lg cursor-pointer transition space-y-1"
                  style={{
                    background: isSelected ? "var(--accent-soft)" : "var(--surface-2)",
                    border: `1px solid ${isSelected ? "var(--accent)" : "transparent"}`,
                  }}
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-1.5 min-w-0">
                      {isContainer ? (
                        isSafeDeviceIconUrl(c.device_icon_url) ? (
                          <span className="inline-flex items-center gap-1.5 min-w-0">
                            <DeviceIcon
                              iconUrl={c.device_icon_url}
                              alt=""
                              size={24}
                              fallback={<Box size={13} style={{ color: "var(--accent)" }} />}
                            />
                            <span className="font-medium truncate" title={`${c.container_host} · ${c.container_name}`}>
                              {c.container_host} · {c.container_name}
                            </span>
                          </span>
                        ) : (
                          <span
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[11px] font-semibold shrink-0"
                            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                          >
                            <Box size={11} />
                            {c.container_host} · {c.container_name}
                          </span>
                        )
                      ) : (
                        <>
                          <DeviceIcon
                            iconUrl={c.device_icon_url}
                            alt=""
                            size={24}
                          />
                          <span className="font-medium truncate" title={`${c.display_name} (${c.source_ip})`}>
                            {c.display_name}
                          </span>
                        </>
                      )}
                      {!isContainer && c.display_name !== c.source_ip && (
                        <span className="mono text-[10px] shrink-0" style={{ color: "var(--text-muted)" }}>
                          {c.source_ip}
                        </span>
                      )}
                      {c.source_ip && !isContainer && (
                        <button
                          type="button"
                          onClick={(e) => openAliasEditor(c, e)}
                          className="p-0.5 rounded cursor-pointer bg-transparent border-0 opacity-70 hover:opacity-100"
                          style={{ color: "var(--text-secondary)" }}
                          title={`编辑 ${c.source_ip} 的自定义别名`}
                        >
                          <Pencil size={11} />
                        </button>
                      )}
                    </div>
                    <div className="mono font-semibold whitespace-nowrap shrink-0">
                      {formatBytes(c.total_bytes)}
                    </div>
                  </div>

                  <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--surface-1)" }}>
                    <div
                      className="h-full rounded-full transition-[width] duration-300 ease-out motion-reduce:transition-none"
                      style={{
                        width: `${barPct}%`,
                        background: c.metered_bytes > c.total_bytes * 0.5 ? "var(--warning)" : "var(--accent)",
                      }}
                    />
                  </div>

                  <div className="flex items-center justify-between gap-2 text-[10px] mono" style={{ color: "var(--text-muted)" }}>
                    <span>
                      ↓ {formatBytes(c.download_bytes)} · ↑ {formatBytes(c.upload_bytes)} · {c.conn_count} 连接
                    </span>
                    <span className="flex items-center gap-1.5">
                      {c.metered_bytes > 0 && (
                        <span style={{ color: "var(--warning-ink)" }}>
                          配额 {formatBytes(c.metered_bytes)}
                        </span>
                      )}
                      {c.top_outbound && <span>{c.top_outbound}</span>}
                    </span>
                  </div>
                </div>
              );
            })}
            {!loading && (summary?.clients || []).length === 0 && (
              <div className="py-10 text-center text-xs" style={{ color: "var(--text-muted)" }}>
                当前筛选范围暂无客户端流量记录
              </div>
            )}
          </div>
        </div>

        {/* Domains Ranking */}
        <div className="pp-card p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold m-0">域名消耗排行</h3>
            <span className="pp-chip text-[11px]">{summary?.domains.length ?? 0} 项</span>
          </div>

          <div className="space-y-1.5 max-h-[380px] overflow-y-auto pr-0.5">
            {(summary?.domains || []).map((d) => {
              const barPct = Math.max(2, Math.round((d.total_bytes / maxDomainBytes) * 100));
              return (
                <div
                  key={d.domain_root}
                  className="group p-2.5 rounded-lg space-y-1 transition-colors"
                  style={{ background: "var(--surface-2)" }}
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="mono font-medium truncate" title={d.sample_host}>
                        {d.domain_root}
                      </span>
                      {d.is_leak && (
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-semibold shrink-0"
                          style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                        >
                          🐠 兜底
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <span className="font-mono font-semibold tabular-nums">{formatBytes(d.total_bytes)}</span>
                      <div className="w-6 flex justify-end shrink-0">
                        <button
                          type="button"
                          className="w-6 h-6 rounded-md inline-flex items-center justify-center cursor-pointer border-0 bg-transparent text-[var(--text-muted)] hover:bg-[var(--accent-soft)] hover:text-[var(--accent)] focus-visible:bg-[var(--accent-soft)] focus-visible:text-[var(--accent)] sm:opacity-0 sm:pointer-events-none sm:group-hover:opacity-100 sm:group-hover:pointer-events-auto sm:group-focus-within:opacity-100 sm:group-focus-within:pointer-events-auto transition-all duration-150 ease-out"
                          onClick={() => onAddRule(d.domain_root)}
                          title={`添加分流规则：${d.domain_root}`}
                          aria-label="添加分流规则"
                        >
                          <Plus size={14} />
                        </button>
                      </div>
                    </div>
                  </div>

                  <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--surface-1)" }}>
                    <div
                      className="h-full rounded-full transition-[width] duration-300 ease-out motion-reduce:transition-none"
                      style={{
                        width: `${barPct}%`,
                        background: d.is_metered ? "var(--warning)" : "var(--accent)",
                      }}
                    />
                  </div>

                  <div className="flex items-center justify-between gap-2 text-[10px]" style={{ color: "var(--text-muted)" }}>
                    <div className="flex items-center gap-1 min-w-0 truncate">
                      {d.primary_scene && <span className="pp-chip !py-0 !px-1.5 text-[10px]">{d.primary_scene}</span>}
                      {d.primary_outbound && (
                        <span
                          className="pp-chip !py-0 !px-1.5 text-[10px]"
                          style={
                            d.is_metered
                              ? { background: "var(--warning-soft)", color: "var(--warning-ink)" }
                              : undefined
                          }
                        >
                          {d.primary_outbound}
                        </span>
                      )}
                    </div>
                    <span className="mono shrink-0">
                      ↓ {formatBytes(d.download_bytes)} · ↑ {formatBytes(d.upload_bytes)}
                    </span>
                  </div>
                </div>
              );
            })}
            {!loading && (summary?.domains || []).length === 0 && (
              <div className="py-10 text-center text-xs" style={{ color: "var(--text-muted)" }}>
                当前筛选范围暂无域名流量记录
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Outbounds & Scenes Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Outbounds Cards */}
        <div className="pp-card p-4 space-y-2.5">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold m-0 flex items-center gap-1.5">
              <Server size={14} style={{ color: "var(--accent)" }} /> 出口节点分布
            </h3>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {(summary?.outbounds || []).map((ob) => {
              const active = outbound === ob.outbound;
              return (
                <button
                  key={ob.outbound}
                  type="button"
                  onClick={() => setOutbound(active ? "" : ob.outbound)}
                  className="p-2.5 rounded-lg text-left cursor-pointer transition space-y-1.5"
                  style={{
                    background: active ? "var(--accent-soft)" : "var(--surface-2)",
                    border: `1px solid ${
                      active ? "var(--accent)" : ob.is_metered ? "var(--warning)" : "var(--border)"
                    }`,
                  }}
                >
                  <div className="flex items-center justify-between gap-1 text-xs">
                    <span className="font-semibold truncate">{ob.outbound}</span>
                    <span className="mono font-semibold shrink-0">{formatBytes(ob.total_bytes)}</span>
                  </div>
                  <div className="flex items-center gap-1 flex-wrap">
                    {ob.is_metered && (
                      <span
                        className="px-1.5 py-0 rounded text-[10px] font-semibold"
                        style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                      >
                        配额监控
                      </span>
                    )}
                    {ob.is_proxy && ob.tier !== "standard" && (
                      <span className="pp-chip !py-0 !px-1.5 text-[10px]">{tierLabel(ob.tier)}</span>
                    )}
                    {ob.tags.slice(0, 2).map((t) => (
                      <span key={t} className="pp-chip !py-0 !px-1.5 text-[10px]">
                        #{t}
                      </span>
                    ))}
                    <span className="ml-auto mono text-[10px]" style={{ color: "var(--text-muted)" }}>
                      {ob.share_pct}%
                    </span>
                  </div>
                  <div className="h-1 rounded-full overflow-hidden" style={{ background: "var(--surface-1)" }}>
                    <div
                      className="h-full rounded-full transition-[width] duration-300 ease-out motion-reduce:transition-none"
                      style={{
                        width: `${Math.max(2, ob.share_pct)}%`,
                        background: ob.is_metered
                          ? "var(--warning)"
                          : ob.is_proxy
                          ? "var(--accent)"
                          : "var(--good)",
                      }}
                    />
                  </div>
                </button>
              );
            })}
            {!loading && (summary?.outbounds || []).length === 0 && (
              <div className="sm:col-span-2 py-6 text-center text-xs" style={{ color: "var(--text-muted)" }}>
                暂无出口节点记录
              </div>
            )}
          </div>
        </div>

        {/* Scenes Distribution */}
        <div className="pp-card p-4 space-y-2.5">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold m-0">场景策略分布</h3>
          </div>
          <div className="space-y-2">
            {(summary?.scenes || []).map((sc) => {
              const active = scene === sc.scene;
              return (
                <button
                  key={sc.scene}
                  type="button"
                  onClick={() => setScene(active ? "" : sc.scene)}
                  className="w-full p-2 rounded-lg text-left cursor-pointer transition space-y-1"
                  style={{
                    background: active ? "var(--accent-soft)" : "var(--surface-2)",
                    border: `1px solid ${active ? "var(--accent)" : "transparent"}`,
                  }}
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-medium truncate">{sc.scene}</span>
                    <span className="mono text-[11px]">
                      <span className="font-semibold">{formatBytes(sc.total_bytes)}</span>
                      <span className="ml-1.5" style={{ color: "var(--text-muted)" }}>
                        ({sc.share_pct}%)
                      </span>
                    </span>
                  </div>
                  <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--surface-1)" }}>
                    <div
                      className="h-full rounded-full transition-[width] duration-300 ease-out motion-reduce:transition-none"
                      style={{
                        width: `${Math.max(2, sc.share_pct)}%`,
                        background: sc.scene.includes("漏网") ? "var(--warning)" : "var(--accent)",
                      }}
                    />
                  </div>
                </button>
              );
            })}
            {!loading && (summary?.scenes || []).length === 0 && (
              <div className="py-6 text-center text-xs" style={{ color: "var(--text-muted)" }}>
                暂无场景流量记录
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Bottom Diagnostics: Leak Audit & VPS Quota Exhaustion Forecast */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* 🐠 兜底流量分析 */}
        <div className="pp-card p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold m-0 flex items-center gap-1.5">
              🐠 兜底流量分析
            </h3>
            {leaks && (
              <span
                className="px-2 py-0.5 rounded-full text-[11px] mono font-semibold"
                style={{
                  background: leaks.total_leak_bytes > 0 ? "var(--warning-soft)" : "var(--good-soft)",
                  color: leaks.total_leak_bytes > 0 ? "var(--warning-ink)" : "var(--good-ink)",
                }}
              >
                兜底 {formatBytes(leaks.total_leak_bytes)} ({leaks.leak_ratio_pct}%)
              </span>
            )}
          </div>

          <div className="space-y-2 max-h-[340px] overflow-y-auto pr-0.5">
            {(leaks?.items || []).slice(0, 12).map((item) => (
              <div
                key={item.domain_root}
                className="group p-2.5 rounded-lg text-xs space-y-1.5 transition-colors"
                style={{ background: "var(--surface-2)" }}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="mono font-semibold truncate" title={item.sample_host}>
                      {item.domain_root}
                    </div>
                    <div className="text-[10px] truncate" style={{ color: "var(--text-muted)" }}>
                      {item.top_client ? `主要客户端：${item.top_client}` : ""}
                      {item.top_outbound ? ` · 出口：${item.top_outbound}` : ""}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <span className="font-mono font-semibold tabular-nums" style={{ color: item.is_metered ? "var(--warning-ink)" : undefined }}>
                      {formatBytes(item.total_bytes)}
                    </span>
                    <div className="w-6 flex justify-end shrink-0">
                      <button
                        type="button"
                        className="w-6 h-6 rounded-md inline-flex items-center justify-center cursor-pointer border-0 bg-transparent text-[var(--text-muted)] hover:bg-[var(--accent-soft)] hover:text-[var(--accent)] focus-visible:bg-[var(--accent-soft)] focus-visible:text-[var(--accent)] sm:opacity-0 sm:pointer-events-none sm:group-hover:opacity-100 sm:group-hover:pointer-events-auto sm:group-focus-within:opacity-100 sm:group-focus-within:pointer-events-auto transition-all duration-150 ease-out"
                        onClick={() => onAddRule(item.domain_root)}
                        title={`添加分流规则：${item.domain_root}`}
                        aria-label="添加分流规则"
                      >
                        <Plus size={14} />
                      </button>
                    </div>
                  </div>
                </div>

                {item.suggested_geosites.length > 0 ? (
                  <div className="flex items-center gap-1.5 flex-wrap text-[10px]">
                    <span className="inline-flex items-center gap-0.5" style={{ color: "var(--accent)" }}>
                      <Sparkles size={10} /> 推荐规则集：
                    </span>
                    {item.suggested_geosites.map((sg) => (
                      <span key={sg.category} className="pp-chip pp-chip-scene !py-0 !px-1.5 text-[10px] mono">
                        geosite:{sg.category}
                        {sg.surge_list ? ` · Surge:${sg.surge_list}` : ""}
                      </span>
                    ))}
                  </div>
                ) : (
                  <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                    {item.is_ip
                      ? "裸 IP 连接（无 SNI/域名）"
                      : leaks?.geosite_ready
                      ? item.broad_geosites.length > 0
                        ? `仅匹配宽泛分类 (${item.broad_geosites.join(", ")})，建议添加域名后缀规则`
                        : "未命中特定 geosite 分类，建议直接添加 domain_suffix 规则"
                      : "geosite.dat 索引尚未就绪"}
                  </div>
                )}
              </div>
            ))}
            {(!leaks || leaks.items.length === 0) && (
              <div className="py-8 text-center text-xs inline-flex items-center justify-center gap-1.5 w-full" style={{ color: "var(--good-ink)" }}>
                <CheckCircle2 size={14} />
                <span>当前周期内没有显著的兜底流量</span>
              </div>
            )}
          </div>
        </div>

        {/* VPS 配额预测 */}
        <div className="pp-card p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold m-0 flex items-center gap-1.5">
              <Gauge size={15} style={{ color: "var(--accent)" }} /> VPS 配额预测
            </h3>
            <button
              type="button"
              className="pp-btn !py-1 !px-2.5 text-[11px]"
              onClick={onGoOverview}
            >
              调整节点出口 <ArrowRight size={11} />
            </button>
          </div>

          <div className="space-y-2.5">
            {forecast.map((m) => {
              const barColor = m.will_exceed
                ? "var(--critical)"
                : m.projected_pct >= m.warn_threshold_pct
                ? "var(--warning)"
                : "var(--good)";
              const curW = Math.min(100, m.used_pct);
              const projExtraW = Math.max(0, Math.min(100, m.projected_pct) - curW);

              return (
                <div
                  key={m.monitor_id}
                  className="p-3 rounded-xl space-y-2 text-xs"
                  style={{
                    background: "var(--surface-2)",
                    border: `1px solid ${m.will_exceed ? "var(--critical)" : "var(--border)"}`,
                  }}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="font-semibold">{m.name}</span>
                        {m.node_name && (
                          <span className="pp-chip pp-chip-scene !py-0 !px-1.5 text-[10px]">
                            {m.node_name}
                          </span>
                        )}
                        {m.multiplier !== 1 && (
                          <span
                            className="px-1.5 py-0 rounded text-[10px] mono"
                            style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                          >
                            ×{m.multiplier} 倍率
                          </span>
                        )}
                      </div>
                      <div className="text-[10px] mt-0.5" style={{ color: "var(--text-muted)" }}>
                        {m.sample_window_label}
                      </div>
                    </div>

                    <span
                      className="px-2 py-0.5 rounded-full text-[10px] font-semibold shrink-0 inline-flex items-center gap-1"
                      style={{
                        background: m.will_exceed
                          ? "var(--critical-soft)"
                          : m.projected_pct >= m.warn_threshold_pct
                          ? "var(--warning-soft)"
                          : "var(--good-soft)",
                        color: m.will_exceed
                          ? "var(--critical-ink)"
                          : m.projected_pct >= m.warn_threshold_pct
                          ? "var(--warning-ink)"
                          : "var(--good-ink)",
                      }}
                    >
                      {m.will_exceed && <AlertTriangle size={10} />}
                      {m.will_exceed
                        ? `预计超额 (${m.projected_pct}%)`
                        : m.projected_pct >= m.warn_threshold_pct
                        ? `偏高 (${m.projected_pct}%)`
                        : `安全 (${m.projected_pct}%)`}
                    </span>
                  </div>

                  {/* Dual Current + Projected Bar */}
                  <div className="space-y-1">
                    <div className="h-2 rounded-full overflow-hidden flex" style={{ background: "var(--surface-1)" }}>
                      <div
                        className="transition-[width] duration-300 ease-out motion-reduce:transition-none"
                        style={{ width: `${curW}%`, background: barColor }}
                        title={`当前已用 ${m.used_pct}%`}
                      />
                      {projExtraW > 0 && (
                        <div
                          className="transition-[width] duration-300 ease-out motion-reduce:transition-none"
                          style={{
                            width: `${projExtraW}%`,
                            background: barColor,
                            opacity: 0.35,
                          }}
                          title={`预计期末达到 ${m.projected_pct}%`}
                        />
                      )}
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] mono">
                      <span>
                        已用 {formatGB(m.used_bytes)} / {formatGB(m.plan_bytes)} ({m.used_pct}%)
                      </span>
                      <span style={{ color: "var(--text-secondary)" }}>
                        日均 {formatBytes(m.daily_avg_bytes)}/天
                        {m.days_to_exhaust !== null && m.days_to_exhaust < 60
                          ? ` · 约 ${m.days_to_exhaust} 天耗尽`
                          : ""}
                        {m.days_until_reset !== null ? ` · ${m.days_until_reset} 天后重置` : ""}
                      </span>
                    </div>
                  </div>

                  {/* Top clients / domains consuming this VPS */}
                  {(m.top_clients.length > 0 || m.top_domains.length > 0) && (
                    <div
                      className="pt-1.5 flex flex-wrap gap-1.5 text-[10px]"
                      style={{ borderTop: "1px solid var(--grid)", color: "var(--text-secondary)" }}
                    >
                      {m.top_clients.slice(0, 3).map((tc) => (
                        <span key={tc.client_key} className="pp-chip !py-0 !px-1.5 text-[10px]">
                          {tc.display_name}: {formatBytes(tc.total_bytes)}
                        </span>
                      ))}
                      {m.top_domains.slice(0, 2).map((td) => (
                        <span key={td.domain_root} className="pp-chip !py-0 !px-1.5 text-[10px] mono">
                          {td.domain_root}: {formatBytes(td.total_bytes)}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
            {forecast.length === 0 && (
              <div
                className="py-8 text-center text-xs rounded-lg"
                style={{ background: "var(--surface-2)", color: "var(--text-muted)" }}
              >
                尚未配置已启用的 VPS 流量配额监控（可在「节点与订阅」页添加）
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Compact Footer Bar: gated behind conn-agent / UniFi / iKuai / OpenWrt / ASUS configuration */}
      {(() => {
        const showAgents = Boolean(features?.conn_agents_configured || agents.length > 0);
        const showUnifi = Boolean(features?.unifi_configured || devicesInfo?.unifi_configured);
        const showIkuai = Boolean(features?.ikuai_configured || devicesInfo?.ikuai_configured);
        const showOpenwrt = Boolean(features?.openwrt_configured || devicesInfo?.openwrt_configured);
        const showAsus = Boolean(features?.asus_configured || devicesInfo?.asus_configured);
        if (!showAgents && !showUnifi && !showIkuai && !showOpenwrt && !showAsus) return null;
        return (
          <div className="pp-card px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2.5 text-xs">
            {showAgents && (
              <div className="flex items-center gap-2 flex-wrap">
                <span className="inline-flex items-center gap-1 text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  <Cpu size={13} /> 容器探针：
                </span>
                {agents.map((ag) => (
                  <span
                    key={ag.ip}
                    className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px]"
                    style={{
                      background: ag.online ? "var(--good-soft)" : "var(--critical-soft)",
                      color: ag.online ? "var(--good-ink)" : "var(--critical-ink)",
                    }}
                    title={
                      ag.online
                        ? `${ag.url} · ${ag.conntrack_source} · bridge缓存 ${ag.bridge_cache_size} / host缓存 ${ag.host_cache_size}`
                        : `${ag.url} · ${ag.error || "离线"}`
                    }
                  >
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${ag.online ? "pg-sonar-dot" : ""}`}
                      style={{ background: ag.online ? "var(--good)" : "var(--critical)" }}
                    />
                    <span className="font-semibold">{ag.host_label}</span>
                    {ag.online ? (
                      <span className="mono opacity-90">{ag.containers_count} 容器</span>
                    ) : (
                      <span>离线</span>
                    )}
                  </span>
                ))}
              </div>
            )}

            {(showUnifi || showIkuai || showOpenwrt || showAsus) && (
              <div className="flex items-center gap-3 ml-auto flex-wrap">
                {showUnifi && (
                  <div className="flex items-center gap-2">
                    {devicesInfo && (
                      <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                        UniFi: 已缓存 {devicesInfo.unifi_count} 台
                      </span>
                    )}
                    <button
                      type="button"
                      className="pp-btn !py-1 !px-2.5 text-[11px]"
                      disabled={syncingUnifi}
                      onClick={() => void handleSyncUnifi()}
                    >
                      <RefreshCw size={11} className={syncingUnifi ? "animate-spin" : ""} />
                      {syncingUnifi ? "同步中..." : "同步 UniFi 设备名"}
                    </button>
                  </div>
                )}
                {showIkuai && (
                  <div className="flex items-center gap-2">
                    {devicesInfo && (
                      <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                        爱快: 已缓存 {devicesInfo.ikuai_count ?? 0} 台
                      </span>
                    )}
                    <button
                      type="button"
                      className="pp-btn !py-1 !px-2.5 text-[11px]"
                      disabled={syncingIkuai}
                      onClick={() => void handleSyncIkuai()}
                    >
                      <RefreshCw size={11} className={syncingIkuai ? "animate-spin" : ""} />
                      {syncingIkuai ? "同步中..." : "同步爱快设备名"}
                    </button>
                  </div>
                )}
                {showOpenwrt && (
                  <div className="flex items-center gap-2">
                    {devicesInfo && (
                      <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                        OpenWrt: 已缓存 {devicesInfo.openwrt_count ?? 0} 台
                      </span>
                    )}
                    <button
                      type="button"
                      className="pp-btn !py-1 !px-2.5 text-[11px]"
                      disabled={syncingOpenwrt}
                      onClick={() => void handleSyncOpenwrt()}
                    >
                      <RefreshCw size={11} className={syncingOpenwrt ? "animate-spin" : ""} />
                      {syncingOpenwrt ? "同步中..." : "同步 OpenWrt 设备名"}
                    </button>
                  </div>
                )}
                {showAsus && (
                  <div className="flex items-center gap-2">
                    {devicesInfo && (
                      <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                        华硕: 已缓存 {devicesInfo.asus_count ?? 0} 台
                      </span>
                    )}
                    <button
                      type="button"
                      className="pp-btn !py-1 !px-2.5 text-[11px]"
                      disabled={syncingAsus}
                      onClick={() => void handleSyncAsus()}
                    >
                      <RefreshCw size={11} className={syncingAsus ? "animate-spin" : ""} />
                      {syncingAsus ? "同步中..." : "同步华硕设备名"}
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>
        );
      })()}

      {/* Manual IP Alias Modal */}
      <Modal
        open={aliasModalIp !== null}
        title={`设置设备别名 (${aliasModalIp || ""})`}
        onClose={() => setAliasModalIp(null)}
        maxWidth="max-w-md"
      >
        <form onSubmit={handleSaveAlias} className="space-y-3 text-xs">
          <div>
            <label className="block mb-1 font-medium">自定义名称（优先级高于 UniFi / 爱快 / OpenWrt / 华硕 / WireGuard）</label>
            <input
              className="pp-input w-full"
              placeholder="例如：客厅 Apple TV / 主控 Mac mini"
              value={aliasValue}
              onChange={(e) => setAliasValue(e.target.value)}
              required
              autoFocus
            />
          </div>
          <div>
            <label className="block mb-1 font-medium">备注（可选）</label>
            <input
              className="pp-input w-full"
              placeholder="房间位置或用途"
              value={aliasNote}
              onChange={(e) => setAliasNote(e.target.value)}
            />
          </div>
          <div className="flex items-center justify-between gap-2 pt-2">
            {aliasHasManual ? (
              <button
                type="button"
                className="pp-btn pp-btn-danger"
                disabled={savingAlias}
                onClick={() => void handleDeleteAlias()}
              >
                <Trash2 size={12} /> 清除别名
              </button>
            ) : (
              <span />
            )}
            <div className="flex items-center gap-2">
              <button type="button" className="pp-btn" onClick={() => setAliasModalIp(null)}>
                取消
              </button>
              <button type="submit" className="pp-btn pp-btn-primary" disabled={savingAlias || !aliasValue.trim()}>
                {savingAlias ? "保存中..." : "保存"}
              </button>
            </div>
          </div>
        </form>
      </Modal>
    </div>
  );
}
