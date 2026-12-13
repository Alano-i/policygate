import { useLiveFeed } from "../components/useLiveFeed";
import { useCompactView } from "../components/useView";
import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  Box,
  Pause,
  Play,
  Plus,
  Search,
  Trash2,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { useToast } from "../components/ToastProvider";
import type {
  ClashConnectionItem,
  ClashConnectionsSnapshot,
  ConnectionEnrichmentItem,
} from "../types";
import {
  buildClashWsUrl,
  formatBytes,
  formatDurationSince,
  formatSpeed,
} from "../utils/format";

interface ConnectionsProps {
  enabled: boolean;
  onAddRule: (domainOrIp: string) => void;
}

type SortKey = "newest" | "download" | "upload" | "speed";

interface ParsedRule {
  kind: string;
  value: string;
  isFinal: boolean;
}

interface EnrichedConn extends ClashConnectionItem {
  targetHost: string;
  downSpeed: number;
  upSpeed: number;
  totalSpeed: number;
  chainDisplay: string[];
  ruleDisplay: string;
  parsedRule: ParsedRule;
  rawRuleTitle: string;
  sourceKey: string;
  sourceLabel: string;
  isContainer: boolean;
  containerHost: string;
  containerName: string;
  deviceName: string;
}

function formatRuleDisplay(rule?: string, rulePayload?: string): string {
  const raw = (rule || "").trim();
  const payload = (rulePayload || "").trim();
  if (!raw && !payload) return "final";
  // Strip redundant sing-box " => route(<outbound>)" action suffix (already shown in 代理链路)
  // and leading "rule_set=" prefix for compact display; full raw string stays in title & search.
  let cleaned = raw.replace(/\s*=>\s*route\(.*\)\s*$/i, "").trim();
  if (cleaned.startsWith("rule_set=")) {
    cleaned = cleaned.slice("rule_set=".length).trim();
  }
  if (!cleaned) cleaned = raw || "final";
  return payload ? `${cleaned}:${payload}` : cleaned;
}

function parseRuleDisplay(display: string): ParsedRule {
  const trimmed = display.trim();
  if (!trimmed || trimmed.toLowerCase() === "final") {
    return { kind: "FINAL", value: "", isFinal: true };
  }

  const geositeMatch = /^geosite[-:=](.+)$/i.exec(trimmed);
  if (geositeMatch && geositeMatch[1].trim()) {
    return { kind: "GEOSITE", value: geositeMatch[1].trim(), isFinal: false };
  }

  const geoipMatch = /^geoip[-:=](.+)$/i.exec(trimmed);
  if (geoipMatch && geoipMatch[1].trim()) {
    return { kind: "GEOIP", value: geoipMatch[1].trim(), isFinal: false };
  }

  const suffixMatch = /^domain[_-]suffix[=:](.+)$/i.exec(trimmed);
  if (suffixMatch && suffixMatch[1].trim()) {
    return { kind: "SUFFIX", value: suffixMatch[1].trim(), isFinal: false };
  }

  const keywordMatch = /^domain[_-]keyword[=:](.+)$/i.exec(trimmed);
  if (keywordMatch && keywordMatch[1].trim()) {
    return { kind: "KEYWORD", value: keywordMatch[1].trim(), isFinal: false };
  }

  const domainMatch = /^domain[=:](.+)$/i.exec(trimmed);
  if (domainMatch && domainMatch[1].trim()) {
    return { kind: "DOMAIN", value: domainMatch[1].trim(), isFinal: false };
  }

  const cidrMatch = /^(?:source[_-])?ip[_-]cidr[=:](.+)$/i.exec(trimmed);
  if (cidrMatch && cidrMatch[1].trim()) {
    return { kind: "CIDR", value: cidrMatch[1].trim(), isFinal: false };
  }

  const genericMatch = /^([a-zA-Z][a-zA-Z0-9_-]*)[=:](.+)$/.exec(trimmed);
  if (genericMatch && genericMatch[2].trim()) {
    return {
      kind: genericMatch[1].toUpperCase(),
      value: genericMatch[2].trim(),
      isFinal: false,
    };
  }

  return { kind: "", value: trimmed, isFinal: false };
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

export function Connections({ onAddRule, enabled }: ConnectionsProps) {
  const [snapshot, setSnapshot] = useState<ClashConnectionsSnapshot | null>(null);
  const [paused, setPaused] = useState(false);
  const compact = useCompactView();
  const [restart, setRestart] = useState(0);
  const receivedFrame = useRef(false);
  const [snapshotFailed, setSnapshotFailed] = useState(false);
  const [search, setSearch] = useState("");
  const [sourceFilter, setSourceFilter] = useState<string>("ALL");
  const [sortBy, setSortBy] = useState<SortKey>("newest");
  const [closingId, setClosingId] = useState<string | null>(null);
  const [closingAll, setClosingAll] = useState(false);
  const { flash } = useToast();
  const [enrichmentMap, setEnrichmentMap] = useState<Record<string, ConnectionEnrichmentItem>>({});

  // Track previous byte counters for live per-connection speed computation
  const prevBytesRef = useRef<Map<string, { dl: number; ul: number; ts: number }>>(new Map());
  const [speeds, setSpeeds] = useState<Map<string, { down: number; up: number }>>(new Map());
  const pausedRef = useRef(paused);
  pausedRef.current = paused;
  const latestConnsRef = useRef<ClashConnectionItem[]>([]);

  const applySnapshot = (data: ClashConnectionsSnapshot) => {
    if (pausedRef.current) return;
    const now = Date.now();
    const conns = data.connections || [];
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
  };

  const wsState = useLiveFeed(enabled ? buildClashWsUrl("connections") : null, raw => {
    const data = JSON.parse(raw) as ClashConnectionsSnapshot;
    if (!Array.isArray(data.connections) && data.connections !== null) return false;
    receivedFrame.current = true;
    applySnapshot(data);
    setSnapshotFailed(false);
    return true;
  }, restart);
  const wsConnected = wsState === "connected";

  useEffect(() => {
    if (!enabled) {
      setSnapshot(null);
      latestConnsRef.current = [];
      prevBytesRef.current.clear();
      setEnrichmentMap({});
      receivedFrame.current = false;
      return;
    }
    if (receivedFrame.current) return;
    const controller = new AbortController();
    setSnapshotFailed(false);
    void api.getClashConnections(controller.signal).then(data => {
      if (!controller.signal.aborted && !receivedFrame.current) applySnapshot(data);
    }).catch(() => {
      if (!controller.signal.aborted && !receivedFrame.current) setSnapshotFailed(true);
    });
    return () => controller.abort();
  }, [enabled, restart]);

  // Periodically enrich active connections with container labels & UniFi/manual device names
  useEffect(() => {
    if (paused || !enabled || wsState === "disconnected") return;
    const controller = new AbortController();
    let inFlight = false;
    const runEnrich = async () => {
      if (inFlight) return;
      const conns = latestConnsRef.current;
      if (!conns || conns.length === 0) return;
      inFlight = true;
      try {
        const payload = conns.slice(0, 300).map((c) => ({
          id: c.id,
          network: c.metadata?.network || "tcp",
          sourceIP: c.metadata?.sourceIP || "",
          sourcePort: c.metadata?.sourcePort || "",
          destinationIP: c.metadata?.destinationIP || "",
          destinationPort: c.metadata?.destinationPort || "",
        }));
        const res = await api.enrichConnections(payload, controller.signal);
        if (!controller.signal.aborted && res?.results) {
          setEnrichmentMap((prev) => {
            const activeIds = new Set(conns.map((c) => c.id));
            const next: Record<string, ConnectionEnrichmentItem> = {};
            for (const [k, v] of Object.entries(prev)) {
              if (activeIds.has(k)) next[k] = v;
            }
            for (const [k, v] of Object.entries(res.results)) {
              next[k] = v;
            }
            return next;
          });
        }
      } catch {
        // ignore transient enrichment errors
      } finally {
        inFlight = false;
      }
    };

    const initialTimer = window.setTimeout(() => void runEnrich(), 400);
    const interval = window.setInterval(() => void runEnrich(), 3000);
    return () => {
      controller.abort();
      window.clearTimeout(initialTimer);
      window.clearInterval(interval);
    };
  }, [paused, enabled, wsState]);

  const enriched: EnrichedConn[] = useMemo(() => {
    const raw = snapshot?.connections || [];
    return raw.map((c) => {
      const sp = speeds.get(c.id) || { down: 0, up: 0 };
      const host = (c.metadata?.host || "").trim();
      const destIp = (c.metadata?.destinationIP || "").trim();
      const targetHost = host || destIp || "-";
      const srcIp = (c.metadata?.sourceIP || "").trim();
      const metaEnr = enrichmentMap[c.id];

      const containerHost = metaEnr?.container_host || "";
      const containerName = metaEnr?.container_name || "";
      const isContainer = Boolean(containerHost && containerName);
      const deviceName = metaEnr?.device_name || srcIp || "未知";
      const sourceLabel = isContainer ? `${containerHost} · ${containerName}` : deviceName;
      const sourceKey = isContainer ? `container:${containerHost}:${containerName}` : srcIp || "未知";

      // sing-box chains are inner-to-outer [leaf, ..., group]; reverse for intuitive Route -> Exit reading
      const chainDisplay = Array.isArray(c.chains) ? [...c.chains].reverse() : [];
      const ruleDisplay = formatRuleDisplay(c.rule, c.rulePayload);
      const parsedRule = parseRuleDisplay(ruleDisplay);
      const rawRuleTitle = c.rule
        ? `${c.rule}${c.rulePayload ? ` (${c.rulePayload})` : ""}`
        : c.rulePayload
        ? `final (${c.rulePayload})`
        : "final";
      return {
        ...c,
        targetHost,
        downSpeed: sp.down,
        upSpeed: sp.up,
        totalSpeed: sp.down + sp.up,
        chainDisplay,
        ruleDisplay,
        parsedRule,
        rawRuleTitle,
        sourceKey,
        sourceLabel,
        isContainer,
        containerHost,
        containerName,
        deviceName,
      };
    });
  }, [snapshot, speeds, enrichmentMap]);

  // Extract distinct source devices / containers with counts for quick filter pills
  const sourcePills = useMemo(() => {
    const map = new Map<string, { key: string; label: string; isContainer: boolean; count: number }>();
    for (const c of enriched) {
      const prev = map.get(c.sourceKey);
      if (prev) {
        prev.count += 1;
      } else {
        map.set(c.sourceKey, {
          key: c.sourceKey,
          label: c.sourceLabel,
          isContainer: c.isContainer,
          count: 1,
        });
      }
    }
    return [...map.values()].sort((a, b) => b.count - a.count);
  }, [enriched]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = enriched.filter((c) => {
      if (sourceFilter !== "ALL" && c.sourceKey !== sourceFilter) {
        return false;
      }
      if (!q) return true;
      const hay = [
        c.metadata?.host,
        c.metadata?.destinationIP,
        c.metadata?.destinationPort,
        c.metadata?.sourceIP,
        c.sourceLabel,
        c.containerHost,
        c.containerName,
        c.deviceName,
        c.rule,
        c.rulePayload,
        c.ruleDisplay,
        c.parsedRule.kind,
        c.parsedRule.value,
        ...(c.chains || []),
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });

    const sorted = [...list];
    if (sortBy === "newest") {
      sorted.sort((a, b) => Date.parse(b.start || "") - Date.parse(a.start || ""));
    } else if (sortBy === "download") {
      sorted.sort((a, b) => b.download - a.download);
    } else if (sortBy === "upload") {
      sorted.sort((a, b) => b.upload - a.upload);
    } else if (sortBy === "speed") {
      sorted.sort((a, b) => b.totalSpeed - a.totalSpeed || b.download - a.download);
    }
    return sorted;
  }, [enriched, search, sourceFilter, sortBy]);

  const handleCloseOne = async (id: string) => {
    setClosingId(id);
    try {
      await api.closeClashConnection(id);
      flash("ok", "已断开该连接");
    } catch (ex) {
      flash("error", `断开失败: ${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      setClosingId(null);
    }
  };

  const handleCloseAll = async () => {
    if (!window.confirm(`确定断开当前全部 ${enriched.length} 条活跃连接吗？`)) return;
    setClosingAll(true);
    try {
      await api.closeAllClashConnections();
      flash("ok", "已请求断开全部连接");
    } catch (ex) {
      flash("error", `操作失败: ${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      setClosingAll(false);
    }
  };

  const stateText = !enabled ? "未启用网关" : wsState === "disconnected" ? "已断开" :
    paused ? "已暂停" : wsConnected ? "实时流" : "连接中";
  const emptyText = !enabled ? "网关未启用，请先配置网关" :
    !snapshot ? (snapshotFailed ? "读取连接快照失败" : stateText) :
    enriched.length ? "没有符合筛选条件的连接" :
    wsState === "disconnected" ? "已断开，等待重新连接" : "当前没有活跃连接";

  return (
    <div className="space-y-3.5 sm:space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <h2 className="text-lg sm:text-xl font-semibold m-0">实时连接</h2>
          <p className="text-xs mt-0.5 m-0" style={{ color: "var(--text-secondary)" }}>
            {snapshot && <>{!wsConnected && "上次快照 · "}共 <span className="mono font-semibold">{enriched.length}</span> 条活跃连接（显示 {filtered.length} 条）· 累计 ↓{" "}
            <span className="mono">{formatBytes(snapshot?.downloadTotal)}</span> / ↑{" "}
            <span className="mono">{formatBytes(snapshot?.uploadTotal)}</span></>}
          </p>
        </div>

        <div className="pp-toolbar">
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
              className="w-1.5 h-1.5 rounded-full"
              style={{
                background: paused ? "var(--warning)" : wsConnected ? "var(--good)" : "var(--text-muted)",
              }}
            />
            {stateText}
          </span>

          <button disabled={!enabled} className="pp-btn pp-btn-sm" onClick={() => setPaused((p) => !p)}>
            {paused ? <Play size={13} /> : <Pause size={13} />}
            {paused ? "恢复" : "暂停"}
          </button>

          <button
            className="pp-btn pp-btn-sm"
            disabled={closingAll || enriched.length === 0}
            onClick={() => void handleCloseAll()}
          >
            <Trash2 size={13} /> 断开全部
          </button>
        </div>
      </div>

      {/* Search, Sort & Source Device/Container Pills */}
      <div className="pp-card p-3 space-y-2.5">
        <div className="flex flex-col sm:flex-row gap-2">
          <div className="relative flex-1">
            <Search
              size={14}
              className="absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
              style={{ color: "var(--text-muted)" }}
            />
            <input
              type="text"
              className="pp-input w-full !pl-8 text-xs"
              placeholder="筛选域名 / 目标 IP / 容器名 / 设备名 / 源 IP / 规则 / 出口节点..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select
            className="pp-input text-xs sm:w-40"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as SortKey)}
            aria-label="排序方式"
          >
            <option value="newest">按最新排序</option>
            <option value="speed">按实时速率</option>
            <option value="download">按下载量</option>
            <option value="upload">按上传量</option>
          </select>
        </div>

        {sourcePills.length > 0 && (
          <div className="flex items-center gap-1.5 flex-wrap text-xs">
            <span className="text-[11px] mr-0.5" style={{ color: "var(--text-muted)" }}>
              源设备 / 容器:
            </span>
            <button
              type="button"
              className="px-2 py-0.5 rounded-full text-[11px] cursor-pointer transition"
              style={{
                background: sourceFilter === "ALL" ? "var(--primary-fill)" : "var(--surface-2)",
                color: sourceFilter === "ALL" ? "#ffffff" : "var(--text-secondary)",
                fontWeight: sourceFilter === "ALL" ? 600 : 400,
              }}
              onClick={() => setSourceFilter("ALL")}
            >
              全部 ({enriched.length})
            </button>
            {sourcePills.slice(0, 14).map((p) => {
              const active = sourceFilter === p.key;
              return (
                <button
                  key={p.key}
                  type="button"
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] cursor-pointer transition"
                  style={{
                    background: active
                      ? "var(--primary-fill)"
                      : p.isContainer
                      ? "var(--accent-soft)"
                      : "var(--surface-2)",
                    color: active
                      ? "#ffffff"
                      : p.isContainer
                      ? "var(--accent)"
                      : "var(--text-secondary)",
                    fontWeight: active || p.isContainer ? 600 : 400,
                  }}
                  onClick={() => setSourceFilter(active ? "ALL" : p.key)}
                >
                  {p.isContainer && <Box size={10} />}
                  <span className="truncate max-w-[160px]">{p.label}</span>
                  <span className="opacity-80">({p.count})</span>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {enabled && (snapshotFailed || wsState === "disconnected") && <div role="status" className="pp-notice pp-toolbar">
        {snapshotFailed ? "读取连接快照失败" : "实时流已断开，正在重试"}{snapshot && "，当前显示上次快照"}
        <button className="pp-btn pp-btn-sm" onClick={() => setRestart(n => n + 1)}>重新连接</button>
      </div>}
      {(enriched.length > 300 || sourcePills.length > 14) && <div className="pp-subtle pp-toolbar">
        {enriched.length > 300 && <span>仅补全前 300 条连接的设备与容器信息。</span>}
        {sourcePills.length > 14 && <span>仅显示前 14 / {sourcePills.length} 个来源，可搜索其余来源。</span>}
      </div>}
      {!compact ? <div className="pp-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full table-fixed text-left border-collapse text-xs">
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--text-secondary)" }}>
                <th className="py-2 px-2 font-semibold w-[22.5%]">目标域名 / 地址</th>
                <th className="py-2 px-2 font-semibold w-[16%]">源设备 / 容器</th>
                <th className="py-2 px-2 font-semibold w-[15.5%]">命中规则</th>
                <th className="py-2 px-2 font-semibold w-[17.5%]">代理链路</th>
                <th className="py-2 px-2 font-semibold text-right w-[11.5%]">流量 / 速率</th>
                <th className="py-2 px-2 font-semibold text-right w-[5.5%]">时长</th>
                <th className="py-2 px-2 font-semibold text-right w-[11.5%]">操作</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((c) => {
                const addTarget = (c.metadata?.host || c.metadata?.destinationIP || "").trim();
                const srcIp = c.metadata?.sourceIP || "-";
                return (
                  <tr key={c.id} style={{ borderBottom: "1px solid var(--grid)" }}>
                    <td className="py-2 px-2">
                      <div className="flex items-center gap-1 min-w-0">
                        <span
                          className="px-1 py-0.5 rounded text-[9px] uppercase mono shrink-0"
                          style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                        >
                          {c.metadata?.network || "tcp"}
                        </span>
                        <span className="mono font-medium truncate text-[11px]" title={c.targetHost}>
                          {c.targetHost}
                        </span>
                        {c.metadata?.destinationPort && (
                          <span className="mono text-[10px] shrink-0" style={{ color: "var(--text-muted)" }}>
                            :{c.metadata.destinationPort}
                          </span>
                        )}
                      </div>
                      {c.metadata?.host && c.metadata?.destinationIP && (
                        <div className="mono text-[10px] mt-0.5 truncate" style={{ color: "var(--text-muted)" }}>
                          {c.metadata.destinationIP}
                        </div>
                      )}
                    </td>

                    <td className="py-2 px-2">
                      {c.isContainer ? (
                        <div className="min-w-0">
                          <span
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-semibold max-w-full"
                            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                            title={`${c.containerHost} · ${c.containerName} (${srcIp}:${c.metadata?.sourcePort || ""})`}
                          >
                            <Box size={10} className="shrink-0" />
                            <span className="truncate">
                              {c.containerHost} · {c.containerName}
                            </span>
                          </span>
                          <div className="mono text-[10px] mt-0.5 truncate" style={{ color: "var(--text-muted)" }}>
                            {srcIp}
                          </div>
                        </div>
                      ) : (
                        <div className="min-w-0">
                          <div
                            className="font-medium truncate text-[11px]"
                            style={{ color: "var(--text-primary)" }}
                            title={`${c.deviceName} (${srcIp})`}
                          >
                            {c.deviceName}
                          </div>
                          {c.deviceName !== srcIp && (
                            <div className="mono text-[10px] truncate" style={{ color: "var(--text-muted)" }}>
                              {srcIp}
                            </div>
                          )}
                        </div>
                      )}
                    </td>

                    <td className="py-2 px-2">
                      <RuleCell parsed={c.parsedRule} rawTitle={c.rawRuleTitle} layout="stacked" />
                    </td>

                    <td className="py-2 px-2">
                      <div className="flex items-center gap-1 flex-wrap min-w-0" title={c.chainDisplay.join(" → ")}>
                        {c.chainDisplay.map((hop, idx) => {
                          const isLast = idx === c.chainDisplay.length - 1;
                          return (
                            <React.Fragment key={`${hop}-${idx}`}>
                              {idx > 0 && (
                                <span className="text-[10px] shrink-0" style={{ color: "var(--text-muted)" }}>
                                  →
                                </span>
                              )}
                              {isLast ? (
                                <span
                                  className="pp-chip pp-chip-scene text-[10px] !px-1.5 !py-0 max-w-full min-w-0"
                                  title={c.chainDisplay.length > 1 ? `${hop} (${c.chainDisplay.join(" → ")})` : hop}
                                >
                                  <span className="truncate">{hop}</span>
                                </span>
                              ) : (
                                <span
                                  className="text-[10px] truncate max-w-full"
                                  style={{ color: "var(--text-secondary)" }}
                                  title={hop}
                                >
                                  {hop}
                                </span>
                              )}
                            </React.Fragment>
                          );
                        })}
                      </div>
                    </td>

                    <td className="py-2 px-2 mono text-right text-[11px]">
                      <div className="truncate">
                        <span style={{ color: "var(--good-ink)" }}>↓{formatBytes(c.download)}</span>
                      </div>
                      <div className="truncate text-[10px]">
                        <span style={{ color: "var(--accent)" }}>↑{formatBytes(c.upload)}</span>
                        {wsConnected && !paused && c.totalSpeed > 0 && (
                          <span className="ml-1" style={{ color: "var(--text-muted)" }}>
                            · {formatSpeed(c.totalSpeed)}
                          </span>
                        )}
                      </div>
                    </td>

                    <td className="py-2 px-2 mono text-right text-[11px] whitespace-nowrap" style={{ color: "var(--text-muted)" }}>
                      {formatDurationSince(c.start)}
                    </td>

                    <td className="py-2 px-2 whitespace-nowrap text-right">
                      <div className="inline-flex items-center gap-1">
                        {addTarget && (
                          <button
                            type="button"
                            className="pp-btn pp-btn-sm"
                            style={{
                              borderColor: "var(--accent)",
                              color: "var(--accent)",
                              background: "var(--accent-soft)",
                            }}
                            onClick={() => onAddRule(addTarget)}
                            title={`为 ${addTarget} 测试路由并加规则`}
                          >
                            <Plus size={10} /> 加规则
                          </button>
                        )}
                        <button
                          type="button"
                          className="pp-btn pp-btn-icon"
                          disabled={closingId === c.id}
                          onClick={() => void handleCloseOne(c.id)}
                          title="断开连接"
                        >
                          <X size={11} />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-xs" style={{ color: "var(--text-muted)" }}>
                    {emptyText}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div> : <div className="space-y-2">
        {filtered.map((c) => {
          const addTarget = (c.metadata?.host || c.metadata?.destinationIP || "").trim();
          return (
            <div key={c.id} className="pp-card p-3 space-y-2 text-xs">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <span
                      className="px-1 py-0.5 rounded text-[10px] uppercase mono"
                      style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                    >
                      {c.metadata?.network || "tcp"}
                    </span>
                    <span className="mono font-semibold truncate">{c.targetHost}</span>
                  </div>
                  <div className="flex items-center gap-1.5 flex-wrap text-[11px] mt-1">
                    {c.isContainer ? (
                      <span
                        className="inline-flex items-center gap-1 px-1.5 py-0 rounded text-[10px] font-semibold"
                        style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                      >
                        <Box size={10} /> {c.containerHost} · {c.containerName}
                      </span>
                    ) : (
                      <span className="font-medium">{c.deviceName}</span>
                    )}
                    <span className="mono text-[10px]" style={{ color: "var(--text-muted)" }}>
                      ({c.metadata?.sourceIP || "-"}) → :{c.metadata?.destinationPort || "-"} ·{" "}
                      {formatDurationSince(c.start)}
                    </span>
                  </div>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  {addTarget && (
                    <button
                      type="button"
                      className="pp-btn pp-btn-sm"
                      style={{
                        borderColor: "var(--accent)",
                        color: "var(--accent)",
                        background: "var(--accent-soft)",
                      }}
                      onClick={() => onAddRule(addTarget)}
                    >
                      <Plus size={11} /> 加规则
                    </button>
                  )}
                  <button
                    type="button"
                    className="pp-btn pp-btn-icon"
                    disabled={closingId === c.id}
                    onClick={() => void handleCloseOne(c.id)}
                  >
                    <X size={12} />
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <RuleCell parsed={c.parsedRule} rawTitle={c.rawRuleTitle} layout="inline" />
                <span
                  className="text-[11px] truncate max-w-full"
                  style={{ color: "var(--text-secondary)" }}
                  title={c.chainDisplay.join(" → ")}
                >
                  {c.chainDisplay.join(" → ")}
                </span>
              </div>

              <div className="flex items-center justify-between text-[11px] mono pt-1" style={{ borderTop: "1px solid var(--grid)" }}>
                <span className="inline-flex items-center gap-1" style={{ color: "var(--good-ink)" }}>
                  <ArrowDown size={11} /> {formatBytes(c.download)}
                  {wsConnected && !paused && c.downSpeed > 0 ? ` (${formatSpeed(c.downSpeed)})` : ""}
                </span>
                <span className="inline-flex items-center gap-1" style={{ color: "var(--accent)" }}>
                  <ArrowUp size={11} /> {formatBytes(c.upload)}
                  {wsConnected && !paused && c.upSpeed > 0 ? ` (${formatSpeed(c.upSpeed)})` : ""}
                </span>
              </div>
            </div>
          );
        })}
        {filtered.length === 0 && (
          <div className="pp-card p-8 text-center text-xs" style={{ color: "var(--text-muted)" }}>
            {emptyText}
          </div>
        )}
      </div>}
    </div>
  );
}
