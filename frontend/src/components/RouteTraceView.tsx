import { useEffect, useMemo, useState } from "react";
import { CheckCircle2, CircleDashed, Globe2, Share2 } from "lucide-react";
import type { RouteTraceResult } from "../types";
import { buildGlobeRoute } from "../utils/globeProjection";
import { formatRTT, hopNetwork, latencyBar, maskTraceText, traceHopAddress, traceSummary } from "../utils/routeTrace";
import { maskServerHost } from "../utils/serverMask";
import { RouteTraceGlobe } from "./RouteTraceGlobe";
import { RouteTraceShareModal } from "./RouteTraceShareModal";

export function RouteTraceView({
  result,
  maskTarget = false,
  compact = false,
}: {
  result: RouteTraceResult;
  maskTarget?: boolean;
  compact?: boolean;
}) {
  const { peak, protocol, latency } = traceSummary(result);
  const display = (value: string) => (maskTarget ? maskServerHost(value) : value);
  const StatusIcon = result.reached ? CheckCircle2 : CircleDashed;

  const globeRoute = useMemo(() => buildGlobeRoute(result.hops), [result.hops]);
  const hasGlobeData = !result.geo_degraded && globeRoute.waypoints.length > 0;
  const [showMap, setShowMap] = useState(true);
  const [shareOpen, setShareOpen] = useState(false);
  const [hoveredWaypointId, setHoveredWaypointId] = useState<number | null>(null);
  const [pinnedWaypointId, setPinnedWaypointId] = useState<number | null>(null);

  useEffect(() => {
    setHoveredWaypointId(null);
    setPinnedWaypointId(null);
    setShareOpen(false);
  }, [result]);

  const activeWaypointId = hoveredWaypointId ?? pinnedWaypointId;
  const mapVisible = hasGlobeData && showMap;

  const hopList = (
    <ol className={`@container min-w-0 divide-y divide-[var(--border)] ${!compact && mapVisible ? "order-2 lg:order-1" : ""}`}>
      {result.hops.map((hop, hopIndex) => {
        const bar = latencyBar(hop.rtt_ms ?? 0, peak);
        const network = maskTraceText(hopNetwork(hop), result.target, result.resolved_ip, maskTarget);
        const asnLabel = hop.asn ? maskTraceText(`AS${hop.asn}`, result.target, result.resolved_ip, maskTarget) : "";
        const address = traceHopAddress(hop, result, maskTarget);
        const waypointId = hasGlobeData ? (globeRoute.hopIndexToWaypoint.get(hopIndex) ?? null) : null;
        const isHighlighted = mapVisible && waypointId !== null && waypointId === activeWaypointId;
        return (
          <li
            key={hop.ttl}
            data-hop-ttl={hop.ttl}
            data-highlighted={isHighlighted ? "true" : undefined}
            onMouseEnter={waypointId !== null ? () => setHoveredWaypointId(waypointId) : undefined}
            onMouseLeave={waypointId !== null ? () => setHoveredWaypointId((cur) => (cur === waypointId ? null : cur)) : undefined}
            className={`grid grid-cols-[1.5rem_minmax(0,1fr)_5rem] @2xl:grid-cols-[1.5rem_minmax(0,1fr)_minmax(0,1fr)_6rem] items-center gap-x-2 gap-y-1 py-3 px-1.5 rounded-lg transition-colors ${
              isHighlighted ? "bg-[var(--conn-row-hover)] ring-1 ring-inset ring-[var(--spotlight-border)]" : ""
            }`}
          >
            <span className={`tabular-nums text-center ${isHighlighted ? "font-semibold text-[var(--accent)]" : "text-[var(--text-secondary)]"}`}>
              {hop.ttl}
            </span>
            {!hop.ip ? (
              <span className="col-span-2 text-[var(--text-secondary)]">* 请求超时</span>
            ) : (
              <>
                <div className="mono min-w-0">
                  <div className="font-medium">{address.ip}</div>
                  {hop.hostname && <div className="mt-0.5 text-[11px] text-[var(--text-secondary)]">{address.hostname}</div>}
                </div>
                <div className="col-start-3 @2xl:col-start-4 row-start-1 space-y-1.5 text-right tabular-nums">
                  <span>{formatRTT(hop.rtt_ms)}</span>
                  <div className="h-1 rounded-full bg-[var(--border)]">
                    <div className="h-full rounded-full" style={{ width: `${bar.width}%`, background: `var(--${bar.tone})` }} />
                  </div>
                </div>
                {(asnLabel || network) && (
                  <div className="col-start-2 col-span-2 @2xl:col-start-3 @2xl:col-span-1 @2xl:row-start-1 flex flex-wrap gap-1.5 items-center text-[11px] text-[var(--text-secondary)]">
                    {asnLabel && <span className="mono rounded-md bg-[var(--chip)] px-1.5 py-0.5">{asnLabel}</span>}
                    {network}
                  </div>
                )}
              </>
            )}
          </li>
        );
      })}
    </ol>
  );

  return (
    <section aria-label="去程追踪结果" className="min-w-0 space-y-3 text-xs [overflow-wrap:anywhere]">
      <div className="space-y-2.5 rounded-xl bg-[var(--surface-2)] p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0 flex flex-wrap items-baseline gap-x-2 mono">
            <strong className="text-[13px]">{display(result.target)}</strong>
            {result.resolved_ip !== result.target && <span className="text-[var(--text-secondary)]">{display(result.resolved_ip)}</span>}
          </div>
          <div className="flex items-center gap-2">
            {hasGlobeData && (
              <button
                type="button"
                aria-pressed={showMap}
                onClick={() => setShowMap((prev) => !prev)}
                className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-[var(--border)] bg-[var(--surface-1)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-secondary)] transition hover:border-[var(--card-border-hover)] hover:text-[var(--text-primary)]"
              >
                <Globe2 size={12} />
                {showMap ? (compact ? "收起地图" : "隐藏地图") : "显示地图"}
              </button>
            )}
            <button
              type="button"
              onClick={() => setShareOpen(true)}
              data-testid="route-trace-share-btn"
              className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-[var(--border)] bg-[var(--surface-1)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-secondary)] transition hover:border-[var(--card-border-hover)] hover:text-[var(--text-primary)]"
            >
              <Share2 size={12} />
              分享图
            </button>
            <span className={`inline-flex items-center gap-1 font-medium ${result.reached ? "text-[var(--good-ink)]" : "text-[var(--warning-ink)]"}`}>
              <StatusIcon size={14} />{result.reached ? "已到达" : "未到达"}
            </span>
          </div>
        </div>
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-[var(--text-secondary)] tabular-nums">
          <span>{protocol}</span><span>{result.hops.length} 跳</span><span>终跳 {latency}</span>
        </div>
        {result.backbone_tags.length > 0 && (
          <div aria-label="骨干线路特征" className="flex flex-wrap gap-1.5">
            {result.backbone_tags.map((tag) => (
              <span key={tag} className="rounded-md px-2 py-1 bg-[var(--accent-soft)] text-[var(--accent-active)] [[data-theme=dark]_&]:text-[var(--accent-hover)] font-medium">{tag}</span>
            ))}
          </div>
        )}
        {result.geo_degraded && <p className="text-[var(--warning-ink)]">归属地信息暂不可用，部分跳点仅显示探测结果。</p>}
      </div>

      {mapVisible ? (
        compact ? (
          <div className="min-w-0 space-y-3">
            <RouteTraceGlobe
              route={globeRoute}
              target={result.target}
              resolvedIp={result.resolved_ip}
              maskTarget={maskTarget}
              compact
              activeWaypointId={hoveredWaypointId}
              pinnedWaypointId={pinnedWaypointId}
              onHoverWaypoint={setHoveredWaypointId}
              onTogglePinWaypoint={setPinnedWaypointId}
            />
            {hopList}
          </div>
        ) : (
          <div className="flex min-w-0 flex-col gap-3 lg:grid lg:grid-cols-[minmax(0,1fr)_minmax(290px,44%)] xl:grid-cols-[minmax(0,1fr)_minmax(360px,45%)] lg:items-start lg:gap-4">
            <div className="order-1 min-w-0 lg:order-2 lg:sticky lg:top-4">
              <RouteTraceGlobe
                route={globeRoute}
                target={result.target}
                resolvedIp={result.resolved_ip}
                maskTarget={maskTarget}
                activeWaypointId={hoveredWaypointId}
                pinnedWaypointId={pinnedWaypointId}
                onHoverWaypoint={setHoveredWaypointId}
                onTogglePinWaypoint={setPinnedWaypointId}
              />
            </div>
            {hopList}
          </div>
        )
      ) : (
        hopList
      )}

      <p className="pt-2 border-t border-[var(--border)] text-[11px] leading-relaxed text-[var(--text-secondary)]">
        由网关物理直出追踪去程（已绕过本机代理），不含远端回程
      </p>

      <RouteTraceShareModal
        open={shareOpen}
        result={result}
        maskTarget={maskTarget}
        onClose={() => setShareOpen(false)}
      />
    </section>
  );
}
