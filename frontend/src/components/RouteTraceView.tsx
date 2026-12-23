import { CheckCircle2, CircleDashed } from "lucide-react";
import type { RouteTraceResult } from "../types";
import { formatRTT, hopNetwork, latencyBar, traceHopAddress, traceSummary } from "../utils/routeTrace";
import { maskServerHost } from "../utils/serverMask";

export function RouteTraceView({ result, maskTarget = false }: { result: RouteTraceResult; maskTarget?: boolean }) {
  const { peak, protocol, latency } = traceSummary(result);
  const display = (value: string) => maskTarget ? maskServerHost(value) : value;
  const StatusIcon = result.reached ? CheckCircle2 : CircleDashed;
  return (
    <section aria-label="去程追踪结果" className="@container min-w-0 text-xs [overflow-wrap:anywhere]">
      <div className="space-y-2.5 rounded-xl bg-[var(--surface-2)] p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0 flex flex-wrap items-baseline gap-x-2 mono">
            <strong className="text-[13px]">{display(result.target)}</strong>
            {result.resolved_ip !== result.target && <span className="text-[var(--text-secondary)]">{display(result.resolved_ip)}</span>}
          </div>
          <span className={`inline-flex items-center gap-1 font-medium ${result.reached ? "text-[var(--good-ink)]" : "text-[var(--warning-ink)]"}`}>
            <StatusIcon size={14} />{result.reached ? "已到达" : "未到达"}
          </span>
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
      <ol className="divide-y divide-[var(--border)] px-1">
        {result.hops.map((hop) => {
          const bar = latencyBar(hop.rtt_ms ?? 0, peak);
          const network = hopNetwork(hop);
          const address = traceHopAddress(hop, result, maskTarget);
          return (
            <li key={hop.ttl} className="grid grid-cols-[1.5rem_minmax(0,1fr)_5rem] @2xl:grid-cols-[1.5rem_minmax(0,1fr)_minmax(0,1fr)_6rem] items-center gap-x-2 gap-y-1 py-3">
              <span className="tabular-nums text-center text-[var(--text-secondary)]">{hop.ttl}</span>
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
                  {(hop.asn || network) && (
                    <div className="col-start-2 col-span-2 @2xl:col-start-3 @2xl:col-span-1 @2xl:row-start-1 flex flex-wrap gap-1.5 items-center text-[11px] text-[var(--text-secondary)]">
                      {hop.asn && <span className="mono rounded-md bg-[var(--chip)] px-1.5 py-0.5">AS{hop.asn}</span>}
                      {network}
                    </div>
                  )}
                </>
              )}
            </li>
          );
        })}
      </ol>
      <p className="pt-2 border-t border-[var(--border)] text-[11px] leading-relaxed text-[var(--text-secondary)]">
        由网关物理直出追踪去程（已绕过本机代理），不含远端回程
      </p>
    </section>
  );
}
