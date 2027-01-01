import { useState, useEffect, useLayoutEffect, useMemo, useRef, type ReactNode } from "react";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  ArrowLeft,
  ChartPie,
  Check,
  ChevronRight,
  Clock3,
  Cpu,
  Globe,
  Maximize,
  Minimize,
  Minus,
  Moon,
  Network,
  Pause,
  Play,
  RotateCw,
  Server,
  ShieldCheck,
  Signal,
  Sun,
  TriangleAlert,
} from "lucide-react";
import { buildClashWsUrl } from "../utils/format";
import { api, recheckSession } from "../api/client";
import type {
  ClashTrafficFrame,
  DashboardGeoEntry,
  DashboardSummaryResponse as Summary,
  DashboardLatencyHistoryResponse as History,
  DiagnosticsRunResponse,
  HAStatus,
  VPSMonitor,
} from "../types";
import { formatDashboardHaTag } from "../utils/haCluster";
import { BrandLogo } from "../components/BrandLogo";
import { DashboardGlobe } from "../components/DashboardGlobe";
import { DashboardDrawer, checkStatus } from "../components/DashboardDrawer";
import { emptyTraffic, indexExits, rateLabel, sampleTraffic } from "../utils/dashboardTraffic";
import { clusterNodes, flagSrc, type Pop } from "../utils/dashboardGeo";
import {
  persistDashboardTheme,
  readDashboardTheme,
  syncDashboardDocumentTheme,
} from "../utils/startup";
import {
  bytes,
  count,
  duration,
  gatewayMode,
  ms,
  pushRate,
  stripLeadingFlagEmoji,
  trafficLabel,
} from "../utils/dashboardFormat";
import { formatDiagnosticSummary, formatDiagnosticTitle } from "../utils/diagnosticsView";
import {
  buildLatencySeriesGeometry,
  buildWavePaths,
  computeLatencyAxisTop,
  isValidLatencyPoint,
  monotoneCurvePath,
} from "../utils/dashboardLatency";
import "./Dashboard.css";

function useStreams(enabled: boolean, mode: string | undefined, pops: Pop[]) {
  const [traffic, setTraffic] = useState(emptyTraffic);
  const exits = useRef<Map<string, string>>(new Map());
  useLayoutEffect(() => {
    exits.current = indexExits(pops);
  }, [pops]);
  const [rates, setRates] = useState<ClashTrafficFrame[]>([]);
  const [memory, setMemory] = useState<number>();
  const [retry, setRetry] = useState(false);
  useEffect(() => {
    if (!enabled) {
      setRates([]);
      setMemory(undefined);
      setRetry(false);
      setTraffic(emptyTraffic());
      return;
    }
    let active = true;
    let snapshot = emptyTraffic();
    setTraffic(snapshot);
    function stream(kind: "traffic" | "memory" | "connections") {
      let ws: WebSocket | undefined, timer: number;
      function reconnect() {
        if (!active) return;
        if (kind === "traffic") {
          setRates([]);
          setRetry(true);
        } else if (kind === "connections") {
          snapshot = emptyTraffic();
          setTraffic(snapshot);
        } else setMemory(undefined);
        timer = window.setTimeout(connect, 3000);
      }
      function connect() {
        try {
          ws = new WebSocket(buildClashWsUrl(kind, kind === "connections" ? "interval=500" : ""));
        } catch {
          reconnect();
          return;
        }
        ws.onmessage = (e) => {
          if (!active) return;
          try {
            const frame = JSON.parse(e.data);
            if (kind === "traffic") {
              setRates((old) => pushRate(old, frame));
              setRetry(false);
            } else if (kind === "connections") {
              if (frame?.connections !== null && !Array.isArray(frame?.connections)) return;
              snapshot = sampleTraffic(snapshot, frame.connections, exits.current, performance.now());
              setTraffic(snapshot);
            } else if (Number.isFinite(frame?.inuse) && frame.inuse > 0) setMemory(frame.inuse);
          } catch {
            /* Ignore partial or malformed frames. */
          }
        };
        ws.onclose = (e) => {
          if (!active) return;
          if ([1006, 1008].includes(e.code)) void recheckSession().catch(() => {});
          reconnect();
        };
      }
      connect();
      return () => {
        clearTimeout(timer);
        ws?.close();
      };
    }
    const endTraffic = stream("traffic"),
      endMemory = stream("memory"),
      endConnections = stream("connections");
    return () => {
      active = false;
      endTraffic();
      endMemory();
      endConnections();
    };
  }, [enabled, mode]);
  return { rates, memory, retry, traffic };
}

function Clock() {
  const [now, setNow] = useState(new Date());
  useEffect(() => {
    const id = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(id);
  }, []);
  return (
    <time>
      {now.toLocaleTimeString("zh-CN", {
        hour12: false,
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      })}
    </time>
  );
}
function Flag({ code }: { code: string }) {
  const src = flagSrc(code);
  return src ? (
    <img className="flag" src={src} alt={code} />
  ) : code ? (
    <span className="flag">{code}</span>
  ) : (
    <Globe size={18} />
  );
}
function Heading({ children, aside }: { children: ReactNode; aside?: ReactNode }) {
  return (
    <div className="heading">
      <h2>{children}</h2>
      {aside}
    </div>
  );
}
function Value({ text }: { text: string }) {
  const [n, unit] = text.split(" ");
  return (
    <>
      {n}
      {unit && <small> {unit}</small>}
    </>
  );
}
function Wave({ rates }: { rates: ClashTrafficFrame[] }) {
  if (rates.length < 2) return <div className="waveform empty">等待实时流量采样</div>;
  const wave = buildWavePaths(rates);
  return (
    <svg className="waveform" viewBox="0 0 240 60" preserveAspectRatio="none" aria-hidden>
      {(["down", "up"] as const).map((key) => {
        const ink = key === "down" ? "var(--pgd-accent)" : "var(--pgd-violet)";
        const { line, area } = wave[key];
        return (
          <g key={key}>
            <defs>
              <linearGradient id={"pgd-" + key} x2="0" y2="1">
                <stop stopColor={ink} stopOpacity=".33" />
                <stop offset="1" stopColor={ink} stopOpacity=".01" />
              </linearGradient>
            </defs>
            <path d={area} fill={`url(#pgd-${key})`} />
            <path d={line} fill="none" stroke={ink} strokeWidth="1.65" vectorEffect="non-scaling-stroke" />
          </g>
        );
      })}
    </svg>
  );
}

const seriesColors = ["accent", "mint", "violet", "blue", "amber"];
function localTime(ts: number) {
  return new Date(ts * 1000).toLocaleTimeString("zh-CN", { hour12: false, hour: "2-digit", minute: "2-digit" });
}
function Plot({ series, hours, end }: { series: History["series"]; hours: number; end: number }) {
  const ref = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState([400, 140]);
  const [hidden, setHidden] = useState<string[]>([]);
  const [cursor, setCursor] = useState<number>();
  useEffect(() => {
    const ro = new ResizeObserver(([entry]) => setSize([entry.contentRect.width, entry.contentRect.height]));
    ro.observe(ref.current!);
    return () => ro.disconnect();
  }, []);
  const [w, h] = size,
    start = end - hours * 3600;
  const visibleSeries = series.filter((s) => !hidden.includes(s.node_name));
  const activeSeries = visibleSeries.length > 0 ? visibleSeries : series;
  const stamps = Array.from(new Set(activeSeries.flatMap((s) => s.points.map((p) => p.ts)))).sort((a, b) => a - b);
  const { top, capped } = computeLatencyAxisTop(
    activeSeries.flatMap((s) => s.points.filter(isValidLatencyPoint).map((p) => p.delay_ms)),
  );
  const padLeft = top >= 1000 && capped ? 40 : 36;
  const x = (ts: number) =>
      padLeft + Math.max(0, Math.min(1, (ts - start) / (end - start))) * Math.max(1, w - padLeft - 20),
    y = (v: number) => h - 23 - (v * (h - 33)) / top;
  const minY = y(top),
    maxY = y(0);
  const ticks = w < 400 ? 3 : w >= 1100 ? 8 : 6;
  function sample(index: number) {
    if (stamps.length === 0) return;
    setCursor(stamps[Math.max(0, Math.min(stamps.length - 1, index))]);
  }
  const selected = cursor != null && stamps.includes(cursor) ? cursor : undefined;
  return (
    <>
      <div className="legend">
        {series.map(({ node_name: name }, i) => (
          <button
            key={name}
            title={stripLeadingFlagEmoji(name)}
            style={{ "--pgd-ink": `var(--pgd-${seriesColors[i]})` } as React.CSSProperties}
            aria-pressed={!hidden.includes(name)}
            onClick={() =>
              setHidden((prev) =>
                prev.includes(name)
                  ? prev.filter((v) => v !== name)
                  : series.every((s) => s.node_name === name || prev.includes(s.node_name))
                    ? []
                    : [...prev, name],
              )
            }
          >
            <i />
            <span>{stripLeadingFlagEmoji(name)}</span>
          </button>
        ))}
      </div>
      <div
        ref={ref}
        className="plot"
        tabIndex={0}
        role="slider"
        aria-label="采样时间"
        aria-valuemin={stamps[0]}
        aria-valuemax={stamps[stamps.length - 1]}
        aria-valuenow={selected ?? stamps[stamps.length - 1]}
        onKeyDown={(e) => {
          if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
            e.preventDefault();
            sample(
              (selected ? stamps.indexOf(selected) : stamps.length - 1) + (e.key === "ArrowLeft" ? -1 : 1),
            );
          }
          if (e.key === "Escape") setCursor(undefined);
        }}
        onPointerMove={(e) => {
          if (stamps.length === 0) return;
          const dx = e.clientX - e.currentTarget.getBoundingClientRect().left;
          setCursor(stamps.reduce((a, b) => (Math.abs(x(a) - dx) < Math.abs(x(b) - dx) ? a : b)));
        }}
        onPointerLeave={() => setCursor(undefined)}
        onBlur={() => setCursor(undefined)}
      >
        <svg viewBox={`0 0 ${w} ${h}`} aria-hidden>
          {[0, 1, 2, 3, 4].map((i) => {
            const value = (i * top) / 4;
            const isTopCapped = i === 4 && capped;
            return (
              <g key={i}>
                <text className={isTopCapped ? "axisCapped" : undefined} y={y(value) + 3}>
                  {isTopCapped ? `${top}+` : value}
                </text>
                <path
                  d={`M${padLeft} ${y(value)}H${w - 20}`}
                  stroke="var(--pgd-lineColor)"
                  strokeDasharray="3 4"
                />
              </g>
            );
          })}
          {Array.from({ length: ticks + 1 }, (_, i) => {
            const time = start + (i * (end - start)) / ticks;
            return (
              <text key={i} x={x(time)} textAnchor="middle" y={h - 1}>
                {localTime(time)}
              </text>
            );
          })}
          {series.map(({ node_name, points }, i) => {
            if (hidden.includes(node_name)) return null;
            const geo = buildLatencySeriesGeometry(points, top, x, y);
            return (
              <g key={node_name} color={`var(--pgd-${seriesColors[i]})`}>
                {geo.bridges.map((b, j) => (
                  <line
                    key={`b-${j}`}
                    x1={b.x1}
                    y1={b.y1}
                    x2={b.x2}
                    y2={b.y2}
                    stroke="currentColor"
                    strokeWidth="1.75"
                    strokeDasharray="4 4"
                    strokeOpacity="0.52"
                    strokeLinecap="round"
                    fill="none"
                  />
                ))}
                {geo.segments.map((seg, j) => {
                  const d = monotoneCurvePath(seg, minY, maxY);
                  return (
                    d && (
                      <path
                        key={`s-${j}`}
                        d={d}
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2.3"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                      />
                    )
                  );
                })}
                {geo.isolatedPoints.map((pt, j) => (
                  <circle key={`i-${j}`} cx={pt.x} cy={pt.y} r={2.2} fill="currentColor" fillOpacity="0.85" />
                ))}
                {geo.spikes.map((sp) => {
                  const active = selected === sp.ts;
                  return (
                    <g key={`k-${sp.ts}`} className="spikeMarker" data-active={active ? "true" : undefined}>
                      <circle
                        className="spikeHalo"
                        cx={sp.x}
                        cy={sp.y}
                        r={active ? 6.8 : 5}
                        fill="currentColor"
                        fillOpacity={active ? 0.28 : 0.16}
                      />
                      <circle
                        className="spikeDot"
                        cx={sp.x}
                        cy={sp.y}
                        r={active ? 3.3 : 2.6}
                        fill="currentColor"
                        fillOpacity={active ? 1 : 0.85}
                        stroke={active ? "var(--pgd-plot-fill)" : "none"}
                        strokeWidth={active ? 1.2 : 0}
                      />
                    </g>
                  );
                })}
                {geo.endpoint && (
                  <circle cx={geo.endpoint.x} cy={geo.endpoint.y} r={3} fill="currentColor" />
                )}
              </g>
            );
          })}
        </svg>
        {selected != null && (
          <>
            <span className="crosshair" style={{ left: x(selected) }} />
            <div
              className="pgd-hint"
              role="tooltip"
              style={x(selected) > w / 2 ? { right: w - x(selected) + 4 } : { left: x(selected) + 4 }}
            >
              <strong>{localTime(selected)} · 节点延迟</strong>
              {series.map((s, i) => {
                const p = s.points.find((p) => p.ts === selected);
                const valid = p ? isValidLatencyPoint(p) : false;
                const isSpike = valid && p!.delay_ms! > top;
                return (
                  !hidden.includes(s.node_name) &&
                  p && (
                    <div key={s.node_name}>
                      <i style={{ background: `var(--pgd-${seriesColors[i]})` }} />
                      <span>{stripLeadingFlagEmoji(s.node_name)}</span>
                      <b className={isSpike ? "spikeVal" : undefined}>
                        {valid ? ms(p.delay_ms) : "超时"}
                      </b>
                    </div>
                  )
                );
              })}
            </div>
          </>
        )}
      </div>
    </>
  );
}

function Latency({ data }: { data?: Summary }) {
  const [hours, setHours] = useState<12 | 24>(24);
  const [history, setHistory] = useState<History>();
  const [end, setEnd] = useState(0);
  const [revision, setRevision] = useState(0);
  const [sampling, setSampling] = useState(false),
    [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const h = await api.getDashboardLatencyHistory(hours);
        if (active) {
          setHistory(h);
          setEnd(Math.floor(Date.now() / 1000));
          setError("");
        }
      } catch {
        if (active) setError("延迟历史暂不可用");
      }
    }
    void load();
    const id = setInterval(load, 300000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, [hours, revision]);
  const priority = useMemo(() => {
    const names = new Set<string>();
    if (data?.primary_exit) names.add(data.primary_exit.node);
    for (const g of data?.nodes.groups ?? [])
      if (g.category === "region" && data?.nodes.proxies[g.resolved_node]) names.add(g.resolved_node);
    for (const name of Object.keys(data?.nodes.proxies ?? {})) names.add(name);
    return [...names];
  }, [data]);
  const series = useMemo(() => {
    if (history?.hours !== hours) return [];
    const rank = new Map(priority.map((name, i) => [name, i]));
    return history.series
      .map((s) => ({ ...s, valid: s.points.filter(isValidLatencyPoint) }))
      .filter((s) => s.valid.length > 0)
      .sort(
        (a, b) =>
          Number(b.valid.length >= 2) - Number(a.valid.length >= 2) ||
          (rank.get(a.node_name) ?? Infinity) - (rank.get(b.node_name) ?? Infinity),
      )
      .slice(0, seriesColors.length);
  }, [history, hours, priority]);
  const canSample = data?.gateway.online && priority.length > 0;
  async function sample() {
    setSampling(true);
    try {
      await api.testProxyDelays(priority.slice(0, 5));
      setRevision((r) => r + 1);
    } catch {
      setError("本次采样失败，请稍后重试");
    } finally {
      setSampling(false);
    }
  }
  return (
    <section className="panel latency">
      <Heading
        aside={
          <div className="switch">
            {([24, 12] as const).map((n) => (
              <button key={n} aria-pressed={hours === n} onClick={() => setHours(n)}>
                {n}h
              </button>
            ))}
          </div>
        }
      >
        <Activity size={19} />
        节点延迟趋势<small className="axisUnit">ms</small>
      </Heading>
      {series.some((s) => s.valid.length >= 2) ? (
        <Plot key={hours} hours={hours} series={series} end={end} />
      ) : (
        <div className="empty">
          <strong>{error || "采样收集中"}</strong>
          {series.length > 0 && (
            <span className="lastSample">
              {stripLeadingFlagEmoji(series[0].node_name)} · {ms(series[0].valid[0].delay_ms)} · {localTime(series[0].valid[0].ts)}
            </span>
          )}
          <span>
            {canSample
              ? "每 15 分钟自动采集，至少需要两次有效样本"
              : "网关在线且有可用节点后，每 15 分钟采集一次"}
          </span>
          {canSample && (
            <button className="action" disabled={sampling} onClick={sample}>
              {sampling ? "采样中…" : "立即采样"}
            </button>
          )}
        </div>
      )}
    </section>
  );
}

function alarm(m: VPSMonitor) {
  return ["warn", "critical", "suspended", "error"].includes(m.status);
}
function Quota({ monitors, open }: { monitors: VPSMonitor[]; open: () => void }) {
  const warnings = monitors.filter(alarm).length;
  return (
    <section className="panel quota">
      <Heading
        aside={
          <button className={warnings ? "warning" : "stable"} onClick={open}>
            {warnings > 0 && (
              <>
                <TriangleAlert size={14} />
                {warnings} 项告警{monitors.length > 3 ? " · " : ""}
              </>
            )}
            {monitors.length > 3 && `共 ${monitors.length} 项`}
            {monitors.length > 0 && <ChevronRight size={15} />}
          </button>
        }
      >
        <ChartPie size={19} />
        <button onClick={open}>VPS 流量配额</button>
      </Heading>
      {monitors.length === 0 ? (
        <div className="empty">
          <strong>暂未配置 VPS 流量监控</strong>
          <span>可在操控台「节点与订阅」中添加</span>
        </div>
      ) : (
        <div className="rings">
          {monitors.slice(0, 3).map((m, i) => {
            const u = m.usage,
              pct = u && Number.isFinite(u.used_pct) ? Number(u.used_pct.toFixed(1)) : null;
            return (
              <button
                className={"quotaStat" + (alarm(m) ? " alert" : "")}
                key={m.id}
                title={m.name}
                onClick={open}
                style={
                  {
                    "--pgd-ink": `var(--pgd-${alarm(m) ? "amber" : ["accent", "blue", "mint"][i]})`,
                  } as React.CSSProperties
                }
              >
                <div className="dial">
                  <svg viewBox="0 0 108 108" fill="none" aria-hidden>
                    {Array.from({ length: 56 }, (_, j) => (
                      <path
                        key={j}
                        d={`M54 2v${j % 7 ? 3 : 5}`}
                        transform={`rotate(${(j * 360) / 56} 54 54)`}
                        stroke="currentColor"
                        opacity=".45"
                      />
                    ))}
                    <circle cx={54} cy={54} r={42} stroke="var(--pgd-track)" strokeWidth={7} />
                    {pct != null && pct > 0 && (
                      <circle
                        transform="rotate(-90 54 54)"
                        cx={54}
                        cy={54}
                        r={42}
                        pathLength={100}
                        stroke="currentColor"
                        strokeLinecap="round"
                        strokeWidth={7}
                        strokeDasharray={`${Math.min(100, pct)} 100`}
                      />
                    )}
                  </svg>
                  <b>
                    {pct ?? "—"}
                    {pct != null && <small>%</small>}
                  </b>
                </div>
                <strong>{m.name || m.node_name}</strong>
                <span>{u ? `${bytes(u.used_bytes)} / ${bytes(u.plan_bytes)}` : "—"}</span>
                <small>
                  {m.status === "error"
                    ? "采集失败"
                    : m.status === "suspended"
                      ? "已暂停"
                      : m.stale
                        ? "数据已过期"
                        : !u
                          ? "等待采集"
                          : u.days_until_reset != null
                            ? `剩余 ${u.days_until_reset} 天`
                            : "重置日期未知"}
                </small>
              </button>
            );
          })}
        </div>
      )}
    </section>
  );
}

const pendingChecks = ["DNS 服务", "Real-IP 解析", "代理核心与出口", "数据面与回程", "容器归因探针"];
function shortCheck(summary: string, latency: number) {
  const first = summary.split(/[，·（(]/)[0].trim();
  return first.length <= 9 ? first : ms(latency);
}
function Health({
  result,
  run,
  open,
}: {
  result?: DiagnosticsRunResponse | null;
  run: () => Promise<void>;
  open: () => void;
}) {
  const [busy, setBusy] = useState(false),
    [error, setError] = useState(false);
  async function check() {
    setBusy(true);
    setError(false);
    try {
      await run();
    } catch {
      setError(true);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="panel health">
      <Heading
        aside={
          <button className="action" disabled={busy} onClick={check}>
            <RotateCw size={13} />
            {busy ? "巡检中…" : result ? "重新巡检" : "立即巡检"}
          </button>
        }
      >
        <ShieldCheck size={19} />
        <button onClick={open}>链路健康巡检</button>
      </Heading>
      <div className="checkTime">
        {error
          ? "巡检失败，请稍后重试"
          : result
            ? `${result.checks.filter((c) => c.status === "ok").length} / ${result.checks.length} 正常 · ${new Date(result.checked_at).toLocaleTimeString("zh-CN", { hour12: false })}`
            : "尚未执行链路巡检"}
      </div>
      <div className="tests">
        {pendingChecks.map((name, i) => {
          const check = result?.checks[i];
          const text = check ? formatDiagnosticSummary(check) : "待测";
          return (
            <button
              key={name}
              className="test"
              onClick={open}
              data-status={check?.status || "skipped"}
              title={check ? formatDiagnosticTitle(check) + " · " + text : name}
            >
              <i>
                {check?.status === "ok" ? (
                  <Check size={13} />
                ) : !check || check.status === "skipped" ? (
                  <Minus size={12} />
                ) : (
                  <TriangleAlert size={12} />
                )}
              </i>
              <strong>{i === 0 && check ? formatDiagnosticTitle(check) : name}</strong>
              <span>
                {!check
                  ? text
                  : check.status !== "ok"
                    ? checkStatus[check.status]
                    : shortCheck(text, check.latency_ms)}
              </span>
            </button>
          );
        })}
      </div>
    </section>
  );
}

function DNS({ d, open }: { d?: Summary["dns"]; open: () => void }) {
  const builtin = d?.effective_provider === "builtin",
    enabled = d?.effective_provider !== "disabled" && d?.reachable;
  const badge = !d
    ? "—"
    : !enabled
      ? d.effective_provider === "disabled"
        ? "未启用"
        : "不可达"
      : d.primary_degraded
        ? "上游降级"
        : !d.running
          ? "未运行"
          : builtin
            ? d.listen
            : d.version || (d.protection_enabled ? "防护开启" : "防护关闭");
  return (
    <button className="resolver" onClick={open}>
      <Heading aside={<span className={d?.primary_degraded ? "warning" : "port"}>{badge}</span>}>
        <Server size={19} />
        {!enabled ? "DNS 服务" : builtin ? "内置 DNS" : "AdGuard Home"}
      </Heading>
      <strong>
        {enabled ? count(d.num_dns_queries) : "—"} {enabled && <small>次查询</small>}
      </strong>
      <div className="subline">
        {enabled ? (
          <>
            平均 <b>{ms(d.avg_processing_time_ms)}</b>
            <em />
            {builtin ? "重写" : "拦截"} <b>{count(builtin ? d.num_rewritten : d.num_blocked_filtering)}</b>
          </>
        ) : (
          d?.error || "暂无 DNS 查询数据"
        )}
      </div>
    </button>
  );
}
function cityRange(p: Pop) {
  const delays = p.nodes.flatMap((n) => (n.delay == null ? [] : [n.delay]));
  if (delays.length === 0) return "—";
  const lo = Math.min(...delays),
    hi = Math.max(...delays);
  return lo === hi ? ms(lo) : lo + "–" + ms(hi);
}

export default function Dashboard({
  onExit,
  admin = false,
}: {
  onExit: () => void;
  admin?: boolean;
}) {
  const [data, setData] = useState<Summary>(),
    [haStatus, setHaStatus] = useState<HAStatus | null>(null),
    [failed, setFailed] = useState(false);
  const [selected, open] = useState(""),
    [highlight, onHover] = useState("");
  const [dark, setDark] = useState(() => readDashboardTheme() !== "light");
  useLayoutEffect(() => {
    syncDashboardDocumentTheme(dark ? "dark" : "light");
  }, [dark]);
  const reveal = useRef<(id: string) => void>(null);
  const [pausedByUser, setPaused] = useState(false);
  const motionQuery = useMemo(() => matchMedia("(prefers-reduced-motion: reduce)"), []);
  const [reduced, setReduced] = useState(motionQuery.matches);
  useEffect(() => {
    const change = () => setReduced(motionQuery.matches);
    motionQuery.addEventListener("change", change);
    return () => motionQuery.removeEventListener("change", change);
  }, [motionQuery]);
  const paused = reduced || pausedByUser;
  const [fullscreen, setFullscreen] = useState(!!document.fullscreenElement);
  const root = useRef<HTMLDivElement>(null);
  const generation = useRef(0);
  const haGeneration = useRef(0);
  const [originRevision, setOriginRevision] = useState(0);
  function originChanged(origin?: DashboardGeoEntry) {
    generation.current++;
    setData((prev) => {
      if (!prev) return prev;
      const geo_cache = { ...prev.nodes.geo_cache };
      if (origin) geo_cache.__gateway_origin__ = origin;
      else delete geo_cache.__gateway_origin__;
      return { ...prev, nodes: { ...prev.nodes, geo_cache } };
    });
    setOriginRevision((revision) => revision + 1);
  }
  useEffect(() => {
    let active = true;
    async function load() {
      const token = ++generation.current;
      try {
        const next = await api.getDashboardSummary();
        if (active && token === generation.current) {
          setData(next);
          setFailed(false);
        }
      } catch {
        if (active && token === generation.current) {
          setFailed(true);
          setData(undefined);
        }
      }
    }
    void load();
    const timer = setInterval(load, 15000);
    const change = () => setFullscreen(!!document.fullscreenElement);
    document.addEventListener("fullscreenchange", change);
    return () => {
      active = false;
      generation.current++;
      clearInterval(timer);
      document.removeEventListener("fullscreenchange", change);
    };
  }, [originRevision]);
  useEffect(() => {
    if (!admin) {
      haGeneration.current++;
      setHaStatus(null);
      return;
    }
    let active = true;
    async function loadHa() {
      const token = ++haGeneration.current;
      try {
        const ha = await api.getHaStatus();
        if (active && token === haGeneration.current) {
          setHaStatus(ha);
        }
      } catch {
        // Ignore optional HA status errors on dashboard so summary never degrades.
      }
    }
    void loadHa();
    const timer = setInterval(loadHa, 15000);
    return () => {
      active = false;
      haGeneration.current++;
      clearInterval(timer);
    };
  }, [admin]);
  async function run() {
    const diagnostics = await api.runDiagnostics();
    generation.current++;
    setData((prev) => prev && { ...prev, diagnostics });
  }
  async function toggleFullscreen() {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await root.current?.requestFullscreen();
    } catch {
      /* Fullscreen may be restricted by the host. */
    }
  }
  const g = data?.gateway,
    t = data?.throughput,
    primary = data?.primary_exit;
  const online = !!g?.online && g.gateway_configured && g.deployment_mode !== "client_only";
  const map = useMemo(() => clusterNodes(data?.nodes, primary), [data?.nodes, primary]);
  const { rates, memory, retry, traffic } = useStreams(online, g?.deployment_mode, map.pops),
    rate = rates[rates.length - 1];
  const used = memory ?? (g?.memory_bytes && g.memory_bytes > 0 ? g.memory_bytes : null);
  const main = map.pops.find((p) => p.primary);
  const primaryName = primary && stripLeadingFlagEmoji(primary.node);
  const primaryConns = primary ? (traffic.nodes.get(primary.node)?.activeConns ?? 0) : 0;
  const clashMode = (g?.clash_mode || "").toLowerCase();
  const clashModeLabel =
    clashMode === "global" ? "全局代理" : clashMode === "direct" ? "直连模式" : "规则分流";
  const primaryStatus = !primary
    ? "暂无出口延迟"
    : !primary.alive
      ? "链路未确认"
      : primaryConns > 0
        ? `节点在线 · ${primaryConns} 条活跃连接`
        : `节点在线 · ${clashModeLabel}`;
  const monitors = (data?.vps.monitors ?? []).filter((m) => m.enabled);
  const fault =
    g?.dataplane_ready === false ||
    (primary && !primary.alive) ||
    (data?.dns.configured && (!data.dns.reachable || !data.dns.running)) ||
    data?.diagnostics?.status === "error" ||
    monitors.some((m) => m.status === "suspended" || m.status === "error") ||
    retry;
  const softWarn = Boolean(
    data?.dns.primary_degraded ||
    data?.diagnostics?.status === "warn" ||
    monitors.some((m) => m.status === "warn" || m.status === "critical"),
  );
  const health = !g
    ? failed
      ? "状态不可用"
      : "正在连接"
    : g.deployment_mode === "client_only"
      ? "仅多端订阅"
      : !g.gateway_configured
        ? "未配置网关"
        : !online
          ? "网关离线"
          : fault
            ? "存在异常"
            : softWarn
              ? "存在告警"
              : "系统正常";
  const reason = !g
    ? health
    : g.deployment_mode === "client_only"
      ? "仅多端订阅模式"
      : !g.gateway_configured
        ? "未配置代理网关"
        : !online
          ? "网关离线"
          : "暂无主力出口";
  const theme = dark ? "切换到浅色模式" : "切换到深色模式",
    motion = reduced ? "已按系统设置减少动效" : paused ? "恢复动效" : "暂停动效",
    full = fullscreen ? "退出全屏" : "全屏";
  const visible = map.pops.slice(0, 4);
  const unknown = map.pops.find((p) => !p.point && !p.primary);
  if (unknown && visible.length === 4 && !visible.includes(unknown)) visible[3] = unknown;
  return (
    <div
      ref={root}
      className={"pg-dashboard" + (paused ? " paused" : "")}
      data-dashboard-theme={dark ? "dark" : "light"}
    >
      <header>
        <div className="top">
          <div className="brand">
            <BrandLogo className="emblem" variant="dashboard" />
            <span>
              PolicyGate<small>统一网关控制与策略中心</small>
            </span>
            <b>态势大屏</b>
          </div>
          <div className="tools">
            <span className="online" data-status={online ? (fault || softWarn ? "warn" : "ok") : "skipped"}>
              <i className="statusPoint" />
              {health}
            </span>
            <Clock />
            <button
              id="motion"
              title={motion}
              aria-label={motion}
              disabled={reduced}
              aria-pressed={paused}
              onClick={() => setPaused(!paused)}
            >
              {paused ? <Play size={17} /> : <Pause size={17} />}
            </button>
            <button
              id="theme"
              title={theme}
              aria-label={theme}
              onClick={() => {
                const nextDark = !dark;
                persistDashboardTheme(nextDark ? "dark" : "light");
                setDark(nextDark);
              }}
            >
              {dark ? <Sun size={18} /> : <Moon size={18} />}
            </button>
            <button id="fullscreen" title={full} aria-label={full} onClick={toggleFullscreen}>
              {fullscreen ? <Minimize size={17} /> : <Maximize size={17} />}
            </button>
            <button className="exit" onClick={onExit}>
              <ArrowLeft size={15} />
              返回操控台
            </button>
          </div>
        </div>
      </header>
      <main>
        <section className="world">
          <DashboardGlobe
            map={map}
            traffic={traffic.pops}
            revealRef={reveal}
            paused={paused}
            dark={dark}
            highlight={highlight}
            onHover={onHover}
            onSelect={open}
            showOriginSetup={!!g && g.deployment_mode !== "client_only" && !map.origin}
          >
            <button
              className="ping"
              onClick={() => open(primary ? "node:" + primary.node : "nodes")}
              onMouseEnter={() => onHover(main?.id || "")}
              onMouseLeave={() => onHover("")}
            >
              <div className="mainRoute">
                {primary && <Flag code={main?.code || ""} />}
                <span title={primaryName || undefined}>{primaryName || reason}</span>
                {primary && <i>主力出口</i>}
              </div>
              <b>
                {primary?.delay_ms != null ? (
                  <>
                    {primary.delay_ms} <small>ms</small>
                  </>
                ) : (
                  "—"
                )}
              </b>
              <span data-status={primary?.alive ? "ok" : "skipped"}>
                <i className="statusPoint" />
                {primaryStatus}
              </span>
            </button>
          </DashboardGlobe>
          <aside className="rail left">
            <button className="throughput" onClick={() => open("speed")}>
              <Heading
                aside={
                  <span className="live" data-status={rate ? "ok" : "skipped"}>
                    <i className="statusPoint" />
                    {rate ? "LIVE" : retry ? "重连中" : online ? "连接中" : "未连接"}
                  </span>
                }
              >
                <Activity size={19} />
                实时吞吐
              </Heading>
              <div className="rate">
                <ArrowDown size={23} />
                <Value text={bytes(rate?.down, true)} />
              </div>
              <div className="rate upload">
                <ArrowUp size={21} />
                <Value text={bytes(rate?.up, true)} />
              </div>
              <Wave rates={rates} />
              <div className="tally">
                <div>
                  {trafficLabel(t?.today_source)}
                  <b>
                    <Value text={bytes(t?.today_bytes)} />
                  </b>
                </div>
                <div>
                  活跃设备
                  <b>
                    {count(t?.active_devices)}
                    {t?.active_devices != null && <small> 台</small>}
                  </b>
                </div>
              </div>
            </button>
            <button className="kernel" onClick={() => open("gateway")}>
              <Heading
                aside={
                  <span className="stable" data-status={online ? "ok" : "skipped"}>
                    <i className="statusPoint" />
                    {online ? "运行中" : "未连接"}
                  </span>
                }
              >
                <Cpu size={19} />
                核心网关
              </Heading>
              <strong>
                {g?.core_name || (!g?.version ? "—" : "")} <span>{g?.version}</span>
              </strong>
              <div className="subline">
                {online ? gatewayMode(g) : reason}
                {used != null && (
                  <>
                    <em />
                    {bytes(used)}
                  </>
                )}
              </div>
              <div className="subline">
                <Clock3 size={15} />
                {g?.uptime_sec != null
                  ? "已运行 " + duration(g.uptime_sec)
                  : g?.driver === "legacy_ssh" && online
                    ? "外部网关托管"
                    : "运行时长 —"}
                {(() => {
                  const haTag = admin ? formatDashboardHaTag(haStatus, data?.gateway_pool) : null;
                  if (!haTag) return null;
                  return (
                    <>
                      <em />
                      <b
                        data-testid="dashboard-ha-tag"
                        style={haTag.warn ? { color: "var(--pgd-amber)" } : undefined}
                      >
                        {haTag.label}
                      </b>
                    </>
                  );
                })()}
              </div>
            </button>
          </aside>
          <aside className="rail right">
            <div className="edges">
              <button onClick={() => open("nodes")} title="查看全部节点">
                <Heading
                  aside={
                    <span className="stable">
                      {data?.nodes.total_count
                        ? `${data.nodes.online_count} / ${data.nodes.total_count} 在线`
                        : "—"}
                      <ChevronRight size={13} />
                    </span>
                  }
                >
                  <Network size={19} />
                  全球节点
                </Heading>
              </button>
              {!visible.length && (
                <button className="noNodes" onClick={() => open("nodes")}>
                  {online ? "暂无代理节点" : reason}
                </button>
              )}
              {visible.map((p) => {
                const live = traffic.pops.get(p.id);
                return (
                  <button
                    key={p.id}
                    className={"cityRow" + (highlight === p.id ? " focused" : "")}
                    data-route={p.id}
                    onMouseEnter={() => onHover(p.id)}
                    onMouseLeave={() => onHover("")}
                    onClick={() => {
                      reveal.current?.(p.id);
                      open(p.id);
                    }}
                  >
                    <Flag code={p.code} />
                    <div>
                      <b>{stripLeadingFlagEmoji(p.name)}</b>
                      {live && <span className="rowRate">{rateLabel(live)}</span>}
                      <small>
                        {p.nodes.length} 节点 · {cityRange(p)}
                      </small>
                    </div>
                    <span className="signal" data-status={p.nodes.some((n) => n.alive) ? "ok" : "skipped"}>
                      <Signal size={17} />
                    </span>
                  </button>
                );
              })}
            </div>
            <DNS d={data?.dns} open={() => open("dns")} />
          </aside>
        </section>
        <div className={"summary" + (monitors.length === 0 ? " summary-2col" : "")}>
          <Latency data={data} />
          {monitors.length > 0 && <Quota monitors={monitors} open={() => open("quota")} />}
          <Health result={data?.diagnostics} run={run} open={() => open("checks")} />
        </div>
      </main>
      {selected && (
        <DashboardDrawer
          selected={selected}
          traffic={traffic}
          open={open}
          map={map}
          data={data}
          rate={rate}
          memory={used}
          onOriginChange={originChanged}
        />
      )}
    </div>
  );
}
