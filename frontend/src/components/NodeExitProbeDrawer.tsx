import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Activity, AlertCircle, Check, Copy, Download, Globe2, Loader2, Route, X } from "lucide-react";
import { api, ApiError } from "../api/client";
import { RouteTraceForm } from "./RouteTraceCard";
import type { ExitProbeResult, ServiceProbeResult, TraceNode } from "../types";
import { asnLabel, availability, countryPill, downloadRate, serviceBadge } from "../utils/exitProbe";
import { formatBytes } from "../utils/format";
import { copyToClipboard } from "../utils/settingsMeta";

interface Props {
  name: string;
  displayName: string;
  source: TraceNode["source"];
  traceAvailable?: boolean;
  maskTarget: boolean;
  protocol: string;
  detour?: string;
  result?: ExitProbeResult;
  reason?: string;
  onClose: () => void;
  onResult: (data: ExitProbeResult) => void;
}

function ServiceCard({ service }: { service: ServiceProbeResult }) {
  const { label, tone } = serviceBadge(service);
  const muted = tone === "muted";
  return (
    <li className="rounded-lg px-3 py-2.5 space-y-2 min-w-0" style={{ background: "var(--surface-2)" }}>
      <div className="flex items-center justify-between gap-1">
        <span className="font-semibold text-[13px]">{service.name}</span>
        <span className="mono text-[11px] text-[var(--text-secondary)]">{countryPill(service.region)}</span>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-1 text-[11px]">
        <span className="rounded-md px-1.5 py-0.5 font-medium" title={service.detail}
          style={{ background: muted ? "var(--chip)" : `var(--${tone}-soft)`,
            color: muted ? "var(--text-secondary)" : `var(--${tone}-ink)` }}>
          {label}
        </span>
        <span className="tabular-nums text-[var(--text-secondary)]">{service.latency_ms} ms</span>
      </div>
    </li>
  );
}

function ExitIdentity({ data }: { data: ExitProbeResult }) {
  const [copied, setCopied] = useState("");
  const location = [...new Set([data.country, data.region, data.city].filter(Boolean))].join(" · ");
  const network = [...new Set([asnLabel(data.asn), data.org, data.isp].filter(Boolean))].join(" · ");
  async function copy() {
    setCopied((await copyToClipboard(data.ip)) ? "已复制" : "请手动复制");
  }
  return (
    <section className="pp-card p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-1.5 text-[var(--text-secondary)]">
        <h3 className="flex items-center gap-1.5 text-[13px] font-semibold text-[var(--text-primary)]">
          <Globe2 size={15} /> 出口信息
        </h3>
        <time className="text-[11px] tabular-nums" dateTime={data.timestamp}>
          {new Date(data.timestamp).toLocaleString("zh-CN", { hour12: false })}
        </time>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <span className="mono font-semibold text-lg sm:text-xl break-all select-all">{data.ip}</span>
          <button type="button" className="pp-btn !p-1.5" onClick={copy} aria-label="复制出口 IP">
            {copied === "已复制" ? <Check size={13} /> : <Copy size={13} />}
          </button>
          {copied && <span role="status" className="shrink-0 text-[11px]">{copied}</span>}
        </div>
        <span className="text-[var(--text-secondary)] tabular-nums">延迟 {data.probe_latency_ms} ms</span>
      </div>
      <div className="space-y-1.5 text-[var(--text-secondary)]">
        <div className="flex flex-wrap items-center gap-2">
          {data.country_code && <span className="pp-chip">{countryPill(data.country_code, true)}</span>}
          {location}
        </div>
        <div>{network || "运营商信息暂缺"}</div>
        {data.path.length > 1 && (
          <p className="flex items-center gap-1.5 pt-2.5 border-t border-[var(--border)]">
            <Route className="shrink-0" size={14} /> {data.path.join(" → ")}
          </p>
        )}
      </div>
    </section>
  );
}

export function NodeExitProbeDrawer({
  name, displayName, source, traceAvailable, maskTarget, protocol, detour, result, reason, onClose, onResult,
}: Props) {
  const [routeTab, setRouteTab] = useState(!!reason && !!traceAvailable);
  const tracing = traceAvailable && routeTab;
  const dialog = useRef<HTMLDialogElement>(null);
  const request = useRef<AbortController>();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const speed = result?.speedtest;
  const counts = availability(result?.services ?? []);
  const disabled = loading || !!reason;

  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => {
      request.current?.abort();
      element.close();
    };
  }, []);

  async function run(includeSpeedtest: boolean) {
    if (disabled) return;
    const controller = new AbortController();
    request.current = controller;
    setError("");
    setLoading(true);
    try {
      const data = await api.probeNodeExit(name, includeSpeedtest, controller.signal);
      if (!controller.signal.aborted) onResult(data);
    } catch (err) {
      if (!controller.signal.aborted) {
        setError(err instanceof ApiError && [400, 429, 501, 502].includes(err.status)
          ? err.detail : "体检未完成，请检查网关连接后重试");
      }
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  return createPortal(
    <dialog ref={dialog} aria-labelledby="exit-probe-title" onCancel={onClose}
      className="fixed inset-0 m-0 ml-auto w-full max-w-[580px] h-dvh max-h-dvh p-0 border-0 backdrop:bg-[var(--glass-backdrop)] backdrop:backdrop-blur-[3px]"
      style={{ background: "var(--drawer-body-bg)", color: "var(--text-primary)", boxShadow: "var(--drawer-shadow)" }}
      onClick={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <div className="flex flex-col h-full text-xs [overflow-wrap:anywhere]">
        <header className="shrink-0 space-y-3 p-4 sm:p-5 border-b border-[var(--border)] bg-[var(--drawer-surface)]">
          <div className="flex items-center justify-between gap-3">
            <h2 id="exit-probe-title" className="flex items-center gap-2 font-semibold text-[15px]">
              <Activity size={17} color="var(--accent)" /> 出口体检
            </h2>
            <button type="button" aria-label="关闭出口体检" onClick={onClose} className="pp-btn !p-1.5"><X size={16} /></button>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <strong className="text-base max-h-16 overflow-y-auto">{displayName}</strong>
            <span className="pp-chip mono">{protocol}</span>
            {detour && !tracing && <span className="rounded-md px-2 py-1 bg-[var(--accent-soft)] text-[var(--accent)] max-h-14 overflow-y-auto">
              经由 {detour} 中转
            </span>}
          </div>
          {traceAvailable && (
            <div role="group" aria-label="体检项目" className="grid grid-cols-2 gap-1 rounded-lg p-1 bg-[var(--surface-2)]">
              {["出口与解锁", "去程路由"].map((label, i) => (
                <button type="button" key={label} aria-pressed={routeTab === (i === 1)} onClick={() => setRouteTab(i === 1)}
                  className="cursor-pointer py-2 rounded-md font-medium text-[13px] text-[var(--text-secondary)] aria-pressed:bg-[var(--surface-1)] aria-pressed:text-[var(--accent)] aria-pressed:shadow-sm">
                  {label}
                </button>
              ))}
            </div>
          )}
          <div hidden={tracing} className="flex items-center gap-2 flex-wrap">
            <button type="button" className="pp-btn pp-btn-primary" disabled={disabled} onClick={() => run(false)}>
              {loading ? <Loader2 size={14} className="animate-spin" /> : <Activity size={14} />}
              {result ? "重新体检" : "开始体检"}
            </button>
            <button type="button" className="pp-btn" disabled={disabled} onClick={() => run(true)}>
              <Download size={14} /> 测速（约 10 MB）
            </button>
          </div>
        </header>
        {tracing && (
          <div className="p-4 sm:p-5 overflow-y-auto overscroll-contain">
            <RouteTraceForm key={`${source}:${name}`} node={{ tag: name, source }} maskTarget={maskTarget} compact />
          </div>
        )}
        <div hidden={tracing} className="space-y-3.5 p-4 sm:p-5 overflow-y-auto overscroll-contain" aria-busy={loading}>
          {(reason || error) && (
            <div role="alert" className="rounded-xl p-3 flex items-start gap-2 text-[var(--warning-ink)] bg-[var(--warning-soft)]">
              <AlertCircle size={15} className="shrink-0" /> {reason || error}
            </div>
          )}
          {loading && <p role="status" className="text-[var(--accent)]">正在通过隔离探针检测出口…</p>}
          {!result && !loading && !reason && !error && (
            <section className="pp-card p-5 space-y-2 leading-relaxed">
              <h3 className="text-sm font-semibold">检查出口与服务可用性</h3>
              <p className="text-[var(--text-secondary)]">使用独立连接查看公网 IP、地理位置、运营商和服务访问情况。体检不会切换在线策略组，默认不测速。</p>
            </section>
          )}
          {result && (
            <>
              <ExitIdentity key={result.timestamp} data={result} />
              <section className="pp-card p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold text-[13px]">服务可用性</h3>
                  <span className="text-[var(--text-secondary)] tabular-nums">{counts.available} / {result.services.length} 可用</span>
                </div>
                <ul className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                  {result.services.map((service) => <ServiceCard key={service.id} service={service} />)}
                </ul>
                <p className="text-[11px] text-[var(--text-secondary)]">仅反映公开页面和接口的访问情况，实际使用还受账号和内容授权限制。</p>
              </section>
            </>
          )}
          {!reason && (
            <section className="pp-card p-4 space-y-2.5">
              <h3 className="font-semibold text-[13px] flex items-center gap-1.5"><Download size={14} /> 下载测速</h3>
              {speed?.ok ? (
                <>
                  <div className="flex flex-wrap gap-x-4 items-baseline mono">
                    <strong className="text-lg">{downloadRate(speed.download_mbps, "Mbps")}</strong>
                    <span className="text-sm text-[var(--text-secondary)]">{downloadRate(speed.download_mbs, "MB/s")}</span>
                  </div>
                  <p className="text-[var(--text-secondary)] tabular-nums">已下载 {formatBytes(speed.bytes)} · 耗时 {speed.duration_ms} ms</p>
                </>
              ) : (
                <>
                  {speed?.error && <p role="alert" className="text-[var(--warning-ink)]">{speed.error}</p>}
                  <button type="button" className="text-[var(--accent)] cursor-pointer disabled:opacity-50" disabled={disabled} onClick={() => run(true)}>
                    运行单节点下载测速（约 10 MB）
                  </button>
                </>
              )}
            </section>
          )}
        </div>
      </div>
    </dialog>,
    document.body
  );
}
