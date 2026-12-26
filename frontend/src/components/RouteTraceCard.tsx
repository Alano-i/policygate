import { useEffect, useRef, useState, type FormEvent } from "react";
import { Loader2, Route, X } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { RouteTraceResult, TraceNode } from "../types";
import { normalizeTraceTarget } from "../utils/traceTarget";
import { RouteTraceView } from "./RouteTraceView";

export interface RouteTraceFormProps {
  node?: TraceNode;
  maskTarget?: boolean;
  compact?: boolean;
  initialTarget?: string;
  autoRunKey?: number;
  inModal?: boolean;
}

export function RouteTraceForm({
  node,
  maskTarget,
  compact,
  initialTarget,
  autoRunKey,
  inModal = false,
}: RouteTraceFormProps) {
  const [target, setTarget] = useState(() => (initialTarget ? normalizeTraceTarget(initialTarget) : ""));
  const [protocol, setProtocol] = useState<"tcp" | "icmp">(node ? "tcp" : "icmp");
  const [port, setPort] = useState("443");
  const [offline, setOffline] = useState(false);
  const [result, setResult] = useState<RouteTraceResult>();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const request = useRef<AbortController>();
  const optionsRef = useRef({ protocol, port, offline });
  optionsRef.current = { protocol, port, offline };

  useEffect(() => () => request.current?.abort(), []);

  useEffect(() => {
    if (node) return;
    if (autoRunKey == null || autoRunKey <= 0) {
      if (initialTarget !== undefined) {
        setTarget(normalizeTraceTarget(initialTarget));
      }
      return;
    }
    const cleaned = normalizeTraceTarget(initialTarget ?? "");
    setTarget(cleaned);
    setResult(undefined);
    setError("");
    if (!cleaned) {
      setLoading(false);
      return;
    }

    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setLoading(true);

    const { protocol: proto, port: portStr, offline: disableGeo } = optionsRef.current;
    void api
      .traceRoute(
        {
          target: cleaned,
          port: proto === "tcp" ? Number(portStr) : undefined,
          protocol: proto,
          disable_geoip: disableGeo,
        },
        controller.signal,
      )
      .then((data) => {
        if (!controller.signal.aborted) setResult(data);
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setError(err instanceof ApiError ? err.detail : "追踪失败，请检查网关连接");
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });

    return () => {
      controller.abort();
    };
  }, [autoRunKey, initialTarget, node]);

  async function trace(event: FormEvent) {
    event.preventDefault();
    if (loading) return;
    const cleanedTarget = node ? "" : normalizeTraceTarget(target);
    if (!node && !cleanedTarget) return;
    if (!node && cleanedTarget !== target) {
      setTarget(cleanedTarget);
    }

    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setLoading(true);
    setError("");
    try {
      const destination = node
        ? { ...node, refresh: !!result }
        : { target: cleanedTarget, port: protocol === "tcp" ? Number(port) : undefined };
      const data = await api.traceRoute(
        {
          ...destination,
          protocol,
          disable_geoip: offline,
        },
        controller.signal,
      );
      if (!controller.signal.aborted) setResult(data);
    } catch (err) {
      if (!controller.signal.aborted) setError(err instanceof ApiError ? err.detail : "追踪失败，请检查网关连接");
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  return (
    <div className="min-w-0 space-y-3 text-xs" aria-busy={loading}>
      <form
        onSubmit={trace}
        className="flex flex-wrap gap-2 items-center"
        onChange={() => {
          setError("");
          setResult(undefined);
        }}
      >
        {!node && (
          <>
            {!inModal && (
              <h3 className="flex items-center gap-2 mr-1 text-sm font-semibold">
                <Route size={17} color="var(--accent)" /> 去程路由
              </h3>
            )}
            <input
              required
              aria-label="追踪目标"
              className="pp-input flex-1 basis-44 min-w-0"
              placeholder="公网 IP 或域名"
              maxLength={253}
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              disabled={loading}
              autoComplete="off"
              spellCheck={false}
              autoFocus={inModal && !initialTarget}
            />
          </>
        )}
        <select
          className="pp-input"
          aria-label="追踪协议"
          value={protocol}
          onChange={(e) => setProtocol(e.target.value === "tcp" ? "tcp" : "icmp")}
          disabled={loading}
        >
          <option value="tcp">{node ? "TCP（节点端口）" : "TCP"}</option>
          <option value="icmp">ICMP</option>
        </select>
        {!node && protocol === "tcp" && (
          <input
            aria-label="目标端口"
            type="number"
            className="pp-input w-20"
            min={1}
            max={65535}
            required
            value={port}
            onChange={(e) => setPort(e.target.value)}
            disabled={loading}
          />
        )}
        <label className="flex items-center gap-1.5 max-sm:ml-auto cursor-pointer text-[var(--text-secondary)]">
          <input
            type="checkbox"
            checked={offline}
            onChange={(e) => setOffline(e.target.checked)}
            disabled={loading}
          />
          跳过归属地{node && "（离线快测）"}
        </label>
        <button
          type="submit"
          className="pp-btn pp-btn-primary ml-auto max-sm:grow"
          disabled={loading || (!node && !normalizeTraceTarget(target))}
        >
          {loading && <Loader2 size={14} className="animate-spin" />}
          {loading ? "正在追踪…" : node ? (result ? "重新追踪" : "开始追踪") : "追踪去程"}
        </button>
        {!node && !inModal && result && !loading && (
          <button
            type="button"
            className="pp-btn !p-2"
            aria-label="收起追踪结果"
            onClick={() => setResult(undefined)}
          >
            <X size={14} />
          </button>
        )}
      </form>
      {error && (
        <p role="alert" className="text-[var(--warning-ink)]">
          {error}
        </p>
      )}
      {loading && (
        <p role="status" className="text-[var(--text-secondary)]">
          正在从网关探测沿途跳点，最多需要 25 秒。
        </p>
      )}
      {result && !loading && !error && (
        <RouteTraceView result={result} maskTarget={maskTarget} compact={compact ?? Boolean(node)} />
      )}
      {inModal && !node && !result && !loading && !error && (
        <p className="text-[var(--text-secondary)] leading-relaxed">
          输入公网 IPv4 / IPv6 或域名（支持直接粘贴 URL），从网关物理直出探测沿途路由与骨干线路特征。
        </p>
      )}
      {node && !result && !loading && !error && (
        <p className="text-[var(--text-secondary)] leading-relaxed">
          从网关直连节点服务器。结果缓存 5 分钟，重新追踪会刷新缓存。
        </p>
      )}
    </div>
  );
}

export function RouteTraceCard() {
  return (
    <section className="pp-card min-w-0 p-3.5" aria-label="手动追踪去程">
      <RouteTraceForm />
    </section>
  );
}
