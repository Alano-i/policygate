import { useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  MinusCircle,
  RefreshCw,
  Stethoscope,
  X,
  XCircle,
} from "lucide-react";
import type { DiagnosticCheckItem, DiagnosticCheckStatus, DiagnosticsRunResponse } from "../types";

interface ChainDiagnosticsPanelProps {
  result: DiagnosticsRunResponse | null;
  running: boolean;
  error: string;
  onRerun: () => void;
  onClose?: () => void;
}

function checkStatusMeta(status: DiagnosticCheckStatus) {
  if (status === "ok") {
    return {
      label: "正常",
      bg: "var(--good-soft)",
      fg: "var(--good-ink)",
      border: "var(--good)",
      icon: <CheckCircle2 size={15} style={{ color: "var(--good)" }} />,
    };
  }
  if (status === "warn") {
    return {
      label: "告警",
      bg: "var(--warning-soft)",
      fg: "var(--warning-ink)",
      border: "var(--warning)",
      icon: <AlertTriangle size={15} style={{ color: "var(--warning)" }} />,
    };
  }
  if (status === "error") {
    return {
      label: "异常",
      bg: "var(--critical-soft)",
      fg: "var(--critical-ink)",
      border: "var(--critical)",
      icon: <XCircle size={15} style={{ color: "var(--critical)" }} />,
    };
  }
  return {
    label: "跳过",
    bg: "var(--chip)",
    fg: "var(--text-muted)",
    border: "var(--border)",
    icon: <MinusCircle size={15} style={{ color: "var(--text-muted)" }} />,
  };
}

function overallMeta(status: "ok" | "warn" | "error") {
  if (status === "ok") {
    return { label: "链路健康", bg: "var(--good-soft)", fg: "var(--good-ink)", border: "var(--good)" };
  }
  if (status === "warn") {
    return { label: "存在告警项", bg: "var(--warning-soft)", fg: "var(--warning-ink)", border: "var(--warning)" };
  }
  return { label: "发现异常项", bg: "var(--critical-soft)", fg: "var(--critical-ink)", border: "var(--critical)" };
}

function formatReportText(res: DiagnosticsRunResponse): string {
  const statusMap: Record<string, string> = {
    ok: "正常",
    warn: "告警",
    error: "异常",
    skipped: "跳过",
  };
  const lines: string[] = [
    `# PolicyGate 一键链路体检报告`,
    `- 总体结论：${statusMap[res.status] || res.status}`,
    `- 体检时间：${res.checked_at}`,
    `- 总耗时：${res.total_latency_ms} ms`,
    `- 网关驱动：${res.driver}`,
    ``,
  ];
  for (const item of res.checks) {
    lines.push(
      `## [${statusMap[item.status] || item.status}] ${item.title} (${item.latency_ms} ms)`,
      `摘要：${item.summary}`,
      `详情：${JSON.stringify(item.details)}`,
      ``
    );
  }
  return lines.join("\n");
}

function CheckCard({ item }: { item: DiagnosticCheckItem }) {
  const [expanded, setExpanded] = useState(item.status === "error" || item.status === "warn");
  const meta = checkStatusMeta(item.status);
  const hasDetails = item.details && Object.keys(item.details).length > 0;

  return (
    <div
      className="rounded-xl p-3 space-y-2"
      style={{
        background: "var(--surface-2)",
        border: `1px solid ${item.status === "ok" || item.status === "skipped" ? "var(--border)" : meta.border}`,
      }}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-start gap-2 min-w-0 flex-1">
          <span className="mt-0.5 shrink-0">{meta.icon}</span>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-semibold text-[13px]">{item.title}</span>
              <span
                className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                style={{ background: meta.bg, color: meta.fg }}
              >
                {meta.label}
              </span>
              <span className="mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                {item.latency_ms} ms
              </span>
            </div>
            <div className="text-xs mt-1 leading-snug" style={{ color: "var(--text-secondary)" }}>
              {item.summary}
            </div>
          </div>
        </div>
        {hasDetails && (
          <button
            type="button"
            className="pp-btn !py-1 !px-2 text-[11px] shrink-0"
            onClick={() => setExpanded((v) => !v)}
          >
            {expanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
            详情
          </button>
        )}
      </div>

      {expanded && hasDetails && (
        <pre
          className="m-0 p-2.5 rounded-lg mono text-[11px] overflow-x-auto leading-relaxed"
          style={{
            background: "var(--surface-1)",
            border: "1px solid var(--grid)",
            color: "var(--text-secondary)",
          }}
        >
          {JSON.stringify(item.details, null, 2)}
        </pre>
      )}
    </div>
  );
}

export function ChainDiagnosticsPanel({
  result,
  running,
  error,
  onRerun,
  onClose,
}: ChainDiagnosticsPanelProps) {
  const [copied, setCopied] = useState(false);

  const handleCopyReport = async () => {
    if (!result) return;
    const text = formatReportText(result);
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 2000);
  };

  const ov = result ? overallMeta(result.status) : null;

  return (
    <div
      className="pp-card p-3.5 sm:p-4 space-y-3"
      style={ov ? { borderColor: ov.border } : undefined}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 flex-wrap">
          <h3 className="text-sm font-semibold m-0 inline-flex items-center gap-1.5">
            <Stethoscope size={15} style={{ color: "var(--accent)" }} /> 🩺 一键链路体检
          </h3>
          {ov && result && (
            <>
              <span
                className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                style={{ background: ov.bg, color: ov.fg }}
              >
                {ov.label}
              </span>
              <span className="mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                总耗时 {result.total_latency_ms} ms · 驱动 {result.driver}
              </span>
            </>
          )}
        </div>
        <div className="flex items-center gap-1.5">
          {result && (
            <button
              type="button"
              className="pp-btn !py-1 !px-2.5 text-xs"
              onClick={() => void handleCopyReport()}
            >
              {copied ? <Check size={12} style={{ color: "var(--good-ink)" }} /> : <Copy size={12} />}
              {copied ? "已复制报告" : "复制诊断报告"}
            </button>
          )}
          <button
            type="button"
            className="pp-btn pp-btn-primary !py-1 !px-2.5 text-xs"
            disabled={running}
            onClick={onRerun}
          >
            <RefreshCw size={12} className={running ? "animate-spin" : ""} />
            {running ? "体检中..." : "重新体检"}
          </button>
          {onClose && (
            <button
              type="button"
              className="pp-btn !p-1"
              onClick={onClose}
              aria-label="收起链路体检"
              title="收起"
            >
              <X size={14} />
            </button>
          )}
        </div>
      </div>

      {running && !result && (
        <div
          className="rounded-xl p-5 text-center text-xs"
          style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
        >
          正在并发检测 AdGuard Home、RealIP DNS、代理核心链路、对称回程及 conn-agent 节点...
        </div>
      )}

      {error && (
        <div
          className="rounded-xl p-3 text-xs"
          style={{
            background: "var(--critical-soft)",
            color: "var(--critical-ink)",
            border: "1px solid var(--critical)",
          }}
        >
          体检请求失败：{error}
        </div>
      )}

      {result && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
          {result.checks.map((item) => (
            <CheckCard key={item.id} item={item} />
          ))}
        </div>
      )}
    </div>
  );
}
