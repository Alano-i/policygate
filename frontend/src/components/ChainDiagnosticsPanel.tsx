import { useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronRight,
  Copy,
  KeyRound,
  MinusCircle,
  RefreshCw,
  Stethoscope,
  X,
  XCircle,
} from "lucide-react";
import { SmoothCollapse } from "./SmoothCollapse";
import type {
  DiagnosticCheckItem,
  DiagnosticCheckStatus,
  DiagnosticsRemoteAccessSummary,
  DiagnosticsRunResponse,
} from "../types";

function formatDriverLabel(driver?: string): string {
  if (driver === "native_agent") return "原生网关";
  if (driver === "legacy_ssh") return "传统 SSH";
  return driver || "未知";
}

function formatCertStatusLabel(certStatus: string): string {
  switch (certStatus) {
    case "ok":
      return "证书有效";
    case "renew_soon":
      return "证书临近续期";
    case "expiring":
      return "证书即将过期";
    case "expired":
      return "证书已过期";
    case "invalid":
      return "证书异常";
    case "missing":
      return "证书缺失";
    case "unknown":
      return "证书状态未知";
    default:
      return `证书状态：${certStatus}`;
  }
}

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
    `# PolicyGate 链路体检报告`,
    `- 总体结论：${statusMap[res.status] || res.status}`,
    `- 体检时间：${res.checked_at}`,
    `- 总耗时：${res.total_latency_ms} ms`,
    `- 网关驱动：${formatDriverLabel(res.driver)}`,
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
  if (res.remote_access && (res.remote_access.enabled || res.remote_access.emergency_disabled)) {
    const ra = res.remote_access;
    const certDays = ra.cached_probe?.cert_days_remaining;
    lines.push(
      `## [${statusMap[ra.status] || ra.status}] 远程接入缓存摘要（未发起外部探测）`,
      `摘要：${ra.summary}`,
      `网关生效：${ra.enabled ? `已生效 (${ra.endpoint_count} 端点 / ${ra.active_grant_count} 授权)` : "未启用"}${
        typeof certDays === "number" ? ` · 证书剩余 ${certDays} 天` : ""
      } · 公网未外部验证`,
      ``
    );
  }
  return lines.join("\n");
}

function RemoteAccessCachedSummaryRow({ summary }: { summary: DiagnosticsRemoteAccessSummary }) {
  const status: DiagnosticCheckStatus =
    summary.status === "ok" ? "ok" : summary.status === "warn" ? "warn" : "skipped";
  const meta = checkStatusMeta(status);
  const certDays = summary.cached_probe?.cert_days_remaining;
  const certStatus = String(summary.cached_probe?.cert_status || "").toLowerCase();

  let certChip: { label: string; bg: string; fg: string } | null = null;
  if (typeof certDays === "number") {
    if (certDays <= 0 || certStatus === "expired" || certStatus === "invalid") {
      certChip = {
        label: certDays <= 0 ? "证书已过期" : "证书异常",
        bg: "var(--critical-soft)",
        fg: "var(--critical-ink)",
      };
    } else if (certDays <= 7 || certStatus === "expiring") {
      certChip = {
        label: `证书即将过期（剩余 ${certDays} 天）`,
        bg: "var(--critical-soft)",
        fg: "var(--critical-ink)",
      };
    } else if (certDays <= 30 || certStatus === "renew_soon") {
      certChip = {
        label: `证书临近续期（剩余 ${certDays} 天）`,
        bg: "var(--warning-soft)",
        fg: "var(--warning-ink)",
      };
    } else {
      certChip = {
        label: `证书剩余 ${certDays} 天`,
        bg: "var(--good-soft)",
        fg: "var(--good-ink)",
      };
    }
  } else if (certStatus) {
    certChip = {
      label: formatCertStatusLabel(certStatus),
      bg: certStatus === "ok" ? "var(--good-soft)" : "var(--warning-soft)",
      fg: certStatus === "ok" ? "var(--good-ink)" : "var(--warning-ink)",
    };
  }

  return (
    <div
      className="rounded-xl p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5"
      style={{
        background: "var(--surface-2)",
        border: `1px solid ${status === "warn" ? meta.border : "var(--border)"}`,
      }}
      data-testid="diag-remote-access-summary"
    >
      <div className="flex items-start gap-2 min-w-0 flex-1">
        <span className="mt-0.5 shrink-0">
          <KeyRound size={15} style={{ color: "var(--accent)" }} />
        </span>
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex items-center gap-1.5 flex-wrap">
            <span className="font-semibold text-[13px]">远程接入（缓存摘要）</span>
            <span
              className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
              style={
                summary.emergency_disabled
                  ? { background: "var(--critical-soft)", color: "var(--critical-ink)" }
                  : { background: meta.bg, color: meta.fg }
              }
            >
              {summary.emergency_disabled
                ? "紧急停用隔离"
                : `${meta.label} · ${summary.endpoint_count} 端点 / ${summary.active_grant_count} 授权`}
            </span>
            {certChip && (
              <span
                className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                style={{ background: certChip.bg, color: certChip.fg }}
              >
                {certChip.label}
              </span>
            )}
          </div>
          <div className="text-xs leading-snug" style={{ color: "var(--text-secondary)" }}>
            {summary.summary}
          </div>
        </div>
      </div>

      <div className="mono text-[10px] shrink-0 text-right" style={{ color: "var(--text-muted)" }}>
        <div>仅读缓存 · 公网未验证</div>
        {summary.fqdn && <div>{summary.fqdn}</div>}
      </div>
    </div>
  );
}

function CheckCard({ item }: { item: DiagnosticCheckItem }) {
  const [expanded, setExpanded] = useState(item.status === "error" || item.status === "warn");
  const meta = checkStatusMeta(item.status);
  const hasDetails = item.details && Object.keys(item.details).length > 0;

  return (
    <div
      className="rounded-xl p-3"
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
            aria-expanded={expanded}
            onClick={() => setExpanded((v) => !v)}
          >
            <ChevronRight
              size={12}
              className={`transition-transform duration-200 ${expanded ? "rotate-90" : ""}`}
            />
            详情
          </button>
        )}
      </div>

      {hasDetails && (
        <SmoothCollapse open={expanded} lazy>
          <div className="pt-2">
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
          </div>
        </SmoothCollapse>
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
            <Stethoscope size={15} style={{ color: "var(--accent)" }} /> 链路体检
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
                总耗时 {result.total_latency_ms} ms · {formatDriverLabel(result.driver)}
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
        <div className="space-y-2.5">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {result.checks.map((item) => (
              <CheckCard key={item.id} item={item} />
            ))}
          </div>
          {result.remote_access &&
            (result.remote_access.enabled || result.remote_access.emergency_disabled) && (
              <RemoteAccessCachedSummaryRow summary={result.remote_access} />
            )}
        </div>
      )}
    </div>
  );
}
