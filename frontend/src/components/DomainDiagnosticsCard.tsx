import { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { api } from "../api/client";
import type { DomainDiagnostics, DomainTestResponse } from "../types";
import { resolveDiagnosticsPolicyView } from "../utils/domainTest";

export function DomainDiagnosticsCard({
  result,
  sourceIp,
}: {
  result: DomainTestResponse;
  sourceIp?: string;
}) {
  const [attempt, setAttempt] = useState(0);
  const [data, setData] = useState<DomainDiagnostics>();
  const [error, setError] = useState("");
  const port = /^http:\/\//i.test(result.query) ? 80 : 443;

  useEffect(() => {
    const controller = new AbortController();
    setData(undefined);
    setError("");
    api
      .diagnoseDomain(result.domain, controller.signal, port)
      .then((value) => {
        if (!controller.signal.aborted) setData(value);
      })
      .catch((ex) => {
        if (!controller.signal.aborted) {
          setError(ex instanceof Error ? ex.message : "实时诊断暂不可用");
        }
      });
    return () => controller.abort();
  }, [result, attempt, port]);

  const { policy, dns, probe, verdict } = data || {};
  const pending = !error && !data;
  const tone = error
    ? "critical"
    : verdict?.status === "ok"
      ? "good"
      : verdict?.status === "warn"
        ? "warning"
        : verdict
          ? "critical"
          : "accent";

  const effectiveSourceIp = sourceIp?.trim() || "";
  const policyView = resolveDiagnosticsPolicyView(
    result,
    effectiveSourceIp ? null : policy
  );

  const addresses = [...(dns?.ips_v4 ?? []), ...(dns?.ips_v6 ?? [])];
  const live = [policy?.live_group_now, policy?.live_exit_node]
    .filter((v, i, a) => v && a.indexOf(v) === i)
    .join(" → ");
  const liveGroupLine = live
    ? `实时策略组：${live}${policy?.live_exit_delay_ms ? ` · ${policy.live_exit_delay_ms} ms` : ""}`
    : pending
      ? "正在读取实时策略组…"
      : policyView.hasError
        ? "实时策略组：策略推演不可用"
        : policyView.isUncertain
          ? "实时策略组：静态结果未确定，未绑定单一策略组"
          : "实时策略组：暂无运行态节点";

  const probeMain =
    probe?.error ||
    probe?.skipped_reason ||
    (probe?.status_code
      ? [`HTTP ${probe.status_code}`, probe.tls_ok && "TLS 通过", `${probe.latency_ms} ms`]
          .filter(Boolean)
          .join(" · ")
      : "");

  const observed = [
    probe?.observed_rule,
    probe?.observed_chains?.slice().reverse().join(" → "),
  ]
    .filter(Boolean)
    .join(" · ");

  const observedLine = observed
    ? `近期连接观测：${observed}（按近 5 秒主机/端口匹配，非独占探针标记）`
    : probe?.available
      ? "近期连接观测：未采集到近 5 秒匹配连接"
      : "";

  const steps: { title: string; badge: string; main: string; lines: string[] }[] = [
    {
      title: effectiveSourceIp
        ? `策略静态推演（源 IP ${effectiveSourceIp}）`
        : "策略静态推演（草稿）",
      badge: policyView.badge,
      main: policyView.main,
      lines: policyView.lines,
    },
    {
      title: "实时 DNS 解析",
      badge: effectiveSourceIp ? "网关探测（未指定源 IP）" : "实时",
      main: dns?.resolver
        ? [dns.resolver, dns.rcode, `${dns.latency_ms} ms`].filter(Boolean).join(" · ")
        : dns?.skipped_reason || "",
      lines: [
        [dns?.error, dns?.rewrite_matched && "自定义重写", dns?.is_fakeip && "FakeIP", ...addresses]
          .filter(Boolean)
          .join(" · "),
      ].filter(Boolean),
    },
    {
      title: "实时组与近期连接观测",
      badge: effectiveSourceIp ? "网关探测（未指定源 IP）" : "观测",
      main: probeMain,
      lines: [liveGroupLine, observedLine].filter(Boolean),
    },
  ];

  return (
    <section aria-label="域名诊断" className="text-xs space-y-2.5 [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
          <span
            aria-live="polite"
            className="rounded-xl text-[11px] font-medium px-2.5 py-1"
            style={{
              background: `var(--${tone}-soft)`,
              color: tone === "accent" ? "var(--accent)" : `var(--${tone}-ink)`,
            }}
          >
            {error || verdict?.summary || "正在探测网关链路…"}
          </span>
          {effectiveSourceIp && (
            <span
              className="rounded-xl text-[11px] font-medium px-2.5 py-1"
              style={{
                background: "var(--surface-2)",
                border: "1px solid var(--border)",
                color: "var(--text-secondary)",
              }}
            >
              网关探测（未指定源 IP）
            </span>
          )}
        </div>
        <button
          type="button"
          className="pp-btn text-xs !py-1 !px-2"
          disabled={pending}
          onClick={() => setAttempt((n) => n + 1)}
        >
          <RefreshCw size={12} className={pending ? "animate-spin motion-reduce:animate-none" : ""} /> 重新探测
        </button>
      </div>
      <ol className="grid gap-2 sm:grid-cols-3">
        {steps.map((step, i) => (
          <li
            key={step.title}
            className="min-w-0 rounded-xl px-3 py-2.5 space-y-1"
            style={{ background: "var(--surface-2)" }}
          >
            <div className="flex items-center justify-between gap-1.5 font-semibold">
              <span className="inline-flex items-center gap-1.5 min-w-0">
                <span
                  className="rounded-full inline-grid place-items-center w-4 h-4 text-[10px] shrink-0"
                  style={{ color: "var(--accent)", background: "var(--accent-soft)" }}
                >
                  {i + 1}
                </span>
                <span className="truncate">{step.title}</span>
              </span>
              <span
                className="px-1.5 py-0.5 rounded text-[10px] font-medium shrink-0"
                style={{
                  background:
                    i === 0 && policyView.badgeTone === "critical"
                      ? "var(--critical-soft)"
                      : i === 0 && policyView.badgeTone === "warning"
                        ? "var(--warning-soft)"
                        : "var(--surface-1)",
                  color:
                    i === 0 && policyView.badgeTone === "critical"
                      ? "var(--critical-ink)"
                      : i === 0 && policyView.badgeTone === "warning"
                        ? "var(--warning-ink)"
                        : "var(--text-secondary)",
                }}
              >
                {step.badge}
              </span>
            </div>
            <div>{step.main || (pending ? "探测中…" : "暂不可用")}</div>
            {step.lines.map((line, idx) => (
              <div key={idx} className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                {line}
              </div>
            ))}
          </li>
        ))}
      </ol>
    </section>
  );
}
