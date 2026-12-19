import { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { api } from "../api/client";
import type { DomainDiagnostics, DomainTestResponse } from "../types";

export function DomainDiagnosticsCard({ result }: { result: DomainTestResponse }) {
  const [attempt, setAttempt] = useState(0);
  const [data, setData] = useState<DomainDiagnostics>();
  const [error, setError] = useState("");
  const port = /^http:\/\//i.test(result.query) ? 80 : 443;
  useEffect(() => {
    const controller = new AbortController();
    setData(undefined);
    setError("");
    api.diagnoseDomain(result.domain, controller.signal, port)
      .then((value) => { if (!controller.signal.aborted) setData(value); })
      .catch((ex) => { if (!controller.signal.aborted) setError(ex instanceof Error ? ex.message : "实时诊断暂不可用"); });
    return () => controller.abort();
  }, [result, attempt, port]);

  const { policy, dns, probe, verdict } = data || {};
  const pending = !error && !data;
  const tone = error ? "critical" : verdict?.status === "ok" ? "good" : verdict?.status === "warn" ? "warning" : verdict ? "critical" : "accent";
  const addresses = [...(dns?.ips_v4 ?? []), ...(dns?.ips_v6 ?? [])];
  const live = [policy?.live_group_now, policy?.live_exit_node].filter((v, i, a) => v && a.indexOf(v) === i).join(" → ");
  const steps = [
    ["策略预期与当前节点", [policy?.matched_rule?.ident ?? result.matched_rule?.ident, policy?.target ?? result.target].filter(Boolean).join(" → "),
      policy?.error || (live ? "当前 " + live + (policy?.live_exit_delay_ms ? " · " + policy.live_exit_delay_ms + " ms" : "") : pending ? "正在读取节点…" : "暂无运行态节点")],
    ["实时 DNS 解析", dns?.resolver ? [dns.resolver, dns.rcode, dns.latency_ms + " ms"].filter(Boolean).join(" · ") : dns?.skipped_reason,
      [dns?.error, dns?.rewrite_matched && "自定义重写", dns?.is_fakeip && "FakeIP", ...addresses].filter(Boolean).join(" · ")],
    ["实际出口连通性", probe?.error || probe?.skipped_reason || (probe?.status_code
      ? ["HTTP " + probe.status_code, probe.tls_ok && "TLS 通过", probe.latency_ms + " ms"].filter(Boolean).join(" · ") : ""),
      [probe?.observed_rule, probe?.observed_chains?.slice().reverse().join(" → ")].filter(Boolean).join(" · ") || (probe?.available ? "未采集到近期匹配连接" : "")],
  ];
  return (
    <section aria-label="域名诊断" className="text-xs space-y-2.5 [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span aria-live="polite" className="rounded-xl text-[11px] font-medium px-2.5 py-1"
          style={{ background: `var(--${tone}-soft)`, color: tone === "accent" ? "var(--accent)" : `var(--${tone}-ink)` }}>
          {error || verdict?.summary || "正在探测网关链路…"}
        </span>
        <button type="button" className="pp-btn text-xs !py-1 !px-2" disabled={pending} onClick={() => setAttempt((n) => n + 1)}>
          <RefreshCw size={12} className={pending ? "animate-spin motion-reduce:animate-none" : ""} /> 重新探测
        </button>
      </div>
      <ol className="grid gap-2 sm:grid-cols-3">
        {steps.map(([title, main, details], i) => (
          <li key={title} className="min-w-0 rounded-xl px-3 py-2.5 space-y-1" style={{ background: "var(--surface-2)" }}>
            <div className="flex items-center gap-1.5 font-semibold">
              <span className="rounded-full inline-grid place-items-center w-4 h-4 text-[10px]" style={{ color: "var(--accent)", background: "var(--accent-soft)" }}>{i + 1}</span>
              {title}
            </div>
            <div>{main || (pending ? "探测中…" : "暂不可用")}</div>
            {details && <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>{details}</div>}
          </li>
        ))}
      </ol>
    </section>
  );
}
