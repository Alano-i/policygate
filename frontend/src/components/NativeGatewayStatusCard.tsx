import { CheckCircle2, Cpu, ShieldCheck, AlertTriangle } from "lucide-react";
import type { NativeGatewayHealthSummary } from "../types";

export interface NativeProbeSnapshot {
  endpoint?: string;
  checkedAt?: string;
  ok: boolean;
  singboxVersion?: string | null;
  singboxTags?: string[];
  capabilities?: Record<string, unknown> | null;
  networkMode?: string | null;
  proxyEngine?: string | null;
  lkgAvailable?: boolean;
  health?: NativeGatewayHealthSummary | null;
  tproxyPort?: number | null;
  dnsPort?: number | null;
  mixedPort?: number | null;
  clashApiOk?: boolean | null;
  latencyMs?: number | null;
  error?: string | null;
}

function formatNetworkMode(mode?: string | null): string {
  if (mode === "pbr_return") return "pbr_return（策略路由回注）";
  if (mode === "side_router") return "side_router（旁路由）";
  if (mode === "none") return "none（仅控制面/无数据面）";
  return mode || "未知";
}

function formatProxyEngine(engine?: string | null): string {
  if (engine === "tproxy") return "TProxy + nftables";
  if (engine === "tun") return "TUN";
  return engine || "未知";
}

export function NativeGatewayStatusCard({ snapshot }: { snapshot: NativeProbeSnapshot }) {
  if (!snapshot.ok) {
    return (
      <div
        className="rounded-lg px-3 py-2.5 text-xs flex items-start gap-2"
        style={{
          background: "var(--critical-soft)",
          color: "var(--critical-ink)",
          border: "1px solid var(--critical)",
        }}
      >
        <AlertTriangle size={14} className="shrink-0 mt-0.5" />
        <span>{snapshot.error || "原生网关控制口探测失败，请检查 gateway 容器状态与控制口配置"}</span>
      </div>
    );
  }

  const caps = snapshot.capabilities || {};
  const profile = typeof caps.profile === "string" && caps.profile ? caps.profile : null;
  const tags = Array.isArray(snapshot.singboxTags) ? snapshot.singboxTags : [];
  const capBadges: string[] = [];
  if (profile) capBadges.push(`profile:${profile}`);
  if (caps.rule_actions === true) capBadges.push("rule_actions");
  if (caps.typed_dns_servers === true || caps.typed_dns === true) capBadges.push("typed_dns");
  if (caps.default_domain_resolver === true) capBadges.push("default_domain_resolver");

  const healthStatus = snapshot.health?.status;
  const running = snapshot.health?.singbox?.running;
  const pid = snapshot.health?.singbox?.pid;
  const warning = running === false || (healthStatus && !["ok", "healthy", "running"].includes(healthStatus));

  return (
    <div
      className="rounded-lg p-3 space-y-2.5 text-xs"
      style={{
        background: warning ? "var(--warning-soft)" : "var(--good-soft)",
        color: warning ? "var(--warning-ink)" : "var(--good-ink)",
        border: warning ? "1px solid var(--warning)" : "1px solid var(--good)",
      }}
    >
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <div className="font-semibold flex items-center gap-1.5">
          {warning ? <AlertTriangle size={14} /> : <CheckCircle2 size={14} />}
          <span>
            控制口已连接{running === false && " · 内核未运行"}
            {snapshot.checkedAt && " · " + snapshot.checkedAt}
            {snapshot.singboxVersion ? `（sing-box ${snapshot.singboxVersion}）` : ""}
          </span>
        </div>
        <div className="flex items-center gap-1.5 flex-wrap text-[11px]">
          {typeof snapshot.latencyMs === "number" && (
            <span className="mono">{snapshot.latencyMs} ms</span>
          )}
          {healthStatus && (
            <span
              className="px-1.5 py-0.5 rounded font-medium"
              style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
            >
              状态：{healthStatus}
            </span>
          )}
        </div>
      </div>

      <details className="space-y-2">
        <summary>运行详情与编译标签</summary>
        {snapshot.endpoint && <div className="mono break-all">{snapshot.endpoint}</div>}
        {pid && <span className="mono">PID {pid}</span>}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px]">
          <div
            className="rounded px-2.5 py-1.5"
            style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
          >
            <div style={{ color: "var(--text-muted)" }}>网络模式</div>
            <div className="font-semibold mono mt-0.5">{formatNetworkMode(snapshot.networkMode)}</div>
          </div>
          <div
            className="rounded px-2.5 py-1.5"
            style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
          >
            <div style={{ color: "var(--text-muted)" }}>数据面引擎</div>
            <div className="font-semibold mono mt-0.5">{formatProxyEngine(snapshot.proxyEngine)}</div>
          </div>
          <div
            className="rounded px-2.5 py-1.5"
            style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
          >
            <div className="flex items-center gap-1" style={{ color: "var(--text-muted)" }}>
              <ShieldCheck size={11} /> LKG 回滚保护
            </div>
            <div className="font-semibold mt-0.5">
              {snapshot.lkgAvailable ? "已就绪（支持崩溃自动回滚）" : "待首次发布后生成 LKG 快照"}
            </div>
          </div>
        </div>

        {(snapshot.tproxyPort || snapshot.dnsPort || snapshot.mixedPort) && (
          <div className="text-[11px] mono" style={{ color: "var(--text-primary)" }}>
            已探测端口：TProxy {snapshot.tproxyPort ?? "—"} · DNS {snapshot.dnsPort ?? "—"} · Mixed{" "}
            {snapshot.mixedPort ?? "—"}
            {snapshot.clashApiOk === true
              ? " · Clash API 连通正常"
              : snapshot.clashApiOk === false
              ? " · Clash API 暂不可达（请核对地址或密钥）"
              : ""}
          </div>
        )}

        {(tags.length > 0 || capBadges.length > 0) && (
          <div className="flex items-center gap-1.5 flex-wrap pt-0.5">
            <span className="inline-flex items-center gap-1 text-[11px]" style={{ color: "var(--text-secondary)" }}>
              <Cpu size={11} /> 内核能力与编译标签：
            </span>
            {capBadges.map((cap) => (
              <span
                key={cap}
                className="px-1.5 py-0.5 rounded text-[10px] mono"
                style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
              >
                {cap}
              </span>
            ))}
            {tags.map((tag) => (
              <span
                key={tag}
                className="px-1.5 py-0.5 rounded text-[10px] mono"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                {tag}
              </span>
            ))}
          </div>
        )}
      </details>
    </div>
  );
}
