import type { ClashTrafficFrame, DashboardSummaryResponse } from "../types";

// Display only. Node identifiers (including flags) remain intact in API and history keys.
export function stripLeadingFlagEmoji(name: string): string {
  return name.replace(/^\s*(?:(?:[🇦-🇿]{2}|\u{1F3F4}[\u{E0020}-\u{E007E}]+\u{E007F})[\s\uFE0E\uFE0F]*)+/u, "") || name;
}

export function pushRate(frames: ClashTrafficFrame[], frame: ClashTrafficFrame): ClashTrafficFrame[] {
  if (![frame?.up, frame?.down].every((n) => Number.isFinite(n) && n >= 0)) return frames;
  return [...frames.slice(-47), frame];
}

// Harmonic means keep each segment within its two measured values.
export function curve(values: number[], x: (i: number) => number, y: (v: number) => number) {
  if (values.length < 2 || !values.every(Number.isFinite)) return "";
  const slopes = values.map((v, i) => {
    const a = v - values[i - 1],
      b = values[i + 1] - v;
    return a * b > 0 ? (2 * a * b) / (a + b) : 0;
  });
  return values
    .map((v, i) => {
      if (!i) return `M${x(i)} ${y(v)}`;
      const h = (x(i) - x(i - 1)) / 3;
      return `C${x(i - 1) + h} ${y(values[i - 1] + slopes[i - 1] / 3)} ${x(i) - h} ${y(v - slopes[i] / 3)} ${x(i)} ${y(v)}`;
    })
    .join("");
}

export function bytes(n?: number | null, rate = false) {
  if (n == null || !Number.isFinite(n) || n < 0) return "—";
  const power = Math.min(5, Math.floor(Math.log2(Math.max(1, n)) / 10));
  const value = n / 1024 ** power;
  return `${Number(value.toFixed(value >= 100 ? 0 : 1))} ${["B", "KB", "MB", "GB", "TB", "PB"][power]}${rate ? "/s" : ""}`;
}

export function duration(s?: number | null) {
  if (s == null || s < 0 || !Number.isFinite(s)) return "—";
  const padded = (v: number) => String(Math.floor(v) % 60).padStart(2, "0");
  if (s >= 86400) return `${Math.floor(s / 86400)}d ${String(Math.floor(s / 3600) % 24).padStart(2, "0")}h`;
  if (s >= 3600) return `${Math.floor(s / 3600)}h ${padded(s / 60)}m`;
  return `${Math.floor(s / 60)}m ${padded(s)}s`;
}

export function testLabel(url?: string) {
  try {
    return new URL(url || "").hostname || "—";
  } catch {
    return "—";
  }
}

export function gatewayMode(g?: DashboardSummaryResponse["gateway"]) {
  if (!g) return "—";
  if (g.deployment_mode === "client_only") return "仅多端订阅模式";
  if (!g.gateway_configured) return "未配置代理网关";
  if (g.driver === "legacy_ssh") return "外部网关 (SSH)";
  if (g.network_mode === "none") return "原生仅代理";
  const engine = g.proxy_engine === "tproxy" ? "TProxy" : g.proxy_engine === "tun" ? "TUN" : "";
  return (
    [
      engine,
      g.network_mode === "pbr_return"
        ? engine
          ? "+ PBR"
          : "PBR"
        : g.network_mode === "side_router"
          ? "旁路由"
          : "",
    ]
      .filter(Boolean)
      .join(" ") || "—"
  );
}
export function trafficLabel(source?: string | null) {
  return source === "collector_today" ? "今日流量" : source === "runtime_total" ? "本次运行" : "累计流量";
}
export function count(n?: number | null) {
  return n != null && Number.isFinite(n) ? n.toLocaleString("zh-CN") : "—";
}
export function ms(n?: number | null) {
  return n != null && Number.isFinite(n) ? Number(n.toFixed(2)) + " ms" : "—";
}
