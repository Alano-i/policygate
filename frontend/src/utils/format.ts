import type { VPSProvider } from "../types";

/** Shared formatting helpers for bytes, speeds, delays, and durations. */

export function formatBytes(bytes: number | null | undefined, decimals = 1): string {
  const b = Number(bytes || 0);
  if (!Number.isFinite(b) || b <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const k = 1024;
  const idx = Math.min(Math.floor(Math.log(b) / Math.log(k)), units.length - 1);
  const val = b / Math.pow(k, idx);
  return `${val.toFixed(idx === 0 ? 0 : decimals)} ${units[idx]}`;
}

export function formatSpeed(bytesPerSec: number | null | undefined): string {
  return `${formatBytes(bytesPerSec, 1)}/s`;
}

export function formatGB(bytes: number | null | undefined): string {
  const b = Number(bytes || 0);
  if (!Number.isFinite(b) || b <= 0) return "0 GB";
  const gb = b / (1024 * 1024 * 1024);
  if (gb >= 1000) return `${(gb / 1024).toFixed(2)} TB`;
  if (gb >= 100) return `${gb.toFixed(1)} GB`;
  return `${gb.toFixed(2)} GB`;
}

export function delayColor(delay: number | null | undefined): string {
  if (delay === null || delay === undefined || delay <= 0) return "var(--text-muted)";
  if (delay < 150) return "var(--good-ink)";
  if (delay < 350) return "var(--warning-ink)";
  return "var(--critical-ink)";
}

export function quotaColor(pct: number, warnThreshold = 80, suspended = false): string {
  if (suspended || pct >= 95) return "var(--critical)";
  if (pct >= warnThreshold) return "var(--warning)";
  return "var(--good)";
}

export function formatDurationSince(isoStart?: string): string {
  if (!isoStart) return "-";
  const ts = Date.parse(isoStart);
  if (Number.isNaN(ts)) return "-";
  const sec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ${sec % 60}s`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ${min % 60}m`;
  return `${Math.floor(hr / 24)}d ${hr % 24}h`;
}

export function buildClashWsUrl(stream: "traffic" | "memory" | "connections" | "logs", query = ""): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const base = `${proto}//${window.location.host}/api/clash/${stream}`;
  return query ? `${base}?${query}` : base;
}

export function buildRuntimeLogsWsUrl(level = "info"): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const qs = new URLSearchParams({ level }).toString();
  return `${proto}//${window.location.host}/api/runtime/logs/ws?${qs}`;
}

export const VPS_PROVIDER_LABELS: Record<VPSProvider, string> = {
  kiwivm: "KiwiVM",
  solusvm: "SolusVM",
  aliyun_cdt: "阿里云 CDT",
  nezha: "哪吒",
  dstatus: "DStatus",
};
