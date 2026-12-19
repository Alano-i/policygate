import type { ExitProbeResult, ServiceProbeResult } from "../types";

export function countryPill(value: string, flag = false) {
  const code = value.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return "";
  if (!flag) return code;
  const emoji = Array.from(code, (c) => String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65)).join("");
  return `${emoji} ${code}`;
}

export function asnLabel(asn: number) {
  return Number.isInteger(asn) && asn > 0 ? `AS${asn}` : "";
}

export function exitBadge(result: Pick<ExitProbeResult, "country_code" | "asn">) {
  return [countryPill(result.country_code), asnLabel(result.asn)].filter(Boolean).join(" · ");
}

export function downloadRate(value: number, unit: "Mbps" | "MB/s") {
  return Number.isFinite(value) && value >= 0 ? `${value.toFixed(unit === "Mbps" ? 1 : 2)} ${unit}` : "—";
}

type Status = ServiceProbeResult["status"];

export function serviceBadge({ status, id, detail }: Pick<ServiceProbeResult, "status" | "id" | "detail">) {
  switch (status) {
    case "available": return { label: id === "netflix" ? "完整解锁" : "可用", tone: "good" };
    case "limited": return { label: detail === "仅自制剧" ? detail : "受限", tone: "warning" };
    case "blocked": return { label: "不可用", tone: "critical" };
    default: return { label: "检测失败", tone: "muted" };
  }
}

export function availability(services: Pick<ServiceProbeResult, "status">[]) {
  const counts: Record<Status, number> = { available: 0, limited: 0, blocked: 0, error: 0 };
  for (const { status } of services) counts[status]++;
  return counts;
}
