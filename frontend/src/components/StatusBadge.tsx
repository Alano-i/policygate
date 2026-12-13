import React from "react";
import { Check, AlertTriangle, X as XIcon } from "lucide-react";

interface BadgeProps {
  state: "ok" | "warn" | "error";
  label?: string;
}

export function StatusBadge({ state, label }: BadgeProps) {
  const styles: Record<string, { color: string; bg: string; ico: React.ReactNode }> = {
    ok: { color: "var(--good-ink)", bg: "var(--good)", ico: <Check size={10} strokeWidth={3} /> },
    warn: { color: "var(--warning-ink)", bg: "var(--warning)", ico: <AlertTriangle size={10} strokeWidth={2.5} /> },
    error: { color: "var(--critical-ink)", bg: "var(--critical)", ico: <XIcon size={10} strokeWidth={3} /> },
  };
  const s = styles[state];
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-semibold whitespace-nowrap" style={{ color: s.color }}>
      <span
        className="w-4 h-4 rounded-full inline-grid place-items-center flex-none"
        style={{ background: s.bg, color: state === "warn" ? "#3a2a00" : "#fff" }}
      >
        {s.ico}
      </span>
      {label && <span>{label}</span>}
    </span>
  );
}

export function ClientSupport({ compat }: { compat: { singbox: boolean; clash: boolean; surge: boolean } }) {
  const clients = [["singbox", "sing-box"], ["clash", "Clash / Mihomo"], ["surge", "Surge"]] as const;
  return <div className="flex flex-wrap gap-x-3 gap-y-1">
    {clients.map(([id, name]) => <StatusBadge key={id} state={compat[id] ? "ok" : "warn"}
      label={name + (compat[id] ? " 支持" : " 不导出")} />)}
  </div>;
}
