import type React from "react";
import { AlertCircle, AlertTriangle, CheckCircle2, Info } from "lucide-react";

export type StatusBannerTone = "info" | "good" | "warning" | "critical";

export interface StatusBannerProps {
  tone?: StatusBannerTone;
  title?: React.ReactNode;
  icon?: React.ReactNode;
  hideIcon?: boolean;
  actions?: React.ReactNode;
  role?: "alert" | "status";
  compact?: boolean;
  className?: string;
  children: React.ReactNode;
}

const TONE_STYLES: Record<StatusBannerTone, React.CSSProperties> = {
  info: {
    background: "var(--accent-soft)",
    color: "color-mix(in srgb, var(--accent) 68%, var(--text-primary))",
    border: "1px solid color-mix(in srgb, var(--accent) 26%, transparent)",
  },
  good: {
    background: "var(--good-soft)",
    color: "var(--good-ink)",
    border: "1px solid color-mix(in srgb, var(--good) 28%, transparent)",
  },
  warning: {
    background: "var(--warning-soft)",
    color: "var(--warning-ink)",
    border: "1px solid color-mix(in srgb, var(--warning) 42%, transparent)",
  },
  critical: {
    background: "var(--critical-soft)",
    color: "var(--critical-ink)",
    border: "1px solid color-mix(in srgb, var(--critical) 34%, transparent)",
  },
};

function defaultIcon(tone: StatusBannerTone): React.ReactNode {
  switch (tone) {
    case "good":
      return <CheckCircle2 size={15} />;
    case "warning":
      return <AlertTriangle size={15} />;
    case "critical":
      return <AlertCircle size={15} />;
    default:
      return <Info size={15} />;
  }
}

export function StatusBanner({
  tone = "info",
  title,
  icon,
  hideIcon = false,
  actions,
  role,
  compact = false,
  className = "",
  children,
}: StatusBannerProps) {
  const effectiveRole = role ?? (tone === "critical" || tone === "warning" ? "alert" : "status");
  const resolvedIcon = hideIcon ? null : (icon ?? defaultIcon(tone));

  return (
    <div
      role={effectiveRole}
      className={`rounded-xl flex flex-wrap items-start justify-between gap-2.5 text-xs leading-relaxed ${
        compact ? "px-3 py-2" : "px-3.5 py-2.5"
      } ${className}`.trim()}
      style={TONE_STYLES[tone]}
    >
      <div className="flex items-start gap-2 min-w-0 flex-1">
        {resolvedIcon && <span className="inline-flex shrink-0 mt-0.5">{resolvedIcon}</span>}
        <div className="min-w-0 space-y-0.5">
          {title !== undefined && <div className="font-semibold">{title}</div>}
          <div className="break-words">{children}</div>
        </div>
      </div>
      {actions !== undefined && (
        <div className="flex items-center gap-2 shrink-0">{actions}</div>
      )}
    </div>
  );
}
