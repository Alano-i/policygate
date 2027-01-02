import type React from "react";

export interface EmptyStateProps {
  icon?: React.ReactNode;
  title: React.ReactNode;
  description?: React.ReactNode;
  action?: React.ReactNode;
  compact?: boolean;
  className?: string;
  style?: React.CSSProperties;
}

export function EmptyState({
  icon,
  title,
  description,
  action,
  compact = false,
  className = "",
  style,
}: EmptyStateProps) {
  const isCardSurface = /\bpp-card\b/.test(className);
  return (
    <div
      className={`rounded-xl text-center flex flex-col items-center justify-center [overflow-wrap:anywhere] ${
        compact ? "px-4 py-5 gap-1.5" : "px-5 py-8 gap-2"
      } ${className}`.trim()}
      style={{
        ...(isCardSurface ? undefined : { background: "var(--surface-2)" }),
        color: "var(--text-secondary)",
        ...style,
      }}
    >
      {icon !== undefined && (
        <div className="inline-flex items-center justify-center" style={{ color: "var(--text-muted)" }}>
          {icon}
        </div>
      )}
      <div className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>
        {title}
      </div>
      {description !== undefined && (
        <p className="m-0 text-xs max-w-md leading-relaxed" style={{ color: "var(--text-secondary)" }}>
          {description}
        </p>
      )}
      {action !== undefined && <div className="mt-1.5">{action}</div>}
    </div>
  );
}
