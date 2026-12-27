import { useState, type ReactNode } from "react";

export interface DeviceIconProps {
  iconUrl?: string | null;
  alt?: string;
  size?: number;
  fallback?: ReactNode;
  className?: string;
  framed?: boolean;
  onError?: () => void;
}

export function isSafeDeviceIconUrl(url?: string | null): boolean {
  if (!url) return false;
  const trimmed = url.trim();
  return /^\/api\/devices\/icon\/[1-9][0-9]{0,7}(\?engine=[0-9]{1,2})?$/.test(trimmed);
}

export function DeviceIcon({
  iconUrl,
  alt = "",
  size = 24,
  fallback = null,
  className = "",
  framed = false,
  onError,
}: DeviceIconProps) {
  const [failedUrl, setFailedUrl] = useState<string | null>(null);
  const normalized = iconUrl?.trim() || "";
  const valid = isSafeDeviceIconUrl(normalized) && failedUrl !== normalized;

  if (!valid) {
    return fallback != null ? <>{fallback}</> : null;
  }

  const padding = framed ? Math.max(2, Math.round(size * 0.1)) : 0;
  const imgSize = Math.max(12, size - padding * 2);

  return (
    <span
      className={`pg-device-icon${framed ? " pg-device-icon-framed" : ""}${className ? ` ${className}` : ""}`}
      style={{ width: size, height: size, padding }}
    >
      <img
        src={normalized}
        alt={alt}
        width={imgSize}
        height={imgSize}
        loading="lazy"
        decoding="async"
        draggable={false}
        onError={() => {
          setFailedUrl(normalized);
          onError?.();
        }}
      />
    </span>
  );
}
