export function reorderList<T>(items: readonly T[], fromIndex: number, toIndex: number): T[] {
  const next = [...items];
  if (
    fromIndex === toIndex ||
    fromIndex < 0 ||
    toIndex < 0 ||
    fromIndex >= next.length ||
    toIndex >= next.length
  ) {
    return next;
  }
  const [moved] = next.splice(fromIndex, 1);
  next.splice(toIndex, 0, moved);
  return next;
}

export function hasOrderChanged<T>(initial: readonly T[], current: readonly T[]): boolean {
  if (initial.length !== current.length) return true;
  for (let i = 0; i < initial.length; i += 1) {
    if (initial[i] !== current[i]) return true;
  }
  return false;
}

/**
 * Direction-aware live drag preview reorder helper.
 * Moving forward (right/down) only swaps once pointer passes the target's midpoint;
 * moving backward (left/up) only swaps once pointer passes before the target's midpoint.
 * This prevents ping-pong oscillation when swapping unequal-width pills or unequal-height rows.
 */
export function computeDragPreviewOrder<T>(
  currentOrder: readonly T[],
  draggedItem: T,
  overItem: T,
  pointerPos: number,
  overMidpoint: number,
  skipMidpointCheck = false
): T[] {
  const dragIdx = currentOrder.indexOf(draggedItem);
  const overIdx = currentOrder.indexOf(overItem);
  if (dragIdx === -1 || overIdx === -1 || dragIdx === overIdx) {
    return currentOrder as T[];
  }
  if (!skipMidpointCheck) {
    if (dragIdx < overIdx && pointerPos <= overMidpoint) {
      return currentOrder as T[];
    }
    if (dragIdx > overIdx && pointerPos >= overMidpoint) {
      return currentOrder as T[];
    }
  }
  return reorderList(currentOrder, dragIdx, overIdx);
}

export function sliceWithPinnedItem<T>(
  items: readonly T[],
  limit: number,
  isPinned: (item: T) => boolean
): { visible: T[]; hiddenCount: number } {
  if (limit <= 0 || items.length <= limit) {
    return { visible: [...items], hiddenCount: 0 };
  }
  const visible = items.slice(0, limit);
  const pinnedIndex = items.findIndex(isPinned);
  if (pinnedIndex >= limit) {
    visible[limit - 1] = items[pinnedIndex];
  }
  return {
    visible,
    hiddenCount: items.length - visible.length,
  };
}

export function formatRenderTargetName(key: string): string {
  const normalized = (key || "").trim().toLowerCase();
  if (normalized === "singbox" || normalized === "sing-box") return "sing-box";
  if (normalized === "clash" || normalized === "mihomo") return "Clash";
  if (normalized === "surge") return "Surge";
  return key;
}

export function formatArtifactBytes(bytes: number): string {
  const n = Number.isFinite(bytes) ? Math.max(0, bytes) : 0;
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatArtifactDeltaBytes(delta: number): string {
  if (!Number.isFinite(delta) || delta === 0) return "未变化";
  const sign = delta > 0 ? "+" : "-";
  const abs = Math.abs(delta);
  if (abs < 1024) return `${sign}${Math.round(abs)} B`;
  if (abs < 1024 * 1024) return `${sign}${(abs / 1024).toFixed(1)} KB`;
  return `${sign}${(abs / (1024 * 1024)).toFixed(2)} MB`;
}

const EMBEDDED_TS_RE =
  /^(?:[+-]\d{4}\s+)?(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+/;

const WARN_OR_ERROR_RE = /\b(WARN|WARNING|ERROR|FATAL|PANIC)\b/i;

export function isGatewayWarnOrError(message: string, level?: string): boolean {
  const lv = (level || "").trim().toLowerCase();
  if (lv === "down" || lv === "warn" || lv === "warning" || lv === "error" || lv === "fatal") {
    return true;
  }
  return WARN_OR_ERROR_RE.test(message || "");
}

function formatLocalTimestamp(raw: string): string {
  const s = raw.trim();
  if (!s) return "";
  // If already clean local wall-clock "YYYY-MM-DD HH:MM:SS" (no trailing Z), show as-is.
  const localMatch = /^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})/.exec(s);
  if (localMatch && !s.endsWith("Z")) {
    return `${localMatch[1]} ${localMatch[2]}`;
  }
  const dt = new Date(s);
  if (!Number.isNaN(dt.getTime())) {
    const pad = (v: number) => String(v).padStart(2, "0");
    return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())} ${pad(dt.getHours())}:${pad(dt.getMinutes())}:${pad(dt.getSeconds())}`;
  }
  return s;
}

export function formatGatewayLogDisplay(
  rawMessage: string,
  rawTimestamp?: string
): { time: string; message: string; isWarnOrError: boolean } {
  const trimmed = (rawMessage || "").trim();
  const match = EMBEDDED_TS_RE.exec(trimmed);
  let time = "";
  let message = trimmed;

  if (match) {
    time = formatLocalTimestamp(match[1]);
    message = trimmed.slice(match[0].length).trim() || trimmed;
  } else if (rawTimestamp) {
    time = formatLocalTimestamp(rawTimestamp);
  }

  return {
    time,
    message,
    isWarnOrError: isGatewayWarnOrError(message),
  };
}
