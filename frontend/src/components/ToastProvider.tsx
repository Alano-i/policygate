import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, Check, Info, X } from "lucide-react";

export type ToastKind = "ok" | "success" | "error" | "warn" | "info";

interface ToastItem {
  id: string;
  kind: ToastKind;
  text: string;
}

interface ToastContextValue {
  toast: (kind: ToastKind, text: string) => void;
  flash: (kind: ToastKind, text: string) => void;
  dismiss: (id: string) => void;
}

const MAX_TOASTS = 4;

const ToastContext = createContext<ToastContextValue>({
  toast: () => {},
  flash: () => {},
  dismiss: () => {},
});

function toastDurationMs(kind: ToastKind): number {
  return kind === "error" || kind === "warn" ? 5500 : 3500;
}

function getToastMeta(kind: ToastKind) {
  switch (kind) {
    case "ok":
    case "success":
      return {
        variantClass: "pp-toast-ok",
        icon: <Check size={12} strokeWidth={2.75} />,
        role: "status" as const,
      };
    case "error":
      return {
        variantClass: "pp-toast-error",
        icon: <X size={12} strokeWidth={2.75} />,
        role: "alert" as const,
      };
    case "warn":
      return {
        variantClass: "pp-toast-warn",
        icon: <AlertTriangle size={12} strokeWidth={2.5} />,
        role: "alert" as const,
      };
    case "info":
    default:
      return {
        variantClass: "pp-toast-info",
        icon: <Info size={12} strokeWidth={2.5} />,
        role: "status" as const,
      };
  }
}

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const timersRef = useRef<Map<string, number>>(new Map());
  const seqRef = useRef(0);

  const clearTimer = useCallback((id: string) => {
    const t = timersRef.current.get(id);
    if (t !== undefined) {
      window.clearTimeout(t);
      timersRef.current.delete(id);
    }
  }, []);

  const dismiss = useCallback(
    (id: string) => {
      clearTimer(id);
      setItems((prev) => prev.filter((item) => item.id !== id));
    },
    [clearTimer]
  );

  const toast = useCallback(
    (kind: ToastKind, text: string) => {
      const trimmed = text.trim();
      if (!trimmed) return;
      seqRef.current += 1;
      const id = `toast-${Date.now()}-${seqRef.current}`;

      setItems((prev) => {
        const next = [...prev, { id, kind, text: trimmed }];
        if (next.length > MAX_TOASTS) {
          const evicted = next.slice(0, next.length - MAX_TOASTS);
          for (const e of evicted) clearTimer(e.id);
          return next.slice(next.length - MAX_TOASTS);
        }
        return next;
      });

      const timer = window.setTimeout(() => {
        timersRef.current.delete(id);
        setItems((prev) => prev.filter((item) => item.id !== id));
      }, toastDurationMs(kind));
      timersRef.current.set(id, timer);
    },
    [clearTimer]
  );

  useEffect(() => {
    const timers = timersRef.current;
    return () => {
      for (const timer of timers.values()) {
        window.clearTimeout(timer);
      }
      timers.clear();
    };
  }, []);

  const value = useMemo<ToastContextValue>(
    () => ({ toast, flash: toast, dismiss }),
    [toast, dismiss]
  );

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div
        className="fixed top-4 left-1/2 -translate-x-1/2 z-[100] pointer-events-none flex flex-col items-center gap-2 w-full max-w-[min(440px,calc(100vw-2rem))]"
        aria-live="polite"
      >
        {items.map((item) => {
          const meta = getToastMeta(item.kind);
          return (
            <div
              key={item.id}
              role={meta.role}
              className={`pointer-events-auto w-fit max-w-full rounded-xl px-3.5 py-2.5 backdrop-blur-md backdrop-saturate-150 flex items-center gap-2.5 text-xs pp-toast pp-toast-enter ${meta.variantClass}`}
            >
              <span className="shrink-0 w-5 h-5 rounded-full inline-flex items-center justify-center pp-toast-badge">
                {meta.icon}
              </span>
              <span className="flex-1 min-w-0 leading-snug font-medium break-words">
                {item.text}
              </span>
              <button
                type="button"
                onClick={() => dismiss(item.id)}
                className="shrink-0 inline-flex items-center justify-center p-0.5 rounded-md opacity-70 hover:opacity-100 cursor-pointer transition"
                style={{ color: "currentColor" }}
                aria-label="关闭通知"
              >
                <X size={14} />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  return useContext(ToastContext);
}
