import { useEffect } from "react";
import { createPortal } from "react-dom";
import { AlertTriangle, Loader2, X } from "lucide-react";

export interface ConfirmDialogProps {
  open: boolean;
  title: string;
  targetName?: string;
  description: string;
  confirmLabel?: string;
  tone?: "danger" | "warning";
  confirmVariant?: "danger" | "primary";
  cancelLabel?: string;
  busy?: boolean;
  onConfirm: () => void | Promise<void>;
  onCancel: () => void;
}

export function ConfirmDialog({
  open,
  title,
  targetName,
  description,
  confirmLabel = "确认删除",
  tone = "danger",
  confirmVariant = "danger",
  cancelLabel = "取消",
  busy = false,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) {
        e.preventDefault();
        onCancel();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, busy, onCancel]);

  if (!open) return null;

  const dialog = (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 pg-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
      onClick={() => {
        if (!busy) onCancel();
      }}
    >
      <div
        className="pp-card pg-modal-panel w-full max-w-md flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center justify-between gap-3 px-5 py-3.5"
          style={{ borderBottom: "1px solid var(--border)" }}
        >
          <div className="flex items-center gap-2 min-w-0">
            <span
              className="w-7 h-7 rounded-lg inline-flex items-center justify-center shrink-0"
              style={tone === "warning"
                ? { background: "var(--warning-soft)", color: "var(--warning-ink)" }
                : { background: "var(--critical-soft)", color: "var(--critical-ink)" }}
            >
              <AlertTriangle size={15} />
            </span>
            <h3 id="confirm-dialog-title" className="font-semibold text-[15px] m-0 truncate">
              {title}
            </h3>
          </div>
          <button
            type="button"
            className="pp-btn !p-1.5"
            disabled={busy}
            onClick={onCancel}
            aria-label="关闭"
          >
            <X size={15} />
          </button>
        </div>

        <div className="p-5 space-y-3.5 text-xs">
          {targetName && (
            <div
              className="rounded-lg px-3 py-2 mono text-xs font-medium break-all"
              style={{
                background: "var(--surface-2)",
                border: "1px solid var(--border)",
                color: "var(--text-primary)",
              }}
            >
              {targetName}
            </div>
          )}
          <p className="m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
            {description}
          </p>
          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="button"
              className="pp-btn text-xs"
              disabled={busy}
              onClick={onCancel}
            >
              {cancelLabel}
            </button>
            <button
              type="button"
              className={`pp-btn ${confirmVariant === "primary" ? "pp-btn-primary" : "pp-btn-danger"} text-xs`}
              disabled={busy}
              onClick={() => void onConfirm()}
            >
              {busy && <Loader2 size={13} className="animate-spin" />}
              <span>{busy ? "处理中..." : confirmLabel}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );

  if (typeof document !== "undefined" && document.body) {
    return createPortal(dialog, document.body);
  }
  return dialog;
}
