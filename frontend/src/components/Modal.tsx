import React from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";

interface ModalProps {
  open: boolean;
  title: React.ReactNode;
  onClose: () => void;
  closeDisabled?: boolean;
  children: React.ReactNode;
  maxWidth?: string;
}

export function Modal({
  open,
  title,
  onClose,
  closeDisabled = false,
  children,
  maxWidth = "max-w-xl",
}: ModalProps) {
  if (!open) return null;
  const handleClose = () => {
    if (!closeDisabled) onClose();
  };
  const dialog = (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 pg-modal-backdrop"
      onClick={handleClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        className={`pp-card pg-modal-panel w-full ${maxWidth} max-h-[90vh] flex flex-col`}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center justify-between px-5 py-3.5"
          style={{ borderBottom: "1px solid var(--border)" }}
        >
          <h3 className="font-semibold text-[15px] m-0">{title}</h3>
          <button
            type="button"
            className="pp-btn !p-1.5"
            disabled={closeDisabled}
            onClick={handleClose}
            aria-label="关闭"
          >
            <X size={16} />
          </button>
        </div>
        <div className="p-5 overflow-y-auto pg-scroll-stable-both">{children}</div>
      </div>
    </div>
  );

  if (typeof document !== "undefined" && document.body) {
    return createPortal(dialog, document.body);
  }
  return dialog;
}
