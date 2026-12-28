import React, { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { isDrawerModal, MOBILE_DRAWER_MEDIA_QUERY } from "./ui/helpers";

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "area[href]",
  "button:not([disabled])",
  'input:not([disabled]):not([type="hidden"])',
  "select:not([disabled])",
  "textarea:not([disabled])",
  "iframe",
  '[tabindex]:not([tabindex="-1"])',
  '[contenteditable="true"]',
].join(", ");

function setMergedRef<T>(ref: React.Ref<T> | undefined, value: T | null) {
  if (!ref) return;
  if (typeof ref === "function") {
    ref(value);
  } else {
    (ref as React.MutableRefObject<T | null>).current = value;
  }
}

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  const candidates = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
  return candidates.filter((el) => {
    if (el.hasAttribute("hidden") || el.closest("[hidden]")) return false;
    if (el.getAttribute("aria-hidden") === "true") return false;
    if (typeof window !== "undefined") {
      const style = window.getComputedStyle(el);
      if (style.display === "none" || style.visibility === "hidden") return false;
    }
    return el.getClientRects().length > 0;
  });
}

function hasHigherOpenDialog(
  currentEl: HTMLElement | null,
  role: "dialog" | "complementary"
): boolean {
  if (typeof document === "undefined") return false;
  if (role === "complementary") {
    return Boolean(document.querySelector('dialog[open], [role="dialog"], [aria-modal="true"]'));
  }
  const dialogs = document.querySelectorAll('dialog[open], [role="dialog"][aria-modal="true"]');
  for (const el of dialogs) {
    if (el === currentEl) continue;
    if (currentEl && el.contains(currentEl)) continue;
    if (el.tagName === "DIALOG") return true;
    if (
      !currentEl ||
      (currentEl.compareDocumentPosition(el) &
        (Node.DOCUMENT_POSITION_FOLLOWING | Node.DOCUMENT_POSITION_CONTAINED_BY)) !==
        0
    ) {
      return true;
    }
  }
  return false;
}

export interface DrawerProps {
  open: boolean;
  onClose: () => void;
  title?: React.ReactNode;
  subtitle?: React.ReactNode;
  headerExtra?: React.ReactNode;
  header?: React.ReactNode;
  footer?: React.ReactNode;
  widthClass?: string;
  ariaLabel?: string;
  ariaLabelledBy?: string;
  role?: "dialog" | "complementary";
  backdrop?: "always" | "mobile" | "none";
  closeOnBackdropClick?: boolean;
  closeOnEscape?: boolean;
  panelRef?: React.Ref<HTMLElement>;
  panelClassName?: string;
  panelStyle?: React.CSSProperties;
  panelDataAttributes?: Record<string, string>;
  headerClassName?: string;
  headerStyle?: React.CSSProperties;
  bodyClassName?: string;
  bodyWrapper?: boolean;
  closeLabel?: string;
  closeTitle?: string;
  children: React.ReactNode;
}

export function Drawer({
  open,
  onClose,
  title,
  subtitle,
  headerExtra,
  header,
  footer,
  widthClass = "max-w-[448px]",
  ariaLabel,
  ariaLabelledBy,
  role = "dialog",
  backdrop = "always",
  closeOnBackdropClick = true,
  closeOnEscape = true,
  panelRef,
  panelClassName,
  panelStyle,
  panelDataAttributes,
  headerClassName,
  headerStyle,
  bodyClassName = "flex-1 min-h-0 overflow-y-auto px-5 py-4",
  bodyWrapper = true,
  closeLabel = "关闭",
  closeTitle,
  children,
}: DrawerProps) {
  const internalPanelRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const [isMobileViewport, setIsMobileViewport] = useState<boolean>(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      return false;
    }
    return window.matchMedia(MOBILE_DRAWER_MEDIA_QUERY).matches;
  });

  useEffect(() => {
    if (role === "dialog" || backdrop !== "mobile") return;
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      setIsMobileViewport(false);
      return;
    }
    const mq = window.matchMedia(MOBILE_DRAWER_MEDIA_QUERY);
    const update = () => setIsMobileViewport(mq.matches);
    update();
    if (typeof mq.addEventListener === "function") {
      mq.addEventListener("change", update);
      return () => mq.removeEventListener("change", update);
    }
    mq.addListener(update);
    return () => mq.removeListener(update);
  }, [role, backdrop]);

  const isModal = isDrawerModal(role, backdrop, isMobileViewport);
  const effectiveRole: "dialog" | "complementary" = isModal ? "dialog" : role;

  const mergedPanelRef = useCallback(
    (node: HTMLElement | null) => {
      internalPanelRef.current = node;
      setMergedRef(panelRef, node);
    },
    [panelRef]
  );

  // Modal focus containment: enter drawer on open, trap Tab/Shift+Tab & focusin, restore focus on close
  useEffect(() => {
    if (!open || !isModal) return;
    const panelEl = internalPanelRef.current;
    if (!panelEl) return;

    const previousActive =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    if (!hasHigherOpenDialog(panelEl, effectiveRole) && !panelEl.contains(document.activeElement)) {
      const focusables = getFocusableElements(panelEl);
      (focusables[0] ?? panelEl).focus();
    }

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Tab") return;
      if (hasHigherOpenDialog(panelEl, effectiveRole)) return;
      const focusables = getFocusableElements(panelEl);
      if (focusables.length === 0) {
        e.preventDefault();
        panelEl.focus();
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      if (!active || !panelEl.contains(active)) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
        return;
      }
      if (e.shiftKey) {
        if (active === first || active === panelEl) {
          e.preventDefault();
          last.focus();
        }
      } else if (active === last) {
        e.preventDefault();
        first.focus();
      }
    };

    const onFocusIn = (e: FocusEvent) => {
      if (hasHigherOpenDialog(panelEl, effectiveRole)) return;
      const target = e.target;
      if (target instanceof Node && !panelEl.contains(target)) {
        const focusables = getFocusableElements(panelEl);
        (focusables[0] ?? panelEl).focus();
      }
    };

    document.addEventListener("keydown", onKeyDown, true);
    document.addEventListener("focusin", onFocusIn, true);
    return () => {
      document.removeEventListener("keydown", onKeyDown, true);
      document.removeEventListener("focusin", onFocusIn, true);
      if (previousActive && previousActive.isConnected) {
        previousActive.focus();
      }
    };
  }, [open, isModal, effectiveRole]);

  // Escape closes only the top-most drawer/dialog
  useEffect(() => {
    if (!open || !closeOnEscape) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      if (hasHigherOpenDialog(internalPanelRef.current, effectiveRole)) return;
      e.preventDefault();
      onCloseRef.current();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, closeOnEscape, effectiveRole]);

  if (!open) return null;
  const defaultHeader = (title !== undefined || subtitle !== undefined || headerExtra !== undefined) ? (
    <div
      className={headerClassName ?? "px-5 py-4 shrink-0"}
      style={headerStyle ?? { borderBottom: "1px solid var(--border)" }}
    >
      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0">
          {title !== undefined && (
            <div className="flex items-center gap-2 flex-wrap">{title}</div>
          )}
          {subtitle !== undefined && (
            <div className="text-[11px] mt-0.5 truncate" style={{ color: "var(--text-muted)" }}>
              {subtitle}
            </div>
          )}
        </div>
        <button
          type="button"
          className="pp-btn !p-1.5 shrink-0"
          onClick={onClose}
          aria-label={closeLabel}
          title={closeTitle}
        >
          <X size={15} />
        </button>
      </div>
      {headerExtra}
    </div>
  ) : null;

  const panelBody = (
    <>
      {header ?? defaultHeader}
      {bodyWrapper ? <div className={bodyClassName}>{children}</div> : children}
      {footer}
    </>
  );

  const panel = (
    <aside
      ref={mergedPanelRef}
      tabIndex={isModal ? -1 : undefined}
      role={effectiveRole}
      aria-modal={isModal ? "true" : undefined}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      className={panelClassName ?? `w-full ${widthClass} h-full flex flex-col focus:outline-none`}
      style={
        panelStyle ??
        (panelClassName
          ? undefined
          : {
              background: "var(--drawer-surface)",
              borderLeft: "1px solid var(--border)",
              boxShadow: "var(--drawer-shadow)",
            })
      }
      {...panelDataAttributes}
    >
      {panelBody}
    </aside>
  );

  const content =
    backdrop === "always" ? (
      <div
        data-pg-drawer-backdrop="true"
        className="fixed inset-0 z-50 flex justify-end"
        style={{
          background: "var(--glass-backdrop)",
          backdropFilter: "blur(3px)",
          WebkitBackdropFilter: "blur(3px)",
        }}
        onClick={(e) => {
          if (closeOnBackdropClick && e.target === e.currentTarget) {
            onClose();
          }
        }}
      >
        {panel}
      </div>
    ) : (
      <>
        {backdrop === "mobile" && (
          <div
            data-pg-drawer-backdrop="true"
            className="lg:hidden fixed inset-0 z-40 pg-modal-backdrop"
            aria-hidden="true"
            onPointerDown={(e) => e.stopPropagation()}
            onClick={closeOnBackdropClick ? onClose : undefined}
          />
        )}
        {panel}
      </>
    );

  if (typeof document !== "undefined" && document.body) {
    return createPortal(content, document.body);
  }
  return content;
}
