import React, { useId, useLayoutEffect, useRef, useState } from "react";
import { X } from "lucide-react";
import { confirmDiscard, useUnsaved } from "./Guards";

interface ModalProps {
  open: boolean;
  title: string;
  onClose: () => void;
  children: React.ReactNode;
  maxWidth?: string;
  busy?: boolean;
  dirty?: boolean;
}

interface DialogEntry {
  element: HTMLDivElement;
  previous: HTMLElement | null;
  close: () => void;
}

const dialogs: DialogEntry[] = [];
let bodyOverflow = "";
const topDialog = () => dialogs[dialogs.length - 1];

function focusDialog(element: HTMLElement) {
  (element.querySelector<HTMLElement>("input:enabled,textarea:enabled,select:enabled") ?? element).focus();
}

function containFocus(event: FocusEvent) {
  const top = topDialog();
  if (top && !top.element.contains(event.target as Node)) top.element.focus();
}

function handleDialogKey(event: KeyboardEvent) {
  const top = topDialog();
  if (!top || event.defaultPrevented || event.isComposing) return;
  if (event.key === "Escape") {
    event.preventDefault();
    top.close();
  } else if (event.key === "Tab") {
    const items = Array.from(top.element.querySelectorAll<HTMLElement>(
      'button:enabled,input:enabled,select:enabled,textarea:enabled,a[href],[tabindex="0"]'
    )).filter(el => el.getClientRects().length && el.tabIndex >= 0);
    const index = items.indexOf(document.activeElement as HTMLElement);
    if (index < 0 || (event.shiftKey ? index === 0 : index === items.length - 1)) {
      event.preventDefault();
      (items[event.shiftKey ? items.length - 1 : 0] ?? top.element).focus();
    }
  }
}

function registerDialog(element: HTMLDivElement, close: () => void) {
  if (!dialogs.length) {
    bodyOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    document.addEventListener("focusin", containFocus);
    document.addEventListener("keydown", handleDialogKey);
  }
  const entry: DialogEntry = { element, previous: document.activeElement as HTMLElement | null, close };
  // Nested layout effects run child-first when both dialogs mount together.
  const child = dialogs.findIndex(item => element.contains(item.element));
  if (child < 0) {
    dialogs.push(entry);
    focusDialog(element);
  } else {
    entry.previous = dialogs[child].previous;
    dialogs[child].previous = element;
    dialogs.splice(child, 0, entry);
  }

  return () => {
    const index = dialogs.indexOf(entry);
    const wasTop = entry === topDialog();
    dialogs.splice(index, 1);
    if (!dialogs.length) {
      document.removeEventListener("focusin", containFocus);
      document.removeEventListener("keydown", handleDialogKey);
      document.body.style.overflow = bodyOverflow;
    }
    if (!wasTop) {
      // The dialog above us must still be able to return to the original opener.
      const next = dialogs[index];
      if (element.contains(next.previous)) next.previous = entry.previous;
      return;
    }
    const parent = topDialog();
    if (!parent || parent.element.contains(entry.previous)) entry.previous?.focus();
    if (parent && !parent.element.contains(document.activeElement)) focusDialog(parent.element);
  };
}

export function Modal(props: ModalProps) {
  return props.open ? <Dialog {...props} /> : null;
}

function Dialog({ title, onClose, children, maxWidth = "max-w-xl", busy, dirty }: ModalProps) {
  const id = useId();
  const dialog = useRef<HTMLDivElement>(null);
  const [changed, setChanged] = useState(false);
  const pending = dirty ?? changed;
  useUnsaved(pending, busy);
  const isTop = () => topDialog()?.element === dialog.current;
  const close = () => {
    if (isTop() && !busy && (!pending || confirmDiscard())) onClose();
  };
  const closeRef = useRef(close);
  useLayoutEffect(() => { closeRef.current = close; });
  useLayoutEffect(() => registerDialog(dialog.current!, () => closeRef.current()), []);
  useLayoutEffect(() => {
    const element = dialog.current;
    if (!busy && element && isTop() && !element.contains(document.activeElement)) focusDialog(element);
  }, [busy]);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/45"
      onClick={(event) => { if (event.target === event.currentTarget) close(); }}>
      <div ref={dialog} role="dialog" tabIndex={-1} aria-labelledby={id} aria-modal="true" aria-busy={busy}
        className={`pp-card min-w-0 w-full ${maxWidth} max-h-[90dvh] flex flex-col shadow-xl`}
        onChangeCapture={() => { if (isTop()) setChanged(true); }}
        onClickCapture={(event) => {
          const button = (event.target as Element).closest("button");
          if (isTop() && button?.hasAttribute("data-dialog-cancel")) {
            event.stopPropagation();
            event.preventDefault();
            close();
          }
        }}>
        <div className="flex items-center justify-between gap-2 px-4 py-3"
          style={{ borderBottom: "1px solid var(--border)" }}>
          <h3 id={id} className="font-semibold text-[15px] m-0 break-all">{title}</h3>
          <button type="button" className="pp-btn pp-btn-icon" disabled={busy} onClick={close} aria-label="关闭">
            <X size={16} />
          </button>
        </div>
        <fieldset disabled={busy} className="min-w-0 p-3 sm:p-5 overflow-y-auto">{children}</fieldset>
      </div>
    </div>
  );
}
