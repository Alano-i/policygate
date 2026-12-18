import React, { useEffect, useRef, useState } from "react";

interface SmoothCollapseProps {
  open: boolean;
  children: React.ReactNode;
  className?: string;
  innerClassName?: string;
  /**
   * When true, children are mounted only when opened (animating smoothly from
   * 0fr -> 1fr on open and 1fr -> 0fr before unmounting on close). Ideal for
   * large config forms or repeated table rows.
   */
  lazy?: boolean;
}

const EXIT_UNMOUNT_MS = 300;

function useLazyCollapseState(open: boolean, lazy: boolean) {
  const [mounted, setMounted] = useState<boolean>(() => (!lazy ? true : open));
  const [visualOpen, setVisualOpen] = useState<boolean>(open);
  const visualOpenRef = useRef<boolean>(open);
  visualOpenRef.current = visualOpen;

  useEffect(() => {
    if (!lazy) {
      setMounted(true);
      setVisualOpen(open);
      return;
    }

    if (open) {
      if (!mounted) {
        setMounted(true);
        return;
      }
      if (!visualOpenRef.current) {
        let raf2 = 0;
        const raf1 = window.requestAnimationFrame(() => {
          raf2 = window.requestAnimationFrame(() => {
            setVisualOpen(true);
          });
        });
        return () => {
          window.cancelAnimationFrame(raf1);
          if (raf2) window.cancelAnimationFrame(raf2);
        };
      }
      return;
    }

    if (!mounted) return;
    setVisualOpen(false);
    const timer = window.setTimeout(() => {
      setMounted(false);
    }, EXIT_UNMOUNT_MS);
    return () => window.clearTimeout(timer);
  }, [open, lazy, mounted]);

  return { mounted, visualOpen };
}

/**
 * Lightweight CSS Grid 0fr -> 1fr smooth collapse/expand container.
 * Uses zero JS height measurement for 60fps GPU-friendly transitions and
 * respects `prefers-reduced-motion: reduce`.
 */
export function SmoothCollapse({
  open,
  children,
  className = "",
  innerClassName = "",
  lazy = false,
}: SmoothCollapseProps) {
  const { mounted, visualOpen } = useLazyCollapseState(open, lazy);

  if (lazy && !mounted) return null;

  return (
    <div
      className={`pg-collapse ${className}`.trim()}
      data-open={visualOpen ? "true" : "false"}
      aria-hidden={!visualOpen}
    >
      <div className={`pg-collapse-inner ${innerClassName}`.trim()}>
        {children}
      </div>
    </div>
  );
}

interface SmoothCollapseRowProps {
  open: boolean;
  colSpan: number;
  children: React.ReactNode;
  rowClassName?: string;
  rowStyle?: React.CSSProperties;
  cellClassName?: string;
  innerClassName?: string;
}

/**
 * Table-safe companion to SmoothCollapse that renders an expandable detail <tr>
 * only while open or closing, animating its inner cell via CSS Grid 0fr -> 1fr.
 */
export function SmoothCollapseRow({
  open,
  colSpan,
  children,
  rowClassName = "",
  rowStyle,
  cellClassName = "",
  innerClassName = "",
}: SmoothCollapseRowProps) {
  const { mounted, visualOpen } = useLazyCollapseState(open, true);

  if (!mounted) return null;

  return (
    <tr className={rowClassName} style={rowStyle}>
      <td colSpan={colSpan} className={`p-0 ${cellClassName}`.trim()}>
        <div
          className="pg-collapse"
          data-open={visualOpen ? "true" : "false"}
          aria-hidden={!visualOpen}
        >
          <div className={`pg-collapse-inner ${innerClassName}`.trim()}>
            {children}
          </div>
        </div>
      </td>
    </tr>
  );
}
