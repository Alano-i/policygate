import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type React from "react";
import {
  computeSpotlightCoords,
  TOUCH_OR_COMPACT_MEDIA_QUERY,
} from "../utils/uiHelpers";

function readMediaMatch(query: string): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia(query).matches;
}

/**
 * Returns true on touch/coarse-pointer devices or compact (<768px) viewports.
 * Used to disable native HTML5 drag-and-drop so long-press gestures do not
 * spawn awkward ghost drag images while touch arrow buttons are active.
 */
export function useTouchOrCompact(): boolean {
  const [matches, setMatches] = useState<boolean>(() =>
    readMediaMatch(TOUCH_OR_COMPACT_MEDIA_QUERY)
  );

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      return;
    }
    const mql = window.matchMedia(TOUCH_OR_COMPACT_MEDIA_QUERY);
    setMatches(mql.matches);
    const onChange = (event: MediaQueryListEvent) => {
      setMatches(event.matches);
    };
    if (typeof mql.addEventListener === "function") {
      mql.addEventListener("change", onChange);
      return () => mql.removeEventListener("change", onChange);
    }
    // Safari < 14 legacy listener fallback
    mql.addListener(onChange);
    return () => mql.removeListener(onChange);
  }, []);

  return matches;
}

/**
 * Pointer-move handler that updates --mx / --my CSS variables directly on the
 * hovered card DOM node. Produces zero React state updates or re-renders.
 * Visual sheen is strictly gated in CSS behind `(hover: hover) and (pointer: fine)`
 * and disabled under `(prefers-reduced-motion: reduce)`.
 */
export function handleSpotlightPointerMove(e: React.PointerEvent<HTMLElement>): void {
  if (e.pointerType !== "mouse") return;
  const el = e.currentTarget;
  const coords = computeSpotlightCoords(e.clientX, e.clientY, el.getBoundingClientRect());
  if (!coords) return;
  el.style.setProperty("--mx", `${coords.x.toFixed(1)}px`);
  el.style.setProperty("--my", `${coords.y.toFixed(1)}px`);
}

export const spotlightCardHandlers = {
  onPointerMove: handleSpotlightPointerMove,
} as const;

export function useSpotlightCard() {
  return useMemo(() => spotlightCardHandlers, []);
}

/**
 * Tracks a recently reordered item key for a short highlight pulse (~450ms).
 * Alternates between two identical animation class names so rapid consecutive
 * taps reliably restart the pulse without forcing a synchronous reflow.
 */
export function useMoveFlash(durationMs = 460) {
  const [flashState, setFlashState] = useState<{ key: string; seq: number } | null>(null);
  const timerRef = useRef<number | null>(null);
  const seqRef = useRef(0);

  const triggerFlash = useCallback(
    (key: string) => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      seqRef.current += 1;
      const nextSeq = seqRef.current;
      setFlashState({ key, seq: nextSeq });
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        setFlashState((cur) => (cur && cur.seq === nextSeq ? null : cur));
      }, durationMs);
    },
    [durationMs]
  );

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const getFlashClass = useCallback(
    (key: string): string => {
      if (!flashState || flashState.key !== key) return "";
      return flashState.seq % 2 === 0 ? "pg-move-flash-a" : "pg-move-flash-b";
    },
    [flashState]
  );

  return { triggerFlash, getFlashClass };
}
