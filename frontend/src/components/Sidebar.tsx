import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Settings } from "lucide-react";
import { NAV_ITEMS, type TabId } from "./navItems";

export interface SidebarProps {
  tab: TabId;
  conflictCount: number;
  dirty: boolean;
  hasLive: boolean;
  appVersionRaw: string;
  appVersionLabel: string;
  onNavigateTab: (nextTab: TabId) => void;
}

export function Sidebar({
  tab,
  conflictCount,
  dirty,
  hasLive,
  appVersionRaw,
  appVersionLabel,
  onNavigateTab,
}: SidebarProps) {
  const asideRef = useRef<HTMLElement | null>(null);
  const asideSizeRef = useRef<{ width: number; height: number } | null>(null);
  const tabRef = useRef<TabId>(tab);
  tabRef.current = tab;
  const navBtnRefs = useRef<Partial<Record<TabId, HTMLButtonElement | null>>>({});

  const [navIndicator, setNavIndicator] = useState<{
    top: number;
    height: number;
    ready: boolean;
    animate: boolean;
  }>({ top: 0, height: 0, ready: false, animate: false });

  const [hoverIndicator, setHoverIndicator] = useState<{
    top: number;
    height: number;
    visible: boolean;
    animate: boolean;
  }>({ top: 0, height: 0, visible: false, animate: false });

  const measureNavIndicator = useCallback((allowAnimate: boolean) => {
    const aside = asideRef.current;
    const btn = navBtnRefs.current[tabRef.current];
    if (!aside || !btn) return;
    const asideRect = aside.getBoundingClientRect();
    const btnRect = btn.getBoundingClientRect();
    if (asideRect.height === 0 || btnRect.height === 0) return;
    const top = Math.round((btnRect.top - asideRect.top - aside.clientTop + aside.scrollTop) * 10) / 10;
    const height = Math.round(btnRect.height * 10) / 10;
    setNavIndicator((prev) => {
      const nextAnimate = allowAnimate && prev.ready;
      if (prev.ready && prev.top === top && prev.height === height && prev.animate === nextAnimate) {
        return prev;
      }
      return {
        top,
        height,
        ready: true,
        animate: nextAnimate,
      };
    });
  }, []);

  useLayoutEffect(() => {
    measureNavIndicator(true);
  }, [tab, measureNavIndicator]);

  useEffect(() => {
    const aside = asideRef.current;
    const onWindowResize = () => measureNavIndicator(false);
    window.addEventListener("resize", onWindowResize);
    let ro: ResizeObserver | null = null;
    if (aside && typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver((entries) => {
        const entry = entries[0];
        if (!entry) return;
        const { width, height } = entry.contentRect;
        const prev = asideSizeRef.current;
        asideSizeRef.current = { width, height };
        if (!prev) return;
        if (prev.width === width && prev.height === height) return;
        measureNavIndicator(false);
      });
      ro.observe(aside);
    }
    return () => {
      window.removeEventListener("resize", onWindowResize);
      ro?.disconnect();
    };
  }, [measureNavIndicator]);

  const handleNavPointerEnter = useCallback((e: React.PointerEvent<HTMLButtonElement>) => {
    if (e.pointerType !== "mouse") return;
    const aside = asideRef.current;
    const btn = e.currentTarget;
    if (!aside) return;
    const asideRect = aside.getBoundingClientRect();
    const btnRect = btn.getBoundingClientRect();
    if (asideRect.height === 0 || btnRect.height === 0) return;
    const top = Math.round((btnRect.top - asideRect.top - aside.clientTop + aside.scrollTop) * 10) / 10;
    const height = Math.round(btnRect.height * 10) / 10;
    setHoverIndicator((prev) => ({
      top,
      height,
      visible: true,
      animate: prev.visible,
    }));
  }, []);

  const handleAsidePointerLeave = useCallback(() => {
    setHoverIndicator((prev) => (prev.visible ? { ...prev, visible: false } : prev));
  }, []);

  return (
    <aside
      ref={asideRef}
      onPointerLeave={handleAsidePointerLeave}
      className="hidden md:flex flex-col w-56 shrink-0 p-3 gap-1 sticky top-14 h-[calc(100vh-3.5rem)] overflow-y-auto self-start pg-glass-bar"
      style={{ borderRight: "1px solid var(--border)" }}
    >
      {/* Magnetic hover glide highlight (desktop fine pointer only) */}
      <div
        aria-hidden="true"
        className="pg-sidebar-hover-indicator"
        data-animate={hoverIndicator.animate ? "true" : "false"}
        style={{
          transform: `translateY(${hoverIndicator.top}px)`,
          height: `${hoverIndicator.height}px`,
          opacity: hoverIndicator.visible ? 1 : 0,
        }}
      />

      {/* Elastic sliding active highlight + glowing left accent indicator */}
      <div
        aria-hidden="true"
        className="pg-sidebar-indicator"
        data-animate={navIndicator.animate ? "true" : "false"}
        style={{
          transform: `translateY(${navIndicator.top}px)`,
          height: `${navIndicator.height}px`,
          opacity: navIndicator.ready ? 1 : 0,
        }}
      />

      {NAV_ITEMS.map((item) => {
        const active = tab === item.id;
        return (
          <button
            key={item.id}
            type="button"
            ref={(el) => {
              navBtnRefs.current[item.id] = el;
            }}
            onPointerEnter={handleNavPointerEnter}
            onClick={() => onNavigateTab(item.id)}
            className="pg-sidebar-item relative z-10 flex items-center gap-2.5 px-3 py-2 rounded-lg text-[13px] cursor-pointer text-left bg-transparent border-0"
            style={{
              color: active ? "var(--accent)" : "var(--text-secondary)",
              fontWeight: active ? 600 : 400,
            }}
          >
            <span className="pg-sidebar-icon inline-flex shrink-0" data-active={active ? "true" : "false"}>
              {item.icon}
            </span>
            <span className="flex-1">{item.label}</span>
            {item.id === "rules" && conflictCount > 0 && (
              <span
                className="text-[11px] px-1.5 rounded-full font-semibold"
                style={{ background: "var(--warning)", color: "#3a2a00" }}
              >
                {conflictCount}
              </span>
            )}
            {item.id === "publish" && (dirty || !hasLive) && (
              <span className="w-2 h-2 rounded-full" style={{ background: "var(--warning)" }} />
            )}
          </button>
        );
      })}

      <div className="mt-auto pt-3 space-y-1.5" style={{ borderTop: "1px solid var(--border)" }}>
        <button
          type="button"
          ref={(el) => {
            navBtnRefs.current.settings = el;
          }}
          onPointerEnter={handleNavPointerEnter}
          onClick={() => onNavigateTab("settings")}
          className="pg-sidebar-item relative z-10 flex items-center gap-2.5 w-full px-3 py-2 rounded-lg text-[13px] cursor-pointer text-left bg-transparent border-0"
          style={{
            color: tab === "settings" ? "var(--accent)" : "var(--text-secondary)",
            fontWeight: tab === "settings" ? 600 : 400,
          }}
        >
          <span className="pg-sidebar-icon inline-flex shrink-0" data-active={tab === "settings" ? "true" : "false"}>
            <Settings size={16} />
          </span>
          <span className="flex-1">系统设置</span>
        </button>
        {appVersionLabel && (
          <button
            type="button"
            onClick={() => onNavigateTab("settings")}
            title={`PolicyGate ${appVersionRaw}（点击前往系统设置）`}
            data-testid="sidebar-app-version"
            className="w-full px-3 py-1 rounded-md text-[11px] mono text-left truncate cursor-pointer bg-transparent border-0 transition-opacity opacity-70 hover:opacity-100"
            style={{ color: "var(--text-muted)" }}
          >
            PolicyGate {appVersionLabel}
          </button>
        )}
      </div>
    </aside>
  );
}
