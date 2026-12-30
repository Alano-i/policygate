import { useEffect, useMemo, useRef, useState } from "react";
import { Globe, HelpCircle, LogOut, MoreHorizontal, Route, Settings } from "lucide-react";
import { NAV_ITEMS, type TabId } from "./navItems";
import {
  getMobileMoreNavItems,
  getMobilePrimaryNavItems,
  isMobileMoreActiveTab,
  MOBILE_NAV_SLOT_COUNT,
  resolveMobileNavSlotIndex,
} from "../utils/mobileNav";

export interface MobileBottomNavProps {
  tab: TabId;
  conflictCount?: number;
  dirty: boolean;
  hasLive: boolean;
  routeTraceEnabled?: boolean;
  onNavigateTab: (nextTab: TabId) => void;
  onGoDashboard?: () => void;
  onOpenGuide?: () => void;
  onOpenTrace?: () => void;
  onLogout?: () => void;
}

export function MobileBottomNav({
  tab,
  conflictCount = 0,
  dirty,
  hasLive,
  routeTraceEnabled = false,
  onNavigateTab,
  onGoDashboard,
  onOpenGuide,
  onOpenTrace,
  onLogout,
}: MobileBottomNavProps) {
  const [moreOpen, setMoreOpen] = useState(false);
  const navRef = useRef<HTMLElement | null>(null);

  const primaryItems = useMemo(() => getMobilePrimaryNavItems(NAV_ITEMS), []);
  const moreItems = useMemo(() => getMobileMoreNavItems(NAV_ITEMS), []);
  const moreActive = isMobileMoreActiveTab(tab);
  const mobileSlotIndex = resolveMobileNavSlotIndex(tab);
  const hasQuickTools = Boolean(
    onGoDashboard || (routeTraceEnabled && onOpenTrace) || onOpenGuide || onLogout
  );

  useEffect(() => {
    setMoreOpen(false);
  }, [tab]);

  useEffect(() => {
    if (!moreOpen) return;
    const handlePointerDown = (event: Event) => {
      const target = event.target as Node | null;
      if (navRef.current && target && !navRef.current.contains(target)) {
        setMoreOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setMoreOpen(false);
      }
    };
    document.addEventListener("pointerdown", handlePointerDown);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("pointerdown", handlePointerDown);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [moreOpen]);

  const handleSelectTab = (nextTab: TabId) => {
    setMoreOpen(false);
    onNavigateTab(nextTab);
  };

  return (
    <nav
      ref={navRef}
      aria-label="主导航"
      className="md:hidden fixed bottom-0 left-0 right-0 z-30 grid grid-cols-6 pg-glass-bar pg-mobile-nav"
      style={{ borderTop: "1px solid var(--border)" }}
    >
      {mobileSlotIndex >= 0 && (
        <div
          aria-hidden="true"
          className="absolute top-0 left-1 right-1 h-[2px] pointer-events-none"
        >
          <div
            className="pg-mobile-nav-indicator h-full"
            style={{
              width: `${100 / MOBILE_NAV_SLOT_COUNT}%`,
              transform: `translateX(${mobileSlotIndex * 100}%)`,
            }}
          >
            <div
              className="mx-auto w-7 h-full rounded-full"
              style={{
                background: "var(--accent)",
                boxShadow: "0 0 8px color-mix(in srgb, var(--accent) 65%, transparent)",
              }}
            />
          </div>
        </div>
      )}

      {primaryItems.map((item) => {
        const active = tab === item.id;
        return (
          <button
            key={item.id}
            type="button"
            data-testid={`mobile-nav-${item.id}`}
            aria-current={active ? "page" : undefined}
            onClick={() => handleSelectTab(item.id)}
            className="flex flex-col items-center justify-center gap-0.5 text-[11px] leading-tight px-1 cursor-pointer relative transition-colors duration-150 min-w-0"
            style={{
              color: active ? "var(--accent)" : "var(--text-secondary)",
              fontWeight: active ? 600 : 400,
            }}
          >
            {item.icon}
            <span className="truncate max-w-full">{item.shortLabel}</span>
            {item.id === "publish" && (dirty || !hasLive) && (
              <span
                className="w-1.5 h-1.5 rounded-full absolute top-1.5 right-2.5"
                style={{ background: "var(--warning)" }}
              />
            )}
            {item.id === "rules" && conflictCount > 0 && (
              <span
                className="w-1.5 h-1.5 rounded-full absolute top-1.5 right-2.5"
                style={{ background: "var(--critical)" }}
              />
            )}
          </button>
        );
      })}

      <button
        type="button"
        data-testid="mobile-nav-more-btn"
        aria-label="更多"
        aria-haspopup="menu"
        aria-expanded={moreOpen}
        aria-controls="pg-mobile-more-menu"
        onClick={() => setMoreOpen((prev) => !prev)}
        className="flex flex-col items-center justify-center gap-0.5 text-[11px] leading-tight px-1 cursor-pointer relative transition-colors duration-150 min-w-0"
        style={{
          color: moreActive || moreOpen ? "var(--accent)" : "var(--text-secondary)",
          fontWeight: moreActive || moreOpen ? 600 : 400,
        }}
      >
        <MoreHorizontal size={16} />
        <span className="truncate max-w-full">更多</span>
      </button>

      {moreOpen && (
        <div
          id="pg-mobile-more-menu"
          role="menu"
          aria-label="更多页面与快捷工具"
          data-testid="mobile-nav-more-menu"
          className="pg-mobile-more-menu pg-popover-panel rounded-xl p-2 text-xs z-40"
        >
          <div
            className="px-2.5 pt-1 pb-1.5 text-[11px] font-medium"
            style={{ color: "var(--text-muted)" }}
          >
            更多页面
          </div>
          <div className="space-y-0.5">
            {moreItems.map((item) => {
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="menuitem"
                  aria-current={active ? "page" : undefined}
                  data-testid={`mobile-more-tab-${item.id}`}
                  onClick={() => handleSelectTab(item.id)}
                  className="w-full min-h-[38px] px-2.5 py-2 rounded-lg flex items-center gap-2.5 text-left cursor-pointer transition-colors duration-150"
                  style={
                    active
                      ? {
                          background: "var(--accent-soft)",
                          color: "var(--accent)",
                          fontWeight: 600,
                        }
                      : {
                          background: "transparent",
                          color: "var(--text-primary)",
                          fontWeight: 500,
                        }
                  }
                >
                  <span className="shrink-0">{item.icon}</span>
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })}

            <button
              type="button"
              role="menuitem"
              aria-current={tab === "settings" ? "page" : undefined}
              data-testid="mobile-more-tab-settings"
              onClick={() => handleSelectTab("settings")}
              className="w-full min-h-[38px] px-2.5 py-2 rounded-lg flex items-center gap-2.5 text-left cursor-pointer transition-colors duration-150"
              style={
                tab === "settings"
                  ? {
                      background: "var(--accent-soft)",
                      color: "var(--accent)",
                      fontWeight: 600,
                    }
                  : {
                      background: "transparent",
                      color: "var(--text-primary)",
                      fontWeight: 500,
                    }
              }
            >
              <Settings size={16} className="shrink-0" />
              <span className="truncate">系统设置</span>
            </button>
          </div>

          {hasQuickTools && (
            <>
              <div className="my-2" style={{ borderTop: "1px solid var(--border)" }} />
              <div
                className="px-2.5 pt-0.5 pb-1.5 text-[11px] font-medium"
                style={{ color: "var(--text-muted)" }}
              >
                快捷工具与账号
              </div>
              <div className="space-y-0.5">
                {onGoDashboard && (
                  <button
                    type="button"
                    role="menuitem"
                    data-testid="mobile-more-dashboard-btn"
                    onClick={() => {
                      setMoreOpen(false);
                      onGoDashboard();
                    }}
                    className="w-full min-h-[38px] px-2.5 py-2 rounded-lg flex items-center gap-2.5 text-left cursor-pointer transition-colors duration-150"
                    style={{ color: "var(--text-primary)", fontWeight: 500 }}
                  >
                    <Globe size={16} className="shrink-0" />
                    <span className="truncate">态势大屏</span>
                  </button>
                )}

                {routeTraceEnabled && onOpenTrace && (
                  <button
                    type="button"
                    role="menuitem"
                    data-testid="mobile-more-trace-btn"
                    onClick={() => {
                      setMoreOpen(false);
                      onOpenTrace();
                    }}
                    className="w-full min-h-[38px] px-2.5 py-2 rounded-lg flex items-center gap-2.5 text-left cursor-pointer transition-colors duration-150"
                    style={{ color: "var(--text-primary)", fontWeight: 500 }}
                  >
                    <Route size={16} className="shrink-0" />
                    <span className="truncate">去程路由追踪</span>
                  </button>
                )}

                {onOpenGuide && (
                  <button
                    type="button"
                    role="menuitem"
                    data-testid="mobile-more-guide-btn"
                    onClick={() => {
                      setMoreOpen(false);
                      onOpenGuide();
                    }}
                    className="w-full min-h-[38px] px-2.5 py-2 rounded-lg flex items-center gap-2.5 text-left cursor-pointer transition-colors duration-150"
                    style={{ color: "var(--text-primary)", fontWeight: 500 }}
                  >
                    <HelpCircle size={16} className="shrink-0" />
                    <span className="truncate">组网与排障手册</span>
                  </button>
                )}

                {onLogout && (
                  <>
                    <div className="my-1.5" style={{ borderTop: "1px solid var(--grid)" }} />
                    <button
                      type="button"
                      role="menuitem"
                      data-testid="mobile-more-logout-btn"
                      onClick={() => {
                        setMoreOpen(false);
                        onLogout();
                      }}
                      className="w-full min-h-[38px] px-2.5 py-2 rounded-lg flex items-center gap-2.5 text-left cursor-pointer transition-colors duration-150"
                      style={{ color: "var(--critical-ink)", fontWeight: 500 }}
                    >
                      <LogOut size={16} className="shrink-0" />
                      <span className="truncate">退出登录</span>
                    </button>
                  </>
                )}
              </div>
            </>
          )}
        </div>
      )}
    </nav>
  );
}
