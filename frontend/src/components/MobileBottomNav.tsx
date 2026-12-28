import { NAV_ITEMS, type TabId } from "./navItems";

export interface MobileBottomNavProps {
  tab: TabId;
  dirty: boolean;
  hasLive: boolean;
  onNavigateTab: (nextTab: TabId) => void;
}

export function MobileBottomNav({
  tab,
  dirty,
  hasLive,
  onNavigateTab,
}: MobileBottomNavProps) {
  const mobileNavIndex = NAV_ITEMS.findIndex((item) => item.id === tab);

  return (
    <nav
      className="md:hidden fixed bottom-0 left-0 right-0 z-30 grid grid-cols-9 h-14 pg-glass-bar"
      style={{ borderTop: "1px solid var(--border)" }}
    >
      {mobileNavIndex >= 0 && (
        <div
          aria-hidden="true"
          className="pg-mobile-nav-indicator absolute top-0 left-0 h-[2px] pointer-events-none"
          style={{
            width: `${100 / NAV_ITEMS.length}%`,
            transform: `translateX(${mobileNavIndex * 100}%)`,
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
      )}
      {NAV_ITEMS.map((item) => {
        const active = tab === item.id;
        return (
          <button
            key={item.id}
            type="button"
            onClick={() => onNavigateTab(item.id)}
            className="flex flex-col items-center justify-center gap-0.5 text-[10px] px-0.5 cursor-pointer relative transition-colors duration-150"
            style={{
              color: active ? "var(--accent)" : "var(--text-secondary)",
              fontWeight: active ? 600 : 400,
            }}
          >
            {item.icon}
            <span className="truncate max-w-full">{item.shortLabel}</span>
            {item.id === "publish" && (dirty || !hasLive) && (
              <span
                className="w-1.5 h-1.5 rounded-full absolute top-1.5 right-2"
                style={{ background: "var(--warning)" }}
              />
            )}
          </button>
        );
      })}
    </nav>
  );
}
