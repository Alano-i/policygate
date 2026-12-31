export const LOADING_REVEAL_DELAY_MS = 180;

export const THEME_STORAGE_KEY = "pp-theme";
export const DASHBOARD_THEME_STORAGE_KEY = "pp-dashboard-theme";

export type DashboardTheme = "dark" | "light";

export const THEME_BG_COLORS = {
  dark: "#111111",
  light: "#f6f6f4",
  dashboard: "#030a16",
  dashboardDark: "#030a16",
  dashboardLight: "#f4f7fb",
} as const;

export const DASHBOARD_BG_SURFACES = {
  dark: "#030a16",
  light: "linear-gradient(165deg, #f8fbff 0%, #eef4fc 62%, #e9f1fb 100%)",
} as const;

export type StartupViewState = "error" | "loading" | "blank" | "ready";

export function resolveStartupViewState(input: {
  loading: boolean;
  error?: string | null;
  delayedLoadingVisible: boolean;
}): StartupViewState {
  if (input.error) return "error";
  if (!input.loading) return "ready";
  return input.delayedLoadingVisible ? "loading" : "blank";
}

/**
 * Omits the opacity-0 entrance animation (`pg-page-enter`) when Panel hands off
 * from an already-revealed auth loading card, so the first painted handoff frame
 * stays at `opacity: 1` with zero blank-frame flicker.
 */
export function resolvePanelLoadingCardClassName(initialLoadingVisible: boolean): string {
  return initialLoadingVisible
    ? "pp-card px-8 py-6 text-center text-sm"
    : "pp-card pg-page-enter px-8 py-6 text-center text-sm";
}

export interface MainEntranceState {
  initialTab: string | null;
  hasSwitched: boolean;
}

export function createMainEntranceState(): MainEntranceState {
  return { initialTab: null, hasSwitched: false };
}

/**
 * Distinguishes the initial main-shell mount from subsequent user tab switches.
 * The first tab rendered inside the main shell stays non-animated across all
 * same-tab re-renders (so late state updates never retroactively apply opacity-0
 * entrance animations). Once the user navigates to another tab, all subsequent
 * tab renders—including returning to the initial tab—animate normally.
 */
export function resolveMainEntranceAnimation(
  state: MainEntranceState,
  tab: string,
  mainShellVisible: boolean
): boolean {
  if (!mainShellVisible) return false;
  if (state.initialTab === null) {
    state.initialTab = tab;
    return false;
  }
  if (state.hasSwitched) {
    return true;
  }
  if (tab !== state.initialTab) {
    state.hasSwitched = true;
    return true;
  }
  return false;
}

export function resolveMainContentClassName(animateEntrance: boolean): string | undefined {
  return animateEntrance ? "pg-page-enter" : undefined;
}

export function resolveOverviewKpiCardClassName(
  baseClassName: string,
  animateEntrance: boolean
): string {
  return animateEntrance ? `${baseClassName} pg-kpi-stagger` : baseClassName;
}

export interface StorageLike {
  getItem(key: string): string | null;
  setItem?(key: string, value: string): void;
  removeItem?(key: string): void;
}

export type MatchMediaLike = (query: string) => { matches: boolean };

export interface BrowserEnvLike {
  readonly localStorage?: StorageLike | null;
  readonly matchMedia?: MatchMediaLike | null;
}

export interface DocumentThemeTarget {
  documentElement?: {
    dataset: Record<string, string | undefined>;
    style: {
      colorScheme: string;
      backgroundColor: string;
    };
  } | null;
  querySelector?(selector: string): { setAttribute(name: string, value: string): void } | null;
}

/**
 * Safely acquires `window.localStorage` inside a try/catch so browsers that
 * throw a native SecurityError from the `window.localStorage` getter itself
 * (e.g. when site data is blocked) never crash React initialization.
 */
export function getSafeLocalStorage(
  win?: BrowserEnvLike | null
): StorageLike | null {
  try {
    const target = win === undefined ? (typeof window !== "undefined" ? window : null) : win;
    return target?.localStorage ?? null;
  } catch {
    return null;
  }
}

export function getSafeMatchMedia(
  win?: BrowserEnvLike | null
): MatchMediaLike | null {
  try {
    const target = win === undefined ? (typeof window !== "undefined" ? window : null) : win;
    const fn = target?.matchMedia;
    return typeof fn === "function" ? fn.bind(target) : null;
  } catch {
    return null;
  }
}

export function readInitialDarkTheme(
  storage?: StorageLike | null,
  matchMedia?: MatchMediaLike | null
): boolean {
  const resolvedStorage = storage === undefined ? getSafeLocalStorage() : storage;
  const resolvedMatchMedia = matchMedia === undefined ? getSafeMatchMedia() : matchMedia;
  try {
    const saved = resolvedStorage?.getItem(THEME_STORAGE_KEY);
    if (saved === "dark") return true;
    if (saved === "light") return false;
  } catch {
    // ignore storage access errors (e.g. private browsing restrictions)
  }
  try {
    return Boolean(resolvedMatchMedia?.("(prefers-color-scheme: dark)").matches);
  } catch {
    return false;
  }
}

export function persistThemePreference(
  storage: StorageLike | null | undefined,
  dark: boolean
): void {
  try {
    storage?.setItem?.(THEME_STORAGE_KEY, dark ? "dark" : "light");
  } catch {
    // ignore storage quota/privacy errors
  }
}

export function persistAppTheme(
  dark: boolean,
  win?: BrowserEnvLike | null
): void {
  persistThemePreference(getSafeLocalStorage(win), dark);
}

export function readDashboardTheme(
  storage?: StorageLike | null
): DashboardTheme {
  const resolvedStorage = storage === undefined ? getSafeLocalStorage() : storage;
  try {
    return resolvedStorage?.getItem(DASHBOARD_THEME_STORAGE_KEY) === "light" ? "light" : "dark";
  } catch {
    return "dark";
  }
}

export function persistDashboardTheme(
  theme: DashboardTheme,
  win?: BrowserEnvLike | null
): void {
  try {
    getSafeLocalStorage(win)?.setItem?.(DASHBOARD_THEME_STORAGE_KEY, theme);
  } catch {
    // ignore storage quota/privacy errors
  }
}

export function syncDashboardDocumentTheme(
  theme: DashboardTheme,
  doc?: DocumentThemeTarget | null
): void {
  const targetDoc = doc === undefined ? (typeof document !== "undefined" ? document : null) : doc;
  const root = targetDoc?.documentElement;
  if (!root) return;
  const bg = theme === "light" ? THEME_BG_COLORS.dashboardLight : THEME_BG_COLORS.dashboardDark;
  root.dataset.theme = theme;
  root.dataset.dashboardTheme = theme;
  root.style.colorScheme = theme;
  root.style.backgroundColor = "";
  try {
    targetDoc?.querySelector?.('meta[name="theme-color"]')?.setAttribute("content", bg);
  } catch {
    // ignore DOM query failures in restricted environments
  }
}

export function syncPanelDocumentTheme(
  dark: boolean,
  doc?: DocumentThemeTarget | null
): void {
  const targetDoc = doc === undefined ? (typeof document !== "undefined" ? document : null) : doc;
  const root = targetDoc?.documentElement;
  if (!root) return;
  const nextTheme = dark ? "dark" : "light";
  const bg = dark ? THEME_BG_COLORS.dark : THEME_BG_COLORS.light;
  delete root.dataset.dashboardTheme;
  root.dataset.theme = nextTheme;
  root.style.colorScheme = nextTheme;
  root.style.backgroundColor = "";
  try {
    targetDoc?.querySelector?.('meta[name="theme-color"]')?.setAttribute("content", bg);
  } catch {
    // ignore DOM query failures in restricted environments
  }
}

export interface DelayedLoadingTimerEnv {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(id: unknown): void;
}

export interface DelayedLoadingController {
  isVisible(): boolean;
  update(active: boolean): void;
  dispose(): void;
}

const DEFAULT_TIMER_ENV: DelayedLoadingTimerEnv = {
  setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: (id) => globalThis.clearTimeout(id as ReturnType<typeof setTimeout>),
};

/**
 * Delays showing transient loading indicators until loading has persisted
 * beyond `delayMs` so fast LAN refreshes never flash intermediate cards.
 * When `initialVisible` is true (e.g. handing off from an already-revealed auth
 * connecting state), loading stays visible immediately with 0ms gap.
 */
export function createDelayedLoadingController(
  onChange: (visible: boolean) => void,
  delayMs = LOADING_REVEAL_DELAY_MS,
  env: DelayedLoadingTimerEnv = DEFAULT_TIMER_ENV,
  initialVisible = false
): DelayedLoadingController {
  let visible = initialVisible;
  let timerId: unknown = null;
  let activeState = initialVisible;

  const clearPending = () => {
    if (timerId !== null) {
      env.clearTimeout(timerId);
      timerId = null;
    }
  };

  const setVisible = (next: boolean) => {
    if (visible === next) return;
    visible = next;
    onChange(next);
  };

  return {
    isVisible: () => visible,
    update: (active: boolean) => {
      if (active === activeState && (active ? visible || timerId !== null : !visible && timerId === null)) {
        return;
      }
      activeState = active;
      if (!active) {
        clearPending();
        setVisible(false);
        return;
      }
      if (delayMs <= 0) {
        clearPending();
        setVisible(true);
        return;
      }
      if (!visible && timerId === null) {
        timerId = env.setTimeout(() => {
          timerId = null;
          if (activeState) {
            setVisible(true);
          }
        }, delayMs);
      }
    },
    dispose: () => {
      activeState = false;
      clearPending();
    },
  };
}
