import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

import {
  createDelayedLoadingController,
  DASHBOARD_THEME_STORAGE_KEY,
  getSafeLocalStorage,
  getSafeMatchMedia,
  LOADING_REVEAL_DELAY_MS,
  persistAppTheme,
  persistDashboardTheme,
  persistThemePreference,
  readDashboardTheme,
  readInitialDarkTheme,
  resolvePanelLoadingCardClassName,
  resolveStartupViewState,
  syncDashboardDocumentTheme,
  syncPanelDocumentTheme,
  THEME_BG_COLORS,
  THEME_STORAGE_KEY,
} from "../src/utils/startup.ts";

const themeInitSource = fs.readFileSync(
  new URL("../public/theme-init.js", import.meta.url),
  "utf8"
);

function createSecurityError(message = "The operation is insecure.") {
  return new DOMException(message, "SecurityError");
}

function createBlockedStorageWindow({ prefersDark = false, matchMediaThrows = false } = {}) {
  const win = {};
  Object.defineProperty(win, "localStorage", {
    configurable: true,
    enumerable: true,
    get() {
      throw createSecurityError("Failed to read the 'localStorage' property from 'Window': Access is denied for this document.");
    },
  });
  Object.defineProperty(win, "matchMedia", {
    configurable: true,
    enumerable: true,
    get() {
      if (matchMediaThrows) {
        throw new Error("matchMedia getter blocked");
      }
      return (query) => ({
        matches: query === "(prefers-color-scheme: dark)" && prefersDark,
      });
    },
  });
  return win;
}

function runThemeInit({
  pathname = "/",
  savedTheme = null,
  savedDashboardTheme = null,
  storageThrows = false,
  storageGetterThrows = false,
  prefersDark = false,
  matchMediaThrows = false,
  hasThemeColorMeta = true,
  initialDashboardDataset = undefined,
} = {}) {
  const root = {
    dataset: initialDashboardDataset === undefined ? {} : { dashboardTheme: initialDashboardDataset },
    style: {},
  };
  let metaContent = "#111111";
  const meta = hasThemeColorMeta
    ? {
        setAttribute(name, value) {
          if (name === "content") metaContent = value;
        },
      }
    : null;

  const windowObj = {
    location: { pathname },
    matchMedia: matchMediaThrows
      ? () => {
          throw new Error("matchMedia unavailable");
        }
      : (query) => ({
          matches: query === "(prefers-color-scheme: dark)" && prefersDark,
        }),
  };

  if (storageGetterThrows) {
    Object.defineProperty(windowObj, "localStorage", {
      configurable: true,
      get() {
        throw createSecurityError("Access is denied for this document.");
      },
    });
  } else {
    windowObj.localStorage = storageThrows
      ? {
          getItem() {
            throw createSecurityError("storage blocked");
          },
        }
      : {
          getItem(key) {
            if (key === THEME_STORAGE_KEY) return savedTheme;
            if (key === DASHBOARD_THEME_STORAGE_KEY) return savedDashboardTheme;
            return null;
          },
        };
  }

  const documentObj = {
    documentElement: root,
    querySelector(selector) {
      return selector === 'meta[name="theme-color"]' ? meta : null;
    },
  };

  vm.runInNewContext(themeInitSource, {
    window: windowObj,
    document: documentObj,
  });

  return {
    theme: root.dataset.theme,
    dashboardTheme: root.dataset.dashboardTheme,
    colorScheme: root.style.colorScheme,
    backgroundColor: root.style.backgroundColor,
    metaContent,
  };
}

test("theme-init applies persisted pp-theme=dark and pp-theme=light before first paint", () => {
  const darkRes = runThemeInit({ savedTheme: "dark", prefersDark: false, initialDashboardDataset: "light" });
  assert.deepEqual(darkRes, {
    theme: "dark",
    dashboardTheme: undefined,
    colorScheme: "dark",
    backgroundColor: THEME_BG_COLORS.dark,
    metaContent: THEME_BG_COLORS.dark,
  });

  const lightRes = runThemeInit({ savedTheme: "light", prefersDark: true });
  assert.deepEqual(lightRes, {
    theme: "light",
    dashboardTheme: undefined,
    colorScheme: "light",
    backgroundColor: THEME_BG_COLORS.light,
    metaContent: THEME_BG_COLORS.light,
  });
});

test("theme-init falls back to prefers-color-scheme when pp-theme is absent or invalid", () => {
  const sysDark = runThemeInit({ savedTheme: null, prefersDark: true });
  assert.equal(sysDark.theme, "dark");
  assert.equal(sysDark.backgroundColor, THEME_BG_COLORS.dark);

  const sysLight = runThemeInit({ savedTheme: "unexpected", prefersDark: false });
  assert.equal(sysLight.theme, "light");
  assert.equal(sysLight.backgroundColor, THEME_BG_COLORS.light);
});

test("theme-init respects independent pp-dashboard-theme preference on /dashboard", () => {
  for (const path of ["/dashboard", "/dashboard/", "/DASHBOARD"]) {
    const defaultDark = runThemeInit({ pathname: path, savedTheme: "light", prefersDark: false });
    assert.deepEqual(defaultDark, {
      theme: "dark",
      dashboardTheme: "dark",
      colorScheme: "dark",
      backgroundColor: THEME_BG_COLORS.dashboardDark,
      metaContent: THEME_BG_COLORS.dashboardDark,
    });

    const explicitLight = runThemeInit({
      pathname: path,
      savedTheme: "dark",
      savedDashboardTheme: "light",
      prefersDark: true,
    });
    assert.deepEqual(explicitLight, {
      theme: "light",
      dashboardTheme: "light",
      colorScheme: "light",
      backgroundColor: THEME_BG_COLORS.dashboardLight,
      metaContent: THEME_BG_COLORS.dashboardLight,
    });
  }
});

test("theme-init handles throwing localStorage getter/methods and matchMedia gracefully", () => {
  const fallbackDark = runThemeInit({ storageThrows: true, prefersDark: true });
  assert.equal(fallbackDark.theme, "dark");
  assert.equal(fallbackDark.backgroundColor, THEME_BG_COLORS.dark);

  const getterBlocked = runThemeInit({ storageGetterThrows: true, prefersDark: false });
  assert.equal(getterBlocked.theme, "light");
  assert.equal(getterBlocked.backgroundColor, THEME_BG_COLORS.light);

  const dashboardGetterBlocked = runThemeInit({
    pathname: "/dashboard",
    storageGetterThrows: true,
    prefersDark: false,
  });
  assert.deepEqual(dashboardGetterBlocked, {
    theme: "dark",
    dashboardTheme: "dark",
    colorScheme: "dark",
    backgroundColor: THEME_BG_COLORS.dashboardDark,
    metaContent: THEME_BG_COLORS.dashboardDark,
  });

  const bothThrow = runThemeInit({
    storageGetterThrows: true,
    matchMediaThrows: true,
    hasThemeColorMeta: false,
  });
  assert.equal(bothThrow.theme, "light");
  assert.equal(bothThrow.backgroundColor, THEME_BG_COLORS.light);
});

test("storage helpers tolerate blocked site data where window.localStorage getter throws SecurityError", () => {
  const blockedWin = createBlockedStorageWindow({ prefersDark: true });
  assert.equal(getSafeLocalStorage(blockedWin), null);
  assert.equal(typeof getSafeMatchMedia(blockedWin), "function");
  assert.doesNotThrow(() => persistAppTheme(true, blockedWin));
  assert.doesNotThrow(() => persistDashboardTheme("light", blockedWin));

  const prevWindowDesc = Object.getOwnPropertyDescriptor(globalThis, "window");
  try {
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      writable: true,
      value: blockedWin,
    });
    assert.equal(getSafeLocalStorage(), null);
    assert.equal(readInitialDarkTheme(), true);
    assert.equal(readDashboardTheme(), "dark");
    assert.doesNotThrow(() => persistAppTheme(false));
    assert.doesNotThrow(() => persistDashboardTheme("light"));
  } finally {
    if (prevWindowDesc) {
      Object.defineProperty(globalThis, "window", prevWindowDesc);
    } else {
      delete globalThis.window;
    }
  }
});

test("readInitialDarkTheme, readDashboardTheme, and persistThemePreference tolerate Storage method failures", () => {
  const throwingStorage = {
    getItem() {
      throw createSecurityError("denied");
    },
    setItem() {
      throw createSecurityError("quota");
    },
  };
  assert.equal(readInitialDarkTheme(throwingStorage, () => ({ matches: true })), true);
  assert.equal(readInitialDarkTheme(throwingStorage, () => ({ matches: false })), false);
  assert.equal(readDashboardTheme(throwingStorage), "dark");
  assert.doesNotThrow(() => persistThemePreference(throwingStorage, true));
});

test("dashboard and panel document theme sync keeps pp-theme and pp-dashboard-theme isolated", () => {
  const store = new Map([
    [THEME_STORAGE_KEY, "dark"],
    [DASHBOARD_THEME_STORAGE_KEY, "light"],
  ]);
  const mockStorage = {
    getItem: (key) => store.get(key) ?? null,
    setItem: (key, val) => store.set(key, val),
  };
  const mockWin = {
    localStorage: mockStorage,
    matchMedia: () => ({ matches: false }),
  };

  let metaContent = "";
  const mockDoc = {
    documentElement: {
      dataset: {},
      style: { colorScheme: "", backgroundColor: "#030a16" },
    },
    querySelector(selector) {
      return selector === 'meta[name="theme-color"]'
        ? { setAttribute(_name, value) { metaContent = value; } }
        : null;
    },
  };

  // Entering light dashboard applies light dashboard surface without touching pp-theme
  assert.equal(readDashboardTheme(mockStorage), "light");
  syncDashboardDocumentTheme("light", mockDoc);
  assert.equal(mockDoc.documentElement.dataset.theme, "light");
  assert.equal(mockDoc.documentElement.dataset.dashboardTheme, "light");
  assert.equal(mockDoc.documentElement.style.colorScheme, "light");
  assert.equal(metaContent, THEME_BG_COLORS.dashboardLight);
  assert.equal(store.get(THEME_STORAGE_KEY), "dark");

  // Toggling dashboard theme persists only pp-dashboard-theme
  persistDashboardTheme("dark", mockWin);
  assert.equal(store.get(DASHBOARD_THEME_STORAGE_KEY), "dark");
  assert.equal(store.get(THEME_STORAGE_KEY), "dark");

  // Returning to console restores panel theme and clears data-dashboard-theme
  const panelDark = readInitialDarkTheme(mockStorage, mockWin.matchMedia);
  assert.equal(panelDark, true);
  syncPanelDocumentTheme(panelDark, mockDoc);
  assert.equal(mockDoc.documentElement.dataset.theme, "dark");
  assert.equal(mockDoc.documentElement.dataset.dashboardTheme, undefined);
  assert.equal(mockDoc.documentElement.style.colorScheme, "dark");
  assert.equal(metaContent, THEME_BG_COLORS.dark);
});

test("delayed loading suppresses fast transient flashes and reveals only after threshold", () => {
  const timers = new Map();
  let nextId = 1;
  const changes = [];
  const controller = createDelayedLoadingController(
    (visible) => changes.push(visible),
    LOADING_REVEAL_DELAY_MS,
    {
      setTimeout(fn, ms) {
        const id = nextId++;
        timers.set(id, { fn, ms });
        return id;
      },
      clearTimeout(id) {
        timers.delete(id);
      },
    }
  );

  // Fast load completes before delay threshold -> never flashes loading card
  controller.update(true);
  assert.equal(controller.isVisible(), false);
  assert.equal(timers.size, 1);
  assert.equal([...timers.values()][0].ms, LOADING_REVEAL_DELAY_MS);

  controller.update(false);
  assert.equal(timers.size, 0);
  assert.equal(controller.isVisible(), false);
  assert.deepEqual(changes, []);

  // Slow load stays active past threshold -> reveals loading card, then hides on completion
  controller.update(true);
  assert.equal(timers.size, 1);
  const [{ fn }] = [...timers.values()];
  fn();
  assert.equal(controller.isVisible(), true);
  assert.deepEqual(changes, [true]);

  controller.update(false);
  assert.equal(controller.isVisible(), false);
  assert.deepEqual(changes, [true, false]);

  controller.dispose();
});

test("slow auth handoff to panel keeps loading state visible with 0ms blank gap", () => {
  const timers = new Map();
  let nextId = 1;
  const timerEnv = {
    setTimeout(fn, ms) {
      const id = nextId++;
      timers.set(id, { fn, ms });
      return id;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
  };

  // Phase 1: slow auth reveals connecting card after 180ms
  let authRevealed = false;
  const authCtrl = createDelayedLoadingController(
    (visible) => {
      if (visible) authRevealed = true;
    },
    LOADING_REVEAL_DELAY_MS,
    timerEnv
  );
  authCtrl.update(true);
  assert.equal(
    resolveStartupViewState({ loading: true, error: "", delayedLoadingVisible: authCtrl.isVisible() }),
    "blank"
  );
  const [{ fn: fireAuthReveal }] = [...timers.values()];
  fireAuthReveal();
  assert.equal(authRevealed, true);
  assert.equal(
    resolveStartupViewState({ loading: true, error: "", delayedLoadingVisible: authCtrl.isVisible() }),
    "loading"
  );
  authCtrl.dispose();
  timers.clear();

  // Phase 2: panel mounts with initialVisible=authRevealed -> immediate loading state, 0ms blank gap
  const panelChanges = [];
  const panelCtrl = createDelayedLoadingController(
    (visible) => panelChanges.push(visible),
    LOADING_REVEAL_DELAY_MS,
    timerEnv,
    authRevealed
  );
  panelCtrl.update(true);
  assert.equal(timers.size, 0, "handoff must not start a new 180ms hide timer");
  assert.equal(panelCtrl.isVisible(), true);
  assert.equal(
    resolveStartupViewState({ loading: true, error: "", delayedLoadingVisible: panelCtrl.isVisible() }),
    "loading"
  );

  // Panel data finishes -> transitions straight to ready
  panelCtrl.update(false);
  assert.equal(panelCtrl.isVisible(), false);
  assert.deepEqual(panelChanges, [false]);
  assert.equal(
    resolveStartupViewState({ loading: false, error: "", delayedLoadingVisible: panelCtrl.isVisible() }),
    "ready"
  );
  panelCtrl.dispose();
});

test("resolveStartupViewState shows errors immediately without waiting for delay", () => {
  assert.equal(
    resolveStartupViewState({ loading: true, error: "network down", delayedLoadingVisible: false }),
    "error"
  );
  assert.equal(
    resolveStartupViewState({ loading: false, error: "api 500", delayedLoadingVisible: false }),
    "error"
  );
  assert.equal(
    resolveStartupViewState({ loading: true, error: "", delayedLoadingVisible: false }),
    "blank"
  );
  assert.equal(
    resolveStartupViewState({ loading: true, error: "", delayedLoadingVisible: true }),
    "loading"
  );
  assert.equal(
    resolveStartupViewState({ loading: false, error: "", delayedLoadingVisible: false }),
    "ready"
  );
});

test("resolvePanelLoadingCardClassName omits fade-in animation during slow-auth handoff", () => {
  const handoffClasses = resolvePanelLoadingCardClassName(true).split(/\s+/);
  assert.ok(handoffClasses.includes("pp-card"));
  assert.ok(!handoffClasses.includes("pg-page-enter"), "handoff card must not fade in from opacity:0");

  const coldStartClasses = resolvePanelLoadingCardClassName(false).split(/\s+/);
  assert.ok(coldStartClasses.includes("pp-card"));
  assert.ok(coldStartClasses.includes("pg-page-enter"), "non-handoff delayed card keeps entrance animation");
});

test("app version stays in desktop sidebar and SystemSettings without an extra mobile nav bar", () => {
  const appSource = fs.readFileSync(new URL("../src/App.tsx", import.meta.url), "utf8");
  const sidebarSource = fs.readFileSync(new URL("../src/components/Sidebar.tsx", import.meta.url), "utf8");
  const mobileNavSource = fs.readFileSync(new URL("../src/components/MobileBottomNav.tsx", import.meta.url), "utf8");
  const dirtyBannerSource = fs.readFileSync(new URL("../src/components/DirtyDraftBanner.tsx", import.meta.url), "utf8");
  const settingsSource = fs.readFileSync(new URL("../src/pages/SystemSettings.tsx", import.meta.url), "utf8");

  assert.match(sidebarSource, /data-testid="sidebar-app-version"/);
  assert.doesNotMatch(appSource, /data-testid="mobile-nav-app-version"/);
  assert.doesNotMatch(mobileNavSource, /data-testid="mobile-nav-app-version"/);
  assert.match(
    mobileNavSource,
    /className="md:hidden fixed bottom-0 left-0 right-0 z-30 grid grid-cols-6 pg-glass-bar pg-mobile-nav"/
  );
  assert.match(dirtyBannerSource, /className="fixed pg-dirty-draft-banner left-3 right-3 md:bottom-5/);
  assert.match(
    appSource,
    /showDirtyBanner \? "pg-main-mobile-pad-dirty md:pb-20" : "pg-main-mobile-pad md:pb-12"/
  );
  assert.match(settingsSource, /displayVer\(sysUpdate\.current_version\)/);
});

test("login theme sync and persistence clear dashboard override and tolerate SecurityError storage", () => {
  const store = new Map([
    [THEME_STORAGE_KEY, "light"],
    [DASHBOARD_THEME_STORAGE_KEY, "light"],
  ]);
  const mockWin = {
    localStorage: {
      getItem: (key) => store.get(key) ?? null,
      setItem: (key, val) => store.set(key, val),
    },
    matchMedia: () => ({ matches: false }),
  };

  let metaContent = THEME_BG_COLORS.dashboardLight;
  const mockDoc = {
    documentElement: {
      dataset: { theme: "light", dashboardTheme: "light" },
      style: { colorScheme: "light", backgroundColor: THEME_BG_COLORS.dashboardLight },
    },
    querySelector(selector) {
      return selector === 'meta[name="theme-color"]'
        ? { setAttribute(_name, value) { metaContent = value; } }
        : null;
    },
  };

  // Syncing dark theme on login view updates DOM, clears dashboardTheme, and persists pp-theme only.
  syncPanelDocumentTheme(true, mockDoc);
  persistAppTheme(true, mockWin);
  assert.equal(mockDoc.documentElement.dataset.theme, "dark");
  assert.equal(mockDoc.documentElement.dataset.dashboardTheme, undefined);
  assert.equal(mockDoc.documentElement.style.colorScheme, "dark");
  assert.equal(mockDoc.documentElement.style.backgroundColor, "");
  assert.equal(metaContent, THEME_BG_COLORS.dark);
  assert.equal(store.get(THEME_STORAGE_KEY), "dark");
  assert.equal(store.get(DASHBOARD_THEME_STORAGE_KEY), "light");

  // Syncing back to light updates DOM and persistence cleanly.
  syncPanelDocumentTheme(false, mockDoc);
  persistAppTheme(false, mockWin);
  assert.equal(mockDoc.documentElement.dataset.theme, "light");
  assert.equal(mockDoc.documentElement.dataset.dashboardTheme, undefined);
  assert.equal(mockDoc.documentElement.style.colorScheme, "light");
  assert.equal(mockDoc.documentElement.style.backgroundColor, "");
  assert.equal(metaContent, THEME_BG_COLORS.light);
  assert.equal(store.get(THEME_STORAGE_KEY), "light");
  assert.equal(store.get(DASHBOARD_THEME_STORAGE_KEY), "light");

  // Blocked storage getter or throwing setItem must never crash theme sync/persistence.
  const blockedWin = createBlockedStorageWindow({ prefersDark: false });
  assert.doesNotThrow(() => {
    syncPanelDocumentTheme(true, mockDoc);
    persistAppTheme(true, blockedWin);
  });
  assert.equal(mockDoc.documentElement.dataset.theme, "dark");
  assert.equal(metaContent, THEME_BG_COLORS.dark);

  const throwingWriteWin = {
    localStorage: {
      getItem: () => "dark",
      setItem: () => {
        throw createSecurityError("quota exceeded");
      },
    },
  };
  assert.doesNotThrow(() => {
    syncPanelDocumentTheme(false, mockDoc);
    persistAppTheme(false, throwingWriteWin);
  });
  assert.equal(mockDoc.documentElement.dataset.theme, "light");
  assert.equal(metaContent, THEME_BG_COLORS.light);
});

test("login page renders non-submitting theme toggle button and shares lifted theme state with Panel", () => {
  const appSource = fs.readFileSync(new URL("../src/App.tsx", import.meta.url), "utf8");
  const loginViewSource = fs.readFileSync(new URL("../src/components/LoginView.tsx", import.meta.url), "utf8");

  // Theme state is lifted to top-level App and passed down to both LoginView and Panel (no duplicate state in Panel).
  const readInitialMatches = appSource.match(/useState<boolean>\(\(\) => readInitialDarkTheme\(\)\)/g) ?? [];
  assert.equal(readInitialMatches.length, 1, "dark theme state must be lifted once in App");
  assert.match(appSource, /<LoginView[\s\S]*?dark=\{dark\}[\s\S]*?onToggleTheme=\{toggleTheme\}/);
  assert.match(appSource, /<Panel[\s\S]*?dark=\{dark\}[\s\S]*?onToggleTheme=\{toggleTheme\}/);

  // toggleTheme keeps React state updater pure and delegates side effects to useLayoutEffect.
  assert.match(appSource, /const committedDarkRef = useRef\(dark\);/);
  assert.match(appSource, /const toggleTheme = useCallback\(\(\) => \{\s*setDark\(\(prev\) => !prev\);\s*\}, \[\]\);/);
  assert.doesNotMatch(appSource, /\btogglePanelTheme\b/);

  // Persist pp-theme only when dark actually changed via toggle; entering login view (e.g. 401 from /dashboard)
  // syncs document theme without unconditionally overwriting cross-tab pp-theme preference.
  assert.match(appSource, /const isLoginView = Boolean\(auth && auth\.auth_required && !auth\.authenticated\);/);
  assert.match(
    appSource,
    /useLayoutEffect\(\(\) => \{\s*if \(committedDarkRef\.current !== dark\) \{\s*committedDarkRef\.current = dark;\s*persistAppTheme\(dark\);\s*\}\s*if \(!isLoginView\) return;\s*syncPanelDocumentTheme\(dark\);\s*\}, \[dark, isLoginView\]\);/
  );

  // Login card header button must explicitly be type="button" so clicking inside <form> never submits.
  const loginToggleBtnPattern = /<button(?=[^>]*data-testid="login-theme-toggle")[^>]*>[\s\S]*?<\/button>/;
  const toggleBtnMatch = loginViewSource.match(loginToggleBtnPattern);
  assert.ok(toggleBtnMatch, "LoginView must render login-theme-toggle button");
  const toggleBtn = toggleBtnMatch[0];
  assert.match(toggleBtn, /type="button"/);
  assert.match(toggleBtn, /className="pp-btn !p-1\.5 shrink-0"/);
  assert.match(toggleBtn, /onClick=\{onToggleTheme\}/);
  assert.match(toggleBtn, /title=\{dark \? "切换到浅色模式" : "切换到深色模式"\}/);
  assert.match(toggleBtn, /aria-label="切换深浅色"/);
  assert.match(toggleBtn, /aria-pressed=\{dark\}/);
  assert.match(toggleBtn, /\{dark \? <Sun size=\{15\} \/> : <Moon size=\{15\} \/>\}/);

  // Guard against regex over-matching an unrelated earlier <button type="button">.
  const misleadingSample = '<button type="button">Other</button><button data-testid="login-theme-toggle">Toggle</button>';
  const misleadingMatch = misleadingSample.match(loginToggleBtnPattern);
  assert.ok(misleadingMatch);
  assert.doesNotMatch(misleadingMatch[0], /type="button"/);

  // Dashboard independent theme sync inside Panel remains intact.
  assert.match(appSource, /if \(onDashboard\) \{\s*syncDashboardDocumentTheme\(dashboardTheme \?\? "dark"\);\s*return;\s*\}/);
});
