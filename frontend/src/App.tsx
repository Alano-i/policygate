import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowRight,
  Globe2,
  MonitorSmartphone,
  Moon,
  Network,
  Rocket,
  Route,
  Server,
  Settings,
  Shield,
  Sun,
  TrendingUp,
} from "lucide-react";
import { api, subscribeAuthChanges, type AuthStatus } from "./api/client";
import { guideDnsProvider } from "./utils/networkingGuideData";
import { BrandLogo } from "./components/BrandLogo";
import { NetworkingGuideModal, type GuideTabId } from "./components/NetworkingGuideModal";
import { SetupWizard } from "./components/SetupWizard";
import { ToastProvider } from "./components/ToastProvider";
import { useRuntimeMode } from "./components/ModeSwitch";
import { Topbar } from "./components/Topbar";
import { DevicesCenter } from "./pages/DevicesCenter";
import { Connections } from "./pages/Connections";
import { DnsManager } from "./pages/DnsManager";
import { NodesManager } from "./pages/NodesManager";
import { Overview } from "./pages/Overview";
import { PublishHistory } from "./pages/PublishHistory";
import { RulesWorkbench } from "./pages/RulesWorkbench";
import { ScenesRegions } from "./pages/ScenesRegions";
import { SystemSettings } from "./pages/SystemSettings";
import { TrafficDashboard } from "./pages/TrafficDashboard";
import type { FeatureFlags, NodesResponse, PolicyResponse, SetupStatusResponse, SystemStatus } from "./types";
import {
  createPolicyMutationCoordinator,
  executeCoordinatedPolicyMutation,
  executeCoordinatedRollback,
  type RunPolicyMutation,
  type RunRollbackMutation,
} from "./utils/rulesetDownload";
import {
  createBrowserRouter,
  parseRoute,
  type RouteState,
  type TabId,
} from "./utils/router";
import {
  createDelayedLoadingController,
  DASHBOARD_BG_SURFACES,
  LOADING_REVEAL_DELAY_MS,
  persistAppTheme,
  readDashboardTheme,
  readInitialDarkTheme,
  resolvePanelLoadingCardClassName,
  resolveStartupViewState,
  syncDashboardDocumentTheme,
  syncPanelDocumentTheme,
  THEME_BG_COLORS,
} from "./utils/startup";
import { displayVer } from "./utils/systemUpdate";

function useDelayedLoading(
  active: boolean,
  delayMs = LOADING_REVEAL_DELAY_MS,
  initialVisible = false
): boolean {
  const [visible, setVisible] = useState(() => Boolean(active && initialVisible));
  const controllerRef = useRef<ReturnType<typeof createDelayedLoadingController> | null>(null);

  useEffect(() => {
    const controller = createDelayedLoadingController(setVisible, delayMs, undefined, initialVisible);
    controllerRef.current = controller;
    controller.update(active);
    return () => {
      controller.dispose();
      controllerRef.current = null;
    };
  }, [delayMs, initialVisible]);

  useEffect(() => {
    controllerRef.current?.update(active);
  }, [active]);

  return active && visible;
}

const Dashboard = React.lazy(() => import("./pages/Dashboard"));

const NAV_ITEMS: { id: TabId; label: string; shortLabel: string; icon: React.ReactNode }[] = [
  { id: "overview", label: "实时总览", shortLabel: "总览", icon: <Activity size={16} /> },
  { id: "traffic", label: "流量大盘", shortLabel: "流量", icon: <TrendingUp size={16} /> },
  { id: "connections", label: "实时连接", shortLabel: "连接", icon: <Network size={16} /> },
  { id: "devices", label: "设备中心", shortLabel: "设备", icon: <MonitorSmartphone size={16} /> },
  { id: "dns", label: "DNS 管理", shortLabel: "DNS", icon: <Shield size={16} /> },
  { id: "rules", label: "路由规则工作台", shortLabel: "规则", icon: <Route size={16} /> },
  { id: "scenes", label: "场景与地区", shortLabel: "场景", icon: <Globe2 size={16} /> },
  { id: "nodes", label: "节点与订阅", shortLabel: "节点", icon: <Server size={16} /> },
  { id: "publish", label: "预演与发布", shortLabel: "发布", icon: <Rocket size={16} /> },
];

export function App() {
  const logoutBusyRef = useRef(false);
  const authLoadingRevealedRef = useRef(false);
  const [dark, setDark] = useState<boolean>(() => readInitialDarkTheme());
  const committedDarkRef = useRef(dark);
  const [auth, setAuth] = useState<AuthStatus | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [loginGuideOpen, setLoginGuideOpen] = useState(false);
  const showAuthLoading = useDelayedLoading(!auth && !error);
  if (showAuthLoading) {
    authLoadingRevealedRef.current = true;
  }
  const isLoginView = Boolean(auth && auth.auth_required && !auth.authenticated);
  const toggleTheme = useCallback(() => {
    setDark((prev) => !prev);
  }, []);

  useLayoutEffect(() => {
    if (committedDarkRef.current !== dark) {
      committedDarkRef.current = dark;
      persistAppTheme(dark);
    }
    if (!isLoginView) return;
    syncPanelDocumentTheme(dark);
  }, [dark, isLoginView]);

  useEffect(() => {
    let revision = 0;
    const refresh = () => {
      const current = ++revision;
      api.authStatus().then((status) => {
        if (current !== revision) return;
        setError("");
        setAuth(status);
      }).catch(() => {
        if (current === revision) setError("无法获取登录状态");
      });
    };
    const unsubscribe = subscribeAuthChanges((change) => {
      if (change === "login") {
        refresh();
      } else {
        revision++;
        setError("");
        setAuth((previous) => previous?.auth_required === false ? previous : { auth_required: true, authenticated: false });
      }
    });
    refresh();
    return () => {
      revision++;
      unsubscribe();
    };
  }, []);

  useEffect(() => {
    if (!auth?.auth_required || !auth.authenticated) return;
    const lock = () => {
      setError("管理员会话已过期，请重新登录");
      setAuth({ auth_required: true, authenticated: false });
    };
    window.addEventListener("policygate:unauthorized", lock);
    return () => window.removeEventListener("policygate:unauthorized", lock);
  }, [auth]);

  if (!auth) {
    const authView = resolveStartupViewState({
      loading: true,
      error,
      delayedLoadingVisible: showAuthLoading,
    });
    if (authView === "blank") {
      return <main className="min-h-screen pg-app-shell" aria-busy="true" />;
    }
    return (
      <main className="min-h-screen grid place-items-center p-6 pg-app-shell">
        {authView === "error" ? (
          <div className="pp-card pg-page-enter p-6 text-center text-sm max-w-sm w-full">
            <div style={{ color: "var(--critical-ink)" }}>{error}</div>
            <div className="mt-4 flex gap-2 flex-wrap justify-center">
              <button className="pp-btn" onClick={() => location.reload()}>重试</button>
              <button className="pp-btn pp-btn-primary" onClick={() => setLoginGuideOpen(true)}>组网与离线排障手册</button>
            </div>
            <NetworkingGuideModal offline open={loginGuideOpen} onClose={() => setLoginGuideOpen(false)} initialTab="rescue" />
          </div>
        ) : (
          <div className="pp-card pg-page-enter px-6 py-4 text-center text-sm" style={{ color: "var(--text-secondary)" }}>
            正在连接 PolicyGate...
          </div>
        )}
      </main>
    );
  }

  if (auth.auth_required && !auth.authenticated) {
    authLoadingRevealedRef.current = false;
    return (
    <main className="min-h-screen grid place-items-center p-6 pg-app-shell">
      <form className="pp-card pg-page-enter p-8 space-y-5 w-full max-w-sm" onSubmit={async (event) => {
        event.preventDefault();
        const form = event.currentTarget;
        setBusy(true);
        setError("");
        try {
          const status = await api.login(String(new FormData(form).get("token")));
          if (!status.authenticated) setError("登录失败，请检查浏览器是否允许 Cookie");
          setAuth(status);
        } catch (ex) {
          setError(ex instanceof Error ? ex.message : "登录失败");
        } finally {
          setBusy(false);
        }
      }}>
        <div className="flex items-start justify-between gap-3">
          <div>
            <h1 className="flex gap-2 items-center font-semibold text-xl"><BrandLogo size={26} /> PolicyGate</h1>
            <p className="text-xs mt-1" style={{ color: "var(--text-muted)" }}>统一网关控制与策略中心</p>
          </div>
          <button
            type="button"
            className="pp-btn !p-1.5 shrink-0"
            onClick={toggleTheme}
            title={dark ? "切换到浅色模式" : "切换到深色模式"}
            aria-label="切换深浅色"
            aria-pressed={dark}
            data-testid="login-theme-toggle"
          >
            {dark ? <Sun size={15} /> : <Moon size={15} />}
          </button>
        </div>
        <input type="text" name="username" value="admin" readOnly autoComplete="username" tabIndex={-1} aria-hidden="true" className="sr-only" />
        <label className="block text-sm">管理令牌
          <input name="token" className="pp-input mt-2 w-full" type="password" required autoComplete="current-password" autoFocus />
        </label>
        {error && <p role="alert" className="text-sm" style={{ color: "var(--critical-ink)" }}>{error}</p>}
        <button type="submit" className="pp-btn pp-btn-primary w-full" disabled={busy}>{busy ? "正在登录..." : "登录"}</button>
        <div className="pt-1 text-center">
          <button
            type="button"
            className="text-xs underline bg-transparent border-0 cursor-pointer"
            style={{ color: "var(--text-muted)" }}
            onClick={() => setLoginGuideOpen(true)}
          >
            组网与离线排障手册
          </button>
        </div>
      </form>
      <NetworkingGuideModal
        offline
        open={loginGuideOpen}
        onClose={() => setLoginGuideOpen(false)}
        initialTab="rescue"
      />
    </main>
    );
  }

  const logout = async (all: boolean) => {
    if (logoutBusyRef.current) return;
    logoutBusyRef.current = true;
    try {
      await api.logout({ all });
      authLoadingRevealedRef.current = false;
      setError("");
      setAuth({ auth_required: true, authenticated: false });
    } catch {
      window.alert(all ? "未能确认所有设备已下线，请检查面板状态后重试" : "退出登录失败，请检查网络后重试");
    } finally {
      logoutBusyRef.current = false;
    }
  };
  return (
    <ToastProvider>
      <Panel
        dark={dark}
        onToggleTheme={toggleTheme}
        initialLoadingVisible={authLoadingRevealedRef.current}
        onLogout={auth.auth_required ? () => logout(false) : undefined}
        onLogoutAll={auth.auth_required ? () => logout(true) : undefined}
      />
    </ToastProvider>
  );
}

function Panel({
  dark,
  onToggleTheme,
  initialLoadingVisible = false,
  onLogout,
  onLogoutAll,
}: {
  dark: boolean;
  onToggleTheme: () => void;
  initialLoadingVisible?: boolean;
  onLogout?: () => void;
  onLogoutAll?: () => void;
}) {
  const router = useMemo(() => createBrowserRouter(window), []);
  const [route, setRoute] = useState<RouteState>(
    () => parseRoute(window.location.pathname, window.location.search).route
  );
  const tab = route.tab;
  const onDashboard = tab === "dashboard";
  const dashboardTheme = onDashboard ? readDashboardTheme() : null;

  const [policyData, setPolicyData] = useState<PolicyResponse | null>(null);
  const [nodesData, setNodesData] = useState<NodesResponse | null>(null);
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [setupStatus, setSetupStatus] = useState<SetupStatusResponse | null>(null);
  const [showWizardManual, setShowWizardManual] = useState(false);
  const [guideOpen, setGuideOpen] = useState(false);
  const [guideInitialTab, setGuideInitialTab] = useState<GuideTabId>("topology");
  const [loading, setLoading] = useState(true);
  const [loadErr, setLoadErr] = useState("");
  const showPanelLoading = useDelayedLoading(
    loading && !loadErr,
    LOADING_REVEAL_DELAY_MS,
    initialLoadingVisible
  );
  const [autoOpenVpsModal, setAutoOpenVpsModal] = useState(false);
  const policyCoordinatorRef = useRef(createPolicyMutationCoordinator());
  const hasPolicyDataRef = useRef(false);
  const [policyRevision, setPolicyRevision] = useState(0);
  const [policyBusy, setPolicyBusy] = useState(false);
  const [draftStale, setDraftStale] = useState(false);
  const [detourOptionsStale, setDetourOptionsStale] = useState(false);
  const [syncingPolicy, setSyncingPolicy] = useState(false);
  const [policySyncError, setPolicySyncError] = useState<string | null>(null);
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

  const navigate = useCallback(
    (next: RouteState, options?: { replace?: boolean }) => {
      const result = router.navigate(next, options);
      setRoute(result.route);
    },
    [router]
  );

  const navigateTab = useCallback(
    (nextTab: TabId) => {
      navigate({ tab: nextTab });
    },
    [navigate]
  );

  useEffect(() => {
    const initial = router.syncInitialRoute();
    setRoute(initial);
    return router.subscribe((nextRoute) => {
      setRoute(nextRoute);
    });
  }, [router]);

  useLayoutEffect(() => {
    if (onDashboard) {
      syncDashboardDocumentTheme(dashboardTheme ?? "dark");
      return;
    }
    syncPanelDocumentTheme(dark);
    persistAppTheme(dark);
  }, [dark, onDashboard, dashboardTheme]);

  const syncCoordinatorFlags = useCallback(() => {
    const coordinator = policyCoordinatorRef.current;
    setPolicyBusy(coordinator.isBusy());
    setSyncingPolicy(coordinator.isSyncingRead());
    setDraftStale(coordinator.isDraftStale());
    setDetourOptionsStale(coordinator.isOptionsStale());
  }, []);

  const applyPolicyResponse = useCallback((next: PolicyResponse, freshStatus?: SystemStatus | null) => {
    hasPolicyDataRef.current = true;
    setPolicyData(next);
    setPolicyRevision((rev) => rev + 1);
    setStatus((prev) => {
      if (freshStatus) {
        return { ...freshStatus, dirty: next.dirty, has_live: next.has_live };
      }
      return prev ? { ...prev, dirty: next.dirty, has_live: next.has_live } : prev;
    });
  }, []);

  const refreshPolicyAndStatus = useCallback(
    async (opts?: { includeNodes?: boolean }) => {
      const coordinator = policyCoordinatorRef.current;
      const readToken = coordinator.beginRead();
      if (!readToken.eligible) {
        // A policy write is currently in flight; beginRead queued one coalesced refresh
        // that will run immediately after the write settles.
        syncCoordinatorFlags();
        return null;
      }
      setSyncingPolicy(coordinator.isSyncingRead());
      try {
        const [p, s, n] = await Promise.all([
          api.getPolicy(),
          api.getStatus().catch(() => null),
          opts?.includeNodes ? api.listNodes().catch(() => null) : Promise.resolve(null),
        ]);
        const accepted = coordinator.acceptRead(readToken, () => {
          applyPolicyResponse(p, s);
          if (n) setNodesData(n);
          setPolicySyncError(null);
        });
        return accepted ? p : null;
      } catch (ex) {
        if (coordinator.isLatestRead(readToken)) {
          setPolicySyncError(ex instanceof Error ? ex.message : String(ex));
        }
        return null;
      } finally {
        coordinator.settleRead(readToken);
        syncCoordinatorFlags();
      }
    },
    [applyPolicyResponse, syncCoordinatorFlags]
  );

  const runPolicyMutation: RunPolicyMutation = useCallback(
    async (fn, onSuccess) => {
      const coordinator = policyCoordinatorRef.current;
      if (coordinator.isBusy()) {
        return { started: false, busy: true };
      }
      if (coordinator.isDraftStale()) {
        return { started: false, draftStale: true };
      }
      setPolicyBusy(true);
      try {
        return await executeCoordinatedPolicyMutation(
          coordinator,
          fn,
          (val) => {
            setPolicySyncError(null);
            onSuccess?.(val);
          },
          () => {
            void refreshPolicyAndStatus();
          }
        );
      } finally {
        syncCoordinatorFlags();
      }
    },
    [refreshPolicyAndStatus, syncCoordinatorFlags]
  );

  const runRollbackMutation: RunRollbackMutation = useCallback(
    async (rollbackFn, opts) => {
      const coordinator = policyCoordinatorRef.current;
      if (coordinator.isBusy()) {
        return { started: false, busy: true, synced: false };
      }
      setPolicyBusy(true);
      try {
        const res = await executeCoordinatedRollback(coordinator, {
          rollbackFn,
          syncPolicyFn: async () => {
            const [p, s, n] = await Promise.all([
              api.getPolicy(),
              api.getStatus().catch(() => null),
              api.listNodes().catch(() => null),
            ]);
            return { policy: p, status: s, nodes: n };
          },
          applyPolicy: ({ policy: p, status: s, nodes: n }) => {
            applyPolicyResponse(p, s);
            if (n) setNodesData(n);
            setPolicySyncError(null);
          },
          onDeferredRefresh: () => {
            void refreshPolicyAndStatus();
          },
        });
        if (!res.synced && res.syncError) {
          setPolicySyncError(
            res.syncError instanceof Error ? res.syncError.message : String(res.syncError)
          );
        }
        if (res.started && res.synced) {
          opts?.onRollbackSynced?.(res.rollbackResult, res.rollbackError);
        }
        return res;
      } finally {
        syncCoordinatorFlags();
      }
    },
    [applyPolicyResponse, refreshPolicyAndStatus, syncCoordinatorFlags]
  );

  const refreshAll = useCallback(async () => {
    const coordinator = policyCoordinatorRef.current;
    const readToken = coordinator.beginRead();
    if (!readToken.eligible) {
      // Policy write is in flight; refresh non-policy metadata without clobbering policy/status.
      syncCoordinatorFlags();
      try {
        const [n, setup] = await Promise.all([api.listNodes(), api.getSetupStatus()]);
        setNodesData(n);
        setSetupStatus(setup);
      } catch {
        // ignore background metadata failure during active write
      }
      return;
    }
    setSyncingPolicy(coordinator.isSyncingRead());
    try {
      const [p, n, s, setup] = await Promise.all([
        api.getPolicy(),
        api.listNodes(),
        api.getStatus(),
        api.getSetupStatus(),
      ]);
      coordinator.acceptRead(readToken, () => {
        applyPolicyResponse(p, s);
        setPolicySyncError(null);
      });
      setNodesData(n);
      setSetupStatus(setup);
      setLoadErr("");
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      if (coordinator.isLatestRead(readToken)) {
        setPolicySyncError(msg);
      }
      setLoadErr((prev) => (hasPolicyDataRef.current ? prev : msg));
    } finally {
      coordinator.settleRead(readToken);
      setLoading(false);
      syncCoordinatorFlags();
    }
  }, [applyPolicyResponse, syncCoordinatorFlags]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const invalidateInventoryAndRefresh = useCallback(
    async (opts?: { includeNodes?: boolean }) => {
      const coordinator = policyCoordinatorRef.current;
      coordinator.markOptionsStale();
      setDetourOptionsStale(true);
      setPolicySyncError(null);
      await refreshPolicyAndStatus(opts);
    },
    [refreshPolicyAndStatus]
  );

  const refreshNodesPreviewOnly = useCallback(async () => {
    const n = await api.listNodes();
    setNodesData(n);
  }, []);

  const refreshNodesOnly = useCallback(async () => {
    const coordinator = policyCoordinatorRef.current;
    coordinator.markOptionsStale();
    setDetourOptionsStale(true);
    setPolicySyncError(null);
    const [n] = await Promise.all([
      api.listNodes(),
      refreshPolicyAndStatus(),
    ]);
    setNodesData(n);
  }, [refreshPolicyAndStatus]);

  const handlePolicyUpdated = useCallback(
    (next: PolicyResponse) => {
      applyPolicyResponse(next);
    },
    [applyPolicyResponse]
  );

  const handleNodesUpdated = useCallback(
    (next: NodesResponse) => {
      setNodesData(next);
      void invalidateInventoryAndRefresh();
    },
    [invalidateInventoryAndRefresh]
  );

  const handleWizardInventoryChanged = useCallback(() => {
    void invalidateInventoryAndRefresh({ includeNodes: true });
  }, [invalidateInventoryAndRefresh]);

  const jumpToRuleWithDomain = useCallback(
    (domain: string) => {
      navigate({ tab: "rules", domain });
    },
    [navigate]
  );

  const handleFeaturesRefreshed = useCallback((latest: FeatureFlags) => {
    setStatus((prev) => (prev ? { ...prev, features: { ...prev.features, ...latest } } : prev));
  }, []);

  const dirty = status?.dirty ?? policyData?.dirty ?? false;
  const hasLive = status?.has_live ?? policyData?.has_live ?? false;
  const appVersionRaw = status?.app_version?.trim() || "";
  const appVersionLabel = displayVer(appVersionRaw);
  const conflictCount = policyData?.conflicts?.length ?? 0;
  const showDirtyBanner = dirty && tab !== "publish" && tab !== "settings";
  const showWizard = !loading && !loadErr && (showWizardManual || Boolean(setupStatus?.needs_setup));
  const routeTraceEnabled =
    status?.features?.deployment_mode !== "client_only" &&
    status?.features?.nexttrace_available === true;
  const modeControl = useRuntimeMode(
    !showWizard && !loading && !loadErr &&
      status?.features?.deployment_mode !== "client_only" &&
      status?.features?.gateway_configured !== false,
    tab === "overview" || onDashboard
  );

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
    if (loading || showWizard || onDashboard) {
      asideSizeRef.current = null;
      setNavIndicator((prev) => (prev.ready ? { ...prev, ready: false, animate: false } : prev));
      setHoverIndicator((prev) => (prev.visible ? { ...prev, visible: false } : prev));
      return;
    }
    measureNavIndicator(true);
  }, [tab, loading, showWizard, onDashboard, measureNavIndicator]);

  useEffect(() => {
    if (loading || showWizard || onDashboard) return;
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
  }, [loading, showWizard, onDashboard, measureNavIndicator]);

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

  const mobileNavIndex = NAV_ITEMS.findIndex((item) => item.id === tab);

  const panelView = resolveStartupViewState({
    loading,
    error: loadErr,
    delayedLoadingVisible: showPanelLoading,
  });

  if (!showWizard && onDashboard) {
    const activeDashboardTheme = dashboardTheme ?? "dark";
    return (
      <React.Suspense
        fallback={
          <div
            className="min-h-screen"
            data-dashboard-theme={activeDashboardTheme}
            style={{
              background: DASHBOARD_BG_SURFACES[activeDashboardTheme],
              backgroundColor:
                activeDashboardTheme === "light"
                  ? THEME_BG_COLORS.dashboardLight
                  : THEME_BG_COLORS.dashboardDark,
            }}
          />
        }
      >
        <Dashboard onExit={() => navigateTab("overview")} />
      </React.Suspense>
    );
  }

  if (panelView === "blank") {
    return <div className="min-h-screen pg-app-shell" aria-busy="true" />;
  }

  if (panelView === "loading") {
    return (
      <main className="min-h-screen grid place-items-center p-6 pg-app-shell">
        <div
          className={resolvePanelLoadingCardClassName(initialLoadingVisible)}
          style={{ color: "var(--text-secondary)" }}
        >
          正在加载网关控制与策略数据...
        </div>
      </main>
    );
  }

  return showWizard ? (
    <SetupWizard
      onLogout={onLogout}
      reopenMode={showWizardManual && !setupStatus?.needs_setup}
      onInventoryChanged={handleWizardInventoryChanged}
      onCompleted={async () => {
        setShowWizardManual(false);
        await refreshAll();
      }}
      onCancel={() => setShowWizardManual(false)}
    />
  ) : (
    <div className="min-h-screen flex flex-col pg-app-shell">
      <Topbar
        modeControl={modeControl}
        onLogout={onLogout}
        dirty={dirty}
        hasLive={hasLive}
        liveShortSha={status?.live?.short_sha}
        dark={dark}
        routeTraceEnabled={routeTraceEnabled}
        onToggleTheme={onToggleTheme}
        onJumpQuickAdd={jumpToRuleWithDomain}
        onGoDashboard={() => navigateTab("dashboard")}
        onGoPublish={() => navigateTab("publish")}
        onGoSettings={() => navigateTab("settings")}
        onOpenGuide={() => {
          setGuideInitialTab("topology");
          setGuideOpen(true);
        }}
      />

      <NetworkingGuideModal
        open={guideOpen}
        gatewayNetwork={status?.gateway_network}
        onClose={() => setGuideOpen(false)}
        deploymentMode={status?.features?.deployment_mode}
        embeddedGateway={status?.embedded_gateway ?? status?.features?.embedded_gateway}
        subBaseUrl={status?.features?.sub_base_url}
        dnsProvider={guideDnsProvider(status?.features)}
        aghConfigured={status?.features?.agh_configured}
        initialTab={guideInitialTab}
      />

      <div className="flex flex-1 min-h-0">
        {/* Desktop Sidebar */}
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
                onClick={() => navigateTab(item.id)}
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
              onClick={() => navigateTab("settings")}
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
                onClick={() => navigateTab("settings")}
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

        {/* Main View */}
        <main
          className={`flex-1 min-w-0 p-3.5 sm:p-4 md:p-7 overflow-y-auto ${
            showDirtyBanner ? "pb-36 md:pb-20" : "pb-24 md:pb-12"
          }`}
        >
          <div className="max-w-6xl mx-auto">
            {loadErr ? (
              <div
                className="pp-card p-6 space-y-3"
                style={{ borderColor: "var(--critical)", color: "var(--critical-ink)" }}
              >
                <div className="font-semibold">连接后端 API 失败</div>
                <div className="text-xs mono">{loadErr}</div>
                <div className="flex gap-2 flex-wrap">
                  <button className="pp-btn" onClick={() => void refreshAll()}>
                    重试
                  </button>
                  <button
                    className="pp-btn pp-btn-primary"
                    onClick={() => {
                      setGuideInitialTab("rescue");
                      setGuideOpen(true);
                    }}
                  >
                    组网与离线排障手册
                  </button>
                </div>
              </div>
            ) : (
              <>
                {draftStale && (
                  <div
                    className="mb-3 px-3.5 py-2.5 rounded-xl flex flex-wrap items-center justify-between gap-2 text-xs"
                    style={{
                      background: "var(--warning-soft)",
                      border: "1px solid var(--warning)",
                      color: "var(--warning-ink)",
                    }}
                  >
                    <span className="font-medium">
                      策略草稿同步状态已过期，已暂缓写入以避免覆盖最新草稿
                      {policySyncError ? `（${policySyncError}）` : ""}，请重新同步后再继续编辑。
                    </span>
                    <button
                      type="button"
                      className="pp-btn !py-1 !px-2.5 text-xs shrink-0"
                      disabled={syncingPolicy || policyBusy}
                      onClick={() => void refreshPolicyAndStatus({ includeNodes: true })}
                    >
                      {syncingPolicy ? "同步中..." : "重新同步策略"}
                    </button>
                  </div>
                )}
                <div key={tab} className="pg-page-enter">
                {tab === "overview" && (
                  <Overview
                    modeControl={modeControl}
                    features={status?.features}
                    onFeaturesRefreshed={handleFeaturesRefreshed}
                    onGoConnections={() => navigateTab("connections")}
                    onGoScenes={() => navigateTab("scenes")}
                    onGoDns={() => navigateTab("dns")}
                    onGoSettings={() => navigateTab("settings")}
                    onGoPublish={() => navigateTab("publish")}
                    onGoVpsConfig={(openModal) => {
                      if (openModal) setAutoOpenVpsModal(true);
                      navigate({ tab: "nodes", nodesTab: "manual" });
                    }}
                  />
                )}
                {tab === "traffic" && (
                  <TrafficDashboard
                    features={status?.features}
                    onAddRule={jumpToRuleWithDomain}
                    onGoOverview={() => navigateTab("overview")}
                  />
                )}
                {tab === "connections" && <Connections key={route.q} initialSearch={route.q} onAddRule={jumpToRuleWithDomain} />}
                {tab === "devices" && (onLogout ? (
                  <DevicesCenter onConnections={(ip) => navigate({ tab: "connections", q: ip })} />
                ) : (
                  <div className="pp-card p-5 text-sm">请先配置管理员令牌并登录，再使用设备中心。</div>
                ))}
                {tab === "dns" && (
                  <DnsManager
                    onAddRule={jumpToRuleWithDomain}
                    policyData={policyData}
                    onPolicyUpdated={handlePolicyUpdated}
                    policyBusy={policyBusy || draftStale}
                    runPolicyMutation={runPolicyMutation}
                    activeTab={route.dnsTab}
                    onTabChange={(nextDnsTab) =>
                      navigate({ tab: "dns", dnsTab: nextDnsTab === "querylog" ? undefined : nextDnsTab })
                    }
                    onGoSettings={() => navigateTab("settings")}
                  />
                )}
                {tab === "rules" && policyData && (
                  <RulesWorkbench
                    data={policyData}
                    onUpdated={handlePolicyUpdated}
                    policyBusy={policyBusy}
                    draftStale={draftStale}
                    detourOptionsStale={detourOptionsStale}
                    syncingPolicy={syncingPolicy}
                    policySyncError={policySyncError}
                    onRetryPolicySync={() => void refreshPolicyAndStatus({ includeNodes: true })}
                    runPolicyMutation={runPolicyMutation}
                    initialDomain={route.domain}
                    targetFilter={route.rulesTarget}
                    onClearTargetFilter={() =>
                      navigate({ tab: "rules", domain: route.domain }, { replace: true })
                    }
                    viewMode={route.rulesView}
                    onViewModeChange={(nextView) =>
                      navigate({ tab: "rules", rulesView: nextView === "visual" ? undefined : nextView })
                    }
                  />
                )}
                {tab === "scenes" && policyData && nodesData && (
                  <ScenesRegions
                    policyData={policyData}
                    nodesData={nodesData}
                    onPolicyUpdated={handlePolicyUpdated}
                    onRefreshNodes={refreshNodesPreviewOnly}
                    policyBusy={policyBusy || draftStale}
                    runPolicyMutation={runPolicyMutation}
                    onViewGroupRules={(groupName) => navigate({ tab: "rules", rulesTarget: groupName })}
                  />
                )}
                {tab === "nodes" && nodesData && (
                  <NodesManager
                    data={nodesData}
                    features={status?.features}
                    onUpdated={handleNodesUpdated}
                    onRefreshNodes={refreshNodesOnly}
                    activeTab={route.nodesTab}
                    onTabChange={(nextNodesTab) => navigate({ tab: "nodes", nodesTab: nextNodesTab })}
                    autoOpenVpsModal={autoOpenVpsModal}
                    onConsumedVpsModal={() => setAutoOpenVpsModal(false)}
                    onGoSettings={() => navigateTab("settings")}
                  />
                )}
                {tab === "publish" && status && (
                  <PublishHistory
                    status={status}
                    policyRevision={policyRevision}
                    onRefreshAll={refreshAll}
                    policyBusy={policyBusy}
                    draftStale={draftStale}
                    runPolicyMutation={runPolicyMutation}
                    runRollbackMutation={runRollbackMutation}
                    onPolicyUpdated={handlePolicyUpdated}
                  />
                )}
                {tab === "settings" && (
                  <SystemSettings
                    admin={Boolean(onLogout)}
                    onLogoutAll={onLogoutAll}
                    onSettingsChanged={refreshAll}
                    onOpenWizard={() => setShowWizardManual(true)}
                    onGoPublish={() => navigateTab("publish")}
                    onOpenGuide={(targetTab) => {
                      setGuideInitialTab(targetTab || "topology");
                      setGuideOpen(true);
                    }}
                    policyDevices={policyData?.policy?.devices}
                  />
                )}
                </div>
              </>
            )}
          </div>
        </main>
      </div>

      {/* Sticky Dirty-Draft Banner (shown whenever draft has unpublished edits outside Publish page) */}
      {showDirtyBanner && (
        <div
          className="fixed bottom-16 left-3 right-3 md:bottom-5 md:left-auto md:right-6 z-20 flex items-center justify-between gap-3 px-4 py-2.5 rounded-xl shadow-lg text-xs pg-glass-bar pg-page-enter"
          style={{
            border: "1px solid var(--warning)",
            boxShadow: "0 10px 28px rgba(0,0,0,0.22), inset 0 1px 0 var(--glass-rim)",
          }}
        >
          <div className="flex items-center gap-2 min-w-0">
            <span className="w-2.5 h-2.5 rounded-full shrink-0" style={{ background: "var(--warning)" }} />
            <span className="font-medium truncate">草稿有未发布改动</span>
          </div>
          <button
            className="pp-btn pp-btn-primary !py-1.5 !px-3 text-xs shrink-0"
            onClick={() => navigateTab("publish")}
          >
            去预演并发布 <ArrowRight size={13} />
          </button>
        </div>
      )}

      {/* Mobile Bottom Navigation */}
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
              onClick={() => navigateTab(item.id)}
              className="flex flex-col items-center justify-center gap-0.5 text-[10px] px-0.5 cursor-pointer relative transition-colors duration-150"
              style={{ color: active ? "var(--accent)" : "var(--text-secondary)", fontWeight: active ? 600 : 400 }}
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
    </div>
  );
}

export default App;
