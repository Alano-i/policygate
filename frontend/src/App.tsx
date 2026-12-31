import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { api, subscribeAuthChanges, type AuthStatus } from "./api/client";
import { guideDnsProvider } from "./utils/networkingGuideData";
import { DirtyDraftBanner } from "./components/DirtyDraftBanner";
import { LoginView } from "./components/LoginView";
import { MobileBottomNav } from "./components/MobileBottomNav";
import { NetworkingGuideModal, type GuideTabId } from "./components/NetworkingGuideModal";
import { SetupWizard } from "./components/SetupWizard";
import { Sidebar } from "./components/Sidebar";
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
  createMainEntranceState,
  DASHBOARD_BG_SURFACES,
  LOADING_REVEAL_DELAY_MS,
  persistAppTheme,
  readDashboardTheme,
  readInitialDarkTheme,
  resolveMainContentClassName,
  resolveMainEntranceAnimation,
  resolvePanelLoadingCardClassName,
  resolveStartupViewState,
  syncDashboardDocumentTheme,
  syncPanelDocumentTheme,
  THEME_BG_COLORS,
} from "./utils/startup";
import {
  awaitPrewarmWithinBudget,
  canApplyRuntimePrewarm,
  resolveInitialRuntimePrewarmKind,
  RUNTIME_PREWARM_WAIT_MS,
  type InitialOverviewHandoff,
} from "./utils/runtimePrewarm";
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
      return <main className="min-h-screen pg-viewport-shell pg-app-shell" aria-busy="true" />;
    }
    return (
      <main className="min-h-screen pg-viewport-shell grid place-items-center p-6 pg-app-shell">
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
      <LoginView
        dark={dark}
        busy={busy}
        error={error}
        loginGuideOpen={loginGuideOpen}
        onToggleTheme={toggleTheme}
        onSubmitToken={async (token) => {
          setBusy(true);
          setError("");
          try {
            const status = await api.login(token);
            if (!status.authenticated) setError("登录失败，请检查浏览器是否允许 Cookie");
            setAuth(status);
          } catch (ex) {
            setError(ex instanceof Error ? ex.message : "登录失败");
          } finally {
            setBusy(false);
          }
        }}
        onOpenGuide={() => setLoginGuideOpen(true)}
        onCloseGuide={() => setLoginGuideOpen(false)}
      />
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
  const [mobileTraceOpenSeq, setMobileTraceOpenSeq] = useState(0);
  const [loading, setLoading] = useState(true);
  const [loadErr, setLoadErr] = useState("");
  const showPanelLoading = useDelayedLoading(
    loading && !loadErr,
    LOADING_REVEAL_DELAY_MS,
    initialLoadingVisible
  );
  const [autoOpenVpsModal, setAutoOpenVpsModal] = useState(false);
  const [initialOverviewHandoff, setInitialOverviewHandoff] = useState<InitialOverviewHandoff | null>(null);
  const policyCoordinatorRef = useRef(createPolicyMutationCoordinator());
  const hasPolicyDataRef = useRef(false);
  const panelMountedRef = useRef(true);
  const tabRef = useRef(tab);
  tabRef.current = tab;
  const showWizardManualRef = useRef(showWizardManual);
  showWizardManualRef.current = showWizardManual;
  const mainEntranceRef = useRef(createMainEntranceState());
  const overviewHandoffIdRef = useRef(0);
  const [policyRevision, setPolicyRevision] = useState(0);
  const [policyBusy, setPolicyBusy] = useState(false);
  const [draftStale, setDraftStale] = useState(false);
  const [detourOptionsStale, setDetourOptionsStale] = useState(false);
  const [syncingPolicy, setSyncingPolicy] = useState(false);
  const [policySyncError, setPolicySyncError] = useState<string | null>(null);

  useEffect(() => {
    panelMountedRef.current = true;
    return () => {
      panelMountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (tab !== "overview" && initialOverviewHandoff !== null) {
      setInitialOverviewHandoff(null);
    }
  }, [tab, initialOverviewHandoff]);

  const showWizard = !loading && !loadErr && (showWizardManual || Boolean(setupStatus?.needs_setup));
  const modeControl = useRuntimeMode(
    !showWizard && !loading && !loadErr &&
      status?.features?.deployment_mode !== "client_only" &&
      status?.features?.gateway_configured !== false,
    tab === "overview" || onDashboard
  );
  const { prewarmOverview, prewarmMode, cancelPrewarm } = modeControl;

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

    const isInitialLoad = !hasPolicyDataRef.current;
    const prewarmKind = isInitialLoad ? resolveInitialRuntimePrewarmKind(tabRef.current) : "none";
    const overviewPrewarmPromise = prewarmKind === "overview" ? prewarmOverview() : null;
    const modePrewarmPromise = prewarmKind === "mode" ? prewarmMode() : null;
    if (overviewPrewarmPromise) {
      void overviewPrewarmPromise.catch(() => {});
    }

    try {
      const [p, n, s, setup] = await Promise.all([
        api.getPolicy(),
        api.listNodes(),
        api.getStatus(),
        api.getSetupStatus(),
      ]);

      const prewarmAllowed =
        prewarmKind !== "none" &&
        canApplyRuntimePrewarm({
          needsSetup: setup?.needs_setup,
          deploymentMode: s?.features?.deployment_mode,
          gatewayConfigured: s?.features?.gateway_configured,
          showWizardManual: showWizardManualRef.current,
        });

      let nextOverviewHandoff: InitialOverviewHandoff | null = null;
      if (prewarmKind !== "none" && !prewarmAllowed) {
        cancelPrewarm();
      } else if (overviewPrewarmPromise) {
        const waited = await awaitPrewarmWithinBudget(
          overviewPrewarmPromise,
          RUNTIME_PREWARM_WAIT_MS
        );
        if (tabRef.current === "overview") {
          const handoffId = ++overviewHandoffIdRef.current;
          if (waited.status === "ok") {
            nextOverviewHandoff = { id: handoffId, status: "ready", data: waited.value };
          } else if (waited.status === "error") {
            nextOverviewHandoff = { id: handoffId, status: "error", error: waited.error };
          } else {
            nextOverviewHandoff = {
              id: handoffId,
              status: "pending",
              promise: overviewPrewarmPromise,
            };
          }
        } else if (tabRef.current === "dashboard") {
          cancelPrewarm();
        }
      } else if (modePrewarmPromise) {
        if (tabRef.current === "dashboard") {
          cancelPrewarm();
        } else {
          await awaitPrewarmWithinBudget(modePrewarmPromise, RUNTIME_PREWARM_WAIT_MS);
        }
      }

      if (!panelMountedRef.current) return;

      coordinator.acceptRead(readToken, () => {
        applyPolicyResponse(p, s);
        setPolicySyncError(null);
      });
      setNodesData(n);
      setSetupStatus(setup);
      setInitialOverviewHandoff(nextOverviewHandoff);
      setLoadErr("");
    } catch (ex) {
      if (prewarmKind !== "none") {
        cancelPrewarm();
      }
      if (!panelMountedRef.current) return;
      const msg = ex instanceof Error ? ex.message : String(ex);
      if (coordinator.isLatestRead(readToken)) {
        setPolicySyncError(msg);
      }
      setLoadErr((prev) => (hasPolicyDataRef.current ? prev : msg));
    } finally {
      coordinator.settleRead(readToken);
      if (panelMountedRef.current) {
        setLoading(false);
        syncCoordinatorFlags();
      }
    }
  }, [applyPolicyResponse, cancelPrewarm, prewarmMode, prewarmOverview, syncCoordinatorFlags]);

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
  const routeTraceEnabled =
    status?.features?.deployment_mode !== "client_only" &&
    status?.features?.nexttrace_available === true;
  const mainShellVisible = !showWizard && !loading && !loadErr && !onDashboard;
  const animateMainEntrance = resolveMainEntranceAnimation(
    mainEntranceRef.current,
    tab,
    mainShellVisible
  );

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
            className="min-h-screen pg-viewport-shell"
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
    return <div className="min-h-screen pg-viewport-shell pg-app-shell" aria-busy="true" />;
  }

  if (panelView === "loading") {
    return (
      <main className="min-h-screen pg-viewport-shell grid place-items-center p-6 pg-app-shell">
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
    <div className="min-h-screen pg-viewport-shell flex flex-col pg-app-shell">
      <Topbar
        modeControl={modeControl}
        onLogout={onLogout}
        dirty={dirty}
        hasLive={hasLive}
        liveShortSha={status?.live?.short_sha}
        dark={dark}
        routeTraceEnabled={routeTraceEnabled}
        mobileActionsInBottomNav
        externalTraceOpenKey={mobileTraceOpenSeq}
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
        <Sidebar
          tab={tab}
          conflictCount={conflictCount}
          dirty={dirty}
          hasLive={hasLive}
          appVersionRaw={appVersionRaw}
          appVersionLabel={appVersionLabel}
          onNavigateTab={navigateTab}
        />

        {/* Main View */}
        <main
          className={`flex-1 min-w-0 p-3.5 sm:p-4 md:p-6 xl:px-8 2xl:px-10 overflow-y-auto overflow-x-clip ${
            showDirtyBanner ? "pg-main-mobile-pad-dirty md:pb-20" : "pg-main-mobile-pad md:pb-12"
          }`}
        >
          <div className="w-full max-w-[2400px] mx-auto">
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
                <div key={tab} className={resolveMainContentClassName(animateMainEntrance)}>
                {tab === "overview" && (
                  <Overview
                    modeControl={modeControl}
                    animateEntrance={animateMainEntrance}
                    initialOverviewHandoff={initialOverviewHandoff}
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
      {showDirtyBanner && <DirtyDraftBanner onGoPublish={() => navigateTab("publish")} />}

      {/* Mobile Bottom Navigation */}
      <MobileBottomNav
        tab={tab}
        conflictCount={conflictCount}
        dirty={dirty}
        hasLive={hasLive}
        routeTraceEnabled={routeTraceEnabled}
        onNavigateTab={navigateTab}
        onGoDashboard={() => navigateTab("dashboard")}
        onOpenGuide={() => {
          setGuideInitialTab("topology");
          setGuideOpen(true);
        }}
        onOpenTrace={() => setMobileTraceOpenSeq((prev) => prev + 1)}
        onLogout={onLogout}
      />
    </div>
  );
}

export default App;
