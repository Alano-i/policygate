import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  ArrowRight,
  Globe2,
  Network,
  Rocket,
  Route,
  Server,
  Settings,
  Shield,
  TrendingUp,
} from "lucide-react";
import { api, type AuthStatus } from "./api/client";
import { SetupWizard } from "./components/SetupWizard";
import { ToastProvider } from "./components/ToastProvider";
import { Topbar } from "./components/Topbar";
import { Connections } from "./pages/Connections";
import { DnsManager } from "./pages/DnsManager";
import { NodesManager } from "./pages/NodesManager";
import { Overview } from "./pages/Overview";
import { PublishHistory } from "./pages/PublishHistory";
import { RulesWorkbench } from "./pages/RulesWorkbench";
import { ScenesRegions } from "./pages/ScenesRegions";
import { SystemSettings } from "./pages/SystemSettings";
import { TrafficDashboard } from "./pages/TrafficDashboard";
import type { NodesResponse, PolicyResponse, SetupStatusResponse, SystemStatus } from "./types";
import {
  createBrowserRouter,
  parseRoute,
  type RouteState,
  type TabId,
} from "./utils/router";

const NAV_ITEMS: { id: TabId; label: string; shortLabel: string; icon: React.ReactNode }[] = [
  { id: "overview", label: "实时总览", shortLabel: "总览", icon: <Activity size={16} /> },
  { id: "traffic", label: "流量大盘", shortLabel: "流量", icon: <TrendingUp size={16} /> },
  { id: "connections", label: "实时连接", shortLabel: "连接", icon: <Network size={16} /> },
  { id: "dns", label: "DNS 管理", shortLabel: "DNS", icon: <Shield size={16} /> },
  { id: "rules", label: "路由规则工作台", shortLabel: "规则", icon: <Route size={16} /> },
  { id: "scenes", label: "场景与地区", shortLabel: "场景", icon: <Globe2 size={16} /> },
  { id: "nodes", label: "节点与订阅", shortLabel: "节点", icon: <Server size={16} /> },
  { id: "publish", label: "预演与发布", shortLabel: "发布", icon: <Rocket size={16} /> },
];

export function App() {
  const [auth, setAuth] = useState<AuthStatus | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    const lock = () => setAuth({ auth_required: true, authenticated: false });
    window.addEventListener("policygate:unauthorized", lock);
    api.authStatus().then((status) => {
      if (active) setAuth(status);
    }).catch(() => { if (active) setError("无法获取登录状态"); });
    return () => {
      active = false;
      window.removeEventListener("policygate:unauthorized", lock);
    };
  }, []);

  if (!auth) return (
    <main className="p-8 text-center text-sm">
      {error || "正在连接 PolicyGate…"}
      {error && <button className="pp-btn ml-3" onClick={() => location.reload()}>重试</button>}
    </main>
  );

  if (auth.auth_required && !auth.authenticated) return (
    <main className="min-h-screen grid place-items-center p-6" style={{ background: "var(--bg)" }}>
      <form className="pp-card p-8 space-y-5 w-full max-w-sm" onSubmit={async (event) => {
        event.preventDefault();
        const form = event.currentTarget;
        setBusy(true);
        setError("");
        try {
          await api.login(String(new FormData(form).get("token")));
          form.reset();
          const status = await api.authStatus();
          if (!status.authenticated) setError("登录失败，请检查浏览器是否允许 Cookie");
          setAuth(status);
        } catch (ex) {
          setError(ex instanceof Error ? ex.message : "登录失败");
        } finally {
          setBusy(false);
        }
      }}>
        <h1 className="flex gap-2 items-center font-semibold text-xl"><Shield size={22} /> PolicyGate</h1>
        <label className="block text-sm">管理令牌
          <input name="token" className="pp-input mt-2 w-full" type="password" required autoComplete="current-password" />
        </label>
        {error && <p role="alert" className="text-sm" style={{ color: "var(--critical-ink)" }}>{error}</p>}
        <button className="pp-btn pp-btn-primary w-full" disabled={busy}>{busy ? "正在登录…" : "登录"}</button>
      </form>
    </main>
  );

  return <Panel onLogout={auth.auth_required ? async () => {
    try {
      await api.logout();
      setAuth({ auth_required: true, authenticated: false });
    } catch {
      window.alert("退出登录失败，请检查网络后重试");
    }
  } : undefined} />;
}

function Panel({ onLogout }: { onLogout?: () => void }) {
  const router = useMemo(() => createBrowserRouter(window), []);
  const [route, setRoute] = useState<RouteState>(
    () => parseRoute(window.location.pathname, window.location.search).route
  );
  const tab = route.tab;
  const [dark, setDark] = useState<boolean>(() => {
    const saved = localStorage.getItem("pp-theme");
    if (saved === "dark" || saved === "light") return saved === "dark";
    return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
  });

  const [policyData, setPolicyData] = useState<PolicyResponse | null>(null);
  const [nodesData, setNodesData] = useState<NodesResponse | null>(null);
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [setupStatus, setSetupStatus] = useState<SetupStatusResponse | null>(null);
  const [showWizardManual, setShowWizardManual] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadErr, setLoadErr] = useState("");
  const [autoOpenVpsModal, setAutoOpenVpsModal] = useState(false);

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

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    localStorage.setItem("pp-theme", dark ? "dark" : "light");
  }, [dark]);

  const refreshAll = useCallback(async () => {
    try {
      const [p, n, s, setup] = await Promise.all([
        api.getPolicy(),
        api.listNodes(),
        api.getStatus(),
        api.getSetupStatus(),
      ]);
      setPolicyData(p);
      setNodesData(n);
      setStatus(s);
      setSetupStatus(setup);
      setLoadErr("");
    } catch (ex) {
      setLoadErr(ex instanceof Error ? ex.message : String(ex));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const refreshNodesOnly = useCallback(async () => {
    const [n, s] = await Promise.all([api.listNodes(), api.getStatus()]);
    setNodesData(n);
    setStatus(s);
  }, []);

  const handlePolicyUpdated = (next: PolicyResponse) => {
    setPolicyData(next);
    setStatus((prev) => (prev ? { ...prev, dirty: next.dirty, has_live: next.has_live } : prev));
  };

  const handleNodesUpdated = (next: NodesResponse) => {
    setNodesData(next);
    void api
      .getStatus()
      .then(setStatus)
      .catch(() => {});
  };

  const jumpToRuleWithDomain = useCallback(
    (domain: string) => {
      navigate({ tab: "rules", domain });
    },
    [navigate]
  );

  const dirty = status?.dirty ?? policyData?.dirty ?? false;
  const hasLive = status?.has_live ?? policyData?.has_live ?? false;
  const conflictCount = policyData?.conflicts?.length ?? 0;
  const showDirtyBanner = dirty && tab !== "publish" && tab !== "settings";
  const showWizard = !loading && !loadErr && (showWizardManual || Boolean(setupStatus?.needs_setup));

  return (
    <ToastProvider>
    {showWizard ? (
      <SetupWizard
        onLogout={onLogout}
        reopenMode={showWizardManual && !setupStatus?.needs_setup}
        onCompleted={async () => {
          setShowWizardManual(false);
          await refreshAll();
        }}
        onCancel={() => setShowWizardManual(false)}
      />
    ) : (
    <div className="min-h-screen flex flex-col" style={{ background: "var(--bg)", color: "var(--text-primary)" }}>
      <Topbar
        onLogout={onLogout}
        dirty={dirty}
        hasLive={hasLive}
        liveShortSha={status?.live?.short_sha}
        dark={dark}
        hideQuickSearch={tab === "rules"}
        onToggleTheme={() => setDark((d) => !d)}
        onJumpQuickAdd={jumpToRuleWithDomain}
        onGoPublish={() => navigateTab("publish")}
        onGoSettings={() => navigateTab("settings")}
      />

      <div className="flex flex-1 min-h-0">
        {/* Desktop Sidebar */}
        <aside
          className="hidden md:flex flex-col w-56 shrink-0 p-3 gap-1 sticky top-14 h-[calc(100vh-3.5rem)] overflow-y-auto self-start"
          style={{ background: "var(--surface-1)", borderRight: "1px solid var(--border)" }}
        >
          {NAV_ITEMS.map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => navigateTab(item.id)}
                className="flex items-center gap-2.5 px-3 py-2 rounded-lg text-[13px] cursor-pointer text-left transition"
                style={{
                  background: active ? "var(--accent-soft)" : "transparent",
                  color: active ? "var(--accent)" : "var(--text-secondary)",
                  fontWeight: active ? 600 : 400,
                }}
              >
                {item.icon}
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

          <div className="mt-auto pt-3 space-y-2" style={{ borderTop: "1px solid var(--border)" }}>
            <button
              type="button"
              onClick={() => navigateTab("settings")}
              className="flex items-center gap-2.5 w-full px-3 py-2 rounded-lg text-[13px] cursor-pointer text-left transition"
              style={{
                background: tab === "settings" ? "var(--accent-soft)" : "transparent",
                color: tab === "settings" ? "var(--accent)" : "var(--text-secondary)",
                fontWeight: tab === "settings" ? 600 : 400,
              }}
            >
              <Settings size={16} />
              <span className="flex-1">系统设置</span>
            </button>
          </div>
        </aside>

        {/* Main View */}
        <main
          className={`flex-1 min-w-0 p-3.5 sm:p-4 md:p-7 overflow-y-auto ${
            showDirtyBanner ? "pb-36 md:pb-20" : "pb-24 md:pb-12"
          }`}
        >
          <div className="max-w-6xl mx-auto">
            {loading ? (
              <div className="pp-card p-8 text-center text-sm" style={{ color: "var(--text-secondary)" }}>
                正在加载代理控制与策略数据...
              </div>
            ) : loadErr ? (
              <div
                className="pp-card p-6 space-y-3"
                style={{ borderColor: "var(--critical)", color: "var(--critical-ink)" }}
              >
                <div className="font-semibold">连接后端 API 失败</div>
                <div className="text-xs mono">{loadErr}</div>
                <button className="pp-btn" onClick={() => void refreshAll()}>
                  重试
                </button>
              </div>
            ) : (
              <>
                {tab === "overview" && (
                  <Overview
                    features={status?.features}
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
                {tab === "connections" && <Connections onAddRule={jumpToRuleWithDomain} />}
                {tab === "dns" && (
                  <DnsManager
                    onAddRule={jumpToRuleWithDomain}
                    policyData={policyData}
                    onPolicyUpdated={handlePolicyUpdated}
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
                    initialDomain={route.domain}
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
                    onRefreshNodes={refreshNodesOnly}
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
                  <PublishHistory status={status} onRefreshAll={refreshAll} />
                )}
                {tab === "settings" && (
                  <SystemSettings
                    onSettingsChanged={refreshAll}
                    onOpenWizard={() => setShowWizardManual(true)}
                    onGoPublish={() => navigateTab("publish")}
                    policyDevices={policyData?.policy?.devices}
                  />
                )}
              </>
            )}
          </div>
        </main>
      </div>

      {/* Sticky Dirty-Draft Banner (shown whenever draft has unpublished edits outside Publish page) */}
      {showDirtyBanner && (
        <div
          className="fixed bottom-16 left-3 right-3 md:bottom-5 md:left-auto md:right-6 z-20 flex items-center justify-between gap-3 px-4 py-2.5 rounded-xl shadow-lg text-xs"
          style={{
            background: "var(--surface-1)",
            border: "1px solid var(--warning)",
            boxShadow: "0 8px 24px rgba(0,0,0,0.16)",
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
        className="md:hidden fixed bottom-0 left-0 right-0 z-30 grid grid-cols-8 h-14"
        style={{ background: "var(--surface-1)", borderTop: "1px solid var(--border)" }}
      >
        {NAV_ITEMS.map((item) => {
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => navigateTab(item.id)}
              className="flex flex-col items-center justify-center gap-0.5 text-[10px] px-0.5 cursor-pointer relative"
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
    )}
    </ToastProvider>
  );
}

export default App;
