import { GuardProvider, Skeleton, useNavigation, ViewBoundary } from "./components/Guards";
import React, { useRef, Suspense, lazy, useCallback, useEffect, useState } from "react";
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
import { ToastProvider } from "./components/ToastProvider";
import { Topbar } from "./components/Topbar";
import { Overview } from "./pages/Overview";
import type { NodesResponse, PolicyResponse, SetupStatusResponse, SystemStatus } from "./types";

const SetupWizard = lazy(() => import("./components/SetupWizard").then(module => ({ default: module.SetupWizard })));
const Connections = lazy(() => import("./pages/Connections").then(module => ({ default: module.Connections })));
const DnsManager = lazy(() => import("./pages/DnsManager").then(module => ({ default: module.DnsManager })));
const NodesManager = lazy(() => import("./pages/NodesManager").then(module => ({ default: module.NodesManager })));
const PublishHistory = lazy(() => import("./pages/PublishHistory").then(module => ({ default: module.PublishHistory })));
const RulesWorkbench = lazy(() => import("./pages/RulesWorkbench").then(module => ({ default: module.RulesWorkbench })));
const ScenesRegions = lazy(() => import("./pages/ScenesRegions").then(module => ({ default: module.ScenesRegions })));
const SystemSettings = lazy(() => import("./pages/SystemSettings").then(module => ({ default: module.SystemSettings })));
const TrafficDashboard = lazy(() => import("./pages/TrafficDashboard").then(module => ({ default: module.TrafficDashboard })));

type TabId =
  | "overview"
  | "traffic"
  | "connections"
  | "dns"
  | "rules"
  | "scenes"
  | "nodes"
  | "publish"
  | "settings";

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
    const lock = () => {
      setError("会话已过期，请重新登录");
      setAuth({ auth_required: true, authenticated: false });
    };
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

  return <Panel logoutBusy={busy} logoutError={error} onLogout={auth.auth_required ? async () => {
    try {
      setBusy(true);
      setError("");
      await api.logout();
      setAuth({ auth_required: true, authenticated: false });
    } catch {
      setError("退出登录失败，请检查网络后重试");
    } finally {
      setBusy(false);
    }
  } : undefined} />;
}

function Panel({ onLogout: logout, logoutBusy, logoutError }: {
  onLogout?: () => void; logoutBusy: boolean; logoutError: string;
}) {
  const [tab, changeTab] = useState<TabId>("overview");
  const { guards, allow } = useNavigation();
  const onLogout = logout && (() => { if (!logoutBusy && allow()) logout(); });
  const setTab = (next: TabId) => {
    if (next !== tab && allow()) { setOpenYaml(false); changeTab(next); }
  };
  const [dark, setDark] = useState(document.documentElement.dataset.theme === "dark");
  const [stale, setStale] = useState(false);
  const [revision, bumpRevision] = React.useReducer(n => n + 1, 0);
  const loaded = useRef(false);
  const lastDraft = useRef<string | undefined>(undefined);
  const sequence = useRef(0);

  const [policyData, setPolicyData] = useState<PolicyResponse | null>(null);
  const [nodesData, setNodesData] = useState<NodesResponse | null>(null);
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [setupStatus, setSetupStatus] = useState<SetupStatusResponse | null>(null);
  const [showWizardManual, setShowWizardManual] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadErr, setLoadErr] = useState("");
  const [openYaml, setOpenYaml] = useState(false);
  const [prefillDomain, setPrefillDomain] = useState<string | undefined>(undefined);
  const [autoOpenVpsModal, setAutoOpenVpsModal] = useState(false);

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    try { localStorage.setItem("pp-theme", dark ? "dark" : "light"); } catch { /* session only */ }
  }, [dark]);

  const refreshAll = useCallback(async () => {
    const id = ++sequence.current;
    try {
      const [p, n, s, setup] = await Promise.all([
        api.getPolicy(),
        api.listNodes(),
        api.getStatus(),
        api.getSetupStatus(),
      ]);
      if (id !== sequence.current) return;
      loaded.current = true;
      setStale(false);
      if (lastDraft.current !== p.raw_yaml) bumpRevision();
      lastDraft.current = p.raw_yaml;
      setPolicyData(p);
      setNodesData(n);
      setStatus(s);
      setSetupStatus(setup);
      setLoadErr("");
    } catch (ex) {
      if (id !== sequence.current) return;
      if (loaded.current) {
        setStale(true);
        throw new Error("状态刷新失败");
      }
      setLoadErr(ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (id === sequence.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
    return () => { sequence.current++; };
  }, [refreshAll]);

  const refreshNodesOnly = useCallback(async () => {
    const id = ++sequence.current;
    const [n, s] = await Promise.all([api.listNodes(), api.getStatus()]);
    if (id !== sequence.current) return;
    bumpRevision();
    setNodesData(n);
    setStatus(s);
  }, []);

  const handlePolicyUpdated = (next: PolicyResponse) => {
    sequence.current++;
    bumpRevision();
    lastDraft.current = next.raw_yaml;
    setPolicyData(next);
    setStatus((prev) => (prev ? { ...prev, dirty: next.dirty, has_live: next.has_live } : prev));
  };

  const handleNodesUpdated = (next: NodesResponse) => {
    const id = ++sequence.current;
    bumpRevision();
    setNodesData(next);
    void api
      .getStatus()
      .then(s => { if (id === sequence.current) setStatus(s); })
      .catch(() => {});
  };

  const jumpToRuleWithDomain = (domain: string) => {
    if (!allow()) return;
    setOpenYaml(false);
    setPrefillDomain(domain);
    changeTab("rules");
  };

  const dirty = status?.dirty ?? policyData?.dirty ?? false;
  const hasLive = status?.has_live ?? policyData?.has_live ?? false;
  const conflictCount = policyData?.conflicts?.length ?? 0;
  const showDirtyBanner = dirty && tab !== "publish" && tab !== "settings";
  const showWizard = !loading && !loadErr && (showWizardManual || Boolean(setupStatus?.needs_setup));

  return (
    <GuardProvider value={guards}>
    <ToastProvider>
    {logoutError && <p role="alert" className="pp-error">{logoutError} <button className="pp-btn" disabled={logoutBusy} onClick={onLogout}>重试退出</button></p>}
    {stale && <p role="alert" className="pp-notice">状态刷新失败，当前显示上次数据。 <button className="pp-btn" onClick={() => { if (allow()) void refreshAll().catch(() => {}); }}>重试</button></p>}
    {showWizard ? (
      <ViewBoundary allowReload={allow}><Suspense fallback={<Skeleton />}><SetupWizard
        onLogout={onLogout}
        reopenMode={showWizardManual && !setupStatus?.needs_setup}
        onCompleted={async () => {
          await refreshAll();
          setShowWizardManual(false);
        }}
        onCancel={() => { setShowWizardManual(false); void refreshAll().catch(() => {}); }}
        logoutBusy={logoutBusy}
      /></Suspense></ViewBoundary>
    ) : (
    <div className="min-h-screen flex flex-col" style={{ background: "var(--bg)", color: "var(--text-primary)" }}>
      <Topbar
        onLogout={onLogout}
        logoutBusy={logoutBusy}
        ready={Boolean(status)}
        outOfSync={status?.gateway_out_of_sync}
        syncError={status?.gateway_sync?.error}
        dirty={dirty}
        hasLive={hasLive}
        liveShortSha={status?.live?.short_sha}
        dark={dark}
        hideQuickSearch={tab === "rules"}
        onToggleTheme={() => setDark((d) => !d)}
        onJumpQuickAdd={jumpToRuleWithDomain}
        onGoPublish={() => setTab("publish")}
        onGoSettings={() => setTab("settings")}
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
                aria-current={active ? "page" : undefined}
                onClick={() => setTab(item.id)}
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
                {item.id === "publish" && (dirty || !hasLive || status?.gateway_out_of_sync) && (
                  <span className="w-2 h-2 rounded-full" style={{ background: "var(--warning)" }} />
                )}
              </button>
            );
          })}

          <div className="mt-auto pt-3 space-y-2" style={{ borderTop: "1px solid var(--border)" }}>
            <button
              type="button"
              aria-current={tab === "settings" ? "page" : undefined}
              onClick={() => setTab("settings")}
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
          className={`flex-1 min-w-0 p-3.5 sm:p-4 md:p-7 ${
            showDirtyBanner ? "pb-36 md:pb-20" : "pb-24 md:pb-12"
          }`}
        >
          <div className="max-w-6xl mx-auto">
            {loading ? (
              <Skeleton />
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
              <ViewBoundary key={tab} allowReload={allow}><Suspense fallback={<Skeleton />}>
                {tab === "overview" && (
                  <Overview
                    features={status?.features}
                    onGoConnections={() => setTab("connections")}
                    onGoScenes={() => setTab("scenes")}
                    onGoDns={() => setTab("dns")}
                    onGoSettings={() => setTab("settings")}
                    onGoPublish={() => setTab("publish")}
                    onGoVpsConfig={(openModal) => {
                      if (!allow()) return;
                      setAutoOpenVpsModal(Boolean(openModal));
                      changeTab("nodes");
                    }}
                  />
                )}
                {tab === "traffic" && (
                  <TrafficDashboard
                    features={status?.features}
                    onAddRule={jumpToRuleWithDomain}
                    onGoSettings={() => setTab("settings")}
                    onGoOverview={() => setTab("overview")}
                  />
                )}
                {tab === "connections" && <Connections enabled={status?.features?.deployment_mode !== "client_only" && status?.features?.gateway_configured !== false} onAddRule={jumpToRuleWithDomain} />}
                {tab === "dns" && (
                  <DnsManager
                    onOpenYaml={() => {
                      if (!allow()) return;
                      setOpenYaml(true);
                      setPrefillDomain(undefined);
                      changeTab("rules");
                    }}
                    onAddRule={jumpToRuleWithDomain}
                    policyData={policyData}
                    onPolicyUpdated={handlePolicyUpdated}
                  />
                )}
                {tab === "rules" && policyData && (
                  <RulesWorkbench
                    data={policyData}
                    onUpdated={handlePolicyUpdated}
                    initialYaml={openYaml}
                    initialDomain={prefillDomain}
                    onClearPrefill={() => setPrefillDomain(undefined)}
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
                    autoOpenVpsModal={autoOpenVpsModal}
                    onConsumedVpsModal={() => setAutoOpenVpsModal(false)}
                  />
                )}
                {tab === "publish" && status && (
                  <PublishHistory draftYaml={policyData?.raw_yaml ?? ""} revision={revision} status={status} onRefreshAll={refreshAll} />
                )}
                {tab === "settings" && (
                  <SystemSettings
                    onSettingsChanged={refreshAll}
                    onOpenWizard={() => { if (allow()) setShowWizardManual(true); }}
                  />
                )}
              </Suspense></ViewBoundary>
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
            className="pp-btn pp-btn-sm pp-btn-primary shrink-0"
            onClick={() => setTab("publish")}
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
              aria-current={active ? "page" : undefined}
              onClick={() => setTab(item.id)}
              className="flex flex-col items-center justify-center gap-0.5 text-[10px] px-0.5 cursor-pointer relative"
              style={{ color: active ? "var(--accent)" : "var(--text-secondary)", fontWeight: active ? 600 : 400 }}
            >
              {item.icon}
              <span className="truncate max-w-full">{item.shortLabel}</span>
              {item.id === "publish" && (dirty || !hasLive || status?.gateway_out_of_sync) && (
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
    </GuardProvider>
  );
}

export default App;
