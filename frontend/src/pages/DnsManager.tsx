import { useCompactView } from "../components/useView";
import { useRequestGate, useUnsaved } from "../components/Guards";
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  Database,
  Eraser,
  Globe,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { api } from "../api/client";
import { DnsSingboxEnhancementsCard } from "../components/DnsSingboxEnhancementsCard";
import { Modal } from "../components/Modal";
import { useToast } from "../components/ToastProvider";
import type {
  DnsConfigResponse,
  DnsConfigTestResponse,
  DnsQuerylogItem,
  DnsRewriteItem,
  DnsStatusResponse,
  DomainTestResponse,
  PolicyResponse,
} from "../types";

interface DnsManagerProps {
  onOpenYaml: () => void;
  onAddRule: (domain: string) => void;
  policyData?: PolicyResponse | null;
  onPolicyUpdated?: (next: PolicyResponse) => void;
}

type DnsTab = "querylog" | "rewrites";

function formatShortTime(iso: string): string {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

function sourceLabel(src: string): string {
  if (src === "manual") return "别名";
  if (src === "unifi") return "UniFi";
  if (src === "wireguard") return "WG";
  return "";
}

function reasonBadge(reason: string, cached: boolean): { label: string; bg: string; fg: string } {
  const r = (reason || "").toLowerCase();
  if (r.startsWith("notfiltered")) {
    if (r.includes("whitelist")) {
      return { label: "白名单", bg: "var(--good-soft)", fg: "var(--good-ink)" };
    }
    if (r.includes("error")) {
      return { label: "解析异常", bg: "var(--warning-soft)", fg: "var(--warning-ink)" };
    }
    if (cached) {
      return { label: "缓存命中", bg: "var(--good-soft)", fg: "var(--good-ink)" };
    }
    return { label: "已放行", bg: "var(--chip)", fg: "var(--text-secondary)" };
  }
  if (r.startsWith("rewrite")) {
    return { label: "已重写", bg: "var(--accent-soft)", fg: "var(--accent)" };
  }
  if (r.startsWith("filtered") || r.includes("blocked")) {
    return { label: "已拦截", bg: "var(--critical-soft)", fg: "var(--critical-ink)" };
  }
  if (cached) {
    return { label: "缓存命中", bg: "var(--good-soft)", fg: "var(--good-ink)" };
  }
  return { label: "已放行", bg: "var(--chip)", fg: "var(--text-secondary)" };
}

export function DnsManager({ onAddRule, onOpenYaml, policyData = null, onPolicyUpdated }: DnsManagerProps) {
  const compact = useCompactView();
  const dns = policyData?.policy?.dns;
  const serverTags = Object.keys(dns?.servers || {});
  const configured = [dns?.optimistic, dns?.timeout, dns?.evaluate_cn_fallback].filter(value => value != null).length;
  const invalid = policyData?.compile.ok === false;
  const [activeTab, setActiveTab] = useState<DnsTab>("querylog");
  const [status, setStatus] = useState<DnsStatusResponse | null>(null);
  const [loadingStatus, setLoadingStatus] = useState(true);
  const { flash } = useToast();

  // Querylog state
  const [logs, setLogs] = useState<DnsQuerylogItem[]>([]);
  const [loadingLogs, setLoadingLogs] = useState(false);
  const [searchInput, setSearchInput] = useState("");
  const [responseStatus, setResponseStatus] = useState("");
  const [clientFilter, setClientFilter] = useState("");
  const [queryMode, setQueryMode] = useState<"fast" | "deep">("fast");
  const [scannedCount, setScannedCount] = useState(0);

  // Rewrites state
  const [rewrites, setRewrites] = useState<DnsRewriteItem[]>([]);
  const [loadingRewrites, setLoadingRewrites] = useState(false);
  const [rewriteSearch, setRewriteSearch] = useState("");
  const [rewriteModalOpen, setRewriteModalOpen] = useState(false);
  const [editingTarget, setEditingTarget] = useState<DnsRewriteItem | null>(null);
  const [formDomain, setFormDomain] = useState("");
  const [formAnswer, setFormAnswer] = useState("");
  const [formEnabled, setFormEnabled] = useState(true);
  const [savingRewrite, setSavingRewrite] = useState(false);
  const [togglingKey, setTogglingKey] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<DnsRewriteItem | null>(null);

  // Connection config state (inline setup card + modal when configured)
  const [dnsConfig, setDnsConfig] = useState<DnsConfigResponse | null>(null);
  const [configModalOpen, setConfigModalOpen] = useState(false);
  const [cfgUrl, setCfgUrl] = useState("");
  const [cfgUsername, setCfgUsername] = useState("");
  const [cfgPassword, setCfgPassword] = useState("");
  const [cfgClearPassword, setCfgClearPassword] = useState(false);
  const [cfgTimeout, setCfgTimeout] = useState(5);
  const [testingConn, setTestingConn] = useState(false);
  const [testResult, setTestResult] = useState<DnsConfigTestResponse | null>(null);
  const [savingConfig, setSavingConfig] = useState(false);
  const [deletingConfig, setDeletingConfig] = useState(false);
  const [confirmDisconnect, setConfirmDisconnect] = useState(false);

  // Header confirmation modals
  const [confirmClearCache, setConfirmClearCache] = useState(false);
  const [clearingCache, setClearingCache] = useState(false);
  const [confirmProtectionNext, setConfirmProtectionNext] = useState<boolean | null>(null);
  const [updatingProtection, setUpdatingProtection] = useState(false);

  // Policy hit simulation modal ("查命中")
  const [simModalOpen, setSimModalOpen] = useState(false);
  const [simDomain, setSimDomain] = useState("");
  const [simLoading, setSimLoading] = useState(false);
  const [simResult, setSimResult] = useState<DomainTestResponse | null>(null);
  const [simError, setSimError] = useState("");

  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const statusGate = useRequestGate();
  const logsGate = useRequestGate();
  const [configError, setConfigError] = useState("");
  const configGate = useRequestGate();
  const rewriteGate = useRequestGate();
  const inspectGate = useRequestGate();
  useUnsaved(!configModalOpen && !status?.configured && Boolean(cfgUrl !== (dnsConfig?.url || "") ||
    cfgUsername !== (dnsConfig?.username || "") || cfgPassword || cfgClearPassword || cfgTimeout !== (dnsConfig?.timeout_seconds ?? 5)), savingConfig);

  const fetchStatus = useCallback(async () => {
    setLoadingStatus(true);
    const request = statusGate.begin("getDnsStatus");
    try {
      const res = await api.getDnsStatus(request.signal);
      if (request.current()) setStatus(res);
      return request.current() ? res : null;
    } catch (ex) {
      if (request.current()) {
        flash("error", ex instanceof Error ? ex.message : String(ex));
      }
      return null;
    } finally {
      if (request.current()) setLoadingStatus(false);
    }
  }, []);

  const fetchQuerylog = useCallback(
    async (opts?: { search?: string; response_status?: string; client?: string; mode?: "fast" | "deep" }) => {
      setLoadingLogs(true);
      const request = logsGate.begin(JSON.stringify([opts, searchInput, responseStatus, clientFilter, queryMode]));
      try {
        const res = await api.getDnsQuerylog({
          search: opts?.search ?? searchInput,
          response_status: opts?.response_status ?? responseStatus,
          client: opts?.client ?? clientFilter,
          mode: opts?.mode ?? queryMode,
          limit: 120,
        }, request.signal);
        if (request.current()) {
          setLogs(res.items || []);
          setScannedCount(res.scanned_count ?? (res.items || []).length);
        }
      } catch (ex) {
        if (request.current()) {
          flash("error", `查询日志加载失败: ${ex instanceof Error ? ex.message : String(ex)}`);
        }
      } finally {
        if (request.current()) setLoadingLogs(false);
      }
    },
    [searchInput, responseStatus, clientFilter, queryMode]
  );

  const fetchRewrites = useCallback(async () => {
    setLoadingRewrites(true);
    const request = rewriteGate.begin("listDnsRewrites");
    try {
      const res = await api.listDnsRewrites(request.signal);
      if (request.current()) {
        setRewrites(res.items || []);
      }
    } catch (ex) {
      if (request.current()) {
        flash("error", `域名重写列表加载失败: ${ex instanceof Error ? ex.message : String(ex)}`);
      }
    } finally {
      if (request.current()) setLoadingRewrites(false);
    }
  }, []);

  const fetchConfig = useCallback(async () => {
    const request = configGate.begin("getDnsConfig");
    try {
      const cfg = await api.getDnsConfig(request.signal);
      if (request.current()) {
        setDnsConfig(cfg);
        setConfigError("");
      }
      return request.current() ? cfg : null;
    } catch (err) {
      if (request.current()) setConfigError(err instanceof Error ? err.message : "读取 DNS 配置失败");
      return null;
    }
  }, [configGate]);

  const populateConfigForm = (cfg: DnsConfigResponse | null) => {
    setCfgUrl(cfg?.url || "");
    setCfgUsername(cfg?.username || "");
    setCfgPassword("");
    setCfgClearPassword(false);
    setCfgTimeout(cfg?.timeout_seconds ?? 5);
    setTestResult(null);
    setConfirmDisconnect(false);
  };

  useEffect(() => {
    void Promise.all([fetchStatus(), fetchConfig()]).then(([st, cfg]) => {
      if (cfg && mountedRef.current) {
        populateConfigForm(cfg);
      }
      if (st?.configured && st.reachable) {
        void Promise.all([fetchQuerylog(), fetchRewrites()]);
      }
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleRefreshAll = async () => {
    const [st, cfg] = await Promise.all([fetchStatus(), fetchConfig()]);
    if (cfg && !dnsConfig) populateConfigForm(cfg);
    if (st?.configured && st.reachable) {
      await Promise.all([fetchQuerylog(), fetchRewrites()]);
    }
  };

  const openConfigModal = async () => {
    const latest = await fetchConfig();
    if (!latest) { flash("error", "无法读取 DNS 配置，请重试"); return; }
    populateConfigForm(latest);
    setConfigModalOpen(true);
  };

  const handleTestConnection = async () => {
    const trimmedUrl = cfgUrl.trim();
    if (!trimmedUrl) {
      setTestResult({
        ok: false,
        version: null,
        running: false,
        protection_enabled: false,
        latency_ms: 0,
        error: "请先填写 AdGuard Home 地址",
      });
      return;
    }
    setTestingConn(true);
    setTestResult(null);
    try {
      const res = await api.testDnsConfig({
        url: trimmedUrl,
        username: cfgUsername.trim(),
        password: cfgPassword || undefined,
        timeout_seconds: cfgTimeout,
        use_saved_password: Boolean(!cfgPassword && dnsConfig?.password_set && !cfgClearPassword),
      });
      if (mountedRef.current) setTestResult(res);
    } catch (ex) {
      if (mountedRef.current) {
        setTestResult({
          ok: false,
          version: null,
          running: false,
          protection_enabled: false,
          latency_ms: 0,
          error: ex instanceof Error ? ex.message : String(ex),
        });
      }
    } finally {
      if (mountedRef.current) setTestingConn(false);
    }
  };

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedUrl = cfgUrl.trim();
    if (!trimmedUrl) {
      flash("error", "AdGuard Home 地址不能为空");
      return;
    }
    if (!dnsConfig || configError || !(cfgTimeout >= 1 && cfgTimeout <= 60)) { flash("error", "请检查配置及超时秒数"); return; }
    configGate.cancel();
    setSavingConfig(true);
    try {
      const saved = await api.saveDnsConfig({
        url: trimmedUrl,
        username: cfgUsername.trim(),
        password: cfgPassword || undefined,
        clear_password: cfgClearPassword,
        timeout_seconds: cfgTimeout,
      });
      if (mountedRef.current) {
        setDnsConfig(saved);
        setCfgPassword("");
        setCfgClearPassword(false);
        setConfigModalOpen(false);
        setTestResult(null);
      }
      flash("ok", "AdGuard Home 连接配置已保存至 /secrets/agh.env（0600）");
      const st = await fetchStatus();
      if (st?.configured && st.reachable) {
        await Promise.all([fetchQuerylog(), fetchRewrites()]);
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (mountedRef.current) setSavingConfig(false);
    }
  };

  const handleDeleteConfig = async () => {
    setDeletingConfig(true);
    try {
      await api.deleteDnsConfig();
      const latestCfg = await fetchConfig();
      if (mountedRef.current) {
        populateConfigForm(latestCfg);
        setConfigModalOpen(false);
        setConfirmDisconnect(false);
        setLogs([]);
        setRewrites([]);
      }
      await fetchStatus();
      flash("ok", "已断开 AdGuard Home 连接并清除 /secrets/agh.env");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (mountedRef.current) setDeletingConfig(false);
    }
  };

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void fetchQuerylog();
  };

  const handleConfirmClearCache = async () => {
    setClearingCache(true);
    try {
      const res = await api.clearDnsCache();
      flash("ok", res.message || "已清空 AdGuard Home DNS 缓存");
      setConfirmClearCache(false);
      await fetchStatus();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (mountedRef.current) setClearingCache(false);
    }
  };

  const handleConfirmToggleProtection = async () => {
    if (confirmProtectionNext === null) return;
    setUpdatingProtection(true);
    try {
      const res = await api.setDnsProtection(confirmProtectionNext);
      flash("ok", res.message || (confirmProtectionNext ? "已开启过滤保护" : "已关闭过滤保护"));
      setConfirmProtectionNext(null);
      await fetchStatus();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (mountedRef.current) setUpdatingProtection(false);
    }
  };

  const handleInspectDomain = async (domain: string) => {
    if (!domain) return;
    setSimDomain(domain);
    setSimResult(null);
    setSimError("");
    setSimLoading(true);
    setSimModalOpen(true);
    const request = inspectGate.begin(domain);
    try {
      const res = await api.testDomain(domain, request.signal);
      if (request.current()) setSimResult(res);
    } catch (ex) {
      if (request.current()) setSimError(ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (request.current()) setSimLoading(false);
    }
  };

  // Rewrites CRUD handlers
  const openAddRewrite = () => {
    setEditingTarget(null);
    setFormDomain("");
    setFormAnswer("");
    setFormEnabled(true);
    setRewriteModalOpen(true);
  };

  const openEditRewrite = (item: DnsRewriteItem) => {
    setEditingTarget(item);
    setFormDomain(item.domain);
    setFormAnswer(item.answer);
    setFormEnabled(item.enabled);
    setRewriteModalOpen(true);
  };

  const handleSaveRewrite = async (e: React.FormEvent) => {
    e.preventDefault();
    const d = formDomain.trim();
    const a = formAnswer.trim();
    if (!d || !a) {
      flash("error", "域名与目标地址均不能为空");
      return;
    }
    setSavingRewrite(true);
    try {
      if (editingTarget) {
        await api.updateDnsRewrite(editingTarget, { domain: d, answer: a, enabled: formEnabled });
        flash("ok", `已更新重写规则：${d} → ${a}`);
      } else {
        await api.addDnsRewrite({ domain: d, answer: a, enabled: formEnabled });
        flash("ok", `已新增重写规则：${d} → ${a}`);
      }
      setRewriteModalOpen(false);
      await fetchRewrites();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (mountedRef.current) setSavingRewrite(false);
    }
  };

  const handleToggleRewrite = async (item: DnsRewriteItem) => {
    const key = `${item.domain}|${item.answer}`;
    setTogglingKey(key);
    try {
      await api.updateDnsRewrite(item, { ...item, enabled: !item.enabled });
      flash("ok", `已${!item.enabled ? "启用" : "停用"}重写：${item.domain}`);
      await fetchRewrites();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (mountedRef.current) setTogglingKey(null);
    }
  };

  const handleConfirmDeleteRewrite = async () => {
    if (!deleteTarget) return;
    setSavingRewrite(true);
    try {
      await api.deleteDnsRewrite(deleteTarget.domain, deleteTarget.answer);
      flash("ok", `已删除重写规则：${deleteTarget.domain}`);
      setDeleteTarget(null);
      await fetchRewrites();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (mountedRef.current) setSavingRewrite(false);
    }
  };

  const filteredRewrites = useMemo(() => {
    const q = rewriteSearch.trim().toLowerCase();
    if (!q) return rewrites;
    return rewrites.filter(
      (r) => r.domain.toLowerCase().includes(q) || r.answer.toLowerCase().includes(q)
    );
  }, [rewrites, rewriteSearch]);

  const isConfigured = Boolean(status?.configured);
  const isReachable = Boolean(status?.reachable);

  return (
    <div className="space-y-4 sm:space-y-5">
      <h2 className="text-lg sm:text-xl font-semibold m-0">DNS 管理</h2>
      <section className="pp-card space-y-3 p-4">
        <div className="pp-toolbar justify-between">
          <h3 className="font-semibold">网关策略草稿（发布后生效）</h3>
          <button className="pp-btn pp-btn-sm" onClick={onOpenYaml}>编辑 YAML 原文</button>
        </div>
        <div className="pp-toolbar pp-subtle">
          <span>策略规则 {Array.isArray(dns?.rules) ? dns.rules.length : 0} 条 · 上游 {serverTags.length} 个</span>
          {serverTags.map(tag => <span key={tag} className="pp-chip mono">{tag}</span>)}
          {!serverTags.length && <span>请在 YAML 中配置上游服务器。</span>}
        </div>
        <details open={invalid || configured > 0}>
          <summary className="text-xs font-medium">sing-box 1.14+ 增强 · 已配置 {configured} / 3
            {invalid && <span className="pp-chip ml-2" style={{ color: "var(--critical-ink)", background: "var(--critical-soft)" }}>编译错误</span>}
          </summary>
          <DnsSingboxEnhancementsCard policyData={policyData} onPolicyUpdated={onPolicyUpdated} />
        </details>
      </section>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 flex-wrap">
          <h3 className="font-semibold">AdGuard Home 运行操作（直接作用于服务）</h3>
          {status?.configured && (
            <span
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold"
              style={{
                background: isReachable && status.running ? "var(--good-soft)" : "var(--critical-soft)",
                color: isReachable && status.running ? "var(--good-ink)" : "var(--critical-ink)",
              }}
            >
              <span
                className="w-1.5 h-1.5 rounded-full"
                style={{ background: isReachable && status.running ? "var(--good)" : "var(--critical)" }}
              />
              {isReachable
                ? `AdGuard Home ${status.version || ""}`
                : "AdGuard Home 不可达"}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {isConfigured && isReachable && status && (
            <>
              <button
                type="button"
                className="pp-btn pp-btn-sm"
                onClick={() => setConfirmProtectionNext(!status.protection_enabled)}
                title="切换 AdGuard Home 全局保护状态"
              >
                {status.protection_enabled ? (
                  <ShieldCheck size={14} style={{ color: "var(--good)" }} />
                ) : (
                  <ShieldAlert size={14} style={{ color: "var(--warning)" }} />
                )}
                <span>过滤保护：{status.protection_enabled ? "已开启" : "已关闭"}</span>
              </button>
              <button
                type="button"
                className="pp-btn pp-btn-sm"
                onClick={() => setConfirmClearCache(true)}
              >
                <Eraser size={13} /> 清空缓存
              </button>
            </>
          )}
          {isConfigured && (
            <button
              type="button"
              className="pp-btn pp-btn-sm"
              onClick={() => void openConfigModal()}
            >
              <Settings2 size={13} /> 连接设置
            </button>
          )}
          <button
            type="button"
            className="pp-btn pp-btn-sm"
            disabled={loadingStatus}
            onClick={() => void handleRefreshAll()}
          >
            <RefreshCw size={13} className={loadingStatus ? "animate-spin" : ""} /> 刷新
          </button>
        </div>
      </div>

      {/* Inline Setup Card when AdGuard Home is not configured */}
      {configError && <div className="pp-error" role="alert">DNS 配置读取失败。{configError}
        <button className="pp-btn" onClick={handleRefreshAll}>重试</button>
      </div>}
      {!loadingStatus && status && !status.configured && dnsConfig && !configError && (
        <div className="pp-card p-5 sm:p-6 space-y-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-base font-semibold">
              <Shield size={18} style={{ color: "var(--accent)" }} />
              连接 AdGuard Home
            </div>
            <p className="text-xs m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              连接已有 AdGuard Home（v0.107.x）实例，统一查看查询日志（自动关联设备名称）、模拟路由策略命中、快捷添加分流规则与管理内网域名重写。
            </p>
          </div>

          <form onSubmit={handleSaveConfig} className="space-y-3.5 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="sm:col-span-2">
                <label htmlFor="dns-manager-cfgUrl" className="block mb-1 font-medium">AdGuard Home 地址</label>
                <input id="dns-manager-cfgUrl"
                  className="pp-input w-full mono"
                  placeholder="http://192.0.2.3:3000"
                  value={cfgUrl}
                  onChange={(e) => setCfgUrl(e.target.value)}
                  required
                />
              </div>
              <div>
                <label htmlFor="dns-manager-cfgUsername" className="block mb-1 font-medium">用户名（可选）</label>
                <input id="dns-manager-cfgUsername"
                  className="pp-input w-full"
                  placeholder="例如：admin"
                  value={cfgUsername}
                  onChange={(e) => setCfgUsername(e.target.value)}
                />
              </div>
              <div>
                <label htmlFor="dns-manager-cfgPassword" className="block mb-1 font-medium">密码（可选）</label>
                <input id="dns-manager-cfgPassword"
                  type="password"
                  className="pp-input w-full mono"
                  placeholder="如实例未开启认证可留空"
                  value={cfgPassword}
                  onChange={(e) => setCfgPassword(e.target.value)}
                />
              </div>
              <div>
                <label htmlFor="dns-manager-cfgTimeout" className="block mb-1 font-medium">请求超时（秒）</label>
                <input id="dns-manager-cfgTimeout"
                  type="number"
                  min={1}
                  max={60}
                  step="any"
                  className="pp-input w-full mono"
                  value={cfgTimeout}
                  onChange={(e) => setCfgTimeout(Number(e.target.value))}
                />
              </div>
            </div>

            {testResult && (
              <div
                className="rounded-lg p-3 text-xs space-y-1"
                style={{
                  background: testResult.ok ? "var(--good-soft)" : "var(--critical-soft)",
                  border: `1px solid ${testResult.ok ? "var(--good)" : "var(--critical)"}`,
                  color: testResult.ok ? "var(--good-ink)" : "var(--critical-ink)",
                }}
              >
                {testResult.ok ? (
                  <>
                    <div className="font-semibold">
                      ✅ 连接成功 · AdGuard Home {testResult.version || "已响应"}（{testResult.latency_ms} ms）
                    </div>
                    <div className="opacity-90">
                      运行状态：{testResult.running ? "运行中" : "已停止"} · 过滤保护：
                      {testResult.protection_enabled ? "已开启" : "已关闭"}
                    </div>
                  </>
                ) : (
                  <div>❌ 连接测试失败：{testResult.error || "未知错误"}</div>
                )}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <button
                type="button"
                className="pp-btn"
                disabled={testingConn || !cfgUrl.trim()}
                onClick={() => void handleTestConnection()}
              >
                <Zap size={13} className={testingConn ? "animate-pulse" : ""} />
                {testingConn ? "测试中..." : "测试连接"}
              </button>
              <button
                type="submit"
                className="pp-btn pp-btn-primary"
                disabled={savingConfig || !!configError || !cfgUrl.trim() || !cfgTimeout}
              >
                <CheckCircle2 size={13} />
                {savingConfig ? "保存中..." : "保存并启用"}
              </button>
            </div>
          </form>

          <div
            className="text-[11px] pt-2.5 leading-relaxed"
            style={{ borderTop: "1px solid var(--grid)", color: "var(--text-muted)" }}
          >
            凭据以 <code className="mono">0600</code> 权限保存在容器挂载的 <code className="mono">/secrets/agh.env</code> 中，仅后端本地使用，界面不回显明文密码。
          </div>
        </div>
      )}

      {/* Unreachable banner */}
      {!loadingStatus && status?.configured && !status.reachable && (
        <div
          className="pp-card p-4 text-xs flex flex-wrap items-center justify-between gap-3"
          style={{ borderColor: "var(--critical)", background: "var(--critical-soft)", color: "var(--critical-ink)" }}
        >
          <div className="space-y-1 min-w-0">
            <div className="font-semibold">无法连接到 AdGuard Home 控制接口</div>
            {status.error && <div className="mono opacity-90 break-all">{status.error}</div>}
          </div>
          <button type="button" className="pp-btn pp-btn-sm shrink-0" onClick={() => void openConfigModal()}>
            <Settings2 size={13} /> 修改连接设置
          </button>
        </div>
      )}

      {/* Configured & Reachable Status Summary */}
      {status?.configured && status.reachable && (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="pp-card p-3.5 space-y-1">
              <div className="text-xs" style={{ color: "var(--text-secondary)" }}>
                DNS 查询总量
              </div>
              <div className="text-xl font-bold mono">{status.num_dns_queries.toLocaleString()}</div>
              <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                规则拦截 {status.num_blocked_filtering.toLocaleString()} 次
              </div>
            </div>

            <div className="pp-card p-3.5 space-y-1">
              <div className="text-xs" style={{ color: "var(--text-secondary)" }}>
                平均解析耗时
              </div>
              <div className="text-xl font-bold mono">{status.avg_processing_time_ms} ms</div>
              <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                {status.cache_hit_ratio !== null
                  ? `近 ${status.cache_hit_sample_size} 条缓存命中率 ${status.cache_hit_ratio}%`
                  : "暂无近期缓存样本"}
              </div>
            </div>

            <div className="pp-card p-3.5 space-y-1.5">
              <div className="text-xs" style={{ color: "var(--text-secondary)" }}>
                缓存与过滤状态
              </div>
              <div className="flex flex-wrap gap-1.5 pt-0.5">
                <span
                  className="px-2 py-0.5 rounded text-[11px] font-medium"
                  style={{
                    background: status.cache_optimistic ? "var(--good-soft)" : "var(--chip)",
                    color: status.cache_optimistic ? "var(--good-ink)" : "var(--text-secondary)",
                  }}
                >
                  乐观缓存：{status.cache_optimistic ? "已启用" : "未启用"}
                </span>
                <span
                  className="px-2 py-0.5 rounded text-[11px] font-medium"
                  style={{
                    background: status.filtering_enabled ? "var(--accent-soft)" : "var(--chip)",
                    color: status.filtering_enabled ? "var(--accent)" : "var(--text-secondary)",
                  }}
                >
                  过滤规则：{status.filtering_enabled ? "开启" : "关闭"}
                </span>
                {status.aaaa_disabled && (
                  <span className="pp-chip text-[11px]">已禁用 AAAA</span>
                )}
              </div>
            </div>

            <div className="pp-card p-3.5 space-y-1">
              <div className="text-xs" style={{ color: "var(--text-secondary)" }}>
                上游与备用 DNS
              </div>
              <div className="text-xs mono truncate" title={status.upstream_dns.join(", ")}>
                主：{status.upstream_dns.length > 0 ? status.upstream_dns.join(", ") : "未配置"}
              </div>
              <div
                className="text-[11px] mono truncate"
                style={{ color: "var(--text-muted)" }}
                title={status.fallback_dns.join(", ")}
              >
                备：{status.fallback_dns.length > 0 ? status.fallback_dns.join(", ") : "无"}
              </div>
            </div>
          </div>

          {/* Sub-tabs */}
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div
              className="inline-flex items-center p-1 rounded-xl"
              style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
            >
              <button
                type="button"
                onClick={() => setActiveTab("querylog")}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs cursor-pointer transition"
                style={{
                  background: activeTab === "querylog" ? "var(--accent-soft)" : "transparent",
                  color: activeTab === "querylog" ? "var(--accent)" : "var(--text-secondary)",
                  fontWeight: activeTab === "querylog" ? 600 : 400,
                }}
              >
                <Database size={13} /> 查询日志 ({logs.length})
              </button>
              <button
                type="button"
                onClick={() => setActiveTab("rewrites")}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs cursor-pointer transition"
                style={{
                  background: activeTab === "rewrites" ? "var(--accent-soft)" : "transparent",
                  color: activeTab === "rewrites" ? "var(--accent)" : "var(--text-secondary)",
                  fontWeight: activeTab === "rewrites" ? 600 : 400,
                }}
              >
                <Globe size={13} /> 内网域名重写 ({rewrites.length})
              </button>
            </div>
          </div>

          {/* Tab 1: Querylog */}
          {activeTab === "querylog" && (
            <div className="pp-card p-3.5 sm:p-4 space-y-3">
              <form onSubmit={handleSearchSubmit} className="flex flex-wrap items-center gap-2">
                <div className="relative flex-1 min-w-[200px]">
                  <Search
                    size={13}
                    className="absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                    style={{ color: "var(--text-muted)" }}
                  />
                  <input aria-label="搜索 DNS 日志"
                    type="text"
                    className="pp-input w-full !pl-8 !pr-7 text-xs"
                    placeholder="搜索域名或关键词..."
                    value={searchInput}
                    onChange={(e) => setSearchInput(e.target.value)}
                  />
                  {searchInput && (
                    <button
                      type="button"
                      onClick={() => {
                        setSearchInput("");
                        void fetchQuerylog({ search: "" });
                      }}
                      className="absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer"
                      style={{ color: "var(--text-muted)" }}
                    >
                      <X size={13} />
                    </button>
                  )}
                </div>

                <select
                  className="pp-input text-xs"
                  value={responseStatus}
                  onChange={(e) => {
                    const val = e.target.value;
                    setResponseStatus(val);
                    void fetchQuerylog({ response_status: val });
                  }}
                  aria-label="按响应状态筛选"
                >
                  <option value="">全部状态</option>
                  <option value="processed">已放行</option>
                  <option value="blocked">已拦截</option>
                  <option value="rewritten">已重写</option>
                  <option value="whitelisted">白名单</option>
                  <option value="cached">缓存命中</option>
                </select>

                <select
                  className="pp-input text-xs"
                  value={queryMode}
                  onChange={(e) => {
                    const nextMode = e.target.value === "deep" ? "deep" : "fast";
                    setQueryMode(nextMode);
                    void fetchQuerylog({ mode: nextMode });
                  }}
                  aria-label="日志检索模式"
                  title="快速筛选仅检索 AdGuard Home 内存中的最近日志，毫秒级响应；深度检索将由 AdGuard Home 扫描历史磁盘日志，日志较大时耗时可能较长"
                >
                  <option value="fast">快速筛选（最近日志）</option>
                  <option value="deep">深度检索（历史全量）</option>
                </select>

                <input aria-label="按客户端筛选"
                  type="text"
                  className="pp-input text-xs w-44"
                  placeholder="按客户端 IP / 设备名..."
                  value={clientFilter}
                  onChange={(e) => setClientFilter(e.target.value)}
                />

                <button type="submit" className="pp-btn pp-btn-sm pp-btn-primary" disabled={loadingLogs}>
                  <Search size={12} /> {loadingLogs ? "查询中..." : "查询"}
                </button>
              </form>

              {/* Top clients quick filter chips */}
              {status.top_clients.length > 0 && (
                <div className="flex items-center gap-1.5 flex-wrap text-[11px]">
                  <span style={{ color: "var(--text-muted)" }}>活跃终端：</span>
                  {status.top_clients.slice(0, 8).map((c) => {
                    const active = clientFilter === c.client;
                    return (
                      <button
                        key={c.client}
                        type="button"
                        onClick={() => {
                          const next = active ? "" : c.client;
                          setClientFilter(next);
                          void fetchQuerylog({ client: next });
                        }}
                        className="px-2 py-0.5 rounded-full cursor-pointer transition"
                        style={{
                          background: active ? "var(--primary-fill)" : "var(--surface-2)",
                          color: active ? "#fff" : "var(--text-secondary)",
                          border: `1px solid ${active ? "var(--accent)" : "var(--border)"}`,
                        }}
                        title={`${c.client} (${c.count} 次查询)`}
                      >
                        {c.device_name !== c.client ? `${c.device_name} (${c.client})` : c.client}
                      </button>
                    );
                  })}
                </div>
              )}

              {/* Only mount the current layout for the query log. */}
              {!compact ? <div className="overflow-x-auto">
                <table className="w-full table-fixed min-w-[820px] text-xs border-collapse">
                  <colgroup>
                    <col className="w-[72px]" />
                    <col className="w-[196px]" />
                    <col className="w-[24%]" />
                    <col className="w-auto" />
                    <col className="w-[72px]" />
                    <col className="w-[186px]" />
                  </colgroup>
                  <thead>
                    <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--text-secondary)" }}>
                      <th className="text-left py-2 px-3 font-medium whitespace-nowrap">时间</th>
                      <th className="text-left py-2 px-3 font-medium whitespace-nowrap">客户端设备</th>
                      <th className="text-left py-2 px-3 font-medium whitespace-nowrap">查询域名</th>
                      <th className="text-left py-2 px-3 font-medium whitespace-nowrap">解析结果 / 上游</th>
                      <th className="text-right py-2 px-3 font-medium whitespace-nowrap">耗时</th>
                      <th className="text-right py-2 px-3 font-medium whitespace-nowrap">策略操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {logs.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-8 px-3 text-center" style={{ color: "var(--text-muted)" }}>
                          {loadingLogs ? (
                            "正在加载查询日志..."
                          ) : queryMode === "fast" && scannedCount > 0 ? (
                            <div className="inline-flex flex-wrap items-center justify-center gap-2">
                              <span>
                                最近 {scannedCount} 条日志中无匹配记录；如需查找更早记录，可切换「深度检索（历史全量）」
                              </span>
                              <button
                                type="button"
                                className="pp-btn pp-btn-sm"
                                onClick={() => {
                                  setQueryMode("deep");
                                  void fetchQuerylog({ mode: "deep" });
                                }}
                              >
                                切换深度检索
                              </button>
                            </div>
                          ) : (
                            "暂无符合条件的 DNS 查询记录"
                          )}
                        </td>
                      </tr>
                    ) : (
                      logs.map((row, idx) => {
                        const badge = reasonBadge(row.reason, row.cached);
                        const srcTag = sourceLabel(row.device_source);
                        const answersSummary =
                          row.answers.length > 0
                            ? `${row.answers.slice(0, 3).join(", ")}${row.answers.length > 3 ? ` +${row.answers.length - 3}` : ""}`
                            : "";
                        const upstreamSummary = !row.cached && row.upstream ? `via ${row.upstream}` : "";
                        const resultTooltip = [badge.label, row.answers.join(", "), upstreamSummary]
                          .filter(Boolean)
                          .join(" · ");
                        return (
                          <tr
                            key={`${row.time}-${row.domain}-${idx}`}
                            style={{ borderBottom: "1px solid var(--grid)" }}
                          >
                            <td
                              className="py-2 px-3 align-middle mono whitespace-nowrap tabular-nums"
                              style={{ color: "var(--text-muted)" }}
                            >
                              {formatShortTime(row.time)}
                            </td>
                            <td className="py-2 px-3 align-middle min-w-0">
                              {row.device_name && row.device_name !== row.client ? (
                                <div className="min-w-0">
                                  <div className="flex items-center min-w-0">
                                    <span
                                      className="pp-chip pp-chip-scene text-[11px] max-w-full min-w-0 overflow-hidden"
                                      title={row.device_name}
                                    >
                                      <span className="truncate">{row.device_name}</span>
                                    </span>
                                  </div>
                                  <div className="flex items-center gap-1.5 min-w-0 mt-0.5">
                                    <span
                                      className="mono text-[11px] truncate"
                                      style={{ color: "var(--text-muted)" }}
                                      title={row.client}
                                    >
                                      {row.client}
                                    </span>
                                    {srcTag && (
                                      <span className="text-[10px] shrink-0" style={{ color: "var(--text-muted)" }}>
                                        {srcTag}
                                      </span>
                                    )}
                                  </div>
                                </div>
                              ) : (
                                <span className="mono block truncate" title={row.client || "-"}>
                                  {row.client || "-"}
                                </span>
                              )}
                            </td>
                            <td className="py-2 px-3 align-middle min-w-0">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span
                                  className="mono font-medium truncate"
                                  title={row.domain || "-"}
                                >
                                  {row.domain || "-"}
                                </span>
                                {row.query_type && (
                                  <span className="pp-chip !py-0 !px-1.5 text-[10px] mono shrink-0">
                                    {row.query_type}
                                  </span>
                                )}
                              </div>
                            </td>
                            <td className="py-2 px-3 align-middle min-w-0">
                              <div className="flex items-center gap-1.5 min-w-0" title={resultTooltip}>
                                <span
                                  className="px-1.5 py-0.5 rounded text-[10px] font-semibold shrink-0 whitespace-nowrap"
                                  style={{ background: badge.bg, color: badge.fg }}
                                >
                                  {badge.label}
                                </span>
                                {(answersSummary || upstreamSummary) && (
                                  <span
                                    className="mono text-[11px] truncate min-w-0"
                                    style={{ color: "var(--text-primary)" }}
                                  >
                                    {answersSummary}
                                    {answersSummary && upstreamSummary ? " " : ""}
                                    {upstreamSummary && (
                                      <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                                        {upstreamSummary}
                                      </span>
                                    )}
                                  </span>
                                )}
                              </div>
                            </td>
                            <td
                              className="py-2 px-3 align-middle text-right mono whitespace-nowrap tabular-nums"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              {row.elapsed_ms} ms
                            </td>
                            <td className="py-2 px-3 align-middle text-right whitespace-nowrap">
                              <div className="flex items-center justify-end gap-1.5">
                                <button
                                  type="button"
                                  className="pp-btn pp-btn-sm whitespace-nowrap shrink-0"
                                  disabled={!row.domain}
                                  onClick={() => void handleInspectDomain(row.domain)}
                                >
                                  <Sparkles size={11} /> 查命中
                                </button>
                                <button
                                  type="button"
                                  className="pp-btn pp-btn-sm whitespace-nowrap shrink-0"
                                  disabled={!row.domain}
                                  onClick={() => onAddRule(row.domain)}
                                >
                                  <Plus size={11} /> 加规则
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div> : <div className="space-y-2">
                {logs.length === 0 ? (
                  <div className="py-6 text-center text-xs space-y-2" style={{ color: "var(--text-muted)" }}>
                    {loadingLogs ? (
                      "正在加载查询日志..."
                    ) : queryMode === "fast" && scannedCount > 0 ? (
                      <>
                        <div>
                          最近 {scannedCount} 条日志中无匹配记录；如需查找更早记录，可切换「深度检索（历史全量）」
                        </div>
                        <button
                          type="button"
                          className="pp-btn pp-btn-sm"
                          onClick={() => {
                            setQueryMode("deep");
                            void fetchQuerylog({ mode: "deep" });
                          }}
                        >
                          切换深度检索
                        </button>
                      </>
                    ) : (
                      "暂无符合条件的 DNS 查询记录"
                    )}
                  </div>
                ) : (
                  logs.map((row, idx) => {
                    const badge = reasonBadge(row.reason, row.cached);
                    return (
                      <div
                        key={`m-${row.time}-${row.domain}-${idx}`}
                        className="rounded-xl p-3 space-y-2 text-xs"
                        style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0 flex-1">
                            <div className="mono font-semibold break-all">{row.domain}</div>
                            <div className="flex items-center gap-1.5 mt-0.5 flex-wrap">
                              {row.query_type && <span className="pp-chip !py-0 text-[10px] mono">{row.query_type}</span>}
                              <span
                                className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                                style={{ background: badge.bg, color: badge.fg }}
                              >
                                {badge.label}
                              </span>
                              <span className="mono text-[10px]" style={{ color: "var(--text-muted)" }}>
                                {row.elapsed_ms} ms
                              </span>
                            </div>
                          </div>
                          <span className="mono text-[10px] shrink-0" style={{ color: "var(--text-muted)" }}>
                            {formatShortTime(row.time)}
                          </span>
                        </div>

                        <div className="flex items-center justify-between gap-2 text-[11px] flex-wrap">
                          <span style={{ color: "var(--text-secondary)" }}>
                            {row.device_name !== row.client ? `${row.device_name} (${row.client})` : row.client}
                          </span>
                          {row.answers.length > 0 && (
                            <span className="mono truncate max-w-[200px]">{row.answers.slice(0, 2).join(", ")}</span>
                          )}
                        </div>

                        <div className="flex items-center justify-end gap-1.5 pt-1" style={{ borderTop: "1px solid var(--grid)" }}>
                          <button
                            type="button"
                            className="pp-btn pp-btn-sm"
                            onClick={() => void handleInspectDomain(row.domain)}
                          >
                            <Sparkles size={11} /> 查命中
                          </button>
                          <button
                            type="button"
                            className="pp-btn pp-btn-sm"
                            onClick={() => onAddRule(row.domain)}
                          >
                            <Plus size={11} /> 加规则
                          </button>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>}
            </div>
          )}

          {/* Tab 2: Internal DNS Rewrites */}
          {activeTab === "rewrites" && (
            <div className="pp-card p-3.5 sm:p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="relative flex-1 min-w-[200px] max-w-sm">
                  <Search
                    size={13}
                    className="absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                    style={{ color: "var(--text-muted)" }}
                  />
                  <input aria-label="搜索重写规则"
                    type="text"
                    className="pp-input w-full !pl-8 text-xs"
                    placeholder="筛选域名或解析目标..."
                    value={rewriteSearch}
                    onChange={(e) => setRewriteSearch(e.target.value)}
                  />
                </div>
                <button type="button" className="pp-btn pp-btn-sm pp-btn-primary" onClick={openAddRewrite}>
                  <Plus size={13} /> 新增重写
                </button>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full table-fixed min-w-[640px] text-xs border-collapse">
                  <colgroup>
                    <col className="w-[34%]" />
                    <col className="w-auto" />
                    <col className="w-[104px]" />
                    <col className="w-[164px]" />
                  </colgroup>
                  <thead>
                    <tr style={{ borderBottom: "1px solid var(--border)", color: "var(--text-secondary)" }}>
                      <th className="text-left py-2 px-3 font-medium whitespace-nowrap">域名匹配</th>
                      <th className="text-left py-2 px-3 font-medium whitespace-nowrap">重写目标 (IP / 域名)</th>
                      <th className="text-left py-2 px-3 font-medium whitespace-nowrap">状态</th>
                      <th className="text-right py-2 px-3 font-medium whitespace-nowrap">操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredRewrites.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-8 px-3 text-center" style={{ color: "var(--text-muted)" }}>
                          {loadingRewrites ? "正在加载重写规则..." : "暂无内网域名重写规则"}
                        </td>
                      </tr>
                    ) : (
                      filteredRewrites.map((item) => {
                        const rowKey = `${item.domain}|${item.answer}`;
                        const busy = togglingKey === rowKey;
                        return (
                          <tr key={rowKey} style={{ borderBottom: "1px solid var(--grid)" }}>
                            <td className="py-2.5 px-3 align-middle min-w-0">
                              <span className="mono font-medium block truncate" title={item.domain}>
                                {item.domain}
                              </span>
                            </td>
                            <td
                              className="py-2.5 px-3 align-middle min-w-0"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              <span className="mono block truncate" title={item.answer}>
                                {item.answer}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 align-middle whitespace-nowrap">
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => void handleToggleRewrite(item)}
                                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold cursor-pointer transition whitespace-nowrap"
                                style={{
                                  background: item.enabled ? "var(--good-soft)" : "var(--chip)",
                                  color: item.enabled ? "var(--good-ink)" : "var(--text-muted)",
                                }}
                                title={item.enabled ? "点击停用该重写规则" : "点击启用该重写规则"}
                              >
                                <CheckCircle2 size={11} />
                                {busy ? "处理中..." : item.enabled ? "已启用" : "已停用"}
                              </button>
                            </td>
                            <td className="py-2.5 px-3 align-middle text-right whitespace-nowrap">
                              <div className="flex items-center justify-end gap-1.5">
                                <button
                                  type="button"
                                  className="pp-btn pp-btn-sm whitespace-nowrap shrink-0"
                                  onClick={() => openEditRewrite(item)}
                                >
                                  <Pencil size={11} /> 编辑
                                </button>
                                <button
                                  type="button"
                                  className="pp-btn pp-btn-sm pp-btn-danger whitespace-nowrap shrink-0"
                                  onClick={() => setDeleteTarget(item)}
                                >
                                  <Trash2 size={11} /> 删除
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </>
      )}

      {/* Modal: Clear Cache Confirmation */}
      <Modal
        busy={clearingCache} open={confirmClearCache}
        title="确认清空 DNS 缓存"
        onClose={() => setConfirmClearCache(false)}
        maxWidth="max-w-md"
      >
        <div className="space-y-4 text-xs">
          <p className="m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
            清空 AdGuard Home 缓存后，后续 DNS 查询将重新向上游解析，短时间内可能略微增加首次解析延迟。确定继续吗？
          </p>
          <div className="flex justify-end gap-2">
            <button data-dialog-cancel type="button" className="pp-btn" onClick={() => setConfirmClearCache(false)}>
              取消
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-primary"
              disabled={clearingCache}
              onClick={() => void handleConfirmClearCache()}
            >
              {clearingCache ? "清空中..." : "确认清空"}
            </button>
          </div>
        </div>
      </Modal>

      {/* Modal: Toggle Protection Confirmation */}
      <Modal
        busy={updatingProtection} open={confirmProtectionNext !== null}
        title={confirmProtectionNext ? "确认开启过滤保护" : "确认关闭过滤保护"}
        onClose={() => setConfirmProtectionNext(null)}
        maxWidth="max-w-md"
      >
        <div className="space-y-4 text-xs">
          <p className="m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
            {confirmProtectionNext
              ? "开启 AdGuard Home 过滤保护后，已配置的拦截列表与保护策略将立即生效。确定继续吗？"
              : "关闭 AdGuard Home 过滤保护后，DNS 查询仍正常解析，但广告拦截与过滤规则将暂停生效。确定继续吗？"}
          </p>
          <div className="flex justify-end gap-2">
            <button data-dialog-cancel type="button" className="pp-btn" onClick={() => setConfirmProtectionNext(null)}>
              取消
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-primary"
              disabled={updatingProtection}
              onClick={() => void handleConfirmToggleProtection()}
            >
              {updatingProtection ? "提交中..." : "确认切换"}
            </button>
          </div>
        </div>
      </Modal>

      {/* Modal: Add / Edit Rewrite */}
      <Modal
        busy={savingRewrite} open={rewriteModalOpen}
        title={editingTarget ? "编辑内网域名重写" : "新增内网域名重写"}
        onClose={() => setRewriteModalOpen(false)}
        maxWidth="max-w-md"
      >
        <form onSubmit={handleSaveRewrite} className="space-y-3 text-xs">
          <div className="space-y-1">
            <label htmlFor="dns-manager-formDomain" className="block font-medium">域名（支持通配符，如 *.lan.example）</label>
            <input id="dns-manager-formDomain"
              type="text"
              className="pp-input w-full mono"
              placeholder="service.home.arpa"
              value={formDomain}
              onChange={(e) => setFormDomain(e.target.value)}
              required
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="dns-manager-formAnswer" className="block font-medium">目标地址（IPv4 / IPv6 / CNAME 域名）</label>
            <input id="dns-manager-formAnswer"
              type="text"
              className="pp-input w-full mono"
              placeholder="192.0.2.50"
              value={formAnswer}
              onChange={(e) => setFormAnswer(e.target.value)}
              required
            />
          </div>
          <label className="flex items-center gap-2 cursor-pointer pt-1">
            <input
              type="checkbox"
              checked={formEnabled}
              onChange={(e) => setFormEnabled(e.target.checked)}
            />
            <span>保存后立即启用此重写规则</span>
          </label>
          <div className="flex justify-end gap-2 pt-2">
            <button data-dialog-cancel type="button" className="pp-btn" onClick={() => setRewriteModalOpen(false)}>
              取消
            </button>
            <button type="submit" className="pp-btn pp-btn-primary" disabled={savingRewrite}>
              {savingRewrite ? "保存中..." : "保存"}
            </button>
          </div>
        </form>
      </Modal>

      {/* Modal: Delete Rewrite Confirmation */}
      <Modal
        busy={savingRewrite} open={deleteTarget !== null}
        title="确认删除域名重写"
        onClose={() => setDeleteTarget(null)}
        maxWidth="max-w-md"
      >
        <div className="space-y-4 text-xs">
          <p className="m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
            确定删除以下内网域名重写规则吗？
          </p>
          {deleteTarget && (
            <div
              className="p-2.5 rounded-lg mono"
              style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
            >
              {deleteTarget.domain} → {deleteTarget.answer}
            </div>
          )}
          <div className="flex justify-end gap-2">
            <button data-dialog-cancel type="button" className="pp-btn" onClick={() => setDeleteTarget(null)}>
              取消
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-danger"
              disabled={savingRewrite}
              onClick={() => void handleConfirmDeleteRewrite()}
            >
              {savingRewrite ? "删除中..." : "确认删除"}
            </button>
          </div>
        </div>
      </Modal>

      {/* Modal: Domain Policy Match Simulation ("查命中") */}
      <Modal
        dirty={false} open={simModalOpen}
        title={`策略命中模拟：${simDomain}`}
        onClose={() => setSimModalOpen(false)}
        maxWidth="max-w-lg"
      >
        <div className="space-y-3 text-xs">
          {simLoading ? (
            <div className="py-6 text-center" style={{ color: "var(--text-muted)" }}>
              正在根据当前 policy.yaml 模拟路由命中...
            </div>
          ) : simError ? (
            <div style={{ color: "var(--critical-ink)" }}>{simError}</div>
          ) : (
            simResult && (
              <>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="pp-chip font-semibold">
                    {simResult.matched_rule?.ident || "兜底规则"}
                  </span>
                  <ArrowRight size={12} style={{ color: "var(--text-muted)" }} />
                  {simResult.chain.map((step, i) => (
                    <React.Fragment key={i}>
                      {i > 0 && <ArrowRight size={11} style={{ color: "var(--text-muted)" }} />}
                      <span className={`pp-chip ${i === simResult.chain.length - 1 ? "pp-chip-scene" : ""}`}>
                        {step}
                      </span>
                    </React.Fragment>
                  ))}
                </div>
                <div style={{ color: "var(--text-secondary)" }}>{simResult.match_detail}</div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  {(["singbox", "clash", "surge"] as const).map((k) => {
                    const c = simResult.per_client[k];
                    const label = k === "singbox" ? "sing-box" : k === "clash" ? "Clash / Mihomo" : "Surge";
                    return (
                      <div
                        key={k}
                        className="p-2.5 rounded-lg space-y-1"
                        style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                      >
                        <div className="font-semibold">{label}</div>
                        <div className="mono text-[11px]" style={{ color: "var(--accent)" }}>
                          {c.exit}
                        </div>
                        {c.note && (
                          <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                            {c.note}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
                <div className="flex justify-end gap-2 pt-2" style={{ borderTop: "1px solid var(--grid)" }}>
                  <button type="button" className="pp-btn" onClick={() => setSimModalOpen(false)}>
                    关闭
                  </button>
                  <button
                    type="button"
                    className="pp-btn pp-btn-primary"
                    onClick={() => {
                      setSimModalOpen(false);
                      onAddRule(simResult.domain);
                    }}
                  >
                    <Plus size={12} /> 加规则
                  </button>
                </div>
              </>
            )
          )}
        </div>
      </Modal>

      {/* AdGuard Home Connection Settings Modal */}
      <Modal
        busy={savingConfig || deletingConfig} open={configModalOpen}
        title="AdGuard Home 连接设置"
        onClose={() => {
          setConfigModalOpen(false);
          setConfirmDisconnect(false);
        }}
        maxWidth="max-w-lg"
      >
        <form onSubmit={handleSaveConfig} className="space-y-3.5 text-xs">
          {dnsConfig && dnsConfig.source !== "none" && (
            <div className="flex items-center gap-2 flex-wrap">
              <span className="pp-chip text-[11px]">
                配置来源：{dnsConfig.source === "file" ? "/secrets/agh.env（0600）" : "环境变量"}
              </span>
              {dnsConfig.password_set && (
                <span className="pp-chip text-[11px]">已配置认证密码</span>
              )}
            </div>
          )}

          <div className="space-y-3">
            <div>
              <label htmlFor="dns-manager-cfgUrl-2" className="block mb-1 font-medium">AdGuard Home 地址</label>
              <input id="dns-manager-cfgUrl-2"
                className="pp-input w-full mono"
                placeholder="http://192.0.2.3:3000"
                value={cfgUrl}
                onChange={(e) => setCfgUrl(e.target.value)}
                required
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="dns-manager-cfgUsername-2" className="block mb-1 font-medium">用户名（可选）</label>
                <input id="dns-manager-cfgUsername-2"
                  className="pp-input w-full"
                  placeholder="例如：admin"
                  value={cfgUsername}
                  onChange={(e) => setCfgUsername(e.target.value)}
                />
              </div>
              <div>
                <label htmlFor="dns-manager-cfgTimeout-2" className="block mb-1 font-medium">请求超时（秒）</label>
                <input id="dns-manager-cfgTimeout-2"
                  type="number"
                  min={1}
                  max={60}
                  step="any"
                  className="pp-input w-full mono"
                  value={cfgTimeout}
                  onChange={(e) => setCfgTimeout(Number(e.target.value))}
                />
              </div>
            </div>

            <div>
              <label htmlFor="dns-manager-cfgPassword-2" className="block mb-1 font-medium">密码</label>
              <input id="dns-manager-cfgPassword-2"
                type="password"
                className="pp-input w-full mono"
                placeholder={
                  dnsConfig?.password_set && !cfgClearPassword
                    ? "已设置密码，留空则保持不变"
                    : "如实例未开启认证可留空"
                }
                value={cfgPassword}
                disabled={cfgClearPassword}
                onChange={(e) => setCfgPassword(e.target.value)}
              />
              {dnsConfig?.password_set && (
                <label className="inline-flex items-center gap-1.5 mt-1.5 cursor-pointer" style={{ color: "var(--text-secondary)" }}>
                  <input
                    type="checkbox"
                    checked={cfgClearPassword}
                    onChange={(e) => {
                      setCfgClearPassword(e.target.checked);
                      if (e.target.checked) setCfgPassword("");
                    }}
                  />
                  <span>清除已保存密码（改用无密码连接）</span>
                </label>
              )}
            </div>
          </div>

          {testResult && (
            <div
              className="rounded-lg p-3 text-xs space-y-1"
              style={{
                background: testResult.ok ? "var(--good-soft)" : "var(--critical-soft)",
                border: `1px solid ${testResult.ok ? "var(--good)" : "var(--critical)"}`,
                color: testResult.ok ? "var(--good-ink)" : "var(--critical-ink)",
              }}
            >
              {testResult.ok ? (
                <>
                  <div className="font-semibold">
                    ✅ 连接成功 · AdGuard Home {testResult.version || "已响应"}（{testResult.latency_ms} ms）
                  </div>
                  <div className="opacity-90">
                    运行状态：{testResult.running ? "运行中" : "已停止"} · 过滤保护：
                    {testResult.protection_enabled ? "已开启" : "已关闭"}
                  </div>
                </>
              ) : (
                <div>❌ 连接测试失败：{testResult.error || "未知错误"}</div>
              )}
            </div>
          )}

          <div
            className="text-[11px] leading-relaxed"
            style={{ color: "var(--text-muted)" }}
          >
            凭据以 <code className="mono">0600</code> 权限保存在容器挂载的 <code className="mono">/secrets/agh.env</code> 中，仅后端本地使用，界面不回显明文密码。
          </div>

          {confirmDisconnect ? (
            <div
              className="rounded-lg p-3 space-y-2.5"
              style={{
                background: "var(--critical-soft)",
                border: "1px solid var(--critical)",
                color: "var(--critical-ink)",
              }}
            >
              <div className="font-medium">
                确认断开连接并删除 <code className="mono">/secrets/agh.env</code>？此操作不会影响 AdGuard Home 自身运行。
              </div>
              <div className="flex justify-end gap-2">
                <button type="button" className="pp-btn" onClick={() => setConfirmDisconnect(false)}>
                  取消
                </button>
                <button
                  type="button"
                  className="pp-btn pp-btn-danger"
                  disabled={deletingConfig}
                  onClick={() => void handleDeleteConfig()}
                >
                  {deletingConfig ? "清除中..." : "确认断开并清除"}
                </button>
              </div>
            </div>
          ) : (
            <div
              className="flex flex-wrap items-center justify-between gap-2 pt-2"
              style={{ borderTop: "1px solid var(--grid)" }}
            >
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  className="pp-btn"
                  disabled={testingConn || !cfgUrl.trim()}
                  onClick={() => void handleTestConnection()}
                >
                  <Zap size={13} className={testingConn ? "animate-pulse" : ""} />
                  {testingConn ? "测试中..." : "测试连接"}
                </button>
                <button
                  type="button"
                  className="pp-btn pp-btn-danger"
                  onClick={() => setConfirmDisconnect(true)}
                >
                  <Trash2 size={13} /> 断开连接并清除配置
                </button>
              </div>
              <div className="flex items-center gap-2">
                <button data-dialog-cancel type="button" className="pp-btn" onClick={() => setConfigModalOpen(false)}>
                  取消
                </button>
                <button
                  type="submit"
                  className="pp-btn pp-btn-primary"
                  disabled={savingConfig || !!configError || !cfgUrl.trim() || !cfgTimeout}
                >
                  {savingConfig ? "保存中..." : "保存修改"}
                </button>
              </div>
            </div>
          )}
        </form>
      </Modal>
    </div>
  );
}
