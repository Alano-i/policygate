import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronRight,
  Code2,
  Copy,
  Database,
  Eraser,
  Globe,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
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
import { ConfirmDialog } from "../components/ConfirmDialog";
import { DeviceIcon } from "../components/DeviceIcon";
import { DnsSingboxEnhancementsCard } from "../components/DnsSingboxEnhancementsCard";
import { Modal } from "../components/Modal";
import { SmoothCollapseRow } from "../components/SmoothCollapse";
import { useToast } from "../components/ToastProvider";
import { StatusBanner, SubSection } from "../components/ui";
import { spotlightCardHandlers } from "../hooks/useUiMotion";
import {
  formatPrecedingSummary,
  getClientsMap,
  getDecisionMeta,
  getDisplayChain,
  getGuardedSourceGuidance,
  normalizeMatchDetailText,
} from "../utils/domainTest";
import { copyToClipboard } from "../utils/settingsMeta";
import type {
  DnsConfigResponse,
  DnsConfigTestResponse,
  DnsMutationSyncFields,
  DnsProvider,
  DnsQuerylogItem,
  DnsRewriteItem,
  DnsStatusResponse,
  DnsSyncDelivery,
  DomainTestResponse,
  EffectiveDnsProvider,
  GatewayPoolResponse,
  HAStatus,
  PolicyResponse,
} from "../types";
import {
  type DnsOperationFailureItem,
  extractDnsOperationFailures,
  extractPendingDnsDeliveries,
  isMultiGatewayPool,
  sanitizeDnsGatewayScope,
  summarizeDnsSyncState,
} from "../utils/gatewayPool";
import { getLanVipAddress, isHaPairActive } from "../utils/haCluster";
import {
  BUILTIN_DNS_ENABLE_ENV,
  DNS_PROVIDER_OPTIONS,
  buildDnsConfigSavePayload,
  canSaveDnsConfig,
  canSubmitDnsProtection,
  effectiveProviderLabel,
  formatLatencyMs,
  getBuiltinStatusSummary,
  getQuerylogBadge,
  getQuerylogStatusOptions,
  normalizeDnsProvider,
  resolveDnsViewMode,
  sanitizeQuerylogFiltersForProvider,
  shouldShowAghFields,
  validateBuiltinUpstreamsDraft,
} from "../utils/dnsMode";
import type { RunPolicyMutation } from "../utils/rulesetDownload";

interface DnsManagerProps {
  admin?: boolean;
  onAddRule: (domain: string) => void;
  policyData?: PolicyResponse | null;
  onPolicyUpdated?: (next: PolicyResponse) => void;
  policyBusy?: boolean;
  runPolicyMutation?: RunPolicyMutation;
  activeTab?: DnsTab;
  onTabChange?: (tab: DnsTab) => void;
  onGoSettings?: () => void;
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
  if (src === "ikuai") return "爱快";
  if (src === "openwrt") return "OpenWrt";
  if (src === "asus") return "华硕";
  if (src === "wireguard") return "WG";
  return "";
}

export function DnsManager({
  admin = true,
  onAddRule,
  policyData = null,
  onPolicyUpdated,
  policyBusy = false,
  runPolicyMutation,
  activeTab: activeTabProp,
  onTabChange,
  onGoSettings,
}: DnsManagerProps) {
  const [localTab, setLocalTab] = useState<DnsTab>("querylog");
  const activeTab = onTabChange ? (activeTabProp ?? "querylog") : localTab;
  const setActiveTab = (next: DnsTab) => {
    if (onTabChange) {
      if (next !== activeTab) onTabChange(next);
    } else {
      setLocalTab(next);
    }
  };
  const [status, setStatus] = useState<DnsStatusResponse | null>(null);
  const [loadingStatus, setLoadingStatus] = useState(true);
  const [gatewayPool, setGatewayPool] = useState<GatewayPoolResponse | null>(null);
  const [haStatus, setHaStatus] = useState<HAStatus | null>(null);
  const [fullDnsSyncDelivery, setFullDnsSyncDelivery] = useState<Record<string, DnsSyncDelivery> | null>(null);
  const [partialConfigFailures, setPartialConfigFailures] = useState<Record<string, DnsSyncDelivery>>({});
  const [cacheClearFailures, setCacheClearFailures] = useState<DnsOperationFailureItem[]>([]);
  const [retryingCacheClear, setRetryingCacheClear] = useState(false);
  const [syncingAllDns, setSyncingAllDns] = useState(false);
  const [retryingDnsGatewayId, setRetryingDnsGatewayId] = useState<string | null>(null);
  const [logGatewayFilter, setLogGatewayFilter] = useState<string>("");
  const [querylogGatewayErrors, setQuerylogGatewayErrors] = useState<Record<string, { error: string }> | null>(null);
  const { flash } = useToast();

  // Querylog state
  const [logs, setLogs] = useState<DnsQuerylogItem[]>([]);
  const [loadingLogs, setLoadingLogs] = useState(false);
  const [searchInput, setSearchInput] = useState("");
  const [responseStatus, setResponseStatus] = useState("all");
  const [clientFilter, setClientFilter] = useState("");
  const [queryMode, setQueryMode] = useState<"fast" | "deep">("fast");
  const [scannedCount, setScannedCount] = useState(0);
  const [expandedLogKey, setExpandedLogKey] = useState<string | null>(null);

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

  // Connection & engine config state (inline setup card + modal)
  const [dnsConfig, setDnsConfig] = useState<DnsConfigResponse | null>(null);
  const [configModalOpen, setConfigModalOpen] = useState(false);
  const [cfgProvider, setCfgProvider] = useState<DnsProvider>("auto");
  const [cfgUrl, setCfgUrl] = useState("");
  const [cfgUsername, setCfgUsername] = useState("");
  const [cfgPassword, setCfgPassword] = useState("");
  const [cfgClearPassword, setCfgClearPassword] = useState(false);
  const [cfgTimeout, setCfgTimeout] = useState(5);
  const [cfgAghDirty, setCfgAghDirty] = useState(false);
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

  // Builtin DNS upstreams editor modal
  const [upstreamsModalOpen, setUpstreamsModalOpen] = useState(false);
  const [upstreamsPrimary, setUpstreamsPrimary] = useState("");
  const [upstreamsFallbackText, setUpstreamsFallbackText] = useState("");
  const [upstreamsError, setUpstreamsError] = useState("");
  const [savingUpstreams, setSavingUpstreams] = useState(false);
  const [resettingUpstreams, setResettingUpstreams] = useState(false);
  const [confirmResetUpstreams, setConfirmResetUpstreams] = useState(false);

  // Policy hit simulation modal ("查命中")
  const [simModalOpen, setSimModalOpen] = useState(false);
  const [simDomain, setSimDomain] = useState("");
  const [simLoading, setSimLoading] = useState(false);
  const [simResult, setSimResult] = useState<DomainTestResponse | null>(null);
  const [simError, setSimError] = useState("");

  const mountedRef = useRef(true);
  const querylogReqSeqRef = useRef(0);
  const poolReqSeqRef = useRef(0);
  const gatewayPoolRef = useRef<GatewayPoolResponse | null>(gatewayPool);
  gatewayPoolRef.current = gatewayPool;
  const logGatewayFilterRef = useRef(logGatewayFilter);
  logGatewayFilterRef.current = logGatewayFilter;
  const effectiveProviderRef = useRef<EffectiveDnsProvider>("disabled");

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      querylogReqSeqRef.current += 1;
      poolReqSeqRef.current += 1;
    };
  }, []);

  const fetchGatewayPool = useCallback(async () => {
    if (!admin) return null;
    const reqSeq = ++poolReqSeqRef.current;
    try {
      const [pool, ha] = await Promise.all([
        api.getGateways(),
        api.getHaStatus().catch(() => null),
      ]);
      if (!mountedRef.current || reqSeq !== poolReqSeqRef.current) return null;
      gatewayPoolRef.current = pool;
      setGatewayPool(pool);
      setHaStatus(ha);
      return pool;
    } catch {
      return null;
    }
  }, [admin]);

  const fetchStatus = useCallback(async () => {
    setLoadingStatus(true);
    try {
      const res = await api.getDnsStatus();
      if (mountedRef.current) setStatus(res);
      return res;
    } catch (ex) {
      if (mountedRef.current) {
        flash("error", ex instanceof Error ? ex.message : String(ex));
      }
      return null;
    } finally {
      if (mountedRef.current) setLoadingStatus(false);
    }
  }, []);

  const fetchQuerylog = useCallback(
    async (opts?: {
      search?: string;
      response_status?: string;
      client?: string;
      mode?: "fast" | "deep";
      gateway_id?: string;
      effectiveProvider?: EffectiveDnsProvider;
      pool?: GatewayPoolResponse | null;
    }) => {
      const reqSeq = ++querylogReqSeqRef.current;
      const providerForReq = opts?.effectiveProvider ?? effectiveProviderRef.current;
      const poolForReq = opts?.pool !== undefined ? opts.pool : gatewayPoolRef.current;
      const rawGateway =
        opts?.gateway_id !== undefined ? opts.gateway_id : logGatewayFilterRef.current;
      const effectiveGateway = sanitizeDnsGatewayScope(rawGateway, providerForReq, poolForReq);

      setLoadingLogs(true);
      try {
        const res = await api.getDnsQuerylog({
          search: opts?.search ?? searchInput,
          response_status: opts?.response_status ?? responseStatus,
          client: opts?.client ?? clientFilter,
          mode: opts?.mode ?? queryMode,
          gateway_id: effectiveGateway || undefined,
          limit: 120,
        });
        if (!mountedRef.current || reqSeq !== querylogReqSeqRef.current) return;
        setLogs(res.items || []);
        setScannedCount(res.scanned_count ?? (res.items || []).length);
        setQuerylogGatewayErrors(
          effectiveGateway === "all" && res.errors && Object.keys(res.errors).length > 0
            ? res.errors
            : null
        );
      } catch (ex) {
        if (!mountedRef.current || reqSeq !== querylogReqSeqRef.current) return;
        flash("error", `查询日志加载失败：${ex instanceof Error ? ex.message : String(ex)}`);
      } finally {
        if (mountedRef.current && reqSeq === querylogReqSeqRef.current) {
          setLoadingLogs(false);
        }
      }
    },
    [searchInput, responseStatus, clientFilter, queryMode]
  );

  const handleGatewayFilterChange = (nextGw: string) => {
    const sanitized = sanitizeDnsGatewayScope(
      nextGw,
      effectiveProviderRef.current,
      gatewayPoolRef.current
    );
    querylogReqSeqRef.current += 1;
    logGatewayFilterRef.current = sanitized;
    setLogGatewayFilter(sanitized);
    setLogs([]);
    setScannedCount(0);
    setQuerylogGatewayErrors(null);
    setExpandedLogKey(null);
    void fetchQuerylog({ gateway_id: sanitized });
  };

  const fetchRewrites = useCallback(async () => {
    setLoadingRewrites(true);
    try {
      const res = await api.listDnsRewrites();
      if (mountedRef.current) {
        setRewrites(res.items || []);
      }
    } catch (ex) {
      if (mountedRef.current) {
        flash("error", `域名重写列表加载失败：${ex instanceof Error ? ex.message : String(ex)}`);
      }
    } finally {
      if (mountedRef.current) setLoadingRewrites(false);
    }
  }, []);

  const fetchConfig = useCallback(async () => {
    try {
      const cfg = await api.getDnsConfig();
      if (mountedRef.current) {
        setDnsConfig(cfg);
      }
      return cfg;
    } catch {
      if (mountedRef.current) {
        setDnsConfig(null);
        setConfirmProtectionNext(null);
      }
      return null;
    }
  }, []);

  const populateConfigForm = (cfg: DnsConfigResponse | null) => {
    setCfgProvider(normalizeDnsProvider(cfg?.dns_provider));
    setCfgUrl(cfg?.url || "");
    setCfgUsername(cfg?.username || "");
    setCfgPassword("");
    setCfgClearPassword(false);
    setCfgTimeout(cfg?.timeout_seconds || 5);
    setCfgAghDirty(false);
    setTestResult(null);
    setConfirmDisconnect(false);
  };

  useEffect(() => {
    void Promise.all([fetchStatus(), fetchConfig(), fetchGatewayPool()]).then(([st, cfg, pool]) => {
      if (mountedRef.current) {
        populateConfigForm(cfg);
      }
      const nextMode = resolveDnsViewMode(cfg, st);
      effectiveProviderRef.current = nextMode.effectiveProvider;
      const nextFilters = sanitizeQuerylogFiltersForProvider(
        { responseStatus, queryMode },
        nextMode.effectiveProvider
      );
      const nextGwScope = sanitizeDnsGatewayScope(
        logGatewayFilterRef.current,
        nextMode.effectiveProvider,
        pool
      );
      if (mountedRef.current) {
        setResponseStatus(nextFilters.responseStatus);
        setQueryMode(nextFilters.queryMode);
        if (nextGwScope !== logGatewayFilterRef.current) {
          logGatewayFilterRef.current = nextGwScope;
          setLogGatewayFilter(nextGwScope);
          setQuerylogGatewayErrors(null);
        }
        if (!nextMode.showProtectionControls) {
          setConfirmProtectionNext(null);
        }
      }
      if (st?.configured && st.reachable) {
        void Promise.all([
          fetchQuerylog({
            response_status: nextFilters.responseStatus,
            mode: nextFilters.queryMode,
            gateway_id: nextGwScope,
            effectiveProvider: nextMode.effectiveProvider,
            pool,
          }),
          fetchRewrites(),
        ]);
      }
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleRefreshAll = async () => {
    setFullDnsSyncDelivery(null);
    const [st, cfg, pool] = await Promise.all([fetchStatus(), fetchConfig(), fetchGatewayPool()]);
    const nextMode = resolveDnsViewMode(cfg, st);
    effectiveProviderRef.current = nextMode.effectiveProvider;
    const nextFilters = sanitizeQuerylogFiltersForProvider(
      { responseStatus, queryMode },
      nextMode.effectiveProvider
    );
    const nextGwScope = sanitizeDnsGatewayScope(
      logGatewayFilterRef.current,
      nextMode.effectiveProvider,
      pool
    );
    if (mountedRef.current) {
      if (nextFilters.responseStatus !== responseStatus) {
        setResponseStatus(nextFilters.responseStatus);
      }
      if (nextFilters.queryMode !== queryMode) {
        setQueryMode(nextFilters.queryMode);
      }
      if (nextGwScope !== logGatewayFilterRef.current) {
        querylogReqSeqRef.current += 1;
        logGatewayFilterRef.current = nextGwScope;
        setLogGatewayFilter(nextGwScope);
        setLogs([]);
        setScannedCount(0);
        setQuerylogGatewayErrors(null);
        setExpandedLogKey(null);
      }
      if (!nextMode.showProtectionControls) {
        setConfirmProtectionNext(null);
      }
    }
    if (st?.configured && st.reachable) {
      await Promise.all([
        fetchQuerylog({
          response_status: nextFilters.responseStatus,
          mode: nextFilters.queryMode,
          gateway_id: nextGwScope,
          effectiveProvider: nextMode.effectiveProvider,
          pool,
        }),
        fetchRewrites(),
      ]);
    }
  };

  const openConfigModal = async () => {
    const latest = await fetchConfig();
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
        timeout_seconds: Number(cfgTimeout) || 5,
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
    const providerForSave: DnsProvider = configModalOpen ? cfgProvider : "adguard";
    let payload;
    try {
      payload = buildDnsConfigSavePayload({
        dns_provider: providerForSave,
        url: cfgUrl,
        username: cfgUsername,
        password: cfgPassword,
        clear_password: cfgClearPassword,
        timeout_seconds: Number(cfgTimeout) || 5,
        aghConfigured: Boolean(dnsConfig?.configured),
        aghDirty: configModalOpen ? cfgAghDirty : true,
      });
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
      return;
    }
    setSavingConfig(true);
    try {
      const saved = await api.saveDnsConfig(payload);
      const nextEffective = saved.effective_provider || (saved.configured ? "adguard" : "disabled");
      const nextFilters = sanitizeQuerylogFiltersForProvider(
        { responseStatus, queryMode },
        nextEffective
      );
      if (mountedRef.current) {
        setDnsConfig(saved);
        populateConfigForm(saved);
        setStatus(null);
        setConfirmProtectionNext(null);
        setResponseStatus(nextFilters.responseStatus);
        setQueryMode(nextFilters.queryMode);
        setConfigModalOpen(false);
      }
      if (providerForSave === "builtin") {
        flash(
          "ok",
          saved.builtin_available
            ? "已切换为内置 DNS 服务并立即生效"
            : `已切换为内置 DNS 服务（请释放 53 端口并在网关配置 ${BUILTIN_DNS_ENABLE_ENV} 后生效）`
        );
      } else if (providerForSave === "disabled") {
        flash("ok", "已停用面板 DNS 入口管理");
      } else if (providerForSave === "adguard") {
        flash("ok", "AdGuard Home 连接配置已保存至 /secrets/agh.env（0600）");
      } else {
        flash("ok", `DNS 引擎已设为自动选择（当前生效：${effectiveProviderLabel(nextEffective)}）`);
      }
      const st = await fetchStatus();
      const settledMode = resolveDnsViewMode(saved, st);
      effectiveProviderRef.current = settledMode.effectiveProvider;
      const settledFilters = sanitizeQuerylogFiltersForProvider(
        nextFilters,
        settledMode.effectiveProvider
      );
      const settledGwScope = sanitizeDnsGatewayScope(
        logGatewayFilterRef.current,
        settledMode.effectiveProvider,
        gatewayPoolRef.current
      );
      if (mountedRef.current) {
        setResponseStatus(settledFilters.responseStatus);
        setQueryMode(settledFilters.queryMode);
        if (settledGwScope !== logGatewayFilterRef.current) {
          querylogReqSeqRef.current += 1;
          logGatewayFilterRef.current = settledGwScope;
          setLogGatewayFilter(settledGwScope);
          setQuerylogGatewayErrors(null);
        }
        setCacheClearFailures([]);
      }
      if (st?.configured && st.reachable) {
        await Promise.all([
          fetchQuerylog({
            response_status: settledFilters.responseStatus,
            mode: settledFilters.queryMode,
            gateway_id: settledGwScope,
            effectiveProvider: settledMode.effectiveProvider,
            pool: gatewayPoolRef.current,
          }),
          fetchRewrites(),
        ]);
      } else if (mountedRef.current) {
        querylogReqSeqRef.current += 1;
        setLogs([]);
        setQuerylogGatewayErrors(null);
        setRewrites([]);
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
      if (mountedRef.current) {
        setStatus(null);
        setDnsConfig(null);
        setConfirmProtectionNext(null);
        setResponseStatus("all");
        setQueryMode("fast");
      }
      const latestCfg = await fetchConfig();
      if (mountedRef.current) {
        populateConfigForm(latestCfg);
        setConfigModalOpen(false);
        setConfirmDisconnect(false);
        querylogReqSeqRef.current += 1;
        logGatewayFilterRef.current = "";
        setLogGatewayFilter("");
        setQuerylogGatewayErrors(null);
        setCacheClearFailures([]);
        setLogs([]);
        setRewrites([]);
      }
      const st = await fetchStatus();
      const settledMode = resolveDnsViewMode(latestCfg, st);
      effectiveProviderRef.current = settledMode.effectiveProvider;
      if (st?.configured && st.reachable) {
        await Promise.all([
          fetchQuerylog({
            response_status: "all",
            mode: "fast",
            gateway_id: "",
            effectiveProvider: settledMode.effectiveProvider,
            pool: gatewayPoolRef.current,
          }),
          fetchRewrites(),
        ]);
      }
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

  const applyMutationSyncFeedback = (
    res: DnsMutationSyncFields | null | undefined,
    successMessage: string
  ) => {
    // Only record failing/pending entries from single-resource config writes (rewrites/upstreams);
    // never let a single-resource success overwrite a digest mismatch on the other resource.
    if (res?.dns_sync_status && Object.keys(res.dns_sync_status).length > 0) {
      const pending = extractPendingDnsDeliveries(res.dns_sync_status);
      if (Object.keys(pending).length > 0) {
        setPartialConfigFailures((prev) => ({ ...prev, ...pending }));
      }
      setFullDnsSyncDelivery(null);
      void fetchGatewayPool();
    }
    if (isMultiGatewayPool(gatewayPool) && res?.partial_sync) {
      flash("warn", `${successMessage}（主网关已生效，部分备用网关待同步，可在下方重试）`);
    } else {
      flash("ok", successMessage);
    }
  };

  const handleSyncDns = async (targetGatewayId?: string) => {
    if (targetGatewayId) setRetryingDnsGatewayId(targetGatewayId);
    else setSyncingAllDns(true);
    try {
      const res = await api.syncDns(targetGatewayId);
      if (mountedRef.current) {
        const pending = extractPendingDnsDeliveries(res.dns_sync_status);
        if (targetGatewayId) {
          setPartialConfigFailures((prev) => {
            const next = { ...prev };
            if (pending[targetGatewayId]) next[targetGatewayId] = pending[targetGatewayId];
            else delete next[targetGatewayId];
            return next;
          });
          if (res.dns_sync_status?.[targetGatewayId]) {
            setFullDnsSyncDelivery((prev) => ({
              ...(prev || {}),
              [targetGatewayId]: res.dns_sync_status![targetGatewayId],
            }));
          }
        } else {
          setPartialConfigFailures(pending);
          setFullDnsSyncDelivery(res.dns_sync_status || null);
        }
        if (res.partial_sync) {
          flash("warn", "部分网关内置 DNS 仍待同步，请检查对应网关状态后重试");
        } else {
          flash(
            "ok",
            targetGatewayId ? "已同步内置 DNS 配置至目标网关" : "已同步内置 DNS 配置至全部网关"
          );
        }
      }
      if (targetGatewayId) {
        await api.testGateway(targetGatewayId).catch(() => null);
      }
      await Promise.all([fetchGatewayPool(), fetchStatus()]);
    } catch (ex) {
      flash("error", `DNS 同步失败：${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      if (mountedRef.current) {
        setSyncingAllDns(false);
        setRetryingDnsGatewayId(null);
      }
    }
  };

  const executeClearCache = async (closeModalAfter: boolean) => {
    const res = await api.clearDnsCache();
    const failures = isMultiGatewayPool(gatewayPoolRef.current)
      ? extractDnsOperationFailures(res.dns_sync_status, gatewayPoolRef.current?.gateways)
      : [];
    // Never touch config sync badge state on cache clear (cache clear does not sync rewrites/upstreams).
    if (mountedRef.current) {
      if (res.partial_sync && failures.length > 0) {
        setCacheClearFailures(failures);
        flash("warn", "主网关 DNS 缓存已清空，但部分备用网关缓存清理失败，可在下方重试");
      } else {
        setCacheClearFailures([]);
        flash(
          "ok",
          res.message || (dnsViewMode.isBuiltin ? "已清空内置 DNS 缓存" : "已清空 AdGuard Home DNS 缓存")
        );
      }
      if (closeModalAfter) setConfirmClearCache(false);
    }
    await fetchStatus();
  };

  const handleConfirmClearCache = async () => {
    setClearingCache(true);
    try {
      await executeClearCache(true);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (mountedRef.current) setClearingCache(false);
    }
  };

  const handleRetryClearCache = async () => {
    if (retryingCacheClear || clearingCache) return;
    setRetryingCacheClear(true);
    try {
      await executeClearCache(false);
    } catch (ex) {
      flash("error", `重试清空缓存失败：${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      if (mountedRef.current) setRetryingCacheClear(false);
    }
  };

  const handleConfirmToggleProtection = async () => {
    if (confirmProtectionNext === null || !canSubmitDnsProtection(dnsConfig, status)) {
      setConfirmProtectionNext(null);
      return;
    }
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
    try {
      const res = await api.testDomain(domain);
      if (mountedRef.current) setSimResult(res);
    } catch (ex) {
      if (mountedRef.current) setSimError(ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (mountedRef.current) setSimLoading(false);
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
    const effectiveEnabled = dnsViewMode.supportsRewriteDisable ? formEnabled : true;
    setSavingRewrite(true);
    try {
      if (editingTarget) {
        const res = await api.updateDnsRewrite(editingTarget, { domain: d, answer: a, enabled: effectiveEnabled });
        applyMutationSyncFeedback(res, `已更新重写规则：${d} → ${a}`);
      } else {
        const res = await api.addDnsRewrite({ domain: d, answer: a, enabled: effectiveEnabled });
        applyMutationSyncFeedback(res, `已新增重写规则：${d} → ${a}`);
      }
      setRewriteModalOpen(false);
      await Promise.all([fetchRewrites(), fetchStatus()]);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (mountedRef.current) setSavingRewrite(false);
    }
  };

  const handleToggleRewrite = async (item: DnsRewriteItem) => {
    if (!dnsViewMode.supportsRewriteDisable) return;
    const key = `${item.domain}|${item.answer}`;
    setTogglingKey(key);
    try {
      const res = await api.updateDnsRewrite(item, { ...item, enabled: !item.enabled });
      applyMutationSyncFeedback(res, `已${!item.enabled ? "启用" : "停用"}重写：${item.domain}`);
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
      const res = await api.deleteDnsRewrite(deleteTarget.domain, deleteTarget.answer);
      applyMutationSyncFeedback(res, `已删除重写规则：${deleteTarget.domain}`);
      setDeleteTarget(null);
      await Promise.all([fetchRewrites(), fetchStatus()]);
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

  const dnsViewMode = useMemo(() => resolveDnsViewMode(dnsConfig, status), [dnsConfig, status]);
  const builtinSummary = useMemo(
    () => getBuiltinStatusSummary(dnsConfig, status, rewrites.length),
    [dnsConfig, status, rewrites.length]
  );

  const openUpstreamsModal = () => {
    setUpstreamsPrimary(builtinSummary.upstream);
    setUpstreamsFallbackText(builtinSummary.fallbackUpstreams.join("\n"));
    setUpstreamsError("");
    setConfirmResetUpstreams(false);
    setUpstreamsModalOpen(true);
  };

  const closeUpstreamsModal = () => {
    if (savingUpstreams || resettingUpstreams) return;
    setUpstreamsModalOpen(false);
    setConfirmResetUpstreams(false);
  };

  const handleSaveUpstreams = async (e: React.FormEvent) => {
    e.preventDefault();
    if (savingUpstreams || resettingUpstreams || confirmResetUpstreams) return;
    const check = validateBuiltinUpstreamsDraft(
      upstreamsPrimary,
      upstreamsFallbackText,
      builtinSummary.maxFallbackUpstreams
    );
    if (!check.ok || !check.payload) {
      setUpstreamsError(check.error || "上游地址参数无效");
      return;
    }
    setUpstreamsError("");
    setSavingUpstreams(true);
    try {
      const res = await api.updateBuiltinDnsUpstreams(check.payload);
      if (mountedRef.current) {
        setUpstreamsModalOpen(false);
        setConfirmResetUpstreams(false);
        applyMutationSyncFeedback(res, res.message || "已保存内置 DNS 上游配置并即时生效");
      }
      await Promise.all([fetchStatus(), fetchConfig()]);
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      if (mountedRef.current) {
        setUpstreamsError(msg);
      }
      flash("error", msg);
    } finally {
      if (mountedRef.current) setSavingUpstreams(false);
    }
  };

  const handleResetUpstreams = async () => {
    if (savingUpstreams || resettingUpstreams) return;
    setUpstreamsError("");
    setResettingUpstreams(true);
    try {
      const res = await api.resetBuiltinDnsUpstreams();
      if (mountedRef.current) {
        setUpstreamsModalOpen(false);
        setConfirmResetUpstreams(false);
        applyMutationSyncFeedback(res, res.message || "已恢复内置 DNS 环境变量默认上游");
      }
      await Promise.all([fetchStatus(), fetchConfig()]);
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      if (mountedRef.current) {
        setUpstreamsError(msg);
      }
      flash("error", msg);
    } finally {
      if (mountedRef.current) setResettingUpstreams(false);
    }
  };
  const querylogStatusOptions = useMemo(
    () => getQuerylogStatusOptions(dnsViewMode.effectiveProvider),
    [dnsViewMode.effectiveProvider]
  );

  useEffect(() => {
    const nextFilters = sanitizeQuerylogFiltersForProvider(
      { responseStatus, queryMode },
      dnsViewMode.effectiveProvider
    );
    if (nextFilters.responseStatus !== responseStatus) {
      setResponseStatus(nextFilters.responseStatus);
    }
    if (nextFilters.queryMode !== queryMode) {
      setQueryMode(nextFilters.queryMode);
    }
    if (!dnsViewMode.showProtectionControls && confirmProtectionNext !== null) {
      setConfirmProtectionNext(null);
    }
  }, [
    confirmProtectionNext,
    dnsViewMode.effectiveProvider,
    dnsViewMode.showProtectionControls,
    queryMode,
    responseStatus,
  ]);
  const aghConfigured: boolean | undefined =
    dnsConfig !== null
      ? dnsViewMode.isAdguard && Boolean(dnsConfig.configured)
      : typeof status?.configured === "boolean"
      ? dnsViewMode.isAdguard && status.configured
      : undefined;
  const isConfigured = dnsViewMode.isAdguard ? Boolean(dnsConfig?.configured ?? status?.configured) : Boolean(status?.configured);
  const isReachable = Boolean(status?.reachable);
  effectiveProviderRef.current = dnsViewMode.effectiveProvider;
  const multiGateway = isMultiGatewayPool(gatewayPool);
  const showMultiGatewayDns = multiGateway && dnsViewMode.isBuiltin && dnsViewMode.activeReady;
  const haLanVip =
    showMultiGatewayDns && isHaPairActive(haStatus, gatewayPool)
      ? getLanVipAddress(haStatus, gatewayPool)
      : "";
  const dnsPoolSummary = useMemo(
    () => summarizeDnsSyncState(gatewayPool, fullDnsSyncDelivery, partialConfigFailures),
    [gatewayPool, fullDnsSyncDelivery, partialConfigFailures]
  );
  const enabledNativeGateways = useMemo(
    () => (gatewayPool?.gateways || []).filter((g) => g.enabled && g.driver === "native_agent"),
    [gatewayPool]
  );
  const showingAllGateways = showMultiGatewayDns && logGatewayFilter === "all";

  useEffect(() => {
    const sanitized = sanitizeDnsGatewayScope(
      logGatewayFilter,
      dnsViewMode.effectiveProvider,
      gatewayPool
    );
    if (sanitized !== logGatewayFilter) {
      querylogReqSeqRef.current += 1;
      logGatewayFilterRef.current = sanitized;
      setLogGatewayFilter(sanitized);
      setLogs([]);
      setScannedCount(0);
      setQuerylogGatewayErrors(null);
      setExpandedLogKey(null);
    }
  }, [logGatewayFilter, dnsViewMode.effectiveProvider, gatewayPool]);

  return (
    <div className="space-y-4 sm:space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2 flex-wrap">
            <h2 className="text-lg sm:text-xl font-semibold m-0">DNS 管理</h2>
            {!loadingStatus && dnsViewMode.isBuiltin && (
              <span
                className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold"
                style={{
                  background: isReachable && status?.running ? "var(--good-soft)" : "var(--warning-soft)",
                  color: isReachable && status?.running ? "var(--good-ink)" : "var(--warning-ink)",
                }}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${isReachable && status?.running ? "pg-sonar-dot" : ""}`}
                  style={{ background: isReachable && status?.running ? "var(--good)" : "var(--warning)" }}
                />
                {isReachable && status?.running ? "内置 DNS 服务 · 运行中" : "内置 DNS 服务 · 未开启"}
              </span>
            )}
            {!loadingStatus && showMultiGatewayDns && (
              <span
                data-testid="dns-pool-sync-badge"
                className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold"
                style={{ background: dnsPoolSummary.bg, color: dnsPoolSummary.fg }}
                title={dnsPoolSummary.items
                  .map((it) => `${it.name}：${it.label}${it.error ? `（${it.error}）` : ""}`)
                  .join("\n")}
              >
                <span
                  className="w-1.5 h-1.5 rounded-full"
                  style={{ background: dnsPoolSummary.allSynced ? "var(--good)" : "var(--warning)" }}
                />
                {dnsPoolSummary.badgeLabel}
              </span>
            )}
            {!loadingStatus && haLanVip && (
              <span
                data-testid="dns-ha-vip-pill"
                className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold mono"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                title="双机高可用已启用，局域网设备可将此浮动 VIP 设为 DNS 服务器"
              >
                浮动 VIP DNS: {haLanVip}
              </span>
            )}
            {!loadingStatus && dnsViewMode.isAdguard && status?.configured && (
              <span
                className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold"
                style={{
                  background: isReachable && status.running ? "var(--good-soft)" : "var(--critical-soft)",
                  color: isReachable && status.running ? "var(--good-ink)" : "var(--critical-ink)",
                }}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${isReachable && status.running ? "pg-sonar-dot" : ""}`}
                  style={{ background: isReachable && status.running ? "var(--good)" : "var(--critical)" }}
                />
                {isReachable
                  ? `AdGuard Home ${status.version || ""}`
                  : "AdGuard Home 不可达"}
              </span>
            )}
            {!loadingStatus && dnsViewMode.isDisabled && (
              <span className="pp-chip text-[11px]">
                {dnsViewMode.dnsProvider === "disabled" ? "DNS 管理已停用" : "未启用 DNS 引擎"}
              </span>
            )}
          </div>
          {dnsViewMode.isBuiltin && (
            <p className="text-[11px] m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              内置 DNS 服务 · 提供设备关联查询日志、域名重写与内存缓存，上游转发至网关 sing-box
            </p>
          )}
          {dnsViewMode.isAdguard && isConfigured && (
            <p className="text-[11px] m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              DNS 入口层 · 面向局域网设备提供去广告、查询日志与一级缓存，上游转发至网关解析
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {dnsViewMode.showProtectionControls && status && (
            <button
              type="button"
              className="pp-btn text-xs"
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
          )}
          {showMultiGatewayDns && (
            <button
              type="button"
              className="pp-btn text-xs"
              data-testid="dns-sync-all-btn"
              disabled={syncingAllDns}
              onClick={() => void handleSyncDns()}
            >
              <RefreshCw size={13} className={syncingAllDns ? "animate-spin" : ""} />
              {syncingAllDns ? "同步中..." : "同步至全部网关"}
            </button>
          )}
          {dnsViewMode.activeReady && status && (
            <button
              type="button"
              className="pp-btn text-xs"
              onClick={() => setConfirmClearCache(true)}
            >
              <Eraser size={13} /> 清空缓存
            </button>
          )}
          {!loadingStatus && (
            <button
              type="button"
              className="pp-btn text-xs"
              onClick={() => void openConfigModal()}
            >
              <Settings2 size={13} /> {dnsViewMode.isAdguard ? "连接设置" : "引擎设置"}
            </button>
          )}
          <button
            type="button"
            className="pp-btn text-xs"
            disabled={loadingStatus}
            onClick={() => void handleRefreshAll()}
          >
            <RefreshCw size={13} className={loadingStatus ? "animate-spin" : ""} /> 刷新
          </button>
        </div>
      </div>

      {/* Friendly Guidance Card when Builtin DNS is selected but not yet enabled on gateway */}
      {!loadingStatus && dnsViewMode.isBuiltin && !dnsViewMode.activeReady && (
        <div className="pp-card p-5 sm:p-6 space-y-4">
          <div className="flex items-start justify-between gap-3 flex-wrap">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-base font-semibold">
                <Server size={18} style={{ color: "var(--accent)" }} />
                内置 DNS 服务尚未在网关开启
              </div>
              <p className="text-xs m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                当前已选择网关内置 DNS 服务（支持设备查询日志、域名重写与内存缓存，不含去广告），但网关侧尚未启动该服务。
              </p>
            </div>
            <span
              className="pp-chip text-[11px]"
              style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
            >
              等待网关开启
            </span>
          </div>

          <SubSection variant="tinted" className="text-xs space-y-2">
            <div className="font-semibold flex items-center gap-1.5">
              <AlertTriangle size={14} style={{ color: "var(--warning)" }} />
              开启步骤
            </div>
            <ol className="m-0 pl-4 space-y-1.5 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              <li>
                确认网关宿主机 <code className="mono">53</code> 端口未被 AdGuard Home、dnsmasq 或 systemd-resolved 占用；
              </li>
              <li>
                在网关容器或宿主机环境配置 <code className="mono">{BUILTIN_DNS_ENABLE_ENV}</code>（默认监听 <code className="mono">:53</code>，上游自动指向 <code className="mono">127.0.0.1:1053</code>）；
              </li>
              <li>重启原生网关后点击下方「重新检测」即可立即使用查询日志与自定义域名重写。</li>
            </ol>
            {status?.error && (
              <div className="mono text-[11px] pt-1" style={{ color: "var(--text-muted)" }}>
                当前状态：{status.error}
              </div>
            )}
          </SubSection>

          <div className="flex flex-wrap items-center gap-2">
            {onGoSettings && (
              <button type="button" className="pp-btn pp-btn-primary text-xs" onClick={onGoSettings}>
                前往系统设置 <ArrowRight size={13} />
              </button>
            )}
            <button type="button" className="pp-btn text-xs" onClick={() => void openConfigModal()}>
              <Settings2 size={13} /> 切换 DNS 引擎
            </button>
            <button type="button" className="pp-btn text-xs" onClick={() => void handleRefreshAll()}>
              <RefreshCw size={13} /> 重新检测
            </button>
          </div>
        </div>
      )}

      {/* Friendly Guidance Card when DNS provider is disabled or auto with neither backend active */}
      {!loadingStatus && dnsViewMode.isDisabled && (
        <div className="pp-card p-5 sm:p-6 space-y-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-base font-semibold">
              <Shield size={18} style={{ color: "var(--accent)" }} />
              {dnsViewMode.dnsProvider === "disabled" ? "DNS 入口管理已停用" : "尚未启用 DNS 入口引擎"}
            </div>
            <p className="text-xs m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              {dnsViewMode.dnsProvider === "disabled"
                ? "当前面板 DNS 引擎已设为「停用」。底层 sing-box 网关路由与分流解析不受影响；如需查看设备查询日志或管理内网域名重写，可随时前往系统设置重新开启。"
                : "当前为「自动选择」模式，但未检测到已开启的网关内置 DNS 服务，也未配置外接 AdGuard Home。你可以选择以下任一方式启用："}
            </p>
          </div>

          {dnsViewMode.dnsProvider !== "disabled" && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <SubSection variant="tinted" className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold">内置 DNS 服务</span>
                  <span
                    className="text-[10px] px-1.5 py-0.5 rounded font-semibold"
                    style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                  >
                    推荐 · 无需额外容器
                  </span>
                </div>
                <p className="m-0 text-[11px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                  释放网关 <code className="mono">53</code> 端口并配置 <code className="mono">{BUILTIN_DNS_ENABLE_ENV}</code>，即可直接使用内置 DNS 的查询日志、泛域名重写与内存缓存。
                </p>
              </SubSection>
              <SubSection variant="tinted" className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold">外接 AdGuard Home</span>
                  <span className="pp-chip text-[10px]">可选兼容</span>
                </div>
                <p className="m-0 text-[11px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                  如果你已部署 AdGuard Home 实例，可在系统设置或「配置 / 切换引擎」中填入地址以保留全部去广告与过滤保护管理。
                </p>
              </SubSection>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            {onGoSettings && (
              <button type="button" className="pp-btn pp-btn-primary text-xs" onClick={onGoSettings}>
                前往系统设置 <ArrowRight size={13} />
              </button>
            )}
            <button type="button" className="pp-btn text-xs" onClick={() => void openConfigModal()}>
              <Settings2 size={13} /> 切换 / 配置 DNS 引擎
            </button>
          </div>
        </div>
      )}

      {/* Inline Setup Card when AdGuard Home mode is selected but not configured */}
      {!loadingStatus && dnsViewMode.isAdguard && status && !status.configured && (
        <div className="pp-card p-5 sm:p-6 space-y-4">
          <div className="flex items-start justify-between gap-3 flex-wrap">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-base font-semibold">
                <Shield size={18} style={{ color: "var(--accent)" }} />
                连接 AdGuard Home
              </div>
              <p className="text-xs m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                连接已有 AdGuard Home（v0.107.x）实例，统一查看查询日志（自动关联设备名称）、模拟路由策略命中、快捷添加分流规则与管理内网域名重写。
              </p>
            </div>
            {onGoSettings && (
              <button type="button" className="pp-btn text-xs shrink-0" onClick={onGoSettings}>
                前往系统设置切换引擎 <ArrowRight size={12} />
              </button>
            )}
          </div>

          <form onSubmit={handleSaveConfig} className="space-y-3.5 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="sm:col-span-2">
                <label className="block mb-1 font-medium">AdGuard Home 地址</label>
                <input
                  className="pp-input w-full mono"
                  placeholder="http://192.168.1.3 或 http://192.168.1.3:3000"
                  value={cfgUrl}
                  onChange={(e) => setCfgUrl(e.target.value)}
                  required
                />
              </div>
              <div>
                <label className="block mb-1 font-medium">用户名（可选）</label>
                <input
                  className="pp-input w-full"
                  placeholder="例如：admin"
                  value={cfgUsername}
                  onChange={(e) => setCfgUsername(e.target.value)}
                />
              </div>
              <div>
                <label className="block mb-1 font-medium">密码（可选）</label>
                <input
                  type="password"
                  className="pp-input w-full mono"
                  placeholder="如实例未开启认证可留空"
                  value={cfgPassword}
                  onChange={(e) => setCfgPassword(e.target.value)}
                />
              </div>
              <div>
                <label className="block mb-1 font-medium">请求超时（秒）</label>
                <input
                  type="number"
                  min={1}
                  max={60}
                  step={1}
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
                    <div className="font-semibold flex items-center gap-1.5">
                      <CheckCircle2 size={13} className="shrink-0" />
                      <span>连接成功 · AdGuard Home {testResult.version || "已响应"}（{testResult.latency_ms} ms）</span>
                    </div>
                    <div className="opacity-90">
                      运行状态：{testResult.running ? "运行中" : "已停止"} · 过滤保护：
                      {testResult.protection_enabled ? "已开启" : "已关闭"}
                    </div>
                  </>
                ) : (
                  <div className="flex items-center gap-1.5">
                    <AlertTriangle size={13} className="shrink-0" />
                    <span>连接测试失败：{testResult.error || "未知错误"}</span>
                  </div>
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
                disabled={savingConfig || !cfgUrl.trim()}
              >
                <CheckCircle2 size={13} />
                {savingConfig ? "保存中..." : "保存并启用"}
              </button>
            </div>
          </form>

          <div
            className="text-[11px] pt-2.5 leading-relaxed flex items-start gap-1.5"
            style={{ borderTop: "1px solid var(--grid)", color: "var(--text-muted)" }}
          >
            <Lock size={12} className="shrink-0 mt-0.5" />
            <span>凭据以 <code className="mono">0600</code> 权限保存在 <code className="mono">/secrets/agh.env</code>，仅后端本地使用，界面不回显明文密码。</span>
          </div>
        </div>
      )}

      {/* Unreachable banner (AdGuard Home mode) */}
      {!loadingStatus && dnsViewMode.isAdguard && status?.configured && !status.reachable && (
        <StatusBanner
          tone="critical"
          title="无法连接到 AdGuard Home 控制接口"
          actions={
            <button type="button" className="pp-btn text-xs shrink-0" onClick={() => void openConfigModal()}>
              <Settings2 size={13} /> 修改连接设置
            </button>
          }
        >
          {status.error && <span className="mono break-all">{status.error}</span>}
        </StatusBanner>
      )}

      {/* Configured & Reachable Status Summary */}
      {dnsViewMode.activeReady && status && (
        <>
          {dnsViewMode.isBuiltin ? (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <div
                {...spotlightCardHandlers}
                className="pp-card pg-spotlight-card pg-kpi-stagger p-3.5 space-y-1"
                style={{ "--stagger-idx": 0 } as React.CSSProperties}
              >
                <div className="text-xs" style={{ color: "var(--text-secondary)" }}>
                  DNS 查询总量
                </div>
                <div className="text-xl font-bold mono">{builtinSummary.numQueries.toLocaleString()}</div>
                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  日志缓冲 {builtinSummary.logSize} / {builtinSummary.logCapacity || "-"} 条
                  {builtinSummary.numErrors > 0 ? ` · 异常 ${builtinSummary.numErrors.toLocaleString()} 次` : ""}
                </div>
              </div>

              <div
                {...spotlightCardHandlers}
                className="pp-card pg-spotlight-card pg-kpi-stagger p-3.5 space-y-1"
                style={{ "--stagger-idx": 1 } as React.CSSProperties}
              >
                <div className="text-xs" style={{ color: "var(--text-secondary)" }}>
                  命中重写次数
                </div>
                <div className="text-xl font-bold mono">{builtinSummary.numRewritten.toLocaleString()}</div>
                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  已生效重写规则 {builtinSummary.rewritesCount} 条
                </div>
              </div>

              <div
                {...spotlightCardHandlers}
                className="pp-card pg-spotlight-card pg-kpi-stagger p-3.5 space-y-1"
                style={{ "--stagger-idx": 2 } as React.CSSProperties}
              >
                <div className="text-xs" style={{ color: "var(--text-secondary)" }}>
                  平均解析耗时
                </div>
                <div className="text-xl font-bold mono">{builtinSummary.avgMs} ms</div>
                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  当前缓存 {builtinSummary.cacheEntries.toLocaleString()} 条
                </div>
              </div>

              <div
                {...spotlightCardHandlers}
                className="pp-card pg-spotlight-card pg-kpi-stagger p-3.5 space-y-1"
                style={{ "--stagger-idx": 3 } as React.CSSProperties}
              >
                <div className="flex items-center justify-between gap-1.5">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <div className="text-xs truncate" style={{ color: "var(--text-secondary)" }}>
                      监听与上游地址
                    </div>
                    {builtinSummary.upstreamsSource === "file" && (
                      <span
                        className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-medium shrink-0"
                        style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                      >
                        WebUI 配置
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    {builtinSummary.primaryDegraded && (
                      <span
                        className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold shrink-0"
                        style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                      >
                        主上游降级
                      </span>
                    )}
                    <button
                      type="button"
                      className="pp-btn !px-2 !py-0.5 !text-[11px] !h-auto"
                      onClick={openUpstreamsModal}
                      title="编辑内置 DNS 主上游与备用上游"
                    >
                      <Pencil size={11} /> 编辑
                    </button>
                  </div>
                </div>
                <div className="text-xs font-sans truncate" title={builtinSummary.listen}>
                  <span>监听：</span>
                  <span className="font-mono tabular-nums">{builtinSummary.listen}</span>
                </div>
                <div
                  className="text-[11px] font-sans truncate"
                  style={{ color: "var(--text-muted)" }}
                  title={builtinSummary.upstream}
                >
                  <span>上游：</span>
                  <span className="font-mono tabular-nums">{builtinSummary.upstream}</span>
                </div>
                <div
                  className="text-[11px] font-sans truncate"
                  style={{ color: "var(--text-muted)" }}
                  title={
                    builtinSummary.fallbackUpstreams.length > 0
                      ? builtinSummary.fallbackUpstreams.join(", ")
                      : "未配置备用上游，可点击右上角编辑添加"
                  }
                >
                  <span>备用：</span>
                  {builtinSummary.fallbackUpstreams.length > 0 ? (
                    <span className="font-mono tabular-nums">
                      {builtinSummary.fallbackUpstreams.join(", ")}
                    </span>
                  ) : (
                    <span>未配置</span>
                  )}
                </div>
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <div
                {...spotlightCardHandlers}
                className="pp-card pg-spotlight-card pg-kpi-stagger p-3.5 space-y-1"
                style={{ "--stagger-idx": 0 } as React.CSSProperties}
              >
                <div className="text-xs" style={{ color: "var(--text-secondary)" }}>
                  DNS 查询总量
                </div>
                <div className="text-xl font-bold mono">{status.num_dns_queries.toLocaleString()}</div>
                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  规则拦截 {status.num_blocked_filtering.toLocaleString()} 次
                </div>
              </div>

              <div
                {...spotlightCardHandlers}
                className="pp-card pg-spotlight-card pg-kpi-stagger p-3.5 space-y-1"
                style={{ "--stagger-idx": 1 } as React.CSSProperties}
              >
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

              <div
                {...spotlightCardHandlers}
                className="pp-card pg-spotlight-card pg-kpi-stagger p-3.5 space-y-1.5"
                style={{ "--stagger-idx": 2 } as React.CSSProperties}
              >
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

              <div
                {...spotlightCardHandlers}
                className="pp-card pg-spotlight-card pg-kpi-stagger p-3.5 space-y-1"
                style={{ "--stagger-idx": 3 } as React.CSSProperties}
              >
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
          )}

          {/* Multi-gateway partial DNS sync banner (only when any gateway needs sync) */}
          {showMultiGatewayDns && !dnsPoolSummary.allSynced && (
            <div
              className="rounded-xl px-4 py-3 space-y-2 text-xs"
              data-testid="dns-partial-sync-banner"
              style={{
                background: "var(--warning-soft)",
                border: "1px solid var(--warning)",
                color: "var(--warning-ink)",
              }}
            >
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span className="inline-flex items-center gap-1.5 font-semibold">
                  <AlertTriangle size={14} className="shrink-0" />
                  部分网关内置 DNS 配置待同步（{dnsPoolSummary.pendingCount}/{dnsPoolSummary.totalEnabled}）
                </span>
                <button
                  type="button"
                  className="pp-btn !py-1 !px-2.5 text-[11px]"
                  disabled={syncingAllDns}
                  onClick={() => void handleSyncDns()}
                >
                  <RefreshCw size={11} className={syncingAllDns ? "animate-spin" : ""} />
                  全部重新同步
                </button>
              </div>
              <div className="flex flex-wrap gap-2">
                {dnsPoolSummary.items.map((item) => {
                  const isRetrying = retryingDnsGatewayId === item.id;
                  const chipStyle =
                    item.status === "synced"
                      ? { background: "var(--surface-1)", color: "var(--good-ink)", border: "1px solid var(--border)" }
                      : item.status === "disabled"
                      ? { background: "var(--surface-1)", color: "var(--text-muted)", border: "1px solid var(--border)" }
                      : { background: "var(--surface-1)", color: "var(--warning-ink)", border: "1px solid var(--warning)" };
                  return (
                    <div
                      key={item.id}
                      className="inline-flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-[11px]"
                      style={chipStyle}
                    >
                      <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
                        {item.name}
                      </span>
                      <span>{item.label}</span>
                      {item.error && (
                        <span style={{ color: "var(--text-secondary)" }}>· {item.error}</span>
                      )}
                      {item.status === "pending_sync" && (
                        <button
                          type="button"
                          className="pg-inline-action text-[11px] font-semibold cursor-pointer bg-transparent border-0"
                          style={{ color: "var(--accent)" }}
                          disabled={syncingAllDns || isRetrying}
                          onClick={() => void handleSyncDns(item.id)}
                        >
                          {isRetrying ? "同步中..." : "重试同步"}
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* One-off DNS Cache Clear Partial Failure Banner (separate from config sync state) */}
          {showMultiGatewayDns && cacheClearFailures.length > 0 && (
            <div
              className="rounded-xl px-4 py-3 space-y-2 text-xs"
              data-testid="dns-cache-clear-failures-banner"
              style={{
                background: "var(--warning-soft)",
                border: "1px solid var(--warning)",
                color: "var(--warning-ink)",
              }}
            >
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span className="inline-flex items-center gap-1.5 font-semibold">
                  <AlertTriangle size={14} className="shrink-0" />
                  部分备用网关 DNS 缓存清理未完成（不影响配置同步状态）
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    className="pp-btn !py-1 !px-2.5 text-[11px]"
                    disabled={retryingCacheClear || clearingCache}
                    onClick={() => void handleRetryClearCache()}
                  >
                    <Eraser size={11} />
                    {retryingCacheClear ? "清理中..." : "重试清空缓存"}
                  </button>
                  <button
                    type="button"
                    className="pg-text-btn"
                    style={{ color: "inherit" }}
                    onClick={() => setCacheClearFailures([])}
                  >
                    关闭
                  </button>
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                {cacheClearFailures.map((item) => (
                  <div
                    key={item.id}
                    className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px]"
                    style={{
                      background: "var(--surface-1)",
                      color: "var(--warning-ink)",
                      border: "1px solid var(--warning)",
                    }}
                  >
                    <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
                      {item.name}
                    </span>
                    <span style={{ color: "var(--text-secondary)" }}>· {item.error}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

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
                  <input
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

                {showMultiGatewayDns && (
                  <select
                    className="pp-input text-xs"
                    value={logGatewayFilter}
                    onChange={(e) => handleGatewayFilterChange(e.target.value)}
                    aria-label="按网关筛选查询日志"
                    data-testid="dns-querylog-gateway-filter"
                  >
                    <option value="">当前承载网关</option>
                    <option value="all">全部网关</option>
                    {enabledNativeGateways.map((gw) => (
                      <option key={gw.id} value={gw.id}>
                        {gw.name}（{gw.role === "primary" ? "主" : "备"}）
                      </option>
                    ))}
                  </select>
                )}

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
                  {querylogStatusOptions.map((opt) => (
                    <option key={opt.value || "all"} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>

                {dnsViewMode.supportsDeepQuerylog && (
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
                )}

                <input
                  type="text"
                  className="pp-input text-xs w-44"
                  placeholder="按客户端 IP / 设备名..."
                  value={clientFilter}
                  onChange={(e) => setClientFilter(e.target.value)}
                />

                <button type="submit" className="pp-btn pp-btn-primary text-xs" disabled={loadingLogs}>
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
                        className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full cursor-pointer transition"
                        style={{
                          background: active ? "var(--accent)" : "var(--surface-2)",
                          color: active ? "#fff" : "var(--text-secondary)",
                          border: `1px solid ${active ? "var(--accent)" : "var(--border)"}`,
                        }}
                        title={`${c.client} (${c.count} 次查询)`}
                      >
                        <DeviceIcon iconUrl={c.device_icon_url} alt="" size={16} />
                        <span>{c.device_name !== c.client ? `${c.device_name} (${c.client})` : c.client}</span>
                      </button>
                    );
                  })}
                </div>
              )}

              {/* Partial querylog errors in All-Gateways mode */}
              {showingAllGateways && querylogGatewayErrors && (
                <div
                  className="rounded-lg px-3 py-2 text-[11px] flex items-center gap-2 flex-wrap"
                  style={{
                    background: "var(--warning-soft)",
                    color: "var(--warning-ink)",
                    border: "1px solid var(--warning)",
                  }}
                >
                  <AlertTriangle size={13} className="shrink-0" />
                  <span>
                    部分网关日志暂不可达：
                    {Object.entries(querylogGatewayErrors)
                      .map(([gwId, info]) => {
                        const gwName =
                          gatewayPool?.gateways.find((g) => g.id === gwId)?.name || gwId;
                        return `${gwName}（${info.error}）`;
                      })
                      .join("；")}
                  </span>
                </div>
              )}

              {/* Desktop Table */}
              <div className="hidden md:block overflow-x-auto">
                <table className="w-full table-fixed min-w-[820px] text-xs border-collapse">
                  <colgroup>
                    <col className="w-[72px]" />
                    <col className="w-[224px]" />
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
                          ) : dnsViewMode.supportsDeepQuerylog && queryMode === "fast" && scannedCount > 0 ? (
                            <div className="inline-flex flex-wrap items-center justify-center gap-2">
                              <span>
                                最近 {scannedCount} 条日志中无匹配记录；如需查找更早记录，可切换「深度检索（历史全量）」
                              </span>
                              <button
                                type="button"
                                className="pp-btn !py-1 !px-2 text-[11px]"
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
                        const badge = getQuerylogBadge(row, dnsViewMode.effectiveProvider);
                        const srcTag = sourceLabel(row.device_source);
                        const rowKey = `${row.time}-${row.domain}-${idx}`;
                        const isExpanded = expandedLogKey === rowKey;
                        const extraAnswers = Math.max(0, row.answers.length - 2);
                        const answersPreview =
                          row.answers.length > 0 ? row.answers.slice(0, 2).join(", ") : "";
                        const upstreamSummary =
                          !row.cached && row.upstream && !(dnsViewMode.isBuiltin && row.upstream === "rewrite")
                            ? `via ${row.upstream}`
                            : "";
                        const resultTooltip = [badge.label, row.answers.join(", "), upstreamSummary]
                          .filter(Boolean)
                          .join(" · ");
                        return (
                          <React.Fragment key={rowKey}>
                          <tr
                            className="cursor-pointer transition-colors hover:bg-black/[0.02] dark:hover:bg-white/[0.03]"
                            style={{
                              borderBottom: isExpanded ? "none" : "1px solid var(--grid)",
                              background: isExpanded ? "var(--surface-2)" : undefined,
                            }}
                            onClick={() => setExpandedLogKey(isExpanded ? null : rowKey)}
                          >
                            <td
                              className="py-2 px-3 align-middle mono whitespace-nowrap tabular-nums"
                              style={{ color: "var(--text-muted)" }}
                            >
                              {formatShortTime(row.time)}
                            </td>
                            <td className="py-2 px-3 align-middle min-w-0">
                              <div className="flex items-center gap-2 min-w-0">
                                <DeviceIcon
                                  iconUrl={row.device_icon_url}
                                  alt=""
                                  size={26}
                                />
                                {row.device_name && row.device_name !== row.client ? (
                                  <div className="min-w-0 flex-1">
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
                                  <span className="mono block truncate min-w-0" title={row.client || "-"}>
                                    {row.client || "-"}
                                  </span>
                                )}
                              </div>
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
                                {showingAllGateways && (row.gateway_name || row.gateway_id) && (
                                  <span
                                    data-testid="dns-log-gateway-tag"
                                    className="px-1.5 py-0 rounded text-[10px] font-medium shrink-0"
                                    style={{
                                      background:
                                        row.gateway_id === "gw-primary"
                                          ? "var(--accent-soft)"
                                          : "var(--surface-2)",
                                      color:
                                        row.gateway_id === "gw-primary"
                                          ? "var(--accent)"
                                          : "var(--text-secondary)",
                                      border: "1px solid var(--border)",
                                    }}
                                    title={`来源网关：${row.gateway_name || row.gateway_id}`}
                                  >
                                    {row.gateway_name || row.gateway_id}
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
                                {(answersPreview || upstreamSummary) && (
                                  <span
                                    className="mono text-[11px] truncate min-w-0 flex-1"
                                    style={{ color: "var(--text-primary)" }}
                                  >
                                    {answersPreview}
                                    {answersPreview && upstreamSummary ? " " : ""}
                                    {upstreamSummary && (
                                      <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                                        {upstreamSummary}
                                      </span>
                                    )}
                                  </span>
                                )}
                                {extraAnswers > 0 && (
                                  <span
                                    className="px-1.5 py-0 rounded text-[10px] mono font-medium shrink-0"
                                    style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                                  >
                                    +{extraAnswers}
                                  </span>
                                )}
                                <span className="shrink-0" style={{ color: "var(--text-muted)" }}>
                                  <ChevronRight
                                    size={12}
                                    className={`transition-transform duration-200 ${isExpanded ? "rotate-90" : ""}`}
                                  />
                                </span>
                              </div>
                            </td>
                            <td
                              className="py-2 px-3 align-middle text-right mono whitespace-nowrap tabular-nums"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              {formatLatencyMs(row.elapsed_ms)} ms
                            </td>
                            <td
                              className="py-2 px-3 align-middle text-right whitespace-nowrap"
                              onClick={(e) => e.stopPropagation()}
                            >
                              <div className="flex items-center justify-end gap-1.5">
                                <button
                                  type="button"
                                  className="pp-btn !py-1 !px-2 !gap-1 text-xs whitespace-nowrap shrink-0"
                                  disabled={!row.domain}
                                  onClick={() => void handleInspectDomain(row.domain)}
                                >
                                  <Sparkles size={11} /> 查命中
                                </button>
                                <button
                                  type="button"
                                  className="pp-btn pp-btn-primary !py-1 !px-2 !gap-1 text-xs whitespace-nowrap shrink-0"
                                  disabled={!row.domain}
                                  onClick={() => onAddRule(row.domain)}
                                >
                                  <Plus size={11} /> 加规则
                                </button>
                              </div>
                            </td>
                          </tr>
                          <SmoothCollapseRow
                            open={isExpanded}
                            colSpan={6}
                            rowStyle={{ borderBottom: "1px solid var(--grid)", background: "var(--surface-2)" }}
                          >
                            <div className="px-3.5 pb-3 pt-1">
                                <div
                                  className="rounded-xl p-3 space-y-2.5 text-[11px]"
                                  style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                                >
                                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1" style={{ color: "var(--text-secondary)" }}>
                                    <span className="inline-flex items-center gap-1.5">
                                      <span>客户端：</span>
                                      <DeviceIcon
                                        iconUrl={row.device_icon_url}
                                        alt=""
                                        size={20}
                                      />
                                      <span className="mono font-medium" style={{ color: "var(--text-primary)" }}>
                                        {row.device_name && row.device_name !== row.client
                                          ? `${row.device_name} (${row.client})`
                                          : row.client || "-"}
                                      </span>
                                    </span>
                                    <span>
                                      类型：<span className="mono font-medium" style={{ color: "var(--text-primary)" }}>{row.query_type || "-"}</span>
                                    </span>
                                    <span>
                                      状态：<span className="font-medium" style={{ color: "var(--text-primary)" }}>{badge.label}{row.rcode ? ` (${row.rcode})` : ""}</span>
                                    </span>
                                    <span>
                                      上游：<span className="mono" style={{ color: "var(--text-primary)" }}>{row.upstream || (row.cached ? "本地缓存" : "-")}</span>
                                    </span>
                                    <span>
                                      时间：<span className="mono tabular-nums">{row.time || "-"}</span>
                                    </span>
                                    {showingAllGateways && (row.gateway_name || row.gateway_id) && (
                                      <span>
                                        来源网关：
                                        <span className="font-medium" style={{ color: "var(--text-primary)" }}>
                                          {row.gateway_name || row.gateway_id}
                                        </span>
                                      </span>
                                    )}
                                  </div>

                                  <div className="space-y-1">
                                    <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                                      完整解析记录（{row.answers.length} 条，点击胶囊可复制）
                                    </div>
                                    {row.answers.length > 0 ? (
                                      <div className="flex flex-wrap gap-1.5">
                                        {row.answers.map((ans, ai) => (
                                          <button
                                            key={`${ans}-${ai}`}
                                            type="button"
                                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md mono text-[11px] cursor-pointer transition hover:opacity-85"
                                            style={{
                                              background: "var(--surface-2)",
                                              border: "1px solid var(--border)",
                                              color: "var(--text-primary)",
                                            }}
                                            title="点击复制该解析记录"
                                            onClick={() => {
                                              void copyToClipboard(ans);
                                              flash("ok", `已复制：${ans}`);
                                            }}
                                          >
                                            <span className="break-all text-left">{ans}</span>
                                            <Copy size={10} style={{ color: "var(--text-muted)" }} className="shrink-0" />
                                          </button>
                                        ))}
                                      </div>
                                    ) : (
                                      <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                                        无返回记录
                                      </div>
                                    )}
                                  </div>
                                </div>
                            </div>
                          </SmoothCollapseRow>
                          </React.Fragment>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {/* Mobile Card List */}
              <div className="md:hidden space-y-2">
                {logs.length === 0 ? (
                  <div className="py-6 text-center text-xs space-y-2" style={{ color: "var(--text-muted)" }}>
                    {loadingLogs ? (
                      "正在加载查询日志..."
                    ) : dnsViewMode.supportsDeepQuerylog && queryMode === "fast" && scannedCount > 0 ? (
                      <>
                        <div>
                          最近 {scannedCount} 条日志中无匹配记录；如需查找更早记录，可切换「深度检索（历史全量）」
                        </div>
                        <button
                          type="button"
                          className="pp-btn !py-1 !px-2.5 text-[11px]"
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
                    const badge = getQuerylogBadge(row, dnsViewMode.effectiveProvider);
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
                              {showingAllGateways && (row.gateway_name || row.gateway_id) && (
                                <span
                                  className="px-1.5 py-0 rounded text-[10px] font-medium"
                                  style={{
                                    background: "var(--surface-1)",
                                    color: "var(--text-secondary)",
                                    border: "1px solid var(--border)",
                                  }}
                                >
                                  {row.gateway_name || row.gateway_id}
                                </span>
                              )}
                              <span
                                className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                                style={{ background: badge.bg, color: badge.fg }}
                              >
                                {badge.label}
                              </span>
                              <span className="mono text-[10px]" style={{ color: "var(--text-muted)" }}>
                                {formatLatencyMs(row.elapsed_ms)} ms
                              </span>
                            </div>
                          </div>
                          <span className="mono text-[10px] shrink-0" style={{ color: "var(--text-muted)" }}>
                            {formatShortTime(row.time)}
                          </span>
                        </div>

                        <div className="flex items-center justify-between gap-2 text-[11px] flex-wrap">
                          <span className="inline-flex items-center gap-1.5 min-w-0" style={{ color: "var(--text-secondary)" }}>
                            <DeviceIcon
                              iconUrl={row.device_icon_url}
                              alt=""
                              size={22}
                            />
                            <span className="truncate">
                              {row.device_name !== row.client ? `${row.device_name} (${row.client})` : row.client}
                            </span>
                          </span>
                          {row.answers.length > 0 && (
                            <span className="mono truncate max-w-[200px] xl:max-w-[320px] 2xl:max-w-[460px]">{row.answers.slice(0, 2).join(", ")}</span>
                          )}
                        </div>

                        <div className="flex items-center justify-end gap-1.5 pt-1" style={{ borderTop: "1px solid var(--grid)" }}>
                          <button
                            type="button"
                            className="pp-btn !py-1 !px-2 text-[11px]"
                            onClick={() => void handleInspectDomain(row.domain)}
                          >
                            <Sparkles size={11} /> 查命中
                          </button>
                          <button
                            type="button"
                            className="pp-btn pp-btn-primary !py-1 !px-2 text-[11px]"
                            onClick={() => onAddRule(row.domain)}
                          >
                            <Plus size={11} /> 加规则
                          </button>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          )}

          {/* Tab 2: Internal DNS Rewrites */}
          {activeTab === "rewrites" && (
            <div className="pp-card p-3.5 sm:p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="relative flex-1 min-w-[200px] max-w-sm xl:max-w-md 2xl:max-w-lg">
                  <Search
                    size={13}
                    className="absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                    style={{ color: "var(--text-muted)" }}
                  />
                  <input
                    type="text"
                    className="pp-input w-full !pl-8 text-xs"
                    placeholder="筛选域名或解析目标..."
                    value={rewriteSearch}
                    onChange={(e) => setRewriteSearch(e.target.value)}
                  />
                </div>
                <button type="button" className="pp-btn pp-btn-primary text-xs" onClick={openAddRewrite}>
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
                              {dnsViewMode.supportsRewriteDisable ? (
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
                              ) : (
                                <span
                                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold whitespace-nowrap"
                                  style={{
                                    background: "var(--good-soft)",
                                    color: "var(--good-ink)",
                                  }}
                                >
                                  <CheckCircle2 size={11} />
                                  已启用
                                </span>
                              )}
                            </td>
                            <td className="py-2.5 px-3 align-middle text-right whitespace-nowrap">
                              <div className="flex items-center justify-end gap-1.5">
                                <button
                                  type="button"
                                  className="pp-btn !py-1 !px-2 !gap-1 text-[11px] whitespace-nowrap shrink-0"
                                  onClick={() => openEditRewrite(item)}
                                >
                                  <Pencil size={11} /> 编辑
                                </button>
                                <button
                                  type="button"
                                  className="pp-btn pp-btn-danger !py-1 !px-2 !gap-1 text-[11px] whitespace-nowrap shrink-0"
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

      {/* sing-box 1.14+ Advanced DNS Enhancements (policy.yaml) */}
      <DnsSingboxEnhancementsCard
        policyData={policyData}
        onPolicyUpdated={onPolicyUpdated}
        policyBusy={policyBusy}
        runPolicyMutation={runPolicyMutation}
        aghConfigured={aghConfigured}
        aghTimeoutSeconds={dnsViewMode.isAdguard ? dnsConfig?.timeout_seconds ?? null : null}
        effectiveProvider={dnsViewMode.effectiveProvider}
      />

      {/* Modal: Clear Cache Confirmation */}
      <Modal
        open={confirmClearCache}
        title="确认清空 DNS 缓存"
        onClose={() => setConfirmClearCache(false)}
        maxWidth="max-w-md"
      >
        <div className="space-y-4 text-xs">
          <p className="m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
            {dnsViewMode.isBuiltin
              ? "清空内置 DNS 服务缓存后，后续 DNS 查询将重新向网关 sing-box 上游解析，短时间内可能略微增加首次解析延迟。确定继续吗？"
              : "清空 AdGuard Home 缓存后，后续 DNS 查询将重新向上游解析，短时间内可能略微增加首次解析延迟。确定继续吗？"}
          </p>
          <div className="flex justify-end gap-2">
            <button type="button" className="pp-btn" onClick={() => setConfirmClearCache(false)}>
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

      {/* Modal: Toggle Protection Confirmation (AdGuard Home only) */}
      {dnsViewMode.supportsProtection && (
        <Modal
          open={confirmProtectionNext !== null}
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
              <button type="button" className="pp-btn" onClick={() => setConfirmProtectionNext(null)}>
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
      )}

      {/* Modal: Add / Edit Rewrite */}
      <Modal
        open={rewriteModalOpen}
        title={editingTarget ? "编辑内网域名重写" : "新增内网域名重写"}
        onClose={() => setRewriteModalOpen(false)}
        maxWidth="max-w-md"
      >
        <form onSubmit={handleSaveRewrite} className="space-y-3 text-xs">
          <div className="space-y-1">
            <label className="block font-medium">域名（支持精确域名与泛域名，如 *.home.lan）</label>
            <input
              type="text"
              className="pp-input w-full mono"
              placeholder="nas.home.lan 或 *.home.lan"
              value={formDomain}
              onChange={(e) => setFormDomain(e.target.value)}
              required
            />
          </div>
          <div className="space-y-1">
            <label className="block font-medium">目标地址（IPv4 / IPv6 / CNAME 域名）</label>
            <input
              type="text"
              className="pp-input w-full mono"
              placeholder="192.168.1.50"
              value={formAnswer}
              onChange={(e) => setFormAnswer(e.target.value)}
              required
            />
          </div>
          {dnsViewMode.supportsRewriteDisable ? (
            <label className="flex items-center gap-2 cursor-pointer pt-1">
              <input
                type="checkbox"
                checked={formEnabled}
                onChange={(e) => setFormEnabled(e.target.checked)}
              />
              <span>保存后立即启用此重写规则</span>
            </label>
          ) : (
            <div className="text-[11px] pt-0.5" style={{ color: "var(--text-muted)" }}>
              保存后立即启用并自动刷新缓存。
            </div>
          )}
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" className="pp-btn" onClick={() => setRewriteModalOpen(false)}>
              取消
            </button>
            <button type="submit" className="pp-btn pp-btn-primary" disabled={savingRewrite}>
              {savingRewrite ? "保存中..." : "保存"}
            </button>
          </div>
        </form>
      </Modal>

      {/* Confirm Dialog: Delete Rewrite */}
      <ConfirmDialog
        open={deleteTarget !== null}
        title="确认删除域名重写"
        targetName={deleteTarget ? `${deleteTarget.domain} → ${deleteTarget.answer}` : undefined}
        description="删除后该内网域名将恢复走常规 DNS 上游解析，操作立即生效。"
        confirmLabel="确认删除"
        busy={savingRewrite}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => void handleConfirmDeleteRewrite()}
      />

      {/* Modal: Domain Policy Match Simulation ("查命中") */}
      <Modal
        open={simModalOpen}
        title={`草稿静态模拟：${simDomain}`}
        onClose={() => setSimModalOpen(false)}
        maxWidth="max-w-lg"
      >
        <div className="space-y-3 text-xs">
          {simLoading ? (
            <div className="py-6 text-center" style={{ color: "var(--text-muted)" }}>
              正在根据当前 policy.yaml 草稿模拟规则命中...
            </div>
          ) : simError ? (
            <div style={{ color: "var(--critical-ink)" }}>{simError}</div>
          ) : (
            simResult &&
            (() => {
              const meta = getDecisionMeta(simResult);
              const guidance = getGuardedSourceGuidance(simResult);
              const displayChain = getDisplayChain(simResult);
              const precedingSummary = formatPrecedingSummary(simResult);
              const clients = getClientsMap(simResult);
              const badgeStyle =
                meta.tone === "good"
                  ? { background: "var(--good-soft)", color: "var(--good-ink)" }
                  : { background: "var(--warning-soft)", color: "var(--warning-ink)" };
              return (
                <>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span
                      className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                      style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
                    >
                      草稿静态模拟 · 规则模式（预计出口，非实时 DNS 解析）
                    </span>
                    <span
                      className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                      style={badgeStyle}
                    >
                      {meta.label}
                    </span>
                  </div>

                  {meta.isUncertain ? (
                    <div className="space-y-1.5">
                      <div
                        className="rounded-lg px-3 py-2 flex items-start gap-2 text-[11px]"
                        style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                      >
                        <AlertTriangle size={13} className="shrink-0 mt-0.5" />
                        <span className="min-w-0 break-words">{precedingSummary}</span>
                      </div>
                      {meta.possibleFinal && (
                        <div style={{ color: "var(--text-secondary)" }}>
                          若前置条件均未命中，预计兜底走{" "}
                          <strong className="mono" style={{ color: "var(--text-primary)" }}>
                            {meta.possibleFinalChain.length > 0
                              ? meta.possibleFinalChain.join(" → ")
                              : meta.possibleFinal}
                          </strong>
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="space-y-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {meta.sourceBadge && (
                          <span
                            className="px-1.5 py-0.5 rounded text-[11px] font-semibold"
                            style={{
                              background:
                                meta.source === "native" ? "var(--accent-soft)" : "var(--surface-2)",
                              color:
                                meta.source === "native" ? "var(--accent)" : "var(--text-secondary)",
                            }}
                          >
                            {meta.sourceBadge}
                          </span>
                        )}
                        <span className="pp-chip font-semibold">
                          {simResult.matched_rule?.ident || "兜底 FINAL"}
                        </span>
                        <ArrowRight size={12} style={{ color: "var(--text-muted)" }} />
                        <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                          预计出口
                        </span>
                        {displayChain.map((step, i) => (
                          <React.Fragment key={`${step}-${i}`}>
                            {i > 0 && <ArrowRight size={11} style={{ color: "var(--text-muted)" }} />}
                            <span
                              className={`pp-chip ${i === displayChain.length - 1 ? "pp-chip-scene" : ""}`}
                            >
                              {step}
                            </span>
                          </React.Fragment>
                        ))}
                      </div>
                      {meta.isConditional && precedingSummary && (
                        <div
                          className="rounded-lg px-3 py-2 flex items-start gap-2 text-[11px]"
                          style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                        >
                          <AlertTriangle size={13} className="shrink-0 mt-0.5" />
                          <span className="min-w-0 break-words">{precedingSummary}</span>
                        </div>
                      )}
                    </div>
                  )}

                  <div style={{ color: "var(--text-secondary)" }}>
                    {normalizeMatchDetailText(simResult.match_detail)}
                    {meta.isNonPanelMatch && guidance.shortHint && `（${guidance.shortHint}）`}
                  </div>

                  {clients && (
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                      {(["singbox", "clash", "surge"] as const).map((k) => {
                        const c = clients[k];
                        const label =
                          k === "singbox" ? "sing-box" : k === "clash" ? "Clash / Mihomo" : "Surge";
                        const exitText =
                          c.exit ||
                          c.target ||
                          (k === "singbox" && meta.isUncertain ? "无法确定" : "—");
                        const detailNote = c.note || (k === "singbox" ? clients.singbox.warn : "");
                        const borderColor =
                          c.status === "error"
                            ? "var(--critical)"
                            : c.status === "warn"
                              ? "var(--warning)"
                              : "var(--border)";
                        const exitColor =
                          c.status === "error"
                            ? "var(--critical-ink)"
                            : c.status === "warn"
                              ? "var(--warning-ink)"
                              : "var(--accent)";
                        return (
                          <div
                            key={k}
                            className="p-2.5 rounded-lg space-y-1"
                            style={{ background: "var(--surface-2)", border: `1px solid ${borderColor}` }}
                          >
                            <div className="font-semibold">{label}</div>
                            <div className="mono text-[11px]" style={{ color: exitColor }}>
                              {exitText}
                            </div>
                            {detailNote && (
                              <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                                {detailNote}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}

                  <div
                    className="flex justify-end gap-2 pt-2"
                    style={{ borderTop: "1px solid var(--grid)" }}
                  >
                    <button type="button" className="pp-btn" onClick={() => setSimModalOpen(false)}>
                      关闭
                    </button>
                    <button
                      type="button"
                      className={meta.canAdjustPanel ? "pp-btn pp-btn-primary" : "pp-btn"}
                      onClick={() => {
                        setSimModalOpen(false);
                        onAddRule(simResult.domain);
                      }}
                    >
                      {meta.canAdjustPanel ? (
                        <>
                          <Plus size={12} /> 加规则
                        </>
                      ) : (
                        <>
                          <Code2 size={12} /> {guidance.dnsActionLabel}
                        </>
                      )}
                    </button>
                  </div>
                </>
              );
            })()
          )}
        </div>
      </Modal>

      {/* DNS Engine & Connection Settings Modal */}
      <Modal
        open={configModalOpen}
        title="DNS 引擎与连接设置"
        onClose={() => {
          setConfigModalOpen(false);
          setConfirmDisconnect(false);
        }}
        maxWidth="max-w-xl"
      >
        <form onSubmit={handleSaveConfig} className="space-y-3.5 text-xs">
          <div className="space-y-1.5">
            <label className="block font-semibold">DNS 引擎模式</label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {DNS_PROVIDER_OPTIONS.map((opt) => {
                const active = cfgProvider === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => {
                      setCfgProvider(opt.id);
                      setTestResult(null);
                      setConfirmDisconnect(false);
                    }}
                    className="rounded-xl p-2.5 text-left cursor-pointer transition space-y-1"
                    style={{
                      background: active ? "var(--accent-soft)" : "var(--surface-2)",
                      border: `1.5px solid ${active ? "var(--accent)" : "var(--border)"}`,
                    }}
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <span
                        className="font-semibold"
                        style={{ color: active ? "var(--accent)" : "var(--text-primary)" }}
                      >
                        {opt.title}
                      </span>
                      <span
                        className="text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0"
                        style={{
                          background: active ? "var(--accent)" : "var(--chip)",
                          color: active ? "#ffffff" : "var(--text-secondary)",
                        }}
                      >
                        {opt.badge}
                      </span>
                    </div>
                    <p className="text-[11px] m-0 leading-snug" style={{ color: "var(--text-secondary)" }}>
                      {opt.summary}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          {(cfgProvider === "builtin" || (cfgProvider === "auto" && Boolean(dnsConfig?.builtin_available))) && (
            dnsConfig?.builtin_available ? (
              <div
                className="rounded-lg p-3 text-xs space-y-1"
                style={{
                  background: "var(--good-soft)",
                  border: "1px solid var(--good)",
                  color: "var(--good-ink)",
                }}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="font-semibold">内置 DNS 服务已就绪</div>
                  <button
                    type="button"
                    className="pp-btn !px-2 !py-0.5 !text-[11px] !h-auto shrink-0"
                    disabled={!dnsViewMode.isBuiltin}
                    title={
                      dnsViewMode.isBuiltin
                        ? "编辑内置 DNS 主上游与备用上游"
                        : "请先保存切换至内置 DNS 模式后再编辑上游"
                    }
                    onClick={() => {
                      setConfigModalOpen(false);
                      openUpstreamsModal();
                    }}
                  >
                    <Pencil size={11} /> 编辑上游
                  </button>
                </div>
                <div className="mono text-[11px] opacity-90">
                  监听 {builtinSummary.listen} · 上游 sing-box {builtinSummary.upstream}
                  {builtinSummary.fallbackUpstreams.length > 0
                    ? ` · 备用 ${builtinSummary.fallbackUpstreams.join(", ")}`
                    : ""}
                  {" · "}重写规则 {builtinSummary.rewritesCount} 条
                </div>
              </div>
            ) : (
              <div
                className="rounded-lg p-3 text-xs space-y-1"
                style={{
                  background: "var(--warning-soft)",
                  border: "1px solid var(--warning)",
                  color: "var(--warning-ink)",
                }}
              >
                <div className="font-semibold">原生网关尚未开启内置 DNS 服务</div>
                <div className="text-[11px] leading-relaxed">
                  请先释放网关宿主机 <code className="mono">53</code> 端口并在网关配置 <code className="mono">{BUILTIN_DNS_ENABLE_ENV}</code> 后重启网关生效。保存此模式无需填写 AdGuard Home 地址。
                </div>
              </div>
            )
          )}

          {cfgProvider === "disabled" && (
            <div className="text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
              停用后将关闭面板 DNS 查询日志与域名重写入口，不影响网关 sing-box 正常分流解析。
            </div>
          )}

          {shouldShowAghFields(cfgProvider) && (
            <>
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
                  <label className="block mb-1 font-medium">
                    AdGuard Home 地址{cfgProvider === "auto" ? "（自动模式下可选）" : ""}
                  </label>
                  <input
                    className="pp-input w-full mono"
                    placeholder="http://192.168.1.3 或 http://192.168.1.3:3000"
                    value={cfgUrl}
                    onChange={(e) => {
                      setCfgUrl(e.target.value);
                      setCfgAghDirty(true);
                    }}
                    required={cfgProvider === "adguard" && !dnsConfig?.configured}
                  />
                  {cfgProvider === "auto" && (
                    <p className="mt-1 mb-0 text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
                      自动模式下若已保存外接 AGH 配置仍会优先沿用；如需切回内置，请直接选择「内置 DNS 服务」或点击下方「断开连接并清除配置」。
                    </p>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block mb-1 font-medium">用户名（可选）</label>
                    <input
                      className="pp-input w-full"
                      placeholder="例如：admin"
                      value={cfgUsername}
                      onChange={(e) => {
                        setCfgUsername(e.target.value);
                        setCfgAghDirty(true);
                      }}
                    />
                  </div>
                  <div>
                    <label className="block mb-1 font-medium">请求超时（秒）</label>
                    <input
                      type="number"
                      min={1}
                      max={60}
                      step={1}
                      className="pp-input w-full mono"
                      value={cfgTimeout}
                      onChange={(e) => {
                        setCfgTimeout(Number(e.target.value));
                        setCfgAghDirty(true);
                      }}
                    />
                  </div>
                </div>

                <div>
                  <label className="block mb-1 font-medium">密码</label>
                  <input
                    type="password"
                    className="pp-input w-full mono"
                    placeholder={
                      dnsConfig?.password_set && !cfgClearPassword
                        ? "已设置密码，留空则保持不变"
                        : "如实例未开启认证可留空"
                    }
                    value={cfgPassword}
                    disabled={cfgClearPassword}
                    onChange={(e) => {
                      setCfgPassword(e.target.value);
                      setCfgAghDirty(true);
                    }}
                  />
                  {dnsConfig?.password_set && (
                    <label className="inline-flex items-center gap-1.5 mt-1.5 cursor-pointer" style={{ color: "var(--text-secondary)" }}>
                      <input
                        type="checkbox"
                        checked={cfgClearPassword}
                        onChange={(e) => {
                          setCfgClearPassword(e.target.checked);
                          if (e.target.checked) setCfgPassword("");
                          setCfgAghDirty(true);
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
                      <div className="font-semibold flex items-center gap-1.5">
                        <CheckCircle2 size={13} className="shrink-0" />
                        <span>连接成功 · AdGuard Home {testResult.version || "已响应"}（{testResult.latency_ms} ms）</span>
                      </div>
                      <div className="opacity-90">
                        运行状态：{testResult.running ? "运行中" : "已停止"} · 过滤保护：
                        {testResult.protection_enabled ? "已开启" : "已关闭"}
                      </div>
                    </>
                  ) : (
                    <div className="flex items-center gap-1.5">
                      <AlertTriangle size={13} className="shrink-0" />
                      <span>连接测试失败：{testResult.error || "未知错误"}</span>
                    </div>
                  )}
                </div>
              )}

              <div
                className="text-[11px] leading-relaxed flex items-start gap-1.5"
                style={{ color: "var(--text-muted)" }}
              >
                <Lock size={12} className="shrink-0 mt-0.5" />
                <span>凭据以 <code className="mono">0600</code> 权限保存在 <code className="mono">/secrets/agh.env</code>，仅后端本地使用，界面不回显明文密码。</span>
              </div>
            </>
          )}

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
                {shouldShowAghFields(cfgProvider) && (
                  <button
                    type="button"
                    className="pp-btn"
                    disabled={testingConn || !cfgUrl.trim()}
                    onClick={() => void handleTestConnection()}
                  >
                    <Zap size={13} className={testingConn ? "animate-pulse" : ""} />
                    {testingConn ? "测试中..." : "测试连接"}
                  </button>
                )}
                {shouldShowAghFields(cfgProvider) && dnsConfig?.source === "file" && (
                  <button
                    type="button"
                    className="pp-btn pp-btn-danger"
                    onClick={() => setConfirmDisconnect(true)}
                  >
                    <Trash2 size={13} /> 断开连接并清除配置
                  </button>
                )}
              </div>
              <div className="flex items-center gap-2">
                <button type="button" className="pp-btn" onClick={() => setConfigModalOpen(false)}>
                  取消
                </button>
                <button
                  type="submit"
                  className="pp-btn pp-btn-primary"
                  disabled={savingConfig || !canSaveDnsConfig(cfgProvider, cfgUrl, Boolean(dnsConfig?.configured))}
                >
                  {savingConfig ? "保存中..." : "保存修改"}
                </button>
              </div>
            </div>
          )}
        </form>
      </Modal>

      {/* Builtin DNS Upstreams Editor Modal */}
      <Modal
        open={upstreamsModalOpen}
        onClose={closeUpstreamsModal}
        title="编辑内置 DNS 上游"
      >
        <form onSubmit={(e) => void handleSaveUpstreams(e)} className="space-y-4 text-xs">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <span
              className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium"
              style={{
                background:
                  builtinSummary.upstreamsSource === "file" ? "var(--accent-soft)" : "var(--chip)",
                color:
                  builtinSummary.upstreamsSource === "file"
                    ? "var(--accent)"
                    : "var(--text-secondary)",
              }}
            >
              {builtinSummary.upstreamsSource === "file"
                ? "来源：WebUI 覆盖（持久化）"
                : "来源：环境变量默认"}
            </span>
            {builtinSummary.primaryDegraded && (
              <span
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-semibold"
                style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
              >
                <AlertTriangle size={12} />
                当前主上游处于降级状态
              </span>
            )}
          </div>

          <div>
            <label className="block mb-1 font-semibold">主上游 DNS（必填）</label>
            <input
              className="pp-input w-full mono"
              placeholder="127.0.0.1:1053 或 10.0.0.22:53"
              value={upstreamsPrimary}
              onChange={(e) => {
                setUpstreamsPrimary(e.target.value);
                if (upstreamsError) setUpstreamsError("");
              }}
              disabled={savingUpstreams || resettingUpstreams || confirmResetUpstreams}
              required
            />
            <p className="mt-1 mb-0 text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
              支持 IPv4、IPv6（如 <code className="mono">[::1]:53</code>）或域名；省略端口默认使用{" "}
              <code className="mono">:53</code>。
            </p>
            <p className="mt-1 mb-0 text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
              主上游默认应指向同机 <code className="mono">sing-box</code>（如{" "}
              <code className="mono">127.0.0.1:1053</code>）；切勿指向内置 DNS 自身监听地址与端口（如省略端口默认{" "}
              <code className="mono">:53</code> 的 <code className="mono">127.0.0.1</code>），避免形成解析环路。
            </p>
          </div>

          <div>
            <label className="block mb-1 font-semibold">
              备用上游 DNS（可选，最多 {builtinSummary.maxFallbackUpstreams} 个）
            </label>
            <textarea
              className="pp-input w-full mono"
              rows={4}
              placeholder={"127.0.0.1:1053\n223.5.5.5:53"}
              value={upstreamsFallbackText}
              onChange={(e) => {
                setUpstreamsFallbackText(e.target.value);
                if (upstreamsError) setUpstreamsError("");
              }}
              disabled={savingUpstreams || resettingUpstreams || confirmResetUpstreams}
            />
            <p className="mt-1 mb-0 text-[11px]" style={{ color: "var(--text-muted)" }}>
              每行一个或用逗号分隔，按顺序故障转移；留空表示关闭备用上游。
            </p>
          </div>

          <div
            className="rounded-lg px-3 py-2 text-[11px] leading-relaxed"
            style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
          >
            保存后立即热生效，自动清空 DNS 缓存并重置主上游熔断状态，无需重启容器。
          </div>

          {upstreamsError && (
            <div
              className="rounded-lg p-2.5 text-xs flex items-start gap-1.5"
              style={{
                background: "var(--critical-soft)",
                border: "1px solid var(--critical)",
                color: "var(--critical-ink)",
              }}
            >
              <AlertTriangle size={14} className="shrink-0 mt-0.5" />
              <span>{upstreamsError}</span>
            </div>
          )}

          {confirmResetUpstreams ? (
            <div
              className="rounded-lg p-3 space-y-2.5"
              style={{
                background: "var(--critical-soft)",
                border: "1px solid var(--critical)",
                color: "var(--critical-ink)",
              }}
            >
              <div className="font-medium leading-relaxed">
                确认恢复为环境变量默认上游？将删除 WebUI 持久化配置并恢复环境变量默认值，同时清空 DNS 缓存并重置主上游熔断状态。
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  className="pp-btn"
                  disabled={resettingUpstreams}
                  onClick={() => setConfirmResetUpstreams(false)}
                >
                  取消
                </button>
                <button
                  type="button"
                  className="pp-btn pp-btn-danger"
                  disabled={savingUpstreams || resettingUpstreams}
                  onClick={() => void handleResetUpstreams()}
                >
                  {resettingUpstreams ? "恢复中..." : "确认恢复默认"}
                </button>
              </div>
            </div>
          ) : (
            <div
              className="flex flex-wrap items-center justify-between gap-2 pt-2"
              style={{ borderTop: "1px solid var(--grid)" }}
            >
              <div>
                {builtinSummary.upstreamsSource === "file" && (
                  <button
                    type="button"
                    className="pp-btn"
                    disabled={savingUpstreams || resettingUpstreams}
                    onClick={() => {
                      setUpstreamsError("");
                      setConfirmResetUpstreams(true);
                    }}
                  >
                    恢复环境变量默认
                  </button>
                )}
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  className="pp-btn"
                  disabled={savingUpstreams || resettingUpstreams}
                  onClick={closeUpstreamsModal}
                >
                  取消
                </button>
                <button
                  type="submit"
                  className="pp-btn pp-btn-primary"
                  disabled={savingUpstreams || resettingUpstreams || !upstreamsPrimary.trim()}
                >
                  {savingUpstreams ? "保存中..." : "保存并生效"}
                </button>
              </div>
            </div>
          )}
        </form>
      </Modal>
    </div>
  );
}
