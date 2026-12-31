import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Compass,
  Copy,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  Loader2,
  Lock,
  Network,
  Plus,
  Radar,
  RefreshCw,
  Rocket,
  Server,
  Shield,
  Trash2,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { MixedLoopbackReset } from "./GatewayOverlayPanel";
import { NativeGatewayStatusCard, type NativeProbeSnapshot } from "./NativeGatewayStatusCard";
import { useToast } from "./ToastProvider";
import type {
  ConnAgentEntry,
  DeploymentMode,
  GatewayAccessType,
  GatewayTestResponse,
  OverlayPreset,
  SSHSettingsResponse,
  SSHTestResponse,
  UniFiTestResponse,
} from "../types";
import {
  type OpenWrtFormState,
  applyOpenWrtTestResponse,
  buildOpenWrtSavePayload,
  buildOpenWrtTestPayload,
  canSaveOpenWrtForm,
  createEmptyOpenWrtFormState,
  hydrateOpenWrtFormFromResponse,
  isSameOpenWrtTarget,
  parseOpenWrtFormPort,
  updateOpenWrtFormField,
} from "../utils/openwrtForm";
import {
  type ASUSFormState,
  applyASUSTestResponse,
  buildASUSSavePayload,
  buildASUSTestPayload,
  canSaveASUSForm,
  createEmptyASUSFormState,
  hydrateASUSFormFromResponse,
  isSameASUSTarget,
  parseASUSFormPort,
  updateASUSFormField,
} from "../utils/asusForm";
import {
  controlTransport,
  DEFAULT_GATEWAY_CTL_SOCKET,
  DEPLOYMENT_MODE_OPTIONS,
  GATEWAY_ACCESS_OPTIONS,
  OVERLAY_PRESET_DEFAULTS,
  gatewayStepAction,
  mixedLoopbackPatch,
  requiresControllerSecret,
  RELOAD_CMD_PRESETS,
  copyToClipboard,
  extractHostFromUrl,
  isLoopbackUrl,
} from "../utils/settingsMeta";

type GatewayType = GatewayAccessType;

interface UnifiedMatchResult {
  kind: "ok" | "needs_secret" | "warn" | "error";
  text: string;
}

function extractHostFromSsh(rawSsh: string): string {
  const s = (rawSsh || "").trim();
  if (!s) return "";
  const atIdx = s.lastIndexOf("@");
  const hostPart = (atIdx >= 0 ? s.slice(atIdx + 1) : s).trim();
  if (!hostPart) return "";
  if (hostPart.startsWith("[")) {
    const endIdx = hostPart.indexOf("]");
    return endIdx > 1 ? hostPart.slice(1, endIdx) : hostPart;
  }
  const colonIdx = hostPart.lastIndexOf(":");
  if (colonIdx > 0 && /^\d+$/.test(hostPart.slice(colonIdx + 1))) {
    return hostPart.slice(0, colonIdx);
  }
  return hostPart;
}

function formatHostForUrl(host: string): string {
  const h = host.trim();
  if (!h) return "";
  if (h.includes(":") && !h.startsWith("[")) return `[${h}]`;
  return h;
}

function extractPortFromUrl(rawUrl: string): number | null {
  const s = (rawUrl || "").trim();
  if (!s) return null;
  try {
    const parsed = new URL(s);
    if (parsed.port) {
      const p = Number(parsed.port);
      if (Number.isInteger(p) && p >= 1 && p <= 65535) return p;
    }
  } catch {
    // ignore invalid URL
  }
  return null;
}

function extractPortFromListen(listenAddr: string | null | undefined): number | null {
  const s = (listenAddr || "").trim();
  const m = s.match(/:(\d{1,5})$/);
  if (!m) return null;
  const p = Number(m[1]);
  return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : null;
}

function replaceUrlPort(rawUrl: string, port: number): string {
  const s = (rawUrl || "").trim();
  if (!s) return "";
  try {
    const parsed = new URL(s);
    parsed.port = String(port);
    return parsed.toString().replace(/\/$/, "");
  } catch {
    return s;
  }
}

interface SetupWizardProps {
  reopenMode?: boolean;
  onCompleted: () => void | Promise<void>;
  onCancel?: () => void;
  onInventoryChanged?: () => void;
  onLogout?: () => void;
}

const STEP_ITEMS = [
  { num: 1, title: "运行模式与访问地址", icon: <Compass size={14} /> },
  { num: 2, title: "代理网关对接", icon: <Server size={14} /> },
  { num: 3, title: "DNS 与可选集成", icon: <Shield size={14} /> },
  { num: 4, title: "初始节点与首次切管", icon: <Rocket size={14} /> },
] as const;

export function SetupWizard({
  reopenMode = false,
  onCompleted,
  onCancel,
  onInventoryChanged,
  onLogout,
}: SetupWizardProps) {
  const { flash } = useToast();
  const [step, setStep] = useState<number>(1);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const subChangedRef = useRef(false);

  // Step 1: Mode & Base URL
  const [deploymentMode, setDeploymentMode] = useState<DeploymentMode>("pbr_router");
  const [subBaseUrl, setSubBaseUrl] = useState("");

  // Step 2: Gateway Type-First Fast Path, Native Control Plane, Clash API, Overlay & SSH
  const [gatewayType, setGatewayType] = useState<GatewayType>("native_gateway");
  const [httpControl, setHttpControl] = useState(false);
  const [gatewayCtlSocket, setGatewayCtlSocket] = useState(DEFAULT_GATEWAY_CTL_SOCKET);
  const [gatewayCtlUrl, setGatewayCtlUrl] = useState("");
  const [gatewayCtlToken, setGatewayCtlToken] = useState("");
  const [gatewayCtlTokenSet, setGatewayCtlTokenSet] = useState(false);
  const [gatewayCtlTokenFileAvail, setGatewayCtlTokenFileAvail] = useState(false);
  const [clearGatewayCtlToken, setClearGatewayCtlToken] = useState(false);
  const [nativeProbing, setNativeProbing] = useState(false);
  const [nativeProbe, setNativeProbe] = useState<NativeProbeSnapshot | null>(null);

  const [gatewayIp, setGatewayIp] = useState("");
  const [clashPort, setClashPort] = useState(9095);
  const [customApiUrlOverride, setCustomApiUrlOverride] = useState(false);
  const [customSshOverride, setCustomSshOverride] = useState(false);
  const [customReloadOverride, setCustomReloadOverride] = useState(false);
  const [customReloadMode, setCustomReloadMode] = useState(false);
  const [showAdvancedStep2, setShowAdvancedStep2] = useState(false);

  const [gatewayApiUrl, setGatewayApiUrl] = useState("");
  const [gatewaySecret, setGatewaySecret] = useState("");
  const [gatewaySecretSet, setGatewaySecretSet] = useState(false);
  const [secretPromptRequired, setSecretPromptRequired] = useState(false);
  const [clearGatewaySecret, setClearGatewaySecret] = useState(false);
  const [testingGateway, setTestingGateway] = useState(false);
  const [gatewayTestRes, setGatewayTestRes] = useState<GatewayTestResponse | null>(null);

  const [overlayPreset, setOverlayPreset] = useState<OverlayPreset>("native_gateway");
  const [tproxyPort, setTproxyPort] = useState(7895);
  const [dnsPort, setDnsPort] = useState(1053);
  const [mixedPort, setMixedPort] = useState(7890);
  const [resetMixed, setResetMixed] = useState<boolean | null>(null);
  const [overlaySecretSet, setOverlaySecretSet] = useState(false);
  const [clashApiListen, setClashApiListen] = useState("127.0.0.1:9095");
  const [cacheFilePath, setCacheFilePath] = useState("/var/lib/policygate-gateway/cache.db");
  const [overlayDirty, setOverlayDirty] = useState(false);

  const [routerSsh, setRouterSsh] = useState("");
  const [reloadCmd, setReloadCmd] = useState("/etc/init.d/momo restart");
  const [localCheckUrl, setLocalCheckUrl] = useState("http://127.0.0.1:9095/version");
  const [sshInfo, setSshInfo] = useState<SSHSettingsResponse | null>(null);
  const [generatingKey, setGeneratingKey] = useState(false);
  const [unifiedRunning, setUnifiedRunning] = useState(false);
  const [unifiedResult, setUnifiedResult] = useState<UnifiedMatchResult | null>(null);

  // Step 3: AdGuard Home, Fetch Proxy, Optional Integrations
  const [aghUrl, setAghUrl] = useState("");
  const [aghUsername, setAghUsername] = useState("");
  const [aghPassword, setAghPassword] = useState("");
  const [aghPasswordSet, setAghPasswordSet] = useState(false);
  const [aghConfigured, setAghConfigured] = useState(false);
  const [testingAgh, setTestingAgh] = useState(false);
  const [savingAgh, setSavingAgh] = useState(false);
  const [aghTestMsg, setAghTestMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const [subFetchProxy, setSubFetchProxy] = useState("");
  const [showMoreIntegrations, setShowMoreIntegrations] = useState(false);

  const [unifiUrl, setUnifiUrl] = useState("");
  const [unifiApiKey, setUnifiApiKey] = useState("");
  const [unifiHasKey, setUnifiHasKey] = useState(false);
  const [unifiSite, setUnifiSite] = useState("default");
  const [unifiVerifySsl, setUnifiVerifySsl] = useState(false);
  const [testingUnifi, setTestingUnifi] = useState(false);
  const [savingUnifi, setSavingUnifi] = useState(false);
  const [unifiTestRes, setUnifiTestRes] = useState<UniFiTestResponse | null>(null);

  const [routerSyncTab, setRouterSyncTab] = useState<"unifi" | "openwrt" | "asus">("unifi");
  const [owForm, setOwForm] = useState<OpenWrtFormState>(() => createEmptyOpenWrtFormState());
  const [testingOpenwrt, setTestingOpenwrt] = useState(false);
  const [savingOpenwrt, setSavingOpenwrt] = useState(false);
  const [asForm, setAsForm] = useState<ASUSFormState>(() => createEmptyASUSFormState());
  const [testingAsus, setTestingAsus] = useState(false);
  const [savingAsus, setSavingAsus] = useState(false);

  const [connAgents, setConnAgents] = useState<ConnAgentEntry[]>([]);

  // Step 4: First Subscription & Cutover
  const [subName, setSubName] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [subUseProxy, setSubUseProxy] = useState(false);
  const [addingSub, setAddingSub] = useState(false);
  const [addedSubSummary, setAddedSubSummary] = useState<string | null>(null);
  const [singboxSubUrl, setSingboxSubUrl] = useState("");
  const [completing, setCompleting] = useState(false);

  const loadInitial = useCallback(async () => {
    setLoading(true);
    try {
      const [settings, overlay, ssh, dnsCfg, unifiCfg, owCfg, asCfg] = await Promise.all([
        api.getRuntimeSettings(),
        api.getGatewayOverlay(),
        api.getSshSettings(),
        api.getDnsConfig(),
        api.getUnifiSettings(),
        api.getOpenwrtSettings(),
        api.getAsusSettings(),
      ]);

      setDeploymentMode(settings.deployment_mode);
      setSubBaseUrl(settings.sub_base_url || window.location.origin);
      setSubFetchProxy(settings.sub_fetch_proxy || "");
      setConnAgents(settings.conn_agents || []);

      setHttpControl(settings.gateway_ctl_socket === "");
      setGatewayCtlSocket(settings.gateway_ctl_socket ?? DEFAULT_GATEWAY_CTL_SOCKET);
      setGatewayCtlUrl(settings.gateway_ctl_url || "");
      setGatewayCtlTokenSet(Boolean(settings.gateway_ctl_token_set));
      setGatewayCtlTokenFileAvail(Boolean(settings.gateway_ctl_token_file_available));

      const reloadLower = (settings.gateway_reload_cmd || "").toLowerCase();
      const cacheLower = (overlay.cache_file_path || "").toLowerCase();
      const inferredType: GatewayType =
        settings.gateway_driver === "native_agent" || overlay.preset === "native_gateway"
          ? "native_gateway"
          : reloadLower.includes("momo") ||
            overlay.preset === "openwrt_momo" ||
            cacheLower.includes("/momo/")
          ? "openwrt_momo"
          : "linux_singbox";
      setGatewayType(inferredType);

      const initialIp =
        extractHostFromUrl(settings.gateway_api_url) || extractHostFromSsh(settings.router_ssh);
      const initialPort =
        extractPortFromUrl(settings.gateway_api_url) ??
        extractPortFromListen(overlay.clash_api_listen) ??
        9095;
      setGatewayIp(initialIp);
      setClashPort(initialPort);

      const formattedInitialHost = formatHostForUrl(initialIp);
      const expectedApiUrl = formattedInitialHost
        ? `http://${formattedInitialHost}:${initialPort}`
        : "";
      const rawApiUrl = (settings.gateway_api_url || "").trim();
      setCustomApiUrlOverride(
        Boolean(rawApiUrl && rawApiUrl.replace(/\/$/, "") !== expectedApiUrl)
      );
      setGatewayApiUrl(rawApiUrl || expectedApiUrl);

      const expectedSsh = formattedInitialHost ? `root@${formattedInitialHost}` : "";
      const rawSsh = (settings.router_ssh || "").trim();
      setCustomSshOverride(Boolean(rawSsh && rawSsh !== expectedSsh));
      setRouterSsh(rawSsh || expectedSsh);

      const defaultReloadForType =
        inferredType === "openwrt_momo"
          ? "/etc/init.d/momo restart"
          : "/etc/init.d/sing-box restart";
      const loadedReload = (settings.gateway_reload_cmd || "").trim() || defaultReloadForType;
      setReloadCmd(loadedReload);
      setCustomReloadOverride(loadedReload !== defaultReloadForType);
      setCustomReloadMode(!RELOAD_CMD_PRESETS.some((p) => p.value === loadedReload));
      setLocalCheckUrl(settings.gateway_local_check_url || `http://127.0.0.1:${initialPort}/version`);

      setGatewaySecretSet(settings.gateway_api_secret_set);
      setSecretPromptRequired(false);

      setOverlaySecretSet(overlay.clash_api_secret_set);
      setResetMixed(overlay.mixed_needs_loopback ? false : null);
      if (!overlay.exists) {
        const def = OVERLAY_PRESET_DEFAULTS[inferredType];
        setOverlayPreset(inferredType);
        setTproxyPort(def.tproxy_port);
        setDnsPort(def.dns_port);
        setMixedPort(def.mixed_port);
        setClashApiListen(def.clash_api_listen);
        setCacheFilePath(def.cache_file_path);
      } else {
        setOverlayPreset(overlay.preset);
        setTproxyPort(overlay.tproxy_port);
        setDnsPort(overlay.dns_port);
        setMixedPort(overlay.mixed_port);
        setClashApiListen(overlay.clash_api_listen);
        setCacheFilePath(overlay.cache_file_path);
      }
      setOverlayDirty(false);

      setSshInfo(ssh);

      setAghUrl(dnsCfg.url || "");
      setAghUsername(dnsCfg.username || "");
      setAghPasswordSet(dnsCfg.password_set);
      setAghConfigured(dnsCfg.configured);

      setUnifiUrl(unifiCfg.url || "");
      setUnifiHasKey(unifiCfg.has_api_key);
      setUnifiSite(unifiCfg.site || "default");
      setUnifiVerifySsl(Boolean(unifiCfg.verify_ssl));

      setOwForm(hydrateOpenWrtFormFromResponse(owCfg));
      setAsForm(hydrateASUSFormFromResponse(asCfg));
      if (owCfg.configured && !unifiCfg.configured) {
        setRouterSyncTab("openwrt");
      } else if (asCfg.configured && !unifiCfg.configured) {
        setRouterSyncTab("asus");
      }
    } catch (ex) {
      flash("error", `加载引导初始配置失败：${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      setLoading(false);
    }
  }, [flash]);

  useEffect(() => {
    void loadInitial();
  }, [loadInitial]);

  // Refresh revealed sing-box subscription URL when entering Step 4
  useEffect(() => {
    if (step !== 4) return;
    void api
      .getSubscriptionLinks(true)
      .then((res) => {
        const sbLink = res.links.find((item) => item.target === "singbox" && !item.device);
        if (sbLink) setSingboxSubUrl(sbLink.url);
      })
      .catch(() => {});
  }, [step]);

  const normalizedGatewayHost = useMemo(
    () => formatHostForUrl(extractHostFromUrl(gatewayIp) || gatewayIp.trim()),
    [gatewayIp]
  );
  const effectiveApiUrl = useMemo(() => {
    if (customApiUrlOverride) return gatewayApiUrl.trim();
    if (normalizedGatewayHost) return `http://${normalizedGatewayHost}:${clashPort}`;
    return gatewayApiUrl.trim();
  }, [customApiUrlOverride, gatewayApiUrl, normalizedGatewayHost, clashPort]);

  const effectiveSsh = useMemo(() => {
    if (customSshOverride) return routerSsh.trim();
    if (normalizedGatewayHost) return `root@${normalizedGatewayHost}`;
    return routerSsh.trim();
  }, [customSshOverride, routerSsh, normalizedGatewayHost]);

  const gatewayHost = useMemo(
    () => extractHostFromUrl(effectiveApiUrl) || extractHostFromUrl(gatewayIp) || gatewayIp.trim(),
    [effectiveApiUrl, gatewayIp]
  );
  const loopbackHint = useMemo(() => isLoopbackUrl(subBaseUrl), [subBaseUrl]);

  const handleSelectGatewayType = (nextType: GatewayType) => {
    if (nextType === gatewayType) return;
    setGatewayType(nextType);
    setUnifiedResult(null);
    setGatewayTestRes(null);
    setNativeProbe(null);
    setSecretPromptRequired(false);

    const def = OVERLAY_PRESET_DEFAULTS[nextType];
    setOverlayPreset(nextType);
    setTproxyPort(def.tproxy_port);
    setDnsPort(def.dns_port);
    setMixedPort(def.mixed_port);
    setClashApiListen(def.clash_api_listen);
    setCacheFilePath(def.cache_file_path);
    setOverlayDirty(true);

    if (nextType !== "native_gateway" && !customReloadOverride) {
      const nextReload =
        nextType === "openwrt_momo" ? "/etc/init.d/momo restart" : "/etc/init.d/sing-box restart";
      setReloadCmd(nextReload);
      setCustomReloadMode(false);
    }
  };

  const handleNativeDetectAndTest = async () => {
    setNativeProbing(true);
    setNativeProbe(null);
    setGatewayTestRes(null);
    try {
      const t0 = Date.now();
      const detectRes = await api.detectGatewayOverlay({
        gateway_driver: "native_agent",
        ...controlTransport(httpControl, gatewayCtlSocket, gatewayCtlUrl),
        gateway_ctl_token: gatewayCtlToken || undefined,
        use_saved_ctl_token: !clearGatewayCtlToken && !gatewayCtlToken,
      });
      const elapsed = Date.now() - t0;

      if (!detectRes.ok) {
        setNativeProbe({ ok: false, error: detectRes.error || "无法连接内置原生网关控制口" });
        flash("error", detectRes.error || "原生网关探测失败");
        return;
      }

      if (detectRes.preset) setOverlayPreset(detectRes.preset);
      if (typeof detectRes.tproxy_port === "number") setTproxyPort(detectRes.tproxy_port);
      if (typeof detectRes.dns_port === "number") setDnsPort(detectRes.dns_port);
      if (typeof detectRes.mixed_port === "number") setMixedPort(detectRes.mixed_port);
      if (detectRes.clash_api_listen) setClashApiListen(detectRes.clash_api_listen);
      if (detectRes.cache_file_path) setCacheFilePath(detectRes.cache_file_path);
      setOverlayDirty(true);

      const detectedPort = extractPortFromListen(detectRes.clash_api_listen);
      if (detectedPort) {
        setClashPort(detectedPort);
      }
      if (detectRes.clash_api_secret_set) {
        setSecretPromptRequired(true);
      }

      let clashApiOk: boolean | null = null;
      const testApiUrl = gatewayApiUrl.trim();
      if (testApiUrl) {
        try {
          const gwRes = await api.testGatewayConnection({
            url: testApiUrl,
            secret: gatewaySecret || undefined,
            use_saved_secret: !clearGatewaySecret && !gatewaySecret,
          });
          clashApiOk = gwRes.ok;
          if (!gwRes.ok && (gwRes.status_code === 401 || gwRes.status_code === 403)) {
            setSecretPromptRequired(true);
          }
        } catch {
          clashApiOk = false;
        }
      }

      setNativeProbe({
        ok: true,
        endpoint: detectRes.endpoint,
        singboxVersion: detectRes.singbox_version,
        singboxTags: detectRes.singbox_tags || [],
        capabilities: detectRes.capabilities || {},
        networkMode: detectRes.network_mode,
        proxyEngine: detectRes.proxy_engine,
        lkgAvailable: detectRes.lkg_available,
        health: detectRes.health,
        tproxyPort: detectRes.tproxy_port,
        dnsPort: detectRes.dns_port,
        mixedPort: detectRes.mixed_port,
        clashApiOk,
        latencyMs: elapsed,
      });
      flash(
        "ok",
        `原生网关探测成功：sing-box ${detectRes.singbox_version || "在线"}（TProxy ${
          detectRes.tproxy_port ?? 7895
        } / DNS ${detectRes.dns_port ?? 1053}）`
      );
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      setNativeProbe({ ok: false, error: msg });
      flash("error", msg);
    } finally {
      setNativeProbing(false);
    }
  };

  const handleGatewayIpChange = (rawValue: string) => {
    setGatewayIp(rawValue);
    setUnifiedResult(null);
    setGatewayTestRes(null);
    setSecretPromptRequired(false);

    const parsedHost = formatHostForUrl(extractHostFromUrl(rawValue) || rawValue.trim());
    if (!customApiUrlOverride) {
      setGatewayApiUrl(parsedHost ? `http://${parsedHost}:${clashPort}` : "");
    }
    if (!customSshOverride) {
      setRouterSsh(parsedHost ? `root@${parsedHost}` : "");
    }
  };

  const handleSaveStep1AndNext = async () => {
    setSaving(true);
    try {
      await api.updateRuntimeSettings({
        deployment_mode: deploymentMode,
        sub_base_url: subBaseUrl.trim(),
      });
      flash("ok", "已保存运行模式与面板访问地址");
      setStep(2);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSaving(false);
    }
  };

  const handleTestGateway = async () => {
    if (!effectiveApiUrl) {
      flash("warn", "请先填写网关局域网 IP 或 Clash API 地址");
      return;
    }
    setTestingGateway(true);
    setGatewayTestRes(null);
    setUnifiedResult(null);
    try {
      const res = await api.testGatewayConnection({
        url: effectiveApiUrl,
        secret: gatewaySecret || undefined,
        use_saved_secret: !clearGatewaySecret && !gatewaySecret,
      });
      setGatewayTestRes(res);
      if (res.ok) {
        flash("ok", `网关连接成功：${res.version}（${res.latency_ms} ms）`);
      } else {
        if (res.status_code === 401 || res.status_code === 403) {
          setSecretPromptRequired(true);
        }
        flash("error", res.error || "网关连接测试失败");
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setTestingGateway(false);
    }
  };

  const handleGenerateSshKey = async () => {
    setGeneratingKey(true);
    try {
      const res = await api.generateSshKey(false);
      setSshInfo(res);
      flash("ok", "已生成面板托管 SSH 密钥对（mode 0600）");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setGeneratingKey(false);
    }
  };

  const handleUnifiedDetectAndMatch = async () => {
    if (!effectiveSsh) {
      flash("warn", "请先在上方填写网关局域网 IP");
      return;
    }
    setUnifiedRunning(true);
    setUnifiedResult(null);
    setGatewayTestRes(null);

    try {
      // 1. Verify SSH & persist known_hosts
      const sshRes: SSHTestResponse = await api.testSshConnection({
        router_ssh: effectiveSsh,
        scan_host_key: true,
      });
      if (!sshRes.ok) {
        const authHint =
          gatewayType === "openwrt_momo"
            ? "请确认已在 OpenWrt 终端粘贴执行上方 Dropbear 授权命令；若暂不配置 SSH，也可跳过，仅使用订阅链接手动更新。"
            : "请确认已在网关终端粘贴执行上方 OpenSSH 授权命令；若暂不配置 SSH，也可跳过，仅使用订阅链接手动更新。";
        setUnifiedResult({
          kind: "error",
          text: `${sshRes.error || "SSH 连接失败"}（${authHint}）`,
        });
        flash("error", sshRes.error || "SSH 连接失败");
        return;
      }

      void api
        .getSshSettings()
        .then((refreshed) => setSshInfo(refreshed))
        .catch(() => {});

      // 2. Auto-detect sing-box overlay from gateway
      const detectRes = await api.detectGatewayOverlay({
        router_ssh: effectiveSsh,
      });

      let nextTproxy = tproxyPort;
      let nextDns = dnsPort;
      let nextMixed = mixedPort;
      let nextApiUrl = effectiveApiUrl;

      if (detectRes.ok) {
        if (detectRes.preset) setOverlayPreset(detectRes.preset);
        if (typeof detectRes.tproxy_port === "number") {
          nextTproxy = detectRes.tproxy_port;
          setTproxyPort(nextTproxy);
        }
        if (typeof detectRes.dns_port === "number") {
          nextDns = detectRes.dns_port;
          setDnsPort(nextDns);
        }
        if (typeof detectRes.mixed_port === "number") {
          nextMixed = detectRes.mixed_port;
          setMixedPort(nextMixed);
        }
        if (detectRes.clash_api_listen) {
          setClashApiListen(detectRes.clash_api_listen);
        }
        if (detectRes.cache_file_path) {
          setCacheFilePath(detectRes.cache_file_path);
        }
        setOverlayDirty(true);

        const detectedPort = extractPortFromListen(detectRes.clash_api_listen);
        if (detectedPort) {
          setClashPort(detectedPort);
          if (effectiveApiUrl) {
            nextApiUrl = replaceUrlPort(effectiveApiUrl, detectedPort);
            setGatewayApiUrl(nextApiUrl);
          }
          if (localCheckUrl === "http://127.0.0.1:9095/version") {
            setLocalCheckUrl(`http://127.0.0.1:${detectedPort}/version`);
          }
        }
        if (detectRes.clash_api_secret_set) {
          setSecretPromptRequired(true);
        }
      }

      // 3. Test Clash API live
      if (!nextApiUrl) {
        setUnifiedResult({
          kind: "warn",
          text: detectRes.ok
            ? `SSH 与端口已自动匹配（TProxy ${nextTproxy} · DNS ${nextDns} · Mixed ${nextMixed}），请填写 Clash API 地址后测试连接`
            : `SSH 已连通，但未在远端读取到 config.json（${detectRes.error || "将使用默认模板端口"}）`,
        });
        return;
      }

      const gwRes = await api.testGatewayConnection({
        url: nextApiUrl,
        secret: gatewaySecret || undefined,
        use_saved_secret: !clearGatewaySecret && !gatewaySecret,
      });

      const verRaw = (gwRes.version || sshRes.singbox_version || "在线").trim();
      const verLabel = verRaw.toLowerCase().includes("sing-box") ? verRaw : `sing-box ${verRaw}`;
      const typeLabel = gatewayType === "openwrt_momo" ? "OpenWrt momo" : "sing-box 网关";

      if (gwRes.ok && detectRes.ok) {
        setUnifiedResult({
          kind: "ok",
          text: `${typeLabel} 已就绪（${verLabel} · ${gwRes.latency_ms}ms）｜已自动匹配端口 TProxy ${nextTproxy} · DNS ${nextDns} · Mixed ${nextMixed}`,
        });
        flash("ok", "检测完成，网关与端口已自动匹配");
      } else if (gwRes.status_code === 401 || gwRes.status_code === 403 || detectRes.clash_api_secret_set) {
        setSecretPromptRequired(true);
        const portHint = detectRes.ok
          ? `SSH 与端口已自动匹配（TProxy ${nextTproxy} · DNS ${nextDns} · Mixed ${nextMixed}），`
          : "SSH 已连通，";
        setUnifiedResult({
          kind: "needs_secret",
          text: `${portHint}检测到网关启用了 Clash API 密钥，请在上方填入密钥后点「测试网关连接」`,
        });
        flash("warn", "检测到网关启用了 Clash API 密钥，请在上方填入密钥");
      } else if (gwRes.ok && !detectRes.ok) {
        setUnifiedResult({
          kind: "warn",
          text: `SSH 与 Clash API 已连通（${verLabel} · ${gwRes.latency_ms}ms），但未读取到现成网关 config.json（${detectRes.error || "将使用默认模板端口"}）`,
        });
        flash("ok", "SSH 与 Clash API 已连通，将使用默认模板参数");
      } else {
        const portHint = detectRes.ok
          ? `SSH 与端口已自动匹配（TProxy ${nextTproxy} · DNS ${nextDns} · Mixed ${nextMixed}），`
          : "SSH 已连通，";
        setUnifiedResult({
          kind: "warn",
          text: `${portHint}但 Clash API 测试未通过：${gwRes.error || "请检查端口及防火墙放行"}`,
        });
        flash("warn", gwRes.error || "Clash API 连接失败");
      }
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      setUnifiedResult({ kind: "error", text: `检测异常：${msg}` });
      flash("error", msg);
    } finally {
      setUnifiedRunning(false);
    }
  };

  const handleSaveStep2AndNext = async () => {
    if (deploymentMode === "client_only") {
      setStep(3);
      return;
    }

    const action = gatewayStepAction(
      gatewayType, Boolean(gatewayIp.trim() || effectiveApiUrl || effectiveSsh),
      overlayDirty || resetMixed === true, Boolean(gatewaySecret || clearGatewaySecret)
    );
    if (action === "skip") {
      setStep(3);
      return;
    }
    if (action === "overlay") {
      if (resetMixed === false) {
        flash("error", "请勾选 Mixed 仅限网关本机访问，或为代理配置用户认证");
        return;
      }
      if (requiresControllerSecret(clashApiListen, gatewaySecret, overlaySecretSet, clearGatewaySecret)) {
        setSecretPromptRequired(true);
        flash("error", "Clash API 监听非回环地址时必须设置非空密钥");
        return;
      }
    }
    if (gatewayType === "native_gateway") {
      setSaving(true);
      try {
        const payload: Record<string, unknown> = {
          gateway_driver: "native_agent",
          ...controlTransport(httpControl, gatewayCtlSocket, gatewayCtlUrl),
          gateway_api_url: gatewayApiUrl.trim(),
        };
        if (clearGatewayCtlToken) {
          payload.clear_gateway_ctl_token = true;
        } else if (gatewayCtlToken) {
          payload.gateway_ctl_token = gatewayCtlToken;
        }
        if (clearGatewaySecret) {
          payload.clear_gateway_api_secret = true;
        } else if (gatewaySecret) {
          payload.gateway_api_secret = gatewaySecret;
        }
        const updated = await api.updateRuntimeSettings(payload);
        setGatewaySecretSet(updated.gateway_api_secret_set);
        setGatewayCtlTokenSet(Boolean(updated.gateway_ctl_token_set));

        const defaultOverlay = OVERLAY_PRESET_DEFAULTS.native_gateway;
        const ovRes = await api.updateGatewayOverlay({
          preset: overlayPreset,
          tproxy_port: Number(tproxyPort) || defaultOverlay.tproxy_port,
          dns_port: Number(dnsPort) || defaultOverlay.dns_port,
          mixed_port: Number(mixedPort) || defaultOverlay.mixed_port,
          ...mixedLoopbackPatch(resetMixed),
          clash_api_listen: clashApiListen.trim() || defaultOverlay.clash_api_listen,
          cache_file_path: cacheFilePath.trim() || defaultOverlay.cache_file_path,
          default_mark: overlayPreset === "native_gateway" ? 512 : undefined,
          clash_api_secret: gatewaySecret || undefined,
          clear_clash_api_secret: clearGatewaySecret,
          sync_gateway_secret: true,
        });
        setOverlayPreset(ovRes.preset);
        setOverlayDirty(false);
        setOverlaySecretSet(ovRes.clash_api_secret_set);
        setResetMixed(ovRes.mixed_needs_loopback ? false : null);
        setGatewaySecretSet(ovRes.clash_api_secret_set);

        setGatewaySecret("");
        setClearGatewaySecret(false);
        setGatewayCtlToken("");
        setClearGatewayCtlToken(false);
        setSecretPromptRequired(false);
        flash("ok", "内置原生网关驱动与模板已保存并立即生效");
        setStep(3);
      } catch (ex) {
        flash("error", ex instanceof Error ? ex.message : String(ex));
      } finally {
        setSaving(false);
      }
      return;
    }

    const finalApiUrl = effectiveApiUrl;
    const finalSsh = effectiveSsh;
    const defaultReload =
      gatewayType === "openwrt_momo" ? "/etc/init.d/momo restart" : "/etc/init.d/sing-box restart";
    const finalReloadCmd = reloadCmd.trim() || defaultReload;

    setSaving(true);
    try {
      const payload: Record<string, unknown> = {
        gateway_driver: "legacy_ssh",
        gateway_api_url: finalApiUrl,
        router_ssh: finalSsh,
        gateway_reload_cmd: finalReloadCmd,
        gateway_local_check_url: localCheckUrl.trim() || `http://127.0.0.1:${clashPort}/version`,
      };
      if (clearGatewaySecret) {
        payload.clear_gateway_api_secret = true;
      } else if (gatewaySecret) {
        payload.gateway_api_secret = gatewaySecret;
      }
      const updated = await api.updateRuntimeSettings(payload);
      setGatewaySecretSet(updated.gateway_api_secret_set);

      if (action === "overlay") {
        const defaultOverlay = OVERLAY_PRESET_DEFAULTS[gatewayType];
        const ovRes = await api.updateGatewayOverlay({
          preset: overlayPreset,
          tproxy_port: Number(tproxyPort) || defaultOverlay.tproxy_port,
          dns_port: Number(dnsPort) || defaultOverlay.dns_port,
          mixed_port: Number(mixedPort) || defaultOverlay.mixed_port,
          ...mixedLoopbackPatch(resetMixed),
          clash_api_listen: clashApiListen.trim() || defaultOverlay.clash_api_listen,
          cache_file_path: cacheFilePath.trim() || defaultOverlay.cache_file_path,
          clash_api_secret: gatewaySecret || undefined,
          clear_clash_api_secret: clearGatewaySecret,
          sync_gateway_secret: true,
        });
        setOverlayPreset(ovRes.preset);
        setOverlayDirty(false);
        setOverlaySecretSet(ovRes.clash_api_secret_set);
        setResetMixed(ovRes.mixed_needs_loopback ? false : null);
        setGatewaySecretSet(ovRes.clash_api_secret_set);
      }

      setGatewaySecret("");
      setClearGatewaySecret(false);
      setSecretPromptRequired(false);
      flash("ok", "网关对接配置与模板已保存并即时生效");
      setStep(3);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSaving(false);
    }
  };

  const handleTestAgh = async () => {
    if (!aghUrl.trim()) {
      flash("warn", "请先填写 AdGuard Home 地址");
      return;
    }
    setTestingAgh(true);
    setAghTestMsg(null);
    try {
      const res = await api.testDnsConfig({
        url: aghUrl.trim(),
        username: aghUsername.trim(),
        password: aghPassword || undefined,
        use_saved_password: !aghPassword && aghPasswordSet,
      });
      if (res.ok) {
        setAghTestMsg({ ok: true, text: `连接成功：AdGuard Home ${res.version || ""}（${res.latency_ms} ms）` });
        flash("ok", "AdGuard Home 连接测试通过");
      } else {
        setAghTestMsg({ ok: false, text: res.error || "连接失败" });
        flash("error", res.error || "AdGuard Home 连接失败");
      }
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      setAghTestMsg({ ok: false, text: msg });
      flash("error", msg);
    } finally {
      setTestingAgh(false);
    }
  };

  const handleSaveAgh = async () => {
    if (!aghUrl.trim()) {
      flash("warn", "请先填写 AdGuard Home 地址");
      return;
    }
    setSavingAgh(true);
    try {
      const res = await api.saveDnsConfig({
        url: aghUrl.trim(),
        username: aghUsername.trim(),
        password: aghPassword || undefined,
      });
      setAghConfigured(res.configured);
      setAghPasswordSet(res.password_set);
      setAghPassword("");
      flash("ok", "AdGuard Home 连接配置已保存（0600 权限，已生效）");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingAgh(false);
    }
  };

  const handleTestUnifi = async () => {
    if (!unifiUrl.trim()) {
      flash("warn", "请先填写 UniFi 控制器地址");
      return;
    }
    setTestingUnifi(true);
    setUnifiTestRes(null);
    try {
      const res = await api.testUnifiSettings({
        url: unifiUrl.trim(),
        api_key: unifiApiKey || undefined,
        use_saved_key: !unifiApiKey && unifiHasKey,
        site: unifiSite.trim() || "default",
        verify_ssl: unifiVerifySsl,
      });
      setUnifiTestRes(res);
      if (res.ok) {
        flash("ok", `UniFi 连接成功，发现 ${res.device_count} 台客户端记录`);
      } else {
        flash("error", res.error || "UniFi 连接测试失败");
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setTestingUnifi(false);
    }
  };

  const handleSaveUnifi = async () => {
    if (!unifiUrl.trim()) {
      flash("warn", "请先填写 UniFi 控制器地址");
      return;
    }
    setSavingUnifi(true);
    try {
      const res = await api.saveUnifiSettings({
        url: unifiUrl.trim(),
        api_key: unifiApiKey || undefined,
        site: unifiSite.trim() || "default",
        verify_ssl: unifiVerifySsl,
      });
      setUnifiHasKey(res.has_api_key);
      setUnifiApiKey("");
      flash("ok", "UniFi 设备同步配置已保存");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingUnifi(false);
    }
  };

  const handleTestOpenwrt = async () => {
    const built = buildOpenWrtTestPayload(owForm, { wizardMode: true });
    if (!built.payload) {
      flash("warn", built.error || "请检查 OpenWrt 配置参数");
      return;
    }

    setTestingOpenwrt(true);
    setOwForm((prev) => ({ ...prev, testRes: null }));
    try {
      const res = await api.testOpenwrtSettings(built.payload);
      setOwForm((prev) => applyOpenWrtTestResponse(prev, res));
      if (res.ok) {
        flash("ok", `OpenWrt SSH 连接成功，发现 ${res.device_count} 台设备记录`);
      } else {
        flash("error", res.error || "OpenWrt SSH 测试失败");
      }
    } catch (ex) {
      setOwForm((prev) => ({ ...prev, resetHostKey: false }));
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setTestingOpenwrt(false);
    }
  };

  const handleSaveOpenwrt = async () => {
    const built = buildOpenWrtSavePayload(owForm, {
      hasManagedKey: Boolean(sshInfo?.has_managed_key),
      wizardMode: true,
    });
    if (!built.payload) {
      flash("warn", built.error || "请检查 OpenWrt 配置参数");
      return;
    }

    setSavingOpenwrt(true);
    try {
      const res = await api.saveOpenwrtSettings(built.payload);
      setOwForm(
        hydrateOpenWrtFormFromResponse(res, {
          host: built.payload.host,
          username: built.payload.username,
        })
      );
      if (res.configured) {
        try {
          const syncRes = await api.syncOpenwrtDevices();
          if (syncRes.ok) {
            flash("ok", `OpenWrt 配置已保存并立即同步了 ${syncRes.synced_count} 台设备`);
          } else {
            flash("warn", `OpenWrt 配置已保存，首次同步失败：${syncRes.error || "请检查 SSH 连通性或凭据"}`);
          }
        } catch (syncEx) {
          flash("warn", `OpenWrt 配置已保存，首次同步失败：${syncEx instanceof Error ? syncEx.message : String(syncEx)}`);
        }
      } else {
        flash("ok", "OpenWrt 设备同步配置已保存");
      }
    } catch (ex) {
      setOwForm((prev) => ({ ...prev, resetHostKey: false }));
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingOpenwrt(false);
    }
  };

  const handleTestAsus = async () => {
    const built = buildASUSTestPayload(asForm, { wizardMode: true });
    if (!built.payload) {
      flash("warn", built.error || "请检查华硕路由器配置参数");
      return;
    }

    setTestingAsus(true);
    setAsForm((prev) => ({ ...prev, testRes: null }));
    try {
      const res = await api.testAsusSettings(built.payload);
      setAsForm((prev) => applyASUSTestResponse(prev, res));
      if (res.ok) {
        const modeLabel = built.payload.auth_mode === "http" ? "HTTP(S) WebUI" : "SSH";
        const modelTip = res.router_model ? `${res.router_model} · ` : "";
        flash("ok", `华硕路由器 ${modeLabel} 连接成功（${modelTip}发现 ${res.device_count} 台设备记录，在线 ${res.online_count} 台）`);
      } else {
        const modeLabel = built.payload.auth_mode === "http" ? "HTTP(S) WebUI" : "SSH";
        flash("error", res.error || `华硕路由器 ${modeLabel} 测试失败`);
      }
    } catch (ex) {
      setAsForm((prev) => ({ ...prev, resetHostKey: false }));
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setTestingAsus(false);
    }
  };

  const handleSaveAsus = async () => {
    const built = buildASUSSavePayload(asForm, {
      hasManagedKey: Boolean(sshInfo?.has_managed_key),
      wizardMode: true,
    });
    if (!built.payload) {
      flash("warn", built.error || "请检查华硕路由器配置参数");
      return;
    }

    setSavingAsus(true);
    try {
      const res = await api.saveAsusSettings(built.payload);
      setAsForm(
        hydrateASUSFormFromResponse(res, {
          host: built.payload.host,
          username: built.payload.username,
        })
      );
      if (res.configured) {
        try {
          const syncRes = await api.syncAsusDevices();
          if (syncRes.ok) {
            flash("ok", `华硕路由器配置已保存并立即同步了 ${syncRes.synced_count} 台设备`);
          } else {
            const modeLabel = (res.auth_mode || built.payload.auth_mode) === "http" ? "HTTP(S) WebUI" : "SSH";
            flash("warn", `华硕路由器配置已保存，首次同步失败：${syncRes.error || `请检查 ${modeLabel} 连通性或凭据`}`);
          }
        } catch (syncEx) {
          flash("warn", `华硕路由器配置已保存，首次同步失败：${syncEx instanceof Error ? syncEx.message : String(syncEx)}`);
        }
      } else {
        flash("ok", "华硕路由器设备同步配置已保存");
      }
    } catch (ex) {
      setAsForm((prev) => ({ ...prev, resetHostKey: false }));
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingAsus(false);
    }
  };

  const handleSaveStep3AndNext = async () => {
    setSaving(true);
    try {
      const cleanedAgents = connAgents.filter((a) => a.name.trim() && a.url.trim());
      await api.updateRuntimeSettings({
        sub_fetch_proxy: subFetchProxy.trim(),
        conn_agents: cleanedAgents,
      });
      flash("ok", "代理与可选集成配置已保存");
      setStep(4);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSaving(false);
    }
  };

  const handleQuickAddSub = async () => {
    if (!subName.trim() || !subUrl.trim()) {
      flash("warn", "请填写订阅名称与订阅地址");
      return;
    }
    setAddingSub(true);
    try {
      const res = await api.createSubscription({
        name: subName.trim(),
        url: subUrl.trim(),
        enabled: true,
        use_proxy: subUseProxy,
        sync_now: true,
      });
      const sub = res.subscription;
      const syncOk = res.sync_result?.ok;
      subChangedRef.current = true;
      onInventoryChanged?.();
      if (syncOk && sub) {
        const msg = `已添加「${sub.name}」，解析并保留 ${sub.enabled_count} 个可用节点（已过滤 ${sub.filtered_out_count} 个提示节点）`;
        setAddedSubSummary(msg);
        flash("ok", msg);
        setSubName("");
        setSubUrl("");
      } else {
        const errText = res.sync_result?.error || "拉取失败，请检查网络或代理设置";
        flash("warn", `订阅已保存，但首次拉取未成功：${errText}`);
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setAddingSub(false);
    }
  };

  const handleFinish = async () => {
    setCompleting(true);
    try {
      await api.completeSetup({
        deployment_mode: deploymentMode,
        sub_base_url: subBaseUrl.trim() || undefined,
      });
      flash("ok", "初始化配置已完成，欢迎使用 PolicyGate");
      await onCompleted();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setCompleting(false);
    }
  };

  const handleSkipWizard = async () => {
    if (addingSub) return;
    if (reopenMode && onCancel) {
      if (subChangedRef.current) {
        onInventoryChanged?.();
      }
      onCancel();
      return;
    }
    setCompleting(true);
    try {
      await api.completeSetup();
      flash("info", "已跳过初始化引导，后续可随时在「系统设置」中完成配置");
      await onCompleted();
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setCompleting(false);
    }
  };

  const handleCopy = async (text: string, label: string) => {
    await copyToClipboard(text);
    flash("ok", `已复制${label}`);
  };

  const showInlineSecret = gatewaySecretSet || secretPromptRequired;

  return (
    <div
      className="min-h-screen py-6 px-4 sm:px-6 md:px-8 flex flex-col items-center"
      style={{ background: "var(--bg)", color: "var(--text-primary)" }}
    >
      <div className="w-full max-w-4xl space-y-5">
        {/* Top Brand & Exit Bar */}
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Compass size={22} style={{ color: "var(--accent)" }} />
              <h1 className="text-xl sm:text-2xl font-semibold m-0 tracking-tight">
                PolicyGate 初始化引导
              </h1>
            </div>
            <p className="text-xs sm:text-sm m-0" style={{ color: "var(--text-secondary)" }}>
              此处所有配置后续均可在「系统设置」中随时修改，保存后立即生效。
            </p>
          </div>

          {onLogout && <button className="pp-btn text-xs" onClick={onLogout}>退出登录</button>}
          <button
            type="button"
            className="pp-btn text-xs"
            disabled={completing || addingSub}
            onClick={() => void handleSkipWizard()}
          >
            {reopenMode ? (
              <>
                <X size={13} /> 返回系统设置
              </>
            ) : (
              <>跳过引导，先进入面板</>
            )}
          </button>
        </div>

        {/* 4-Step Indicator */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
          {STEP_ITEMS.map((item) => {
            const active = step === item.num;
            const done = step > item.num;
            return (
              <button
                key={item.num}
                type="button"
                onClick={() => setStep(item.num)}
                className="flex items-center gap-2 px-3 py-2.5 rounded-xl text-left cursor-pointer transition"
                style={{
                  background: active ? "var(--accent-soft)" : "var(--surface-1)",
                  border: `1px solid ${active ? "var(--accent)" : done ? "var(--good)" : "var(--border)"}`,
                  color: active ? "var(--accent)" : "var(--text-primary)",
                }}
              >
                <span
                  className="w-6 h-6 rounded-full inline-flex items-center justify-center text-xs font-semibold shrink-0"
                  style={{
                    background: active ? "var(--accent)" : done ? "var(--good)" : "var(--surface-2)",
                    color: active || done ? "#ffffff" : "var(--text-secondary)",
                  }}
                >
                  {done ? <Check size={13} /> : item.num}
                </span>
                <div className="min-w-0">
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    第 {item.num} 步
                  </div>
                  <div className="text-xs font-semibold truncate">{item.title}</div>
                </div>
              </button>
            );
          })}
        </div>

        {/* Main Card */}
        {loading ? (
          <div className="pp-card p-10 text-center text-sm flex items-center justify-center gap-2" style={{ color: "var(--text-secondary)" }}>
            <Loader2 size={16} className="animate-spin" /> 正在读取当前配置...
          </div>
        ) : (
          <div className="pp-card p-4 sm:p-6 space-y-5">
            {/* ==================== STEP 1 ==================== */}
            {step === 1 && (
              <div className="space-y-5">
                <div>
                  <h2 className="text-base font-semibold m-0">1. 选择运行模式与访问地址</h2>
                  <p className="text-xs mt-1 mb-0" style={{ color: "var(--text-secondary)" }}>
                    根据当前家庭或私有网络拓扑选择运行模式；之后可随时在「系统设置」中自由切换。
                  </p>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  {DEPLOYMENT_MODE_OPTIONS.map((opt) => {
                    const selected = deploymentMode === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => setDeploymentMode(opt.id)}
                        className="rounded-xl p-4 text-left cursor-pointer transition flex flex-col justify-between gap-3"
                        style={{
                          background: selected ? "var(--accent-soft)" : "var(--surface-2)",
                          border: `1.5px solid ${selected ? "var(--accent)" : "var(--border)"}`,
                        }}
                      >
                        <div className="space-y-2">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-sm font-semibold">{opt.title}</span>
                            <span
                              className="text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0"
                              style={{
                                background: selected ? "var(--accent)" : "var(--chip)",
                                color: selected ? "#ffffff" : "var(--text-secondary)",
                              }}
                            >
                              {opt.badge}
                            </span>
                          </div>
                          <p className="text-xs m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                            {opt.summary}
                          </p>
                        </div>
                        <ul className="m-0 pl-4 space-y-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
                          {opt.highlights.map((h) => (
                            <li key={h}>{h}</li>
                          ))}
                        </ul>
                      </button>
                    );
                  })}
                </div>

                <div className="space-y-1.5 pt-2" style={{ borderTop: "1px solid var(--grid)" }}>
                  <label className="block text-xs font-semibold">
                    面板对外访问地址（SUB_BASE_URL）
                  </label>
                  <input
                    type="text"
                    className="pp-input w-full mono"
                    placeholder="http://192.168.1.50:8080"
                    value={subBaseUrl}
                    onChange={(e) => setSubBaseUrl(e.target.value)}
                  />
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    用于生成供 OpenWrt 代理网关、手机及电脑客户端拉取的订阅链接前缀。
                  </div>
                  {loopbackHint && (
                    <div
                      className="rounded-lg px-3 py-2 text-xs flex items-start gap-2 mt-2"
                      style={{
                        background: "var(--warning-soft)",
                        color: "var(--warning-ink)",
                        border: "1px solid var(--warning)",
                      }}
                    >
                      <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                      <span>
                        当前检测到回环地址（localhost / 127.0.0.1）。局域网内的代理网关与终端设备无法通过该地址访问，建议替换为宿主机的局域网 IP（例如{" "}
                        <code className="mono">http://192.168.1.50:8080</code>）。
                      </span>
                    </div>
                  )}
                </div>

                <div className="flex items-center justify-end gap-2 pt-3" style={{ borderTop: "1px solid var(--border)" }}>
                  <button
                    type="button"
                    className="pp-btn pp-btn-primary"
                    disabled={saving}
                    onClick={() => void handleSaveStep1AndNext()}
                  >
                    {saving ? <Loader2 size={14} className="animate-spin" /> : null}
                    保存并下一步 <ArrowRight size={14} />
                  </button>
                </div>
              </div>
            )}

            {/* ==================== STEP 2 ==================== */}
            {step === 2 && (
              <div className="space-y-5">
                <div>
                  <h2 className="text-base font-semibold m-0">2. 代理网关对接（sing-box）</h2>
                  <p className="text-xs mt-1 mb-0" style={{ color: "var(--text-secondary)" }}>
                    {gatewayType === "native_gateway"
                      ? "推荐使用内置原生 sing-box 网关，免 SSH 直连并自动探测内核版本、端口与自动回滚状态。"
                      : "选择外部兼容网关并填写局域网 IP 即可完成对接；支持通过 SSH 自动匹配真实端口。"}
                  </p>
                </div>

                {deploymentMode === "client_only" ? (
                  <div
                    className="rounded-xl p-5 space-y-2"
                    style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                  >
                    <div className="flex items-center gap-2 font-semibold text-sm">
                      <CheckCircle2 size={16} style={{ color: "var(--good)" }} />
                      当前为「仅多端订阅与外部订阅整合」模式，已自动跳过代理网关配置
                    </div>
                    <p className="text-xs m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                      你可以直接进入下一步，开始添加外部订阅与自建节点。如果将来部署了内置原生或外部 OpenWrt / Linux sing-box 代理网关，随时可在「系统设置」中切换运行模式并补充网关配置，无需重新安装或重启容器。
                    </p>
                  </div>
                ) : (
                  <>
                    {/* Top: 3-of-1 Gateway Access Cards */}
                    <div className="space-y-2">
                      <div className="text-xs font-semibold">选择代理网关接入方式</div>
                      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                        {GATEWAY_ACCESS_OPTIONS.map((opt) => {
                          const active = gatewayType === opt.id;
                          return (
                            <button
                              key={opt.id}
                              type="button"
                              onClick={() => handleSelectGatewayType(opt.id)}
                              className="rounded-xl p-3.5 text-left cursor-pointer transition space-y-1.5"
                              style={{
                                background: active ? "var(--accent-soft)" : "var(--surface-2)",
                                border: `1.5px solid ${active ? "var(--accent)" : "var(--border)"}`,
                              }}
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span
                                  className="text-sm font-semibold"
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
                              <div className="text-[11px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                                {opt.summary}
                              </div>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    <MixedLoopbackReset checked={resetMixed} onChange={setResetMixed} />

                    {gatewayType === "native_gateway" ? (
                      <>
                        {/* Native Gateway Zero-SSH Fast Track */}
                        <div
                          className="rounded-xl p-4 space-y-3"
                          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                        >
                          <div className="flex items-center justify-between gap-2 flex-wrap">
                            <div className="font-semibold text-sm flex items-center gap-1.5">
                              <Radar size={15} style={{ color: "var(--accent)" }} />
                              1. 内置原生控制口免 SSH 自动探测
                            </div>
                            <span
                              className="pp-chip text-[11px]"
                              style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                            >
                              {httpControl
                                ? `跨机控制口：${gatewayCtlUrl.trim()}`
                                : `同机 UDS：${gatewayCtlSocket || DEFAULT_GATEWAY_CTL_SOCKET}`}
                            </span>
                          </div>
                          <p className="text-xs m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                            同机 3+1 容器栈默认通过共享 Unix Socket 与只读密钥文件自动鉴权，无需填写 SSH 参数；点击下方按钮即可探测 sing-box 版本、网络模式、引擎类型及自动回滚状态。
                          </p>

                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              className="pp-btn pp-btn-primary text-xs"
                              disabled={nativeProbing}
                              onClick={() => void handleNativeDetectAndTest()}
                            >
                              {nativeProbing ? <Loader2 size={13} className="animate-spin" /> : <Radar size={13} />}
                              探测原生网关
                            </button>
                            {!httpControl && gatewayCtlTokenFileAvail && !gatewayCtlTokenSet && (
                              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                                已检测到同机控制口密钥文件，自动启用 Bearer 鉴权
                              </span>
                            )}
                          </div>

                          <label className="flex items-center gap-2 text-xs">
                            控制口连接方式
                            <select className="pp-input" value={httpControl ? "http" : "uds"}
                              onChange={(event) => {
                                const http = event.target.value === "http";
                                setHttpControl(http);
                                setNativeProbe(null);
                                setGatewayCtlToken("");
                                if (!http && !gatewayCtlSocket) setGatewayCtlSocket(DEFAULT_GATEWAY_CTL_SOCKET);
                                setShowAdvancedStep2(true);
                              }}>
                              <option value="uds">同机 UDS</option>
                              <option value="http">跨机 HTTP</option>
                            </select>
                          </label>
                          {nativeProbe && <NativeGatewayStatusCard snapshot={nativeProbe} />}
                        </div>

                        {/* Collapsible Native Advanced Drawer (Zero SSH inputs!) */}
                        <div className="rounded-xl overflow-hidden" style={{ border: "1px solid var(--border)" }}>
                          <button
                            type="button"
                            className="w-full px-4 py-3 flex items-center justify-between text-xs font-semibold cursor-pointer"
                            style={{ background: "var(--surface-2)", color: "var(--text-primary)" }}
                            aria-expanded={showAdvancedStep2}
                            onClick={() => setShowAdvancedStep2((v) => !v)}
                          >
                            <span className="inline-flex items-center gap-1.5">
                              {showAdvancedStep2 ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                              高级控制口、Clash API 与模板参数（同机 UDS 部署一般无需修改）
                            </span>
                            <span className="mono font-normal text-[11px]" style={{ color: "var(--text-muted)" }}>
                              {showAdvancedStep2 ? "收起" : `TProxy ${tproxyPort} · DNS ${dnsPort} · Mixed ${mixedPort}`}
                            </span>
                          </button>

                          {showAdvancedStep2 && (
                            <div className="p-4 space-y-4" style={{ background: "var(--surface-1)" }}>
                              {/* Control Plane Socket / Remote URL / Bearer Token */}
                              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                                <div className="space-y-1">
                                  <label className="block text-xs font-medium">
                                    自定义 Unix Socket 路径（同机默认）
                                  </label>
                                  <input
                                    type="text"
                                    className="pp-input w-full mono"
                                    placeholder={DEFAULT_GATEWAY_CTL_SOCKET}
                                    disabled={httpControl} value={gatewayCtlSocket}
                                    onChange={(e) => setGatewayCtlSocket(e.target.value)}
                                  />
                                </div>
                                <div className="space-y-1">
                                  <label className="block text-xs font-medium">
                                    跨机独立网关控制口 URL
                                  </label>
                                  <input
                                    type="text"
                                    className="pp-input w-full mono"
                                    placeholder="https://gateway.example.test"
                                    disabled={!httpControl} value={gatewayCtlUrl}
                                    onChange={(e) => setGatewayCtlUrl(e.target.value)}
                                  />
                                </div>
                              </div>

                              <div className="space-y-1">
                                <div className="flex items-center gap-2">
                                  <label className="block text-xs font-medium">
                                    控制口 Bearer Token（同机挂载密钥文件时可留空）
                                  </label>
                                  {gatewayCtlTokenSet && !clearGatewayCtlToken && (
                                    <span className="text-[11px]" style={{ color: "var(--good-ink)" }}>
                                      已保存面板密钥
                                    </span>
                                  )}
                                </div>
                                <input
                                  type="password"
                                  className="pp-input w-full mono"
                                  placeholder={
                                    gatewayCtlTokenSet
                                      ? "已保存（输入新密钥可覆盖）"
                                      : gatewayCtlTokenFileAvail
                                      ? "留空自动使用同机 /run/secrets/gateway-ctl/token"
                                      : "跨机部署时请填写 gateway-ctl Bearer Token"
                                  }
                                  value={gatewayCtlToken}
                                  onChange={(e) => {
                                    setGatewayCtlToken(e.target.value);
                                    if (e.target.value) setClearGatewayCtlToken(false);
                                  }}
                                />
                                {gatewayCtlTokenSet && (
                                  <label
                                    className="inline-flex items-center gap-1.5 text-xs cursor-pointer pt-1"
                                    style={{ color: "var(--text-secondary)" }}
                                  >
                                    <input
                                      type="checkbox"
                                      checked={clearGatewayCtlToken}
                                      onChange={(e) => {
                                        setClearGatewayCtlToken(e.target.checked);
                                        if (e.target.checked) setGatewayCtlToken("");
                                      }}
                                    />
                                    清空控制口密钥
                                  </label>
                                )}
                              </div>

                              {/* Clash API URL & Secret */}
                              <div
                                className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-3"
                                style={{ borderTop: "1px solid var(--grid)" }}
                              >
                                <div className="space-y-1">
                                  <label className="block text-xs font-medium">网关 Clash API 地址</label>
                                  <input
                                    type="text"
                                    className="pp-input w-full mono"
                                    placeholder="http://host.docker.internal:9095"
                                    value={gatewayApiUrl}
                                    onChange={(e) => {
                                      setCustomApiUrlOverride(true);
                                      setGatewayApiUrl(e.target.value);
                                    }}
                                  />
                                </div>
                                <div className="space-y-1">
                                  <label className="block text-xs font-medium">
                                    Clash API 密钥（留空表示无鉴权或保留已存密钥）
                                  </label>
                                  <input
                                    type="password"
                                    className="pp-input w-full mono"
                                    placeholder={gatewaySecretSet ? "已保存（输入新密钥可覆盖）" : "留空表示无鉴权"}
                                    value={gatewaySecret}
                                    onChange={(e) => {
                                      setGatewaySecret(e.target.value);
                                      if (e.target.value) setClearGatewaySecret(false);
                                    }}
                                  />
                                  {gatewaySecretSet && (
                                    <label
                                      className="inline-flex items-center gap-1.5 text-xs cursor-pointer pt-1"
                                      style={{ color: "var(--text-secondary)" }}
                                    >
                                      <input
                                        type="checkbox"
                                        checked={clearGatewaySecret}
                                        onChange={(e) => {
                                          setClearGatewaySecret(e.target.checked);
                                          if (e.target.checked) setGatewaySecret("");
                                        }}
                                      />
                                      清空已存密钥
                                    </label>
                                  )}
                                </div>
                              </div>

                              {/* 5 sing-box Overlay Template Fields */}
                              <div className="space-y-3 pt-3" style={{ borderTop: "1px solid var(--grid)" }}>
                                <div className="text-xs font-semibold">sing-box 网关模板参数</div>
                                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                                  <div className="space-y-1">
                                    <label className="block text-xs font-medium">TProxy 端口</label>
                                    <input
                                      type="number"
                                      className="pp-input w-full mono"
                                      value={tproxyPort}
                                      onChange={(e) => {
                                        setTproxyPort(Number(e.target.value));
                                        setOverlayPreset("custom");
                                        setOverlayDirty(true);
                                      }}
                                    />
                                  </div>
                                  <div className="space-y-1">
                                    <label className="block text-xs font-medium">DNS 端口</label>
                                    <input
                                      type="number"
                                      className="pp-input w-full mono"
                                      value={dnsPort}
                                      onChange={(e) => {
                                        setDnsPort(Number(e.target.value));
                                        setOverlayPreset("custom");
                                        setOverlayDirty(true);
                                      }}
                                    />
                                  </div>
                                  <div className="space-y-1">
                                    <label className="block text-xs font-medium">Mixed 端口</label>
                                    <input
                                      type="number"
                                      className="pp-input w-full mono"
                                      value={mixedPort}
                                      onChange={(e) => {
                                        setMixedPort(Number(e.target.value));
                                        setOverlayPreset("custom");
                                        setOverlayDirty(true);
                                      }}
                                    />
                                  </div>
                                </div>
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                                  <div className="space-y-1">
                                    <label className="block text-xs font-medium">Clash API 监听地址</label>
                                    <input
                                      type="text"
                                      className="pp-input w-full mono"
                                      value={clashApiListen}
                                      onChange={(e) => {
                                        setClashApiListen(e.target.value);
                                        setOverlayPreset("custom");
                                        setOverlayDirty(true);
                                      }}
                                    />
                                    <p className="text-[11px] m-0" style={{ color: "var(--text-muted)" }}>
                                      非本机回环地址须设置密钥；Mixed 默认仅本机，远程访问需配置 users。
                                    </p>
                                  </div>
                                  <div className="space-y-1">
                                    <label className="block text-xs font-medium">缓存文件路径</label>
                                    <input
                                      type="text"
                                      className="pp-input w-full mono"
                                      value={cacheFilePath}
                                      onChange={(e) => {
                                        setCacheFilePath(e.target.value);
                                        setOverlayPreset("custom");
                                        setOverlayDirty(true);
                                      }}
                                    />
                                  </div>
                                </div>
                              </div>
                            </div>
                          )}
                        </div>
                      </>
                    ) : (
                      <>
                        {/* Legacy SSH Modes (OpenWrt momo & Generic Linux sing-box) */}

                    {/* Block 1: Single Gateway IP Input + Inline Test + Conditional Secret */}
                    <div
                      className="rounded-xl p-4 space-y-3"
                      style={{ background: "var(--surface-2)" }}
                    >
                      <div className="flex items-center justify-between gap-2 flex-wrap">
                        <label className="font-semibold text-sm flex items-center gap-1.5">
                          <Server size={15} style={{ color: "var(--accent)" }} />
                          1. 输入 {gatewayType === "openwrt_momo" ? "OpenWrt momo" : "sing-box 网关"} 局域网 IP（唯一必填项）
                        </label>
                        {gatewaySecretSet && !clearGatewaySecret && (
                          <span className="pp-chip text-[11px]" style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}>
                            已配置鉴权密钥
                          </span>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          type="text"
                          className="pp-input flex-1 min-w-[200px] mono"
                          placeholder="例如 192.168.1.2"
                          value={gatewayIp}
                          onChange={(e) => handleGatewayIpChange(e.target.value)}
                        />
                        <button
                          type="button"
                          className="pp-btn text-xs shrink-0"
                          disabled={testingGateway || unifiedRunning || !effectiveApiUrl}
                          onClick={() => void handleTestGateway()}
                        >
                          {testingGateway ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
                          测试网关连接
                        </button>
                      </div>

                      <div className="text-[11px] mono break-all" style={{ color: "var(--text-muted)" }}>
                        {effectiveApiUrl
                          ? `自动映射：Clash API ${effectiveApiUrl} · SSH ${effectiveSsh} · 重载 ${reloadCmd}`
                          : `填入网关 IP 后将自动映射：Clash API http://<IP>:${clashPort} · SSH root@<IP> · 重载 ${reloadCmd}`}
                      </div>

                      {showInlineSecret && (
                        <div
                          className="rounded-lg p-3 space-y-2"
                          style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                        >
                          <div className="flex items-center justify-between gap-2 flex-wrap">
                            <label className="text-xs font-medium">Clash API 密钥</label>
                            {secretPromptRequired && !gatewaySecretSet && (
                              <span className="text-[11px]" style={{ color: "var(--warning-ink)" }}>
                                网关要求鉴权，请填写后测试连接
                              </span>
                            )}
                          </div>
                          <input
                            type="password"
                            className="pp-input w-full mono"
                            placeholder={gatewaySecretSet ? "已保存（输入新密钥可覆盖）" : "请输入 Clash API 密钥"}
                            value={gatewaySecret}
                            onChange={(e) => {
                              setGatewaySecret(e.target.value);
                              if (e.target.value) setClearGatewaySecret(false);
                            }}
                          />
                          {gatewaySecretSet && (
                            <label
                              className="inline-flex items-center gap-1.5 text-xs cursor-pointer"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              <input
                                type="checkbox"
                                checked={clearGatewaySecret}
                                onChange={(e) => {
                                  setClearGatewaySecret(e.target.checked);
                                  if (e.target.checked) setGatewaySecret("");
                                }}
                              />
                              清空已存密钥
                            </label>
                          )}
                        </div>
                      )}

                      {gatewayTestRes && !unifiedResult && (
                        <div
                          className="rounded-lg px-3 py-2 text-xs"
                          style={{
                            background: gatewayTestRes.ok ? "var(--good-soft)" : "var(--critical-soft)",
                            color: gatewayTestRes.ok ? "var(--good-ink)" : "var(--critical-ink)",
                            border: `1px solid ${gatewayTestRes.ok ? "var(--good)" : "var(--critical)"}`,
                          }}
                        >
                          {gatewayTestRes.ok
                            ? `连通正常：${gatewayTestRes.version}（耗时 ${gatewayTestRes.latency_ms} ms）`
                            : gatewayTestRes.error}
                        </div>
                      )}
                    </div>

                    {/* Block 2: One-Click SSH Auth + Auto-Match */}
                    <div
                      className="rounded-xl p-4 space-y-3"
                      style={{ background: "var(--surface-2)" }}
                    >
                      <div className="space-y-1">
                        <div className="font-semibold text-sm flex items-center gap-1.5">
                          <Radar size={15} style={{ color: "var(--accent)" }} /> 2. 授权 SSH 并自动匹配（可选，推荐）
                        </div>
                        <p className="text-xs m-0" style={{ color: "var(--text-secondary)" }}>
                          配置免密 SSH 后，可自动读取网关真实端口并在发布后自动重载；也可跳过，仅使用订阅链接手动更新。
                        </p>
                      </div>

                      {!sshInfo?.public_key ? (
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            className="pp-btn text-xs"
                            disabled={generatingKey}
                            onClick={() => void handleGenerateSshKey()}
                          >
                            {generatingKey ? <Loader2 size={13} className="animate-spin" /> : <KeyRound size={13} />}
                            生成 SSH 密钥
                          </button>
                          <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                            生成后将显示单行网关授权命令，复制到网关执行即可免密连接。
                          </span>
                        </div>
                      ) : (
                        <div
                          className="rounded-lg p-3 space-y-2 text-xs"
                          style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                        >
                          <div className="flex items-center justify-between gap-2 flex-wrap">
                            <span className="font-medium">
                              {gatewayType === "openwrt_momo"
                                ? "在 OpenWrt 终端执行下方 Dropbear 授权命令："
                                : "在网关终端执行下方 OpenSSH 授权命令："}
                            </span>
                            {sshInfo.fingerprint && (
                              <span className="text-[11px] mono" style={{ color: "var(--text-muted)" }}>
                                {sshInfo.fingerprint}
                              </span>
                            )}
                          </div>
                          <div className="flex items-center gap-2">
                            <code
                              className="flex-1 mono text-[11px] p-2 rounded overflow-x-auto whitespace-nowrap"
                              style={{ background: "var(--surface-2)" }}
                            >
                              {gatewayType === "openwrt_momo"
                                ? sshInfo.install_cmd_dropbear
                                : sshInfo.install_cmd_openssh}
                            </code>
                            <button
                              type="button"
                              className="pp-btn !py-1.5 !px-2.5 text-xs shrink-0"
                              onClick={() =>
                                void handleCopy(
                                  gatewayType === "openwrt_momo"
                                    ? sshInfo.install_cmd_dropbear
                                    : sshInfo.install_cmd_openssh,
                                  "SSH 授权命令"
                                )
                              }
                            >
                              <Copy size={12} /> 复制
                            </button>
                          </div>
                        </div>
                      )}

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          className="pp-btn pp-btn-primary text-xs"
                          disabled={unifiedRunning || testingGateway}
                          onClick={() => void handleUnifiedDetectAndMatch()}
                        >
                          {unifiedRunning ? <Loader2 size={13} className="animate-spin" /> : <Radar size={13} />}
                          检测并自动匹配
                        </button>
                        <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                          依次验证 SSH、自动读取真实端口并校验 Clash API 连通性
                        </span>
                      </div>

                      {unifiedResult && (
                        <div
                          className="rounded-lg px-3 py-2.5 text-xs leading-relaxed"
                          style={
                            unifiedResult.kind === "ok"
                              ? {
                                  background: "var(--good-soft)",
                                  color: "var(--good-ink)",
                                  border: "1px solid var(--good)",
                                }
                              : unifiedResult.kind === "needs_secret" || unifiedResult.kind === "warn"
                              ? {
                                  background: "var(--warning-soft)",
                                  color: "var(--warning-ink)",
                                  border: "1px solid var(--warning)",
                                }
                              : {
                                  background: "var(--critical-soft)",
                                  color: "var(--critical-ink)",
                                  border: "1px solid var(--critical)",
                                }
                          }
                        >
                          {unifiedResult.text}
                        </div>
                      )}
                    </div>

                    {/* Block 3 (Default Collapsed): Advanced Connection & Template Parameters */}
                    <div className="rounded-xl overflow-hidden" style={{ border: "1px solid var(--border)" }}>
                      <button
                        type="button"
                        className="w-full px-4 py-3 flex items-center justify-between text-xs font-semibold cursor-pointer"
                        style={{ background: "var(--surface-2)", color: "var(--text-primary)" }}
                        aria-expanded={showAdvancedStep2}
                        onClick={() => setShowAdvancedStep2((v) => !v)}
                      >
                        <span className="inline-flex items-center gap-1.5">
                          {showAdvancedStep2 ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                          高级连接与模板参数（一般无需修改）
                        </span>
                        <span className="mono font-normal text-[11px]" style={{ color: "var(--text-muted)" }}>
                          {showAdvancedStep2 ? "收起" : `TProxy ${tproxyPort} · DNS ${dnsPort} · Mixed ${mixedPort}`}
                        </span>
                      </button>

                      {showAdvancedStep2 && (
                        <div className="p-4 space-y-4" style={{ background: "var(--surface-1)" }}>
                          {/* Clash API URL & Secret */}
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                            <div className="space-y-1">
                              <label className="block text-xs font-medium">完整 Clash API 地址</label>
                              <input
                                type="text"
                                className="pp-input w-full mono"
                                placeholder="http://192.168.1.2:9095"
                                value={effectiveApiUrl}
                                onChange={(e) => {
                                  setCustomApiUrlOverride(true);
                                  setGatewayApiUrl(e.target.value);
                                }}
                              />
                            </div>
                            <div className="space-y-1">
                              <label className="block text-xs font-medium">
                                Clash API 密钥（留空表示无鉴权或保留已存密钥）
                              </label>
                              <input
                                type="password"
                                className="pp-input w-full mono"
                                placeholder={gatewaySecretSet ? "已保存（输入新密钥可覆盖）" : "留空表示无鉴权"}
                                value={gatewaySecret}
                                onChange={(e) => {
                                  setGatewaySecret(e.target.value);
                                  if (e.target.value) setClearGatewaySecret(false);
                                }}
                              />
                              {gatewaySecretSet && (
                                <label
                                  className="inline-flex items-center gap-1.5 text-xs cursor-pointer pt-1"
                                  style={{ color: "var(--text-secondary)" }}
                                >
                                  <input
                                    type="checkbox"
                                    checked={clearGatewaySecret}
                                    onChange={(e) => {
                                      setClearGatewaySecret(e.target.checked);
                                      if (e.target.checked) setGatewaySecret("");
                                    }}
                                  />
                                  清空已存密钥
                                </label>
                              )}
                            </div>
                          </div>

                          {/* Custom SSH Target & Reload Command */}
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                            <div className="space-y-1">
                              <label className="block text-xs font-medium">自定义 SSH 目标（user@host[:port]）</label>
                              <input
                                type="text"
                                className="pp-input w-full mono"
                                placeholder="root@192.168.1.2"
                                value={effectiveSsh}
                                onChange={(e) => {
                                  setCustomSshOverride(true);
                                  setRouterSsh(e.target.value);
                                }}
                              />
                            </div>
                            <div className="space-y-1">
                              <label className="block text-xs font-medium">网关重载命令预设</label>
                              <select
                                className="pp-input w-full"
                                value={customReloadMode ? "__custom__" : reloadCmd}
                                onChange={(e) => {
                                  setCustomReloadOverride(true);
                                  if (e.target.value === "__custom__") {
                                    setCustomReloadMode(true);
                                  } else {
                                    setCustomReloadMode(false);
                                    setReloadCmd(e.target.value);
                                  }
                                }}
                              >
                                {RELOAD_CMD_PRESETS.map((p) => (
                                  <option key={p.value} value={p.value}>
                                    {p.label}
                                  </option>
                                ))}
                                <option value="__custom__">自定义命令...</option>
                              </select>
                            </div>
                          </div>

                          {customReloadMode && (
                            <div className="space-y-1">
                              <label className="block text-xs font-medium">自定义重载命令</label>
                              <input
                                type="text"
                                className="pp-input w-full mono"
                                placeholder="例如 /usr/local/bin/custom-reload.sh"
                                value={reloadCmd}
                                onChange={(e) => {
                                  setCustomReloadOverride(true);
                                  setReloadCmd(e.target.value);
                                }}
                              />
                            </div>
                          )}

                          {/* Alternative SSH Install Command */}
                          {sshInfo?.public_key && (
                            <div className="space-y-1.5">
                              <div className="flex items-center justify-between gap-2 flex-wrap">
                                <span className="text-xs font-medium">
                                  {gatewayType === "openwrt_momo"
                                    ? "备选：通用 OpenSSH 授权命令"
                                    : "备选：OpenWrt Dropbear 授权命令"}
                                </span>
                                <button
                                  type="button"
                                  className="pp-btn !py-0.5 !px-2 text-[11px]"
                                  onClick={() => void handleCopy(sshInfo.public_key, "纯公钥")}
                                >
                                  <Copy size={11} /> 复制纯公钥
                                </button>
                              </div>
                              <div className="flex items-center gap-2">
                                <code
                                  className="flex-1 mono text-[11px] p-2 rounded overflow-x-auto whitespace-nowrap"
                                  style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                                >
                                  {gatewayType === "openwrt_momo"
                                    ? sshInfo.install_cmd_openssh
                                    : sshInfo.install_cmd_dropbear}
                                </code>
                                <button
                                  type="button"
                                  className="pp-btn !py-1.5 !px-2.5 text-xs shrink-0"
                                  onClick={() =>
                                    void handleCopy(
                                      gatewayType === "openwrt_momo"
                                        ? sshInfo.install_cmd_openssh
                                        : sshInfo.install_cmd_dropbear,
                                      "备选 SSH 授权命令"
                                    )
                                  }
                                >
                                  <Copy size={12} /> 复制
                                </button>
                              </div>
                            </div>
                          )}

                          {/* 5 sing-box Overlay Template Fields */}
                          <div className="space-y-3 pt-3" style={{ borderTop: "1px solid var(--grid)" }}>
                            <div className="text-xs font-semibold">sing-box 网关模板参数</div>
                            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                              <div className="space-y-1">
                                <label className="block text-xs font-medium">TProxy 端口</label>
                                <input
                                  type="number"
                                  className="pp-input w-full mono"
                                  value={tproxyPort}
                                  onChange={(e) => {
                                    setTproxyPort(Number(e.target.value));
                                    setOverlayPreset("custom");
                                    setOverlayDirty(true);
                                  }}
                                />
                              </div>
                              <div className="space-y-1">
                                <label className="block text-xs font-medium">DNS 端口</label>
                                <input
                                  type="number"
                                  className="pp-input w-full mono"
                                  value={dnsPort}
                                  onChange={(e) => {
                                    setDnsPort(Number(e.target.value));
                                    setOverlayPreset("custom");
                                    setOverlayDirty(true);
                                  }}
                                />
                              </div>
                              <div className="space-y-1">
                                <label className="block text-xs font-medium">Mixed 端口</label>
                                <input
                                  type="number"
                                  className="pp-input w-full mono"
                                  value={mixedPort}
                                  onChange={(e) => {
                                    setMixedPort(Number(e.target.value));
                                    setOverlayPreset("custom");
                                    setOverlayDirty(true);
                                  }}
                                />
                              </div>
                            </div>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                              <div className="space-y-1">
                                <label className="block text-xs font-medium">Clash API 监听地址</label>
                                <input
                                  type="text"
                                  className="pp-input w-full mono"
                                  value={clashApiListen}
                                  onChange={(e) => {
                                    setClashApiListen(e.target.value);
                                    setOverlayPreset("custom");
                                    setOverlayDirty(true);
                                  }}
                                />
                                <p className="text-[11px] m-0" style={{ color: "var(--text-muted)" }}>
                                  非本机回环地址须设置密钥；Mixed 默认仅本机，远程访问需配置 users。
                                </p>
                              </div>
                              <div className="space-y-1">
                                <label className="block text-xs font-medium">缓存文件路径</label>
                                <input
                                  type="text"
                                  className="pp-input w-full mono"
                                  value={cacheFilePath}
                                  onChange={(e) => {
                                    setCacheFilePath(e.target.value);
                                    setOverlayPreset("custom");
                                    setOverlayDirty(true);
                                  }}
                                />
                              </div>
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                      </>
                    )}
                  </>
                )}

                <div className="flex items-center justify-between gap-2 pt-3" style={{ borderTop: "1px solid var(--border)" }}>
                  <button type="button" className="pp-btn" onClick={() => setStep(1)}>
                    <ArrowLeft size={14} /> 上一步
                  </button>
                  <button
                    type="button"
                    className="pp-btn pp-btn-primary"
                    disabled={saving}
                    onClick={() => void handleSaveStep2AndNext()}
                  >
                    {saving ? <Loader2 size={14} className="animate-spin" /> : null}
                    {deploymentMode === "client_only" ? "下一步" : "保存并下一步"} <ArrowRight size={14} />
                  </button>
                </div>
              </div>
            )}

            {/* ==================== STEP 3 ==================== */}
            {step === 3 && (
              <div className="space-y-5">
                <div>
                  <h2 className="text-base font-semibold m-0">3. DNS 与可选集成（全部可选）</h2>
                  <p className="text-xs mt-1 mb-0" style={{ color: "var(--text-secondary)" }}>
                    以下集成均可按需配置或直接跳过，稍后随时可在「系统设置」中增删修改。
                  </p>
                </div>

                {/* AdGuard Home */}
                <div
                  className="rounded-xl p-4 space-y-3"
                  style={{ background: "var(--surface-2)" }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-semibold text-sm flex items-center gap-1.5">
                      <Shield size={15} style={{ color: "var(--accent)" }} /> AdGuard Home 连接
                    </div>
                    {aghConfigured && (
                      <span className="pp-chip text-[11px]" style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}>
                        已启用
                      </span>
                    )}
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <div className="space-y-1">
                      <label className="block text-xs font-medium">管理地址</label>
                      <input
                        type="text"
                        className="pp-input w-full mono"
                        placeholder="http://192.168.1.3:3000"
                        value={aghUrl}
                        onChange={(e) => setAghUrl(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="block text-xs font-medium">用户名</label>
                      <input
                        type="text"
                        className="pp-input w-full"
                        placeholder="admin"
                        value={aghUsername}
                        onChange={(e) => setAghUsername(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="block text-xs font-medium">密码</label>
                      <input
                        type="password"
                        className="pp-input w-full"
                        placeholder={aghPasswordSet ? "已保存（留空保留原密码）" : "选填"}
                        value={aghPassword}
                        onChange={(e) => setAghPassword(e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      className="pp-btn text-xs"
                      disabled={testingAgh || !aghUrl.trim()}
                      onClick={() => void handleTestAgh()}
                    >
                      {testingAgh ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
                      测试连接
                    </button>
                    <button
                      type="button"
                      className="pp-btn pp-btn-primary text-xs"
                      disabled={savingAgh || !aghUrl.trim()}
                      onClick={() => void handleSaveAgh()}
                    >
                      {savingAgh ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                      保存配置
                    </button>
                  </div>
                  {aghTestMsg && (
                    <div
                      className="rounded-lg px-3 py-2 text-xs"
                      style={{
                        background: aghTestMsg.ok ? "var(--good-soft)" : "var(--critical-soft)",
                        color: aghTestMsg.ok ? "var(--good-ink)" : "var(--critical-ink)",
                        border: `1px solid ${aghTestMsg.ok ? "var(--good)" : "var(--critical)"}`,
                      }}
                    >
                      {aghTestMsg.text}
                    </div>
                  )}
                </div>

                {/* External Subscription Fetch Proxy */}
                <div
                  className="rounded-xl p-4 space-y-2.5"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                >
                  <div className="font-semibold text-sm">外部订阅拉取代理（SUB_FETCH_PROXY，可选）</div>
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      type="text"
                      className="pp-input flex-1 min-w-[220px] mono"
                      placeholder="例如 http://192.168.1.2:7890 或 socks5://192.168.1.2:7891"
                      value={subFetchProxy}
                      onChange={(e) => setSubFetchProxy(e.target.value)}
                    />
                    {gatewayHost && (
                      <button
                        type="button"
                        className="pp-btn text-xs"
                        onClick={() => setSubFetchProxy(`http://${gatewayHost}:${mixedPort || 7890}`)}
                      >
                        填入网关代理 (:{mixedPort || 7890})
                      </button>
                    )}
                  </div>
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    当远端外部订阅源在当前宿主机无法直连时，可在订阅条目中勾选「通过代理拉取」并复用此处地址。
                  </div>
                </div>

                {/* Collapsible More Optional Integrations */}
                <div className="rounded-xl overflow-hidden" style={{ border: "1px solid var(--border)" }}>
                  <button
                    type="button"
                    className="w-full px-4 py-3 flex items-center justify-between text-xs font-semibold cursor-pointer"
                    style={{ background: "var(--surface-2)", color: "var(--text-primary)" }}
                    onClick={() => setShowMoreIntegrations((v) => !v)}
                  >
                    <span className="inline-flex items-center gap-1.5">
                      {showMoreIntegrations ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                      更多可选集成（路由器设备名称同步 · Docker 容器归属探针）
                    </span>
                    <span style={{ color: "var(--text-muted)" }}>
                      {showMoreIntegrations ? "收起" : "展开"}
                    </span>
                  </button>

                  {showMoreIntegrations && (
                    <div className="p-4 space-y-5" style={{ background: "var(--surface-1)" }}>
                      {/* 路由器设备名称同步（UniFi / OpenWrt / 华硕 紧凑切换） */}
                      <div className="space-y-3">
                        <div className="flex items-center justify-between gap-2 flex-wrap">
                          <div className="font-semibold text-xs flex items-center gap-1.5">
                            <Network size={14} style={{ color: "var(--accent)" }} /> 路由器设备名同步
                          </div>
                          <div
                            className="inline-flex items-center p-[2px] rounded-[8px] gap-0.5"
                            role="tablist"
                            aria-label="路由器设备同步来源"
                            style={{ background: "var(--bg)", border: "1px solid var(--border)" }}
                          >
                            {(
                              [
                                { id: "unifi", label: "UniFi" },
                                { id: "openwrt", label: "OpenWrt (SSH)" },
                                { id: "asus", label: "华硕" },
                              ] as const
                            ).map((tab) => {
                              const active = routerSyncTab === tab.id;
                              return (
                                <button
                                  key={tab.id}
                                  type="button"
                                  role="tab"
                                  aria-selected={active}
                                  className="px-2.5 py-0.5 rounded-[6px] text-[11px] cursor-pointer transition-all"
                                  style={{
                                    background: active ? "var(--surface-1)" : "transparent",
                                    color: active ? "var(--text-primary)" : "var(--text-secondary)",
                                    fontWeight: active ? 600 : 500,
                                    border: "none",
                                  }}
                                  onClick={() => setRouterSyncTab(tab.id)}
                                >
                                  {tab.label}
                                </button>
                              );
                            })}
                          </div>
                        </div>

                        {routerSyncTab === "unifi" ? (
                          <>
                            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                              <input
                                type="text"
                                className="pp-input mono"
                                placeholder="https://192.168.1.1"
                                value={unifiUrl}
                                onChange={(e) => setUnifiUrl(e.target.value)}
                              />
                              <input
                                type="password"
                                className="pp-input mono"
                                placeholder={unifiHasKey ? "已保存 API Key（留空保留）" : "UniFi API Key"}
                                value={unifiApiKey}
                                onChange={(e) => setUnifiApiKey(e.target.value)}
                              />
                              <input
                                type="text"
                                className="pp-input mono"
                                placeholder="Site（默认 default）"
                                value={unifiSite}
                                onChange={(e) => setUnifiSite(e.target.value)}
                              />
                            </div>
                            <div className="flex flex-wrap items-center gap-2">
                              <button
                                type="button"
                                className="pp-btn text-xs"
                                disabled={testingUnifi || !unifiUrl.trim()}
                                onClick={() => void handleTestUnifi()}
                              >
                                {testingUnifi ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
                                测试 UniFi 连接
                              </button>
                              <button
                                type="button"
                                className="pp-btn pp-btn-primary text-xs"
                                disabled={savingUnifi || !unifiUrl.trim()}
                                onClick={() => void handleSaveUnifi()}
                              >
                                {savingUnifi ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                                保存 UniFi 配置
                              </button>
                            </div>
                            {unifiTestRes && (
                              <div
                                className="rounded-lg px-3 py-2 text-xs"
                                style={{
                                  background: unifiTestRes.ok ? "var(--good-soft)" : "var(--critical-soft)",
                                  color: unifiTestRes.ok ? "var(--good-ink)" : "var(--critical-ink)",
                                }}
                              >
                                {unifiTestRes.ok
                                  ? `UniFi 连接正常，已获取到 ${unifiTestRes.device_count} 条客户端设备信息（${unifiTestRes.latency_ms} ms）`
                                  : unifiTestRes.error}
                              </div>
                            )}
                          </>
                        ) : routerSyncTab === "openwrt" ? (
                          (() => {
                            const sameOwTarget = isSameOpenWrtTarget(owForm);
                            const validOwPort = parseOpenWrtFormPort(owForm.port) !== null;
                            const canSaveOwWizard = canSaveOpenWrtForm(owForm, {
                              hasManagedKey: Boolean(sshInfo?.has_managed_key),
                              wizardMode: true,
                            });
                            const owTestRes = owForm.testRes;
                            const keyPlaceholder =
                              sameOwTarget && owForm.savedAuthMode === "key" && owForm.hasPrivateKey
                                ? owForm.savedKeySource === "managed"
                                  ? "当前已复用面板托管 SSH 密钥（留空保留）；如需改为粘贴私钥请直接粘贴"
                                  : owForm.savedKeySource === "path"
                                  ? `当前已使用私钥文件路径 ${owForm.savedKeyPath}（留空保留）；如需改为粘贴私钥请直接粘贴`
                                  : "已保存 SSH 私钥（留空保留）"
                                : "粘贴无口令 OpenSSH / PEM 私钥";
                            return (
                              <>
                                <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
                                  <input
                                    type="text"
                                    className="pp-input mono sm:col-span-6"
                                    placeholder="192.168.1.1 或 router.lan"
                                    value={owForm.host}
                                    onChange={(e) =>
                                      setOwForm((prev) => updateOpenWrtFormField(prev, { host: e.target.value }))
                                    }
                                  />
                                  <input
                                    type="number"
                                    min={1}
                                    max={65535}
                                    className="pp-input mono sm:col-span-3"
                                    placeholder="端口（22）"
                                    value={owForm.port}
                                    onChange={(e) =>
                                      setOwForm((prev) => updateOpenWrtFormField(prev, { port: e.target.value }))
                                    }
                                  />
                                  <input
                                    type="text"
                                    className="pp-input mono sm:col-span-3"
                                    placeholder="用户名（root）"
                                    value={owForm.username}
                                    onChange={(e) =>
                                      setOwForm((prev) => updateOpenWrtFormField(prev, { username: e.target.value }))
                                    }
                                  />
                                </div>
                                <div className="flex items-center gap-2 flex-wrap">
                                  <button
                                    type="button"
                                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] cursor-pointer"
                                    style={{
                                      background: owForm.authMode === "key" ? "var(--accent-soft)" : "var(--surface-2)",
                                      color: owForm.authMode === "key" ? "var(--accent)" : "var(--text-secondary)",
                                      border: "1px solid var(--border)",
                                      fontWeight: owForm.authMode === "key" ? 600 : 500,
                                    }}
                                    onClick={() =>
                                      setOwForm((prev) => updateOpenWrtFormField(prev, { authMode: "key" }))
                                    }
                                  >
                                    <KeyRound size={11} /> SSH 私钥（推荐）
                                  </button>
                                  <button
                                    type="button"
                                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] cursor-pointer"
                                    style={{
                                      background:
                                        owForm.authMode === "password" ? "var(--accent-soft)" : "var(--surface-2)",
                                      color: owForm.authMode === "password" ? "var(--accent)" : "var(--text-secondary)",
                                      border: "1px solid var(--border)",
                                      fontWeight: owForm.authMode === "password" ? 600 : 500,
                                    }}
                                    onClick={() =>
                                      setOwForm((prev) => updateOpenWrtFormField(prev, { authMode: "password" }))
                                    }
                                  >
                                    <Lock size={11} /> SSH 密码
                                  </button>
                                  <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                                    零插件只读采集 DHCP / ARP / UCI 静态名（更多私钥来源可在系统设置页调整）
                                  </span>
                                </div>
                                {owForm.authMode === "key" ? (
                                  <textarea
                                    rows={2}
                                    className="pp-input mono w-full text-xs"
                                    placeholder={keyPlaceholder}
                                    value={owForm.privateKey}
                                    onChange={(e) =>
                                      setOwForm((prev) =>
                                        updateOpenWrtFormField(prev, { privateKey: e.target.value })
                                      )
                                    }
                                  />
                                ) : (
                                  <div className="relative flex items-center">
                                    <input
                                      type={owForm.showPassword ? "text" : "password"}
                                      className="pp-input mono w-full pr-9"
                                      placeholder={
                                        owForm.hasPassword && owForm.savedAuthMode === "password"
                                          ? "已保存密码（留空保留）"
                                          : "OpenWrt SSH 登录密码"
                                      }
                                      value={owForm.password}
                                      onChange={(e) =>
                                        setOwForm((prev) =>
                                          updateOpenWrtFormField(prev, { password: e.target.value })
                                        )
                                      }
                                    />
                                    <button
                                      type="button"
                                      className="absolute right-2 p-1 rounded cursor-pointer"
                                      style={{
                                        color: "var(--text-secondary)",
                                        background: "transparent",
                                        border: "none",
                                      }}
                                      onClick={() =>
                                        setOwForm((prev) =>
                                          updateOpenWrtFormField(prev, { showPassword: !prev.showPassword })
                                        )
                                      }
                                    >
                                      {owForm.showPassword ? <EyeOff size={13} /> : <Eye size={13} />}
                                    </button>
                                  </div>
                                )}
                                {owTestRes?.host_key_mismatch && owForm.mismatchFingerprint && (
                                  <div
                                    className="rounded-lg px-2.5 py-1.5 text-xs space-y-0.5"
                                    style={{
                                      background: "var(--warning-soft)",
                                      color: "var(--warning-ink)",
                                    }}
                                  >
                                    <label className="inline-flex items-center gap-1.5 cursor-pointer font-medium">
                                      <input
                                        type="checkbox"
                                        checked={owForm.resetHostKey}
                                        onChange={(e) =>
                                          setOwForm((prev) =>
                                            updateOpenWrtFormField(prev, { resetHostKey: e.target.checked })
                                          )
                                        }
                                      />
                                      <span>
                                        确认路由器已重刷，重新信任新的 SSH 主机指纹
                                        <span className="mono ml-1">({owForm.mismatchFingerprint})</span>
                                      </span>
                                    </label>
                                    {owForm.mismatchOldFingerprint && (
                                      <div className="text-[11px] mono pl-5 opacity-90">
                                        原登记指纹：{owForm.mismatchOldFingerprint}
                                      </div>
                                    )}
                                  </div>
                                )}
                                <div className="flex flex-wrap items-center gap-2">
                                  <button
                                    type="button"
                                    className="pp-btn text-xs"
                                    disabled={testingOpenwrt || !owForm.host.trim() || !validOwPort}
                                    onClick={() => void handleTestOpenwrt()}
                                  >
                                    {testingOpenwrt ? (
                                      <Loader2 size={13} className="animate-spin" />
                                    ) : (
                                      <RefreshCw size={13} />
                                    )}
                                    测试 OpenWrt 连接
                                  </button>
                                  <button
                                    type="button"
                                    className="pp-btn pp-btn-primary text-xs"
                                    disabled={savingOpenwrt || !canSaveOwWizard}
                                    onClick={() => void handleSaveOpenwrt()}
                                  >
                                    {savingOpenwrt ? (
                                      <Loader2 size={13} className="animate-spin" />
                                    ) : (
                                      <Check size={13} />
                                    )}
                                    保存 OpenWrt 配置
                                  </button>
                                </div>
                                {owTestRes && (
                                  <div
                                    className="rounded-lg px-3 py-2 text-xs"
                                    style={{
                                      background: owTestRes.ok ? "var(--good-soft)" : "var(--critical-soft)",
                                      color: owTestRes.ok ? "var(--good-ink)" : "var(--critical-ink)",
                                    }}
                                  >
                                    {owTestRes.ok
                                      ? `OpenWrt SSH 正常，已获取到 ${owTestRes.device_count} 台终端记录（具名 ${owTestRes.named_count} 台 · ${owTestRes.latency_ms} ms）`
                                      : owTestRes.error}
                                  </div>
                                )}
                              </>
                            );
                          })()
                        ) : (
                          (() => {
                            const sameAsTarget = isSameASUSTarget(asForm);
                            const validAsPort = parseASUSFormPort(asForm.port) !== null;
                            const isAsHttp = asForm.authMode === "http";
                            const canSaveAsWizard = canSaveASUSForm(asForm, {
                              hasManagedKey: Boolean(sshInfo?.has_managed_key),
                              wizardMode: true,
                            });
                            const asTestRes = asForm.testRes;
                            const keyPlaceholder =
                              sameAsTarget && asForm.savedAuthMode === "key" && asForm.hasPrivateKey
                                ? asForm.savedKeySource === "managed"
                                  ? "当前已复用面板托管 SSH 密钥（留空保留）；如需改为粘贴私钥请直接粘贴"
                                  : asForm.savedKeySource === "path"
                                  ? `当前已使用私钥文件路径 ${asForm.savedKeyPath}（留空保留）；如需改为粘贴私钥请直接粘贴`
                                  : "已保存 SSH 私钥（留空保留）"
                                : "粘贴无口令 OpenSSH / PEM 私钥";
                            return (
                              <>
                                {isAsHttp ? (
                                  <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
                                    <input
                                      type="text"
                                      className="pp-input mono sm:col-span-8"
                                      placeholder="http://10.0.0.1 或 https://10.0.0.1:8443"
                                      value={asForm.host}
                                      onChange={(e) =>
                                        setAsForm((prev) => updateASUSFormField(prev, { host: e.target.value }))
                                      }
                                    />
                                    <input
                                      type="text"
                                      className="pp-input mono sm:col-span-4"
                                      placeholder="WebUI 用户名（admin）"
                                      value={asForm.username}
                                      onChange={(e) =>
                                        setAsForm((prev) => updateASUSFormField(prev, { username: e.target.value }))
                                      }
                                    />
                                  </div>
                                ) : (
                                  <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
                                    <input
                                      type="text"
                                      className="pp-input mono sm:col-span-6"
                                      placeholder="10.0.0.1 或 router.asus.com"
                                      value={asForm.host}
                                      onChange={(e) =>
                                        setAsForm((prev) => updateASUSFormField(prev, { host: e.target.value }))
                                      }
                                    />
                                    <input
                                      type="number"
                                      min={1}
                                      max={65535}
                                      className="pp-input mono sm:col-span-3"
                                      placeholder="端口（22）"
                                      value={asForm.port}
                                      onChange={(e) =>
                                        setAsForm((prev) => updateASUSFormField(prev, { port: e.target.value }))
                                      }
                                    />
                                    <input
                                      type="text"
                                      className="pp-input mono sm:col-span-3"
                                      placeholder="用户名（admin）"
                                      value={asForm.username}
                                      onChange={(e) =>
                                        setAsForm((prev) => updateASUSFormField(prev, { username: e.target.value }))
                                      }
                                    />
                                  </div>
                                )}
                                <div className="flex items-center gap-2 flex-wrap">
                                  <button
                                    type="button"
                                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] cursor-pointer"
                                    style={{
                                      background: asForm.authMode === "key" ? "var(--accent-soft)" : "var(--surface-2)",
                                      color: asForm.authMode === "key" ? "var(--accent)" : "var(--text-secondary)",
                                      border: "1px solid var(--border)",
                                      fontWeight: asForm.authMode === "key" ? 600 : 500,
                                    }}
                                    onClick={() =>
                                      setAsForm((prev) => updateASUSFormField(prev, { authMode: "key" }))
                                    }
                                  >
                                    <KeyRound size={11} /> SSH 私钥（推荐）
                                  </button>
                                  <button
                                    type="button"
                                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] cursor-pointer"
                                    style={{
                                      background:
                                        asForm.authMode === "password" ? "var(--accent-soft)" : "var(--surface-2)",
                                      color: asForm.authMode === "password" ? "var(--accent)" : "var(--text-secondary)",
                                      border: "1px solid var(--border)",
                                      fontWeight: asForm.authMode === "password" ? 600 : 500,
                                    }}
                                    onClick={() =>
                                      setAsForm((prev) => updateASUSFormField(prev, { authMode: "password" }))
                                    }
                                  >
                                    <Lock size={11} /> SSH 密码
                                  </button>
                                  <button
                                    type="button"
                                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] cursor-pointer"
                                    style={{
                                      background: isAsHttp ? "var(--accent-soft)" : "var(--surface-2)",
                                      color: isAsHttp ? "var(--accent)" : "var(--text-secondary)",
                                      border: "1px solid var(--border)",
                                      fontWeight: isAsHttp ? 600 : 500,
                                    }}
                                    onClick={() =>
                                      setAsForm((prev) => updateASUSFormField(prev, { authMode: "http" }))
                                    }
                                  >
                                    <Globe size={11} /> HTTP(S) WebUI
                                  </button>
                                  <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                                    {isAsHttp
                                      ? "免开 SSH 只读登录，优先 DUTUtil 令牌并自动兼容 3006+ 固件"
                                      : "公钥填入「系统管理 → 系统设置 → Authorized Keys」（更多私钥来源可在系统设置页调整）"}
                                  </span>
                                </div>
                                {asForm.authMode === "key" ? (
                                  <textarea
                                    rows={2}
                                    className="pp-input mono w-full text-xs"
                                    placeholder={keyPlaceholder}
                                    value={asForm.privateKey}
                                    onChange={(e) =>
                                      setAsForm((prev) =>
                                        updateASUSFormField(prev, { privateKey: e.target.value })
                                      )
                                    }
                                  />
                                ) : (
                                  <div className="space-y-1.5">
                                    <div className="relative flex items-center">
                                      <input
                                        type={asForm.showPassword ? "text" : "password"}
                                        className="pp-input mono w-full pr-9"
                                        placeholder={
                                          asForm.hasPassword && asForm.savedAuthMode === asForm.authMode
                                            ? "已保存密码（留空保留）"
                                            : isAsHttp
                                            ? "华硕路由器 WebUI 登录密码"
                                            : "华硕路由器 SSH 登录密码"
                                        }
                                        value={asForm.password}
                                        onChange={(e) =>
                                          setAsForm((prev) =>
                                            updateASUSFormField(prev, { password: e.target.value })
                                          )
                                        }
                                      />
                                      <button
                                        type="button"
                                        className="absolute right-2 p-1 rounded cursor-pointer"
                                        style={{
                                          color: "var(--text-secondary)",
                                          background: "transparent",
                                          border: "none",
                                        }}
                                        onClick={() =>
                                          setAsForm((prev) =>
                                            updateASUSFormField(prev, { showPassword: !prev.showPassword })
                                          )
                                        }
                                      >
                                        {asForm.showPassword ? <EyeOff size={13} /> : <Eye size={13} />}
                                      </button>
                                    </div>
                                    {isAsHttp && (
                                      <label
                                        className="inline-flex items-center gap-1.5 text-[11px] cursor-pointer"
                                        style={{ color: "var(--text-secondary)" }}
                                      >
                                        <input
                                          type="checkbox"
                                          checked={asForm.verifySsl}
                                          onChange={(e) =>
                                            setAsForm((prev) =>
                                              updateASUSFormField(prev, { verifySsl: e.target.checked })
                                            )
                                          }
                                        />
                                        <span>校验 HTTPS 证书（路由器自签名证书请保持关闭）</span>
                                      </label>
                                    )}
                                  </div>
                                )}
                                {!isAsHttp && asTestRes?.host_key_mismatch && asForm.mismatchFingerprint && (
                                  <div
                                    className="rounded-lg px-2.5 py-1.5 text-xs space-y-0.5"
                                    style={{
                                      background: "var(--warning-soft)",
                                      color: "var(--warning-ink)",
                                    }}
                                  >
                                    <label className="inline-flex items-center gap-1.5 cursor-pointer font-medium">
                                      <input
                                        type="checkbox"
                                        checked={asForm.resetHostKey}
                                        onChange={(e) =>
                                          setAsForm((prev) =>
                                            updateASUSFormField(prev, { resetHostKey: e.target.checked })
                                          )
                                        }
                                      />
                                      <span>
                                        确认路由器已重置或重刷，重新信任新的 SSH 主机指纹
                                        <span className="mono ml-1">({asForm.mismatchFingerprint})</span>
                                      </span>
                                    </label>
                                    {asForm.mismatchOldFingerprint && (
                                      <div className="text-[11px] mono pl-5 opacity-90">
                                        原登记指纹：{asForm.mismatchOldFingerprint}
                                      </div>
                                    )}
                                  </div>
                                )}
                                <div className="flex flex-wrap items-center gap-2">
                                  <button
                                    type="button"
                                    className="pp-btn text-xs"
                                    disabled={testingAsus || !asForm.host.trim() || (!isAsHttp && !validAsPort)}
                                    onClick={() => void handleTestAsus()}
                                  >
                                    {testingAsus ? (
                                      <Loader2 size={13} className="animate-spin" />
                                    ) : (
                                      <RefreshCw size={13} />
                                    )}
                                    测试华硕路由器
                                  </button>
                                  <button
                                    type="button"
                                    className="pp-btn pp-btn-primary text-xs"
                                    disabled={savingAsus || !canSaveAsWizard}
                                    onClick={() => void handleSaveAsus()}
                                  >
                                    {savingAsus ? (
                                      <Loader2 size={13} className="animate-spin" />
                                    ) : (
                                      <Check size={13} />
                                    )}
                                    保存华硕路由器配置
                                  </button>
                                </div>
                                {asTestRes && (
                                  <div
                                    className="rounded-lg px-3 py-2 text-xs"
                                    style={{
                                      background: asTestRes.ok ? "var(--good-soft)" : "var(--critical-soft)",
                                      color: asTestRes.ok ? "var(--good-ink)" : "var(--critical-ink)",
                                    }}
                                  >
                                    {asTestRes.ok
                                      ? `华硕路由器 ${
                                          (asTestRes.auth_mode || asForm.authMode) === "http" ? "HTTP(S) WebUI" : "SSH"
                                        } 正常${
                                          asTestRes.router_model ? `（${asTestRes.router_model}）` : ""
                                        }，已获取到 ${asTestRes.device_count} 台终端记录（在线 ${asTestRes.online_count} 台 · 具名 ${asTestRes.named_count} 台 · ${asTestRes.latency_ms} ms）`
                                      : asTestRes.error}
                                  </div>
                                )}
                              </>
                            );
                          })()
                        )}
                      </div>

                      {/* CONN_AGENTS */}
                      <div className="space-y-2.5 pt-4" style={{ borderTop: "1px solid var(--grid)" }}>
                        <div className="flex items-center justify-between gap-2">
                          <div className="font-semibold text-xs">Docker 容器归属探针（CONN_AGENTS）</div>
                          <button
                            type="button"
                            className="pp-btn !py-1 !px-2 text-xs"
                            onClick={() => setConnAgents((prev) => [...prev, { name: "", url: "" }])}
                          >
                            <Plus size={12} /> 添加探针
                          </button>
                        </div>
                        {connAgents.length === 0 ? (
                          <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                            暂未添加容器归属探针；需要统计 Docker 容器粒度流量时可在此添加。
                          </div>
                        ) : (
                          <div className="space-y-2">
                            {connAgents.map((agent, idx) => (
                              <div key={idx} className="flex flex-wrap items-center gap-2">
                                <input
                                  type="text"
                                  className="pp-input w-40 mono"
                                  placeholder="宿主机 IP（如 192.168.1.50）"
                                  value={agent.name}
                                  onChange={(e) =>
                                    setConnAgents((prev) =>
                                      prev.map((item, i) => (i === idx ? { ...item, name: e.target.value } : item))
                                    )
                                  }
                                />
                                <input
                                  type="text"
                                  className="pp-input flex-1 min-w-[200px] mono"
                                  placeholder="http://192.168.1.50:9105"
                                  value={agent.url}
                                  onChange={(e) =>
                                    setConnAgents((prev) =>
                                      prev.map((item, i) => (i === idx ? { ...item, url: e.target.value } : item))
                                    )
                                  }
                                />
                                <button
                                  type="button"
                                  className="pp-btn pp-btn-danger !p-1.5"
                                  onClick={() => setConnAgents((prev) => prev.filter((_, i) => i !== idx))}
                                  aria-label="删除探针"
                                >
                                  <Trash2 size={13} />
                                </button>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>

                <div className="flex items-center justify-between gap-2 pt-3" style={{ borderTop: "1px solid var(--border)" }}>
                  <button type="button" className="pp-btn" onClick={() => setStep(2)}>
                    <ArrowLeft size={14} /> 上一步
                  </button>
                  <button
                    type="button"
                    className="pp-btn pp-btn-primary"
                    disabled={saving}
                    onClick={() => void handleSaveStep3AndNext()}
                  >
                    {saving ? <Loader2 size={14} className="animate-spin" /> : null}
                    保存并下一步 <ArrowRight size={14} />
                  </button>
                </div>
              </div>
            )}

            {/* ==================== STEP 4 ==================== */}
            {step === 4 && (
              <div className="space-y-5">
                <div>
                  <h2 className="text-base font-semibold m-0">4. 添加首个外部订阅与首次切管指引</h2>
                  <p className="text-xs mt-1 mb-0" style={{ color: "var(--text-secondary)" }}>
                    现在即可导入首个外部订阅，或稍后在「节点与订阅」页面中添加外部订阅与自建节点。
                  </p>
                </div>

                {/* Quick First Subscription */}
                <div
                  className="rounded-xl p-4 space-y-3"
                  style={{ background: "var(--surface-2)" }}
                >
                  <div className="font-semibold text-sm">快速添加首个外部订阅（可选）</div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <div className="space-y-1">
                      <label className="block text-xs font-medium">订阅名称</label>
                      <input
                        type="text"
                        className="pp-input w-full"
                        placeholder="例如：主力线路订阅"
                        value={subName}
                        onChange={(e) => setSubName(e.target.value)}
                      />
                    </div>
                    <div className="sm:col-span-2 space-y-1">
                      <label className="block text-xs font-medium">外部订阅地址（支持 Clash YAML / sing-box JSON / URI 列表）</label>
                      <input
                        type="password"
                        className="pp-input w-full mono"
                        placeholder="https://provider.example/sub?token=..."
                        value={subUrl}
                        onChange={(e) => setSubUrl(e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label className="inline-flex items-center gap-1.5 text-xs cursor-pointer" style={{ color: "var(--text-secondary)" }}>
                      <input
                        type="checkbox"
                        checked={subUseProxy}
                        disabled={!subFetchProxy.trim()}
                        onChange={(e) => setSubUseProxy(e.target.checked)}
                      />
                      通过拉取代理获取{!subFetchProxy.trim() ? "（需在第 3 步配置拉取代理）" : ""}
                    </label>
                    <button
                      type="button"
                      className="pp-btn pp-btn-primary text-xs"
                      disabled={addingSub || !subName.trim() || !subUrl.trim()}
                      onClick={() => void handleQuickAddSub()}
                    >
                      {addingSub ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />}
                      拉取并保存
                    </button>
                  </div>
                  {addedSubSummary && (
                    <div
                      className="rounded-lg px-3 py-2 text-xs"
                      style={{
                        background: "var(--good-soft)",
                        color: "var(--good-ink)",
                        border: "1px solid var(--good)",
                      }}
                    >
                      {addedSubSummary}
                    </div>
                  )}
                </div>

                {/* 2-Step First Cutover Guide for Gateway Modes */}
                {deploymentMode !== "client_only" && (
                  <div
                    className="rounded-xl p-4 space-y-3"
                    style={{
                      background: "var(--accent-soft)",
                      border: "1px solid var(--accent)",
                    }}
                  >
                    <div className="font-semibold text-sm flex items-center gap-1.5" style={{ color: "var(--accent)" }}>
                      <Rocket size={15} /> 首次接入代理网关的两步切管顺序
                    </div>
                    <ol className="m-0 pl-5 space-y-2 text-xs leading-relaxed" style={{ color: "var(--text-primary)" }}>
                      <li>
                        <strong>第一步（先仅发布，不重载网关）</strong>：进入「预演与发布」完成首次发布时，请先
                        <strong>取消勾选「发布后重载网关」</strong>，让 PolicyGate 先生成并托管最新的{" "}
                        <code className="mono">sing-box</code> 订阅文件。
                      </li>
                      <li>
                        <strong>第二步（将下方订阅链接切入网关并手动重载一次）</strong>：复制下方{" "}
                        <code className="mono">sing-box</code> 订阅地址，填入 OpenWrt{" "}
                        <code className="mono">momo</code> 或 <code className="mono">sing-box</code>{" "}
                        订阅设置并手动应用重载；切管完成后，后续日常发布即可直接勾选「发布后重载网关」自动生效。
                      </li>
                    </ol>

                    {singboxSubUrl && (
                      <div className="flex items-center gap-2 pt-1">
                        <code
                          className="flex-1 mono text-[11px] px-2.5 py-2 rounded-lg overflow-x-auto whitespace-nowrap"
                          style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                        >
                          {singboxSubUrl}
                        </code>
                        <button
                          type="button"
                          className="pp-btn text-xs shrink-0"
                          onClick={() => void handleCopy(singboxSubUrl, " sing-box 订阅地址")}
                        >
                          <Copy size={12} /> 复制订阅链接
                        </button>
                      </div>
                    )}
                  </div>
                )}

                <div className="flex items-center justify-between gap-2 pt-3" style={{ borderTop: "1px solid var(--border)" }}>
                  <button type="button" className="pp-btn" onClick={() => setStep(3)}>
                    <ArrowLeft size={14} /> 上一步
                  </button>
                  <button
                    type="button"
                    className="pp-btn pp-btn-primary"
                    disabled={completing || addingSub}
                    onClick={() => void handleFinish()}
                  >
                    {completing ? <Loader2 size={14} className="animate-spin" /> : <CheckCircle2 size={15} />}
                    完成配置并进入面板
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
