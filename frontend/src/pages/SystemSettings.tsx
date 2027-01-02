import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowDownToLine,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Compass,
  Copy,
  Globe,
  KeyRound,
  Loader2,
  Lock,
  Network,
  Plus,
  Radar,
  RefreshCw,
  Server,
  Shield,
  Stethoscope,
  Terminal,
  Trash2,
  Wand2,
} from "lucide-react";
import { api } from "../api/client";
import {
  OptionCardGrid,
  SecretInput,
  SectionCard,
  SegmentedControl,
  StatusBanner,
  SubSection,
} from "../components/ui";
import { GatewayKernelCapabilitiesCard } from "../components/GatewayKernelCapabilitiesCard";
import { GatewayOverlayPanel, type GatewayOverlayFieldsPatch } from "../components/GatewayOverlayPanel";
import { GatewayPoolCard } from "../components/GatewayPoolCard";
import type { GuideTabId } from "../components/NetworkingGuideModal";
import { NativeGatewayStatusCard, type NativeProbeSnapshot } from "../components/NativeGatewayStatusCard";
import { NotificationsCard } from "../components/NotificationsCard";
import { TailscaleCard } from "../components/TailscaleCard";
import { BackupRestoreCard } from "../components/BackupRestoreCard";
import { RemoteAccessCard } from "../components/RemoteAccessCard";
import { SystemUpdateDrawer } from "../components/SystemUpdateDrawer";
import { useToast } from "../components/ToastProvider";
import type {
  ConnAgentEntry,
  DeploymentMode,
  DeviceConfig,
  DnsConfigResponse,
  DnsProvider,
  GatewayAccessType,
  GatewayCapabilitiesResponse,
  GatewayDriverKind,
  GatewayNetworkInfo,
  GatewayOverlayDetectResponse,
  GatewayTestResponse,
  OverlayPreset,
  RuntimeSettingsResponse,
  SSHSettingsResponse,
  SSHTestResponse,
  SettingSource,
  SystemUpdateStatusResponse,
  TargetSingBoxVersion,
  UniFiTestResponse,
  IkuaiAuthMode,
  IkuaiTestResponse,
} from "../types";
import {
  type OpenWrtFormState,
  applyOpenWrtTestResponse,
  buildOpenWrtSavePayload,
  buildOpenWrtTestPayload,
  canSaveOpenWrtForm,
  createEmptyOpenWrtFormState,
  hydrateOpenWrtFormFromResponse,
  parseOpenWrtFormPort,
  resetOpenWrtFormAfterDelete,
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
  parseASUSFormPort,
  resetASUSFormAfterDelete,
  updateASUSFormField,
} from "../utils/asusForm";
import {
  BUILTIN_DNS_ENABLE_ENV,
  DNS_PROVIDER_OPTIONS,
  buildDnsConfigSavePayload,
  canSaveDnsConfig,
  effectiveProviderLabel,
  getBuiltinStatusSummary,
  normalizeDnsProvider,
  shouldShowAghFields,
} from "../utils/dnsMode";
import {
  controlTransport,
  DEFAULT_GATEWAY_CTL_SOCKET,
  DELAY_TEST_URL_PRESETS,
  DEPLOYMENT_MODE_OPTIONS,
  GATEWAY_ACCESS_OPTIONS,
  OVERLAY_PRESET_DEFAULTS,
  mixedLoopbackPatch,
  requiresControllerSecret,
  RELOAD_CMD_PRESETS,
  copyToClipboard,
  extractHostFromUrl,
  isLoopbackUrl,
  sourceBadgeMeta,
} from "../utils/settingsMeta";
import { deriveControlChannelBridge, deriveMonitorChannelBridge } from "../utils/uiHelpers";
import { canManageGatewayPool } from "../utils/gatewayPool";
import { displayVer, isKernelTask, shouldShowKernelUpdateBadge } from "../utils/systemUpdate";

interface SystemSettingsProps {
  admin: boolean;
  gatewayNetwork?: GatewayNetworkInfo | null;
  onLogoutAll?: () => void;
  onSettingsChanged: () => void | Promise<void>;
  onOpenWizard: () => void;
  onGoPublish?: () => void;
  onOpenGuide?: (tab?: GuideTabId) => void;
  policyDevices?: Record<string, DeviceConfig>;
}

function SourceBadge({ source }: { source?: SettingSource }) {
  if (!source || source === "default") return null;
  const meta = sourceBadgeMeta(source);
  return (
    <span
      className="px-1.5 py-0.5 rounded text-[10px] font-semibold shrink-0"
      style={{ background: meta.bg, color: meta.fg }}
    >
      {meta.label}
    </span>
  );
}

export function SystemSettings({
  admin,
  gatewayNetwork,
  onLogoutAll,
  onSettingsChanged,
  onOpenWizard,
  onGoPublish,
  onOpenGuide,
  policyDevices,
}: SystemSettingsProps) {
  const { flash } = useToast();
  const [loading, setLoading] = useState(true);
  const [sources, setSources] = useState<Record<string, SettingSource>>({});
  const [embeddedGateway, setEmbeddedGateway] = useState<boolean | null>(null);
  const [raRefreshSignal, setRaRefreshSignal] = useState(0);
  const [poolRefreshSignal, setPoolRefreshSignal] = useState(0);
  const [sysUpdate, setSysUpdate] = useState<SystemUpdateStatusResponse | null>(null);
  const [sysUpdateLoading, setSysUpdateLoading] = useState(false);
  const [sysUpdateError, setSysUpdateError] = useState("");
  const [sysUpdateOpen, setSysUpdateOpen] = useState(false);

  // Section 1: Basic & Mode
  const [deploymentMode, setDeploymentMode] = useState<DeploymentMode>("pbr_router");
  const [subBaseUrl, setSubBaseUrl] = useState("");
  const [savingBasic, setSavingBasic] = useState(false);

  // Section 2: Gateway Access Mode, Native Control Plane, Clash API & Overlay
  const [gatewayDriver, setGatewayDriver] = useState<GatewayDriverKind>("native_agent");
  const [gatewayAccessType, setGatewayAccessType] = useState<GatewayAccessType>("native_gateway");
  const [httpControl, setHttpControl] = useState(false);
  const [gatewayCtlSocket, setGatewayCtlSocket] = useState(DEFAULT_GATEWAY_CTL_SOCKET);
  const [gatewayCtlUrl, setGatewayCtlUrl] = useState("");
  const [gatewayCtlToken, setGatewayCtlToken] = useState("");
  const [gatewayCtlTokenSet, setGatewayCtlTokenSet] = useState(false);
  const [gatewayCtlTokenFileAvail, setGatewayCtlTokenFileAvail] = useState(false);
  const [clearGatewayCtlToken, setClearGatewayCtlToken] = useState(false);
  const [showNativeAdvanced, setShowNativeAdvanced] = useState(false);
  const [probingNative, setProbingNative] = useState(false);
  const [nativeProbe, setNativeProbe] = useState<NativeProbeSnapshot | null>(null);
  const [kernelCaps, setKernelCaps] = useState<GatewayCapabilitiesResponse | null>(null);
  const [loadingKernelCaps, setLoadingKernelCaps] = useState(false);
  const [refreshingKernelCaps, setRefreshingKernelCaps] = useState(false);
  const [targetSingboxVersion, setTargetSingboxVersion] = useState<TargetSingBoxVersion>("auto");
  const [kernelFeatureToggles, setKernelFeatureToggles] = useState<Record<string, boolean>>({});
  const [savingTargetVersion, setSavingTargetVersion] = useState(false);
  const [savingToggleId, setSavingToggleId] = useState<string | null>(null);

  const [gatewayApiUrl, setGatewayApiUrl] = useState("");
  const [gatewaySecret, setGatewaySecret] = useState("");
  const [gatewaySecretSet, setGatewaySecretSet] = useState(false);
  const [clearGatewaySecret, setClearGatewaySecret] = useState(false);
  const [showMonitorTray, setShowMonitorTray] = useState(false);
  const [monitorLinkHover, setMonitorLinkHover] = useState(false);
  const monitorTrayInitRef = useRef(false);
  const [savingGateway, setSavingGateway] = useState(false);
  const [testingGateway, setTestingGateway] = useState(false);
  const [gatewayTestRes, setGatewayTestRes] = useState<GatewayTestResponse | null>(null);
  const [savedGatewayEndpoints, setSavedGatewayEndpoints] = useState<{
    httpControl: boolean;
    ctlSocket: string;
    ctlUrl: string;
    apiUrl: string;
    routerSsh: string;
  } | null>(null);

  const [overlayPreset, setOverlayPreset] = useState<OverlayPreset>("native_gateway");
  const [tproxyPort, setTproxyPort] = useState(7895);
  const [dnsPort, setDnsPort] = useState(1053);
  const [mixedPort, setMixedPort] = useState(7890);
  const [resetMixed, setResetMixed] = useState<boolean | null>(null);
  const [clashApiListen, setClashApiListen] = useState("127.0.0.1:9095");
  const [cacheFilePath, setCacheFilePath] = useState("/var/lib/policygate-gateway/cache.db");
  const [overlaySecretSet, setOverlaySecretSet] = useState(false);
  const [savingOverlay, setSavingOverlay] = useState(false);

  // Section 3: SSH & Key Management
  const [routerSsh, setRouterSsh] = useState("");
  const [reloadCmd, setReloadCmd] = useState("/etc/init.d/momo restart");
  const [customReloadMode, setCustomReloadMode] = useState(false);
  const [localCheckUrl, setLocalCheckUrl] = useState("http://127.0.0.1:9095/version");
  const [sshInfo, setSshInfo] = useState<SSHSettingsResponse | null>(null);
  const [savingSsh, setSavingSsh] = useState(false);
  const [generatingKey, setGeneratingKey] = useState(false);
  const [confirmRotate, setConfirmRotate] = useState(false);
  const [testingSsh, setTestingSsh] = useState(false);
  const [sshTestRes, setSshTestRes] = useState<SSHTestResponse | null>(null);
  const [sshAuthTab, setSshAuthTab] = useState<"dropbear" | "openssh">("dropbear");

  // Section 4: DNS Service (Builtin Lightweight DNS & AdGuard Home)
  const [dnsProvider, setDnsProvider] = useState<DnsProvider>("auto");
  const [dnsConfigSnap, setDnsConfigSnap] = useState<DnsConfigResponse | null>(null);
  const [aghUrl, setAghUrl] = useState("");
  const [aghUsername, setAghUsername] = useState("");
  const [aghPassword, setAghPassword] = useState("");
  const [showAghPassword, setShowAghPassword] = useState(false);
  const [aghClearPassword, setAghClearPassword] = useState(false);
  const [aghPasswordSet, setAghPasswordSet] = useState(false);
  const [aghConfigured, setAghConfigured] = useState(false);
  const [aghSource, setAghSource] = useState<"file" | "env" | "none">("none");
  const [aghDirty, setAghDirty] = useState(false);
  const [testingAgh, setTestingAgh] = useState(false);
  const [savingAgh, setSavingAgh] = useState(false);
  const [deletingAgh, setDeletingAgh] = useState(false);
  const [aghTestMsg, setAghTestMsg] = useState<{ ok: boolean; text: string } | null>(null);

  // Section 5: Fetch Proxy, UniFi & conn-agents
  const [subFetchProxy, setSubFetchProxy] = useState("");
  const [connAgents, setConnAgents] = useState<ConnAgentEntry[]>([]);
  const [savingIntegrations, setSavingIntegrations] = useState(false);

  const [unifiUrl, setUnifiUrl] = useState("");
  const [unifiApiKey, setUnifiApiKey] = useState("");
  const [showUnifiApiKey, setShowUnifiApiKey] = useState(false);
  const [unifiHasKey, setUnifiHasKey] = useState(false);
  const [unifiConfigured, setUnifiConfigured] = useState(false);
  const [unifiSite, setUnifiSite] = useState("default");
  const [unifiVerifySsl, setUnifiVerifySsl] = useState(false);
  const [unifiSyncedCount, setUnifiSyncedCount] = useState(0);
  const [testingUnifi, setTestingUnifi] = useState(false);
  const [savingUnifi, setSavingUnifi] = useState(false);
  const [deletingUnifi, setDeletingUnifi] = useState(false);
  const [unifiTestRes, setUnifiTestRes] = useState<UniFiTestResponse | null>(null);

  const [ikuaiAuthMode, setIkuaiAuthMode] = useState<IkuaiAuthMode>("token");
  const [ikuaiSavedAuthMode, setIkuaiSavedAuthMode] = useState<IkuaiAuthMode>("token");
  const [ikuaiUrl, setIkuaiUrl] = useState("");
  const [ikuaiSavedUrl, setIkuaiSavedUrl] = useState("");
  const [ikuaiApiToken, setIkuaiApiToken] = useState("");
  const [showIkuaiToken, setShowIkuaiToken] = useState(false);
  const [ikuaiHasToken, setIkuaiHasToken] = useState(false);
  const [ikuaiUsername, setIkuaiUsername] = useState("");
  const [ikuaiSavedUsername, setIkuaiSavedUsername] = useState("");
  const [ikuaiPassword, setIkuaiPassword] = useState("");
  const [showIkuaiPassword, setShowIkuaiPassword] = useState(false);
  const [ikuaiHasPassword, setIkuaiHasPassword] = useState(false);
  const [ikuaiConfigured, setIkuaiConfigured] = useState(false);
  const [ikuaiVerifySsl, setIkuaiVerifySsl] = useState(false);
  const [ikuaiSyncedCount, setIkuaiSyncedCount] = useState(0);
  const [testingIkuai, setTestingIkuai] = useState(false);
  const [savingIkuai, setSavingIkuai] = useState(false);
  const [deletingIkuai, setDeletingIkuai] = useState(false);
  const [ikuaiTestRes, setIkuaiTestRes] = useState<IkuaiTestResponse | null>(null);

  const [owForm, setOwForm] = useState<OpenWrtFormState>(() => createEmptyOpenWrtFormState());
  const [testingOpenwrt, setTestingOpenwrt] = useState(false);
  const [savingOpenwrt, setSavingOpenwrt] = useState(false);
  const [deletingOpenwrt, setDeletingOpenwrt] = useState(false);

  const [asForm, setAsForm] = useState<ASUSFormState>(() => createEmptyASUSFormState());
  const [testingAsus, setTestingAsus] = useState(false);
  const [savingAsus, setSavingAsus] = useState(false);
  const [deletingAsus, setDeletingAsus] = useState(false);

  // Section 6: Diagnostics Parameters
  const [delayTestUrl, setDelayTestUrl] = useState("");
  const [savedDelayTestUrl, setSavedDelayTestUrl] = useState("");
  const [directDelayUrl, setDirectDelayUrl] = useState("");
  const [savedDirectDelayUrl, setSavedDirectDelayUrl] = useState("");
  const [diagDomestic, setDiagDomestic] = useState("www.baidu.com");
  const [diagOverseas, setDiagOverseas] = useState("www.google.com");
  const [diagDnsServer, setDiagDnsServer] = useState("");
  const [diagPbrMode, setDiagPbrMode] = useState<"auto" | "on" | "off">("auto");
  const [effectivePbr, setEffectivePbr] = useState(true);
  const [savingDiag, setSavingDiag] = useState(false);

  const applyRuntimeSettings = (data: RuntimeSettingsResponse, overlayPresetHint?: OverlayPreset) => {
    setDeploymentMode(data.deployment_mode);
    setSubBaseUrl(data.sub_base_url || "");
    const nextDriver: GatewayDriverKind = data.gateway_driver === "native_agent" ? "native_agent" : "legacy_ssh";
    setGatewayDriver(nextDriver);
    setHttpControl(data.gateway_ctl_socket === "");
    setGatewayCtlSocket(data.gateway_ctl_socket ?? DEFAULT_GATEWAY_CTL_SOCKET);
    setGatewayCtlUrl(data.gateway_ctl_url || "");
    setGatewayCtlTokenSet(Boolean(data.gateway_ctl_token_set));
    setGatewayCtlTokenFileAvail(Boolean(data.gateway_ctl_token_file_available));
    if (data.gateway_ctl_url) {
      setShowNativeAdvanced(true);
    }

    const nextReloadCmd = data.gateway_reload_cmd || "/etc/init.d/momo restart";
    if (nextDriver === "native_agent") {
      setGatewayAccessType("native_gateway");
    } else if (
      overlayPresetHint === "openwrt_momo" ||
      nextReloadCmd.toLowerCase().includes("momo")
    ) {
      setGatewayAccessType("openwrt_momo");
    } else {
      setGatewayAccessType("linux_singbox");
    }

    setGatewayApiUrl(data.gateway_api_url || "");
    setGatewaySecretSet(data.gateway_api_secret_set);
    if (!monitorTrayInitRef.current) {
      monitorTrayInitRef.current = true;
      setShowMonitorTray(nextDriver !== "native_agent" || !(data.gateway_api_url || "").trim());
    }
    setRouterSsh(data.router_ssh || "");
    setSavedGatewayEndpoints({
      httpControl: data.gateway_ctl_socket === "",
      ctlSocket: data.gateway_ctl_socket ?? DEFAULT_GATEWAY_CTL_SOCKET,
      ctlUrl: data.gateway_ctl_url || "",
      apiUrl: data.gateway_api_url || "",
      routerSsh: data.router_ssh || "",
    });
    setReloadCmd(nextReloadCmd);
    setCustomReloadMode(!RELOAD_CMD_PRESETS.some((p) => p.value === nextReloadCmd));
    setLocalCheckUrl(data.gateway_local_check_url || "http://127.0.0.1:9095/version");
    setSubFetchProxy(data.sub_fetch_proxy || "");
    setConnAgents(data.conn_agents || []);
    setDelayTestUrl(data.delay_test_url);
    setSavedDelayTestUrl(data.delay_test_url);
    setDirectDelayUrl(data.direct_delay_test_url || "");
    setSavedDirectDelayUrl(data.direct_delay_test_url || "");
    setDiagDomestic(data.diag_domestic_domain || "www.baidu.com");
    setDiagOverseas(data.diag_overseas_domain || "www.google.com");
    setDiagDnsServer(data.diag_dns_server || "");
    setDiagPbrMode(
      data.diag_pbr_probe_enabled === null
        ? "auto"
        : data.diag_pbr_probe_enabled
        ? "on"
        : "off"
    );
    setEffectivePbr(data.effective_diag_pbr_probe_enabled);
    setTargetSingboxVersion(data.target_singbox_version || "auto");
    setKernelFeatureToggles(data.kernel_feature_toggles || {});
    setSources(data.sources || {});
    setEmbeddedGateway(
      typeof data.embedded_gateway === "boolean" ? data.embedded_gateway : null
    );
  };

  const fetchKernelCapabilities = useCallback(async (refresh = false) => {
    if (refresh) {
      setRefreshingKernelCaps(true);
    } else {
      setLoadingKernelCaps(true);
    }
    try {
      const caps = await api.getGatewayCapabilities(refresh);
      setKernelCaps(caps);
    } catch (ex) {
      if (refresh) {
        flash("error", `刷新内核能力矩阵失败：${ex instanceof Error ? ex.message : String(ex)}`);
      }
    } finally {
      setLoadingKernelCaps(false);
      setRefreshingKernelCaps(false);
    }
  }, [flash]);

  const applyDnsConfig = (dnsCfg: DnsConfigResponse) => {
    setDnsConfigSnap(dnsCfg);
    setDnsProvider(normalizeDnsProvider(dnsCfg.dns_provider));
    setAghUrl(dnsCfg.url || "");
    setAghUsername(dnsCfg.username || "");
    setAghPassword("");
    setShowAghPassword(false);
    setAghClearPassword(false);
    setAghPasswordSet(dnsCfg.password_set);
    setAghConfigured(dnsCfg.configured);
    setAghSource(dnsCfg.source);
    setAghDirty(false);
  };

  const loadAll = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const [settings, overlay, ssh, dnsCfg, unifiCfg, ikuaiCfg, owCfg, asCfg] = await Promise.all([
        api.getRuntimeSettings(),
        api.getGatewayOverlay(),
        api.getSshSettings(),
        api.getDnsConfig(),
        api.getUnifiSettings(),
        api.getIkuaiSettings(),
        api.getOpenwrtSettings(),
        api.getAsusSettings(),
      ]);

      applyRuntimeSettings(settings, overlay.preset);
      void fetchKernelCapabilities(false);

      setOverlayPreset(overlay.preset);
      setTproxyPort(overlay.tproxy_port);
      setDnsPort(overlay.dns_port);
      setMixedPort(overlay.mixed_port);
      setResetMixed(overlay.mixed_needs_loopback ? false : null);
      setClashApiListen(overlay.clash_api_listen);
      setCacheFilePath(overlay.cache_file_path);
      setOverlaySecretSet(overlay.clash_api_secret_set);

      setSshInfo(ssh);

      applyDnsConfig(dnsCfg);

      setUnifiUrl(unifiCfg.url || "");
      setUnifiApiKey("");
      setShowUnifiApiKey(false);
      setUnifiHasKey(unifiCfg.has_api_key);
      setUnifiConfigured(unifiCfg.configured);
      setUnifiSite(unifiCfg.site || "default");
      setUnifiVerifySsl(Boolean(unifiCfg.verify_ssl));
      setUnifiSyncedCount(unifiCfg.synced_count || 0);

      const ikMode: IkuaiAuthMode = ikuaiCfg.auth_mode === "password" ? "password" : "token";
      setIkuaiAuthMode(ikMode);
      setIkuaiSavedAuthMode(ikMode);
      setIkuaiUrl(ikuaiCfg.url || "");
      setIkuaiSavedUrl(ikuaiCfg.url || "");
      setIkuaiApiToken("");
      setShowIkuaiToken(false);
      setIkuaiHasToken(Boolean(ikuaiCfg.has_token));
      setIkuaiUsername(ikuaiCfg.username || "");
      setIkuaiSavedUsername(ikuaiCfg.username || "");
      setIkuaiPassword("");
      setShowIkuaiPassword(false);
      setIkuaiHasPassword(Boolean(ikuaiCfg.has_password));
      setIkuaiConfigured(ikuaiCfg.configured);
      setIkuaiVerifySsl(Boolean(ikuaiCfg.verify_ssl));
      setIkuaiSyncedCount(ikuaiCfg.synced_count || 0);

      setOwForm(hydrateOpenWrtFormFromResponse(owCfg));
      setAsForm(hydrateASUSFormFromResponse(asCfg));
    } catch (ex) {
      flash("error", `加载系统设置失败：${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      setLoading(false);
    }
  }, [flash]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const loadSystemUpdate = useCallback(async () => {
    if (!admin) return;
    setSysUpdateLoading(true);
    try {
      const res = await api.getSystemUpdate();
      setSysUpdate(res);
      setSysUpdateError("");
    } catch (ex) {
      setSysUpdateError(ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSysUpdateLoading(false);
    }
  }, [admin]);

  const handleSystemUpdateUpdated = useCallback((next: SystemUpdateStatusResponse) => {
    setSysUpdate(next);
    setSysUpdateError("");
  }, []);

  const handleCloseSystemUpdate = useCallback(() => {
    setSysUpdateOpen(false);
  }, []);

  useEffect(() => {
    void loadSystemUpdate();
  }, [loadSystemUpdate]);

  const gatewayHost = useMemo(() => extractHostFromUrl(gatewayApiUrl), [gatewayApiUrl]);
  const loopbackHint = useMemo(() => isLoopbackUrl(subBaseUrl), [subBaseUrl]);

  // ---------------- Handlers ----------------

  const handleSaveBasic = async () => {
    setSavingBasic(true);
    try {
      const updated = await api.updateRuntimeSettings({
        deployment_mode: deploymentMode,
        sub_base_url: subBaseUrl.trim(),
      });
      applyRuntimeSettings(updated);
      setRaRefreshSignal((n) => n + 1);
      await Promise.all([fetchKernelCapabilities(false), onSettingsChanged()]);
      flash("ok", "基础运行模式与面板访问地址已保存");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingBasic(false);
    }
  };

  const handleSelectGatewayAccess = (nextAccess: GatewayAccessType) => {
    setGatewayAccessType(nextAccess);
    const nextDriver: GatewayDriverKind = nextAccess === "native_gateway" ? "native_agent" : "legacy_ssh";
    setGatewayDriver(nextDriver);
    setGatewayTestRes(null);
    setNativeProbe(null);
    if (nextDriver !== "native_agent" || !gatewayApiUrl.trim()) {
      setShowMonitorTray(true);
    } else {
      setShowMonitorTray(false);
    }
    const def = OVERLAY_PRESET_DEFAULTS[nextAccess];
    setOverlayPreset(nextAccess);
    setTproxyPort(def.tproxy_port);
    setDnsPort(def.dns_port);
    setMixedPort(def.mixed_port);
    setClashApiListen(def.clash_api_listen);
    setCacheFilePath(def.cache_file_path);
    if (nextAccess === "openwrt_momo") {
      setSshAuthTab("dropbear");
    } else if (nextAccess === "linux_singbox") {
      setSshAuthTab("openssh");
    }
  };

  const handleRefreshKernelCapabilities = async () => {
    await fetchKernelCapabilities(true);
    await onSettingsChanged();
  };

  const handleChangeTargetVersion = async (nextVersion: TargetSingBoxVersion) => {
    setSavingTargetVersion(true);
    try {
      const updated = await api.updateRuntimeSettings({
        target_singbox_version: nextVersion,
      });
      setTargetSingboxVersion(updated.target_singbox_version || nextVersion);
      await Promise.all([fetchKernelCapabilities(false), onSettingsChanged()]);
      flash(
        "ok",
        nextVersion === "auto"
          ? "已恢复为自动探测目标 sing-box 版本"
          : `已将目标 sing-box 渲染版本锁定为 ${nextVersion}`
      );
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingTargetVersion(false);
    }
  };

  const handleToggleKernelFeature = async (featureId: string, enabled: boolean) => {
    if (savingToggleId) return;
    setSavingToggleId(featureId);
    try {
      const updated = await api.updateRuntimeSettings({
        kernel_feature_toggles: { [featureId]: enabled },
      });
      setKernelFeatureToggles((prev) => ({
        ...prev, [featureId]: updated.kernel_feature_toggles?.[featureId] ?? enabled,
      }));
      await Promise.all([fetchKernelCapabilities(false), onSettingsChanged()]);
      flash("ok", enabled ? `已开启 ${featureId}，下次发布生效` : `已关闭 ${featureId}`);
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingToggleId(null);
    }
  };

  const handleNativeProbe = async () => {
    setProbingNative(true);
    setNativeProbe(null);
    try {
      const t0 = Date.now();
      const res: GatewayOverlayDetectResponse = await api.detectGatewayOverlay({
        gateway_driver: "native_agent",
        ...controlTransport(httpControl, gatewayCtlSocket, gatewayCtlUrl),
        gateway_ctl_token: gatewayCtlToken || undefined,
        use_saved_ctl_token: !clearGatewayCtlToken && !gatewayCtlToken,
      });
      const elapsed = Date.now() - t0;
      if (!res.ok) {
        setNativeProbe({ ok: false, error: res.error || "原生网关探测失败" });
        flash("error", res.error || "原生网关探测失败");
        return;
      }

      if (res.preset) setOverlayPreset(res.preset);
      if (typeof res.tproxy_port === "number") setTproxyPort(res.tproxy_port);
      if (typeof res.dns_port === "number") setDnsPort(res.dns_port);
      if (typeof res.mixed_port === "number") setMixedPort(res.mixed_port);
      if (res.clash_api_listen) setClashApiListen(res.clash_api_listen);
      if (res.cache_file_path) setCacheFilePath(res.cache_file_path);

      setNativeProbe({
        ok: true,
        endpoint: res.endpoint,
        singboxVersion: res.singbox_version,
        singboxTags: res.singbox_tags || [],
        capabilities: res.capabilities || {},
        networkMode: res.network_mode,
        proxyEngine: res.proxy_engine,
        lkgAvailable: res.lkg_available,
        health: res.health,
        tproxyPort: res.tproxy_port,
        dnsPort: res.dns_port,
        mixedPort: res.mixed_port,
        latencyMs: elapsed,
      });
      setShowNativeAdvanced(true);
      flash(
        "ok",
        `原生网关探测成功：sing-box ${res.singbox_version || "在线"}（TProxy ${res.tproxy_port ?? 7895} / DNS ${
          res.dns_port ?? 1053
        }）`
      );
      await Promise.all([fetchKernelCapabilities(false), onSettingsChanged()]);
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      setNativeProbe({ ok: false, error: msg });
      flash("error", msg);
    } finally {
      setProbingNative(false);
    }
  };

  const handleNativeOverlayDetected = (res: GatewayOverlayDetectResponse) => {
    if (!res.ok) return;
    setNativeProbe({
      ok: true,
      endpoint: res.endpoint,
      singboxVersion: res.singbox_version,
      singboxTags: res.singbox_tags || [],
      capabilities: res.capabilities || {},
      networkMode: res.network_mode,
      proxyEngine: res.proxy_engine,
      lkgAvailable: res.lkg_available,
      health: res.health,
      tproxyPort: res.tproxy_port,
      dnsPort: res.dns_port,
      mixedPort: res.mixed_port,
    });
  };

  const handleTestGateway = async () => {
    if (gatewayDriver === "native_agent" && !gatewayApiUrl.trim()) {
      await handleNativeProbe();
      return;
    }
    if (!gatewayApiUrl.trim()) {
      flash("warn", "请先填写代理网关 Clash API 地址");
      return;
    }
    setTestingGateway(true);
    setGatewayTestRes(null);
    try {
      const res = await api.testGatewayConnection({
        url: gatewayApiUrl.trim(),
        secret: gatewaySecret || undefined,
        use_saved_secret: !clearGatewaySecret && !gatewaySecret,
      });
      setGatewayTestRes(res);
      if (res.ok) {
        flash("ok", `网关连接成功：${res.version}（${res.latency_ms} ms）`);
        await Promise.all([fetchKernelCapabilities(false), onSettingsChanged()]);
      } else {
        flash("error", res.error || "网关连接测试失败");
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setTestingGateway(false);
    }
  };

  const handleSaveGateway = async () => {
    setSavingGateway(true);
    try {
      const payload: Record<string, unknown> = {
        gateway_driver: gatewayDriver,
        gateway_api_url: gatewayApiUrl.trim(),
      };
      if (gatewayDriver === "native_agent") {
        Object.assign(payload, controlTransport(httpControl, gatewayCtlSocket, gatewayCtlUrl));
        if (clearGatewayCtlToken) {
          payload.clear_gateway_ctl_token = true;
        } else if (gatewayCtlToken) {
          payload.gateway_ctl_token = gatewayCtlToken;
        }
      }
      if (clearGatewaySecret) {
        payload.clear_gateway_api_secret = true;
      } else if (gatewaySecret) {
        payload.gateway_api_secret = gatewaySecret;
      }
      const updated = await api.updateRuntimeSettings(payload);
      applyRuntimeSettings(updated, overlayPreset);
      setGatewaySecret("");
      setClearGatewaySecret(false);
      setGatewayCtlToken("");
      setClearGatewayCtlToken(false);
      setRaRefreshSignal((n) => n + 1);
      setPoolRefreshSignal((n) => n + 1);
      await Promise.all([fetchKernelCapabilities(true), onSettingsChanged()]);
      flash(
        "ok",
        gatewayDriver === "native_agent"
          ? "原生网关驱动与控制口配置已保存"
          : "代理网关驱动与 Clash API 配置已保存"
      );
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingGateway(false);
    }
  };

  const handleSelectOverlayPreset = (preset: Exclude<OverlayPreset, "custom">) => {
    setOverlayPreset(preset);
    const def = OVERLAY_PRESET_DEFAULTS[preset];
    setTproxyPort(def.tproxy_port);
    setDnsPort(def.dns_port);
    setMixedPort(def.mixed_port);
    setClashApiListen(def.clash_api_listen);
    setCacheFilePath(def.cache_file_path);
  };

  const handleOverlayFieldsChange = (patch: GatewayOverlayFieldsPatch) => {
    if (patch.preset !== undefined) setOverlayPreset(patch.preset);
    if (patch.tproxyPort !== undefined) setTproxyPort(patch.tproxyPort);
    if (patch.dnsPort !== undefined) setDnsPort(patch.dnsPort);
    if (patch.mixedPort !== undefined) setMixedPort(patch.mixedPort);
    if (patch.clashApiListen !== undefined) setClashApiListen(patch.clashApiListen);
    if (patch.cacheFilePath !== undefined) setCacheFilePath(patch.cacheFilePath);
  };

  const handleSaveOverlay = async () => {
    if (resetMixed === false) {
      flash("error", "请勾选 Mixed 仅限网关本机访问，或为代理配置用户认证");
      return;
    }
    if (requiresControllerSecret(clashApiListen, gatewaySecret, overlaySecretSet, clearGatewaySecret)) {
      flash("error", "Clash API 监听非回环地址时必须设置非空密钥");
      return;
    }
    setSavingOverlay(true);
    try {
      const res = await api.updateGatewayOverlay({
        preset: overlayPreset,
        tproxy_port: Number(tproxyPort) || 7895,
        dns_port: Number(dnsPort) || 1053,
        mixed_port: Number(mixedPort) || 7890,
        ...mixedLoopbackPatch(resetMixed),
        clash_api_listen: clashApiListen.trim(),
        cache_file_path: cacheFilePath.trim(),
        default_mark: overlayPreset === "native_gateway" ? 512 : undefined,
        clash_api_secret: gatewaySecret || undefined,
        clear_clash_api_secret: clearGatewaySecret,
        sync_gateway_secret: true,
      });
      setOverlayPreset(res.preset);
      setOverlaySecretSet(res.clash_api_secret_set);
      setResetMixed(res.mixed_needs_loopback ? false : null);
      if (gatewaySecret || clearGatewaySecret) {
        setGatewaySecretSet(res.clash_api_secret_set);
        setGatewaySecret("");
        setClearGatewaySecret(false);
      }
      const refreshed = await api.getRuntimeSettings();
      applyRuntimeSettings(refreshed);
      await onSettingsChanged();
      flash("ok", "已保存网关模板，下次编译/发布时立即生效");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingOverlay(false);
    }
  };

  const handleSaveSshSettings = async () => {
    setSavingSsh(true);
    try {
      const updated = await api.updateRuntimeSettings({
        router_ssh: routerSsh.trim(),
        gateway_reload_cmd: reloadCmd.trim() || "/etc/init.d/momo restart",
        gateway_local_check_url: localCheckUrl.trim() || "http://127.0.0.1:9095/version",
      });
      applyRuntimeSettings(updated);
      const sshRes = await api.getSshSettings();
      setSshInfo(sshRes);
      await onSettingsChanged();
      flash("ok", "网关 SSH 控制参数已保存");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingSsh(false);
    }
  };

  const handleGenerateSshKey = async (rotate: boolean) => {
    setGeneratingKey(true);
    try {
      const res = await api.generateSshKey(rotate);
      setSshInfo(res);
      setConfirmRotate(false);
      flash("ok", rotate ? "已轮换面板 SSH 密钥对，请将新公钥更新至代理网关" : "已生成面板托管 SSH 密钥对（mode 0600）");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setGeneratingKey(false);
    }
  };

  const handleTestSsh = async () => {
    if (!routerSsh.trim()) {
      flash("warn", "请先填写网关 SSH 目标地址");
      return;
    }
    setTestingSsh(true);
    setSshTestRes(null);
    try {
      const res = await api.testSshConnection({ router_ssh: routerSsh.trim(), scan_host_key: true });
      setSshTestRes(res);
      if (res.ok) {
        flash("ok", `SSH 连通正常（${res.latency_ms} ms）`);
        const refreshed = await api.getSshSettings();
        setSshInfo(refreshed);
        await Promise.all([fetchKernelCapabilities(false), onSettingsChanged()]);
      } else {
        flash("error", res.error || "SSH 连接测试失败");
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setTestingSsh(false);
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
        use_saved_password: !aghPassword && aghPasswordSet && !aghClearPassword,
      });
      if (res.ok) {
        setAghTestMsg({ ok: true, text: `连接正常：AdGuard Home ${res.version || ""}（${res.latency_ms} ms）` });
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
    let payload;
    try {
      payload = buildDnsConfigSavePayload({
        dns_provider: dnsProvider,
        url: aghUrl,
        username: aghUsername,
        password: aghPassword,
        clear_password: aghClearPassword,
        aghConfigured,
        aghDirty,
      });
    } catch (ex) {
      flash("warn", ex instanceof Error ? ex.message : String(ex));
      return;
    }
    setSavingAgh(true);
    try {
      const res = await api.saveDnsConfig(payload);
      applyDnsConfig(res);
      setAghTestMsg(null);
      const refreshedSettings = await api.getRuntimeSettings();
      applyRuntimeSettings(refreshedSettings, overlayPreset);
      await onSettingsChanged();
      if (dnsProvider === "builtin") {
        flash(
          "ok",
          res.builtin_available
            ? "已切换为内置 DNS 服务"
            : `已保存为内置 DNS 服务模式（请释放 53 端口并在网关配置 ${BUILTIN_DNS_ENABLE_ENV} 后生效）`
        );
      } else if (dnsProvider === "disabled") {
        flash("ok", "已停用面板 DNS 入口管理");
      } else if (dnsProvider === "adguard") {
        flash("ok", "外接 AdGuard Home 配置已保存");
      } else {
        const eff = res.effective_provider
          ? effectiveProviderLabel(res.effective_provider)
          : "自动选择";
        flash("ok", `DNS 引擎配置已保存（当前生效：${eff}）`);
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingAgh(false);
    }
  };

  const handleDeleteAgh = async () => {
    setDeletingAgh(true);
    try {
      await api.deleteDnsConfig();
      const fresh = await api.getDnsConfig();
      applyDnsConfig(fresh);
      setAghTestMsg(null);
      await onSettingsChanged();
      flash("ok", "已移除 AdGuard Home 面板连接配置");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setDeletingAgh(false);
    }
  };

  const handleSaveProxyAndAgents = async () => {
    setSavingIntegrations(true);
    try {
      const cleanedAgents = connAgents.filter((a) => a.name.trim() && a.url.trim());
      const updated = await api.updateRuntimeSettings({
        sub_fetch_proxy: subFetchProxy.trim(),
        conn_agents: cleanedAgents,
      });
      applyRuntimeSettings(updated);
      await onSettingsChanged();
      flash("ok", "外部订阅拉取代理与容器探针配置已保存");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingIntegrations(false);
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
        flash("ok", `UniFi 连接正常，发现 ${res.device_count} 条客户端设备记录`);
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
      setUnifiConfigured(res.configured);
      setUnifiHasKey(res.has_api_key);
      setUnifiApiKey("");
      setShowUnifiApiKey(false);
      await onSettingsChanged();
      flash("ok", "UniFi 设备同步配置已保存");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingUnifi(false);
    }
  };

  const handleDeleteUnifi = async () => {
    setDeletingUnifi(true);
    try {
      const res = await api.deleteUnifiSettings();
      setUnifiConfigured(res.configured);
      setUnifiUrl("");
      setUnifiApiKey("");
      setShowUnifiApiKey(false);
      setUnifiHasKey(false);
      setUnifiSyncedCount(0);
      setUnifiTestRes(null);
      await onSettingsChanged();
      flash("ok", "已移除 UniFi 设备同步配置");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setDeletingUnifi(false);
    }
  };

  const handleTestIkuai = async () => {
    const url = ikuaiUrl.trim();
    if (!url) {
      flash("warn", "请先填写爱快管理地址");
      return;
    }
    setTestingIkuai(true);
    setIkuaiTestRes(null);
    try {
      const res =
        ikuaiAuthMode === "token"
          ? await api.testIkuaiSettings({
              auth_mode: "token",
              url,
              api_token: ikuaiApiToken.trim() || undefined,
              use_saved_token: !ikuaiApiToken.trim() && ikuaiHasToken && ikuaiSavedAuthMode === "token",
              verify_ssl: ikuaiVerifySsl,
            })
          : await api.testIkuaiSettings({
              auth_mode: "password",
              url,
              username: ikuaiUsername.trim() || undefined,
              password: ikuaiPassword || undefined,
              use_saved_password: !ikuaiPassword && ikuaiHasPassword && ikuaiSavedAuthMode === "password",
              verify_ssl: ikuaiVerifySsl,
            });
      setIkuaiTestRes(res);
      if (res.ok) {
        flash("ok", `爱快连接正常，获取到 ${res.device_count} 台终端设备记录`);
      } else {
        flash("error", res.error || "爱快连接测试失败");
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setTestingIkuai(false);
    }
  };

  const handleSaveIkuai = async () => {
    const url = ikuaiUrl.trim();
    const normalizedUrl = url.replace(/\/+$/, "");
    const normalizedSavedUrl = ikuaiSavedUrl.trim().replace(/\/+$/, "");
    if (!normalizedUrl) {
      flash("warn", "请先填写爱快管理地址");
      return;
    }
    if (ikuaiAuthMode === "token") {
      const canReuseToken = ikuaiHasToken && ikuaiSavedAuthMode === "token" && normalizedUrl === normalizedSavedUrl;
      if (!canReuseToken && !ikuaiApiToken.trim()) {
        flash("warn", "请填写爱快个人 API 令牌");
        return;
      }
    } else {
      if (!ikuaiUsername.trim()) {
        flash("warn", "请先填写爱快账号");
        return;
      }
      const canReusePassword =
        ikuaiHasPassword &&
        ikuaiSavedAuthMode === "password" &&
        normalizedUrl === normalizedSavedUrl &&
        ikuaiUsername.trim() === ikuaiSavedUsername.trim();
      if (!canReusePassword && !ikuaiPassword) {
        flash("warn", "请填写爱快登录密码");
        return;
      }
    }
    setSavingIkuai(true);
    try {
      const res =
        ikuaiAuthMode === "token"
          ? await api.saveIkuaiSettings({
              auth_mode: "token",
              url,
              api_token: ikuaiApiToken.trim() || undefined,
              verify_ssl: ikuaiVerifySsl,
            })
          : await api.saveIkuaiSettings({
              auth_mode: "password",
              url,
              username: ikuaiUsername.trim(),
              password: ikuaiPassword || undefined,
              verify_ssl: ikuaiVerifySsl,
            });
      const nextMode: IkuaiAuthMode = res.auth_mode === "password" ? "password" : "token";
      setIkuaiAuthMode(nextMode);
      setIkuaiSavedAuthMode(nextMode);
      setIkuaiUrl(res.url || url);
      setIkuaiSavedUrl(res.url || url);
      setIkuaiConfigured(res.configured);
      setIkuaiHasToken(Boolean(res.has_token));
      setIkuaiUsername(res.username || "");
      setIkuaiSavedUsername(res.username || "");
      setIkuaiHasPassword(Boolean(res.has_password));
      setIkuaiSyncedCount(res.synced_count || 0);
      setIkuaiApiToken("");
      setIkuaiPassword("");
      setShowIkuaiToken(false);
      setShowIkuaiPassword(false);
      setIkuaiTestRes(null);
      await onSettingsChanged();
      if (res.configured) {
        try {
          const syncRes = await api.syncIkuaiDevices();
          if (syncRes.ok) {
            setIkuaiSyncedCount(syncRes.synced_count || 0);
            flash("ok", `爱快配置已保存并立即同步了 ${syncRes.synced_count} 台终端设备`);
          } else {
            flash(
              "warn",
              `爱快配置已保存，首次同步失败：${syncRes.error || (nextMode === "token" ? "请检查网络或 API 令牌" : "请检查网络或账号密码")}`,
            );
          }
        } catch (syncEx) {
          flash("warn", `爱快配置已保存，首次同步失败：${syncEx instanceof Error ? syncEx.message : String(syncEx)}`);
        }
      } else {
        flash("ok", "爱快配置已保存");
      }
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingIkuai(false);
    }
  };

  const handleDeleteIkuai = async () => {
    setDeletingIkuai(true);
    try {
      const res = await api.deleteIkuaiSettings();
      setIkuaiConfigured(res.configured);
      setIkuaiAuthMode("token");
      setIkuaiSavedAuthMode("token");
      setIkuaiUrl("");
      setIkuaiSavedUrl("");
      setIkuaiApiToken("");
      setShowIkuaiToken(false);
      setIkuaiHasToken(false);
      setIkuaiUsername("");
      setIkuaiSavedUsername("");
      setIkuaiPassword("");
      setShowIkuaiPassword(false);
      setIkuaiHasPassword(false);
      setIkuaiSyncedCount(0);
      setIkuaiTestRes(null);
      await onSettingsChanged();
      flash("ok", "已移除爱快设备同步配置");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setDeletingIkuai(false);
    }
  };

  const handleTestOpenwrt = async () => {
    const built = buildOpenWrtTestPayload(owForm);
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
        flash("ok", `OpenWrt SSH 连接正常，获取到 ${res.device_count} 台设备（具名 ${res.named_count} 台）`);
      } else {
        flash("error", res.error || "OpenWrt SSH 连接测试失败");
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
      await onSettingsChanged();
      if (res.configured) {
        try {
          const syncRes = await api.syncOpenwrtDevices();
          if (syncRes.ok) {
            const refreshed = await api.getOpenwrtSettings().catch(() => null);
            setOwForm((prev) => ({
              ...prev,
              syncedCount: syncRes.synced_count || 0,
              hostKeyTrusted: refreshed ? Boolean(refreshed.host_key_trusted) : prev.hostKeyTrusted,
              hostKeyFingerprint: refreshed ? refreshed.host_key_fingerprint || "" : prev.hostKeyFingerprint,
            }));
            flash("ok", `OpenWrt 配置已保存并立即同步了 ${syncRes.synced_count} 台终端设备`);
          } else {
            flash("warn", `OpenWrt 配置已保存，首次同步失败：${syncRes.error || "请检查 SSH 连通性或凭据"}`);
          }
        } catch (syncEx) {
          flash("warn", `OpenWrt 配置已保存，首次同步失败：${syncEx instanceof Error ? syncEx.message : String(syncEx)}`);
        }
      } else {
        flash("ok", "OpenWrt 配置已保存");
      }
    } catch (ex) {
      setOwForm((prev) => ({ ...prev, resetHostKey: false }));
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingOpenwrt(false);
    }
  };

  const handleDeleteOpenwrt = async () => {
    setDeletingOpenwrt(true);
    try {
      const res = await api.deleteOpenwrtSettings();
      setOwForm(resetOpenWrtFormAfterDelete(res));
      await onSettingsChanged();
      flash("ok", "已移除 OpenWrt 设备同步配置");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setDeletingOpenwrt(false);
    }
  };

  const handleTestAsus = async () => {
    const built = buildASUSTestPayload(asForm);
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
        flash(
          "ok",
          `华硕路由器 ${modeLabel} 连接正常（${modelTip}获取到 ${res.device_count} 台设备，在线 ${res.online_count} 台，具名 ${res.named_count} 台）`
        );
      } else {
        const modeLabel = built.payload.auth_mode === "http" ? "HTTP(S) WebUI" : "SSH";
        flash("error", res.error || `华硕路由器 ${modeLabel} 连接测试失败`);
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
      await onSettingsChanged();
      if (res.configured) {
        try {
          const syncRes = await api.syncAsusDevices();
          if (syncRes.ok) {
            const refreshed = await api.getAsusSettings().catch(() => null);
            setAsForm((prev) => ({
              ...prev,
              syncedCount: syncRes.synced_count || 0,
              onlineCount: refreshed
                ? refreshed.online_count || 0
                : syncRes.online_count ?? prev.onlineCount,
              routerModel: refreshed
                ? refreshed.router_model || ""
                : syncRes.router_model || prev.routerModel,
              hostKeyTrusted: refreshed ? Boolean(refreshed.host_key_trusted) : prev.hostKeyTrusted,
              hostKeyFingerprint: refreshed ? refreshed.host_key_fingerprint || "" : prev.hostKeyFingerprint,
            }));
            flash("ok", `华硕路由器配置已保存并立即同步了 ${syncRes.synced_count} 台终端设备`);
          } else {
            const modeLabel = (res.auth_mode || built.payload.auth_mode) === "http" ? "HTTP(S) WebUI" : "SSH";
            flash("warn", `华硕路由器配置已保存，首次同步失败：${syncRes.error || `请检查 ${modeLabel} 连通性或凭据`}`);
          }
        } catch (syncEx) {
          flash("warn", `华硕路由器配置已保存，首次同步失败：${syncEx instanceof Error ? syncEx.message : String(syncEx)}`);
        }
      } else {
        flash("ok", "华硕路由器配置已保存");
      }
    } catch (ex) {
      setAsForm((prev) => ({ ...prev, resetHostKey: false }));
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingAsus(false);
    }
  };

  const handleDeleteAsus = async () => {
    setDeletingAsus(true);
    try {
      const res = await api.deleteAsusSettings();
      setAsForm(resetASUSFormAfterDelete(res));
      await onSettingsChanged();
      flash("ok", "已移除华硕路由器设备同步配置");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setDeletingAsus(false);
    }
  };

  const handleSaveDiag = async () => {
    if (directDelayUrl.trim() && !directDelayUrl.trim().startsWith("https://")) {
      flash("error", "直连测速地址必须使用 HTTPS");
      return;
    }
    setSavingDiag(true);
    try {
      const updated = await api.updateRuntimeSettings({
        ...(delayTestUrl !== savedDelayTestUrl ? { delay_test_url: delayTestUrl } : {}),
        ...(directDelayUrl !== savedDirectDelayUrl ? { direct_delay_test_url: directDelayUrl.trim() } : {}),
        diag_domestic_domain: diagDomestic.trim(),
        diag_overseas_domain: diagOverseas.trim(),
        diag_dns_server: diagDnsServer.trim(),
        diag_pbr_probe_enabled: diagPbrMode === "auto" ? null : diagPbrMode === "on",
      });
      applyRuntimeSettings(updated);
      await onSettingsChanged();
      flash("ok", "测速与体检参数已保存");
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setSavingDiag(false);
    }
  };

  const handleCopy = async (text: string, label: string) => {
    await copyToClipboard(text);
    flash("ok", `已复制${label}`);
  };

  if (loading) {
    return (
      <div className="pp-card p-8 text-center text-sm flex items-center justify-center gap-2" style={{ color: "var(--text-secondary)" }}>
        <Loader2 size={16} className="animate-spin" /> 正在加载系统设置...
      </div>
    );
  }

  return (
    <div className="space-y-5 w-full max-w-[1680px] mx-auto">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg sm:text-xl font-semibold m-0">系统设置</h2>
          <p className="text-xs mt-1 mb-0" style={{ color: "var(--text-secondary)" }}>
            修改后保存即可生效，无需重启容器；初始化引导中的配置均可在下方调整。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {admin && (
            <button
              type="button"
              className="pp-btn text-xs"
              style={
                sysUpdate?.task?.state === "running"
                  ? {
                      borderColor: "color-mix(in srgb, var(--accent) 45%, var(--border))",
                      color: "var(--accent)",
                    }
                  : sysUpdate?.has_update || shouldShowKernelUpdateBadge(sysUpdate?.kernel)
                    ? {
                        borderColor: "color-mix(in srgb, var(--good) 40%, var(--border))",
                        background: "color-mix(in srgb, var(--good-soft) 55%, var(--surface-1))",
                      }
                    : undefined
              }
              onClick={() => {
                setSysUpdateOpen(true);
                if (!sysUpdate && !sysUpdateLoading) void loadSystemUpdate();
              }}
            >
              {sysUpdate?.task?.state === "running" ? (
                <span>
                  {isKernelTask(sysUpdate.task) ? "内核更新中" : "系统更新中"} (
                  {Math.max(0, Math.min(100, sysUpdate.task.progress))}%)
                </span>
              ) : sysUpdate?.has_update && sysUpdate.latest_tag ? (
                <>
                  <span
                    className="w-1.5 h-1.5 rounded-full shrink-0"
                    style={{ background: "var(--good)" }}
                  />
                  <span>系统更新</span>
                  <span
                    className="mono text-[10.5px] font-semibold px-1.5 py-px rounded-full"
                    style={{ background: "var(--good)", color: "#ffffff" }}
                  >
                    {sysUpdate.latest_tag}
                  </span>
                </>
              ) : shouldShowKernelUpdateBadge(sysUpdate?.kernel) && sysUpdate?.kernel?.latest_tag ? (
                <>
                  <span
                    className="w-1.5 h-1.5 rounded-full shrink-0"
                    style={{ background: "var(--good)" }}
                  />
                  <span>系统更新</span>
                  <span
                    className="mono text-[10.5px] font-semibold px-1.5 py-px rounded-full"
                    style={{ background: "var(--good)", color: "#ffffff" }}
                  >
                    内核 {sysUpdate.kernel.latest_tag}
                  </span>
                </>
              ) : (
                <>
                  <span>系统更新</span>
                  {sysUpdate?.current_version && (
                    <span className="mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                      {displayVer(sysUpdate.current_version)}
                    </span>
                  )}
                </>
              )}
            </button>
          )}
          {admin && onLogoutAll && (
            <button type="button" className="pp-btn text-xs" onClick={onLogoutAll}>
              使所有已登录设备下线
            </button>
          )}
          <button type="button" className="pp-btn text-xs" onClick={() => { void loadAll(); void loadSystemUpdate(); }}>
            <RefreshCw size={13} /> 刷新状态
          </button>
          <button type="button" className="pp-btn pp-btn-primary text-xs" onClick={onOpenWizard}>
            <Wand2 size={13} /> 重新打开安装引导
          </button>
        </div>
      </div>

      {/* ==================== Card 1: Basic & Deployment Mode ==================== */}
      <SectionCard
        icon={<Compass size={16} />}
        title="1. 基础与运行模式"
        badges={<SourceBadge source={sources.deployment_mode} />}
        actions={
          <button
            type="button"
            className="pp-btn pp-btn-primary text-xs"
            disabled={savingBasic}
            onClick={() => void handleSaveBasic()}
          >
            {savingBasic ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
            保存基础设置
          </button>
        }
      >
        <OptionCardGrid
          ariaLabel="运行模式"
          columns={3}
          value={deploymentMode}
          onChange={setDeploymentMode}
          options={DEPLOYMENT_MODE_OPTIONS.map((opt) => ({
            value: opt.id,
            title: opt.title,
            description: opt.summary,
            badge: (
              <span
                className="text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0"
                style={{
                  background: deploymentMode === opt.id ? "var(--accent)" : "var(--chip)",
                  color: deploymentMode === opt.id ? "#ffffff" : "var(--text-secondary)",
                }}
              >
                {opt.badge}
              </span>
            ),
          }))}
        />

        <SubSection variant="divider" className="!pt-3 !space-y-1.5">
          <div className="flex items-center gap-2">
            <label className="text-xs font-semibold">面板对外访问地址（SUB_BASE_URL）</label>
            <SourceBadge source={sources.sub_base_url} />
          </div>
          <input
            type="text"
            className="pp-input w-full mono"
            placeholder="http://192.168.1.50:8080"
            value={subBaseUrl}
            onChange={(e) => setSubBaseUrl(e.target.value)}
          />
          {loopbackHint && (
            <StatusBanner tone="warning" compact>
              检测到回环地址（localhost / 127.0.0.1），局域网设备与网关将无法直接拉取订阅，建议修改为宿主机局域网 IP。
            </StatusBanner>
          )}
        </SubSection>
      </SectionCard>

      {/* ==================== Card 2: Gateway & sing-box Overlay (V3 Precision Layout) ==================== */}
      <section className="pp-card p-4 sm:p-5 space-y-5">
        {(() => {
          const ctlBridge = deriveControlChannelBridge({
            gatewayDriver,
            httpControl,
            gatewayCtlUrl,
          });
          const monBridge = deriveMonitorChannelBridge({
            gatewayApiUrl,
            clashApiListen,
          });
          const ctlPanelAddr =
            gatewayDriver === "native_agent"
              ? httpControl
                ? gatewayCtlUrl.trim() || "未配置跨机地址"
                : gatewayCtlSocket || DEFAULT_GATEWAY_CTL_SOCKET
              : routerSsh.trim() || "未配置 SSH 目标";
          const ctlPanelSub =
            gatewayDriver === "native_agent"
              ? httpControl
                ? gatewayCtlTokenSet && !clearGatewayCtlToken
                  ? "跨机 HTTP · 已保存面板密钥"
                  : "跨机 HTTP 控制口"
                : gatewayCtlTokenFileAvail && !gatewayCtlTokenSet
                ? "同机 Unix Domain Socket · 已挂载密钥文件"
                : gatewayCtlTokenSet && !clearGatewayCtlToken
                ? "同机 Unix Domain Socket · 已保存面板密钥"
                : "同机 Unix Domain Socket"
              : sshInfo?.active_key_source === "managed"
              ? "面板托管 Ed25519 密钥"
              : sshInfo?.active_key_source === "legacy"
              ? "外部挂载 SSH 密钥"
              : "待在下方第 3 卡片配置 SSH";
          const ctlGwAddr =
            gatewayDriver === "native_agent"
              ? httpControl
                ? extractHostFromUrl(gatewayCtlUrl) || "gateway-ctl"
                : (gatewayCtlSocket || DEFAULT_GATEWAY_CTL_SOCKET).split("/").pop() || "gateway-ctl.sock"
              : gatewayAccessType === "openwrt_momo"
              ? "OpenWrt momo"
              : "通用 Linux sing-box";
          const ctlGwSub = gatewayDriver === "native_agent" ? "原生控制守护进程" : "远程重载服务";
          const ctlMatchesSaved = Boolean(
            savedGatewayEndpoints &&
              savedGatewayEndpoints.httpControl === httpControl &&
              (httpControl
                ? savedGatewayEndpoints.ctlUrl.trim() === gatewayCtlUrl.trim()
                : savedGatewayEndpoints.ctlSocket.trim() === gatewayCtlSocket.trim()) &&
              !gatewayCtlToken &&
              !clearGatewayCtlToken
          );
          const sshMatchesSaved = Boolean(
            savedGatewayEndpoints && savedGatewayEndpoints.routerSsh.trim() === routerSsh.trim()
          );
          const ctlHealthy =
            gatewayDriver === "native_agent"
              ? Boolean(nativeProbe?.ok || (!nativeProbe && ctlMatchesSaved && kernelCaps?.source === "native_agent_live"))
              : Boolean(sshTestRes?.ok || (!sshTestRes && sshMatchesSaved && kernelCaps?.source === "legacy_ssh_live"));
          const ctlFailed = gatewayDriver === "native_agent" ? nativeProbe?.ok === false : sshTestRes?.ok === false;

          const monPanelAddr = gatewayApiUrl.trim() || "未配置监控地址";
          const monMatchesSaved = Boolean(
            savedGatewayEndpoints &&
              savedGatewayEndpoints.apiUrl.trim() === gatewayApiUrl.trim() &&
              !gatewaySecret &&
              !clearGatewaySecret
          );
          const monHealthy =
            gatewayTestRes?.ok === true ||
            (!gatewayTestRes &&
              monMatchesSaved &&
              Boolean(gatewayApiUrl.trim() && kernelCaps?.source === "clash_api_version"));
          const monFailed = gatewayTestRes?.ok === false;

          const driverShortCopy: Record<GatewayAccessType, { title: string; sub: string }> = {
            native_gateway: { title: "内置原生 sing-box", sub: "免 SSH · 原子重载与回滚" },
            openwrt_momo: { title: "外部 OpenWrt momo", sub: "SSH 接入 · Dropbear" },
            linux_singbox: { title: "外部通用 Linux", sub: "SSH 接入 · systemd / Docker" },
          };

          const capUnlocked =
            kernelCaps?.capabilities && kernelCaps.capabilities.length > 0
              ? `${kernelCaps.capabilities.filter((c) => c.supported).length}/${kernelCaps.capabilities.length}`
              : null;
          const capVersion = kernelCaps?.effective_version || null;

          const renderBridgeArrow = (forwarded: boolean) =>
            forwarded ? (
              <svg className="pg-bridge-svg forwarded" viewBox="0 0 78 10" fill="none" aria-hidden="true">
                <line x1="2" y1="5" x2="71" y2="5" stroke="currentColor" strokeWidth="1.4" strokeDasharray="3.5 3" />
                <path d="M68 1.8 73.5 5 68 8.2" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            ) : (
              <svg className="pg-bridge-svg" viewBox="0 0 78 10" fill="none" aria-hidden="true">
                <line x1="2" y1="5" x2="71" y2="5" stroke="currentColor" strokeWidth="1.4" />
                <path d="M68 1.8 73.5 5 68 8.2" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            );

          return (
            <>
              {/* Top Header */}
              <div className="flex items-center justify-between gap-3 flex-wrap">
                <div className="flex items-center gap-2.5 flex-wrap min-w-0">
                  <div className="flex items-center gap-2">
                    <Server size={16} style={{ color: "var(--accent)" }} />
                    <h3 className="text-[15px] font-semibold m-0" style={{ letterSpacing: "-0.015em" }}>
                      2. 代理网关与模板
                    </h3>
                  </div>
                  {embeddedGateway !== null && (
                    <span
                      data-testid="deployment-arch-pill"
                      className="inline-flex items-center h-5 px-2 rounded-md text-[11px] font-semibold shrink-0"
                      style={{
                        background: "var(--surface-2)",
                        color: "var(--text-secondary)",
                        border: "1px solid var(--border)",
                      }}
                    >
                      {embeddedGateway ? "AIO" : "分离部署"}
                    </span>
                  )}
                  <SourceBadge source={sources.gateway_driver} />
                  {capVersion && (
                    <>
                      <span className="hidden sm:inline-block w-px h-3 shrink-0" style={{ background: "var(--border)" }} aria-hidden="true" />
                      <span className="inline-flex items-center gap-1.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                        <span
                          className={`pg-status-dot ${
                            kernelCaps?.stale ? "pg-status-dot-warn" : ctlHealthy || monHealthy ? "pg-status-dot-good" : "pg-status-dot-muted"
                          }`}
                        />
                        <span className="mono font-medium">sing-box {capVersion}</span>
                        {capUnlocked && (
                          <span style={{ color: "var(--text-muted)" }}>· {capUnlocked} 特性</span>
                        )}
                      </span>
                    </>
                  )}
                  {deploymentMode === "client_only" && (
                    <span className="pp-chip text-[11px]" style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}>
                      纯客户端模式 · 网关未激活
                    </span>
                  )}
                  {onOpenGuide && (
                    <button
                      type="button"
                      className="text-[11px] underline bg-transparent border-0 p-0 cursor-pointer"
                      style={{ color: "var(--text-muted)" }}
                      onClick={() => onOpenGuide("rescue")}
                    >
                      查看组网与升级手册
                    </button>
                  )}
                </div>

                <div className="flex items-center gap-2 flex-wrap">
                  {gatewayDriver === "native_agent" && (
                    <button
                      type="button"
                      className="pp-btn text-xs"
                      disabled={probingNative}
                      onClick={() => void handleNativeProbe()}
                    >
                      {probingNative ? <Loader2 size={13} className="animate-spin" /> : <Radar size={13} />}
                      探测原生网关
                    </button>
                  )}
                  <button
                    type="button"
                    className="pp-btn pp-btn-primary text-xs"
                    disabled={savingGateway}
                    onClick={() => void handleSaveGateway()}
                  >
                    {savingGateway ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                    保存网关设置
                  </button>
                </div>
              </div>

              {/* Band 1: Concentric 3-in-1 Gateway Driver Selector */}
              <div className="pg-driver-strip" role="radiogroup" aria-label="网关类型">
                {GATEWAY_ACCESS_OPTIONS.map((opt) => {
                  const active = gatewayAccessType === opt.id;
                  const meta = driverShortCopy[opt.id];
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      role="radio"
                      aria-checked={active}
                      onClick={() => handleSelectGatewayAccess(opt.id)}
                      className={`pg-driver-option${active ? " active" : ""}`}
                    >
                      <div className="min-w-0 flex flex-col gap-0.5">
                        <span className="text-[12.5px] font-semibold truncate" style={{ color: "var(--text-primary)" }}>
                          {meta.title}
                        </span>
                        <span className="text-[11px] truncate" style={{ color: "var(--text-muted)" }}>
                          {meta.sub}
                        </span>
                      </div>
                      <span className="pg-radio-dot" aria-hidden="true" />
                    </button>
                  );
                })}
              </div>

              {/* Band 2: 5-Track Aligned Spatial Connection Matrix */}
              <div className="space-y-2">
                <div className="pg-v3-eyebrow">
                  <span>面板至网关连接通道</span>
                  <span>均指向同一 sing-box 实例</span>
                </div>

                <div className="pg-matrix-box">
                  <div className="pg-matrix-grid pg-matrix-header">
                    <div>通道职责</div>
                    <div>面板侧访问入口</div>
                    <div className="text-center">连接方式</div>
                    <div>网关侧 sing-box 监听</div>
                    <div className="text-right">操作</div>
                  </div>

                  {/* Row 1: Control / Publish Channel */}
                  <div className="pg-matrix-row-wrap">
                    <div className="pg-matrix-grid pg-matrix-row">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <span className="pg-role-icon">
                          <ArrowDownToLine size={15} />
                        </span>
                        <div className="flex flex-col gap-0.5 min-w-0">
                          <span className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>
                            配置下发
                          </span>
                          <span className="text-[11px] whitespace-nowrap" style={{ color: "var(--text-muted)" }}>
                            发布 · 重载 · 证书
                          </span>
                        </div>
                      </div>

                      <div className="flex flex-col gap-0.5 min-w-0">
                        <div className="text-[12.5px] font-medium mono truncate" style={{ color: "var(--text-primary)" }} title={ctlPanelAddr}>
                          {ctlPanelAddr}
                        </div>
                        <div className="text-[11px] truncate" style={{ color: "var(--text-muted)" }}>
                          {ctlPanelSub}
                        </div>
                      </div>

                      <div className="pg-bridge-cell">
                        <span className={`pg-bridge-label${ctlBridge.forwarded ? " forwarded" : ""}`}>
                          {ctlBridge.label}
                        </span>
                        {renderBridgeArrow(ctlBridge.forwarded)}
                      </div>

                      <div className="flex flex-col gap-0.5 min-w-0">
                        <div className="flex items-center gap-1.5 text-[12.5px] font-medium mono min-w-0" style={{ color: "var(--text-primary)" }}>
                          <span
                            className={`pg-status-dot ${
                              ctlFailed ? "pg-status-dot-error" : ctlHealthy ? "pg-status-dot-good" : "pg-status-dot-muted"
                            }`}
                          />
                          <span className="truncate" title={ctlGwAddr}>{ctlGwAddr}</span>
                        </div>
                        <div className="text-[11px] truncate" style={{ color: "var(--text-muted)" }}>
                          {ctlGwSub}
                        </div>
                      </div>

                      <div className="flex items-center justify-end gap-1">
                        {gatewayDriver === "native_agent" ? (
                          <>
                            <button
                              type="button"
                              className="pp-btn !h-[26px] !px-2.5 !text-[11.5px]"
                              disabled={probingNative}
                              onClick={() => void handleNativeProbe()}
                            >
                              {probingNative ? <Loader2 size={12} className="animate-spin" /> : "探测"}
                            </button>
                            <button
                              type="button"
                              className={`pg-text-btn${showNativeAdvanced ? " active" : ""}`}
                              aria-expanded={showNativeAdvanced}
                              onClick={() => setShowNativeAdvanced((v) => !v)}
                            >
                              编辑
                              {showNativeAdvanced ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            className="pg-text-btn"
                            onClick={() => {
                              document.getElementById("gateway-ssh-card")?.scrollIntoView({ behavior: "smooth", block: "start" });
                            }}
                          >
                            配置 SSH
                            <ChevronRight size={12} />
                          </button>
                        )}
                      </div>
                    </div>

                    {gatewayDriver === "native_agent" && showNativeAdvanced && (
                      <div className="pg-disclosure-tray space-y-3">
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
                          <div className="space-y-1">
                            <label className="block text-[11.5px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                              控制口连接方式
                            </label>
                            <select
                              className="pp-input w-full"
                              value={httpControl ? "http" : "uds"}
                              onChange={(event) => {
                                const http = event.target.value === "http";
                                setHttpControl(http);
                                setNativeProbe(null);
                                setGatewayCtlToken("");
                                if (!http && !gatewayCtlSocket) setGatewayCtlSocket(DEFAULT_GATEWAY_CTL_SOCKET);
                              }}
                            >
                              <option value="uds">同机 Unix Domain Socket</option>
                              <option value="http">跨机 HTTP</option>
                            </select>
                          </div>

                          <div className="space-y-1">
                            <div className="flex items-center gap-1.5 text-[11.5px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                              <label>Unix Domain Socket 路径</label>
                              <SourceBadge source={sources.gateway_ctl_socket} />
                            </div>
                            <input
                              type="text"
                              className="pp-input w-full mono"
                              placeholder={DEFAULT_GATEWAY_CTL_SOCKET}
                              disabled={httpControl}
                              value={gatewayCtlSocket}
                              onChange={(e) => {
                                setGatewayCtlSocket(e.target.value);
                                setNativeProbe(null);
                              }}
                            />
                          </div>

                          <div className="space-y-1">
                            <div className="flex items-center gap-1.5 text-[11.5px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                              <label>跨机控制口地址</label>
                              <SourceBadge source={sources.gateway_ctl_url} />
                            </div>
                            <input
                              type="text"
                              className="pp-input w-full mono"
                              placeholder="https://gateway.example.test"
                              disabled={!httpControl}
                              value={gatewayCtlUrl}
                              onChange={(e) => {
                                setGatewayCtlUrl(e.target.value);
                                setNativeProbe(null);
                              }}
                            />
                          </div>
                        </div>

                        <div className="space-y-1.5">
                          <div className="flex items-center justify-between gap-2 text-[11.5px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                            <div className="flex items-center gap-1.5">
                              <label>控制口 Bearer Token</label>
                              <SourceBadge source={sources.gateway_ctl_token} />
                            </div>
                            {gatewayCtlTokenSet && !clearGatewayCtlToken && (
                              <span className="font-medium" style={{ color: "var(--good-ink)" }}>已保存面板密钥</span>
                            )}
                          </div>
                          <input
                            type="password"
                            className="pp-input w-full mono"
                            placeholder={
                              gatewayCtlTokenSet
                                ? "输入新密钥可覆盖"
                                : gatewayCtlTokenFileAvail
                                ? "留空回退读取 /run/secrets/gateway-ctl/token"
                                : "跨机网关必填，同机挂载密钥文件可留空"
                            }
                            value={gatewayCtlToken}
                            onChange={(e) => {
                              setGatewayCtlToken(e.target.value);
                              setNativeProbe(null);
                              if (e.target.value) setClearGatewayCtlToken(false);
                            }}
                          />
                          {gatewayCtlTokenSet && (
                            <label
                              className="inline-flex items-center gap-1.5 text-xs cursor-pointer pt-0.5"
                              style={{ color: "var(--text-secondary)" }}
                            >
                              <input
                                type="checkbox"
                                checked={clearGatewayCtlToken}
                                onChange={(e) => {
                                  setClearGatewayCtlToken(e.target.checked);
                                  setNativeProbe(null);
                                  if (e.target.checked) setGatewayCtlToken("");
                                }}
                              />
                              清空控制口密钥，同机部署将回退读取密钥文件
                            </label>
                          )}
                        </div>

                        {nativeProbe && <NativeGatewayStatusCard snapshot={nativeProbe} />}
                      </div>
                    )}
                  </div>

                  {/* Row 2: Real-Time Monitor / Clash-Compatible API */}
                  <div
                    className={`pg-matrix-row-wrap${monitorLinkHover ? " linked-glow" : ""}`}
                    onMouseEnter={() => setMonitorLinkHover(true)}
                    onMouseLeave={() => setMonitorLinkHover(false)}
                  >
                    <div className="pg-matrix-grid pg-matrix-row">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <span className="pg-role-icon">
                          <Activity size={15} />
                        </span>
                        <div className="flex flex-col gap-0.5 min-w-0">
                          <span className="text-[13px] font-semibold" style={{ color: "var(--text-primary)" }}>
                            实时监控
                          </span>
                          <span className="text-[11px] whitespace-nowrap" style={{ color: "var(--text-muted)" }}>
                            大屏 · 测速 · 切节点
                          </span>
                        </div>
                      </div>

                      <div className="flex flex-col gap-0.5 min-w-0">
                        <div className="text-[12.5px] font-medium mono truncate" style={{ color: "var(--text-primary)" }} title={monPanelAddr}>
                          {monPanelAddr}
                        </div>
                        <div className="text-[11px] truncate">
                          {gatewaySecretSet && !clearGatewaySecret ? (
                            <span className="font-medium" style={{ color: "var(--good-ink)" }}>已保存鉴权密钥</span>
                          ) : clearGatewaySecret ? (
                            <span className="font-medium" style={{ color: "var(--warning-ink)" }}>保存后将清空密钥</span>
                          ) : (
                            <span style={{ color: "var(--text-muted)" }}>未设置鉴权密钥</span>
                          )}
                        </div>
                      </div>

                      <div className="pg-bridge-cell">
                        <span className={`pg-bridge-label${monBridge.forwarded ? " forwarded" : ""}`}>
                          {monBridge.label}
                        </span>
                        {renderBridgeArrow(monBridge.forwarded)}
                      </div>

                      <div className="flex flex-col gap-0.5 min-w-0">
                        <div className="flex items-center gap-1.5 text-[12.5px] font-medium mono min-w-0" style={{ color: "var(--text-primary)" }}>
                          <span
                            className={`pg-status-dot ${
                              monFailed ? "pg-status-dot-error" : monHealthy ? "pg-status-dot-good" : "pg-status-dot-muted"
                            }`}
                          />
                          <span className="truncate" title={clashApiListen}>{clashApiListen || "未配置"}</span>
                        </div>
                        <div className="text-[11px] truncate" style={{ color: "var(--text-muted)" }}>
                          Clash 兼容接口
                        </div>
                      </div>

                      <div className="flex items-center justify-end gap-1">
                        <button
                          type="button"
                          className="pp-btn !h-[26px] !px-2.5 !text-[11.5px]"
                          disabled={testingGateway || (!gatewayApiUrl.trim() && gatewayDriver !== "native_agent")}
                          onClick={() => void handleTestGateway()}
                        >
                          {testingGateway ? <Loader2 size={12} className="animate-spin" /> : "测试"}
                        </button>
                        <button
                          type="button"
                          className={`pg-text-btn${showMonitorTray ? " active" : ""}`}
                          aria-expanded={showMonitorTray}
                          onClick={() => setShowMonitorTray((v) => !v)}
                        >
                          编辑
                          {showMonitorTray ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                        </button>
                      </div>
                    </div>

                    {showMonitorTray && (
                      <div className="pg-disclosure-tray space-y-3">
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
                          <div className="space-y-1">
                            <div className="flex items-center justify-between gap-2 text-[11.5px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                              <div className="flex items-center gap-1.5">
                                <label>面板访问地址</label>
                                <SourceBadge source={sources.gateway_api_url} />
                              </div>
                              <span className="font-normal" style={{ color: "var(--text-muted)" }}>面板发起请求的目标</span>
                            </div>
                            <input
                              type="text"
                              className="pp-input w-full mono"
                              placeholder={gatewayDriver === "native_agent" ? "http://host.docker.internal:9095" : "http://192.168.1.2:9095"}
                              value={gatewayApiUrl}
                              onChange={(e) => {
                                setGatewayApiUrl(e.target.value);
                                setGatewayTestRes(null);
                              }}
                            />
                          </div>

                          <div className="space-y-1">
                            <div className="flex items-center justify-between gap-2 text-[11.5px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                              <div className="flex items-center gap-1.5">
                                <label>接口鉴权密钥</label>
                                <SourceBadge source={sources.gateway_api_secret} />
                              </div>
                              {gatewaySecretSet && !clearGatewaySecret && (
                                <span className="font-medium" style={{ color: "var(--good-ink)" }}>已保存</span>
                              )}
                            </div>
                            <input
                              type="password"
                              className="pp-input w-full mono"
                              placeholder={gatewaySecretSet ? "输入新密钥可覆盖" : "留空表示无鉴权"}
                              value={gatewaySecret}
                              onChange={(e) => {
                                setGatewaySecret(e.target.value);
                                setGatewayTestRes(null);
                                if (e.target.value) setClearGatewaySecret(false);
                              }}
                            />
                          </div>
                        </div>

                        <div className="flex items-center justify-between gap-3 flex-wrap">
                          {gatewaySecretSet ? (
                            <label className="inline-flex items-center gap-1.5 text-xs cursor-pointer" style={{ color: "var(--text-secondary)" }}>
                              <input
                                type="checkbox"
                                checked={clearGatewaySecret}
                                onChange={(e) => {
                                  setClearGatewaySecret(e.target.checked);
                                  setGatewayTestRes(null);
                                  if (e.target.checked) setGatewaySecret("");
                                }}
                              />
                              保存时清空已保存密钥
                            </label>
                          ) : (
                            <span />
                          )}
                          <button
                            type="button"
                            className="pp-btn !h-[26px] !px-2.5 !text-[11.5px]"
                            disabled={testingGateway || (!gatewayApiUrl.trim() && gatewayDriver !== "native_agent")}
                            onClick={() => void handleTestGateway()}
                          >
                            {testingGateway ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />}
                            验证连通性
                          </button>
                        </div>

                        {gatewayTestRes && (
                          <div
                            className="rounded-lg px-3 py-2 text-xs"
                            style={{
                              background: gatewayTestRes.ok ? "var(--good-soft)" : "var(--critical-soft)",
                              color: gatewayTestRes.ok ? "var(--good-ink)" : "var(--critical-ink)",
                              border: `1px solid ${gatewayTestRes.ok ? "var(--good)" : "var(--critical)"}`,
                            }}
                          >
                            {gatewayTestRes.ok
                              ? `连通正常 · ${gatewayTestRes.version} · 往返延迟 ${gatewayTestRes.latency_ms} ms`
                              : gatewayTestRes.error}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              </div>

              {/* Compact Feedback Strip When Monitor Tray Is Collapsed */}
              {!showMonitorTray && gatewayTestRes && (
                <div
                  className="rounded-lg px-3.5 py-2 text-xs flex items-center justify-between gap-2"
                  style={{
                    background: gatewayTestRes.ok ? "var(--good-soft)" : "var(--critical-soft)",
                    color: gatewayTestRes.ok ? "var(--good-ink)" : "var(--critical-ink)",
                  }}
                >
                  <span className="min-w-0 break-words">
                    {gatewayTestRes.ok
                      ? `实时监控通道正常 · ${gatewayTestRes.version} · 往返延迟 ${gatewayTestRes.latency_ms} ms`
                      : gatewayTestRes.error}
                  </span>
                  <button
                    type="button"
                    className="pg-text-btn shrink-0"
                    style={{ color: "inherit" }}
                    onClick={() => setGatewayTestRes(null)}
                  >
                    关闭
                  </button>
                </div>
              )}

              {/* Band 3: Hairline-Divided 4-Cell Port Template Strip */}
              <GatewayOverlayPanel
                title="网关本地端口模板"
                gatewayDriver={gatewayDriver}
                gatewayCtlSocket={httpControl ? "" : gatewayCtlSocket}
                gatewayCtlUrl={httpControl ? gatewayCtlUrl : ""}
                gatewayCtlToken={gatewayCtlToken}
                clearGatewayCtlToken={clearGatewayCtlToken}
                overlayPreset={overlayPreset}
                tproxyPort={tproxyPort}
                dnsPort={dnsPort}
                mixedPort={mixedPort}
                resetMixed={resetMixed}
                onResetMixed={setResetMixed}
                clashApiListen={clashApiListen}
                cacheFilePath={cacheFilePath}
                routerSsh={routerSsh}
                savingOverlay={savingOverlay}
                overlaySecretSet={overlaySecretSet}
                showSecretBadge={true}
                monitorLinkActive={monitorLinkHover}
                onMonitorLinkHover={setMonitorLinkHover}
                onSelectPreset={handleSelectOverlayPreset}
                onFieldsChange={handleOverlayFieldsChange}
                onNativeDetected={handleNativeOverlayDetected}
                onSaveOverlay={handleSaveOverlay}
              />

              {/* Unified Kernel Capability Matrix Card */}
              <GatewayKernelCapabilitiesCard
                snapshot={kernelCaps}
                loading={loadingKernelCaps}
                refreshing={refreshingKernelCaps}
                savingOverride={savingTargetVersion}
                savingToggleId={savingToggleId}
                targetVersion={targetSingboxVersion}
                featureToggles={kernelFeatureToggles}
                onRefresh={handleRefreshKernelCapabilities}
                onChangeTargetVersion={handleChangeTargetVersion}
                onToggleFeature={handleToggleKernelFeature}
              />

              {/* Multi-Gateway Pool Card (native_agent & non-client_only only) */}
              {canManageGatewayPool(deploymentMode, gatewayDriver) && (
                <GatewayPoolCard
                  admin={admin}
                  gatewayNetwork={gatewayNetwork}
                  versionDriftWarning={kernelCaps?.version_drift_warning}
                  refreshSignal={poolRefreshSignal}
                  onOpenGuide={onOpenGuide}
                  onPoolChanged={async () => {
                    await Promise.all([fetchKernelCapabilities(true), onSettingsChanged()]);
                  }}
                />
              )}
            </>
          );
        })()}
      </section>

      {/* ==================== Card 3: Gateway SSH & Key Management (Hidden in Native Gateway Mode) ==================== */}
      {gatewayDriver === "legacy_ssh" && (
      <SectionCard
        id="gateway-ssh-card"
        icon={<Terminal size={16} />}
        title="3. 网关 SSH 与密钥管理"
        badges={
          sshInfo ? (
            <span
              className="pp-chip text-[11px]"
              style={{
                background: sshInfo.active_key_source !== "none" ? "var(--good-soft)" : "var(--chip)",
                color: sshInfo.active_key_source !== "none" ? "var(--good-ink)" : "var(--text-muted)",
              }}
            >
              {sshInfo.active_key_source === "managed"
                ? "生效密钥：面板托管 (/secrets/ssh)"
                : sshInfo.active_key_source === "legacy"
                ? "生效密钥：外部挂载 (/root/.ssh)"
                : "未生成 SSH 密钥"}
            </span>
          ) : undefined
        }
        actions={
          <>
            <button
              type="button"
              className="pp-btn text-xs"
              disabled={testingSsh || !routerSsh.trim()}
              onClick={() => void handleTestSsh()}
            >
              {testingSsh ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
              测试 SSH 并更新 known_hosts
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-primary text-xs"
              disabled={savingSsh}
              onClick={() => void handleSaveSshSettings()}
            >
              {savingSsh ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
              保存 SSH 设置
            </button>
          </>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <label className="text-xs font-medium">SSH 目标（ROUTER_SSH）</label>
              <SourceBadge source={sources.router_ssh} />
            </div>
            <input
              type="text"
              className="pp-input w-full mono"
              placeholder={gatewayHost ? `root@${gatewayHost}` : "root@192.168.1.2"}
              value={routerSsh}
              onChange={(e) => {
                setRouterSsh(e.target.value);
                setSshTestRes(null);
              }}
            />
          </div>
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <label className="text-xs font-medium">重载命令预设</label>
              <SourceBadge source={sources.gateway_reload_cmd} />
            </div>
            <select
              className="pp-input w-full"
              value={customReloadMode ? "__custom__" : reloadCmd}
              onChange={(e) => {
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
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <label className="text-xs font-medium">网关本地健康检查地址</label>
              <SourceBadge source={sources.gateway_local_check_url} />
            </div>
            <input
              type="text"
              className="pp-input w-full mono"
              value={localCheckUrl}
              onChange={(e) => setLocalCheckUrl(e.target.value)}
            />
          </div>
        </div>

        {customReloadMode && (
          <div className="space-y-1">
            <label className="block text-xs font-medium">自定义重载命令（GATEWAY_RELOAD_CMD）</label>
            <input
              type="text"
              className="pp-input w-full mono"
              placeholder="例如 /usr/local/bin/custom-reload.sh"
              value={reloadCmd}
              onChange={(e) => setReloadCmd(e.target.value)}
            />
          </div>
        )}

        {/* Key Management Box (Flat SubSection) */}
        <SubSection variant="tinted">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="space-y-0.5 text-xs">
              <div className="font-semibold flex items-center gap-1.5">
                <KeyRound size={14} style={{ color: "var(--accent)" }} /> 面板托管 SSH 密钥对（ed25519）
              </div>
              <div className="text-[11px] mono" style={{ color: "var(--text-muted)" }}>
                {sshInfo?.fingerprint
                  ? `指纹：${sshInfo.fingerprint} · known_hosts 记录数：${sshInfo.known_hosts_count}`
                  : `known_hosts 记录数：${sshInfo?.known_hosts_count ?? 0}`}
              </div>
            </div>
            <div className="flex items-center gap-2">
              {!sshInfo?.has_managed_key ? (
                <button
                  type="button"
                  className="pp-btn text-xs"
                  disabled={generatingKey}
                  onClick={() => void handleGenerateSshKey(false)}
                >
                  {generatingKey ? <Loader2 size={13} className="animate-spin" /> : <KeyRound size={13} />}
                  生成 SSH 密钥
                </button>
              ) : confirmRotate ? (
                <div className="flex items-center gap-1.5">
                  <span className="text-xs" style={{ color: "var(--warning-ink)" }}>
                    确认轮换？旧密钥将失效
                  </span>
                  <button
                    type="button"
                    className="pp-btn pp-btn-danger !py-1 !px-2 text-xs"
                    disabled={generatingKey}
                    onClick={() => void handleGenerateSshKey(true)}
                  >
                    确认轮换
                  </button>
                  <button
                    type="button"
                    className="pp-btn !py-1 !px-2 text-xs"
                    onClick={() => setConfirmRotate(false)}
                  >
                    取消
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  className="pp-btn text-xs"
                  onClick={() => setConfirmRotate(true)}
                >
                  轮换密钥
                </button>
              )}
            </div>
          </div>

          {sshInfo?.public_key && (
            <div className="space-y-2 text-xs">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span style={{ color: "var(--text-secondary)" }}>复制网关公钥写入命令：</span>
                <div className="inline-flex items-center gap-2 flex-wrap">
                  <SegmentedControl
                    size="sm"
                    ariaLabel="SSH 公钥安装命令格式"
                    value={sshAuthTab}
                    onChange={setSshAuthTab}
                    options={[
                      { value: "dropbear", label: "OpenWrt Dropbear" },
                      { value: "openssh", label: "通用 OpenSSH" },
                    ]}
                  />
                  <button
                    type="button"
                    className="pp-btn !py-1 !px-2 text-[11px]"
                    onClick={() => void handleCopy(sshInfo.public_key, "纯公钥")}
                  >
                    <Copy size={11} /> 复制公钥
                  </button>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <code
                  className="flex-1 mono text-[11px] p-2 rounded overflow-x-auto whitespace-nowrap"
                  style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                >
                  {sshAuthTab === "dropbear" ? sshInfo.install_cmd_dropbear : sshInfo.install_cmd_openssh}
                </code>
                <button
                  type="button"
                  className="pp-btn !py-1.5 !px-2.5 text-xs shrink-0"
                  onClick={() =>
                    void handleCopy(
                      sshAuthTab === "dropbear" ? sshInfo.install_cmd_dropbear : sshInfo.install_cmd_openssh,
                      " SSH 授权命令"
                    )
                  }
                >
                  <Copy size={12} /> 复制命令
                </button>
              </div>
            </div>
          )}

          {sshTestRes && (
            <StatusBanner compact tone={sshTestRes.ok ? "good" : "critical"}>
              {sshTestRes.ok
                ? `SSH 连通正常（${sshTestRes.latency_ms} ms）${
                    sshTestRes.host_key_saved ? " · 已写入 /secrets/ssh/known_hosts" : ""
                  }${sshTestRes.singbox_version ? ` · ${sshTestRes.singbox_version}` : ""}`
                : sshTestRes.error}
            </StatusBanner>
          )}
        </SubSection>
      </SectionCard>
      )}

      {/* ==================== Top-Level Card: Managed Remote Access ==================== */}
      {admin && <TailscaleCard key={`tailscale-${raRefreshSignal}`} kernel={kernelCaps} onSaved={onSettingsChanged} onGoPublish={onGoPublish} />}
      <RemoteAccessCard
        sectionTitle={`${gatewayDriver === "legacy_ssh" ? "4." : "3."} 远程接入（回家入站）`}
        kernelCaps={kernelCaps}
        subBaseUrl={subBaseUrl}
        gatewayHostHint={gatewayHost}
        policyDevices={policyDevices}
        refreshSignal={raRefreshSignal}
        onSettingsChanged={onSettingsChanged}
        onGoPublish={onGoPublish}
      />

      {/* ==================== Card 4: DNS Service (Builtin Lightweight DNS & AdGuard Home) ==================== */}
      {(() => {
        const showAghInputs = shouldShowAghFields(dnsProvider);
        const builtinAvailable = Boolean(dnsConfigSnap?.builtin_available);
        const builtinSummary = getBuiltinStatusSummary(dnsConfigSnap, null);
        const effectiveProv = dnsConfigSnap?.effective_provider || (aghConfigured ? "adguard" : builtinAvailable ? "builtin" : "disabled");
        const canSaveDns = canSaveDnsConfig(dnsProvider, aghUrl, aghConfigured);
        const statusChipBg =
          effectiveProv === "builtin"
            ? builtinAvailable
              ? "var(--good-soft)"
              : "var(--warning-soft)"
            : effectiveProv === "adguard" && aghConfigured
            ? "var(--good-soft)"
            : "var(--chip)";
        const statusChipFg =
          effectiveProv === "builtin"
            ? builtinAvailable
              ? "var(--good-ink)"
              : "var(--warning-ink)"
            : effectiveProv === "adguard" && aghConfigured
            ? "var(--good-ink)"
            : "var(--text-muted)";
        const statusChipText =
          effectiveProv === "builtin"
            ? builtinAvailable
              ? "当前生效：内置 DNS 服务"
              : "内置 DNS 待开启"
            : effectiveProv === "adguard"
            ? aghConfigured
              ? `当前生效：AdGuard Home (${aghSource === "file" ? "面板配置" : "环境变量"})`
              : "外接 AGH 未配置"
            : "未启用 / 已停用";

        return (
          <SectionCard
            icon={<Shield size={16} />}
            title={`${gatewayDriver === "legacy_ssh" ? "5." : "4."} DNS 服务`}
            badges={
              <>
                <SourceBadge source={sources.dns_provider} />
                <span
                  className="pp-chip text-[11px]"
                  style={{ background: statusChipBg, color: statusChipFg }}
                >
                  {statusChipText}
                </span>
              </>
            }
            actions={
              <>
                {showAghInputs && aghSource === "file" && (
                  <button
                    type="button"
                    className="pp-btn pp-btn-danger text-xs"
                    disabled={deletingAgh}
                    onClick={() => void handleDeleteAgh()}
                  >
                    <Trash2 size={13} /> 移除 AGH 配置
                  </button>
                )}
                {showAghInputs && (
                  <button
                    type="button"
                    className="pp-btn text-xs"
                    disabled={testingAgh || !aghUrl.trim()}
                    onClick={() => void handleTestAgh()}
                  >
                    {testingAgh ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
                    测试连接
                  </button>
                )}
                <button
                  type="button"
                  className="pp-btn pp-btn-primary text-xs"
                  disabled={savingAgh || !canSaveDns}
                  onClick={() => void handleSaveAgh()}
                >
                  {savingAgh ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                  保存 DNS 配置
                </button>
              </>
            }
          >

            {/* DNS Engine Mode Selector */}
            <div className="space-y-1.5">
              <label className="block text-xs font-semibold">DNS 引擎模式</label>
              <OptionCardGrid
                ariaLabel="DNS 引擎模式"
                columns={2}
                className="lg:grid-cols-4"
                value={dnsProvider}
                onChange={(next) => {
                  setDnsProvider(next);
                  setAghTestMsg(null);
                }}
                options={DNS_PROVIDER_OPTIONS.map((opt) => ({
                  value: opt.id,
                  title: opt.title,
                  description: opt.summary,
                  badge: (
                    <span
                      className="text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0"
                      style={{
                        background: dnsProvider === opt.id ? "var(--accent)" : "var(--chip)",
                        color: dnsProvider === opt.id ? "#ffffff" : "var(--text-secondary)",
                      }}
                    >
                      {opt.badge}
                    </span>
                  ),
                }))}
              />
            </div>

            {/* Builtin DNS Status Bar / Enablement Guide */}
            {(dnsProvider === "builtin" || (dnsProvider === "auto" && (builtinAvailable || !aghConfigured))) && (
              builtinAvailable ? (
                <StatusBanner
                  tone="good"
                  compact
                  actions={<span className="text-[11px] opacity-85">无需填写 AdGuard Home 地址</span>}
                >
                  <span className="font-medium">内置 DNS 服务运行中</span>
                  <span className="mono text-[11px] opacity-90 ml-2">
                    监听 {builtinSummary.listen} · 上游 sing-box {builtinSummary.upstream}
                    {builtinSummary.fallbackUpstreams.length > 0
                      ? ` · 备用 ${builtinSummary.fallbackUpstreams.join(", ")}`
                      : ""}
                    {" · "}重写规则 {builtinSummary.rewritesCount} 条
                  </span>
                </StatusBanner>
              ) : (
                <StatusBanner
                  tone={dnsProvider === "builtin" ? "warning" : "info"}
                  title="原生网关尚未开启内置 DNS 服务"
                >
                  如需启用内置 DNS，请先释放网关宿主机 <code className="mono">53</code> 端口（停止占用 53 端口的 AdGuard Home / dnsmasq / systemd-resolved），并在原生网关环境配置 <code className="mono">{BUILTIN_DNS_ENABLE_ENV}</code> 后重启网关生效。保存此模式无需填写 AdGuard Home 地址。
                </StatusBanner>
              )
            )}

            {/* External AdGuard Home Config (shown for adguard & auto) */}
            {showAghInputs && (
              <div className="space-y-3">
                {dnsProvider === "auto" && (
                  <p className="text-[11px] m-0" style={{ color: "var(--text-muted)" }}>
                    自动模式下若已保存外接 AGH 配置仍会优先沿用；如需切回内置，请直接选择「内置 DNS 服务」或点击「移除 AGH 配置」。
                  </p>
                )}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="space-y-1">
                    <label className="block text-xs font-medium">AdGuard Home 地址</label>
                    <input
                      type="text"
                      className="pp-input w-full mono"
                      placeholder="http://192.168.1.3:3000"
                      value={aghUrl}
                      onChange={(e) => {
                        setAghUrl(e.target.value);
                        setAghDirty(true);
                      }}
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-xs font-medium">用户名</label>
                    <input
                      type="text"
                      className="pp-input w-full"
                      placeholder="admin"
                      value={aghUsername}
                      onChange={(e) => {
                        setAghUsername(e.target.value);
                        setAghDirty(true);
                      }}
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-xs font-medium">密码（只写）</label>
                    <SecretInput
                      placeholder={
                        aghPasswordSet && !aghClearPassword
                          ? "已保存（留空保留原密码）"
                          : "选填"
                      }
                      value={aghPassword}
                      visible={showAghPassword}
                      onVisibleChange={setShowAghPassword}
                      disabled={aghClearPassword}
                      showLabel="显示 AGH 密码"
                      hideLabel="隐藏 AGH 密码"
                      onChange={(e) => {
                        setAghPassword(e.target.value);
                        setAghClearPassword(false);
                        setAghDirty(true);
                      }}
                    />
                  </div>
                </div>

                {aghPasswordSet && (
                  <label
                    className="inline-flex items-center gap-1.5 text-xs cursor-pointer"
                    style={{ color: "var(--text-secondary)" }}
                  >
                    <input
                      type="checkbox"
                      checked={aghClearPassword}
                      onChange={(e) => {
                        setAghClearPassword(e.target.checked);
                        if (e.target.checked) {
                          setAghPassword("");
                          setShowAghPassword(false);
                        }
                        setAghDirty(true);
                      }}
                    />
                    显式清空已保存密码（改用无密码连接）
                  </label>
                )}

                {aghTestMsg && (
                  <StatusBanner compact tone={aghTestMsg.ok ? "good" : "critical"}>
                    {aghTestMsg.text}
                  </StatusBanner>
                )}
              </div>
            )}

            {dnsProvider === "disabled" && (
              <p className="text-[11px] m-0" style={{ color: "var(--text-muted)" }}>
                保存后将隐藏面板 DNS 查询日志与域名重写入口，不影响网关 sing-box 正常分流解析；随时可重新切换启用。
              </p>
            )}
          </SectionCard>
        );
      })()}

      {/* ==================== Card 5: Fetch Proxy & Optional Integrations ==================== */}
      <SectionCard
        icon={<Network size={16} />}
        title={`${gatewayDriver === "legacy_ssh" ? "6." : "5."} 外部订阅代理与可选集成`}
        bodyClassName="space-y-5"
        actions={
          <button
            type="button"
            className="pp-btn pp-btn-primary text-xs"
            disabled={savingIntegrations}
            onClick={() => void handleSaveProxyAndAgents()}
          >
            {savingIntegrations ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
            保存代理与探针
          </button>
        }
      >

        {/* Fetch Proxy */}
        <div className="space-y-1.5">
          <div className="flex items-center gap-2">
            <label className="text-xs font-semibold">外部订阅拉取代理（SUB_FETCH_PROXY）</label>
            <SourceBadge source={sources.sub_fetch_proxy} />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              className="pp-input flex-1 min-w-[220px] mono"
              placeholder="留空表示直连；例如 http://192.168.1.2:7890"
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
            {subFetchProxy && (
              <button type="button" className="pp-btn text-xs" onClick={() => setSubFetchProxy("")}>
                清空
              </button>
            )}
          </div>
        </div>

        {/* UniFi */}
        <SubSection variant="divider">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold">UniFi 设备名称同步（unifi.env）</span>
              <span
                className="pp-chip text-[11px]"
                style={{
                  background: unifiConfigured ? "var(--good-soft)" : "var(--chip)",
                  color: unifiConfigured ? "var(--good-ink)" : "var(--text-muted)",
                }}
              >
                {unifiConfigured ? `已配置 · 已同步 ${unifiSyncedCount} 台` : "未配置"}
              </span>
            </div>
            <div className="flex items-center gap-2">
              {unifiConfigured && (
                <button
                  type="button"
                  className="pp-btn pp-btn-danger text-xs"
                  disabled={deletingUnifi}
                  onClick={() => void handleDeleteUnifi()}
                >
                  <Trash2 size={13} /> 移除
                </button>
              )}
              <button
                type="button"
                className="pp-btn text-xs"
                disabled={testingUnifi || !unifiUrl.trim()}
                onClick={() => void handleTestUnifi()}
              >
                {testingUnifi ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
                测试 UniFi
              </button>
              <button
                type="button"
                className="pp-btn pp-btn-primary text-xs"
                disabled={savingUnifi || !unifiUrl.trim()}
                onClick={() => void handleSaveUnifi()}
              >
                {savingUnifi ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                保存 UniFi
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <input
              type="text"
              className="pp-input mono"
              placeholder="https://192.168.1.1"
              value={unifiUrl}
              onChange={(e) => setUnifiUrl(e.target.value)}
            />
            <SecretInput
              className="mono"
              placeholder={unifiHasKey ? "已保存 API Key（留空保留）" : "UniFi API Key"}
              value={unifiApiKey}
              visible={showUnifiApiKey}
              onVisibleChange={setShowUnifiApiKey}
              showLabel="显示 API Key"
              hideLabel="隐藏 API Key"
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

          <label className="inline-flex items-center gap-1.5 text-xs cursor-pointer" style={{ color: "var(--text-secondary)" }}>
            <input
              type="checkbox"
              checked={unifiVerifySsl}
              onChange={(e) => setUnifiVerifySsl(e.target.checked)}
            />
            校验 UniFi HTTPS 证书（自签证书请保持不勾选）
          </label>

          {unifiTestRes && (
            <StatusBanner compact tone={unifiTestRes.ok ? "good" : "critical"}>
              {unifiTestRes.ok
                ? `连接正常：获取到 ${unifiTestRes.device_count} 台客户端记录（${unifiTestRes.latency_ms} ms）`
                : unifiTestRes.error}
            </StatusBanner>
          )}
        </SubSection>

        {/* 爱快 iKuai */}
        {(() => {
          const normalizedUrl = ikuaiUrl.trim().replace(/\/+$/, "");
          const normalizedSavedUrl = ikuaiSavedUrl.trim().replace(/\/+$/, "");
          const isTokenMode = ikuaiAuthMode === "token";
          const canReuseSavedToken =
            ikuaiHasToken && ikuaiSavedAuthMode === "token" && normalizedUrl === normalizedSavedUrl;
          const canReuseSavedPassword =
            ikuaiHasPassword &&
            ikuaiSavedAuthMode === "password" &&
            normalizedUrl === normalizedSavedUrl &&
            ikuaiUsername.trim() === ikuaiSavedUsername.trim();
          const canSaveIkuai = isTokenMode
            ? Boolean(normalizedUrl && (ikuaiApiToken.trim() || canReuseSavedToken))
            : Boolean(normalizedUrl && ikuaiUsername.trim() && (ikuaiPassword || canReuseSavedPassword));
          const switchingIkuaiMode = ikuaiConfigured && ikuaiSavedAuthMode !== ikuaiAuthMode;

          return (
            <SubSection variant="divider">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-xs font-semibold">爱快 (iKuai) 设备名称同步（ikuai.env）</span>
                  <span
                    className="pp-chip text-[11px]"
                    style={{
                      background: ikuaiConfigured ? "var(--good-soft)" : "var(--chip)",
                      color: ikuaiConfigured ? "var(--good-ink)" : "var(--text-muted)",
                    }}
                  >
                    {ikuaiConfigured
                      ? `已配置 · ${ikuaiSavedAuthMode === "token" ? "API 令牌" : "账号密码"} · 已同步 ${ikuaiSyncedCount} 台`
                      : "未配置"}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  {ikuaiConfigured && (
                    <button
                      type="button"
                      className="pp-btn pp-btn-danger text-xs"
                      disabled={deletingIkuai}
                      onClick={() => void handleDeleteIkuai()}
                    >
                      <Trash2 size={13} /> 移除
                    </button>
                  )}
                  <button
                    type="button"
                    className="pp-btn text-xs"
                    disabled={testingIkuai || !normalizedUrl}
                    onClick={() => void handleTestIkuai()}
                  >
                    {testingIkuai ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
                    测试爱快
                  </button>
                  <button
                    type="button"
                    className="pp-btn pp-btn-primary text-xs"
                    disabled={savingIkuai || !canSaveIkuai}
                    onClick={() => void handleSaveIkuai()}
                  >
                    {savingIkuai ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                    保存爱快
                  </button>
                </div>
              </div>

              {/* 认证方式分段切换 */}
              <div className="flex items-center gap-3 flex-wrap">
                <SegmentedControl
                  size="sm"
                  ariaLabel="爱快认证方式"
                  value={ikuaiAuthMode}
                  onChange={(next) => {
                    setIkuaiAuthMode(next);
                    setShowIkuaiToken(false);
                    setShowIkuaiPassword(false);
                    setIkuaiTestRes(null);
                  }}
                  options={[
                    {
                      value: "token",
                      label: "API 令牌",
                      icon: <KeyRound size={13} />,
                      badge: (
                        <span
                          className="text-[10px] font-semibold px-1.5 py-[1px] rounded"
                          style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                        >
                          4.0+ 推荐
                        </span>
                      ),
                    },
                    {
                      value: "password",
                      label: "账号密码",
                      icon: <Lock size={13} />,
                      badge: (
                        <span
                          className="text-[10px] font-medium px-1.5 py-[1px] rounded"
                          style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                        >
                          3.x / 4.x
                        </span>
                      ),
                    },
                  ]}
                />
              </div>

              {switchingIkuaiMode && (
                <StatusBanner tone="warning" compact>
                  {isTokenMode
                    ? `当前仍在使用「账号密码」模式同步（已同步 ${ikuaiSyncedCount} 台）；填入个人 API 令牌并保存后将平滑切换至 4.0 令牌模式。`
                    : `当前正在使用「API 令牌」模式同步（已同步 ${ikuaiSyncedCount} 台）；填写账号密码并保存后将切回兼容模式。`}
                </StatusBanner>
              )}

              {isTokenMode ? (
                <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
                  <input
                    type="text"
                    className="pp-input mono sm:col-span-5"
                    placeholder="https://192.168.1.1（爱快 4.0+，支持自签 HTTPS）"
                    value={ikuaiUrl}
                    onChange={(e) => setIkuaiUrl(e.target.value)}
                  />
                  <SecretInput
                    className="mono"
                    wrapperClassName="sm:col-span-7"
                    placeholder={
                      ikuaiHasToken && ikuaiSavedAuthMode === "token"
                        ? "已保存 API 令牌（留空保留）"
                        : "粘贴爱快 4.0 个人 API 令牌（Bearer Token）"
                    }
                    value={ikuaiApiToken}
                    visible={showIkuaiToken}
                    onVisibleChange={setShowIkuaiToken}
                    showLabel="显示令牌"
                    hideLabel="隐藏令牌"
                    onChange={(e) => setIkuaiApiToken(e.target.value)}
                  />
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <input
                    type="text"
                    className="pp-input mono"
                    placeholder="https://192.168.1.1（兼容 3.x / 4.x）"
                    value={ikuaiUrl}
                    onChange={(e) => setIkuaiUrl(e.target.value)}
                  />
                  <input
                    type="text"
                    className="pp-input mono"
                    placeholder="爱快账号（如 admin）"
                    value={ikuaiUsername}
                    onChange={(e) => setIkuaiUsername(e.target.value)}
                  />
                  <SecretInput
                    className="mono"
                    placeholder={
                      ikuaiHasPassword && ikuaiSavedAuthMode === "password"
                        ? "已保存密码（留空保留）"
                        : "爱快登录密码"
                    }
                    value={ikuaiPassword}
                    visible={showIkuaiPassword}
                    onVisibleChange={setShowIkuaiPassword}
                    showLabel="显示爱快密码"
                    hideLabel="隐藏爱快密码"
                    onChange={(e) => setIkuaiPassword(e.target.value)}
                  />
                </div>
              )}

              <div className="flex items-center justify-between gap-2 flex-wrap">
                <label className="inline-flex items-center gap-1.5 text-xs cursor-pointer" style={{ color: "var(--text-secondary)" }}>
                  <input
                    type="checkbox"
                    checked={ikuaiVerifySsl}
                    onChange={(e) => setIkuaiVerifySsl(e.target.checked)}
                  />
                  校验爱快 HTTPS 证书（自签证书请保持不勾选）
                </label>
                <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  仅只读同步终端备注名、主机名与 DHCP 租约，每 10 分钟自动刷新
                </span>
              </div>

              {ikuaiTestRes && (
                <StatusBanner compact tone={ikuaiTestRes.ok ? "good" : "critical"}>
                  {ikuaiTestRes.ok
                    ? `连接正常（${ikuaiTestRes.auth_mode === "token" ? "v4.0 API 令牌" : "账号密码"}）：获取到 ${ikuaiTestRes.device_count} 台终端记录（${ikuaiTestRes.latency_ms} ms）`
                    : ikuaiTestRes.error}
                </StatusBanner>
              )}
            </SubSection>
          );
        })()}

        {/* OpenWrt */}
        {(() => {
          const trimmedHost = owForm.host.trim();
          const validPort = parseOpenWrtFormPort(owForm.port) !== null;
          const isKeyMode = owForm.authMode === "key";
          const canSaveOpenwrt = canSaveOpenWrtForm(owForm, {
            hasManagedKey: Boolean(sshInfo?.has_managed_key),
          });
          const switchingOwMode = owForm.configured && owForm.savedAuthMode !== owForm.authMode;
          const owTestRes = owForm.testRes;

          return (
            <SubSection variant="divider">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-xs font-semibold">OpenWrt 设备名称同步（openwrt.env）</span>
                  <span
                    className="pp-chip text-[11px]"
                    style={{
                      background: owForm.configured ? "var(--good-soft)" : "var(--chip)",
                      color: owForm.configured ? "var(--good-ink)" : "var(--text-secondary)",
                    }}
                  >
                    {owForm.configured
                      ? `已配置 · ${owForm.savedAuthMode === "key" ? "SSH 私钥" : "SSH 密码"} · 已同步 ${owForm.syncedCount} 台`
                      : "未配置"}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  {owForm.configured && (
                    <button
                      type="button"
                      className="pp-btn pp-btn-danger text-xs"
                      disabled={deletingOpenwrt}
                      onClick={() => void handleDeleteOpenwrt()}
                    >
                      <Trash2 size={13} /> 移除
                    </button>
                  )}
                  <button
                    type="button"
                    className="pp-btn text-xs"
                    disabled={testingOpenwrt || !trimmedHost || !validPort}
                    onClick={() => void handleTestOpenwrt()}
                  >
                    {testingOpenwrt ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
                    测试 OpenWrt
                  </button>
                  <button
                    type="button"
                    className="pp-btn pp-btn-primary text-xs"
                    disabled={savingOpenwrt || !canSaveOpenwrt}
                    onClick={() => void handleSaveOpenwrt()}
                  >
                    {savingOpenwrt ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                    保存 OpenWrt
                  </button>
                </div>
              </div>

              {/* 认证方式分段切换 */}
              <div className="flex items-center gap-3 flex-wrap">
                <SegmentedControl
                  size="sm"
                  ariaLabel="OpenWrt SSH 认证方式"
                  value={owForm.authMode}
                  onChange={(next) => setOwForm((prev) => updateOpenWrtFormField(prev, { authMode: next }))}
                  options={[
                    {
                      value: "key",
                      label: "SSH 私钥",
                      icon: <KeyRound size={13} />,
                      badge: (
                        <span
                          className="text-[10px] font-semibold px-1.5 py-[1px] rounded"
                          style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                        >
                          推荐
                        </span>
                      ),
                    },
                    {
                      value: "password",
                      label: "SSH 密码",
                      icon: <Lock size={13} />,
                      badge: (
                        <span
                          className="text-[10px] font-medium px-1.5 py-[1px] rounded"
                          style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                        >
                          通用
                        </span>
                      ),
                    },
                  ]}
                />

                {isKeyMode && (
                  <SegmentedControl
                    size="sm"
                    ariaLabel="OpenWrt SSH 私钥来源"
                    value={owForm.keySource}
                    onChange={(next) => setOwForm((prev) => updateOpenWrtFormField(prev, { keySource: next }))}
                    options={[
                      { value: "pasted", label: "粘贴私钥" },
                      { value: "managed", label: "复用面板 SSH 密钥" },
                      { value: "path", label: "私钥文件路径" },
                    ]}
                  />
                )}
              </div>

              {switchingOwMode && (
                <StatusBanner tone="warning" compact>
                  {isKeyMode
                    ? `当前仍在使用「SSH 密码」模式同步（已同步 ${owForm.syncedCount} 台）；配置 SSH 私钥并保存后将切换至私钥模式并清理旧密码。`
                    : `当前正在使用「SSH 私钥」模式同步（已同步 ${owForm.syncedCount} 台）；填写 SSH 密码并保存后将切换至密码模式并移除旧私钥文件。`}
                </StatusBanner>
              )}

              {/* 通用主机 / 端口 / 用户名首行 */}
              <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
                <input
                  type="text"
                  className="pp-input mono sm:col-span-6"
                  placeholder="192.168.1.1 或 router.lan（支持 IPv6）"
                  value={owForm.host}
                  onChange={(e) => setOwForm((prev) => updateOpenWrtFormField(prev, { host: e.target.value }))}
                />
                <input
                  type="number"
                  min={1}
                  max={65535}
                  className="pp-input mono sm:col-span-3"
                  placeholder="端口（默认 22）"
                  value={owForm.port}
                  onChange={(e) => setOwForm((prev) => updateOpenWrtFormField(prev, { port: e.target.value }))}
                />
                <input
                  type="text"
                  className="pp-input mono sm:col-span-3"
                  placeholder="用户名（默认 root）"
                  value={owForm.username}
                  onChange={(e) => setOwForm((prev) => updateOpenWrtFormField(prev, { username: e.target.value }))}
                />
              </div>

              {/* 认证凭据输入区 */}
              {isKeyMode ? (
                owForm.keySource === "pasted" ? (
                  <div className="space-y-1.5">
                    <textarea
                      rows={3}
                      className="pp-input mono w-full text-xs leading-relaxed"
                      placeholder={
                        owForm.hasPrivateKey &&
                        owForm.savedAuthMode === "key" &&
                        owForm.savedKeySource === "pasted" &&
                        !owForm.clearPrivateKey
                          ? "已保存 SSH 私钥（留空保留）；如需更换请粘贴新的无口令 OpenSSH / PEM 私钥"
                          : "粘贴无口令 OpenSSH / PEM 私钥（-----BEGIN OPENSSH PRIVATE KEY----- ...）"
                      }
                      value={owForm.privateKey}
                      onChange={(e) =>
                        setOwForm((prev) => updateOpenWrtFormField(prev, { privateKey: e.target.value }))
                      }
                    />
                    {owForm.hasPrivateKey && owForm.savedAuthMode === "key" && owForm.savedKeySource === "pasted" && (
                      <div className="flex items-center justify-between gap-2 flex-wrap text-[11px]">
                        <span className="mono" style={{ color: "var(--text-secondary)" }}>
                          {owForm.clearPrivateKey
                            ? "保存后将清空已保存的 SSH 私钥"
                            : owForm.keyFingerprint
                            ? `已保存私钥指纹：${owForm.keyFingerprint}`
                            : "已保存 SSH 私钥（留空保留）"}
                        </span>
                        <button
                          type="button"
                          className={`pg-inline-action ${owForm.clearPrivateKey ? "" : "pg-inline-action-muted"} cursor-pointer bg-transparent border-0`}
                          style={{
                            color: owForm.clearPrivateKey ? "var(--accent)" : "var(--text-secondary)",
                          }}
                          onClick={() =>
                            setOwForm((prev) =>
                              updateOpenWrtFormField(prev, {
                                clearPrivateKey: !prev.clearPrivateKey,
                                privateKey: !prev.clearPrivateKey ? "" : prev.privateKey,
                              })
                            )
                          }
                        >
                          {owForm.clearPrivateKey ? "撤销清空" : "清空已保存私钥"}
                        </button>
                      </div>
                    )}
                  </div>
                ) : owForm.keySource === "managed" ? (
                  sshInfo?.has_managed_key ? (
                    <StatusBanner
                      tone="info"
                      compact
                      actions={
                        sshInfo.install_cmd_dropbear ? (
                          <button
                            type="button"
                            className="pp-btn !py-1 !px-2 text-[11px]"
                            onClick={() => {
                              void copyToClipboard(sshInfo.install_cmd_dropbear);
                              flash("ok", "已复制 Dropbear 公钥安装命令");
                            }}
                          >
                            <Copy size={12} /> 复制 Dropbear 公钥命令
                          </button>
                        ) : undefined
                      }
                    >
                      复用面板托管 SSH 密钥
                      {sshInfo.fingerprint ? (
                        <span className="mono ml-1.5 opacity-90">({sshInfo.fingerprint})</span>
                      ) : null}
                    </StatusBanner>
                  ) : (
                    <StatusBanner
                      tone="warning"
                      compact
                      actions={
                        <button
                          type="button"
                          className="pp-btn !py-1 !px-2.5 text-[11px] shrink-0"
                          disabled={generatingKey}
                          onClick={() => void handleGenerateSshKey(false)}
                        >
                          {generatingKey ? <Loader2 size={12} className="animate-spin" /> : <KeyRound size={12} />}
                          立即生成托管密钥
                        </button>
                      }
                    >
                      尚未生成面板托管 SSH 密钥，可在此直接生成（0600 隔离存储）或改用「粘贴私钥」。
                    </StatusBanner>
                  )
                ) : (
                  <input
                    type="text"
                    className="pp-input mono w-full"
                    placeholder="/secrets/openwrt_ro_key（容器内普通文件绝对路径，禁止符号链接）"
                    value={owForm.keyPath}
                    onChange={(e) => setOwForm((prev) => updateOpenWrtFormField(prev, { keyPath: e.target.value }))}
                  />
                )
              ) : (
                <div className="space-y-1.5">
                  <SecretInput
                    className="mono"
                    placeholder={
                      owForm.hasPassword && owForm.savedAuthMode === "password" && !owForm.clearPassword
                        ? "已保存密码（留空保留）"
                        : "OpenWrt SSH 登录密码"
                    }
                    value={owForm.password}
                    visible={owForm.showPassword}
                    onVisibleChange={(next) =>
                      setOwForm((prev) => updateOpenWrtFormField(prev, { showPassword: next }))
                    }
                    showLabel="显示密码"
                    hideLabel="隐藏密码"
                    onChange={(e) => setOwForm((prev) => updateOpenWrtFormField(prev, { password: e.target.value }))}
                  />
                  {owForm.hasPassword && owForm.savedAuthMode === "password" && (
                    <div className="flex items-center justify-end text-[11px]">
                      <button
                        type="button"
                        className={`pg-inline-action ${owForm.clearPassword ? "" : "pg-inline-action-muted"} cursor-pointer bg-transparent border-0`}
                        style={{
                          color: owForm.clearPassword ? "var(--accent)" : "var(--text-secondary)",
                        }}
                        onClick={() =>
                          setOwForm((prev) =>
                            updateOpenWrtFormField(prev, {
                              clearPassword: !prev.clearPassword,
                              password: !prev.clearPassword ? "" : prev.password,
                              showPassword: !prev.clearPassword ? false : prev.showPassword,
                            })
                          )
                        }
                      >
                        {owForm.clearPassword ? "撤销清空密码" : "清空已保存密码"}
                      </button>
                    </div>
                  )}
                </div>
              )}

              {/* 底部说明与主机指纹提示 */}
              <div className="flex items-center justify-between gap-2 flex-wrap text-[11px]" style={{ color: "var(--text-secondary)" }}>
                <span className="inline-flex items-center gap-1">
                  <Shield size={12} />
                  {owForm.hostKeyTrusted && owForm.hostKeyFingerprint ? (
                    <span className="mono">已信任主机指纹：{owForm.hostKeyFingerprint}</span>
                  ) : (
                    <span>首次连接自动登记 SSH 主机指纹（TOFU），后续变更将严格拦截</span>
                  )}
                </span>
                <span>纯 Go 只读采集 DHCP 租约 / ARP / UCI 静态名，零插件每 10 分钟自动刷新</span>
              </div>

              {/* 仅在主机指纹冲突时渐进披露重新信任勾选，并严格绑定本次冲突返回的新指纹 */}
              {owTestRes?.host_key_mismatch && owForm.mismatchFingerprint && (
                <StatusBanner tone="warning" compact>
                  <div className="space-y-1">
                    <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                      <input
                        type="checkbox"
                        checked={owForm.resetHostKey}
                        onChange={(e) =>
                          setOwForm((prev) => updateOpenWrtFormField(prev, { resetHostKey: e.target.checked }))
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
                </StatusBanner>
              )}

              {/* 测试结果与最多 5 台示例设备预览 */}
              {owTestRes && (
                <StatusBanner compact tone={owTestRes.ok ? "good" : "critical"}>
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span>
                        {owTestRes.ok
                          ? `连接正常（${owTestRes.auth_mode === "key" ? "SSH 私钥" : "SSH 密码"}）：获取到 ${owTestRes.device_count} 台终端（具名 ${owTestRes.named_count} 台 · ${owTestRes.latency_ms} ms）`
                          : owTestRes.error}
                      </span>
                      {owTestRes.ok && owTestRes.sources_present && (
                        <span className="inline-flex items-center gap-1.5 text-[11px] flex-wrap">
                          {owTestRes.sources_present.uci_dhcp && <span className="px-1.5 py-0.5 rounded bg-black/10">UCI 静态名</span>}
                          {owTestRes.sources_present.dhcp_leases && <span className="px-1.5 py-0.5 rounded bg-black/10">DHCP 租约</span>}
                          {owTestRes.sources_present.arp && <span className="px-1.5 py-0.5 rounded bg-black/10">ARP 表</span>}
                          {owTestRes.host_key_saved && <span className="px-1.5 py-0.5 rounded bg-black/10">已登记指纹</span>}
                        </span>
                      )}
                    </div>
                    {owTestRes.ok && owTestRes.sample_devices && owTestRes.sample_devices.length > 0 && (
                      <div className="flex items-center gap-1.5 flex-wrap pt-0.5">
                        {owTestRes.sample_devices.map((dev) => (
                          <span
                            key={dev.ip}
                            className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-[11px]"
                            style={{
                              background: "var(--surface-1)",
                              border: "1px solid var(--border)",
                              color: "var(--text-primary)",
                            }}
                          >
                            <span
                              className="w-1.5 h-1.5 rounded-full shrink-0"
                              style={{ background: dev.online ? "var(--good)" : "var(--text-secondary)" }}
                            />
                            <span className="font-medium">{dev.name || dev.ip}</span>
                            {dev.name && (
                              <span className="mono text-[10px]" style={{ color: "var(--text-secondary)" }}>
                                {dev.ip}
                              </span>
                            )}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </StatusBanner>
              )}
            </SubSection>
          );
        })()}

        {/* ASUS Router */}
        {(() => {
          const trimmedHost = asForm.host.trim();
          const validPort = parseASUSFormPort(asForm.port) !== null;
          const isKeyMode = asForm.authMode === "key";
          const isHttpMode = asForm.authMode === "http";
          const authModeLabel = (mode: string) =>
            mode === "http" ? "HTTP(S) WebUI" : mode === "key" ? "SSH 私钥" : "SSH 密码";
          const canSaveAsus = canSaveASUSForm(asForm, {
            hasManagedKey: Boolean(sshInfo?.has_managed_key),
          });
          const switchingAsMode = asForm.configured && asForm.savedAuthMode !== asForm.authMode;
          const asTestRes = asForm.testRes;

          return (
            <SubSection variant="divider">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-xs font-semibold">华硕路由器设备名称同步（asus.env）</span>
                  <span
                    className="pp-chip text-[11px]"
                    style={{
                      background: asForm.configured ? "var(--good-soft)" : "var(--chip)",
                      color: asForm.configured ? "var(--good-ink)" : "var(--text-secondary)",
                    }}
                  >
                    {asForm.configured
                      ? `已配置 · ${authModeLabel(asForm.savedAuthMode)}${
                          asForm.routerModel ? ` · ${asForm.routerModel}` : ""
                        } · 已同步 ${asForm.syncedCount} 台（在线 ${asForm.onlineCount} 台）`
                      : "未配置"}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  {asForm.configured && (
                    <button
                      type="button"
                      className="pp-btn pp-btn-danger text-xs"
                      disabled={deletingAsus}
                      onClick={() => void handleDeleteAsus()}
                    >
                      <Trash2 size={13} /> 移除
                    </button>
                  )}
                  <button
                    type="button"
                    className="pp-btn text-xs"
                    disabled={testingAsus || !trimmedHost || (!isHttpMode && !validPort)}
                    onClick={() => void handleTestAsus()}
                  >
                    {testingAsus ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
                    测试华硕路由器
                  </button>
                  <button
                    type="button"
                    className="pp-btn pp-btn-primary text-xs"
                    disabled={savingAsus || !canSaveAsus}
                    onClick={() => void handleSaveAsus()}
                  >
                    {savingAsus ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                    保存华硕路由器
                  </button>
                </div>
              </div>

              {/* 接入方式分段切换 */}
              <div className="flex items-center gap-3 flex-wrap">
                <SegmentedControl
                  size="sm"
                  ariaLabel="华硕路由器接入方式"
                  value={asForm.authMode}
                  onChange={(next) => setAsForm((prev) => updateASUSFormField(prev, { authMode: next }))}
                  options={[
                    {
                      value: "key",
                      label: "SSH 私钥",
                      icon: <KeyRound size={13} />,
                      badge: (
                        <span
                          className="text-[10px] font-semibold px-1.5 py-[1px] rounded"
                          style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                        >
                          推荐
                        </span>
                      ),
                    },
                    {
                      value: "password",
                      label: "SSH 密码",
                      icon: <Lock size={13} />,
                      badge: (
                        <span
                          className="text-[10px] font-medium px-1.5 py-[1px] rounded"
                          style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                        >
                          通用
                        </span>
                      ),
                    },
                    {
                      value: "http",
                      label: "HTTP(S) WebUI",
                      icon: <Globe size={13} />,
                      badge: (
                        <span
                          className="text-[10px] font-medium px-1.5 py-[1px] rounded"
                          style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                        >
                          免开 SSH
                        </span>
                      ),
                    },
                  ]}
                />

                {isKeyMode && (
                  <SegmentedControl
                    size="sm"
                    ariaLabel="华硕路由器 SSH 私钥来源"
                    value={asForm.keySource}
                    onChange={(next) => setAsForm((prev) => updateASUSFormField(prev, { keySource: next }))}
                    options={[
                      { value: "pasted", label: "粘贴私钥" },
                      { value: "managed", label: "复用面板 SSH 密钥" },
                      { value: "path", label: "私钥文件路径" },
                    ]}
                  />
                )}
              </div>

              {switchingAsMode && (
                <StatusBanner tone="warning" compact>
                  {`当前正在使用「${authModeLabel(asForm.savedAuthMode)}」模式同步（已同步 ${asForm.syncedCount} 台）；填写新凭据并保存后将切换至「${authModeLabel(asForm.authMode)}」模式并清理旧凭据。`}
                </StatusBanner>
              )}

              {/* 通用地址 / 端口 / 用户名首行 */}
              {isHttpMode ? (
                <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
                  <input
                    type="text"
                    className="pp-input mono sm:col-span-8"
                    placeholder="http://10.0.0.1 或 https://10.0.0.1:8443"
                    value={asForm.host}
                    onChange={(e) => setAsForm((prev) => updateASUSFormField(prev, { host: e.target.value }))}
                  />
                  <input
                    type="text"
                    className="pp-input mono sm:col-span-4"
                    placeholder="WebUI 用户名（默认 admin）"
                    value={asForm.username}
                    onChange={(e) => setAsForm((prev) => updateASUSFormField(prev, { username: e.target.value }))}
                  />
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
                  <input
                    type="text"
                    className="pp-input mono sm:col-span-6"
                    placeholder="10.0.0.1 或 router.asus.com（支持 IPv6）"
                    value={asForm.host}
                    onChange={(e) => setAsForm((prev) => updateASUSFormField(prev, { host: e.target.value }))}
                  />
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    className="pp-input mono sm:col-span-3"
                    placeholder="端口（默认 22）"
                    value={asForm.port}
                    onChange={(e) => setAsForm((prev) => updateASUSFormField(prev, { port: e.target.value }))}
                  />
                  <input
                    type="text"
                    className="pp-input mono sm:col-span-3"
                    placeholder="用户名（默认 admin）"
                    value={asForm.username}
                    onChange={(e) => setAsForm((prev) => updateASUSFormField(prev, { username: e.target.value }))}
                  />
                </div>
              )}

              {/* 认证凭据输入区 */}
              {isKeyMode ? (
                asForm.keySource === "pasted" ? (
                  <div className="space-y-1.5">
                    <textarea
                      rows={3}
                      className="pp-input mono w-full text-xs leading-relaxed"
                      placeholder={
                        asForm.hasPrivateKey &&
                        asForm.savedAuthMode === "key" &&
                        asForm.savedKeySource === "pasted" &&
                        !asForm.clearPrivateKey
                          ? "已保存 SSH 私钥（留空保留）；如需更换请粘贴新的无口令 OpenSSH / PEM 私钥"
                          : "粘贴无口令 OpenSSH / PEM 私钥（-----BEGIN OPENSSH PRIVATE KEY----- ...）"
                      }
                      value={asForm.privateKey}
                      onChange={(e) =>
                        setAsForm((prev) => updateASUSFormField(prev, { privateKey: e.target.value }))
                      }
                    />
                    {asForm.hasPrivateKey && asForm.savedAuthMode === "key" && asForm.savedKeySource === "pasted" && (
                      <div className="flex items-center justify-between gap-2 flex-wrap text-[11px]">
                        <span className="mono" style={{ color: "var(--text-secondary)" }}>
                          {asForm.clearPrivateKey
                            ? "保存后将清空已保存的 SSH 私钥"
                            : asForm.keyFingerprint
                            ? `已保存私钥指纹：${asForm.keyFingerprint}`
                            : "已保存 SSH 私钥（留空保留）"}
                        </span>
                        <button
                          type="button"
                          className={`pg-inline-action ${asForm.clearPrivateKey ? "" : "pg-inline-action-muted"} cursor-pointer bg-transparent border-0`}
                          style={{
                            color: asForm.clearPrivateKey ? "var(--accent)" : "var(--text-secondary)",
                          }}
                          onClick={() =>
                            setAsForm((prev) =>
                              updateASUSFormField(prev, {
                                clearPrivateKey: !prev.clearPrivateKey,
                                privateKey: !prev.clearPrivateKey ? "" : prev.privateKey,
                              })
                            )
                          }
                        >
                          {asForm.clearPrivateKey ? "撤销清空" : "清空已保存私钥"}
                        </button>
                      </div>
                    )}
                  </div>
                ) : asForm.keySource === "managed" ? (
                  sshInfo?.has_managed_key ? (
                    <StatusBanner
                      tone="info"
                      compact
                      actions={
                        sshInfo.public_key ? (
                          <button
                            type="button"
                            className="pp-btn !py-1 !px-2 text-[11px]"
                            onClick={() => {
                              void copyToClipboard(sshInfo.public_key);
                              flash("ok", "已复制公钥，请粘贴至路由器「系统管理 → 系统设置 → Authorized Keys」");
                            }}
                          >
                            <Copy size={12} /> 复制公钥
                          </button>
                        ) : undefined
                      }
                    >
                      复用面板托管 SSH 密钥，请将公钥粘贴到华硕路由器「系统管理 → 系统设置 → Authorized Keys」
                      {sshInfo.fingerprint ? (
                        <span className="mono ml-1.5 opacity-90">({sshInfo.fingerprint})</span>
                      ) : null}
                    </StatusBanner>
                  ) : (
                    <StatusBanner
                      tone="warning"
                      compact
                      actions={
                        <button
                          type="button"
                          className="pp-btn !py-1 !px-2.5 text-[11px] shrink-0"
                          disabled={generatingKey}
                          onClick={() => void handleGenerateSshKey(false)}
                        >
                          {generatingKey ? <Loader2 size={12} className="animate-spin" /> : <KeyRound size={12} />}
                          立即生成托管密钥
                        </button>
                      }
                    >
                      尚未生成面板托管 SSH 密钥，可在此直接生成（0600 隔离存储）或改用「粘贴私钥」。
                    </StatusBanner>
                  )
                ) : (
                  <input
                    type="text"
                    className="pp-input mono w-full"
                    placeholder="/secrets/asus_ro_key（容器内普通文件绝对路径，禁止符号链接）"
                    value={asForm.keyPath}
                    onChange={(e) => setAsForm((prev) => updateASUSFormField(prev, { keyPath: e.target.value }))}
                  />
                )
              ) : (
                <div className="space-y-1.5">
                  <SecretInput
                    className="mono"
                    placeholder={
                      asForm.hasPassword && asForm.savedAuthMode === asForm.authMode && !asForm.clearPassword
                        ? "已保存密码（留空保留）"
                        : isHttpMode
                        ? "华硕路由器 WebUI 登录密码"
                        : "华硕路由器 SSH 登录密码"
                    }
                    value={asForm.password}
                    visible={asForm.showPassword}
                    onVisibleChange={(next) =>
                      setAsForm((prev) => updateASUSFormField(prev, { showPassword: next }))
                    }
                    showLabel="显示密码"
                    hideLabel="隐藏密码"
                    onChange={(e) => setAsForm((prev) => updateASUSFormField(prev, { password: e.target.value }))}
                  />
                  {(isHttpMode || (asForm.hasPassword && asForm.savedAuthMode === asForm.authMode)) && (
                    <div className="flex items-center justify-between gap-2 flex-wrap text-[11px]">
                      {isHttpMode ? (
                        <label
                          className="inline-flex items-center gap-1.5 text-xs cursor-pointer"
                          style={{ color: "var(--text-secondary)" }}
                        >
                          <input
                            type="checkbox"
                            checked={asForm.verifySsl}
                            onChange={(e) =>
                              setAsForm((prev) => updateASUSFormField(prev, { verifySsl: e.target.checked }))
                            }
                          />
                          <span>校验 HTTPS 证书（路由器自签名证书请保持关闭）</span>
                        </label>
                      ) : (
                        <span />
                      )}
                      {asForm.hasPassword && asForm.savedAuthMode === asForm.authMode && (
                        <button
                          type="button"
                          className={`pg-inline-action ${asForm.clearPassword ? "" : "pg-inline-action-muted"} cursor-pointer bg-transparent border-0`}
                          style={{
                            color: asForm.clearPassword ? "var(--accent)" : "var(--text-secondary)",
                          }}
                          onClick={() =>
                            setAsForm((prev) =>
                              updateASUSFormField(prev, {
                                clearPassword: !prev.clearPassword,
                                password: !prev.clearPassword ? "" : prev.password,
                                showPassword: !prev.clearPassword ? false : prev.showPassword,
                              })
                            )
                          }
                        >
                          {asForm.clearPassword ? "撤销清空密码" : "清空已保存密码"}
                        </button>
                      )}
                    </div>
                  )}
                </div>
              )}

              {/* 底部说明与主机指纹提示 */}
              <div className="flex items-center justify-between gap-2 flex-wrap text-[11px]" style={{ color: "var(--text-secondary)" }}>
                {isHttpMode ? (
                  <>
                    <span className="inline-flex items-center gap-1">
                      <Globe size={12} />
                      <span>免开 SSH 只读登录 WebUI；如遇登录锁定请等待倒计时后再试</span>
                    </span>
                    <span>优先 DUTUtil 令牌，自动兼容 3006+ 固件，不抢占管理页面会话，每 10 分钟自动刷新</span>
                  </>
                ) : (
                  <>
                    <span className="inline-flex items-center gap-1">
                      <Shield size={12} />
                      {asForm.hostKeyTrusted && asForm.hostKeyFingerprint ? (
                        <span className="mono">已信任主机指纹：{asForm.hostKeyFingerprint}</span>
                      ) : (
                        <span>首次连接自动登记 SSH 主机指纹（TOFU），后续变更将严格拦截</span>
                      )}
                    </span>
                    <span>纯 Go SSH 只读采集 ASUSWRT / Merlin / KoolShare / AiMesh 终端与租约，每 10 分钟自动刷新</span>
                  </>
                )}
              </div>

              {/* 仅在 SSH 主机指纹冲突时渐进披露重新信任勾选，并严格绑定本次冲突返回的新指纹 */}
              {!isHttpMode && asTestRes?.host_key_mismatch && asForm.mismatchFingerprint && (
                <StatusBanner tone="warning" compact>
                  <div className="space-y-1">
                    <label className="inline-flex items-center gap-2 cursor-pointer font-medium">
                      <input
                        type="checkbox"
                        checked={asForm.resetHostKey}
                        onChange={(e) =>
                          setAsForm((prev) => updateASUSFormField(prev, { resetHostKey: e.target.checked }))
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
                </StatusBanner>
              )}

              {/* 测试结果与最多 5 台示例设备预览 */}
              {asTestRes && (
                <StatusBanner compact tone={asTestRes.ok ? "good" : "critical"}>
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span>
                        {asTestRes.ok
                          ? `连接正常（${authModeLabel(asTestRes.auth_mode || asForm.authMode)}${
                              asTestRes.router_model ? ` · ${asTestRes.router_model}` : ""
                            }）：获取到 ${asTestRes.device_count} 台终端（在线 ${asTestRes.online_count} 台 · 具名 ${asTestRes.named_count} 台 · ${asTestRes.latency_ms} ms）`
                          : asTestRes.error}
                      </span>
                      {asTestRes.ok && asTestRes.sources_present && (
                        <span className="inline-flex items-center gap-1.5 text-[11px] flex-wrap">
                          {asTestRes.sources_present.nvram && <span className="px-1.5 py-0.5 rounded bg-black/10">NVRAM</span>}
                          {asTestRes.sources_present.dhcp_leases && <span className="px-1.5 py-0.5 rounded bg-black/10">DHCP 租约</span>}
                          {asTestRes.sources_present.arp && <span className="px-1.5 py-0.5 rounded bg-black/10">ARP 表</span>}
                          {asTestRes.sources_present.clientlist && <span className="px-1.5 py-0.5 rounded bg-black/10">客户端列表</span>}
                          {asTestRes.sources_present.wiredclientlist && <span className="px-1.5 py-0.5 rounded bg-black/10">有线列表</span>}
                          {asTestRes.sources_present.allwclientlist && <span className="px-1.5 py-0.5 rounded bg-black/10">无线列表</span>}
                          {asTestRes.sources_present.nmp_cl_json && <span className="px-1.5 py-0.5 rounded bg-black/10">NMP 指纹</span>}
                          {asTestRes.host_key_saved && <span className="px-1.5 py-0.5 rounded bg-black/10">已登记指纹</span>}
                        </span>
                      )}
                    </div>
                    {asTestRes.ok && asTestRes.sample_devices && asTestRes.sample_devices.length > 0 && (
                      <div className="flex items-center gap-1.5 flex-wrap pt-0.5">
                        {asTestRes.sample_devices.map((dev) => (
                          <span
                            key={dev.ip}
                            className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-[11px]"
                            style={{
                              background: "var(--surface-1)",
                              border: "1px solid var(--border)",
                              color: "var(--text-primary)",
                            }}
                          >
                            <span
                              className="w-1.5 h-1.5 rounded-full shrink-0"
                              style={{ background: dev.online ? "var(--good)" : "var(--text-secondary)" }}
                            />
                            <span className="font-medium">{dev.name || dev.ip}</span>
                            {dev.name && (
                              <span className="mono text-[10px]" style={{ color: "var(--text-secondary)" }}>
                                {dev.ip}
                              </span>
                            )}
                            {dev.network && (
                              <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                                {dev.network}
                              </span>
                            )}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </StatusBanner>
              )}
            </SubSection>
          );
        })()}

        {/* CONN_AGENTS */}
        <SubSection variant="divider" className="!space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <span className="text-xs font-semibold">Docker 容器归属探针（CONN_AGENTS）</span>
              <SourceBadge source={sources.conn_agents} />
            </div>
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
              未配置容器归属探针。点击「添加探针」可接入 Docker 宿主机上的 conn-agent 服务。
            </div>
          ) : (
            <div className="space-y-2">
              {connAgents.map((agent, idx) => (
                <div key={idx} className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    className="pp-input w-44 mono"
                    placeholder="宿主机 IP（192.168.1.50）"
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
        </SubSection>
      </SectionCard>

      {/* ==================== Card 6: Diagnostics Parameters ==================== */}
      <SectionCard
        icon={<Stethoscope size={16} />}
        title={`${gatewayDriver === "legacy_ssh" ? "7." : "6."} 节点测速与链路体检`}
        actions={
          <button
            type="button"
            className="pp-btn pp-btn-primary text-xs"
            disabled={savingDiag}
            onClick={() => void handleSaveDiag()}
          >
            {savingDiag ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
            保存测速与体检参数
          </button>
        }
      >

        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="delay-test-url" className="text-xs font-medium">节点测速 URL</label>
            <SourceBadge source={sources.delay_test_url} />
          </div>
          <input
            id="delay-test-url"
            type="text"
            inputMode="url"
            spellCheck={false}
            className="pp-input w-full mono"
            placeholder={DELAY_TEST_URL_PRESETS[0].value}
            value={delayTestUrl}
            onChange={(e) => setDelayTestUrl(e.target.value)}
            aria-describedby="delay-test-hint"
          />
          <div className="flex flex-wrap gap-2">
            {DELAY_TEST_URL_PRESETS.map(({ label, value }) => (
              <button
                key={value}
                type="button"
                className={delayTestUrl === value ? "pp-btn pp-btn-primary text-xs" : "pp-btn text-xs"}
                aria-pressed={delayTestUrl === value}
                onClick={() => setDelayTestUrl(value)}
              >
                {label}
              </button>
            ))}
          </div>
          <p id="delay-test-hint" className="text-[11px]" style={{ color: "var(--text-muted)" }}>
            保存后，代理节点测速、链路诊断和新生成的策略组立即使用此默认地址。留空恢复 Cloudflare，已发布配置需重新发布。
          </p>
        </div>

        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="direct-delay-url" className="text-xs font-medium">直连测速 URL</label>
            <SourceBadge source={sources.direct_delay_test_url} />
          </div>
          <input
            id="direct-delay-url"
            type="url"
            spellCheck={false}
            className="pp-input w-full mono"
            value={directDelayUrl}
            onChange={(e) => setDirectDelayUrl(e.target.value)}
            aria-describedby="direct-delay-hint"
          />
          <p id="direct-delay-hint" className="text-[11px]" style={{ color: "var(--text-muted)" }}>
            直连出站和当前选中直连的策略组使用此 HTTPS 地址。留空恢复默认国内探针。
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <label className="text-xs font-medium">国内对照域名</label>
              <SourceBadge source={sources.diag_domestic_domain} />
            </div>
            <input
              type="text"
              className="pp-input w-full mono"
              value={diagDomestic}
              onChange={(e) => setDiagDomestic(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <label className="text-xs font-medium">海外对照域名</label>
              <SourceBadge source={sources.diag_overseas_domain} />
            </div>
            <input
              type="text"
              className="pp-input w-full mono"
              value={diagOverseas}
              onChange={(e) => setDiagOverseas(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <label className="text-xs font-medium">DNS 探针地址（可选）</label>
              <SourceBadge source={sources.diag_dns_server} />
            </div>
            <input
              type="text"
              className="pp-input w-full mono"
              placeholder="留空自动使用当前 DNS 服务 / 系统 DNS"
              value={diagDnsServer}
              onChange={(e) => setDiagDnsServer(e.target.value)}
            />
          </div>
        </div>

        <SubSection variant="divider" className="!pt-3 !space-y-2">
          <div className="flex items-center gap-2 flex-wrap">
            <label className="text-xs font-semibold">对称回程（pbr_return）探测模式</label>
            <SourceBadge source={sources.diag_pbr_probe_enabled} />
            <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
              当前实际状态：{effectivePbr ? "已开启" : "已关闭（体检时跳过）"}
            </span>
          </div>
          <SegmentedControl
            size="sm"
            ariaLabel="对称回程探测模式"
            value={diagPbrMode}
            onChange={setDiagPbrMode}
            options={[
              { value: "auto", label: "跟随运行模式自动（推荐）" },
              { value: "on", label: "强制开启" },
              { value: "off", label: "强制关闭" },
            ]}
          />
        </SubSection>
      </SectionCard>

      <NotificationsCard key={`alerts-${raRefreshSignal}`} admin={admin} />
      {admin && <BackupRestoreCard onGoPublish={onGoPublish} onRestored={async () => {
        setRaRefreshSignal(n => n + 1);
        await Promise.all([loadAll(true), onSettingsChanged()]);
      }} />}
      {admin && (
        <SystemUpdateDrawer
          open={sysUpdateOpen}
          data={sysUpdate}
          loading={sysUpdateLoading}
          error={sysUpdateError}
          onRetry={loadSystemUpdate}
          onClose={handleCloseSystemUpdate}
          onUpdated={handleSystemUpdateUpdated}
          onKernelChanged={() => {
            void fetchKernelCapabilities(true);
            void onSettingsChanged();
          }}
        />
      )}
    </div>
  );
}
