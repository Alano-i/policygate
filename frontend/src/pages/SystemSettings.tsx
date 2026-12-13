import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Compass,
  Copy,
  KeyRound,
  Loader2,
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
import { GatewayKernelCapabilitiesCard } from "../components/GatewayKernelCapabilitiesCard";
import { GatewayOverlayPanel, type GatewayOverlayFieldsPatch } from "../components/GatewayOverlayPanel";
import { NativeGatewayStatusCard, type NativeProbeSnapshot } from "../components/NativeGatewayStatusCard";
import { useToast } from "../components/ToastProvider";
import type {
  GatewayAccessType,
  GatewayCapabilitiesResponse,
  GatewayOverlayDetectResponse,
  GatewayTestResponse,
  OverlayPreset,
  SSHTestResponse,
  TargetSingBoxVersion,
  SettingSource,
  UniFiTestResponse,
} from "../types";
import {
  controlTransport,
  gatewayStepAction,
  DEFAULT_GATEWAY_CTL_SOCKET,
  DEPLOYMENT_MODE_OPTIONS,
  GATEWAY_ACCESS_OPTIONS,
  OVERLAY_PRESET_DEFAULTS,
  RELOAD_CMD_PRESETS,
  copyToClipboard,
  extractHostFromUrl,
  isLoopbackUrl,
  sourceBadgeMeta,
} from "../utils/settingsMeta";

import { useSettingsModel } from "../components/useSettingsModel";
import { SettingsSection } from "../components/SettingsSection";
import type { SetupWizardProps } from "../components/SetupWizard";
import { SubscriptionEditor, SubscriptionLinks } from "../components/Subscriptions";
import { confirmDiscard, useRequestGate, useUnsaved } from "../components/Guards";
import { secretStatus, dnsPayload } from "../utils/settingsState";

interface SystemSettingsProps {
  wizard?: SetupWizardProps;
  onSettingsChanged: () => void | Promise<void>;
  onOpenWizard?: () => void;
}

function SourceBadge({ source }: { source?: SettingSource }) {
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


export function SystemSettings({ onSettingsChanged, onOpenWizard, wizard }: SystemSettingsProps) {
  const { flash } = useToast();
  const { sections, save, load, remove, sources, gatewayDriver, effectivePbr, sshInfo, setSshInfo, dnsInfo, unifiInfo,
    gatewaySecretSet, gatewaySecretSource, gatewayCtlTokenSet, gatewayCtlTokenFileAvail, overlaySecretSet, targetSingboxVersion, setTargetSingboxVersion,
    kernelFeatureToggles, setKernelFeatureToggles } = useSettingsModel(onSettingsChanged);
  const { password_set: aghPasswordSet = false, configured: aghConfigured, source: aghSource } = dnsInfo ?? {};
  const { has_api_key: unifiHasKey = false, configured: unifiConfigured, synced_count: unifiSyncedCount } = unifiInfo ?? {};
  const [editorKey, setEditorKey] = useState(0);
  const [showNativeAdvanced, setShowNativeAdvanced] = useState(false);
  const [probingNative, setProbingNative] = useState(false);
  const [nativeProbe, setNativeProbe] = useState<NativeProbeSnapshot | null>(null);
  const [kernelCaps, setKernelCaps] = useState<GatewayCapabilitiesResponse | null>(null);
  const [loadingKernelCaps, setLoadingKernelCaps] = useState(false);
  const [refreshingKernelCaps, setRefreshingKernelCaps] = useState(false);
  const [savingTargetVersion, setSavingTargetVersion] = useState(false);
  const [savingToggleId, setSavingToggleId] = useState<string | null>(null);
  const [testingGateway, setTestingGateway] = useState(false);
  const [gatewayTestRes, setGatewayTestRes] = useState<GatewayTestResponse | null>(null);
  const [customReloadMode, setCustomReloadMode] = useState(false);
  const [generatingKey, setGeneratingKey] = useState(false);
  const [confirmRotate, setConfirmRotate] = useState(false);
  const [testingSsh, setTestingSsh] = useState(false);
  const [sshTestRes, setSshTestRes] = useState<SSHTestResponse | null>(null);
  const [sshAuthTab, setSshAuthTab] = useState<"dropbear" | "openssh">("dropbear");
  const [testingAgh, setTestingAgh] = useState(false);
  const [deletingAgh, setDeletingAgh] = useState(false);
  const [aghTestMsg, setAghTestMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [testingUnifi, setTestingUnifi] = useState(false);
  const [deletingUnifi, setDeletingUnifi] = useState(false);
  const [unifiTestRes, setUnifiTestRes] = useState<UniFiTestResponse | null>(null);
  const { deploymentMode, subBaseUrl } = sections.basic.fields;
  const setDeploymentMode = sections.basic.field("deploymentMode");
  const setSubBaseUrl = sections.basic.field("subBaseUrl");

  const { gatewayAccessType, httpControl, gatewayCtlSocket, gatewayCtlUrl, gatewayCtlToken, clearGatewayCtlToken, gatewayApiUrl, gatewaySecret, clearGatewaySecret } = sections.gateway_ctl.fields;
  const setGatewayAccessType = sections.gateway_ctl.field("gatewayAccessType");
  const setHttpControl = sections.gateway_ctl.field("httpControl");
  const setGatewayCtlSocket = sections.gateway_ctl.field("gatewayCtlSocket");
  const setGatewayCtlUrl = sections.gateway_ctl.field("gatewayCtlUrl");
  const setGatewayCtlToken = sections.gateway_ctl.field("gatewayCtlToken");
  const setClearGatewayCtlToken = sections.gateway_ctl.field("clearGatewayCtlToken");
  const setGatewayApiUrl = sections.gateway_ctl.field("gatewayApiUrl");
  const setGatewaySecret = sections.gateway_ctl.field("gatewaySecret");
  const setClearGatewaySecret = sections.gateway_ctl.field("clearGatewaySecret");

  const { overlayPreset, tproxyPort, dnsPort, mixedPort, resetMixed, clashApiListen, cacheFilePath, overlaySecret, clearOverlaySecret } = sections.overlay.fields;
  const setOverlayPreset = sections.overlay.field("overlayPreset");
  const setTproxyPort = sections.overlay.field("tproxyPort");
  const setDnsPort = sections.overlay.field("dnsPort");
  const setMixedPort = sections.overlay.field("mixedPort");
  const setResetMixed = sections.overlay.field("resetMixed");
  const setClashApiListen = sections.overlay.field("clashApiListen");
  const setCacheFilePath = sections.overlay.field("cacheFilePath");
  const setOverlaySecret = sections.overlay.field("overlaySecret");
  const setClearOverlaySecret = sections.overlay.field("clearOverlaySecret");

  const { routerSsh, reloadCmd, localCheckUrl } = sections.ssh.fields;
  const setRouterSsh = sections.ssh.field("routerSsh");
  const setReloadCmd = sections.ssh.field("reloadCmd");
  const setLocalCheckUrl = sections.ssh.field("localCheckUrl");

  const { aghUrl, aghUsername, aghPassword, aghTimeout, clearPassword } = sections.dns.fields;
  const setAghUrl = sections.dns.field("aghUrl");
  const setAghUsername = sections.dns.field("aghUsername");
  const setAghPassword = sections.dns.field("aghPassword");
  const setAghTimeout = sections.dns.field("aghTimeout");
  const setClearPassword = sections.dns.field("clearPassword");

  const { subFetchProxy, connAgents } = sections.sub_and_probes.fields;
  const setSubFetchProxy = sections.sub_and_probes.field("subFetchProxy");
  const setConnAgents = sections.sub_and_probes.field("connAgents");

  const { unifiUrl, unifiApiKey, unifiSite, unifiVerifySsl, clearApiKey } = sections.unifi.fields;
  const setUnifiUrl = sections.unifi.field("unifiUrl");
  const setUnifiApiKey = sections.unifi.field("unifiApiKey");
  const setUnifiSite = sections.unifi.field("unifiSite");
  const setUnifiVerifySsl = sections.unifi.field("unifiVerifySsl");
  const setClearApiKey = sections.unifi.field("clearApiKey");

  const { diagDomestic, diagOverseas, diagDnsServer, diagPbrMode } = sections.diagnostics.fields;
  const setDiagDomestic = sections.diagnostics.field("diagDomestic");
  const setDiagOverseas = sections.diagnostics.field("diagOverseas");
  const setDiagDnsServer = sections.diagnostics.field("diagDnsServer");
  const setDiagPbrMode = sections.diagnostics.field("diagPbrMode");

  const kernelQuery = useRequestGate();
  const kernelWrite = useRequestGate();
  const nativeQuery = useRequestGate();
  useEffect(() => {
    nativeQuery.cancel();
    setNativeProbe(null);
    setProbingNative(false);
  }, [nativeQuery, gatewayAccessType, httpControl, gatewayCtlUrl, gatewayCtlSocket, gatewayCtlToken, clearGatewayCtlToken]);
  const fetchKernelCapabilities = useCallback(async (refresh = false) => {
    const request = kernelQuery.begin(refresh ? "probe" : "cached");
    if (refresh) {
      setRefreshingKernelCaps(true);
    } else {
      setLoadingKernelCaps(true);
    }
    try {
      const caps = await api.getGatewayCapabilities(refresh, request.signal);
      if (request.current()) {
        setKernelCaps(caps);
        return true;
      }
    } catch (ex) {
      if (!request.current()) return;
      setKernelCaps(null);
      if (refresh) {
        flash("error", `刷新内核能力矩阵失败：${ex instanceof Error ? ex.message : String(ex)}`);
      }
    } finally {
      if (request.current()) {
        setLoadingKernelCaps(false);
        setRefreshingKernelCaps(false);
      }
    }
  }, [flash, kernelQuery]);

  const gatewayHost = useMemo(() => extractHostFromUrl(gatewayApiUrl), [gatewayApiUrl]);
  const loopbackHint = useMemo(() => isLoopbackUrl(subBaseUrl), [subBaseUrl]);

  // ---------------- Handlers ----------------

  const handleSelectGatewayAccess = (nextAccess: GatewayAccessType) => {
    if (gatewayAccessType === nextAccess) return;
    const previous = sections.gateway_ctl.saved;
    if (gatewayAccessType === "native_gateway" && previous &&
        (controlChanged || gatewayCtlToken || clearGatewayCtlToken)) {
      if (!window.confirm("切换驱动会放弃未保存的原生控制口修改，继续？")) return;
      setHttpControl(previous.httpControl);
      setGatewayCtlSocket(previous.gatewayCtlSocket);
      setGatewayCtlUrl(previous.gatewayCtlUrl);
      setGatewayCtlToken("");
      setClearGatewayCtlToken(false);
    }
    setGatewayAccessType(nextAccess);
    const defaults = OVERLAY_PRESET_DEFAULTS[nextAccess];
    if (sections.overlay.saved && !sections.overlay.error && !sections.overlay.saving &&
        window.confirm("同时使用“" + defaults.label + "”的模板预设？将替换未保存的监听端口和缓存路径。")) {
      handleSelectOverlayPreset(nextAccess);
    }
    setGatewayTestRes(null);
    setNativeProbe(null);
    if (nextAccess !== "native_gateway" && !sections.ssh.dirty && sections.ssh.saved &&
        !sections.ssh.error && !sections.ssh.saving && !routerSsh) {
      setReloadCmd(RELOAD_CMD_PRESETS[nextAccess === "linux_singbox" ? 2 : 0].value);
      setCustomReloadMode(false);
    }
    if (nextAccess === "openwrt_momo") {
      setSshAuthTab("dropbear");
    } else if (nextAccess === "linux_singbox") {
      setSshAuthTab("openssh");
    }
  };

  useEffect(() => {
    if (sections.gateway_ctl.saved) void fetchKernelCapabilities();
  }, [sections.gateway_ctl.saved, sections.basic.saved, fetchKernelCapabilities]);

  const handleRefreshKernelCapabilities = async () => {
    if (!await fetchKernelCapabilities(true)) return;
    try { await onSettingsChanged(); } catch { flash("warn", "状态刷新失败"); }
  };

  const saveKernel = async (change: { version: TargetSingBoxVersion } | { id: string; enabled: boolean }) => {
    if (savingTargetVersion || savingToggleId || refreshingKernelCaps || loadingKernelCaps) return;
    const ticket = kernelWrite.begin("version" in change ? "version" : change.id);
    setSavingTargetVersion("version" in change);
    setSavingToggleId("id" in change ? change.id : null);
    try {
      const updated = await api.updateRuntimeSettings("version" in change ?
        { target_singbox_version: change.version } : { kernel_feature_toggles: { [change.id]: change.enabled } });
      if (!ticket.current()) return;
      if ("version" in change) setTargetSingboxVersion(updated.target_singbox_version || change.version);
      else setKernelFeatureToggles(prev => ({ ...prev, [change.id]: updated.kernel_feature_toggles?.[change.id] ?? change.enabled }));
      const [caps, status] = await Promise.allSettled([fetchKernelCapabilities(), Promise.resolve().then(onSettingsChanged)]);
      if (!ticket.current()) return;
      if (caps.status === "fulfilled" && caps.value && status.status === "fulfilled") flash("ok", "内核设置已保存，下次发布生效");
      else flash("warn", "已保存，但状态刷新失败");
    } catch (ex) {
      if (ticket.current()) flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (ticket.current()) {
        setSavingToggleId(null);
        setSavingTargetVersion(false);
      }
    }
  };

  const handleNativeProbe = async () => {
    const ticket = nativeQuery.begin("control");
    setProbingNative(true);
    setNativeProbe(null);
    try {
      const result = await api.testGatewayConnection({
        gateway_driver: "native_agent", ...controlTransport(httpControl, gatewayCtlSocket, gatewayCtlUrl),
        gateway_ctl_token: gatewayCtlToken || undefined, use_saved_ctl_token: !gatewayCtlToken && !clearGatewayCtlToken,
      });
      if (!ticket.current()) return;
      setNativeProbe({ checkedAt: new Date().toLocaleTimeString(), ok: result.ok, error: result.error || undefined, singboxVersion: result.singbox_version || undefined,
        singboxTags: result.singbox_tags, capabilities: result.capabilities || {}, latencyMs: result.latency_ms,
        networkMode: result.network_mode, proxyEngine: result.proxy_engine, health: result.health, lkgAvailable: result.lkg_available });
      flash(result.ok ? "ok" : "error", result.ok ? "控制口连接正常" : result.error || "控制口连接失败");
    } catch (err) { if (ticket.current()) flash("error", err instanceof Error ? err.message : "测试失败"); }
    finally { if (ticket.current()) setProbingNative(false); }
  };

  const startNativeDetection = () => {
    const ticket = nativeQuery.begin("overlay");
    setProbingNative(false);
    return (res: GatewayOverlayDetectResponse) => {
      if (!ticket.current() || !res.ok) return;
      setNativeProbe({
        checkedAt: new Date().toLocaleTimeString(), ok: true,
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
  };

  const clashProbe = useRequestGate();
  useEffect(() => {
    clashProbe.cancel();
    setTestingGateway(false);
    setGatewayTestRes(null);
  }, [clashProbe, gatewayApiUrl, gatewaySecret, clearGatewaySecret, gatewayAccessType]);

  const handleTestGateway = async () => {
    if (!gatewayApiUrl.trim()) {
      flash("warn", "请先填写代理网关 Clash API 地址");
      return;
    }
    const ticket = clashProbe.begin("clash");
    setTestingGateway(true);
    setGatewayTestRes(null);
    try {
      const res = await api.testGatewayConnection({
        url: gatewayApiUrl.trim(),
        secret: gatewaySecret || undefined,
        use_saved_secret: !clearGatewaySecret && !gatewaySecret,
      });
      if (!ticket.current()) return;
      setGatewayTestRes(res);
      if (res.ok) {
        flash("ok", `网关连接成功：${res.version}（${res.latency_ms} ms）`);
        await fetchKernelCapabilities();
      } else {
        flash("error", res.error || "网关连接测试失败");
      }
    } catch (ex) {
      if (ticket.current()) flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (ticket.current()) setTestingGateway(false);
    }
  };

  const handleSelectOverlayPreset = (preset: Exclude<OverlayPreset, "custom">) => {
    setOverlayPreset(preset);
    const def = OVERLAY_PRESET_DEFAULTS[preset];
    setTproxyPort(String(def.tproxy_port));
    setDnsPort(String(def.dns_port));
    setMixedPort(String(def.mixed_port));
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
        await fetchKernelCapabilities();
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
        timeout_seconds: dnsPayload(sections.dns.fields).timeout_seconds,
        use_saved_password: !clearPassword && !aghPassword && aghPasswordSet,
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
        use_saved_key: !clearApiKey && !unifiApiKey && unifiHasKey,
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


  const handleCopy = async (text: string, label: string) => {
    try { await copyToClipboard(text); flash("ok", "已复制" + label); }
    catch { flash("error", "复制失败，请检查剪贴板权限"); }
  };
  async function removeConnection(key: "dns" | "unifi") {
    const pending = key === "dns" ? setDeletingAgh : setDeletingUnifi;
    pending(true);
    try { await remove(key); } catch (err) { flash("error", err instanceof Error ? err.message : "删除失败"); }
    finally { pending(false); }
  }
  useEffect(() => {
    const cmd = sections.ssh.saved?.reloadCmd;
    if (cmd) setCustomReloadMode(!RELOAD_CMD_PRESETS.some(p => p.value === cmd));
  }, [sections.ssh.saved]);

  type SectionKey = keyof typeof sections;
  const [step, setStep] = useState(0);
  const [visitedLinks, setVisitedLinks] = useState(!wizard);
  const [linksOpen, setLinksOpen] = useState(Boolean(wizard));
  const [steps, setSteps] = useState<Record<number, string>>({});
  const [advancing, setAdvancing] = useState(false);
  const [subscription, setSubscription] = useState({ dirty: false, busy: false, saved: false });
  const [gatewayHostInput, setGatewayHostInput] = useState("");
  const savedAccess = sections.gateway_ctl.saved;
  const controlChanged = !!savedAccess && (httpControl !== savedAccess.httpControl || (httpControl
    ? gatewayCtlUrl.trim() !== savedAccess.gatewayCtlUrl
    : gatewayCtlSocket.trim() !== savedAccess.gatewayCtlSocket));
  const panelAddressChanged = !!savedAccess && gatewayApiUrl.trim() !== savedAccess.gatewayApiUrl;
  const clientOnly = deploymentMode === "client_only";
  const native = gatewayDriver === "native_agent";
  const groups: SectionKey[][] = [
    ["basic"], clientOnly ? [] : native ? ["gateway_ctl", "overlay"] : ["gateway_ctl", "overlay", "ssh"],
    ["dns", "sub_and_probes", "unifi"], [],
  ];
  const busy = advancing || subscription.busy || Object.values(sections).some(s => s.saving) ||
    savingTargetVersion || !!savingToggleId || deletingAgh || deletingUnifi || generatingKey;
  useUnsaved(false, busy);
  const dirty = subscription.dirty || Object.values(sections).some(s => s.dirty);
  const status = (idx: number) => {
    const group = groups[idx];
    if ((idx === 3 && subscription.dirty) || group.some(k => sections[k].dirty)) return "待保存";
    if (idx === 1 && clientOnly) return "已跳过";
    if (idx === 3 && subscription.saved) return "已保存";
    if (group.some(k => sections[k].error)) return "未填写";
    if (group.some(k => sections[k].saveError)) return "待保存";
    if (group.some(k => sections[k].completed)) return "已保存";
    if (steps[idx]) return steps[idx];
    if (wizard?.reopenMode && group.length && group.every(k => sections[k].saved) &&
        (idx === 0 || (idx === 1 && (native || routerSsh || gatewayApiUrl)) ||
          (idx === 2 && (aghConfigured || unifiConfigured || connAgents.length || subFetchProxy)))) return "已保存";
    return "未填写";
  };
  const markStep = (value: string) => setSteps(previous => ({ ...previous, [step]: value }));
  function goTo(next: number, check = true) {
    if (next === step) return;
    if (check && (busy || (status(step) === "待保存" && !window.confirm("本步尚未保存，暂存输入并切换步骤？")))) return;
    setStep(next);
    if (next === 3) setVisitedLinks(true);
    window.scrollTo(0, 0);
  }
  async function finish(skip: boolean) {
    if (!wizard || busy || (dirty && !confirmDiscard())) return;
    if (skip && wizard.reopenMode) { wizard.onCancel?.(); return; }
    setAdvancing(true);
    try {
      await api.completeSetup();
      try { await wizard.onCompleted(); } catch { flash("warn", "已保存，但状态刷新失败"); }
    } catch (err) {
      flash("error", err instanceof Error ? err.message : "完成向导失败");
    } finally { setAdvancing(false); }
  }
  async function advance() {
    if (busy) return;
    if (step === 3) return finish(false);
    const group = groups[step];
    const required = (key: SectionKey) => {
      if (sections[key].dirty) return true;
      if (sections[key].completed) return false;
      if (key === "basic") return true;
      if (key === "gateway_ctl" || key === "overlay") {
        return gatewayStepAction(gatewayAccessType, !!(routerSsh.trim() || gatewayApiUrl.trim()),
          sections.overlay.dirty, sections.gateway_ctl.dirty) === "overlay";
      }
      return false;
    };
    const targets = group.filter(required);
    if (group.some(key => sections[key].error)) {
      flash("warn", "有配置读取失败，请重试或跳过本步");
      return;
    }
    setAdvancing(true);
    try {
      let success = true;
      for (const key of targets) {
        if (!await save[key]()) success = false;
      }
      if (success) {
        markStep(targets.length || group.some(k => sections[k].completed) ? "已保存" : "已跳过");
        goTo(step + 1, false);
      }
    } finally { setAdvancing(false); }
  }
  function applyHost() {
    const host = extractHostFromUrl(gatewayHostInput) || gatewayHostInput.trim();
    if (!host || !sections.ssh.saved || sections.ssh.error) return;
    const address = host.includes(":") && !host.startsWith("[") ? "[" + host + "]" : host;
    const apiUrl = "http://" + address + ":" + (clashApiListen.match(/:(\d+)$/)?.[1] || "9095");
    if (!window.confirm("将替换 Clash API 地址和 SSH 目标为 " + apiUrl + "、root@" + address + "，继续？")) return;
    setGatewayApiUrl(apiUrl);
    setRouterSsh("root@" + address);
  }
  const visible = (index: number) => !wizard || step === index;
  return (
    <div className="pp-settings space-y-5">
      {wizard ? <>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h1 className="font-semibold text-lg">初始化向导</h1>
          <div className="flex gap-2">
            <button className="pp-btn" disabled={busy} onClick={() => finish(true)}>{wizard.reopenMode ? "返回设置" : "跳过向导"}</button>
            {wizard.onLogout && <button className="pp-btn" disabled={wizard.logoutBusy || busy} onClick={wizard.onLogout}>
              {wizard.logoutBusy ? "正在退出…" : "退出登录"}</button>}
          </div>
        </div>
        <nav aria-label="设置步骤" className="grid grid-cols-2 sm:grid-cols-4 gap-2">
          {["基础", "网关", "DNS 与集成", "订阅与指引"].map((label, i) =>
            <button key={label} className={"pp-btn flex-col " + (i === step ? "pp-btn-primary" : "")}
              aria-current={i === step ? "step" : undefined} disabled={busy} onClick={() => goTo(i)}>
              {i + 1}. {label}<span className="text-xs">{status(i)}</span>
            </button>)}
        </nav>
        {step === 1 && clientOnly && <p>仅订阅模式无需配置网关，可直接进入下一步。</p>}
      </> : <>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-lg font-semibold">系统设置</h2>
          <div className="flex flex-wrap gap-2">
            <button className="pp-btn pp-btn-sm" disabled={busy} onClick={() => {
              if (!dirty || confirmDiscard()) { if (dirty) setEditorKey(k => k + 1); load(); }
            }}><RefreshCw size={13}/> 刷新状态</button>
            <button className="pp-btn pp-btn-sm" onClick={onOpenWizard}><Wand2 size={13}/> 重新打开向导</button>
          </div>
        </div>
        <nav className="flex flex-wrap gap-2" aria-label="设置分区">
          {Object.entries({ basic: "基础", gateway_ctl: "网关", dns: "DNS", sub_and_probes: "订阅与集成", diagnostics: "诊断" })
            .map(([key, name]) => <a key={key} className="pp-btn pp-btn-sm" href={"#" + key}>{name}</a>)}
        </nav>
      </>}
      <fieldset className="space-y-5 min-w-0" disabled={advancing || deletingAgh || deletingUnifi}>
      {visible(0) && <SettingsSection id="basic" section={sections.basic} retry={() => load("basic")}
        summary={DEPLOYMENT_MODE_OPTIONS.find(o => o.id === sections.basic.saved?.deploymentMode)?.title || ""}>
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2">
            <Compass size={16} style={{ color: "var(--accent)" }} />
            <h3 className="text-sm font-semibold m-0">基础与运行模式</h3>
            <SourceBadge source={sources.deployment_mode} />
          </div>
          <button
            type="button"
            className="pp-btn pp-btn-sm pp-btn-primary"
            disabled={sections.basic.saving}
            onClick={() => void save.basic()}
          >
            {sections.basic.saving ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
            保存基础设置
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {DEPLOYMENT_MODE_OPTIONS.map((opt) => {
            const active = deploymentMode === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => setDeploymentMode(opt.id)}
                className="rounded-xl p-3.5 text-left cursor-pointer transition space-y-1.5"
                style={{
                  background: active ? "var(--accent-soft)" : "var(--surface-2)",
                  border: `1.5px solid ${active ? "var(--accent)" : "var(--border)"}`,
                }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold">{opt.title}</span>
                  <span
                    className="text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0"
                    style={{
                      background: active ? "var(--primary-fill)" : "var(--chip)",
                      color: active ? "#ffffff" : "var(--text-secondary)",
                    }}
                  >
                    {opt.badge}
                  </span>
                </div>
                <p className="text-[11px] m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                  {opt.summary}
                </p>
              </button>
            );
          })}
        </div>

        <div className="space-y-1.5 pt-2" style={{ borderTop: "1px solid var(--grid)" }}>
          <div className="flex items-center gap-2">
            <label htmlFor="system-settings-subBaseUrl" className="text-xs font-semibold">面板对外访问地址（SUB_BASE_URL）</label>
            <SourceBadge source={sources.sub_base_url} />
          </div>
          <input id="system-settings-subBaseUrl"
            type="text"
            className="pp-input w-full mono"
            placeholder="http://192.0.2.50:8080"
            value={subBaseUrl}
            onChange={(e) => setSubBaseUrl(e.target.value)}
          />
          {loopbackHint && (
            <div
              className="rounded-lg px-3 py-2 text-xs flex items-start gap-2"
              style={{
                background: "var(--warning-soft)",
                color: "var(--warning-ink)",
                border: "1px solid var(--warning)",
              }}
            >
              <AlertTriangle size={14} className="shrink-0 mt-0.5" />
              <span>
                检测到回环地址（localhost / 127.0.0.1），局域网设备与网关将无法直接拉取订阅，建议修改为宿主机局域网 IP。
              </span>
            </div>
          )}
        </div>
      </SettingsSection>}

      {visible(1) && (!wizard || !clientOnly) && <SettingsSection id="gateway_ctl" section={sections.gateway_ctl} retry={() => load("gateway_ctl")}
        summary={GATEWAY_ACCESS_OPTIONS.find(o => o.id === sections.gateway_ctl.saved?.gatewayAccessType)?.title || ""}>
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2 flex-wrap">
            <Server size={16} style={{ color: "var(--accent)" }} />
            <h3 className="text-sm font-semibold m-0">代理网关与模板</h3>
            <SourceBadge source={sources.gateway_driver} />
            {deploymentMode === "client_only" && (
              <span className="pp-chip text-[11px]" style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}>
                当前为纯客户端模式（网关暂未激活）
              </span>
            )}
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            {gatewayDriver === "native_agent" && (
              <button
                type="button"
                className="pp-btn pp-btn-sm"
                disabled={probingNative || !(httpControl ? gatewayCtlUrl : gatewayCtlSocket).trim()}
                onClick={() => void handleNativeProbe()}
              >
                {probingNative ? <Loader2 size={13} className="animate-spin" /> : <Radar size={13} />}
                测试控制口
              </button>
            )}
            <button
              type="button"
              className="pp-btn pp-btn-sm"
              disabled={testingGateway || !gatewayApiUrl.trim()}
              onClick={() => void handleTestGateway()}
            >
              {testingGateway ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
              测试 Clash API
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-sm pp-btn-primary"
              disabled={sections.gateway_ctl.saving}
              onClick={() => void save.gateway_ctl()}
            >
              {sections.gateway_ctl.saving ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
              保存网关设置
            </button>
          </div>
        </div>

        {/* Unified Dual-Driver & Client-Only Kernel Capability Matrix Card */}
        <GatewayKernelCapabilitiesCard
          snapshot={kernelCaps}
          loading={loadingKernelCaps}
          refreshing={refreshingKernelCaps}
          savingOverride={savingTargetVersion}
          savingToggleId={savingToggleId}
          targetVersion={targetSingboxVersion}
          featureToggles={kernelFeatureToggles}
          onRefresh={handleRefreshKernelCapabilities}
          onChangeTargetVersion={version => saveKernel({ version })}
          onToggleFeature={(id, enabled) => saveKernel({ id, enabled })}
        />

        {/* 3-in-1 Gateway Access Mode Cards (1:1 parity with Setup Wizard Step 2) */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {GATEWAY_ACCESS_OPTIONS.map((opt) => {
            const active = gatewayAccessType === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => handleSelectGatewayAccess(opt.id)}
                className="rounded-xl p-3.5 text-left cursor-pointer transition space-y-1.5"
                style={{
                  background: active ? "var(--accent-soft)" : "var(--surface-2)",
                  border: `1.5px solid ${active ? "var(--accent)" : "var(--border)"}`,
                }}
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className="text-xs font-semibold"
                    style={{ color: active ? "var(--accent)" : "var(--text-primary)" }}
                  >
                    {opt.title}
                  </span>
                  <span
                    className="text-[10px] px-1.5 py-0.5 rounded font-semibold shrink-0"
                    style={{
                      background: active ? "var(--primary-fill)" : "var(--chip)",
                      color: active ? "#ffffff" : "var(--text-secondary)",
                    }}
                  >
                    {opt.badge}
                  </span>
                </div>
                <p className="text-[11px] m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                  {opt.summary}
                </p>
              </button>
            );
          })}
        </div>


        {!native && <div className="flex flex-wrap gap-2">
          <label className="text-xs">网关主机地址<input className="pp-input w-full" value={gatewayHostInput}
            onChange={e => setGatewayHostInput(e.target.value)}/></label>
          <button className="pp-btn" disabled={!gatewayHostInput.trim() || !sections.ssh.saved || sections.ssh.saving}
            onClick={applyHost}>填入 Clash API 与 SSH 目标</button>
        </div>}
        {gatewayDriver === "native_agent" && (
          <div
            className="rounded-xl p-3.5 space-y-3"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
          >
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="text-xs font-semibold flex items-center gap-1.5">
                <Radar size={14} style={{ color: "var(--accent)" }} />
                内置原生控制口（免 SSH · 默认同机 UDS 零配置）
              </div>
              <div className="flex items-center gap-2 text-[11px] mono" style={{ color: "var(--text-muted)" }}>
                <span>
                  {httpControl
                    ? `跨机 HTTP：${gatewayCtlUrl.trim()}`
                    : `同机 UDS：${gatewayCtlSocket || DEFAULT_GATEWAY_CTL_SOCKET}`}
                </span>
                {!httpControl && gatewayCtlTokenFileAvail && !gatewayCtlTokenSet && (
                  <span className="pp-chip text-[10px]" style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}>
                    已挂载密钥文件
                  </span>
                )}
              </div>
            </div>

            <label className="flex items-center gap-2 text-xs">
              控制口连接方式
              <select className="pp-input" value={httpControl ? "http" : "uds"}
                onChange={(event) => {
                  const http = event.target.value === "http";
                  setHttpControl(http);
                  setNativeProbe(null);
                  if (!http && !gatewayCtlSocket) setGatewayCtlSocket(DEFAULT_GATEWAY_CTL_SOCKET);
                  setShowNativeAdvanced(true);
                }}>
                <option value="uds">同机 UDS</option>
                <option value="http">跨机 HTTP</option>
              </select>
            </label>
            {nativeProbe && <NativeGatewayStatusCard snapshot={nativeProbe} />}

            <div>
              <button
                type="button"
                className="inline-flex items-center gap-1.5 text-xs font-medium cursor-pointer py-1 px-0 bg-transparent border-0"
                style={{ color: "var(--text-secondary)" }}
                aria-expanded={showNativeAdvanced}
                onClick={() => setShowNativeAdvanced((v) => !v)}
              >
                {showNativeAdvanced ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                高级控制口参数（自定义 Socket / 跨机 URL 与 Bearer Token）
              </button>

              {showNativeAdvanced && (
                <div className="mt-2.5 pt-2.5 space-y-3" style={{ borderTop: "1px solid var(--grid)" }}>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <label htmlFor="system-settings-gatewayCtlSocket" className="text-xs font-medium">Unix Socket 路径（GATEWAY_CTL_SOCKET）</label>
                        <SourceBadge source={sources.gateway_ctl_socket} />
                      </div>
                      <input id="system-settings-gatewayCtlSocket"
                        type="text"
                        className="pp-input w-full mono"
                        placeholder={DEFAULT_GATEWAY_CTL_SOCKET}
                        disabled={httpControl} value={gatewayCtlSocket}
                        onChange={(e) => setGatewayCtlSocket(e.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <label htmlFor="system-settings-gatewayCtlUrl" className="text-xs font-medium">跨机控制口地址（GATEWAY_CTL_URL）</label>
                        <SourceBadge source={sources.gateway_ctl_url} />
                      </div>
                      <input id="system-settings-gatewayCtlUrl"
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
                      <label htmlFor="system-settings-gatewayCtlToken" className="text-xs font-medium">控制口 Bearer Token（GATEWAY_CTL_TOKEN）</label>
                      <SourceBadge source={sources.gateway_ctl_token} />
                      <span>{secretStatus(gatewayCtlToken, clearGatewayCtlToken || (controlChanged && gatewayCtlTokenSet && !gatewayCtlToken), gatewayCtlTokenSet, !httpControl && gatewayCtlTokenFileAvail)}</span>
                      {!httpControl && gatewayCtlTokenFileAvail && !gatewayCtlTokenSet && (
                        <span className="text-[11px]" style={{ color: "var(--good-ink)" }}>
                          可回退至文件
                        </span>
                      )}
                    </div>
                    <input id="system-settings-gatewayCtlToken"
                      type="password"
                      className="pp-input w-full mono"
                      placeholder={
                        gatewayCtlTokenSet
                          ? "已保存（输入新密钥可覆盖）"
                          : !httpControl && gatewayCtlTokenFileAvail
                          ? "留空自动回退读取同机 /run/secrets/gateway-ctl/token"
                          : "跨机控制口令牌，同机挂载文件时可留空"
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
                        清空控制口密钥{!httpControl && gatewayCtlTokenFileAvail && "（回退至挂载文件）"}
                      </label>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <label htmlFor="system-settings-gatewayApiUrl" className="text-xs font-medium">网关 Clash API 地址</label>
              <SourceBadge source={sources.gateway_api_url} />
            </div>
            <input id="system-settings-gatewayApiUrl"
              type="text"
              className="pp-input w-full mono"
              placeholder="http://192.0.2.2:9095"
              value={gatewayApiUrl}
              onChange={(e) => setGatewayApiUrl(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <label htmlFor="system-settings-gatewaySecret" className="text-xs font-medium">Clash API 密钥</label>
              <SourceBadge source={gatewaySecretSource} />
              <span>{secretStatus(gatewaySecret, clearGatewaySecret || (panelAddressChanged && gatewaySecretSet && !gatewaySecret), gatewaySecretSet && gatewaySecretSource !== "overlay", gatewaySecretSource === "overlay")}</span>
            </div>
            <input id="system-settings-gatewaySecret"
              type="password"
              className="pp-input w-full mono"
              placeholder={gatewaySecretSet ? "已保存（输入新密钥可覆盖）" : "留空表示无鉴权"}
              value={gatewaySecret}
              onChange={(e) => {
                setGatewaySecret(e.target.value);
                if (e.target.value) setClearGatewaySecret(false);
              }}
            />
          </div>
        </div>

        {native && controlChanged && gatewayCtlTokenSet && !gatewayCtlToken && (
          <p className="pp-notice">控制口地址已修改。原令牌会在保存时清空，请按需填写新令牌。</p>
        )}
        {panelAddressChanged && gatewaySecretSet && !gatewaySecret && (
          <p className="pp-notice">Clash API 地址已修改。原面板密钥会在保存时清空，请按需填写新密钥。</p>
        )}
        {gatewaySecretSet && (
          <label className="inline-flex items-center gap-1.5 text-xs cursor-pointer" style={{ color: "var(--text-secondary)" }}>
            <input
              type="checkbox"
              checked={clearGatewaySecret}
              onChange={(e) => {
                setClearGatewaySecret(e.target.checked);
                if (e.target.checked) setGatewaySecret("");
              }}
            />
            仅清空面板 Clash API 密钥
          </label>
        )}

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
              ? `连通正常：${gatewayTestRes.version}（耗时 ${gatewayTestRes.latency_ms} ms）`
              : gatewayTestRes.error}
          </div>
        )}

      </SettingsSection>}

      {visible(1) && (!wizard || !clientOnly) && <SettingsSection id="overlay" section={sections.overlay} retry={() => load("overlay")}
        summary={(sections.overlay.saved?.overlayPreset || "") + " · 模板文件"} publish>

        <div className="flex items-center flex-wrap gap-3 text-xs">
          <label>模板 Clash API 密钥 · {secretStatus(overlaySecret, clearOverlaySecret, overlaySecretSet)}
            <input className="pp-input w-full" type="password" autoComplete="new-password" value={overlaySecret}
              onChange={e => { setOverlaySecret(e.target.value); setClearOverlaySecret(false); }} />
          </label>
          {overlaySecretSet && <label><input type="checkbox" checked={clearOverlaySecret} onChange={e => {
            setClearOverlaySecret(e.target.checked); setOverlaySecret("");
          }}/> 清空模板密钥</label>}
          <span>{gatewaySecretSource === "overlay" || gatewaySecretSource === "default"
            ? "面板未单独配置密钥，当前沿用模板密钥。"
            : "模板修改不会更新面板密钥，请分别保存。"}</span>
        </div>
        <GatewayOverlayPanel
          title="sing-box 网关模板参数"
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
          savingOverlay={sections.overlay.saving}
          overlaySecretSet={overlaySecretSet}
          showSecretBadge={false}
          onSelectPreset={handleSelectOverlayPreset}
          onFieldsChange={handleOverlayFieldsChange}
          startNativeDetection={startNativeDetection}
          onSaveOverlay={() => void save.overlay()}
        />
      </SettingsSection>}

      {visible(1) && (!wizard || !clientOnly) && !native && <SettingsSection id="ssh" section={sections.ssh} retry={() => load("ssh")}
        summary={sections.ssh.saved?.routerSsh || "未配置"}>
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2">
            <Terminal size={16} style={{ color: "var(--accent)" }} />
            <h3 className="text-sm font-semibold m-0">网关 SSH 与密钥管理</h3>
            {sshInfo && (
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
            )}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              className="pp-btn pp-btn-sm"
              disabled={testingSsh || !routerSsh.trim()}
              onClick={() => void handleTestSsh()}
            >
              {testingSsh ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
              测试 SSH 并更新 known_hosts
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-sm pp-btn-primary"
              disabled={sections.ssh.saving}
              onClick={() => void save.ssh()}
            >
              {sections.ssh.saving ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
              保存 SSH 设置
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <label htmlFor="system-settings-routerSsh" className="text-xs font-medium">SSH 目标（ROUTER_SSH）</label>
              <SourceBadge source={sources.router_ssh} />
            </div>
            <input id="system-settings-routerSsh"
              type="text"
              className="pp-input w-full mono"
              placeholder={gatewayHost ? `root@${gatewayHost}` : "root@192.0.2.2"}
              value={routerSsh}
              onChange={(e) => setRouterSsh(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <label htmlFor="system-settings-customReloadMode" className="text-xs font-medium">重载命令预设</label>
              <SourceBadge source={sources.gateway_reload_cmd} />
            </div>
            <select id="system-settings-customReloadMode"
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
              <label htmlFor="system-settings-localCheckUrl" className="text-xs font-medium">网关本地健康检查地址</label>
              <SourceBadge source={sources.gateway_local_check_url} />
            </div>
            <input id="system-settings-localCheckUrl"
              type="text"
              className="pp-input w-full mono"
              value={localCheckUrl}
              onChange={(e) => setLocalCheckUrl(e.target.value)}
            />
          </div>
        </div>

        {customReloadMode && (
          <div className="space-y-1">
            <label htmlFor="system-settings-reloadCmd" className="block text-xs font-medium">自定义重载命令（GATEWAY_RELOAD_CMD）</label>
            <input id="system-settings-reloadCmd"
              type="text"
              className="pp-input w-full mono"
              placeholder="例如 /usr/local/bin/custom-reload.sh"
              value={reloadCmd}
              onChange={(e) => setReloadCmd(e.target.value)}
            />
          </div>
        )}

        {/* Key Management Box */}
        <div
          className="rounded-xl p-3.5 space-y-3"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
        >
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
                  className="pp-btn pp-btn-sm"
                  disabled={generatingKey}
                  onClick={() => void handleGenerateSshKey(false)}
                >
                  {generatingKey ? <Loader2 size={13} className="animate-spin" /> : <KeyRound size={13} />}
                  一键生成 SSH 密钥
                </button>
              ) : confirmRotate ? (
                <div className="flex items-center gap-1.5">
                  <span className="text-xs" style={{ color: "var(--warning-ink)" }}>
                    确认轮换？旧密钥将失效
                  </span>
                  <button
                    type="button"
                    className="pp-btn pp-btn-sm pp-btn-danger"
                    disabled={generatingKey}
                    onClick={() => void handleGenerateSshKey(true)}
                  >
                    确认轮换
                  </button>
                  <button
                    type="button"
                    className="pp-btn pp-btn-sm"
                    onClick={() => setConfirmRotate(false)}
                  >
                    取消
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  className="pp-btn pp-btn-sm"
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
                <span style={{ color: "var(--text-secondary)" }}>一键复制网关公钥写入命令：</span>
                <div className="inline-flex items-center gap-1">
                  <button
                    type="button"
                    className="px-2 py-0.5 rounded text-[11px] cursor-pointer"
                    style={{
                      background: sshAuthTab === "dropbear" ? "var(--accent-soft)" : "var(--surface-1)",
                      color: sshAuthTab === "dropbear" ? "var(--accent)" : "var(--text-secondary)",
                    }}
                    onClick={() => setSshAuthTab("dropbear")}
                  >
                    OpenWrt Dropbear
                  </button>
                  <button
                    type="button"
                    className="px-2 py-0.5 rounded text-[11px] cursor-pointer"
                    style={{
                      background: sshAuthTab === "openssh" ? "var(--accent-soft)" : "var(--surface-1)",
                      color: sshAuthTab === "openssh" ? "var(--accent)" : "var(--text-secondary)",
                    }}
                    onClick={() => setSshAuthTab("openssh")}
                  >
                    通用 OpenSSH
                  </button>
                  <button
                    type="button"
                    className="pp-btn pp-btn-sm"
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
                  className="pp-btn pp-btn-sm shrink-0"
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
            <div
              className="rounded-lg px-3 py-2 text-xs"
              style={{
                background: sshTestRes.ok ? "var(--good-soft)" : "var(--critical-soft)",
                color: sshTestRes.ok ? "var(--good-ink)" : "var(--critical-ink)",
                border: `1px solid ${sshTestRes.ok ? "var(--good)" : "var(--critical)"}`,
              }}
            >
              {sshTestRes.ok
                ? `SSH 连通正常（${sshTestRes.latency_ms} ms）${
                    sshTestRes.host_key_saved ? " · 已写入 /secrets/ssh/known_hosts" : ""
                  }${sshTestRes.singbox_version ? ` · ${sshTestRes.singbox_version}` : ""}`
                : sshTestRes.error}
            </div>
          )}
        </div>
      </SettingsSection>}

      {visible(2) && <SettingsSection id="dns" section={sections.dns} retry={() => load("dns")}
        summary={aghConfigured ? aghSource === "env" ? "环境变量" : "面板配置" : "未配置"}>
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2">
            <Shield size={16} style={{ color: "var(--accent)" }} />
            <h3 className="text-sm font-semibold m-0">
              DNS 服务（AdGuard Home）
            </h3>
            <span
              className="pp-chip text-[11px]"
              style={{
                background: aghConfigured ? "var(--good-soft)" : "var(--chip)",
                color: aghConfigured ? "var(--good-ink)" : "var(--text-muted)",
              }}
            >
              {aghConfigured ? `已连接 (${aghSource === "file" ? "面板配置" : "环境变量"})` : "未配置"}
            </span>
          </div>
          <div className="flex items-center gap-2">
            {aghSource === "file" && (
              <button
                type="button"
                className="pp-btn pp-btn-sm pp-btn-danger"
                disabled={deletingAgh}
                onClick={() => void removeConnection("dns")}
              >
                <Trash2 size={13} /> 删除连接
              </button>
            )}
            <button
              type="button"
              className="pp-btn pp-btn-sm"
              disabled={testingAgh || !aghUrl.trim()}
              onClick={() => void handleTestAgh()}
            >
              {testingAgh ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
              测试连接
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-sm pp-btn-primary"
              disabled={sections.dns.saving || !aghUrl.trim()}
              onClick={() => void save.dns()}
            >
              {sections.dns.saving ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
              保存 DNS 配置
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="space-y-1">
            <label htmlFor="system-settings-aghUrl" className="block text-xs font-medium">AdGuard Home 地址</label>
            <input id="system-settings-aghUrl"
              type="text"
              className="pp-input w-full mono"
              placeholder="http://192.0.2.3:3000"
              value={aghUrl}
              onChange={(e) => setAghUrl(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="system-settings-aghUsername" className="block text-xs font-medium">用户名</label>
            <input id="system-settings-aghUsername"
              type="text"
              className="pp-input w-full"
              placeholder="admin"
              value={aghUsername}
              onChange={(e) => setAghUsername(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="system-settings-aghPassword" className="block text-xs font-medium">密码</label>
            <input id="system-settings-aghPassword"
              type="password"
              className="pp-input w-full"
              placeholder={aghPasswordSet ? "已保存（留空保留原密码）" : "选填"}
              value={aghPassword}
              onChange={(e) => { setAghPassword(e.target.value); setClearPassword(false); }}
            />
          </div>
        </div>


        <div className="flex flex-wrap items-center gap-3 text-xs">
          <label>超时（秒）<input className="pp-input w-full" type="number" min="1" max="60" step="0.01" value={aghTimeout}
            onChange={e => setAghTimeout(e.target.value)}/></label>
          <span>密码 · {secretStatus(aghPassword, clearPassword, aghPasswordSet)}</span>
          {aghPasswordSet && <label><input type="checkbox" checked={clearPassword}
            onChange={e => { setClearPassword(e.target.checked); setAghPassword(""); }}/> 仅清空密码</label>}
          <span>删除面板连接后，已配置的环境变量仍会生效。</span>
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
      </SettingsSection>}

      {visible(2) && <SettingsSection id="sub_and_probes" section={sections.sub_and_probes} retry={() => load("sub_and_probes")}
        summary={(sections.sub_and_probes.saved?.connAgents.length ?? 0) + " 个探针"}>
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2">
            <Network size={16} style={{ color: "var(--accent)" }} />
            <h3 className="text-sm font-semibold m-0">
              外部订阅代理与可选集成
            </h3>
          </div>
          <button
            type="button"
            className="pp-btn pp-btn-sm pp-btn-primary"
            disabled={sections.sub_and_probes.saving}
            onClick={() => void save.sub_and_probes()}
          >
            {sections.sub_and_probes.saving ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
            保存代理与探针
          </button>
        </div>

        {/* Fetch Proxy */}
        <div className="space-y-1.5">
          <div className="flex items-center gap-2">
            <label htmlFor="system-settings-subFetchProxy" className="text-xs font-semibold">外部订阅拉取代理（SUB_FETCH_PROXY）</label>
            <SourceBadge source={sources.sub_fetch_proxy} />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input id="system-settings-subFetchProxy"
              type="text"
              className="pp-input flex-1 min-w-[220px] mono"
              placeholder="留空表示直连；例如 http://192.0.2.2:7890"
              value={subFetchProxy}
              onChange={(e) => setSubFetchProxy(e.target.value)}
            />
            {gatewayHost && (
              <button
                type="button"
                className="pp-btn pp-btn-sm"
                onClick={() => setSubFetchProxy(`http://${gatewayHost}:${mixedPort || 7890}`)}
              >
                填入网关代理 (:{mixedPort || 7890})
              </button>
            )}
            {subFetchProxy && (
              <button type="button" className="pp-btn pp-btn-sm" onClick={() => setSubFetchProxy("")}>
                清空
              </button>
            )}
          </div>
        </div>

        {/* CONN_AGENTS */}
        <div className="space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold">Docker 容器归属探针（CONN_AGENTS）</span>
              <SourceBadge source={sources.conn_agents} />
            </div>
            <button
              type="button"
              className="pp-btn pp-btn-sm"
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
                  <input aria-label="探针名称"
                    type="text"
                    className="pp-input w-44 mono"
                    placeholder="宿主机 IP（192.0.2.50）"
                    value={agent.name}
                    onChange={(e) =>
                      setConnAgents((prev) =>
                        prev.map((item, i) => (i === idx ? { ...item, name: e.target.value } : item))
                      )
                    }
                  />
                  <input aria-label="探针地址"
                    type="text"
                    className="pp-input flex-1 min-w-[200px] mono"
                    placeholder="http://192.0.2.50:9105"
                    value={agent.url}
                    onChange={(e) =>
                      setConnAgents((prev) =>
                        prev.map((item, i) => (i === idx ? { ...item, url: e.target.value } : item))
                      )
                    }
                  />
                  <button
                    type="button"
                    className="pp-btn pp-btn-danger pp-btn-icon"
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
      </SettingsSection>}

      {visible(2) && <SettingsSection id="unifi" section={sections.unifi} retry={() => load("unifi")}
        summary={unifiConfigured ? "面板配置 · " + (sections.unifi.saved?.unifiSite || "") : "未配置"}>
        {/* UniFi */}
        <div
          className="rounded-xl p-4 space-y-3"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
        >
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
              {(unifiConfigured || sections.unifi.saved?.unifiUrl) && (
                <button
                  type="button"
                  className="pp-btn pp-btn-sm pp-btn-danger"
                  disabled={deletingUnifi}
                  onClick={() => void removeConnection("unifi")}
                >
                  <Trash2 size={13} /> 删除连接
                </button>
              )}
              <button
                type="button"
                className="pp-btn pp-btn-sm"
                disabled={testingUnifi || !unifiUrl.trim()}
                onClick={() => void handleTestUnifi()}
              >
                {testingUnifi ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />}
                测试 UniFi
              </button>
              <button
                type="button"
                className="pp-btn pp-btn-sm pp-btn-primary"
                disabled={sections.unifi.saving || !unifiUrl.trim()}
                onClick={() => void save.unifi()}
              >
                {sections.unifi.saving ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
                保存 UniFi
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <input aria-label="UniFi 控制器地址"
              type="text"
              className="pp-input mono"
              placeholder="https://192.0.2.1"
              value={unifiUrl}
              onChange={(e) => setUnifiUrl(e.target.value)}
            />
            <input aria-label="UniFi API Key"
              type="password"
              className="pp-input mono"
              placeholder={unifiHasKey ? "已保存 API Key（留空保留）" : "UniFi API Key"}
              value={unifiApiKey}
              onChange={(e) => { setUnifiApiKey(e.target.value); setClearApiKey(false); }}
            />
            <input aria-label="UniFi 站点"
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

          <div className="flex flex-wrap gap-3 text-xs">
            <span>API Key · {secretStatus(unifiApiKey, clearApiKey, unifiHasKey)}</span>
            {unifiHasKey && <label><input type="checkbox" checked={clearApiKey}
              onChange={e => { setClearApiKey(e.target.checked); setUnifiApiKey(""); }}/> 仅清空密钥</label>}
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
                ? `连接正常：获取到 ${unifiTestRes.device_count} 台客户端记录（${unifiTestRes.latency_ms} ms）`
                : unifiTestRes.error}
            </div>
          )}
        </div>
      </SettingsSection>}

      {!wizard && <SettingsSection id="diagnostics" section={sections.diagnostics} retry={() => load("diagnostics")}
        summary={effectivePbr ? "回程探测已启用" : "回程探测已停用"}>
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2">
            <Stethoscope size={16} style={{ color: "var(--accent)" }} />
            <h3 className="text-sm font-semibold m-0">
              链路体检参数
            </h3>
          </div>
          <button
            type="button"
            className="pp-btn pp-btn-sm pp-btn-primary"
            disabled={sections.diagnostics.saving}
            onClick={() => void save.diagnostics()}
          >
            {sections.diagnostics.saving ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
            保存体检参数
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <label htmlFor="system-settings-diagDomestic" className="text-xs font-medium">国内对照域名</label>
              <SourceBadge source={sources.diag_domestic_domain} />
            </div>
            <input id="system-settings-diagDomestic"
              type="text"
              className="pp-input w-full mono"
              value={diagDomestic}
              onChange={(e) => setDiagDomestic(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <label htmlFor="system-settings-diagOverseas" className="text-xs font-medium">海外对照域名</label>
              <SourceBadge source={sources.diag_overseas_domain} />
            </div>
            <input id="system-settings-diagOverseas"
              type="text"
              className="pp-input w-full mono"
              value={diagOverseas}
              onChange={(e) => setDiagOverseas(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <label htmlFor="system-settings-diagDnsServer" className="text-xs font-medium">DNS 探针地址（可选）</label>
              <SourceBadge source={sources.diag_dns_server} />
            </div>
            <input id="system-settings-diagDnsServer"
              type="text"
              className="pp-input w-full mono"
              placeholder="留空自动使用 AdGuard Home / 系统 DNS"
              value={diagDnsServer}
              onChange={(e) => setDiagDnsServer(e.target.value)}
            />
          </div>
        </div>

        <div className="space-y-1.5 pt-2" style={{ borderTop: "1px solid var(--grid)" }}>
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-xs font-semibold">对称回程（pbr_return）探测模式</span>
            <SourceBadge source={sources.diag_pbr_probe_enabled} />
            <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
              当前实际状态：{effectivePbr ? "已开启" : "已关闭（体检时跳过）"}
            </span>
          </div>
          <div className="flex flex-wrap gap-2">
            {(
              [
                { id: "auto", label: "跟随运行模式自动（推荐）" },
                { id: "on", label: "强制开启" },
                { id: "off", label: "强制关闭" },
              ] as const
            ).map((opt) => {
              const active = diagPbrMode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setDiagPbrMode(opt.id)}
                  className="px-3 py-1.5 rounded-lg text-xs cursor-pointer transition"
                  style={{
                    background: active ? "var(--primary-fill)" : "var(--surface-2)",
                    color: active ? "#ffffff" : "var(--text-primary)",
                    border: `1px solid ${active ? "var(--accent)" : "var(--border)"}`,
                    fontWeight: active ? 600 : 400,
                  }}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>
      </SettingsSection>}

      {visitedLinks && <div hidden={!visible(3)} className="space-y-4">
        <SubscriptionEditor key={editorKey} onState={setSubscription} refresh={onSettingsChanged}/>
        <details className="pp-card p-4 text-sm" open={linksOpen} onToggle={e => setLinksOpen(e.currentTarget.open)}>
          <summary className="font-semibold cursor-pointer">首次接入指引</summary>
          <p className="my-3">{clientOnly ? "添加订阅并同步节点。预演并发布后，在客户端导入下方对应链接。" :
            native ? "测试控制口，核对网关模板。预演通过后发布，在实时总览确认网关版本与连接状态。" :
            "配置 SSH 公钥并测试连接，读取模板、核对重载命令。发布后检查网关订阅与 Clash API。"}</p>
          {linksOpen && visible(3) && <SubscriptionLinks key={sections.basic.saved?.subBaseUrl} />}
        </details>
      </div>}
      </fieldset>
      {wizard && <div className="flex flex-wrap justify-end items-center gap-2">
        {step > 0 && <button className="pp-btn" disabled={busy} onClick={() => goTo(step - 1)}>上一步</button>}
        {step < 3 && <button className="pp-btn" disabled={busy} onClick={() => {
          if (status(step) !== "待保存") markStep("已跳过");
          goTo(step + 1);
        }}>跳过本步</button>}
        <button className="pp-btn pp-btn-primary" disabled={busy || groups[step].some(k => sections[k].loading || sections[k].error)}
          onClick={advance}>{advancing ? "正在保存…" : step === 3 ? "完成向导" : "保存并下一步"}</button>
      </div>}
    </div>
  );
}
