import { useEffect, useRef, useState } from "react";
import { api } from "../api/client";
import { useSection } from "./SettingsSection";
import type { GatewayOverlayResponse, RuntimeSettingsResponse, GatewayAccessType, GatewayDriverKind,
  ConnAgentEntry, DeploymentMode, OverlayPreset, DnsConfigResponse, UniFiSettingsResponse, SSHSettingsResponse,
  SettingSource, TargetSingBoxVersion } from "../types";
import { controlTransport, DEFAULT_GATEWAY_CTL_SOCKET, mixedLoopbackPatch, requiresControllerSecret } from "../utils/settingsMeta";
import { diagnosticFields, dnsFields, dnsPayload, ports, probeRows, unifiFields } from "../utils/settingsState";

function overlayFields(data: GatewayOverlayResponse) {
  return {
    overlayPreset: data.preset, tproxyPort: String(data.tproxy_port), dnsPort: String(data.dns_port),
    mixedPort: String(data.mixed_port), resetMixed: (data.mixed_needs_loopback ? false : null) as boolean | null,
    clashApiListen: data.clash_api_listen, cacheFilePath: data.cache_file_path, overlaySecret: "", clearOverlaySecret: false,
  };
}

function sshFields(data: RuntimeSettingsResponse) {
  return { routerSsh: data.router_ssh || "", reloadCmd: data.gateway_reload_cmd || "/etc/init.d/momo restart",
    localCheckUrl: data.gateway_local_check_url || "http://127.0.0.1:9095/version" };
}

export function useSettingsModel(refresh: () => void | Promise<void>) {
  const [sources, setSources] = useState<Record<string, SettingSource>>({});
  const [panelSecretSet, setGatewaySecretSet] = useState(false);
  const [gatewayCtlTokenSet, setGatewayCtlTokenSet] = useState(false);
  const [gatewayCtlTokenFileAvail, setGatewayCtlTokenFileAvail] = useState(false);
  const [overlaySecretSet, setOverlaySecretSet] = useState(false);
  const [effectivePbr, setEffectivePbr] = useState(true);
  const [sshInfo, setSshInfo] = useState<SSHSettingsResponse | null>(null);
  const [dnsInfo, setDnsInfo] = useState<DnsConfigResponse>();
  const [unifiInfo, setUnifiInfo] = useState<UniFiSettingsResponse>();
  const [targetSingboxVersion, setTargetSingboxVersion] = useState<TargetSingBoxVersion>("auto");
  const [kernelFeatureToggles, setKernelFeatureToggles] = useState<Record<string, boolean>>({});
  const basic = useSection("基础设置", { deploymentMode: "pbr_router" as DeploymentMode, subBaseUrl: "" });
  const gateway = useSection("网关接入", {
    gatewayAccessType: "native_gateway" as GatewayAccessType, httpControl: false, gatewayCtlSocket: DEFAULT_GATEWAY_CTL_SOCKET,
    gatewayCtlUrl: "", gatewayCtlToken: "", clearGatewayCtlToken: false, gatewayApiUrl: "", gatewaySecret: "", clearGatewaySecret: false,
  });
  const overlay = useSection("网关模板", {
    overlayPreset: "native_gateway" as OverlayPreset, tproxyPort: "", dnsPort: "", mixedPort: "",
    resetMixed: null as boolean | null, clashApiListen: "", cacheFilePath: "", overlaySecret: "", clearOverlaySecret: false,
  });
  const ssh = useSection("SSH 设置", { routerSsh: "", reloadCmd: "", localCheckUrl: "" });
  const dns = useSection("DNS 设置", { aghUrl: "", aghUsername: "", aghTimeout: "5", aghPassword: "", clearPassword: false });
  const probes = useSection("订阅代理与探针", { subFetchProxy: "", connAgents: [] as ConnAgentEntry[] });
  const unifi = useSection("UniFi", { unifiUrl: "", unifiSite: "default", unifiVerifySsl: false, unifiApiKey: "", clearApiKey: false });
  const diagnostics = useSection("体检参数", { diagDomestic: "", diagOverseas: "", diagDnsServer: "",
    diagPbrMode: "auto" as "auto" | "on" | "off" });
  const sections = { basic, gateway_ctl: gateway, overlay, ssh, dns, sub_and_probes: probes, unifi, diagnostics };
  type Key = keyof typeof sections;
  const gatewayDriver: GatewayDriverKind = gateway.fields.gatewayAccessType === "native_gateway" ? "native_agent" : "legacy_ssh";

  function readDns(data: DnsConfigResponse) { setDnsInfo(data); return dnsFields(data); }
  function readUnifi(data: UniFiSettingsResponse) { setUnifiInfo(data); return unifiFields(data); }
  function readOverlay(data: GatewayOverlayResponse) { setOverlaySecretSet(data.clash_api_secret_set); return overlayFields(data); }
  function readGateway(data: RuntimeSettingsResponse, preset?: OverlayPreset) {
    setGatewaySecretSet(data.gateway_api_secret_set);
    setGatewayCtlTokenSet(data.gateway_ctl_token_set);
    setGatewayCtlTokenFileAvail(Boolean(data.gateway_ctl_token_file_available));
    const gatewayAccessType: GatewayAccessType = data.gateway_driver === "native_agent" ? "native_gateway" :
      preset === "openwrt_momo" || preset === "linux_singbox" ? preset :
        sshFields(data).reloadCmd.toLowerCase().includes("momo") ? "openwrt_momo" : "linux_singbox";
    return { ...gateway.fields, gatewayAccessType, httpControl: data.gateway_ctl_socket === "",
      gatewayCtlSocket: data.gateway_ctl_socket ?? DEFAULT_GATEWAY_CTL_SOCKET, gatewayCtlUrl: data.gateway_ctl_url || "",
      gatewayApiUrl: data.gateway_api_url || "", gatewaySecret: "", clearGatewaySecret: false,
      gatewayCtlToken: "", clearGatewayCtlToken: false };
  }

  // Share the runtime request, but only hydrate sections requested by this read.
  function load(only?: Key) {
    const wants = (key: Key) => !only || only === key;
    const template = wants("overlay") ? api.getGatewayOverlay() : null;
    if (template) void overlay.load(template, readOverlay);
    if (wants("dns")) void dns.load(api.getDnsConfig(), readDns);
    if (wants("unifi")) void unifi.load(api.getUnifiSettings(), readUnifi);
    if (only === "overlay" || only === "dns" || only === "unifi") return;
    const runtime = api.getRuntimeSettings();
    if (wants("basic")) void basic.load(runtime, data => {
      setSources(data.sources || {});
      return { deploymentMode: data.deployment_mode, subBaseUrl: data.sub_base_url || "" };
    });
    if (wants("gateway_ctl")) void gateway.load(Promise.all([runtime, template?.catch(() => undefined)]), ([data, tpl]) => {
      setSources(data.sources || {});
      setTargetSingboxVersion(data.target_singbox_version || "auto");
      setKernelFeatureToggles(data.kernel_feature_toggles || {});
      return readGateway(data, tpl?.preset ?? overlay.saved?.overlayPreset);
    });
    if (wants("ssh")) void ssh.load(Promise.all([runtime, api.getSshSettings()]), ([data, info]) => {
      setSshInfo(info);
      return sshFields(data);
    });
    if (wants("sub_and_probes")) void probes.load(runtime, data => ({
      subFetchProxy: data.sub_fetch_proxy || "", connAgents: data.conn_agents || [],
    }));
    if (wants("diagnostics")) void diagnostics.load(runtime, data => {
      setEffectivePbr(data.effective_diag_pbr_probe_enabled);
      return diagnosticFields(data);
    });
  }
  const initialLoad = useRef(load);
  useEffect(() => initialLoad.current(), []);

  async function update(patch: Parameters<typeof api.updateRuntimeSettings>[0]) {
    const data = await api.updateRuntimeSettings(patch);
    setSources(previous => {
      const next = { ...previous };
      for (const key of Object.keys(patch)) {
        const field = key.replace(/^clear_/, "");
        if (data.sources?.[field]) next[field] = data.sources[field];
        if (field === "gateway_api_url" && data.sources?.gateway_api_secret)
          next.gateway_api_secret = data.sources.gateway_api_secret;
        if (field === "gateway_ctl_socket" && data.sources?.gateway_ctl_token)
          next.gateway_ctl_token = data.sources.gateway_ctl_token;
      }
      return next;
    });
    return data;
  }

  const save = {
    basic: () => basic.save(async () => {
      const data = await update({ deployment_mode: basic.fields.deploymentMode, sub_base_url: basic.fields.subBaseUrl.trim() });
      return { deploymentMode: data.deployment_mode, subBaseUrl: data.sub_base_url || "" };
    }, refresh),
    gateway_ctl: () => gateway.save(async () => {
      const f = gateway.fields;
      const data = await update({
        gateway_driver: gatewayDriver, gateway_api_url: f.gatewayApiUrl.trim(),
        ...(gatewayDriver === "native_agent" && {
          ...controlTransport(f.httpControl, f.gatewayCtlSocket, f.gatewayCtlUrl),
          gateway_ctl_token: f.gatewayCtlToken || undefined, clear_gateway_ctl_token: f.clearGatewayCtlToken,
        }),
        gateway_api_secret: f.gatewaySecret || undefined, clear_gateway_api_secret: f.clearGatewaySecret,
      });
      return readGateway(data, f.gatewayAccessType);
    }, refresh),
    overlay: () => overlay.save(async () => {
      const f = overlay.fields;
      if (f.resetMixed === false) throw Error("请确认 Mixed 仅限本机访问，或配置用户认证");
      if (requiresControllerSecret(f.clashApiListen, f.overlaySecret, overlaySecretSet, f.clearOverlaySecret))
        throw Error("Clash API 监听非回环地址时必须设置模板密钥");
      const updated = await api.updateGatewayOverlay({
        preset: f.overlayPreset, ...ports(f.tproxyPort, f.dnsPort, f.mixedPort, f.clashApiListen),
        ...mixedLoopbackPatch(f.resetMixed), clash_api_listen: f.clashApiListen.trim(), cache_file_path: f.cacheFilePath.trim(),
        default_mark: f.overlayPreset === "native_gateway" ? 512 : undefined,
        clash_api_secret: f.overlaySecret || undefined, clear_clash_api_secret: f.clearOverlaySecret, sync_gateway_secret: false,
      });
      return readOverlay(updated);
    }, refresh),
    ssh: () => ssh.save(async () => sshFields(await update({
      router_ssh: ssh.fields.routerSsh.trim(), gateway_reload_cmd: ssh.fields.reloadCmd.trim() || "/etc/init.d/momo restart",
      gateway_local_check_url: ssh.fields.localCheckUrl.trim() || "http://127.0.0.1:9095/version",
    })), async () => { await Promise.all([api.getSshSettings().then(setSshInfo), refresh()]); }),
    dns: () => dns.save(async () => readDns(await api.saveDnsConfig(dnsPayload(dns.fields))), refresh),
    sub_and_probes: () => probes.save(async () => {
      const data = await update({ sub_fetch_proxy: probes.fields.subFetchProxy.trim(), conn_agents: probeRows(probes.fields.connAgents) });
      return { subFetchProxy: data.sub_fetch_proxy || "", connAgents: data.conn_agents || [] };
    }, refresh),
    unifi: () => unifi.save(async () => {
      const f = unifi.fields;
      if (!f.unifiUrl.trim()) throw Error("请填写 UniFi 控制器地址");
      return readUnifi(await api.saveUnifiSettings({ url: f.unifiUrl.trim(), site: f.unifiSite.trim() || "default",
        api_key: f.unifiApiKey || undefined, verify_ssl: f.unifiVerifySsl, clear_api_key: f.clearApiKey }));
    }, refresh),
    diagnostics: () => diagnostics.save(async () => {
      const f = diagnostics.fields;
      const data = await update({ diag_domestic_domain: f.diagDomestic.trim(), diag_overseas_domain: f.diagOverseas.trim(),
        diag_dns_server: f.diagDnsServer.trim(), diag_pbr_probe_enabled: f.diagPbrMode === "auto" ? null : f.diagPbrMode === "on" });
      setEffectivePbr(data.effective_diag_pbr_probe_enabled);
      return diagnosticFields(data);
    }, refresh),
  };

  async function remove(key: "dns" | "unifi") {
    if (!window.confirm("删除连接和凭据？环境变量提供的配置仍会生效。")) return;
    if (key === "dns") {
      await api.deleteDnsConfig();
    } else {
      await api.deleteUnifiSettings();
    }
    load(key);
    try { await refresh(); } catch { throw Error("已删除连接，但状态刷新失败"); }
  }

  // Inheritance is derived, so a late overlay response cannot overwrite a panel save.
  const inherits = sources.gateway_api_secret === "overlay" || sources.gateway_api_secret === "default";
  const gatewaySecretSet = inherits && overlay.saved ? overlaySecretSet : panelSecretSet;
  const gatewaySecretSource = inherits && overlay.saved ? (overlaySecretSet ? "overlay" : "default") : sources.gateway_api_secret;
  return { sections, load, save, remove, sources, gatewayDriver, effectivePbr, sshInfo, setSshInfo, dnsInfo, unifiInfo,
    gatewaySecretSet, gatewaySecretSource, gatewayCtlTokenSet, gatewayCtlTokenFileAvail, overlaySecretSet, targetSingboxVersion, setTargetSingboxVersion,
    kernelFeatureToggles, setKernelFeatureToggles };
}
