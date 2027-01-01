import type {
  GatewayNetworkInfo,
  GatewayPoolEntry,
  GatewayPoolResponse,
  HACheck,
  HAConfigPut,
  HANode,
  HAPreflight,
  HAState,
  HAStatus,
  VIPBinding,
} from "../types";

const PRIMARY_GATEWAY_ID = "gw-primary";

export type HaBadgeTone = "good" | "warning" | "critical" | "muted";

export interface HaClusterBadgeMeta {
  label: string;
  shortLabel: string;
  tone: HaBadgeTone;
  bg: string;
  fg: string;
  dotClass: string;
  detail: string;
}

export interface TopbarHaIndicator {
  visible: boolean;
  label: string;
  title: string;
  tone: "warning" | "critical";
}

export interface DashboardHaTag {
  label: string;
  warn: boolean;
}

export interface StandbySelectionIssue {
  missing: boolean;
  unavailable: boolean;
  label: string;
}

export interface HaDraft {
  standby_gateway_id: string;
  vip_bindings: VIPBinding[];
  witness_ips_text: string;
  heartbeat_port: string;
  advertise_interval_ms: string;
  dead_interval_ms: string;
  reload_hold_sec: string;
  preempt: boolean;
  preempt_delay_sec: string;
}

export interface HaDraftValidationResult {
  ok: boolean;
  errors: string[];
  warnings: string[];
  payload?: HAConfigPut;
}

export const HA_CHANGED_EVENT = "policygate:ha-changed";

export const HA_NOTIFICATION_EVENTS: ReadonlySet<string> = new Set([
  "ha_failover",
  "ha_flapping",
  "ha_standby_offline",
]);

const IFACE_NAME_RE = /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$/;

function toneStyles(tone: HaBadgeTone): { bg: string; fg: string; dotClass: string } {
  switch (tone) {
    case "good":
      return { bg: "var(--good-soft)", fg: "var(--good-ink)", dotClass: "pg-status-dot-good" };
    case "warning":
      return { bg: "var(--warning-soft)", fg: "var(--warning-ink)", dotClass: "pg-status-dot-warn" };
    case "critical":
      return { bg: "var(--critical-soft)", fg: "var(--critical-ink)", dotClass: "pg-status-dot-error" };
    default:
      return { bg: "var(--chip)", fg: "var(--text-secondary)", dotClass: "pg-status-dot-muted" };
  }
}

export function hasNativeGatewayPair(pool?: GatewayPoolResponse | null): boolean {
  if (!pool || !Array.isArray(pool.gateways)) return false;
  return pool.gateways.filter((g) => g.driver === "native_agent").length >= 2;
}

export function canRenderHaCluster(
  pool?: GatewayPoolResponse | null,
  admin = false
): boolean {
  if (!admin) return false;
  return hasNativeGatewayPair(pool);
}

export function getStandbyCandidates(pool?: GatewayPoolResponse | null): GatewayPoolEntry[] {
  if (!pool || !Array.isArray(pool.gateways)) return [];
  return pool.gateways.filter(
    (g) => g.driver === "native_agent" && g.role === "standby"
  );
}

export function isHaEnabled(status?: HAStatus | null): boolean {
  return Boolean(status?.config?.enabled);
}

export function isHaPairActive(
  status?: HAStatus | null,
  pool?: GatewayPoolResponse | null
): boolean {
  if (!isHaEnabled(status) || !status) return false;
  if (pool) {
    return hasNativeGatewayPair(pool);
  }
  return Array.isArray(status.gateways) && status.gateways.length >= 2;
}

export function isHaConfigured(status?: HAStatus | null): boolean {
  return Boolean(
    status?.config &&
      (status.config.enabled ||
        status.config.revision > 0 ||
        (Array.isArray(status.config.vip_bindings) && status.config.vip_bindings.length > 0))
  );
}

export function findHaNode(
  status?: HAStatus | null,
  gatewayId?: string | null
): HANode | null {
  if (!status || !gatewayId || !Array.isArray(status.gateways)) return null;
  return status.gateways.find((g) => g.gateway_id === gatewayId) ?? null;
}

export function getConfirmedActiveHaNode(status?: HAStatus | null): HANode | null {
  if (!isHaEnabled(status) || !status) return null;
  const activeId = (status.active_gateway_id || "").trim();
  if (!activeId) return null;
  const node = findHaNode(status, activeId);
  if (!node || !node.online || node.state !== "active") return null;
  const configuredCount = status.config?.vip_bindings?.length ?? 0;
  if (configuredCount > 0 && !(node.vip_bindings || []).some((v) => v.bound)) {
    return null;
  }
  return node;
}

export function isHaStandbyHolding(status?: HAStatus | null): boolean {
  const owner = getConfirmedActiveHaNode(status);
  return Boolean(owner && owner.gateway_id !== PRIMARY_GATEWAY_ID);
}

export function hasConfirmedLanVip(
  status?: HAStatus | null,
  pool?: GatewayPoolResponse | null
): boolean {
  if (!isHaPairActive(status, pool)) return false;
  const owner = getConfirmedActiveHaNode(status);
  if (!owner || !Array.isArray(owner.vip_bindings)) return false;
  return owner.vip_bindings.some(
    (v) => v.role === "lan" && v.bound && Boolean((v.vip_cidr || "").trim())
  );
}

export function getLanVipAddress(
  status?: HAStatus | null,
  pool?: GatewayPoolResponse | null
): string {
  if (!isHaPairActive(status, pool)) return "";
  const owner = getConfirmedActiveHaNode(status);
  if (!owner || !Array.isArray(owner.vip_bindings)) return "";
  const lan = owner.vip_bindings.find((v) => v.role === "lan" && v.bound && v.vip_cidr);
  if (!lan || !lan.vip_cidr) return "";
  const idx = lan.vip_cidr.indexOf("/");
  return (idx >= 0 ? lan.vip_cidr.slice(0, idx) : lan.vip_cidr).trim();
}

export function needsActivationCleanup(
  status?: HAStatus | null,
  activationUncertain = false
): boolean {
  if (isHaEnabled(status)) return false;
  const hasSavedRevision = Boolean(status?.config && status.config.revision > 0);
  if (activationUncertain && hasSavedRevision) return true;
  if (!status || !Array.isArray(status.gateways)) return false;
  return status.gateways.some((g) => {
    const hasLingeringState =
      g.online &&
      Boolean(g.state) &&
      g.state !== "disabled" &&
      g.state !== "shadow_standby";
    const hasBoundVip = Array.isArray(g.vip_bindings) && g.vip_bindings.some((v) => v.bound);
    return hasLingeringState || hasBoundVip;
  });
}

export function isDeactivationConfirmed(status?: HAStatus | null): boolean {
  if (!status || isHaEnabled(status)) return false;
  if (!Array.isArray(status.gateways) || status.gateways.length < 2) return false;
  return status.gateways.every((g) => {
    const releasedState = g.online && (g.state === "shadow_standby" || g.state === "disabled");
    const noBoundVips = !(g.vip_bindings || []).some((v) => v.bound);
    return releasedState && noBoundVips;
  });
}

export function isGatewayLockedByHa(
  gatewayId: string,
  status?: HAStatus | null,
  activating = false,
  activatingStandbyId?: string | null
): boolean {
  if (!gatewayId) return false;
  const cleanupPending = needsActivationCleanup(status, false);
  if (!isHaEnabled(status) && !activating && !cleanupPending) return false;
  if (gatewayId === PRIMARY_GATEWAY_ID) return true;
  const standbyId = (status?.config?.standby_gateway_id || activatingStandbyId || "").trim();
  return Boolean(standbyId && gatewayId === standbyId);
}

export function shouldRenderHaClusterPanel(
  pool?: GatewayPoolResponse | null,
  admin = false,
  status?: HAStatus | null,
  activationUncertain = false
): boolean {
  if (!admin) return false;
  if (canRenderHaCluster(pool, admin)) return true;
  return isHaEnabled(status) || needsActivationCleanup(status, activationUncertain);
}

export function getStandbySelectionIssue(
  standbyId: string,
  pool?: GatewayPoolResponse | null
): StandbySelectionIssue | null {
  if (!pool || !Array.isArray(pool.gateways)) return null;
  const standbys = getStandbyCandidates(pool);
  const trimmed = (standbyId || "").trim();
  if (!trimmed) {
    if (standbys.length === 0) {
      return {
        missing: true,
        unavailable: true,
        label: "网关池中暂无可用备用网关，请先添加原生备用网关后再配置高可用",
      };
    }
    return {
      missing: true,
      unavailable: true,
      label: "请明确选择一台备用网关并保存高可用配置",
    };
  }
  const matched = standbys.find((g) => g.id === trimmed);
  if (!matched) {
    return {
      missing: true,
      unavailable: true,
      label: "此前选择的备用网关已从网关池移除，请重新选择可用备用网关并保存配置",
    };
  }
  if (!matched.enabled || matched.maintenance) {
    return {
      missing: false,
      unavailable: true,
      label: `所选备用网关「${matched.name}」当前${!matched.enabled ? "已停用" : "处于维护模式"}，请恢复或改选其他备用网关后保存`,
    };
  }
  return null;
}

export function shouldShowHaNotificationEvents(
  pool?: GatewayPoolResponse | null,
  status?: HAStatus | null
): boolean {
  return Boolean((pool?.gateways?.length ?? 0) > 1 || isHaEnabled(status));
}

export function getVisibleNotificationEvents(
  events: readonly string[],
  showHaEvents: boolean
): string[] {
  if (showHaEvents) return [...events];
  return events.filter((ev) => !HA_NOTIFICATION_EVENTS.has(ev));
}

export function canSwitchbackToPrimary(
  status?: HAStatus | null,
  pool?: GatewayPoolResponse | null
): boolean {
  if (!isHaStandbyHolding(status) || !status) return false;
  const primary = findHaNode(status, PRIMARY_GATEWAY_ID);
  const standby = findHaNode(status, status.active_gateway_id);
  if (!primary || !primary.online) return false;
  if (primary.state !== "standby") return false;
  if (!primary.local_healthy || !primary.witness_ok || primary.reload_hold) return false;
  if ((primary.last_error || "").includes("HA_CONFIG_MISMATCH")) return false;
  if (status.config.revision > 0 && primary.config_gen !== status.config.revision) return false;
  if (!standby || !standby.online || standby.state !== "active") return false;

  if (pool && Array.isArray(pool.gateways) && pool.gateways.length > 0) {
    const primaryEntry = pool.gateways.find(
      (g) => g.id === PRIMARY_GATEWAY_ID || g.role === "primary"
    );
    const standbyEntry = pool.gateways.find((g) => g.id === status.active_gateway_id);
    if (primaryEntry) {
      if (
        !primaryEntry.enabled ||
        primaryEntry.maintenance ||
        !primaryEntry.status.reachable ||
        !primaryEntry.status.singbox_running ||
        primaryEntry.status.sync_state !== "synced"
      ) {
        return false;
      }
    }
    if (standbyEntry) {
      if (
        !standbyEntry.enabled ||
        standbyEntry.maintenance ||
        !standbyEntry.status.reachable ||
        standbyEntry.status.sync_state !== "synced"
      ) {
        return false;
      }
    }
    if (primaryEntry && standbyEntry) {
      const pSha = primaryEntry.status.config_sha256 || "";
      const sSha = standbyEntry.status.config_sha256 || "";
      if (pSha && sSha && pSha !== sSha) return false;
      if (primaryEntry.status.dns_enabled !== standbyEntry.status.dns_enabled) return false;
      if (primaryEntry.status.dns_enabled) {
        const pRw = primaryEntry.status.dns_rewrites_sha256 || "";
        const sRw = standbyEntry.status.dns_rewrites_sha256 || "";
        const pUp = primaryEntry.status.dns_upstreams_sha256 || "";
        const sUp = standbyEntry.status.dns_upstreams_sha256 || "";
        if ((pRw && sRw && pRw !== sRw) || (pUp && sUp && pUp !== sUp)) {
          return false;
        }
      }
    }
  }
  return true;
}

export function formatHaStateLabel(state?: HAState | "" | null): string {
  switch (state) {
    case "active":
      return "承载 VIP";
    case "standby":
      return "热备待命";
    case "shadow_standby":
      return "影子热备";
    case "pre_active":
      return "接管准备中";
    case "maintenance_drain":
      return "维护排空";
    case "failover_test":
      return "演练切换中";
    case "init":
      return "初始化中";
    case "disabled":
    case "":
    default:
      return "未启用";
  }
}

export function formatHaGatewayLabel(
  gatewayId?: string | null,
  pool?: GatewayPoolResponse | null
): string {
  if (!gatewayId) return "集群";
  const matched = pool?.gateways?.find((g) => g.id === gatewayId);
  if (matched) return matched.role === "primary" ? "主网关" : matched.name || "备用网关";
  return gatewayId === PRIMARY_GATEWAY_ID ? "主网关" : "备用网关";
}

export function formatHaClusterBadge(
  status?: HAStatus | null,
  pool?: GatewayPoolResponse | null
): HaClusterBadgeMeta {
  if (!status || !status.config?.enabled) {
    if (needsActivationCleanup(status, false)) {
      return {
        label: "待确认释放",
        shortLabel: "待确认释放",
        tone: "warning",
        ...toneStyles("warning"),
        detail: "检测到网关仍处于选举或持有虚拟地址，请点击「重试停用并释放 VIP」确认两端释放",
      };
    }
    if (status?.config?.revision && status.config.revision > 0) {
      return {
        label: "影子热备",
        shortLabel: "影子热备",
        tone: "muted",
        ...toneStyles("muted"),
        detail: "已保存配置并同步至主备节点，完成预检后即可启用双机浮动 VIP",
      };
    }
    return {
      label: "未启用",
      shortLabel: "未启用",
      tone: "muted",
      ...toneStyles("muted"),
      detail: "尚未启用双机浮动 VIP，当前由主网关单独承载流量",
    };
  }

  const owner = getConfirmedActiveHaNode(status);
  const activeName = owner ? formatHaGatewayLabel(owner.gateway_id, pool) : "";

  if (status.degraded) {
    const anyOffline = status.gateways.some((g) => !g.online);
    const noOwner = !owner;
    const tone: HaBadgeTone = noOwner || anyOffline ? "critical" : "warning";
    return {
      label: "高可用降级",
      shortLabel: "高可用降级",
      tone,
      ...toneStyles(tone),
      detail: status.degraded_reason || "集群存在异常或维护节点，请检查节点状态",
    };
  }

  if (status.flap_damped) {
    return {
      label: "切换防抖中",
      shortLabel: "切换防抖中",
      tone: "warning",
      ...toneStyles("warning"),
      detail: "近期切换频繁，已暂停自动抢回；紧急接管与手动切回仍可用",
    };
  }

  if (!owner) {
    return {
      label: "主备状态确认中",
      shortLabel: "状态确认中",
      tone: "warning",
      ...toneStyles("warning"),
      detail: "高可用已启用，正在等待主备节点上报在线归属与浮动 VIP 绑定状态",
    };
  }

  if (owner.gateway_id !== PRIMARY_GATEWAY_ID) {
    return {
      label: "已切至备用节点",
      shortLabel: "备用节点承载 VIP",
      tone: "warning",
      ...toneStyles("warning"),
      detail: activeName
        ? `当前由「${activeName}」承载浮动 VIP，默认不自动抢回`
        : "当前由备用节点承载浮动 VIP，默认不自动抢回",
    };
  }

  return {
    label: "双机热备 · 主节点承载 VIP",
    shortLabel: "主节点承载 VIP",
    tone: "good",
    ...toneStyles("good"),
    detail: "主备心跳与仲裁正常，主节点承载全部浮动 VIP",
  };
}

export function formatTopbarHaIndicator(
  status?: HAStatus | null,
  pool?: GatewayPoolResponse | null
): TopbarHaIndicator | null {
  if (!isHaPairActive(status, pool) || !status) return null;
  if (status.degraded) {
    const owner = getConfirmedActiveHaNode(status);
    const critical = !owner || status.gateways.some((g) => !g.online);
    return {
      visible: true,
      label: "高可用降级",
      title: status.degraded_reason || "高可用集群存在降级告警，点击前往系统设置排查",
      tone: critical ? "critical" : "warning",
    };
  }
  if (isHaStandbyHolding(status)) {
    return {
      visible: true,
      label: "高可用已切备",
      title: "当前由备用网关承载浮动 VIP，点击前往系统设置查看或切回主节点",
      tone: "warning",
    };
  }
  if (status.flap_damped) {
    return {
      visible: true,
      label: "高可用防抖中",
      title: "高可用处于频繁切换防抖保护期，点击前往系统设置查看状态",
      tone: "warning",
    };
  }
  return null;
}

export function formatDashboardHaTag(
  status?: HAStatus | null,
  pool?: GatewayPoolResponse | null
): DashboardHaTag | null {
  if (!isHaPairActive(status, pool) || !status) return null;
  if (status.degraded) {
    return { label: "HA 双机 · 降级", warn: true };
  }
  if (status.flap_damped) {
    return { label: "HA 双机 · 防抖", warn: true };
  }
  const owner = getConfirmedActiveHaNode(status);
  if (!owner) {
    return { label: "HA 双机 · 待确认", warn: true };
  }
  if (owner.gateway_id !== PRIMARY_GATEWAY_ID) {
    return { label: "HA 双机 · 备", warn: true };
  }
  return { label: "HA 双机 · 主", warn: false };
}

export function formatHaCheckRemediation(
  check: Pick<HACheck, "code" | "status" | "remediation">
): string {
  if (check.status === "pass") return "";
  switch (check.code) {
    case "HA_CAP_NET_ADMIN":
      return "请为网关服务授予内核网络地址管理权限（NET_ADMIN），以便在网卡上动态绑定与释放浮动虚拟地址。";
    case "HA_CAP_NET_RAW":
      return "请为网关服务授予原始二层报文权限（NET_RAW），以便发送地址通告与检测局域网地址冲突。";
    default:
      return (check.remediation || "").trim();
  }
}

export function parseIpv4(raw: string): number[] | null {
  const parts = raw.trim().split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const val = Number(part);
    if (!Number.isInteger(val) || val < 0 || val > 255) return null;
    nums.push(val);
  }
  return nums;
}

function isGlobalUnicastIpv4(octets: number[]): boolean {
  const [a, b] = octets;
  if (a === 0 || a === 127 || a >= 224) return false;
  if (a === 169 && b === 254) return false;
  return true;
}

function octetsToUint32(octets: number[]): number {
  return (((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0);
}

export function parseValidVipCidr(
  raw: string
): { ip: string; prefix: number; normalized: string } | { error: string } {
  const trimmed = (raw || "").trim();
  const slashIdx = trimmed.indexOf("/");
  if (slashIdx <= 0 || trimmed.indexOf("/", slashIdx + 1) !== -1) {
    return { error: `「${trimmed || "空"}」不是合法的 IPv4 CIDR（例如 192.168.1.250/24）` };
  }
  const ipPart = trimmed.slice(0, slashIdx).trim();
  const prefixPart = trimmed.slice(slashIdx + 1).trim();
  if (!/^\d{1,2}$/.test(prefixPart)) {
    return { error: `「${trimmed}」的子网前缀长度无效（应为 1–32）` };
  }
  const prefix = Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 1 || prefix > 32) {
    return { error: `「${trimmed}」的子网前缀长度需在 1 至 32 之间` };
  }
  const octets = parseIpv4(ipPart);
  if (!octets || !isGlobalUnicastIpv4(octets)) {
    return { error: `「${trimmed}」不是有效的单播 IPv4 地址` };
  }
  if (prefix < 31) {
    const mask = (0xffffffff >>> prefix) >>> 0;
    const host = (octetsToUint32(octets) & mask) >>> 0;
    if (host === 0 || host === mask) {
      return { error: `「${trimmed}」不能使用网络地址或广播地址作为浮动 VIP` };
    }
  }
  return { ip: octets.join("."), prefix, normalized: `${octets.join(".")}/${prefix}` };
}

function suggestVipInSubnet(
  hostIp?: string | null,
  subnet?: string | null,
  fallbackCidr = "192.168.1.250/24"
): string {
  const prefixMatch = subnet && /\/(\d{1,2})$/.exec(subnet.trim());
  const prefix = prefixMatch ? Number(prefixMatch[1]) : 24;
  const hostOctets = hostIp ? parseIpv4(hostIp) : null;
  if (!hostOctets || !isGlobalUnicastIpv4(hostOctets) || prefix !== 24) {
    return fallbackCidr;
  }
  const candidateLast = hostOctets[3] === 250 ? 249 : 250;
  return `${hostOctets[0]}.${hostOctets[1]}.${hostOctets[2]}.${candidateLast}/24`;
}

export function buildInitialHaDraft(
  status?: HAStatus | null,
  pool?: GatewayPoolResponse | null,
  gatewayNetwork?: GatewayNetworkInfo | null
): HaDraft {
  const cfg = status?.config;
  const standbys = getStandbyCandidates(pool);
  const firstActiveStandby =
    standbys.find((g) => g.enabled && !g.maintenance)?.id || standbys[0]?.id || "";

  const savedStandby = (cfg?.standby_gateway_id || "").trim();
  // Preserve any saved standby_gateway_id verbatim so disappeared candidates are surfaced
  // explicitly rather than silently swapped without operator confirmation.
  const standbyId =
    savedStandby && (cfg?.revision ? cfg.revision > 0 : standbys.some((g) => g.id === savedStandby))
      ? savedStandby
      : firstActiveStandby;

  const hasSavedBindings = Boolean(cfg && Array.isArray(cfg.vip_bindings) && cfg.vip_bindings.length > 0);
  let bindings: VIPBinding[];
  if (hasSavedBindings && cfg) {
    bindings = cfg.vip_bindings.map((b) => ({
      role: b.role === "transit" ? "transit" : "lan",
      iface: b.iface || "",
      vip_cidr: b.vip_cidr || "",
    }));
  } else {
    const lanIface =
      gatewayNetwork?.lan_iface && gatewayNetwork.lan_iface !== "auto"
        ? gatewayNetwork.lan_iface
        : "eth0";
    bindings = [
      {
        role: "lan",
        iface: lanIface,
        vip_cidr: suggestVipInSubnet(
          gatewayNetwork?.lan_ip,
          gatewayNetwork?.lan_subnet,
          "192.168.1.250/24"
        ),
      },
    ];
    if (gatewayNetwork?.network_mode === "pbr_return" && gatewayNetwork.transit_iface) {
      bindings.push({
        role: "transit",
        iface: gatewayNetwork.transit_iface,
        vip_cidr: suggestVipInSubnet(
          gatewayNetwork.transit_ip || gatewayNetwork.pbr_gw,
          gatewayNetwork.transit_subnet,
          "10.0.0.250/24"
        ),
      });
    }
  }

  let witnessIpsText = "";
  if (cfg && cfg.revision > 0) {
    witnessIpsText = (cfg.witness_ips || []).join(", ");
  } else if (gatewayNetwork) {
    const autoWitness: string[] = [];
    if (gatewayNetwork.lan_gateway_ip && parseIpv4(gatewayNetwork.lan_gateway_ip)) {
      autoWitness.push(gatewayNetwork.lan_gateway_ip.trim());
    }
    if (
      gatewayNetwork.network_mode === "pbr_return" &&
      gatewayNetwork.pbr_gw &&
      parseIpv4(gatewayNetwork.pbr_gw) &&
      !autoWitness.includes(gatewayNetwork.pbr_gw.trim())
    ) {
      autoWitness.push(gatewayNetwork.pbr_gw.trim());
    }
    witnessIpsText = autoWitness.join(", ");
  } else {
    witnessIpsText = "192.168.1.1";
  }

  return {
    standby_gateway_id: standbyId,
    vip_bindings: bindings,
    witness_ips_text: witnessIpsText,
    heartbeat_port: String(cfg?.heartbeat_port || 5394),
    advertise_interval_ms: String(cfg?.advertise_interval_ms || 1000),
    dead_interval_ms: String(cfg?.dead_interval_ms || 3000),
    reload_hold_sec: String(cfg?.reload_hold_sec || 10),
    preempt: Boolean(cfg?.preempt),
    preempt_delay_sec: String(cfg?.preempt_delay_sec || 300),
  };
}

export function validateHaDraft(
  draft: HaDraft,
  pool?: GatewayPoolResponse | null
): HaDraftValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  if (pool) {
    const standbyIssue = getStandbySelectionIssue(draft.standby_gateway_id, pool);
    if (standbyIssue) {
      errors.push(standbyIssue.label);
    }
  }

  if (!Array.isArray(draft.vip_bindings) || draft.vip_bindings.length === 0) {
    errors.push("请至少配置一条浮动 VIP 绑定");
  }

  const seenIps = new Set<string>();
  const normalizedBindings: VIPBinding[] = [];

  (draft.vip_bindings || []).forEach((row, index) => {
    const idx = index + 1;
    const role = row.role;
    if (role !== "lan" && role !== "transit") {
      errors.push(`第 ${idx} 条 VIP 角色无效`);
    }
    const iface = (row.iface || "").trim();
    if (!iface || !IFACE_NAME_RE.test(iface)) {
      errors.push(`第 ${idx} 条网卡名称无效（支持字母、数字及 _.-，最长 15 位，例如 eth0 或 eth0.90）`);
    }
    const parsed = parseValidVipCidr(row.vip_cidr);
    if ("error" in parsed) {
      errors.push(`第 ${idx} 条浮动 VIP：${parsed.error}`);
    } else {
      if (seenIps.has(parsed.ip)) {
        errors.push(`第 ${idx} 条浮动 VIP 地址 ${parsed.ip} 与其他条目重复`);
      } else {
        seenIps.add(parsed.ip);
      }
      normalizedBindings.push({
        role: role === "transit" ? "transit" : "lan",
        iface,
        vip_cidr: parsed.normalized,
      });
    }
  });

  const rawWitnesses = (draft.witness_ips_text || "")
    .split(/[\s,，;；]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const witnessIps: string[] = [];
  for (const w of rawWitnesses) {
    const octets = parseIpv4(w);
    if (!octets || !isGlobalUnicastIpv4(octets)) {
      errors.push(`仲裁主路由 IP「${w}」不是有效的单播 IPv4 地址`);
      continue;
    }
    const norm = octets.join(".");
    if (seenIps.has(norm)) {
      errors.push(`仲裁主路由 IP「${norm}」不能与浮动 VIP 或其他仲裁地址重复`);
      continue;
    }
    seenIps.add(norm);
    witnessIps.push(norm);
  }

  if (witnessIps.length === 0) {
    warnings.push("留空仲裁主路由 IP 将停用脑裂仲裁保护，仅建议在隔离测试环境使用");
  }

  const parseIntField = (raw: string, label: string, min: number, max: number): number | null => {
    const trimmed = (raw || "").trim();
    if (!/^\d+$/.test(trimmed)) {
      errors.push(`${label}需为 ${min} 至 ${max} 之间的整数`);
      return null;
    }
    const num = Number(trimmed);
    if (!Number.isInteger(num) || num < min || num > max) {
      errors.push(`${label}需在 ${min} 至 ${max} 之间`);
      return null;
    }
    return num;
  };

  const heartbeatPort = parseIntField(draft.heartbeat_port, "心跳端口", 1, 65535);
  const advertiseMs = parseIntField(draft.advertise_interval_ms, "心跳发送间隔", 250, 5000);
  const deadMs = parseIntField(draft.dead_interval_ms, "故障判定超时", 1000, 30000);
  const reloadHoldSec = parseIntField(draft.reload_hold_sec, "热重载保护时长", 3, 15);
  const preemptDelaySec = parseIntField(draft.preempt_delay_sec, "抢回等待时长", 10, 3600);

  if (advertiseMs !== null && deadMs !== null && deadMs <= advertiseMs) {
    errors.push("故障判定超时必须大于心跳发送间隔");
  }

  if (errors.length > 0) {
    return { ok: false, errors, warnings };
  }

  const payload: HAConfigPut = {
    vip_bindings: normalizedBindings,
    witness_ips: witnessIps,
    heartbeat_port: heartbeatPort!,
    advertise_interval_ms: advertiseMs!,
    dead_interval_ms: deadMs!,
    reload_hold_sec: reloadHoldSec!,
    preempt: Boolean(draft.preempt),
    preempt_delay_sec: preemptDelaySec!,
  };

  if (draft.standby_gateway_id.trim()) {
    payload.standby_gateway_id = draft.standby_gateway_id.trim();
  }

  return { ok: true, errors: [], warnings, payload };
}

export function extractHaPreflightFromError(err: unknown): HAPreflight | null {
  if (!err || typeof err !== "object") return null;
  const candidate = err as { preflight?: unknown; payload?: { preflight?: unknown } };
  const raw = candidate.preflight ?? candidate.payload?.preflight;
  if (!raw || typeof raw !== "object") return null;
  const pf = raw as Partial<HAPreflight>;
  if (typeof pf.ok !== "boolean" || !Array.isArray(pf.checks)) return null;
  return raw as HAPreflight;
}

export function formatPreflightStatusMeta(status: HACheck["status"]): {
  label: string;
  bg: string;
  fg: string;
} {
  switch (status) {
    case "pass":
      return { label: "通过", bg: "var(--good-soft)", fg: "var(--good-ink)" };
    case "warn":
      return { label: "警告", bg: "var(--warning-soft)", fg: "var(--warning-ink)" };
    default:
      return { label: "失败", bg: "var(--critical-soft)", fg: "var(--critical-ink)" };
  }
}

export function announceHaChanged(): void {
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent(HA_CHANGED_EVENT));
  }
}
