import type { DeploymentMode, DnsProvider, GatewayNetworkInfo, FeatureFlags } from "../types";

export type GuideNetworkMode = "client_only" | "side_router" | "pbr_return";
export type RouterPlatformId =
  | "unifi"
  | "ikuai"
  | "openwrt"
  | "routeros"
  | "opnsense"
  | "consumer-router";
export type RouterVariantId = "side_router" | "pbr_return" | "single_device" | "full_lan";

export interface GuideNetworkInfo {
  lanIface: string;
  transitIface: string;
  lanSource: "live" | "host" | "example";
  lanGatewaySource: "live" | "inferred" | "example";
  transitSource: "live" | "inferred" | "example";
  gatewayIp: string;
  lanGatewayIp: string;
  lanSubnet: string;
  canaryIp: string;
  transitRouterIp: string;
  transitGatewayIp: string;
  transitSubnet: string;
  detectedFromHost: boolean;
  transitOverlapFallback: boolean;
}

export interface TopologyModeSpec {
  id: GuideNetworkMode;
  title: string;
  shortTitle: string;
  badge: string;
  blastRadius: string;
  summary: string;
  trafficPath: string;
  pros: string[];
  cons: string[];
  bestFor: string;
  envHint: string;
}

export interface RouterVariantSpec {
  id: RouterVariantId;
  label: string;
  diagramKind: "side_router" | "pbr_return" | "consumer_canary" | "client_only";
  summary: string;
  envSnippet: string;
  steps: { title: string; detail: string; menuPath?: string }[];
  commands?: { label: string; code: string }[];
  verifyCommands: string;
  pitfall: string;
  rollback: string;
}

export interface RouterApiIntegrationSpec {
  title: string;
  badge: string;
  unifiMenuPath: string;
  policygatePath: string;
  benefits: string[];
  note: string;
}

export interface RouterGuideSpec {
  id: RouterPlatformId;
  name: string;
  shortName: string;
  tagline: string;
  apiIntegration?: RouterApiIntegrationSpec;
  variants: RouterVariantSpec[];
}

export interface TriageCardSpec {
  id: string;
  title: string;
  severity: "critical" | "warning" | "info";
  symptom: string;
  checks: { label: string; cmd: string }[];
  causes: string[];
  recovery: string;
}

export interface GuideNetworkOverrides {
  lanGatewayIp?: string;
  gatewayIp?: string;
  transitSubnet?: string;
}

export interface GuideNetworkConflict {
  level: "error" | "warning";
  message: string;
}

export interface GuideNetworkOverrideResult {
  net: GuideNetworkInfo;
  fieldErrors: Partial<Record<keyof GuideNetworkOverrides, string>>;
  conflicts: GuideNetworkConflict[];
  hasCustomOverrides: boolean;
}

export interface ParsedIpv4Cidr {
  cidr: string;
  network: string;
  networkInt: number;
  broadcastInt: number;
  maskInt: number;
  prefix: number;
  routerIp: string;
  gatewayIp: string;
}

export const DEFAULT_GATEWAY_IP = "192.168.1.2";
export const DEFAULT_LAN_GATEWAY_IP = "192.168.1.1";
export const DEFAULT_LAN_SUBNET = "192.168.1.0/24";
export const DEFAULT_CANARY_IP = "192.168.1.100";
export const DEFAULT_TRANSIT_ROUTER_IP = "172.28.90.1";
export const DEFAULT_TRANSIT_GATEWAY_IP = "172.28.90.2";
export const DEFAULT_TRANSIT_SUBNET = "172.28.90.0/24";
export const FALLBACK_TRANSIT_ROUTER_IP = "172.28.10.1";
export const FALLBACK_TRANSIT_GATEWAY_IP = "172.28.10.2";
export const FALLBACK_TRANSIT_SUBNET = "172.28.10.0/24";

function ipv4ToInt(host: string): number | null {
  const cleaned = (host || "").trim();
  const parts = cleaned.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => {
    if (!/^\d{1,3}$/.test(p)) return -1;
    if (p.length > 1 && p.startsWith("0")) return -1;
    const n = Number(p);
    return n >= 0 && n <= 255 ? n : -1;
  });
  if (nums.some((n) => n < 0)) return null;
  return (((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]) >>> 0);
}

function intToIpv4(num: number): string {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join(".");
}

function isPrivateIpv4Int(num: number): boolean {
  const a = (num >>> 24) & 255;
  const b = (num >>> 16) & 255;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

export function isPrivateIpv4(host: string): boolean {
  const ipInt = ipv4ToInt(host);
  return ipInt !== null && isPrivateIpv4Int(ipInt);
}

export function parseIpv4Cidr(cidr: string): ParsedIpv4Cidr | null {
  const cleaned = (cidr || "").trim();
  const parts = cleaned.split("/");
  if (parts.length !== 2) return null;
  const [ipPart, prefixPart] = parts;
  if (!/^(?:[89]|[12]\d|30)$/.test(prefixPart)) return null;
  const ipInt = ipv4ToInt(ipPart);
  if (ipInt === null) return null;
  const prefix = Number(prefixPart);
  const maskInt = (0xffffffff << (32 - prefix)) >>> 0;
  const networkInt = (ipInt & maskInt) >>> 0;
  const broadcastInt = (networkInt | (~maskInt >>> 0)) >>> 0;
  if (!isPrivateIpv4Int(networkInt) || !isPrivateIpv4Int(broadcastInt)) {
    return null;
  }
  const network = intToIpv4(networkInt);
  return {
    cidr: `${network}/${prefix}`,
    network,
    networkInt,
    broadcastInt,
    maskInt,
    prefix,
    routerIp: intToIpv4((networkInt + 1) >>> 0),
    gatewayIp: intToIpv4((networkInt + 2) >>> 0),
  };
}

function containsIp(subnet: ParsedIpv4Cidr, ip: string): boolean {
  const value = ipv4ToInt(ip);
  return value !== null && value >= subnet.networkInt && value <= subnet.broadcastInt;
}

export function cidrsOverlap(cidrA: string, cidrB: string): boolean {
  const a = parseIpv4Cidr(cidrA);
  const b = parseIpv4Cidr(cidrB);
  if (!a || !b) return false;
  return a.networkInt <= b.broadcastInt && b.networkInt <= a.broadcastInt;
}

export function extractPrivateHostFromUrl(raw?: string | null): string {
  if (!raw) return "";
  try {
    const parsed = new URL(raw.includes("://") ? raw : `http://${raw}`);
    return isPrivateIpv4(parsed.hostname) ? parsed.hostname : "";
  } catch {
    return "";
  }
}

function guideIface(name: string | undefined, fallback: string): string {
  return name && name !== "auto" && /^[a-zA-Z0-9_.-]{1,15}$/.test(name) ? name : fallback;
}

export function deriveGuideNetworkInfo(opts?: {
  windowHostname?: string | null;
  subBaseUrl?: string | null;
  gatewayNetwork?: GatewayNetworkInfo | null;
}): GuideNetworkInfo {
  const live = opts?.gatewayNetwork;
  const privateIp = (ip?: string | null) => ip && isPrivateIpv4(ip) ? ip.trim() : "";
  const host = privateIp(opts?.windowHostname) || extractPrivateHostFromUrl(opts?.subBaseUrl);
  const lanIp = privateIp(live?.lan_ip);
  const gatewayIp = lanIp || host || DEFAULT_GATEWAY_IP;
  const prefix = gatewayIp.slice(0, gatewayIp.lastIndexOf("."));
  const measuredLan = parseIpv4Cidr(live?.lan_subnet || "");
  const lan = measuredLan && containsIp(measuredLan, gatewayIp) ? measuredLan : parseIpv4Cidr(`${prefix}.0/24`)!;
  const router = privateIp(live?.lan_gateway_ip);
  const measuredRouter = router && router !== gatewayIp && containsIp(lan, router) ? router : "";
  const lanGatewayIp = measuredRouter || (gatewayIp === lan.routerIp
    ? intToIpv4(lan.broadcastInt - 1) : lan.routerIp);
  // Keep the sample client inside measured LANs with a non-/24 mask.
  const canaryIp = [100, 101, 3, 4, 5].map(offset => lan.networkInt + offset)
    .filter(ip => ip < lan.broadcastInt).map(intToIpv4)
    .find(ip => ip !== gatewayIp && ip !== lanGatewayIp) || lan.gatewayIp;
  const pbr = privateIp(live?.pbr_gw);
  const transitIp = privateIp(live?.transit_ip);
  const measuredTransit = parseIpv4Cidr(live?.transit_subnet || "");
  const transit = measuredTransit || parseIpv4Cidr(`${pbr || transitIp}/24`);
  const transitOverlapFallback = !transit && cidrsOverlap(lan.cidr, DEFAULT_TRANSIT_SUBNET);
  const example = transitOverlapFallback ? FALLBACK_TRANSIT_SUBNET : DEFAULT_TRANSIT_SUBNET;
  const segment = transit || parseIpv4Cidr(example)!;
  const transitRouterIp = pbr || (transitIp === segment.routerIp ? segment.gatewayIp : segment.routerIp);
  return {
    gatewayIp,
    lanGatewayIp,
    lanSubnet: lan.cidr,
    canaryIp,
    transitRouterIp,
    transitGatewayIp: transitIp || (transitRouterIp === segment.gatewayIp ? segment.routerIp : segment.gatewayIp),
    transitSubnet: segment.cidr,
    lanIface: guideIface(live?.lan_iface, "eth0"),
    transitIface: guideIface(live?.transit_iface, "eth0.90"),
    lanSource: lanIp ? "live" : host ? "host" : "example",
    lanGatewaySource: measuredRouter ? "live" : lanIp || host ? "inferred" : "example",
    transitSource: measuredTransit && pbr && transitIp && pbr !== transitIp &&
      containsIp(measuredTransit, pbr) && containsIp(measuredTransit, transitIp)
      ? "live" : transit ? "inferred" : "example",
    detectedFromHost: !lanIp && Boolean(host),
    transitOverlapFallback,
  };
}

export function applyGuideNetworkOverrides(
  base: GuideNetworkInfo,
  overrides?: GuideNetworkOverrides
): GuideNetworkOverrideResult {
  const rawLanGw = (overrides?.lanGatewayIp ?? "").trim();
  const rawGw = (overrides?.gatewayIp ?? "").trim();
  const rawTransit = (overrides?.transitSubnet ?? "").trim();
  const hasCustomOverrides = Boolean(rawLanGw || rawGw || rawTransit);

  const fieldErrors: Partial<Record<keyof GuideNetworkOverrides, string>> = {};
  let gatewayIp = base.gatewayIp;
  let lanGatewayIp = base.lanGatewayIp;
  let lanSubnet = base.lanSubnet;
  let canaryIp = base.canaryIp;
  let transitRouterIp = base.transitRouterIp;
  let transitGatewayIp = base.transitGatewayIp;
  let transitSubnet = base.transitSubnet;
  let transitOverlapFallback = base.transitOverlapFallback;

  if (rawGw) {
    if (isPrivateIpv4(rawGw)) {
      gatewayIp = rawGw;
      const octets = rawGw.split(".");
      const prefix = `${octets[0]}.${octets[1]}.${octets[2]}`;
      lanSubnet = `${prefix}.0/24`;
      canaryIp = octets[3] === "100" ? `${prefix}.101` : `${prefix}.100`;
      if (!rawLanGw) {
        lanGatewayIp = octets[3] === "1" ? `${prefix}.254` : `${prefix}.1`;
      }
    } else {
      fieldErrors.gatewayIp = "请输入合法私网 IPv4 地址（如 192.168.1.2）";
    }
  }

  if (rawLanGw) {
    if (isPrivateIpv4(rawLanGw)) {
      lanGatewayIp = rawLanGw;
    } else {
      fieldErrors.lanGatewayIp = "请输入合法私网 IPv4 地址（如 192.168.1.1 或 192.168.1.254）";
    }
  }

  if (rawTransit) {
    const parsedTransit = parseIpv4Cidr(rawTransit);
    if (parsedTransit) {
      transitSubnet = parsedTransit.cidr;
      transitRouterIp = parsedTransit.routerIp;
      transitGatewayIp = parsedTransit.gatewayIp;
      transitOverlapFallback = false;
    } else {
      fieldErrors.transitSubnet = "请输入合法私网 CIDR（掩码 /8~/30，如 172.28.90.0/24）";
    }
  }

  const conflicts: GuideNetworkConflict[] = [];
  if (cidrsOverlap(lanSubnet, transitSubnet)) {
    conflicts.push({
      level: "error",
      message: `中转网段（${transitSubnet}）与当前主网（${lanSubnet}）重叠，请改用家里未占用的私网段。`,
    });
  }
  if (lanGatewayIp === gatewayIp) {
    conflicts.push({
      level: "error",
      message: `主路由 LAN IP 与 PolicyGate 宿主机 IP 不能同为 ${gatewayIp}，请核对地址。`,
    });
  }
  const parsedLan = parseIpv4Cidr(lanSubnet);
  const lanGwInt = ipv4ToInt(lanGatewayIp);
  if (
    parsedLan &&
    lanGwInt !== null &&
    (lanGwInt < parsedLan.networkInt || lanGwInt > parsedLan.broadcastInt)
  ) {
    conflicts.push({
      level: "warning",
      message: `主路由 IP（${lanGatewayIp}）与宿主机不在同一 ${lanSubnet} 网段，请核对掩码与地址。`,
    });
  }

  return {
    net: {
      ...base,
      gatewayIp,
      lanGatewayIp,
      lanSubnet,
      canaryIp,
      transitRouterIp,
      transitGatewayIp,
      transitSubnet,
      transitOverlapFallback,
    },
    fieldErrors,
    conflicts,
    hasCustomOverrides,
  };
}

export function mapDeploymentToGuideMode(mode?: DeploymentMode | string | null): GuideNetworkMode | null {
  if (mode === "client_only") return "client_only";
  if (mode === "side_router") return "side_router";
  if (mode === "pbr_router" || mode === "pbr_return") return "pbr_return";
  return null;
}

export function renderGuideTemplate(text: string, net: GuideNetworkInfo): string {
  return text
    .replace(/\{\{LAN_NETMASK\}\}/g, () => intToIpv4(parseIpv4Cidr(net.lanSubnet)!.maskInt))
    .replace(/\{\{LAN_PREFIX\}\}/g, net.lanSubnet.split("/")[1])
    .replace(/\{\{LAN_IFACE\}\}/g, net.lanIface)
    .replace(/\{\{TRANSIT_IFACE\}\}/g, net.transitIface)
    .replace(/\{\{TRANSIT_PREFIX\}\}/g, net.transitSubnet.split("/")[1])
    .replace(/\{\{GW_IP\}\}/g, net.gatewayIp)
    .replace(/\{\{LAN_GW\}\}/g, net.lanGatewayIp)
    .replace(/\{\{LAN_SUBNET\}\}/g, net.lanSubnet)
    .replace(/\{\{CANARY_IP\}\}/g, net.canaryIp)
    .replace(/\{\{TRANSIT_GW\}\}/g, net.transitRouterIp)
    .replace(/\{\{TRANSIT_PG\}\}/g, net.transitGatewayIp)
    .replace(/\{\{TRANSIT_SUBNET\}\}/g, net.transitSubnet);
}

export function guideDnsProvider(features?: Pick<FeatureFlags, "dns_provider" | "effective_dns_provider">) {
  return features?.effective_dns_provider ?? features?.dns_provider;
}

export function formatDnsSummary(opts: {
  dnsProvider?: DnsProvider | string | null;
  aghConfigured?: boolean;
}): string {
  if (opts.dnsProvider === "builtin") return "内置 DNS (:53)";
  if (opts.dnsProvider === "adguard") return "外接 AdGuard Home";
  if (opts.dnsProvider === "disabled") return "已停用面板 DNS";
  if (opts.dnsProvider === "auto") {
    if (opts.aghConfigured === true) return "自动（AdGuard Home）";
    if (opts.aghConfigured === false) return "自动（内置 DNS :53）";
    return "自动（状态待检测）";
  }
  return "未连接 / 未知";
}

export const TOPOLOGY_MODES: TopologyModeSpec[] = [
  {
    id: "client_only",
    title: "纯客户端订阅（client_only）",
    shortTitle: "纯客户端订阅",
    badge: "零改动路由",
    blastRadius: "极低（仅影响开启客户端的终端）",
    summary: "不接管局域网默认网关，仅由面板统一生成并托管 sing-box / Mihomo / Surge 订阅链接。",
    trafficPath: "终端客户端自行分流 -> 直连走主路由，海外走代理节点；路由器保持原状。",
    pros: [
      "零侵入主路由，无需调整 DHCP、VLAN 或宿主机防火墙",
      "任何时候都不会引起全屋断网，适合先体验或移动设备为主的场景",
    ],
    cons: [
      "无法直接覆盖游戏主机、电视盒子或无代理客户端的局域网终端",
      "不提供网关级透明分流与全屋 DNS 统一接管",
    ],
    bestFor: "仅需统一管理多端订阅、或在没有 Linux 透明网关宿主机时使用。",
    envHint: "无需启动透明代理数据面，直接部署独立 panel 或保持 GATEWAY_NETWORK_MODE=none。",
  },
  {
    id: "side_router",
    title: "单网口旁路由（side_router）",
    shortTitle: "单网口旁路由",
    badge: "上手最简",
    blastRadius: "中等（修改 DHCP 网关时影响已续租终端）",
    summary: "主路由通过 DHCP（或单机静态配置）将网关与 DNS 指向 PolicyGate，实现单网口透明分流。",
    trafficPath: "终端 -> PolicyGate ({{GW_IP}}) TProxy/DNS -> 直连经主路由 ({{LAN_GW}}) 出网，海外走代理。",
    pros: [
      "只需单张 LAN 网卡，无需配置 VLAN 或复杂策略路由",
      "支持先仅在 1 台设备手工改网关做灰度，确认无误再放开全屋 DHCP",
    ],
    cons: [
      "修改全屋 DHCP 前必须先将宿主机自身设为静态 IP（默认网关指向主路由 {{LAN_GW}}）并设 send_redirects=0",
      "旁路由停机时指向它的终端会断网，需将网关与 DNS 改回主路由 {{LAN_GW}} 并刷新租约",
    ],
    bestFor: "单网卡迷你主机 / 虚拟机 / 家用硬路由用户，希望快速实现透明网关。",
    envHint: "GATEWAY_NETWORK_MODE=side_router · GATEWAY_LAN_IFACE={{LAN_IFACE}} · GATEWAY_LAN_IP={{GW_IP}}",
  },
  {
    id: "pbr_return",
    title: "多线策略路由 PBR（pbr_return）",
    shortTitle: "多线策略路由 PBR",
    badge: "推荐生产",
    blastRadius: "最低（保留有效 DNS 时禁 PBR 即秒级直连；网关停机且为唯一 DNS 时需同步恢复主路由 DNS）",
    summary: "终端默认网关仍留在主路由，由主路由经独立中转口/VLAN 将目标流量策略路由至 PolicyGate，且不做源地址伪装（Exclude NAT）。中转网段（如 {{TRANSIT_SUBNET}}）可任选家里未占用的私网段，避开现有主网/VLAN/Docker 网段。",
    trafficPath: "终端 -> 主路由 ({{LAN_GW}}) -> 中转口 ({{TRANSIT_GW}} -> {{TRANSIT_PG}}) -> PolicyGate 对称回程。",
    pros: [
      "主路由仍是默认网关；在网关 DNS 仍在线或主路由保留有效 DNS 时，停用 PBR 规则即可秒级回退直连",
      "配合 Exclude NAT 完整保留终端真实源 IP，RealIP 架构无 FakeIP 兼容隐患",
      "可按单台灰度设备（{{CANARY_IP}}）或网段精细控制哪些终端进入透明代理",
    ],
    cons: [
      "主路由需支持策略路由（PBR）与中转口 Exclude NAT（UniFi / 爱快 / OpenWrt / RouterOS / OPNsense）",
      "若将全屋 DHCP Option 6 唯一指向 PolicyGate，网关停机回滚时须同步恢复主路由 DNS 并续租",
    ],
    bestFor: "UniFi、爱快、OpenWrt、RouterOS、OPNsense 等支持 PBR 的网络，追求高可用与可观测性。",
    envHint: "GATEWAY_NETWORK_MODE=pbr_return · GATEWAY_TRANSIT_IFACE={{TRANSIT_IFACE}} · GATEWAY_PBR_GW={{TRANSIT_GW}}",
  },
];

export const ROUTER_CAPABILITY_BANNER =
  "数据面组网（旁路由 / PBR）完整支持全部 6 类路由器；控制面设备同步已原生支持 UniFi（设备同步 + DDNS 读取 WAN IP）、爱快 iKuai（3.x/4.x 只读设备名同步）、OpenWrt（纯 Go SSH 只读设备名同步，零插件通吃衍生固件）与华硕路由器（ASUSWRT / Merlin / KoolShare / AiMesh，支持纯 Go SSH 与 HTTP(S) WebUI 免开 SSH 只读同步），所有路由均可用手动设备别名 + conn-agent 容器归因。";

export const HA_FLOATING_VIP_GUIDE = {
  title: "高可用浮动 VIP 组网（双机热备）",
  badge: "可选进阶 · 展开查看",
  summary:
    "部署主备两台原生网关（如 192.168.1.2 与 192.168.1.3）并启用内置高可用后，无需在主路由配置任何热备/VRRP 协议，只需将路由器指向浮动 VIP 即可：",
  points: [
    "LAN 浮动 VIP（示例 192.168.1.250）：替换单机指南中的 DHCP DNS 与旁路由默认网关地址，内置 :53 DNS 会精确沿 VIP 原地址回包。",
    "Transit 浮动 VIP（示例 10.0.0.250，仅多线 PBR）：替换主路由策略路由下一跳地址；多网卡 VIP 组原子切换，绝不会发生 LAN 与中转口分裂。",
    "防环路与上线顺序：主路由 PBR 源地址必须同时排除主网关与备用网关两台宿主机自身固定 IP；务必按「运行预检 (13 类) → 启用高可用 → 单机灰度（192.168.1.100）→ 受控切换演练」顺序验收通过后再切换全网路由。",
  ],
};

export const ROUTER_GUIDES: RouterGuideSpec[] = [
  {
    id: "unifi",
    name: "UniFi（UCG / UDM / Gateway）",
    shortName: "UniFi",
    tagline: "支持 DHCP 单网口旁路由与独立中转 VLAN 策略路由（PBR + Exclude NAT），并原生内置只读 API 联动。",
    apiIntegration: {
      title: "可选进阶：开启 UniFi API 联动",
      badge: "只读 API · 热配置",
      unifiMenuPath: "Settings -> Control Plane -> Integrations（创建只读 Integration API Key）",
      policygatePath: "系统设置 -> 外部订阅代理与可选集成 -> UniFi 设备名称同步（或初始化引导第 3 步）",
      benefits: [
        "自动同步局域网设备别名、主机名、MAC 与在线状态，赋能「实时连接、流量大盘、DNS 查询日志、设备中心」4 个页面",
        "远程接入（DDNS）可直接复用 UniFi API 读取主路由指定 WAN 口真实公网 IP，免重启热生效",
      ],
      note: "填入 https://{{LAN_GW}}、API Key 与 Site（默认 default），自签证书保持不勾选校验，点「测试 UniFi」通过后保存即可。",
    },
    variants: [
      {
        id: "side_router",
        label: "单网口旁路由",
        diagramKind: "side_router",
        summary: "先为宿主机配置静态网络（网关指主路由 {{LAN_GW}}），再将 LAN DHCP 网关与 DNS 指向 PolicyGate（{{GW_IP}}）。",
        envSnippet: `GATEWAY_NETWORK_MODE=side_router
GATEWAY_LAN_IFACE={{LAN_IFACE}}
GATEWAY_LAN_SUBNET={{LAN_SUBNET}}
GATEWAY_LAN_IP={{GW_IP}}`,
        steps: [
          {
            title: "先在宿主机本机配置静态 IP（防网关自指环路）",
            menuPath: "宿主机 netplan / systemd-networkd + UniFi Fixed IP 预留",
            detail: "在修改 LAN DHCP 前，先将 PolicyGate 宿主机设为静态 IP {{GW_IP}}/{{LAN_PREFIX}}（默认网关固定为 {{LAN_GW}}，DNS 为 {{LAN_GW}} 或 223.5.5.5），并开启 ip_forward=1、send_redirects=0。仅设 MAC 静态租约仍会下发 LAN 级网关指向自己！",
          },
          {
            title: "调整 DHCP Gateway IP 与 DNS Server",
            menuPath: "Settings -> Networks -> Default -> Advanced (Manual) -> DHCP Service Management",
            detail: "勾选 DHCP Gateway IP 并填入 {{GW_IP}}；在 DHCP DNS Server 中仅填 {{GW_IP}}，避免终端绕开内置 DNS。",
          },
          {
            title: "收口 IPv6 RA（若未启用 IPv6 代理）",
            menuPath: "Settings -> Networks -> Default -> IPv6 -> None",
            detail: "当 GATEWAY_ENABLE_IPV6=0 时建议先关闭 LAN IPv6，避免终端直出 IPv6 绕过分流规则。",
          },
        ],
        verifyCommands: `dig +short +time=2 @{{GW_IP}} www.baidu.com
curl -I --max-time 5 https://www.baidu.com
curl -I --max-time 5 https://www.google.com`,
        pitfall: "切勿仅靠 Fixed IP 租约而不改宿主机静态路由，也切勿在未配置 send_redirects=0 时上线单网口旁路由，否则会导致宿主机失联或 ICMP 重定向断流。",
        rollback: "回到 Settings -> Networks -> Default，取消自定义 DHCP Gateway IP（恢复 {{LAN_GW}}）并将 DNS 改为 Auto，按需恢复原 IPv6 设置；终端重连 Wi-Fi/续租后执行 dig +short www.baidu.com 确认恢复。",
      },
      {
        id: "pbr_return",
        label: "多线 PBR（推荐）",
        diagramKind: "pbr_return",
        summary: "新增独立中转 VLAN（{{TRANSIT_SUBNET}}），主路由保持默认网关并用 PBR + Exclude NAT 先对单台灰度机（{{CANARY_IP}}）引流至 {{TRANSIT_PG}}。",
        envSnippet: `GATEWAY_NETWORK_MODE=pbr_return
GATEWAY_LAN_IFACE={{LAN_IFACE}}
GATEWAY_LAN_SUBNET={{LAN_SUBNET}}
GATEWAY_LAN_IP={{GW_IP}}
GATEWAY_TRANSIT_IFACE={{TRANSIT_IFACE}}
GATEWAY_PBR_GW={{TRANSIT_GW}}`,
        steps: [
          {
            title: "创建独立中转 VLAN（如 VLAN 90）",
            menuPath: "Settings -> Networks -> New Virtual Network",
            detail: "网段设为 {{TRANSIT_SUBNET}}（UniFi 网关 {{TRANSIT_GW}}；中转网段可任选家里未占用的私网段，避开现有主网/VLAN/Docker 网段），将该 VLAN 放行到连接 PolicyGate 宿主机的交换机端口；宿主机配置 {{TRANSIT_IFACE}} 静态地址 {{TRANSIT_PG}}/{{TRANSIT_PREFIX}}（中转口不设默认网关）。",
          },
          {
            title: "新增策略路由（仅选 1 台测试设备灰度）",
            menuPath: "Settings -> Routing -> Policy-Based Routes -> Create Entry",
            detail: "What to Route 选 All Traffic，Source 先选 1 台测试设备 {{CANARY_IP}}（严禁包含 PolicyGate 自身 {{GW_IP}}），Next Hop / Interface 指向 {{TRANSIT_PG}}。灰度阶段仅在该测试机手动设 DNS={{GW_IP}}，暂不改全屋 DHCP Option 6。",
          },
          {
            title: "配置 Exclude NAT 并放行健康探针",
            menuPath: "Settings -> Routing -> NAT -> Exclude NAT",
            detail: "对中转 VLAN 出向流量关闭源地址伪装以保留真实终端 IP；确认 PBR_PEER_IP={{TRANSIT_GW}} 与主路由探针源 IP 一致。灰度全通过后再按需将全屋 DHCP DNS 设为 {{GW_IP}}。",
          },
        ],
        verifyCommands: `ip -4 route show table 90
nft list table inet policygate_pbr | head -n 30
dig +short +time=2 @{{GW_IP}} www.google.com`,
        pitfall: "静态 IP 避坑：切忌直接原地把宿主机或中转口的同 IP DHCP 改成 Static 而不重置接口/租期，旧租期到期可能触发接口丢 IP；请重启网络服务后确认 ip addr 显示 forever。",
        rollback: "1）在 Settings -> Routing -> Policy-Based Routes 禁用 PolicyGate 规则（若网关 DNS 在线或未改全屋 DHCP DNS，即刻秒级直连）；2）若全屋 DHCP DNS 唯一指向已停机的 {{GW_IP}}，同步在 Networks -> Default 将 DHCP DNS 改回 Auto/{{LAN_GW}} 并让终端续租，执行 dig +short www.baidu.com 验收恢复。",
      },
    ],
  },
  {
    id: "ikuai",
    name: "爱快（iKuai）",
    shortName: "爱快 iKuai",
    tagline: "支持 DHCP 旁路由及端口/下一跳策略分流（PBR），并原生支持 3.x / 4.x 只读设备名称同步。",
    variants: [
      {
        id: "side_router",
        label: "单网口旁路由",
        diagramKind: "side_router",
        summary: "先在宿主机本机配置静态 IP（网关指爱快 {{LAN_GW}}），再在爱快 DHCP 服务端将网关与首选 DNS 指向 {{GW_IP}}。",
        envSnippet: `GATEWAY_NETWORK_MODE=side_router
GATEWAY_LAN_IFACE={{LAN_IFACE}}
GATEWAY_LAN_SUBNET={{LAN_SUBNET}}
GATEWAY_LAN_IP={{GW_IP}}`,
        steps: [
          {
            title: "先在宿主机配置静态网络与静态预留",
            menuPath: "宿主机静态 IP + 网络设置 -> DHCP设置 -> DHCP静态分配",
            detail: "修改 LAN DHCP 前，先将宿主机本机配置为静态 IP {{GW_IP}}/{{LAN_PREFIX}}（默认网关固定为 {{LAN_GW}}，DNS 为 {{LAN_GW}} 或 223.5.5.5），并在爱快登记静态绑定防止地址冲突。",
          },
          {
            title: "修改 DHCP 下发网关与主 DNS",
            menuPath: "网络设置 -> DHCP设置 -> DHCP服务端 -> 编辑 LAN1",
            detail: "网关填写 {{GW_IP}}，首选 DNS 填写 {{GW_IP}}，备选 DNS 留空（防止终端绕开内置 DNS）。",
          },
          {
            title: "关闭冗余 IPv6 下发",
            menuPath: "网络设置 -> IPv6 -> IPv6设置",
            detail: "未启用 IPv6 透明代理时，关闭 LAN 口 DHCPv6/RA 广播，避免终端走 IPv6 直连绕行。",
          },
        ],
        verifyCommands: `dig +short +time=2 @{{GW_IP}} www.baidu.com
curl -I --max-time 5 https://www.baidu.com
curl -I --max-time 5 https://www.google.com`,
        pitfall: "不要在爱快 DHCP 备选 DNS 中混填公共 DNS（如 223.5.5.5），也不要让宿主机依赖 DHCP 获取指向自己的网关。",
        rollback: "进入 网络设置 -> DHCP设置 -> DHCP服务端，将网关与首选 DNS 改回 {{LAN_GW}} 保存（按需恢复 IPv6），终端重连续租后执行 dig +short www.baidu.com 确认恢复。",
      },
      {
        id: "pbr_return",
        label: "多线 / 下一跳 PBR",
        diagramKind: "pbr_return",
        summary: "通过爱快独立中转网口/VLAN（{{TRANSIT_GW}} <-> {{TRANSIT_PG}}）与下一跳/端口分流，先将测试终端 {{CANARY_IP}} 引流至 PolicyGate。",
        envSnippet: `GATEWAY_NETWORK_MODE=pbr_return
GATEWAY_LAN_IFACE={{LAN_IFACE}}
GATEWAY_LAN_SUBNET={{LAN_SUBNET}}
GATEWAY_LAN_IP={{GW_IP}}
GATEWAY_TRANSIT_IFACE={{TRANSIT_IFACE}}
GATEWAY_PBR_GW={{TRANSIT_GW}}`,
        steps: [
          {
            title: "建立独立中转口或扩展 VLAN",
            menuPath: "网络设置 -> 内外网设置 -> 扩展网卡 / VLAN",
            detail: "为中转接口分配 {{TRANSIT_GW}}/{{TRANSIT_PREFIX}}（中转网段 {{TRANSIT_SUBNET}} 可任选家里未占用的私网段，避开现有主网/VLAN/Docker 网段），与 PolicyGate 的 {{TRANSIT_PG}}/{{TRANSIT_PREFIX}} 同网段互通，且关闭该口多余的源 NAT 伪装。",
          },
          {
            title: "配置下一跳网关 / 端口分流（先单机灰度）",
            menuPath: "流控分流 -> 分流设置 -> 端口分流（或 下一跳网关）",
            detail: "源地址先填测试终端 {{CANARY_IP}}（放量时务必显式排除 {{GW_IP}}），将目标流量引流至下一跳 {{TRANSIT_PG}}。灰度期仅在该测试机手设 DNS={{GW_IP}}。",
          },
          {
            title: "灰度验收后再切全屋 DNS 并核对防环",
            menuPath: "网络设置 -> 静态路由 & DHCP服务端",
            detail: "确认 PolicyGate 自身出网走爱快默认 WAN 不命中分流规则；灰度验收通过后再按需把 DHCP 首选 DNS 指向 {{GW_IP}}（网关仍为 {{LAN_GW}}）。",
          },
        ],
        verifyCommands: `ip -4 route show table 90
nft list table inet policygate_pbr | head -n 30
curl -I --max-time 5 https://www.google.com`,
        pitfall: "务必将 PolicyGate 宿主机 IP（{{GW_IP}}）排除在端口分流源地址之外，否则会形成 爱快 -> PolicyGate -> 爱快 路由环路导致全网卡死。",
        rollback: "1）在 流控分流 -> 分流设置 停用对应规则（若网关 DNS 在线或未改全屋 DHCP DNS，即刻秒级直连）；2）若 DHCP DNS 唯一指向已停机的 {{GW_IP}}，同步在 DHCP服务端 将首选 DNS 改回 {{LAN_GW}} 并让终端续租，执行 dig +short www.baidu.com 验收。",
      },
    ],
  },
  {
    id: "openwrt",
    name: "OpenWrt",
    shortName: "OpenWrt",
    tagline: "支持增量 UCI DHCP 选项 3 & 6 旁路由、pbr / ip rule 策略分流，并原生支持纯 Go SSH 只读设备名自动同步（零插件）。",
    variants: [
      {
        id: "side_router",
        label: "单网口旁路由",
        diagramKind: "side_router",
        summary: "先确保宿主机静态指向主路由（或设 host-level DHCP 例外），再在 OpenWrt LAN DHCP 中增量下发选项 3 与 6 指向 {{GW_IP}}。",
        envSnippet: `GATEWAY_NETWORK_MODE=side_router
GATEWAY_LAN_IFACE={{LAN_IFACE}}
GATEWAY_LAN_SUBNET={{LAN_SUBNET}}
GATEWAY_LAN_IP={{GW_IP}}`,
        steps: [
          {
            title: "先配置宿主机静态路由 + 清理旧代理残留",
            menuPath: "宿主机静态 IP & OpenWrt 系统 -> 启动项 / 防火墙",
            detail: "务必先在 PolicyGate 宿主机本机配置静态 IP {{GW_IP}}/{{LAN_PREFIX}}（默认网关指向 {{LAN_GW}}，DNS 指向 {{LAN_GW}} 或 223.5.5.5；仅靠 OpenWrt MAC 静态租约仍会下发 LAN 级 Option 3 指向自己导致网关断网！），并停用 OpenWrt 上残留的旧代理插件与 53/789x 劫持规则。",
          },
          {
            title: "记录原 IPv6/DHCP 选项并增量添加选项 3 与 6",
            menuPath: "网络 -> 接口 -> LAN -> DHCP 服务器 -> 高级设置 -> DHCP 选项",
            detail: "先查看既有 dhcp_option 与 ra/dhcpv6 状态，增量添加 3,{{GW_IP}} 与 6,{{GW_IP}}（切勿盲目清空全部既有自定义选项），未开启 IPv6 代理时收口 RA 与 DHCPv6。",
          },
        ],
        commands: [
          {
            label: "OpenWrt UCI 增量设置旁路由 DHCP（保留其他自定义选项）",
            code: `# 1. 先记录原有选项与 IPv6 配置，便于完整回滚
uci show dhcp.lan.dhcp_option 2>/dev/null || true
uci get dhcp.lan.ra 2>/dev/null || true
uci get dhcp.lan.dhcpv6 2>/dev/null || true

# 2. 增量添加 Option 3（网关）与 Option 6（DNS），不清空其他 dhcp_option
uci del_list dhcp.lan.dhcp_option='3,{{GW_IP}}' 2>/dev/null || true
uci del_list dhcp.lan.dhcp_option='6,{{GW_IP}}' 2>/dev/null || true
uci add_list dhcp.lan.dhcp_option='3,{{GW_IP}}'
uci add_list dhcp.lan.dhcp_option='6,{{GW_IP}}'
uci set dhcp.lan.ra='disabled'
uci set dhcp.lan.dhcpv6='disabled'
uci commit dhcp
/etc/init.d/dnsmasq restart
[ -x /etc/init.d/odhcpd ] && /etc/init.d/odhcpd restart`,
          },
        ],
        verifyCommands: `uci show dhcp.lan | grep dhcp_option
dig +short +time=2 @{{GW_IP}} www.baidu.com
curl -I --max-time 5 https://www.google.com`,
        pitfall: "仅在 OpenWrt 添加 MAC 静态租约无法避免宿主机收到 Option 3={{GW_IP}}；必须在宿主机使用静态配置（或在 OpenWrt 为该宿主机单独配 host tag 覆盖 Option 3={{LAN_GW}}）。同时务必清场 /etc/nftables.d/ 旧代理规则。",
        rollback: "增量移除 3,{{GW_IP}} 与 6,{{GW_IP}}（不伤及其他 dhcp_option），并恢复原先记录的 ra/dhcpv6（常见为 server）后同步重启 dnsmasq 与 odhcpd：uci del_list dhcp.lan.dhcp_option='3,{{GW_IP}}' && uci del_list dhcp.lan.dhcp_option='6,{{GW_IP}}' && uci set dhcp.lan.ra='server' && uci set dhcp.lan.dhcpv6='server' && uci commit dhcp && /etc/init.d/dnsmasq restart && ([ -x /etc/init.d/odhcpd ] && /etc/init.d/odhcpd restart || true)，终端续租后验证 dig +short www.baidu.com。",
      },
      {
        id: "pbr_return",
        label: "策略路由 PBR",
        diagramKind: "pbr_return",
        summary: "OpenWrt 建立独立中转接口（{{TRANSIT_GW}}/{{TRANSIT_PREFIX}}，关闭 Masquerade），通过 pbr 插件或 ip rule 先对灰度终端 {{CANARY_IP}} 引流至 {{TRANSIT_PG}}。",
        envSnippet: `GATEWAY_NETWORK_MODE=pbr_return
GATEWAY_LAN_IFACE={{LAN_IFACE}}
GATEWAY_LAN_SUBNET={{LAN_SUBNET}}
GATEWAY_LAN_IP={{GW_IP}}
GATEWAY_TRANSIT_IFACE={{TRANSIT_IFACE}}
GATEWAY_PBR_GW={{TRANSIT_GW}}`,
        steps: [
          {
            title: "创建独立中转接口（不含 Masquerade）",
            menuPath: "网络 -> 接口 -> 添加新接口（transit，静态 {{TRANSIT_GW}}/{{TRANSIT_PREFIX}}）",
            detail: "为中转口创建独立防火墙区域（中转网段 {{TRANSIT_SUBNET}} 可任选家里未占用的私网段，避开现有主网/VLAN/Docker 网段），允许必要的 LAN <-> transit 转发，并且不勾选 IP 动态伪装（保留真实终端 IP）。",
          },
          {
            title: "用 pbr 或自定义路由表先引流 1 台测试终端",
            menuPath: "服务 -> 策略路由（pbr）或 SSH 执行 ip rule",
            detail: "先仅将测试终端 {{CANARY_IP}} 指向表 90 下一跳 {{TRANSIT_PG}}，并仅在该测试机手设 DNS={{GW_IP}}；灰度验收通过后再放量（排除 {{GW_IP}}）并增量下发 DHCP Option 6。",
          },
        ],
        commands: [
          {
            label: "OpenWrt 临时单机灰度 PBR（重启自动清空，适合先验证）",
            code: `ip route replace default via {{TRANSIT_PG}} dev br-transit table 90
ip rule add pref 100 from {{CANARY_IP}}/32 lookup 90`,
          },
        ],
        verifyCommands: `ip rule show | grep 'lookup 90'
ip route show table 90
curl -I --max-time 5 https://www.google.com`,
        pitfall: "严禁对 transit 防火墙区域开启 Masquerade，否则 PolicyGate 侧看到的客户端 IP 全是 {{TRANSIT_GW}}，既破坏设备统计也影响单设备规则。",
        rollback: "1）执行 ip rule del pref 100 lookup 90（或 /etc/init.d/pbr stop）；2）若全屋 DHCP Option 6 已唯一指向已停机的 {{GW_IP}}，执行 uci del_list dhcp.lan.dhcp_option='6,{{GW_IP}}' && uci commit dhcp && /etc/init.d/dnsmasq restart，客户端续租后执行 dig +short www.baidu.com 确认恢复。",
      },
    ],
  },
  {
    id: "routeros",
    name: "MikroTik RouterOS（v7）",
    shortName: "RouterOS",
    tagline: "支持 DHCP 旁路由及 v7 /routing table + mangle 策略路由（含 LAN 入向限定与 FastTrack 排除）。",
    variants: [
      {
        id: "side_router",
        label: "单网口旁路由",
        diagramKind: "side_router",
        summary: "先在宿主机静态绑定默认网关 {{LAN_GW}}，再在 /ip dhcp-server network 中将 gateway 与 dns-server 指向 {{GW_IP}}。",
        envSnippet: `GATEWAY_NETWORK_MODE=side_router
GATEWAY_LAN_IFACE={{LAN_IFACE}}
GATEWAY_LAN_SUBNET={{LAN_SUBNET}}
GATEWAY_LAN_IP={{GW_IP}}`,
        steps: [
          {
            title: "先在宿主机配置静态网络（网关指向 {{LAN_GW}}）",
            menuPath: "宿主机静态 IP（或 IP -> DHCP Server -> Leases 为宿主机单独设 dhcp-option）",
            detail: "修改 LAN DHCP Network 前，务必先让 PolicyGate 宿主机固定使用 {{GW_IP}}/{{LAN_PREFIX}} 且默认网关指向 {{LAN_GW}}，切勿通过 DHCP 把自己设成自己的网关。",
          },
          {
            title: "修改 DHCP Network 网关与 DNS",
            menuPath: "IP -> DHCP Server -> Networks",
            detail: "将对应网段的 Gateway 与 DNS Servers 改为 {{GW_IP}}。",
          },
        ],
        commands: [
          {
            label: "RouterOS v7 CLI 修改 DHCP 旁路由",
            code: `/ip dhcp-server network set [find address="{{LAN_SUBNET}}"] gateway={{GW_IP}} dns-server={{GW_IP}}`,
          },
        ],
        verifyCommands: `/ip dhcp-server network print
dig +short +time=2 @{{GW_IP}} www.baidu.com
curl -I --max-time 5 https://www.google.com`,
        pitfall: "仅在 Leases 中 Make Static 仍会下发 LAN 网段级的 gateway={{GW_IP}}；宿主机必须使用本机静态路由或单独的 DHCP option set 保持指向 {{LAN_GW}}。",
        rollback: "执行 /ip dhcp-server network set [find address=\"{{LAN_SUBNET}}\"] gateway={{LAN_GW}} dns-server={{LAN_GW}}，终端续租后执行 dig +short www.baidu.com 确认恢复。",
      },
      {
        id: "pbr_return",
        label: "v7 Mangle PBR",
        diagramKind: "pbr_return",
        summary: "建立 /routing table + 仅限 LAN 入向的 mangle mark-routing，并在 FastTrack 规则前排除已标记连接。",
        envSnippet: `GATEWAY_NETWORK_MODE=pbr_return
GATEWAY_LAN_IFACE={{LAN_IFACE}}
GATEWAY_LAN_SUBNET={{LAN_SUBNET}}
GATEWAY_LAN_IP={{GW_IP}}
GATEWAY_TRANSIT_IFACE={{TRANSIT_IFACE}}
GATEWAY_PBR_GW={{TRANSIT_GW}}`,
        steps: [
          {
            title: "新建路由表、中转 VLAN 与默认路由",
            menuPath: "Routing -> Tables & IP -> Routes",
            detail: "创建带 FIB 标志的路由表 to-policygate，并将默认路由指向中转口 {{TRANSIT_PG}}（中转网段 {{TRANSIT_SUBNET}} 可任选家里未占用的私网段，避开现有主网/VLAN/Docker 网段；确保中转口不在 WAN 接口列表，避免被 masquerade）。",
          },
          {
            title: "配置直连豁免与 LAN 入向 Mangle 标记（防回程环路）",
            menuPath: "IP -> Firewall -> Address Lists & Mangle",
            detail: "两条 prerouting mangle 规则都必须限定 in-interface-list=LAN（绝不匹配来自中转口的回程包），首条用 connection-state=new 仅先圈定测试机 {{CANARY_IP}}（灰度期仅测试机手设 DNS={{GW_IP}}，回滚时同步切回该测试机自动 DNS）。",
          },
          {
            title: "务必排除 FastTrack 并配置中转口 Exclude NAT",
            menuPath: "IP -> Firewall -> Filter Rules & NAT",
            detail: "在 fasttrack-connection 规则上添加 connection-mark=no-mark，并在 srcnat 顶部放行 out-interface=vlan90-pg（action=accept）。",
          },
        ],
        commands: [
          {
            label: "RouterOS v7 PBR 完整示例（含 LAN 入向限定、FastTrack 排除与 Exclude NAT）",
            code: `/routing table add name=to-policygate fib
/ip route add dst-address=0.0.0.0/0 gateway={{TRANSIT_PG}} routing-table=to-policygate comment="PolicyGate PBR"
/ip firewall address-list add list=pg-bypass address={{LAN_SUBNET}}
/ip firewall address-list add list=pg-bypass address=10.0.0.0/8
/ip firewall address-list add list=pg-bypass address=172.16.0.0/12
# 两条规则均必须限定 in-interface-list=LAN，防止中转口回程包被二次标记形成环路：
/ip firewall mangle add chain=prerouting in-interface-list=LAN src-address={{CANARY_IP}} dst-address-list=!pg-bypass connection-state=new action=mark-connection new-connection-mark=pg-conn passthrough=yes comment="PolicyGate canary"
/ip firewall mangle add chain=prerouting in-interface-list=LAN connection-mark=pg-conn action=mark-routing new-routing-mark=to-policygate passthrough=no comment="PolicyGate PBR route"
# 确认 FastTrack 仅加速未标记连接，且中转口不做源 NAT：
/ip firewall filter set [find action=fasttrack-connection] connection-mark=no-mark
/ip firewall nat add chain=srcnat out-interface=vlan90-pg action=accept place-before=0 comment="PolicyGate Exclude NAT"`,
          },
        ],
        verifyCommands: `/ip route print where routing-table=to-policygate
/ip firewall mangle print stats where comment~"PolicyGate"
curl -I --max-time 5 https://www.google.com`,
        pitfall: "两大头号坑：1）若第二条 mark-routing 规则漏写 in-interface-list=LAN，来自中转口的回包也会命中 connection-mark=pg-conn 被弹回 PolicyGate 导致环路断流；2）默认 FastTrack 会绕过 mangle，必须设 connection-mark=no-mark。",
        rollback: "1）执行 /ip firewall mangle disable [find comment~\"PolicyGate\"]（若网关 DNS 在线或终端仍使用可用解析器，即刻秒级直连）；2）若网关已停机：灰度阶段须把测试机 {{CANARY_IP}} 手动覆写的 DNS 切回自动获取或 {{LAN_GW}}；若全屋 DHCP DNS 已唯一指向 {{GW_IP}}，同步执行 /ip dhcp-server network set [find address=\"{{LAN_SUBNET}}\"] dns-server={{LAN_GW}} 并让终端续租，执行 dig +short www.baidu.com 验收。",
      },
    ],
  },
  {
    id: "opnsense",
    name: "OPNsense / pfSense",
    shortName: "OPNsense",
    tagline: "支持 ISC/Kea DHCP 旁路由与 System Gateways + 不破坏隔离策略的 LAN Policy Routing。",
    variants: [
      {
        id: "side_router",
        label: "单网口旁路由",
        diagramKind: "side_router",
        summary: "先在宿主机静态配置默认网关 {{LAN_GW}}，再在 ISC/Kea DHCPv4 中将 LAN 网关与 DNS 指向 {{GW_IP}}。",
        envSnippet: `GATEWAY_NETWORK_MODE=side_router
GATEWAY_LAN_IFACE={{LAN_IFACE}}
GATEWAY_LAN_SUBNET={{LAN_SUBNET}}
GATEWAY_LAN_IP={{GW_IP}}`,
        steps: [
          {
            title: "先在宿主机固定静态 IP 与主路由网关（防自指）",
            menuPath: "宿主机静态配置（勿仅靠 Static Mapping 而不覆盖网关）",
            detail: "修改 LAN DHCP 前，先将 PolicyGate 宿主机本机配置静态 IP {{GW_IP}}/{{LAN_PREFIX}}（默认网关固定 {{LAN_GW}}，DNS 为 {{LAN_GW}} 或 223.5.5.5）；若改用 Static Mapping，须在该主机条目中显式指定 Gateway={{LAN_GW}} 与独立 DNS。",
          },
          {
            title: "配置 DHCP Gateway 与 DNS Servers",
            menuPath: "Services -> ISC DHCPv4 (或 Kea DHCP) -> LAN",
            detail: "将 Gateway 与 DNS servers 均设为 {{GW_IP}}，保存并应用。",
          },
        ],
        verifyCommands: `dig +short +time=2 @{{GW_IP}} www.baidu.com
curl -I --max-time 5 https://www.baidu.com
curl -I --max-time 5 https://www.google.com`,
        pitfall: "1）Static Mapping 若留空 Gateway 字段仍会继承 LAN 级网关 {{GW_IP}} 造成宿主机失联；2）同网段旁路由需在 Firewall -> Settings -> Advanced 勾选 Bypass firewall rules for traffic on the same interface。",
        rollback: "回到 ISC/Kea DHCP LAN 配置，清空自定义 Gateway 与 DNS（恢复 {{LAN_GW}}）并应用，终端续租后执行 dig +short www.baidu.com 确认恢复。",
      },
      {
        id: "pbr_return",
        label: "策略路由 PBR",
        diagramKind: "pbr_return",
        summary: "通过独立中转接口添加 PolicyGate 网关，在现有隔离/拦截规则之下仅对非本地目标下发 Policy Routing，并排除 {{GW_IP}} 自身。",
        envSnippet: `GATEWAY_NETWORK_MODE=pbr_return
GATEWAY_LAN_IFACE={{LAN_IFACE}}
GATEWAY_LAN_SUBNET={{LAN_SUBNET}}
GATEWAY_LAN_IP={{GW_IP}}
GATEWAY_TRANSIT_IFACE={{TRANSIT_IFACE}}
GATEWAY_PBR_GW={{TRANSIT_GW}}`,
        steps: [
          {
            title: "新建中转接口与 PolicyGate 网关",
            menuPath: "System -> Gateways -> Configuration -> Add",
            detail: "在中转接口（{{TRANSIT_GW}}/{{TRANSIT_PREFIX}}，不勾 Upstream Gateway；中转网段 {{TRANSIT_SUBNET}} 可任选家里未占用的私网段，避开现有主网/VLAN/Docker 网段）上新增网关 PolicyGate_GW（IP {{TRANSIT_PG}}），Monitor IP 设为 {{TRANSIT_PG}} 或按需关闭网关动作防误切。",
          },
          {
            title: "在不破坏既有隔离规则的位置配置 LAN Policy Routing",
            menuPath: "Firewall -> Rules -> LAN（保留全部既有拒绝/VLAN 隔离规则在上方）",
            detail: "切勿把宽泛的「LAN -> 全部私网 Pass」置顶覆盖隔离规则！在原有允许上网规则位置新增 PBR 规则：Source 先填测试机 {{CANARY_IP}}/32（全网放量时使用明确排除 {{GW_IP}} 的别名），Destination 选反转（Invert）LOCAL_NETS（RFC1918/本地网段别名），Gateway 选 PolicyGate_GW。灰度期仅测试机设 DNS={{GW_IP}}。",
          },
          {
            title: "收紧中转接口规则并关闭 Outbound NAT",
            menuPath: "Firewall -> Rules -> TRANSIT_PG & Firewall -> NAT -> Outbound (Hybrid)",
            detail: "TRANSIT_PG 仅按需放行已建立回程或限源 {{TRANSIT_PG}} 到所需管理/DNS 目标（不放开任意 any -> LAN net）；在 Hybrid Outbound NAT 新增 Do not NAT 覆盖中转口。",
          },
        ],
        verifyCommands: `ip -4 route show table 90
nft list table inet policygate_pbr | head -n 30
curl -I --max-time 5 https://www.google.com`,
        pitfall: "切勿将宽泛私网 Pass 规则顶到 VLAN 隔离规则之上，也切勿在放量 LAN 时遗漏排除 PolicyGate 自身 {{GW_IP}}（否则引发路由回环）。",
        rollback: "1）在 Firewall -> Rules -> LAN 禁用 Gateway=PolicyGate_GW 规则并点 Apply Changes（若网关 DNS 在线或未改全屋 DHCP DNS，即刻秒级直连）；2）若全屋 DHCP DNS 唯一指向已停机的 {{GW_IP}}，同步在 ISC/Kea DHCP 恢复默认 DNS 并让终端续租，执行 dig +short www.baidu.com 确认恢复。",
      },
    ],
  },
  {
    id: "consumer-router",
    name: "普通家用硬路由（华硕 / TP-Link / 小米 / 华为等）",
    shortName: "家用硬路由",
    tagline: "零风险单设备手动灰度、支持 DHCP 网关的固件全屋接入，或无锁机替代方案。",
    variants: [
      {
        id: "single_device",
        label: "单设备灰度（推荐先试）",
        diagramKind: "consumer_canary",
        summary: "不改主路由任何设置，只在 1 台电脑或手机上手动将网关和 DNS 指向 {{GW_IP}}，零影响全屋。",
        envSnippet: `GATEWAY_NETWORK_MODE=side_router
GATEWAY_LAN_IFACE={{LAN_IFACE}}
GATEWAY_LAN_SUBNET={{LAN_SUBNET}}
GATEWAY_LAN_IP={{GW_IP}}`,
        steps: [
          {
            title: "确认 PolicyGate 处于 side_router 模式",
            detail: "宿主机配置静态 IP {{GW_IP}}（宿主机自身网关指向硬路由 {{LAN_GW}}），并在宿主机执行 sysctl 关闭 send_redirects。",
          },
          {
            title: "在单台测试终端设置手动静态 IP",
            menuPath: "Wi-Fi / 以太网设置 -> 手动配置 IPv4",
            detail: "IP 地址填网段空闲地址（如 {{CANARY_IP}}），子网掩码 {{LAN_NETMASK}}，路由器/网关填 {{GW_IP}}，DNS 仅填 {{GW_IP}}。",
          },
          {
            title: "关闭该终端或硬路由 IPv6（若未配 IPv6 代理）",
            menuPath: "硬路由后台 -> IPv6 设置 -> 关闭",
            detail: "防止终端优先走 IPv6 绕开 PolicyGate 的 IPv4 TProxy 规则。",
          },
        ],
        verifyCommands: `dig +short +time=2 @{{GW_IP}} www.baidu.com
curl -I --max-time 5 https://www.baidu.com
curl -I --max-time 5 https://www.google.com`,
        pitfall: "手机/电脑手动改静态 IP 时，切记 DNS 列表里不要留着主路由 {{LAN_GW}} 或运营商 DNS，必须只保留 {{GW_IP}}。",
        rollback: "10 秒恢复：在测试终端的 Wi-Fi/以太网设置中切回「自动（DHCP）」，执行 dig +short www.baidu.com 确认恢复直连。",
      },
      {
        id: "full_lan",
        label: "全屋旁路由 / 固件锁定方案",
        diagramKind: "side_router",
        summary: "支持自定义 DHCP 网关的路由（如华硕/梅林）可直接全屋接管；原厂锁定固件可关闭硬路由 DHCP 改由独立 DHCP-only 服务下发，或改用纯客户端订阅。",
        envSnippet: `GATEWAY_NETWORK_MODE=side_router
GATEWAY_LAN_IFACE={{LAN_IFACE}}
GATEWAY_LAN_SUBNET={{LAN_SUBNET}}
GATEWAY_LAN_IP={{GW_IP}}`,
        steps: [
          {
            title: "方案 A：支持修改 DHCP 网关的固件（如华硕 / 梅林）",
            menuPath: "内部网络 (LAN) -> DHCP 服务器",
            detail: "先确保宿主机静态指向 {{LAN_GW}}；再将默认网关填 {{GW_IP}}，DNS 服务器 1 填 {{GW_IP}}，关闭「通告路由器的 IP」和主路由 IPv6。",
          },
          {
            title: "方案 B：原厂固件锁定无法改 DHCP 网关（小米 / 华为 / 部分 TP-Link）",
            detail: "两条路：1）先停用硬路由 DHCP，再启动局域网独立 DHCP 服务下发网关与 DNS={{GW_IP}}（若与 PolicyGate 同机运行 dnsmasq，必须配置 port=0 启用纯 DHCP 模式避免抢占 :53）；2）保持硬路由不动，直接使用「纯客户端订阅」模式。",
          },
        ],
        verifyCommands: `dig +short +time=2 @{{GW_IP}} www.baidu.com
curl -I --max-time 5 https://www.baidu.com
curl -I --max-time 5 https://www.google.com`,
        pitfall: "同一局域网切忌同时开启两个 DHCP 服务器：请先关闭硬路由 DHCP 再启动独立 DHCP；与 PolicyGate 同机运行 dnsmasq 时务必配置 port=0 关闭其 DNS 功能，防止与内置 :53 DNS 冲突。",
        rollback: "硬路由管理页（http://{{LAN_GW}}）将 DHCP 网关与 DNS 改回留空/{{LAN_GW}}（或先停独立 DHCP 再重新开启硬路由 DHCP），终端续租后执行 dig +short www.baidu.com 确认恢复。",
      },
    ],
  },
];

export const OFFLINE_TRIAGE_CARDS: TriageCardSpec[] = [
  {
    id: "total-outage",
    title: "全屋断网且连不上 AI",
    severity: "critical",
    symptom: "所有设备打不开国内和海外网站，无法查文档或连外网求助。",
    checks: [
      { label: "systemd 部署查看服务、端口与健康", cmd: "sudo policygate-manage status" },
      { label: "1. 看宿主机容器状态", cmd: "docker ps -a --filter name=policygate" },
      { label: "2. 测本机 53 DNS 与直连网关", cmd: "dig +short +time=2 @127.0.0.1 www.baidu.com && ping -c 2 {{LAN_GW}}" },
    ],
    causes: [
      "旁路由模式下 gateway 容器停止、宿主机 DHCP 自指失去上游路由或 sing-box 崩溃",
      "PBR 模式下主路由把流量转给已停机的 {{TRANSIT_PG}}，或 DHCP Option 6 唯一指向已停机的 {{GW_IP}}",
    ],
    recovery:
      "先止血再查因：PBR 模式先在主路由禁用 PolicyGate PBR 规则；若全屋 DHCP DNS 唯一指向已停机的 {{GW_IP}}，同步把主路由 DHCP DNS 改回 {{LAN_GW}}/自动 并让终端续租，执行 dig +short www.baidu.com 确认恢复（旁路由模式同步改回默认网关 {{LAN_GW}}）。随后在宿主机执行 docker compose -f docker-compose.stack.yml --env-file .env.stack logs --tail=80 gateway 定位根因。",
  },
  {
    id: "cn-ok-overseas-fail",
    title: "国内通、海外不通",
    severity: "warning",
    symptom: "国内网站与局域网正常，但海外站点超时或报错。",
    checks: [
      { label: "1. 查网关运行态与 sing-box 日志", cmd: "docker logs --tail=60 policygate-gateway" },
      { label: "2. 测本机 mixed 代理连通性", cmd: "curl -I --max-time 5 -x http://127.0.0.1:7890 https://www.google.com" },
    ],
    causes: [
      "订阅源到期、上游代理节点离线或策略组选中了不可用节点",
      "首次冷启动尚处于仅含 direct 出站的 bootstrap 配置，未完成首次发布",
    ],
    recovery:
      "在面板「实时总览」测试延迟并切换可用节点；若尚未发布策略，进入「节点与订阅」更新节点后在「预演与发布」执行发布。",
  },
  {
    id: "dns-broken",
    title: "DNS 解析异常 / 缓慢",
    severity: "warning",
    symptom: "ping 公网 IP 通但域名打不开、返回 SERVFAIL 或频繁走备用上游。",
    checks: [
      { label: "1. 查宿主机 :53 监听归属", cmd: "ss -lunpt | grep ':53 '" },
      { label: "2. 分别测内置 :53 与 sing-box :1053", cmd: "dig +time=2 @127.0.0.1 www.baidu.com && dig +time=2 -p 1053 @127.0.0.1 www.baidu.com" },
    ],
    causes: [
      "宿主机 systemd-resolved、同机 dnsmasq（未设 port=0）或外接 AdGuard Home 与内置 DNS 抢占 :53 端口",
      "存量 3+1 用户升级 stack.yml 后未加 --profile agh，且未开启 GATEWAY_BUILTIN_DNS_ENABLED=1",
    ],
    recovery:
      "确认宿主机仅有一个进程监听 :53；存量外接 AGH 用户启动加 --profile agh，或停掉旧 dns 并开启 GATEWAY_BUILTIN_DNS_ENABLED=1；在「DNS 管理」配置国内备用上游（如 223.5.5.5）。",
  },
  {
    id: "panel-down-net-ok",
    title: "控制面无法打开但网络正常",
    severity: "info",
    symptom: "全屋上网和 DNS 完全正常，只是 Web 面板 :8080 进不去。",
    checks: [
      { label: "systemd 分离部署查看面板日志", cmd: "sudo journalctl -u policygate-panel -n 50 --no-pager" },
      { label: "1. 查 panel 容器日志与健康", cmd: "docker logs --tail=50 policygate-panel && curl -fsS http://127.0.0.1:8080/health" },
      { label: "2. 检查监听绑定地址", cmd: "grep -E 'PANEL_BIND_IP|POLICYGATE_PORT' .env.stack .env.aio 2>/dev/null" },
    ],
    causes: [
      "PANEL_BIND_IP=127.0.0.1 仅允许宿主机回环访问（局域网访问需 SSH 端口转发或配置 ADMIN_TOKEN 后绑定局域网 IP）",
      "分离部署下 panel 升级漏带 --env-file .env.stack 或配置异常退出，数据面 gateway 未受影响",
    ],
    recovery:
      "systemd 分离部署可用 sudo policygate-manage upgrade --panel-only 单独升级面板。双容器分离部署可随时带 --env-file .env.stack（及原有 -f override 文件）无断流重建 panel，不影响任何在线连接；若绑定回环，使用 ssh -L 8080:127.0.0.1:8080 user@{{GW_IP}} 从本机打开 http://127.0.0.1:8080。",
  },
];

export const ZERO_DROP_PANEL_UPGRADE_CMD =
  "PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> docker compose -f docker-compose.stack.yml --env-file .env.stack pull panel && PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --no-deps --force-recreate panel";

export const ZERO_DROP_PANEL_BUILD_UPGRADE_CMD =
  "docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build --no-deps --force-recreate panel";

export const AIO_TO_SPLIT_MIGRATION_STEPS: { title: string; detail: string; cmd?: string }[] = [
  {
    title: "1. 备份现有数据与凭据目录",
    detail: "完整保留 ./data（策略、历史、流量统计）与 ./secrets（节点、订阅、密钥、runtime_settings.json）。",
    cmd: "tar -czf policygate-backup-$(date +%Y%m%d).tar.gz ./data ./secrets .env.aio",
  },
  {
    title: "2. 准备 .env.stack、控制面令牌与 Clash API 可达监听",
    detail: "复制 .env.stack.example 为 .env.stack，对齐原 .env.aio 的网卡、模式与 ADMIN_TOKEN，生成 0600 控制面密钥。注意：默认 Clash API 仅监听 127.0.0.1:9095，Linux 桥接容器里 host.docker.internal 无法访问回环监听——推荐在覆盖文件中让 panel 走 network_mode: host（GATEWAY_API_URL=http://127.0.0.1:9095），或在「系统设置 → 网关模板」将 Clash API 监听改为受保护网桥/内网地址并设强密钥。",
    cmd: `cp -n .env.stack.example .env.stack
openssl rand -hex 32 > ./secrets/gateway-ctl.token && chmod 600 ./secrets/gateway-ctl.token`,
  },
  {
    title: "3. 切换容器（短暂窗口，数据无损）",
    detail: "默认拉取 GHCR 2.7.0 预构建镜像，无需编译（ARM64 实测约 17 秒）。本地源码构建可在 up -d 后加 --build。停止单容器 AIO 释放 :53 / :8080 / :7895 端口，立即拉起双容器分离栈（gateway + panel），保留原有 ./data 与 ./secrets。",
    cmd: `docker compose -f docker-compose.stack.yml --env-file .env.stack pull &&
docker compose -f docker-compose.aio.yml --env-file .env.aio down &&
docker compose -f docker-compose.stack.yml --env-file .env.stack up -d`,
  },
  {
    title: "4. 验证 Clash API 连通并重新下发线上配置",
    detail: "打开面板确认「系统设置」显示「分离部署」，点击「测试 Clash API」确认与网关连通；若提示「网关未同步」，在「预演与发布」点击「重新下发」即可完成无缝接管。",
    cmd: "docker compose -f docker-compose.stack.yml --env-file .env.stack ps && curl -fsS http://127.0.0.1:8080/health",
  },
];
