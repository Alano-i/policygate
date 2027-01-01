import type {
  DeploymentMode,
  GatewayAccessType,
  GatewayDriverKind,
  OverlayPreset,
  SettingSource,
} from "../types";

export function controlTransport(http: boolean, socket: string, url: string) {
  if (http && !url.trim()) throw new Error("请填写跨机 HTTP 控制口地址");
  if (!http && !socket.trim()) throw new Error("请填写同机 UDS 路径");
  return { gateway_ctl_socket: http ? "" : socket.trim(), gateway_ctl_url: http ? url.trim() : "" };
}

export const DEFAULT_GATEWAY_CTL_SOCKET = "/run/policygate/gateway-ctl.sock";

export const GATEWAY_ACCESS_OPTIONS: {
  id: GatewayAccessType;
  driver: GatewayDriverKind;
  title: string;
  badge: string;
  summary: string;
}[] = [
  {
    id: "native_gateway",
    driver: "native_agent",
    title: "内置原生 sing-box 网关",
    badge: "推荐 · 免 SSH",
    summary: "直连内置 gateway-ctl 控制口（默认同机 Unix Socket），支持原子下发、自动回滚与内核能力协商。",
  },
  {
    id: "openwrt_momo",
    driver: "legacy_ssh",
    title: "外部 OpenWrt momo",
    badge: "SSH 兼容",
    summary: "兼容外部 OpenWrt / ImmortalWrt momo，保留单 IP 映射、Dropbear 授权与快捷重载。",
  },
  {
    id: "linux_singbox",
    driver: "legacy_ssh",
    title: "外部通用 Linux sing-box",
    badge: "SSH 兼容",
    summary: "兼容独立 Linux / Docker sing-box 服务，保留 OpenSSH 授权与服务重载预设。",
  },
];

export const DEPLOYMENT_MODE_OPTIONS: {
  id: DeploymentMode;
  title: string;
  badge: string;
  summary: string;
  highlights: string[];
}[] = [
  {
    id: "pbr_router",
    title: "主路由 PBR + sing-box 网关",
    badge: "推荐架构",
    summary: "主路由策略路由（Exclude NAT）配合内置原生或外部 OpenWrt / Linux sing-box 透明代理网关，完整保留终端真实源 IP。",
    highlights: ["支持实时总览、流量归因与容器探针", "默认开启对称回程（PBR Return）体检"],
  },
  {
    id: "side_router",
    title: "传统旁路由 + sing-box 网关",
    badge: "经典兼容",
    summary: "局域网 DHCP 网关直接指向内置原生或外部 OpenWrt / Linux sing-box 透明代理网关，无需主路由 PBR 与回程配置。",
    highlights: ["支持实时总览、远程校验与快速发布", "默认跳过对称回程探测（可随时手动开启）"],
  },
  {
    id: "client_only",
    title: "仅多端订阅与外部订阅整合",
    badge: "轻量模式",
    summary: "不对接透明代理网关，专注融合外部订阅与自建节点，统一编译下发 sing-box、Mihomo 与 Surge 订阅。",
    highlights: ["无需部署网关，直接生成多端订阅", "后续随时可在「系统设置」切换为网关模式"],
  },
];

export const OVERLAY_PRESET_DEFAULTS: Record<
  Exclude<OverlayPreset, "custom">,
  {
    label: string;
    desc: string;
    tproxy_port: number;
    dns_port: number;
    mixed_port: number;
    clash_api_listen: string;
    cache_file_path: string;
    default_mark?: number;
  }
> = {
  native_gateway: {
    label: "内置原生 sing-box 网关",
    desc: "适配 PolicyGate 3+1 原生网关栈（免 SSH），缓存路径 /var/lib/policygate-gateway/cache.db，防环标记 default_mark=512",
    tproxy_port: 7895,
    dns_port: 1053,
    mixed_port: 7890,
    clash_api_listen: "127.0.0.1:9095",
    cache_file_path: "/var/lib/policygate-gateway/cache.db",
    default_mark: 512,
  },
  openwrt_momo: {
    label: "OpenWrt momo",
    desc: "适配 OpenWrt / ImmortalWrt momo（sing-box 1.12.x），缓存路径 /etc/momo/run/cache.db",
    tproxy_port: 7895,
    dns_port: 1053,
    mixed_port: 7890,
    clash_api_listen: "127.0.0.1:9095",
    cache_file_path: "/etc/momo/run/cache.db",
  },
  linux_singbox: {
    label: "通用 Linux sing-box",
    desc: "适配标准 OpenWrt / Debian / Ubuntu sing-box 服务，缓存路径 /var/lib/sing-box/cache.db",
    tproxy_port: 7895,
    dns_port: 1053,
    mixed_port: 7890,
    clash_api_listen: "127.0.0.1:9095",
    cache_file_path: "/var/lib/sing-box/cache.db",
  },
};

export const DELAY_TEST_URL_PRESETS = [
  { label: "Cloudflare (推荐)", value: "http://cp.cloudflare.com/generate_204" },
  { label: "Google gstatic", value: "http://www.gstatic.com/generate_204" },
  { label: "Apple Captive", value: "http://captive.apple.com/hotspot-detect.html" },
] as const;

export const RELOAD_CMD_PRESETS: { label: string; value: string }[] = [
  { label: "OpenWrt momo (/etc/init.d/momo restart)", value: "/etc/init.d/momo restart" },
  { label: "OpenWrt 原生 sing-box (/etc/init.d/sing-box restart)", value: "/etc/init.d/sing-box restart" },
  { label: "Linux systemd (systemctl restart sing-box)", value: "systemctl restart sing-box" },
  { label: "自定义脚本 (/usr/local/bin/gateway-reload)", value: "/usr/local/bin/gateway-reload" },
];

export function extractHostFromUrl(rawUrl: string): string {
  const s = (rawUrl || "").trim();
  if (!s) return "";
  try {
    const parsed = new URL(s);
    return parsed.hostname || "";
  } catch {
    return "";
  }
}

export function isLoopbackUrl(rawUrl: string): boolean {
  const host = extractHostFromUrl(rawUrl).toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
}

export function sourceBadgeMeta(source?: SettingSource): { label: string; bg: string; fg: string } {
  if (source === "panel") {
    return { label: "面板设置", bg: "var(--accent-soft)", fg: "var(--accent)" };
  }
  if (source === "env") {
    return { label: "环境变量", bg: "var(--warning-soft)", fg: "var(--warning-ink)" };
  }
  if (source === "overlay") {
    return { label: "网关模板", bg: "var(--good-soft)", fg: "var(--good-ink)" };
  }
  return { label: "默认值", bg: "var(--chip)", fg: "var(--text-muted)" };
}

// navigator.clipboard is missing on plain-HTTP LAN addresses, so fall back to execCommand.
export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    if (typeof document === "undefined" || !document.body) {
      return false;
    }
    const ta = document.createElement("textarea");
    let attached = false;
    try {
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      attached = true;
      ta.select();
      return Boolean(document.execCommand("copy"));
    } catch {
      return false;
    } finally {
      ta.value = "";
      if (attached) {
        try {
          document.body.removeChild(ta);
        } catch {
          // ignore cleanup failure if already detached
        }
      }
    }
  }
}

export function requiresControllerSecret(listen: string, secret: string, saved: boolean, clear: boolean) {
  const address = listen.trim();
  return address !== "" && !/^(127\.0\.0\.1|localhost|\[::1\]):\d+$/i.test(address)
    && (clear || !(secret ? secret.trim() : saved));
}

// null hides the recovery choice when no unauthenticated public Mixed listener exists.
export function mixedLoopbackPatch(reset: boolean | null) {
  return reset ? { mixed_listen: "127.0.0.1" as const } : {};
}

export function gatewayStepAction(
  type: GatewayAccessType, hasTarget: boolean, overlayChanged: boolean, secretChanged: boolean
) {
  if (type === "native_gateway" || hasTarget || overlayChanged) return "overlay";
  return secretChanged ? "settings" : "skip";
}
