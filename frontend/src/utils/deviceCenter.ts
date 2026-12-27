export interface DeviceBoost {
  id: string;
  source_ip: string;
  display_ip: string;
  target_outbound: string;
  expires_at: string;
  remaining_seconds: number;
  note: string;
}

export interface Device {
  name: string;
  kind: "device" | "container";
  ip: string;
  device_icon_url?: string;
  icon_custom?: boolean;
  mac?: string;
  alias?: string;
  hostname?: string;
  vendor?: string;
  network?: string;
  vlan?: number;
  wired?: boolean;
  container_host?: string;
  shared_ip?: boolean;
  online: boolean;
  connections: number;
  download: number;
  upload: number;
  top_outbound?: string;
  permanent_outbound?: string;
  boost?: DeviceBoost;
}

export interface DeviceOverview {
  devices: Device[];
  summary: { total: number; online_active: number; boosted: number; permanent_ruled: number; containers: number };
  boost_supported: boolean;
  boost_unsupported_reason: string;
  outbound_options: string[];
  connections_available: boolean;
  revert_pending?: boolean;
}

export interface BoostRequest {
  source_ip: string;
  mac?: string;
  device_name?: string;
  target_outbound: string;
  duration_minutes: number;
  note: string;
  close_connections: boolean;
}

export type DeviceFilter = "all" | "active" | "boost" | "fixed" | "container";
export type DeviceSort = "default" | "traffic" | "connections" | "name";

export function isSafeDeviceIconUrl(url?: string | null): boolean {
  if (!url) return false;
  const trimmed = url.trim();
  if (/^\/api\/devices\/icon\/[1-9][0-9]{0,7}(\?engine=[0-9]{1,2})?$/.test(trimmed)) {
    return true;
  }
  if (/^\/api\/devices\/icon\/ui\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(trimmed)) {
    return true;
  }
  if (/^\/api\/devices\/icon\/app\/[a-z0-9][a-z0-9._-]{0,80}$/.test(trimmed) && !trimmed.includes("..")) {
    return true;
  }
  if (/^\/api\/devices\/icon\/custom\/[0-9a-f]{32}\.(png|webp|jpg|gif|ico|svg)$/.test(trimmed)) {
    return true;
  }
  return false;
}

export function validDeviceIP(value: string): boolean {
  const [ip, bits, extra] = value.trim().split("/");
  if (!ip || extra !== undefined || (bits !== undefined && !/^[1-9]\d{0,2}$/.test(bits))) return false;
  if (ip.includes(":")) {
    if (!/^[\da-f:.]+$/i.test(ip) || Number(bits) > 128) return false;
    try {
      const address = new URL(`http://[${ip}]/`).hostname;
      return !(address.startsWith("[::ffff:") && Number(bits) <= 96);
    } catch {
      return false;
    }
  }
  const parts = ip.split(".");
  return !(Number(bits) > 32) && parts.length === 4 &&
    parts.every((n) => /^(0|[1-9]\d{0,2})$/.test(n) && Number(n) <= 255);
}

export function countdown(seconds: number): string {
  if (seconds <= 0) return "已到期";
  if (seconds < 60) return `剩余 ${Math.ceil(seconds)}s`;
  const minutes = Math.floor(seconds / 60);
  return minutes < 60 ? `剩余 ${minutes}m` : `剩余 ${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

export function routeBadge(device: Device) {
  if (device.boost) return { kind: "boost", label: "临时 → " + device.boost.target_outbound };
  if (device.permanent_outbound) return { kind: "fixed", label: "固定 → " + device.permanent_outbound };
  return { kind: "default", label: "默认分流" };
}

export function visibleDevices(devices: Device[], filter: DeviceFilter, sort: DeviceSort, query: string): Device[] {
  const q = query.trim().toLowerCase();
  return devices.filter((d) => {
    if (filter === "active" && !d.online) return false;
    if (filter === "boost" && !d.boost) return false;
    if (filter === "fixed" && !d.permanent_outbound) return false;
    if (filter === "container" && d.kind !== "container") return false;
    return !q || [d.name, d.ip, d.mac, d.alias, d.hostname, d.vendor, d.container_host, d.network,
      d.permanent_outbound, d.top_outbound, d.boost?.target_outbound, d.boost?.display_ip, d.boost?.note]
      .some((text) => text?.toLowerCase().includes(q));
  }).sort((a, b) => {
    let diff = 0;
    if (sort === "default") diff = Number(!!b.boost) - Number(!!a.boost) || Number(b.online) - Number(a.online);
    if (sort === "traffic") diff = b.download + b.upload - a.download - a.upload;
    if (sort === "connections" || sort === "default") diff ||= b.connections - a.connections;
    return diff || a.name.localeCompare(b.name, "zh-CN", { numeric: true });
  });
}
