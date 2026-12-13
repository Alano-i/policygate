import type { ConnAgentEntry, DnsConfigResponse, RuntimeSettingsResponse, UniFiSettingsResponse } from "../types";

// A save only acknowledges the submitted values. Later keystrokes belong to the next save.
export function mergeSubmitted<T extends object>(current: T, submitted: T, accepted: T) {
  const next = { ...current };
  for (const field of Object.keys(submitted) as (keyof T)[]) {
    if (Object.is(current[field], submitted[field])) next[field] = accepted[field];
  }
  return next;
}

export function ports(tproxy: string, dns: string, mixed: string, listen: string) {
  const values = [tproxy, dns, mixed, listen.trim().match(/:(\d+)$/)?.[1] ?? ""];
  if (values.some(v => !/^\d+$/.test(v) || Number(v) < 1 || Number(v) > 65535)) {
    throw Error("端口必须是 1–65535 之间的整数，请检查端口和 Clash API 监听地址");
  }
  if (new Set(values.map(Number)).size !== values.length) throw Error("监听端口冲突，请使用不同端口");
  return { tproxy_port: Number(tproxy), dns_port: Number(dns), mixed_port: Number(mixed) };
}

export function probeRows(rows: ConnAgentEntry[]) {
  return rows.flatMap(({ name, url, ...rest }, index) => {
    name = name.trim();
    url = url.trim();
    if (!name && !url) return [];
    if (!name || !url) throw Error("请补全第 " + (index + 1) + " 个探针的名称和地址");
    return [{ ...rest, name, url }];
  });
}

export function dnsFields(cfg: DnsConfigResponse) {
  return {
    aghUrl: cfg.url || "", aghUsername: cfg.username || "", aghTimeout: String(cfg.timeout_seconds ?? 5),
    aghPassword: "", clearPassword: false,
  };
}

export function dnsPayload(fields: ReturnType<typeof dnsFields>) {
  const { aghUrl, aghUsername, aghPassword, clearPassword, aghTimeout } = fields;
  if (!aghUrl.trim()) throw Error("请填写 AdGuard Home 地址");
  if (!(Number(aghTimeout) >= 1 && Number(aghTimeout) <= 60)) throw Error("超时须在 1 至 60 秒之间");
  return {
    url: aghUrl.trim(), username: aghUsername.trim(), timeout_seconds: Number(aghTimeout),
    password: !clearPassword && aghPassword || undefined, clear_password: clearPassword,
  };
}

export function unifiFields(cfg: UniFiSettingsResponse) {
  return { unifiUrl: cfg.url || "", unifiSite: cfg.site || "default", unifiVerifySsl: Boolean(cfg.verify_ssl),
    unifiApiKey: "", clearApiKey: false };
}

export function diagnosticFields(cfg: RuntimeSettingsResponse) {
  return {
    diagDomestic: cfg.diag_domestic_domain || "www.baidu.com", diagOverseas: cfg.diag_overseas_domain || "www.google.com",
    diagDnsServer: cfg.diag_dns_server || "",
    diagPbrMode: (cfg.diag_pbr_probe_enabled == null ? "auto" : cfg.diag_pbr_probe_enabled ? "on" : "off") as "auto" | "on" | "off",
  };
}

export function secretStatus(value: string, clear: boolean, saved: boolean, file = false) {
  return clear ? "待清空" : value ? "待替换" : saved ? "已保存" : file ? "文件提供" : "未配置";
}
