export type SnellVersion = 1 | 2 | 3 | 4 | 5 | 6;
export type SnellReuseChoice = "" | "true" | "false";
export type SnellObfsChoice = "" | "http" | "tls";
export type SnellModeChoice = "" | "default" | "unshaped" | "unsafe-raw";
export type SnellDnsIpPrefChoice =
  | ""
  | "default"
  | "prefer-ipv4"
  | "prefer-ipv6"
  | "ipv4-only"
  | "ipv6-only";

export interface SnellFormFields {
  psk: string;
  snell_version: SnellVersion;
  snell_reuse: SnellReuseChoice;
  tfo: boolean;
  udp_port: string;
  snell_obfs: SnellObfsChoice;
  obfs_host: string;
  obfs_uri: string;
  snell_mode: SnellModeChoice;
  dns_ip_preference: SnellDnsIpPrefChoice;
}

export const DEFAULT_SNELL_FIELDS: SnellFormFields = {
  psk: "",
  snell_version: 6,
  snell_reuse: "true",
  tfo: false,
  udp_port: "",
  snell_obfs: "",
  obfs_host: "",
  obfs_uri: "",
  snell_mode: "",
  dns_ip_preference: "",
};

export function normalizeSnellVersion(raw: unknown, fallback: SnellVersion = 6): SnellVersion {
  const n = Number(raw);
  if (Number.isInteger(n) && n >= 1 && n <= 6) {
    return n as SnellVersion;
  }
  return fallback;
}

// 切换 Snell 版本时自动清理不兼容版本的专属参数，避免提交被拒或残留脏配置。
export function applySnellVersionChange<T extends SnellFormFields>(prev: T, nextVersion: SnellVersion): T {
  const next = { ...prev, snell_version: nextVersion };
  if (nextVersion === 6) {
    next.snell_obfs = "";
    next.obfs_host = "";
    next.obfs_uri = "";
  } else {
    next.snell_mode = "";
    next.dns_ip_preference = "";
    if ((nextVersion === 4 || nextVersion === 5) && next.snell_obfs === "tls") {
      next.snell_obfs = "";
      next.obfs_host = "";
      next.obfs_uri = "";
    }
  }
  return next;
}

function hasIllegalSurgeChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 32 || code === 127 || value[i] === ",") {
      return true;
    }
  }
  return false;
}

function isValidOptionalUdpPort(raw: string): boolean {
  const s = raw.trim();
  if (s === "") {
    return true;
  }
  if (!/^\d+$/.test(s)) {
    return false;
  }
  const port = Number(s);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

// 前端提交前预校验 Snell 版本与字段边界，给出明确中文错误提示。
export function validateSnellForm(
  fields: SnellFormFields,
  isEditing: boolean,
  hasExistingSecret: boolean
): string | null {
  const trimmedPsk = fields.psk.trim();
  if (!trimmedPsk) {
    if (!isEditing || !hasExistingSecret) {
      return "请填写 Snell 预共享密钥 (PSK)";
    }
  } else {
    if (hasIllegalSurgeChars(trimmedPsk)) {
      return "PSK 密钥不能包含英文逗号或控制字符";
    }
    if (fields.snell_version === 6) {
      const byteLen = new TextEncoder().encode(trimmedPsk).length;
      if (byteLen < 12 || byteLen > 255) {
        return `Snell v6 要求 PSK 密钥长度在 12～255 字节之间（当前 ${byteLen} 字节）`;
      }
    }
  }

  if (!isValidOptionalUdpPort(fields.udp_port)) {
    return "独立 UDP 端口必须是 1～65535 之间的整数";
  }

  if (fields.snell_version <= 5 && fields.snell_obfs !== "") {
    if (hasIllegalSurgeChars(fields.obfs_host) || hasIllegalSurgeChars(fields.obfs_uri)) {
      return "混淆 Host / URI 不能包含英文逗号或控制字符";
    }
  }

  return null;
}

function hasValidSnellObfsLayout(fields: SnellFormFields): boolean {
  const obfs = fields.snell_obfs;
  const host = fields.obfs_host.trim();
  const uri = fields.obfs_uri.trim();
  if (fields.snell_version === 6) {
    return obfs === "" && host === "" && uri === "";
  }
  if (obfs === "") {
    return host === "" && uri === "";
  }
  if (obfs === "tls") {
    return uri === "";
  }
  return obfs === "http";
}

// 判断当前 Snell 表单参数是否兼容 Surge (v1-v6)：v4/v5 不支持 TLS 混淆，v6 禁止任何混淆字段，可选独立 UDP 端口须在 1-65535。
export function isSnellSurgeCompatible(fields: SnellFormFields): boolean {
  if (!hasValidSnellObfsLayout(fields) || !isValidOptionalUdpPort(fields.udp_port)) {
    return false;
  }
  if ((fields.snell_version === 4 || fields.snell_version === 5) && fields.snell_obfs === "tls") {
    return false;
  }
  return fields.snell_version >= 1 && fields.snell_version <= 6;
}

// 判断当前 Snell 表单参数是否兼容 Mihomo (Clash)：支持 v1-v6（无独立 udp-port 与自定义 obfs-uri）。
export function isSnellClashCompatible(fields: SnellFormFields): boolean {
  return (
    hasValidSnellObfsLayout(fields) &&
    fields.snell_version >= 1 &&
    fields.snell_version <= 6 &&
    fields.udp_port.trim() === "" &&
    fields.obfs_uri.trim() === ""
  );
}

// 判断当前 Snell 表单参数是否兼容 sing-box 1.14+ 原生 snell 出站：支持 v4-v6（无独立 udp-port 与自定义 obfs-uri）。
export function isSnellSingboxCompatible(fields: SnellFormFields, gatewaySupportsSnell = true): boolean {
  return (
    gatewaySupportsSnell &&
    hasValidSnellObfsLayout(fields) &&
    fields.snell_version >= 4 &&
    fields.snell_version <= 6 &&
    fields.udp_port.trim() === "" &&
    fields.obfs_uri.trim() === ""
  );
}

// 构造提交给后端的归一化 Snell 字段载荷。
export function buildSnellPayloadFields(fields: SnellFormFields): Record<string, unknown> {
  const isV6 = fields.snell_version === 6;
  const obfs = isV6 ? "" : fields.snell_obfs;
  const rawUdp = fields.udp_port.trim();
  return {
    psk: fields.psk.trim() || undefined,
    snell_version: fields.snell_version,
    reuse: fields.snell_reuse === "" ? null : fields.snell_reuse === "true",
    tfo: fields.tfo,
    udp_port: rawUdp === "" ? 0 : Number(rawUdp),
    snell_obfs: obfs,
    obfs_host: !isV6 && obfs !== "" ? fields.obfs_host.trim() : "",
    obfs_uri: !isV6 && obfs === "http" ? fields.obfs_uri.trim() : "",
    snell_mode: isV6 ? fields.snell_mode : "",
    dns_ip_preference: isV6 ? fields.dns_ip_preference : "",
  };
}
