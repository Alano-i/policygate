import type {
  DeviceConfig,
  GatewayCapabilitiesResponse,
  RemoteAccessCertStatusSummary,
  RemoteAccessCertValidationResult,
  RemoteAccessCheckResponse,
  RemoteAccessDraftUpdateRequest,
  RemoteAccessEndpoint,
  RemoteAccessFamily,
  RemoteAccessGatewayPreflight,
  RemoteAccessGatewayStatus,
  RemoteAccessGrantInput,
  RemoteAccessGrantView,
  RemoteAccessIssuedTokenResponse,
  RemoteAccessLegacyInboundSummary,
  RemoteAccessLegacyTakeover,
  RemoteAccessMode,
  RemoteAccessPortForwardingGuide,
  RemoteAccessPortForwardingRule,
  RemoteAccessProbeResponse,
  RemoteAccessProtocol,
  RemoteAccessScope,
  RemoteAccessStateResponse,
  RemoteAccessTarget,
} from "../types";

export const CERT_SOURCE_MOUNT_DIR = "/run/policygate-cert-source:ro";
export const RESERVED_GATEWAY_PORTS = [53, 1053, 7890, 7895, 8080, 9095] as const;

export const COMPOSE_CERT_MOUNT_SNIPPET = `# 在 gateway 服务 volumes 下添加受控只读证书目录挂载：
volumes:
  - /path/to/your/certs:/run/policygate-cert-source:ro`;

export const REMOTE_ACCESS_ERROR_LABELS: Record<string, string> = {
  RA_ADMIN_AUTH_MISSING: "管理员认证未配置，远程接入已 Fail-Closed 锁定",
  RA_ADMIN_AUTH_REQUIRED: "启用远程接入前必须配置非空 ADMIN_TOKEN",
  RA_NATIVE_DRIVER_REQUIRED: "远程接入仅支持同机原生网关驱动 (native_agent)",
  RA_UDS_TRANSPORT_REQUIRED: "远程接入仅支持本地 Unix Socket (UDS) 控制通道",
  RA_CLIENT_ONLY_UNSUPPORTED: "纯客户端模式不支持启用远程接入",
  RA_DRIVER_SWITCH_BLOCKED: "远程接入启用期间禁止切换至不兼容驱动或部署模式",
  RA_CSRF_REJECTED: "跨源写操作被拒绝，请从同源面板重新发起请求",
  RA_PRECONDITION_REQUIRED: "缺少版本前置条件（If-Match / expected_revision）",
  RA_REVISION_CONFLICT: "草稿版本已发生并发变更，请刷新最新草稿后重试",
  RA_VALIDATION_FAILED: "远程接入配置校验失败",
  RA_OVERLAY_CONFLICT: "配置与受管远程接入保留标签或网关端口冲突",
  RA_SINGBOX_SUB_DISABLED: "远程接入已启用，已禁止通过通用订阅拉取网关配置",
  RA_TARGET_REQUIRED: "远程接入已启用，请显式指定客户端目标（clash 或 surge）",
  RA_TOKEN_MISSING: "缺少访问令牌",
  RA_DEVICE_TOKEN_REQUIRED: "设备订阅必须使用该设备专属令牌",
  RA_DEVICE_TOKEN_INVALID: "设备令牌无效",
  RA_DEVICE_TOKEN_REVOKED: "设备令牌已被撤销",
  RA_DEVICE_TOKEN_EXPIRED: "设备令牌已过期",
  RA_DEVICE_TOKEN_SCOPE_MISMATCH: "设备令牌与请求的设备或目标不匹配",
  RA_GRANT_NOT_FOUND: "设备授权不存在",
  RA_TOKEN_NOT_FOUND: "设备令牌不存在",
  RA_GRANT_REVOKED_OR_INACTIVE: "设备授权已撤销、停用或过期",
  RA_REVOKED_CREDENTIAL_IN_ARTIFACT: "目标制品包含已撤销凭据，已禁止恢复或下发",
  RA_GATEWAY_CHECK_REQUIRED: "远程接入启用期间必须执行远端网关严格校验与重载",
  RA_GATEWAY_CAPABILITY_MISSING: "目标网关不支持受管远程接入契约，请升级 gateway-ctl",
  RA_GATEWAY_APPLY_FAILED: "网关应用配置失败，线上订阅保持旧版本不变",
  RA_GATEWAY_DIGEST_MISMATCH: "网关返回的配置摘要或代号与候选不一致",
  RA_PUBLISH_UNCERTAIN_LOCKED: "上次受管发布状态待对账，受影响设备订阅已临时锁定",
  RA_EMERGENCY_LOCAL_ONLY: "紧急停用仅允许本机直连请求并提供本地哨兵凭证",
  RA_EMERGENCY_DISABLED_LOCKED: "远程接入已处于紧急停用隔离态，请恢复管理员认证后重新发布洁净配置",
  RA_REVOCATIONS_UNREADABLE: "撤销表不可读或已损坏，已按 Fail-Closed 拒绝操作",
  RA_QUIC_TAG_MISSING: "目标网关 sing-box 缺少 with_quic 编译标签，禁止启用 Hysteria2",
  RA_CERT_MISSING: "受管远程接入 TLS 证书链或私钥文件缺失",
  RA_CERT_INVALID: "外部证书校验未通过（域名 SAN、扩展用途、证书链或有效期不符合要求）",
  RA_CERT_EXPIRED: "外部证书已过期",
  RA_CERT_NOT_YET_VALID: "外部证书尚未到生效时间",
  RA_CERT_SAN_MISMATCH: "证书 SAN 域名与配置的公网 FQDN 不匹配",
  RA_CERT_CHAIN_INVALID: "证书链不完整或无法通过校验",
  RA_CERT_KEY_MISMATCH: "私钥与叶证书公钥不匹配",
  RA_CERT_FINGERPRINT_MISMATCH: "网关内存证书指纹与磁盘安装版本不一致",
  RA_CERT_STAGED_MISMATCH: "候选证书代与当前草稿域名或路径不匹配，请重新预检",
  RA_CERT_BINDING_REQUIRED: "模式 A 发布必须携带已通过预检的候选证书代绑定",
  RA_PORT_UNAVAILABLE: "受管远程接入监听端口已被占用或不可绑定",
  RA_LEGACY_TAKEOVER_MISMATCH: "存量入站接管标记与当前模板中同名入站不匹配，请重新确认",
  RA_CREDENTIAL_PROTOCOL_MISMATCH: "受管授权凭据格式与端点协议不兼容",
  RA_ENDPOINT_NOT_PUBLISHED: "目标端点尚未发布生效，无法执行本地握手自检",
  RA_PROBE_QUIC_CLIENT_REQUIRED: "Hysteria2 (UDP/QUIC) 需使用支持 QUIC 的外网客户端实测握手",
  GW_UNREACHABLE: "无法连接内置原生网关控制通道",
  GW_AUTH_FAILED: "内置原生网关控制口鉴权失败",
};

export interface ParsedRemoteAccessError {
  code: string;
  message: string;
  status?: number;
  isConflict: boolean;
  isFailClosedLocked: boolean;
  emergencyDisablePath?: string;
}

export function parseRemoteAccessError(err: unknown): ParsedRemoteAccessError {
  const status =
    typeof err === "object" && err !== null && "status" in err && typeof (err as { status?: unknown }).status === "number"
      ? (err as { status: number }).status
      : undefined;
  let code =
    typeof err === "object" && err !== null && "code" in err && typeof (err as { code?: unknown }).code === "string"
      ? (err as { code: string }).code
      : "";
  const emergencyDisablePath =
    typeof err === "object" &&
    err !== null &&
    "emergencyDisablePath" in err &&
    typeof (err as { emergencyDisablePath?: unknown }).emergencyDisablePath === "string"
      ? (err as { emergencyDisablePath: string }).emergencyDisablePath
      : undefined;
  const rawDetail =
    typeof err === "object" && err !== null && "detail" in err && typeof (err as { detail?: unknown }).detail === "string"
      ? (err as { detail: string }).detail
      : err instanceof Error
      ? err.message
      : String(err || "未知错误");

  if (!code) {
    const match = rawDetail.match(/\[(RA_[A-Z0-9_]+|GW_[A-Z0-9_]+)\]/);
    if (match) code = match[1];
  }

  const knownLabel = code ? REMOTE_ACCESS_ERROR_LABELS[code] : "";
  const message = rawDetail && rawDetail !== code ? rawDetail : knownLabel || rawDetail || "请求失败";
  const isConflict =
    status === 412 ||
    status === 428 ||
    code === "RA_REVISION_CONFLICT" ||
    code === "RA_PRECONDITION_REQUIRED";
  const isFailClosedLocked = code === "RA_ADMIN_AUTH_MISSING";

  return {
    code,
    message,
    status,
    isConflict,
    isFailClosedLocked,
    emergencyDisablePath,
  };
}

export function formatConflictBanner(parsed: ParsedRemoteAccessError): string {
  if (!parsed.isConflict) return parsed.message;
  if (parsed.code === "RA_PRECONDITION_REQUIRED" || parsed.status === 428) {
    return "保存失败：缺少草稿版本校验头（If-Match），请刷新草稿后重试。";
  }
  return `并发保存冲突（${parsed.code || "HTTP 412"}）：草稿版本已被其他会话更新，请先点击「重新加载最新草稿」合并后再保存。`;
}

export function formatBlockingReasonGuide(code: string, fallbackMessage?: string): {
  title: string;
  remediation: string;
} {
  switch (code) {
    case "RA_ADMIN_AUTH_REQUIRED":
      return {
        title: "未配置管理员认证（ADMIN_TOKEN）",
        remediation: "请在面板环境变量或 .env 中配置非空 ADMIN_TOKEN 并重启面板，启用管理员登录后再开启远程接入。",
      };
    case "RA_ADMIN_AUTH_MISSING":
      return {
        title: "管理员认证缺失（Fail-Closed 已锁定）",
        remediation:
          "远程接入曾启用但当前缺少 ADMIN_TOKEN，面板 API 已自动锁定。请恢复非空 ADMIN_TOKEN 重启面板，或在宿主机执行 python -m app.remote_access emergency-disable 紧急停用。",
      };
    case "RA_NATIVE_DRIVER_REQUIRED":
      return {
        title: "网关驱动不满足要求",
        remediation: "请在上方「代理网关与模板」中切换为「内置原生 sing-box 网关」(native_agent)。",
      };
    case "RA_UDS_TRANSPORT_REQUIRED":
      return {
        title: "控制通道非同机 UDS",
        remediation: "请将内置原生控制口连接方式切换为「同机 UDS」（默认 /run/policygate/gateway-ctl.sock）后保存网关设置。",
      };
    case "RA_CLIENT_ONLY_UNSUPPORTED":
      return {
        title: "当前为纯客户端模式",
        remediation: "请在上方「1. 基础与运行模式」切换为主路由 PBR 或旁路由模式并保存。",
      };
    case "RA_CERT_MISSING":
      return {
        title: "缺少 Mode A 外部证书路径",
        remediation: "请补全受控目录内的证书链相对路径（chain_path）与私钥相对路径（key_path），或先关闭远程接入。",
      };
    default:
      return {
        title: REMOTE_ACCESS_ERROR_LABELS[code] || code || "前置条件未满足",
        remediation: fallbackMessage || "请按提示补齐前置条件后刷新状态。",
      };
  }
}

// ---------------- Validators (100% aligned with backend/app/remote_access.py) ----------------

const ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const FQDN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const FORBIDDEN_FQDN_CHARS = /[*\/\\?#@:,;'"`$!%]/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function hasControlOrWs(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const ch = value.charCodeAt(i);
    if (ch < 0x20 || ch === 0x7f || /\s/.test(value[i])) {
      return true;
    }
  }
  return false;
}

function parseIpv4Octets(raw: string): number[] | null {
  const m = raw.match(IPV4_RE);
  if (!m) return null;
  const nums = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}

function ipv4OctetsToUint32(octets: number[]): number {
  return (((octets[0] << 24) >>> 0) + (octets[1] << 16) + (octets[2] << 8) + octets[3]) >>> 0;
}

function isSimpleIpv6Syntax(raw: string): boolean {
  const s = raw.trim();
  if (!s || !s.includes(":")) return false;
  if (s.includes(":::")) return false;
  const parts = s.split("::");
  if (parts.length > 2) return false;
  const left = parts[0] ? parts[0].split(":") : [];
  const right = parts[1] ? parts[1].split(":") : [];
  const all = [...left, ...right];
  if (parts.length === 1 && all.length !== 8) return false;
  if (parts.length === 2 && all.length >= 8) return false;
  // Allow IPv4-embedded suffix check separately
  for (let i = 0; i < all.length; i += 1) {
    const seg = all[i];
    if (i === all.length - 1 && seg.includes(".")) {
      if (!parseIpv4Octets(seg)) return false;
      continue;
    }
    if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) return false;
  }
  return true;
}

export function validateFqdnClient(value: string, allowEmpty = false): string | null {
  if (hasControlOrWs(value)) return "公网域名不能包含空白或控制字符";
  if (!value) return allowEmpty ? null : "请填写公网域名（FQDN）";
  if (value.includes("://") || FORBIDDEN_FQDN_CHARS.test(value)) {
    return "公网域名格式无效，禁止填写 URL、通配符或端口";
  }
  if (value.startsWith(".") || value.endsWith(".") || value.includes("..")) {
    return "公网域名不能包含前导点、尾随点或连续点";
  }
  const bare = value.replace(/^\[|\]$/g, "");
  if (parseIpv4Octets(bare) || isSimpleIpv6Syntax(bare)) {
    return "公网域名不能为裸 IP 地址";
  }
  const lower = value.toLowerCase();
  if (lower.length > 253 || !lower.includes(".")) {
    return "公网域名必须为完整 FQDN（例如 home.example.com）";
  }
  const labels = lower.split(".");
  for (const label of labels) {
    // Allow non-ASCII labels for IDN since backend IDNA-normalizes them, enforce ASCII rule for pure ASCII labels
    const isAscii = /^[\x00-\x7f]+$/.test(label);
    if (!label || label.length > 63 || (isAscii && !FQDN_LABEL_RE.test(label))) {
      return `域名标签格式无效：${label || "(空)"}`;
    }
  }
  if (/^\d+$/.test(labels[labels.length - 1])) {
    return "域名顶级标签不能为纯数字";
  }
  return null;
}

export function validateRelativeCertPath(value: string, label: string, required = true): string | null {
  if (!value) return required ? `请填写${label}` : null;
  if (hasControlOrWs(value) || value.includes("\\")) {
    return `${label}包含非法字符或空白`;
  }
  if (value.startsWith("/")) {
    return `${label}必须为受控目录内的相对路径（不能以 / 开头）`;
  }
  const parts = value.split("/");
  if (parts.some((p) => p === "" || p === "." || p === "..")) {
    return `${label}不能包含空段或路径穿越段 (..)`;
  }
  return null;
}

export function validateExplicitBindAddress(value: string, family: RemoteAccessFamily): string | null {
  if (hasControlOrWs(value)) return "网关绑定地址不能包含空白或控制字符";
  const raw = value.trim();
  if (!raw) return "请填写显式网关 LAN 绑定地址（禁止留空或使用 0.0.0.0 / ::）";
  const lower = raw.toLowerCase();
  if (lower === "*" || lower === "0.0.0.0" || lower === "::" || lower === "localhost") {
    return "绑定地址禁止通配地址（0.0.0.0 / :: / *）或 localhost";
  }

  const v4 = parseIpv4Octets(raw);
  if (v4) {
    if (family === "ipv6") return "IPv6 端点的绑定地址必须是合法 IPv6 地址";
    if (v4[0] === 0) return "绑定地址禁止未指定网段 (0.0.0.0/8)";
    if (v4[0] === 127) return "绑定地址禁止回环地址 (127.0.0.0/8)";
    if (v4[0] === 169 && v4[1] === 254) return "绑定地址禁止链路本地或元数据地址 (169.254.0.0/16)";
    if (v4[0] >= 224) return "绑定地址禁止组播、保留或广播地址";
    return null;
  }

  if (isSimpleIpv6Syntax(raw)) {
    if (family === "ipv4") return "IPv4 端点的绑定地址必须是合法 IPv4 地址";
    if (lower === "::" || /^0+(:0+)*$/.test(lower)) return "绑定地址禁止未指定地址 (::)";
    if (lower === "::1") return "绑定地址禁止回环地址 (::1)";
    if (lower.includes("::ffff:") || lower.includes(":ffff:")) {
      return "绑定地址禁止 IPv4 映射的 IPv6 地址";
    }
    if (lower.startsWith("fe8") || lower.startsWith("fe9") || lower.startsWith("fea") || lower.startsWith("feb")) {
      return "绑定地址禁止链路本地地址 (fe80::/10)";
    }
    if (lower.startsWith("ff")) return "绑定地址禁止组播地址 (ff00::/8)";
    if (lower.startsWith("fd00:ec2::254")) return "绑定地址禁止元数据地址";
    return null;
  }

  return "绑定地址必须是合法的 IPv4 或 IPv6 地址";
}

export function parseLanCidrsInput(rawText: string): { cidrs: string[]; errors: string[] } {
  const tokens = rawText
    .split(/[\n,，\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const cidrs: string[] = [];
  const seen = new Set<string>();
  const errors: string[] = [];

  for (const token of tokens) {
    const slashIdx = token.indexOf("/");
    if (slashIdx <= 0 || slashIdx === token.length - 1 || token.indexOf("/", slashIdx + 1) !== -1) {
      errors.push(`内网网段格式无效（需规范 CIDR）：${token}`);
      continue;
    }
    const addrStr = token.slice(0, slashIdx);
    const prefixStr = token.slice(slashIdx + 1);
    if (!/^\d+$/.test(prefixStr)) {
      errors.push(`内网网段前缀长度无效：${token}`);
      continue;
    }
    const prefix = Number(prefixStr);
    const v4 = parseIpv4Octets(addrStr);
    if (v4) {
      if (prefix < 0 || prefix > 32) {
        errors.push(`IPv4 网段前缀越界：${token}`);
        continue;
      }
      if (prefix === 0) {
        errors.push(`禁止配置默认路由网段：${token}`);
        continue;
      }
      const ipUint = ipv4OctetsToUint32(v4);
      const mask = prefix === 32 ? 0xffffffff : ((0xffffffff << (32 - prefix)) >>> 0);
      if ((ipUint & (~mask >>> 0)) !== 0) {
        errors.push(`IPv4 网段主机位必须归零（严格规范 CIDR）：${token}`);
        continue;
      }
      if (v4[0] === 0 || v4[0] === 127 || (v4[0] === 169 && v4[1] === 254) || (v4[0] === 198 && (v4[1] === 18 || v4[1] === 19)) || v4[0] >= 224) {
        errors.push(`禁止包含环回、链路本地、元数据、FakeIP 或保留网段：${token}`);
        continue;
      }
      const norm = `${addrStr}/${prefix}`;
      if (!seen.has(norm)) {
        seen.add(norm);
        cidrs.push(norm);
      }
      continue;
    }

    if (isSimpleIpv6Syntax(addrStr)) {
      if (prefix < 0 || prefix > 128) {
        errors.push(`IPv6 网段前缀越界：${token}`);
        continue;
      }
      if (prefix === 0) {
        errors.push(`禁止配置默认路由网段：${token}`);
        continue;
      }
      const lower = addrStr.toLowerCase();
      if (
        lower === "::" ||
        lower === "::1" ||
        lower.includes("::ffff:") ||
        lower.startsWith("64:ff9b::") ||
        lower.startsWith("fe8") ||
        lower.startsWith("fe9") ||
        lower.startsWith("fea") ||
        lower.startsWith("feb") ||
        lower.startsWith("ff") ||
        lower.startsWith("fd00:ec2::254")
      ) {
        errors.push(`禁止包含环回、链路本地、组播或映射网段：${token}`);
        continue;
      }
      const norm = `${lower}/${prefix}`;
      if (!seen.has(norm)) {
        seen.add(norm);
        cidrs.push(norm);
      }
      continue;
    }

    errors.push(`内网网段格式无效：${token}`);
  }

  return { cidrs, errors };
}

export function parseAllowedPortsInput(rawText: string): { ports: number[]; errors: string[] } {
  const trimmed = rawText.trim();
  if (!trimmed) return { ports: [], errors: [] };
  const tokens = trimmed
    .split(/[\n,，\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const seen = new Set<number>();
  const ports: number[] = [];
  const errors: string[] = [];

  for (const tok of tokens) {
    if (!/^\d+$/.test(tok)) {
      errors.push(`目标端口白名单包含无效端口：${tok}`);
      continue;
    }
    const p = Number(tok);
    if (p < 1 || p > 65535) {
      errors.push(`目标端口超出范围 (1-65535)：${tok}`);
      continue;
    }
    if (!seen.has(p)) {
      seen.add(p);
      ports.push(p);
    }
  }
  ports.sort((a, b) => a - b);
  return { ports, errors };
}

// ---------------- Draft Form Model & Builders ----------------

export interface RemoteAccessEndpointDraft {
  id: string;
  protocol: RemoteAccessProtocol;
  bind_address: string;
  listen_port: number;
  public_port: number;
  separate_ports: boolean;
  family: RemoteAccessFamily;
  scope: RemoteAccessScope;
  lan_cidrs_text: string;
  allowed_ports_text: string;
  selected_devices: string[];
}

export interface RemoteAccessFormDraft {
  enabled: boolean;
  mode: RemoteAccessMode;
  fqdn: string;
  external_chain_relpath: string;
  external_key_relpath: string;
  endpoints: RemoteAccessEndpointDraft[];
  legacy_takeover: RemoteAccessLegacyTakeover;
  existing_grants: RemoteAccessGrantView[];
}

export function emptyLegacyTakeover(): RemoteAccessLegacyTakeover {
  return {
    taken_over: false,
    source_tag: "",
    source_fingerprint: "",
    strategy: "",
    taken_over_at: null,
    suppress_legacy_inbound: true,
  };
}

export function resolvePolicyDeviceTargets(device?: DeviceConfig): RemoteAccessTarget[] {
  const clients = device?.clients || [];
  const targets: RemoteAccessTarget[] = [];
  for (const raw of clients) {
    const t: RemoteAccessTarget = String(raw || "").trim().toLowerCase() === "surge" ? "surge" : "clash";
    if (!targets.includes(t)) targets.push(t);
  }
  return targets.length > 0 ? targets : ["clash"];
}

export function createDefaultEndpointDraft(
  existingEndpoints: Pick<RemoteAccessEndpointDraft, "id" | "listen_port" | "public_port">[],
  preferredBindAddress = ""
): RemoteAccessEndpointDraft {
  const usedIds = new Set(existingEndpoints.map((e) => e.id));
  const usedPorts = new Set(existingEndpoints.map((e) => e.listen_port));
  let idx = existingEndpoints.length === 0 ? 0 : existingEndpoints.length + 1;
  let id = idx === 0 ? "home-trojan" : `home-${idx}`;
  while (usedIds.has(id)) {
    idx += 1;
    id = `home-${idx}`;
  }

  let port = 8443;
  while (usedPorts.has(port) || (RESERVED_GATEWAY_PORTS as readonly number[]).includes(port)) {
    port += 1;
  }

  const safeBind =
    preferredBindAddress && validateExplicitBindAddress(preferredBindAddress, "ipv4") === null
      ? preferredBindAddress
      : "";

  return {
    id,
    protocol: "trojan",
    bind_address: safeBind,
    listen_port: port,
    public_port: port,
    separate_ports: false,
    family: "ipv4",
    scope: "lan_only",
    lan_cidrs_text: "",
    allowed_ports_text: "",
    selected_devices: [],
  };
}

export function stateToRemoteAccessDraft(state: RemoteAccessStateResponse): RemoteAccessFormDraft {
  const draft = state.draft;
  const grantsByEndpoint = new Map<string, string[]>();
  for (const grant of draft.grants || []) {
    if (!grant.enabled || grant.revoked) continue;
    const list = grantsByEndpoint.get(grant.endpoint_id) || [];
    if (!list.includes(grant.device_id)) {
      list.push(grant.device_id);
    }
    grantsByEndpoint.set(grant.endpoint_id, list);
  }

  const endpoints: RemoteAccessEndpointDraft[] = (draft.endpoints || []).map((ep) => {
    const pub = ep.public_port ?? ep.listen_port;
    return {
      id: ep.id,
      protocol: ep.protocol,
      bind_address: ep.bind_address || "",
      listen_port: ep.listen_port,
      public_port: pub,
      separate_ports: pub !== ep.listen_port,
      family: ep.family || "ipv4",
      scope: ep.scope || "lan_only",
      lan_cidrs_text: (ep.lan_cidrs || []).join(", "),
      allowed_ports_text: (ep.allowed_ports || []).join(", "),
      selected_devices: grantsByEndpoint.get(ep.id) || [],
    };
  });

  return {
    enabled: Boolean(draft.enabled),
    mode: draft.mode || "external",
    fqdn: draft.fqdn || "",
    external_chain_relpath: draft.cert_source?.external_chain_relpath || "",
    external_key_relpath: draft.cert_source?.external_key_relpath || "",
    endpoints,
    legacy_takeover: draft.legacy_takeover ? { ...draft.legacy_takeover } : emptyLegacyTakeover(),
    existing_grants: [...(draft.grants || [])],
  };
}

export function buildRemoteAccessUpdatePayload(
  form: RemoteAccessFormDraft,
  expectedRevision: number,
  policyDevices: Record<string, DeviceConfig> = {}
):
  | { ok: true; payload: RemoteAccessDraftUpdateRequest; endpointErrors: Record<number, string[]> }
  | { ok: false; errors: string[]; endpointErrors: Record<number, string[]> } {
  const errors: string[] = [];
  const endpointErrors: Record<number, string[]> = {};

  if (form.mode !== "external") {
    errors.push("当前版本仅开放模式 A（挂载已有证书与外部 DDNS），模式 B 即将推出");
  }

  const fqdnTrimmed = form.fqdn.trim();
  const fqdnErr = validateFqdnClient(fqdnTrimmed, !form.enabled);
  if (fqdnErr) errors.push(fqdnErr);

  const chainRel = form.external_chain_relpath.trim();
  const keyRel = form.external_key_relpath.trim();
  const chainErr = validateRelativeCertPath(chainRel, "证书链相对路径 (chain_path)", form.enabled);
  const keyErr = validateRelativeCertPath(keyRel, "私钥相对路径 (key_path)", form.enabled);
  if (chainErr) errors.push(chainErr);
  if (keyErr) errors.push(keyErr);

  if (form.enabled && form.endpoints.length === 0) {
    errors.push("启用远程接入时至少需要配置 1 条入站端点");
  }

  const seenIds = new Set<string>();
  const seenBindings = new Set<string>();
  const familiesSet = new Set<RemoteAccessFamily>();
  const builtEndpoints: RemoteAccessEndpoint[] = [];
  const builtGrants: RemoteAccessGrantInput[] = [];

  // Index existing non-revoked grants by (endpoint_id, device_id) to preserve grant IDs & active tokens
  const reusableGrantByKey = new Map<string, RemoteAccessGrantView>();
  for (const g of form.existing_grants || []) {
    if (!g.revoked && g.id) {
      reusableGrantByKey.set(`${g.endpoint_id}::${g.device_id}`, g);
    }
  }

  form.endpoints.forEach((ep, idx) => {
    const epErrs: string[] = [];
    const epId = ep.id.trim().toLowerCase();
    if (!ID_RE.test(epId)) {
      epErrs.push("端点 ID 需为 1–32 位小写字母、数字、下划线或短横线");
    } else if (epId.startsWith("ra-")) {
      epErrs.push("端点 ID 无需手动添加保留前缀 ra-");
    } else if (seenIds.has(epId)) {
      epErrs.push(`端点 ID 重复：${epId}`);
    } else {
      seenIds.add(epId);
    }

    const bindErr = validateExplicitBindAddress(ep.bind_address, ep.family);
    if (bindErr) epErrs.push(bindErr);

    const pubPort = Number(ep.public_port);
    const listenPort = ep.separate_ports ? Number(ep.listen_port) : pubPort;

    if (!Number.isInteger(pubPort) || pubPort < 1 || pubPort > 65535) {
      epErrs.push("公网端口必须在 1–65535 之间");
    } else if (pubPort === 53) {
      epErrs.push("公网端口禁止使用 53 (DNS)");
    }

    if (!Number.isInteger(listenPort) || listenPort < 1 || listenPort > 65535) {
      epErrs.push("网关监听端口必须在 1–65535 之间");
    } else if ((RESERVED_GATEWAY_PORTS as readonly number[]).includes(listenPort)) {
      epErrs.push(`网关监听端口 ${listenPort} 与系统/面板保留端口冲突`);
    }

    const transport = ep.protocol === "hysteria2" ? "udp" : "tcp";
    const bindKey = `${ep.family}/${transport}/${listenPort}`;
    if (Number.isInteger(listenPort) && seenBindings.has(bindKey)) {
      epErrs.push(`存在相同地址族与协议端口冲突：${ep.family} ${transport.toUpperCase()} :${listenPort}`);
    } else if (Number.isInteger(listenPort)) {
      seenBindings.add(bindKey);
    }

    const { cidrs, errors: cidrErrs } = parseLanCidrsInput(ep.lan_cidrs_text);
    if (cidrErrs.length > 0) epErrs.push(...cidrErrs);
    if (form.enabled && cidrs.length === 0) {
      epErrs.push("请至少配置 1 条允许访问的内网网段（LAN CIDR）");
    }

    const { ports: allowedPorts, errors: portErrs } = parseAllowedPortsInput(ep.allowed_ports_text);
    if (portErrs.length > 0) epErrs.push(...portErrs);

    if (epErrs.length > 0) {
      endpointErrors[idx] = epErrs;
      errors.push(...epErrs.map((m) => `端点 ${epId || `#${idx + 1}`}: ${m}`));
    }

    familiesSet.add(ep.family);
    builtEndpoints.push({
      id: epId,
      protocol: ep.protocol,
      bind_address: ep.bind_address.trim(),
      listen_port: listenPort,
      public_port: pubPort,
      family: ep.family,
      scope: ep.scope,
      lan_cidrs: cidrs,
      allowed_ports: allowedPorts,
    });

    for (const devId of ep.selected_devices) {
      const devMeta = policyDevices[devId];
      const existing = reusableGrantByKey.get(`${epId}::${devId}`);
      // Preserve existing grant targets verbatim so saving never silently expands a device's scope
      // (e.g. a dual-client device granted only ["surge"] stays ["surge"]).
      const targets: RemoteAccessTarget[] =
        existing && existing.targets && existing.targets.length > 0
          ? Array.from(new Set(existing.targets))
          : devMeta
          ? resolvePolicyDeviceTargets(devMeta)
          : (["clash"] as RemoteAccessTarget[]);

      builtGrants.push({
        id: existing ? existing.id : "",
        device_id: devId,
        targets,
        endpoint_id: epId,
        opaque_user_id: existing ? existing.opaque_user_id : "",
        enabled: true,
        expires_at: existing ? existing.expires_at : null,
      });
    }
  });

  if (errors.length > 0) {
    return { ok: false, errors, endpointErrors };
  }

  const families: RemoteAccessFamily[] =
    familiesSet.size > 0 ? Array.from(familiesSet) : ["ipv4"];

  const payload: RemoteAccessDraftUpdateRequest = {
    schema_version: 1,
    expected_revision: expectedRevision,
    enabled: form.enabled,
    mode: "external",
    fqdn: fqdnTrimmed,
    families,
    cert_source: {
      external_chain_relpath: chainRel,
      external_key_relpath: keyRel,
      provider: "",
      zone: "",
      record_id: "",
      account_ref: "",
      environment: "staging",
    },
    endpoints: builtEndpoints,
    grants: builtGrants,
    legacy_takeover: {
      taken_over: Boolean(form.legacy_takeover.taken_over),
      source_tag: form.legacy_takeover.source_tag || "",
      source_fingerprint: form.legacy_takeover.source_fingerprint || "",
      strategy: form.legacy_takeover.strategy || "",
      taken_over_at: form.legacy_takeover.taken_over_at || null,
      suppress_legacy_inbound: form.legacy_takeover.suppress_legacy_inbound ?? true,
    },
  };

  return { ok: true, payload, endpointErrors };
}

export function applyLegacyTakeoverToDraft(
  form: RemoteAccessFormDraft,
  inbound: RemoteAccessLegacyInboundSummary,
  preferredBindAddress = ""
): RemoteAccessFormDraft {
  const isIsomorphic = inbound.strategy === "isomorphic_takeover";
  const nextTakeover: RemoteAccessLegacyTakeover = {
    taken_over: true,
    source_tag: inbound.tag,
    source_fingerprint: inbound.source_fingerprint,
    strategy: inbound.strategy,
    taken_over_at: null,
    suppress_legacy_inbound: true,
  };

  let nextEndpoints = [...form.endpoints];
  if (nextEndpoints.length === 0) {
    const base = createDefaultEndpointDraft([], preferredBindAddress);
    if (isIsomorphic) {
      const legacyPort =
        typeof inbound.listen_port === "number" &&
        inbound.listen_port >= 1 &&
        inbound.listen_port <= 65535 &&
        !(RESERVED_GATEWAY_PORTS as readonly number[]).includes(inbound.listen_port)
          ? inbound.listen_port
          : base.listen_port;
      const legacyBindSafe =
        inbound.listen && validateExplicitBindAddress(inbound.listen, "ipv4") === null
          ? inbound.listen
          : base.bind_address;
      nextEndpoints = [
        {
          ...base,
          id: "home-vmess",
          protocol: "vmess",
          bind_address: legacyBindSafe,
          listen_port: legacyPort,
          public_port: legacyPort,
          separate_ports: false,
        },
      ];
    } else {
      let port = base.listen_port;
      if (inbound.listen_port && port === inbound.listen_port) {
        port = port === 8443 ? 9443 : port + 1;
      }
      nextEndpoints = [
        {
          ...base,
          id: "home-trojan",
          protocol: "trojan",
          listen_port: port,
          public_port: port,
          separate_ports: false,
        },
      ];
    }
  }

  return {
    ...form,
    enabled: true,
    mode: "external",
    endpoints: nextEndpoints,
    legacy_takeover: nextTakeover,
  };
}

// ---------------- Protocol & with_quic Gating ----------------

export interface QuicCapabilityState {
  known: boolean;
  supported: boolean;
  reason: string;
}

export function resolveQuicCapability(opts: {
  preflight?: RemoteAccessGatewayPreflight | null;
  gatewayStatus?: RemoteAccessGatewayStatus | null;
  kernelCaps?: GatewayCapabilitiesResponse | null;
}): QuicCapabilityState {
  if (opts.preflight && typeof opts.preflight.quic_supported === "boolean") {
    return opts.preflight.quic_supported
      ? { known: true, supported: true, reason: "网关预检已确认包含 with_quic 编译标签" }
      : { known: true, supported: false, reason: "网关 sing-box 缺少 with_quic 编译标签，已门控 Hysteria2" };
  }
  const statusTags = opts.gatewayStatus?.singbox_tags;
  if (Array.isArray(statusTags) && statusTags.length > 0) {
    const hasQuic = statusTags.includes("with_quic");
    return hasQuic
      ? { known: true, supported: true, reason: "网关状态已确认包含 with_quic 编译标签" }
      : { known: true, supported: false, reason: "网关 sing-box 缺少 with_quic 编译标签，已门控 Hysteria2" };
  }
  if (opts.kernelCaps?.tags_known) {
    const hasQuic = (opts.kernelCaps.tags || []).includes("with_quic");
    return hasQuic
      ? { known: true, supported: true, reason: "内核能力矩阵已确认包含 with_quic 编译标签" }
      : { known: true, supported: false, reason: "目标网关内核缺少 with_quic 编译标签，已门控 Hysteria2" };
  }
  return {
    known: false,
    supported: false,
    reason: "尚未确认网关 with_quic 编译标签（请点击预检或探测原生网关）",
  };
}

export interface ProtocolOption {
  value: RemoteAccessProtocol;
  label: string;
  transport: "TCP" | "UDP";
  disabled: boolean;
  hint?: string;
}

export function getProtocolOptions(
  quic: QuicCapabilityState,
  currentProtocol?: RemoteAccessProtocol
): ProtocolOption[] {
  const hy2Disabled = !quic.supported && currentProtocol !== "hysteria2";
  return [
    { value: "trojan", label: "Trojan + TLS（推荐）", transport: "TCP", disabled: false },
    { value: "vmess", label: "VMess + TLS (AEAD)", transport: "TCP", disabled: false },
    {
      value: "hysteria2",
      label: quic.supported ? "Hysteria2 (UDP/QUIC)" : "Hysteria2 (UDP/QUIC · 需 with_quic)",
      transport: "UDP",
      disabled: hy2Disabled,
      hint: quic.supported ? undefined : quic.reason,
    },
  ];
}

// ---------------- Certificate Expiry & Independent Status Badges ----------------

export type BadgeTone = "ok" | "warn" | "error" | "neutral" | "accent";

export interface CertBadgeSummary {
  tone: BadgeTone;
  label: string;
  detail: string;
}

export function evaluateCertBadge(
  cert?: RemoteAccessCertValidationResult | RemoteAccessCertStatusSummary | null,
  opts?: { matchesDisk?: boolean; verificationStatus?: string }
): CertBadgeSummary {
  if (opts?.matchesDisk === false || opts?.verificationStatus === "mismatch") {
    return {
      tone: "error",
      label: "证书指纹不一致",
      detail: "网关内存加载的叶证书与磁盘版本不一致，请重新预检或触发重载",
    };
  }
  if (!cert) {
    return {
      tone: "neutral",
      label: "证书未校验",
      detail: "尚未执行证书与预检",
    };
  }
  if ("configured" in cert && !cert.configured) {
    return {
      tone: "neutral",
      label: "证书未安装",
      detail: "网关尚未安装受管远程接入证书",
    };
  }

  const status = String(cert.status || "").toLowerCase();
  const isValid = "valid" in cert ? cert.valid : status !== "invalid" && status !== "expired";
  const errCode =
    "error_code" in cert
      ? cert.error_code
      : "last_error_code" in cert
      ? cert.last_error_code
      : undefined;
  const errText = "error" in cert ? cert.error : undefined;

  if (!isValid || status === "invalid" || status === "expired" || cert.days_remaining <= 0) {
    const label =
      status === "expired" || cert.days_remaining <= 0
        ? "证书已过期"
        : errCode === "RA_CERT_SAN_MISMATCH"
        ? "证书域名不匹配"
        : errCode === "RA_CERT_CHAIN_INVALID"
        ? "证书链异常"
        : "证书校验失败";
    return {
      tone: "error",
      label,
      detail: errText || (errCode ? REMOTE_ACCESS_ERROR_LABELS[errCode] || errCode : "请检查受控目录下的证书链与私钥"),
    };
  }

  if (status === "expiring" || cert.days_remaining <= 7) {
    return {
      tone: "error",
      label: `证书即将过期（剩余 ${cert.days_remaining} 天）`,
      detail: "有效期 ≤ 7 天，请立即续期外部证书并确认自动重载",
    };
  }

  if (status === "renew_soon" || cert.days_remaining <= 30) {
    return {
      tone: "warn",
      label: `证书临近续期（剩余 ${cert.days_remaining} 天）`,
      detail: "有效期 ≤ 30 天，建议确认外部 ACME 自动续期任务正常",
    };
  }

  return {
    tone: "ok",
    label: `证书正常（剩余 ${cert.days_remaining} 天）`,
    detail: "证书链、私钥匹配与域名 SAN 均正常",
  };
}

export interface StatusBadgeItem {
  id: string;
  tone: BadgeTone;
  label: string;
}

export function computeRemoteAccessStatusBadges(
  state: RemoteAccessStateResponse | null,
  checkResult: RemoteAccessCheckResponse | null,
  probeResult: RemoteAccessProbeResponse | null
): StatusBadgeItem[] {
  if (!state) return [];
  const badges: StatusBadgeItem[] = [];

  const intentLocked = ["pending", "gateway_applied", "uncertain"].includes(state.intent?.status || "");
  if (state.locked) {
    badges.push({ id: "lifecycle", tone: "error", label: "已锁定" });
  } else if (state.emergency_disabled) {
    badges.push({ id: "lifecycle", tone: "error", label: "紧急停用隔离" });
  } else if (intentLocked) {
    badges.push({ id: "lifecycle", tone: "warn", label: "发布待对账锁定" });
  } else if (state.active.enabled) {
    badges.push({ id: "lifecycle", tone: "ok", label: "网关已生效" });
  } else if (state.draft.enabled) {
    badges.push({ id: "lifecycle", tone: "warn", label: "草稿待发布" });
  } else {
    badges.push({ id: "lifecycle", tone: "neutral", label: "已关闭" });
  }

  if (state.needs_cert_source) {
    badges.push({ id: "cert_missing", tone: "error", label: "缺少证书路径" });
  } else if (state.draft.revision !== state.active.revision && (state.draft.enabled || state.active.enabled)) {
    badges.push({ id: "draft_pending", tone: "warn", label: "草稿待发布" });
  }

  const certSource =
    checkResult?.gateway_preflight?.cert || state.capabilities?.gateway_status?.cert_status || null;
  if (certSource || probeResult?.tiers?.local_config) {
    const certBadge = evaluateCertBadge(certSource, {
      matchesDisk: probeResult?.tiers?.local_config?.handshake_ok
        ? probeResult.tiers.local_config.matches_disk
        : undefined,
      verificationStatus: state.capabilities?.gateway_status?.cert_status?.verification_status,
    });
    badges.push({ id: "cert", tone: certBadge.tone, label: certBadge.label });
  }

  // Honest public reachability indicator: NEVER spoof WAN reachability from local panel!
  if (state.draft.enabled || state.active.enabled) {
    badges.push({ id: "public", tone: "neutral", label: "公网未验证" });
  }

  const grants = state.active.enabled ? state.active.grants : state.draft.grants;
  const activeDevices = new Set(
    (grants || []).filter((g) => g.enabled && !g.revoked).map((g) => g.device_id)
  );
  badges.push({
    id: "devices",
    tone: activeDevices.size > 0 ? "accent" : "neutral",
    label: `已授权 ${activeDevices.size} 台设备`,
  });

  return badges;
}

// ---------------- Port Forwarding Guide ----------------

export function buildLocalPortForwardingGuide(
  fqdn: string,
  endpoints: Pick<
    RemoteAccessEndpointDraft,
    "id" | "protocol" | "bind_address" | "listen_port" | "public_port" | "separate_ports" | "family" | "scope"
  >[]
): RemoteAccessPortForwardingGuide {
  const rules: RemoteAccessPortForwardingRule[] = [];
  let hasIpv6 = false;
  for (const ep of endpoints) {
    const transport = ep.protocol === "hysteria2" ? "UDP" : "TCP";
    const pubPort = Number(ep.public_port) || 0;
    const listenPort = ep.separate_ports ? Number(ep.listen_port) || pubPort : pubPort;
    const bindAddr = ep.bind_address.trim() || "<网关 LAN IP>";

    if (ep.family === "ipv6") {
      hasIpv6 = true;
      rules.push({
        endpoint_id: ep.id || "endpoint",
        protocol: ep.protocol,
        transport,
        family: ep.family,
        public_port: pubPort,
        bind_address: bindAddr,
        listen_port: listenPort,
        scope: ep.scope,
        rule_text: `IPv6 允许入站 ${transport} → [${bindAddr}]:${listenPort}`,
        note: "IPv6 通常为直接路由，请在主路由/宿主防火墙仅放行对应协议与监听端口，无需 IPv4 DNAT。",
      });
    } else {
      rules.push({
        endpoint_id: ep.id || "endpoint",
        protocol: ep.protocol,
        transport,
        family: ep.family,
        public_port: pubPort,
        bind_address: bindAddr,
        listen_port: listenPort,
        scope: ep.scope,
        rule_text: `${transport} ${pubPort} → ${bindAddr}:${listenPort}`,
        note:
          pubPort !== listenPort
            ? "外网公网端口与网关内部监听端口分离，请在主路由端口转发中分别填写外部端口与内部目标端口。"
            : "在主路由配置固定端口转发至网关静态 LAN 地址。",
      });
    }
  }

  return {
    fqdn: fqdn.trim(),
    rules,
    copyable_text: rules.map((r) => r.rule_text).join("\n"),
    ipv6_guidance: hasIpv6
      ? "已启用 IPv6 端点：请确保网关使用稳定非临时全局 IPv6 地址，并在主路由防火墙仅放行对应协议与监听端口，不照搬 IPv4 DNAT。"
      : "当前仅配置 IPv4 端点；若后续开启 IPv6，请在主路由防火墙按稳定全局地址单独放行入站。",
    forbidden_management_ports: [...RESERVED_GATEWAY_PORTS],
    security_warnings: [
      "严禁向公网映射或放行管理面板 (:8080)、Clash API (:9095)、DNS (:53/:1053)、透明代理 (:7895)、mixed (:7890) 或 SSH / 控制通道端口。",
      "请为网关 LAN 接口配置固定 DHCP 静态租约，避免局域网地址变更导致端口转发失效。",
      "停用远程接入后，请同步删除主路由上对应的端口转发与防火墙放行规则。",
    ],
  };
}

// ---------------- Draft Snapshot Binding, Check Staleness & Token Refresh Merge ----------------

export function computeRemoteAccessDraftFingerprint(
  form: RemoteAccessFormDraft | null,
  revision: number | null
): string {
  if (!form) return `empty::${revision ?? "none"}`;
  const canonical = {
    revision: revision ?? null,
    enabled: Boolean(form.enabled),
    mode: form.mode,
    fqdn: form.fqdn.trim().toLowerCase(),
    external_chain_relpath: form.external_chain_relpath.trim(),
    external_key_relpath: form.external_key_relpath.trim(),
    legacy_takeover: {
      taken_over: Boolean(form.legacy_takeover?.taken_over),
      source_tag: form.legacy_takeover?.source_tag || "",
      source_fingerprint: form.legacy_takeover?.source_fingerprint || "",
      strategy: form.legacy_takeover?.strategy || "",
      suppress_legacy_inbound: Boolean(form.legacy_takeover?.suppress_legacy_inbound ?? true),
    },
    endpoints: form.endpoints.map((ep) => {
      const pubPort = Number(ep.public_port) || 0;
      const listenPort = ep.separate_ports ? Number(ep.listen_port) || 0 : pubPort;
      return {
        id: ep.id.trim().toLowerCase(),
        protocol: ep.protocol,
        bind_address: ep.bind_address.trim(),
        public_port: pubPort,
        listen_port: listenPort,
        separate_ports: Boolean(ep.separate_ports),
        family: ep.family,
        scope: ep.scope,
        lan_cidrs: ep.lan_cidrs_text
          .split(/[\n,，\s]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        allowed_ports: ep.allowed_ports_text
          .split(/[\n,，\s]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        selected_devices: [...ep.selected_devices].sort(),
      };
    }),
  };
  return JSON.stringify(canonical);
}

export interface BoundCheckSnapshot {
  result: RemoteAccessCheckResponse;
  draftFingerprint: string;
  draftRevision: number;
}

export type EvaluatedCheckStatus = "none" | "stale" | "passed" | "gateway_not_run" | "failed";

export interface EvaluatedCheckState {
  status: EvaluatedCheckStatus;
  isStale: boolean;
  blockedByRemoteDrift: boolean;
  canRunCheck: boolean;
  gatewayPreflightExecuted: boolean;
  canCopyForwardingGuide: boolean;
  freshResult: RemoteAccessCheckResponse | null;
  headline: string;
}

export interface EvaluateCheckDriftOptions {
  remoteRevision?: number | null;
  hasConflict?: boolean;
}

export function evaluateCheckSnapshotState(
  snapshot: BoundCheckSnapshot | null,
  currentFingerprint: string,
  formRevision: number | null,
  savedFingerprint: string,
  driftOpts?: EvaluateCheckDriftOptions
): EvaluatedCheckState {
  const remoteDrifted = Boolean(
    driftOpts?.hasConflict ||
      (driftOpts?.remoteRevision !== undefined &&
        driftOpts?.remoteRevision !== null &&
        formRevision !== null &&
        driftOpts.remoteRevision !== formRevision)
  );

  if (!snapshot) {
    return {
      status: "none",
      isStale: false,
      blockedByRemoteDrift: remoteDrifted,
      canRunCheck: !remoteDrifted,
      gatewayPreflightExecuted: false,
      canCopyForwardingGuide: false,
      freshResult: null,
      headline: "",
    };
  }

  if (remoteDrifted) {
    return {
      status: "stale",
      isStale: true,
      blockedByRemoteDrift: true,
      canRunCheck: false,
      gatewayPreflightExecuted: false,
      canCopyForwardingGuide: false,
      freshResult: null,
      headline: "检测到远端草稿版本漂移或并发冲突，上次预检与端口转发指引已失效，请重新加载最新草稿后再预检",
    };
  }

  const formDrifted =
    snapshot.draftFingerprint !== currentFingerprint ||
    (formRevision !== null && snapshot.draftRevision !== formRevision) ||
    currentFingerprint !== savedFingerprint;

  if (formDrifted) {
    return {
      status: "stale",
      isStale: true,
      blockedByRemoteDrift: false,
      canRunCheck: true,
      gatewayPreflightExecuted: false,
      canCopyForwardingGuide: false,
      freshResult: null,
      headline: "草稿已变更，上次预检与端口转发指引已失效，请重新预检",
    };
  }

  const res = snapshot.result;
  const gatewayPreflightExecuted = Boolean(res.gateway_preflight !== null && res.gateway_preflight !== undefined);
  const hasRules = Boolean(res.port_forwarding_guide && res.port_forwarding_guide.rules.length > 0);

  if (!res.ok) {
    return {
      status: "failed",
      isStale: false,
      blockedByRemoteDrift: false,
      canRunCheck: true,
      gatewayPreflightExecuted,
      canCopyForwardingGuide: false,
      freshResult: res,
      headline: `预检未通过（需处理：${res.error_code || "见下方详情"}）`,
    };
  }

  if (!gatewayPreflightExecuted) {
    return {
      status: "gateway_not_run",
      isStale: false,
      blockedByRemoteDrift: false,
      canRunCheck: true,
      gatewayPreflightExecuted: false,
      canCopyForwardingGuide: false,
      freshResult: res,
      headline: "基础校验通过（未执行网关预检）",
    };
  }

  return {
    status: "passed",
    isStale: false,
    blockedByRemoteDrift: false,
    canRunCheck: true,
    gatewayPreflightExecuted: true,
    canCopyForwardingGuide: hasRules,
    freshResult: res,
    headline: "预检结果（网关证书与端口预检全部通过）",
  };
}

export interface PostCheckReconciliationOutcome {
  accepted: boolean;
  remoteRevision: number;
  snapshot: BoundCheckSnapshot | null;
  conflictNotice: string;
}

/**
 * Verify that server draft revision remained strictly equal to formRevision after POST /api/remote-access/check.
 * If another session mutated the draft in-flight (e.g. r3 -> r4), discard the mismatched check result
 * so r4's preflight and port-forwarding rules are NEVER bound to r3 as copyable.
 */
export function reconcilePostCheckState(
  checkResult: RemoteAccessCheckResponse,
  latestState: RemoteAccessStateResponse,
  expectedRevision: number,
  expectedFingerprint: string
): PostCheckReconciliationOutcome {
  const remoteRevision = latestState.draft.revision;
  if (remoteRevision !== expectedRevision) {
    return {
      accepted: false,
      remoteRevision,
      snapshot: null,
      conflictNotice: `预检期间检测到远端草稿已变更至 r${remoteRevision}（当前表单基线为 r${expectedRevision}），已丢弃不匹配的预检与端口转发结果，请点击「重新加载最新草稿」后再预检。`,
    };
  }
  return {
    accepted: true,
    remoteRevision,
    snapshot: {
      result: checkResult,
      draftFingerprint: expectedFingerprint,
      draftRevision: expectedRevision,
    },
    conflictNotice: "",
  };
}

export interface TokenRefreshMergeOutcome {
  nextState: RemoteAccessStateResponse;
  remoteDraftChanged: boolean;
  remoteRevision: number;
  conflictNotice: string;
}

/**
 * Merge read-only authorization/token updates after issuing or revoking a device token
 * WITHOUT overwriting the form's bound draft snapshot revision/ETag or silently clobbering
 * concurrent remote draft edits.
 */
export function mergeTokenRefreshState(
  currentState: RemoteAccessStateResponse | null,
  refreshed: RemoteAccessStateResponse,
  formRevision: number | null
): TokenRefreshMergeOutcome {
  const remoteRevision = refreshed.draft.revision;
  const remoteDraftChanged = formRevision !== null && remoteRevision !== formRevision;

  if (!currentState) {
    return {
      nextState: refreshed,
      remoteDraftChanged,
      remoteRevision,
      conflictNotice: remoteDraftChanged
        ? `检测到远端草稿已更新至 r${remoteRevision}（当前编辑表单基于 r${formRevision}），为防静默覆盖请先点击「重新加载最新草稿」。`
        : "",
    };
  }

  // Update token counts & revoked flags on currentState's draft grants in-place for read-only display,
  // while preserving currentState.draft.revision & etag untouched when remote revision drifted.
  const refreshedGrantsById = new Map<string, RemoteAccessGrantView>();
  for (const g of refreshed.draft.grants || []) {
    if (g.id) refreshedGrantsById.set(g.id, g);
  }
  const mergedDraftGrants = (currentState.draft.grants || []).map((g) => {
    const latest = refreshedGrantsById.get(g.id);
    if (!latest) return g;
    return {
      ...g,
      active_token_count: latest.active_token_count,
      revoked: latest.revoked,
      enabled: latest.enabled,
    };
  });

  const nextState: RemoteAccessStateResponse = {
    ...currentState,
    active: refreshed.active,
    active_generation: refreshed.active_generation,
    activated_at: refreshed.activated_at,
    migrated: refreshed.migrated,
    emergency_disabled: refreshed.emergency_disabled,
    capabilities: refreshed.capabilities,
    tokens: refreshed.tokens,
    revocations_summary: refreshed.revocations_summary,
    intent: refreshed.intent,
    locked: refreshed.locked,
    lock_code: refreshed.lock_code,
    draft: {
      ...currentState.draft,
      grants: mergedDraftGrants,
    },
  };

  return {
    nextState,
    remoteDraftChanged,
    remoteRevision,
    conflictNotice: remoteDraftChanged
      ? `检测到远端草稿已更新至 r${remoteRevision}（当前编辑表单仍基于 r${formRevision}），为防静默覆盖请先点击「重新加载最新草稿」后再保存。`
      : "",
  };
}

// ---------------- One-Time Device Token Reveal (Zero-URL-Plaintext & Zero-Leak) ----------------

export interface OneTimeTokenRevealState {
  token_id: string;
  token: string;
  grant_id: string;
  device_id: string;
  target: RemoteAccessTarget;
  expires_at: string;
  clean_subscription_url: string;
  authorization_header: string;
}

export function buildCleanDeviceSubscriptionUrl(
  subBaseUrl: string,
  origin: string,
  deviceId: string,
  target: RemoteAccessTarget
): string {
  const base = (subBaseUrl || origin || "").trim().replace(/\/+$/, "");
  const query = `target=${encodeURIComponent(target)}&device=${encodeURIComponent(deviceId)}`;
  return base ? `${base}/sub?${query}` : `/sub?${query}`;
}

export function buildBearerAuthHeader(rawToken: string): string {
  return `Authorization: Bearer ${rawToken}`;
}

export function createOneTimeTokenRevealState(
  issued: RemoteAccessIssuedTokenResponse,
  subBaseUrl: string,
  origin: string
): OneTimeTokenRevealState {
  return {
    token_id: issued.token_id,
    token: issued.token,
    grant_id: issued.grant_id,
    device_id: issued.device_id,
    target: issued.target,
    expires_at: issued.expires_at,
    clean_subscription_url: buildCleanDeviceSubscriptionUrl(
      subBaseUrl,
      origin,
      issued.device_id,
      issued.target
    ),
    authorization_header: buildBearerAuthHeader(issued.token),
  };
}

export function clearOneTimeTokenRevealState(): null {
  return null;
}

export function isDraftDivergedFromActive(state: RemoteAccessStateResponse | null): boolean {
  if (!state) return false;
  if (state.draft.enabled !== state.active.enabled) return true;
  if (state.draft.enabled && state.draft.revision !== state.active.revision) return true;
  return false;
}
