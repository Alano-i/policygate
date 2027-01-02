import type {
  DeviceConfig,
  GatewayCapabilitiesResponse,
  ManagedDNSCredentialsUpdateRequest,
  RemoteAccessACMEEnvSummary,
  RemoteAccessACMEEnvironment,
  RemoteAccessACMEStatus,
  RemoteAccessCertStatusSummary,
  RemoteAccessCertValidationResult,
  RemoteAccessCheckResponse,
  RemoteAccessDDNSFamilyState,
  RemoteAccessDDNSIpSource,
  RemoteAccessDDNSStatus,
  RemoteAccessDNSCredentialsSummary,
  RemoteAccessDNSProvider,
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
  RemoteAccessUnifiWanItem,
} from "../types";

export const CERT_SOURCE_MOUNT_DIR = "/run/policygate-cert-source:ro";
export const RESERVED_GATEWAY_PORTS = [53, 1053, 7890, 7895, 8080, 9095] as const;
export const FORBIDDEN_GATEWAY_MGMT_PORTS = [53, 1053, 7890, 7895, 9095] as const;

export const COMPOSE_CERT_MOUNT_SNIPPET = `# 在 gateway 服务 volumes 下添加受控只读证书目录挂载：
volumes:
  - /path/to/your/certs:/run/policygate-cert-source:ro`;

export const REMOTE_ACCESS_ERROR_LABELS: Record<string, string> = {
  RA_ADMIN_AUTH_MISSING: "未配置管理员认证，远程接入已自动锁定",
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
  RA_GATEWAY_PORT_FORBIDDEN: "宿主机管理端口白名单包含禁止放行的网关控制、代理或监听端口",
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
  RA_PUBLISH_UNCERTAIN_LOCKED: "上次发布状态待确认，受影响设备订阅已临时锁定",
  RA_EMERGENCY_LOCAL_ONLY: "紧急停用仅允许本机直连请求并提供本地哨兵凭证",
  RA_EMERGENCY_DISABLED_LOCKED: "远程接入已处于紧急停用隔离态，请恢复管理员认证后重新发布洁净配置",
  RA_REVOCATIONS_UNREADABLE: "撤销记录无法读取或已损坏，已拒绝操作",
  RA_QUIC_TAG_MISSING: "目标网关 sing-box 缺少 with_quic 编译标签，禁止启用 Hysteria2",
  RA_ANYTLS_VERSION_UNSUPPORTED: "目标网关 sing-box 版本低于 1.12.0，暂不支持 AnyTLS",
  RA_EXIT_DOMAIN_VERSION_UNSUPPORTED: "目标网关 sing-box 版本未知或低于 1.12.0，不支持公网出口域名目标解析",
  RA_EXIT_DOMAIN_SCOPE_INVALID: "仅「内网 + 公网出口 (lan_direct_exit)」作用域允许开启公网出口域名目标解析",
  RA_EXIT_DOMAIN_DNS_UNAVAILABLE: "当前策略缺少可用的直连非 FakeIP 上游 DNS 服务器，无法开启公网出口域名目标解析",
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
  // Phase 2A/2B: Mode B DNS Providers, Anti-Pollution DDNS & Built-in ACME DNS-01
  DNS_CREDENTIALS_MISSING: "尚未配置 DNS 服务商凭据，请先录入后再执行验证或同步",
  DNS_CREDENTIALS_INVALID: "DNS 服务商凭据格式不合法或缺少必填字段",
  DNS_AUTH_FAILED: "DNS 服务商凭据认证失败，请核对密钥有效性",
  DNS_PERMISSION_DENIED: "DNS 服务商凭据权限不足，请检查区域与记录读写授权",
  DNS_ZONE_NOT_FOUND: "未在当前 DNS 凭据下找到匹配目标域名的权威托管区",
  DNS_ZONE_DELEGATED_UNOWNED: "目标子域存在未授权的 NS 委派，拒绝在父区写入记录",
  DNS_RECORD_TAKEOVER_REQUIRED: "目标域名已存在非本系统归属的 DNS 记录，需显式确认接管",
  DNS_RECORD_CONFLICT_CNAME: "目标域名存在 CNAME 冲突，已停止写入 A/AAAA 记录",
  DNS_RECORD_CONFLICT_MULTIPLE: "目标域名存在多条同类型记录，已停止写入以避免覆盖",
  DNS_RECORD_CONFLICT_PROXIED: "目标域名记录已开启 Cloudflare 代理 (proxied=true)，拒绝自动关闭代理",
  DNS_RECORD_CONFLICT_LINE: "目标域名记录使用非默认解析线路，存在线路歧义，已停止写入",
  DNS_RECORD_MODIFIED_EXTERNALLY: "受管 DNS 记录已被外部并发修改，已暂停写入并告警",
  DNS_RATE_LIMITED: "DNS 服务商接口触发限流，已进入指数退避并保持旧记录不变",
  DNS_PROVIDER_ERROR: "DNS 服务商接口返回错误，已保持既有解析不变",
  DNS_NETWORK_ERROR: "连接 DNS 服务商接口失败或超时，已进入退避并保持旧记录不变",
  DNS_TXT_CLEANUP_MISMATCH: "TXT 挑战记录归属或内容不匹配，已拒绝删除",
  DNS_PAGINATION_TRUNCATED: "DNS 服务商分页结果超出上限且未读取完整，已中止操作",
  DNS_TTL_TOO_LOW: "当前 DNS 服务商免费/基础套餐要求 TTL 不少于 600 秒，请调高 TTL",
  DDNS_PROXY_IP_DETECTED: "探测到的公网 IP 命中已知上游代理节点地址，已拒绝写入 DDNS",
  DDNS_PROXY_LIST_UNAVAILABLE: "无法读取上游代理节点列表，为防误写代理 IP 已暂停更新 DDNS",
  DDNS_CREDENTIALS_CHANGED: "DNS 凭据在同步期间已变更或被清除，已中止本次写入",
  DDNS_CONFIG_CHANGED: "远程接入配置在同步期间已停用或变更，已中止本次写入",
  DDNS_ABORTED_SHUTDOWN: "面板正在关闭停机，已中止本次 DDNS 写入",
  DDNS_NON_PUBLIC_IP_REJECTED: "探测到的地址为私网、CGNAT、文档或保留网段，已拒绝写入 DDNS",
  DDNS_WAN_UNVERIFIED_UPSTREAM: "未能确认稳定的公网出口地址（可能为运营商内网/CGNAT），已暂停写入 DDNS",
  DDNS_WAN_CGNAT_OR_PRIVATE: "探测到私网或运营商内网 (CGNAT) 地址，已暂停写入 DDNS",
  DDNS_WAN_INCONSISTENT: "多个国内公网探测源返回结果不一致，已暂停写入 DDNS",
  DDNS_WAN_UNAVAILABLE: "未能获取足够的国内公网探测结果，已暂停写入 DDNS",
  DDNS_UNIFI_UNCONFIGURED: "尚未在系统设置中配置 UniFi 本地接口，无法从 UniFi 网关读取 WAN 口公网 IP，已暂停写入 DDNS",
  DDNS_UNIFI_API_ERROR: "请求 UniFi 本地网关接口失败，已进入退避并保持既有 DNS 记录不变",
  DDNS_UNIFI_WAN_NOT_FOUND: "在 UniFi 网关中未找到指定的 WAN 接口，已暂停写入 DDNS",
  DDNS_UNIFI_WAN_DOWN: "所选 UniFi 网关 WAN 接口当前处于离线或停用状态，已暂停写入 DDNS",
  DDNS_UNIFI_WAN_NOT_PUBLIC: "所选 UniFi 网关 WAN 接口当前无合法公网 IP（可能为 CGNAT、私网或未获取地址），已拒绝写入 DDNS",
  DDNS_IPV6_UNVERIFIED_INTERFACE: "IPv6 地址未匹配本机固定公网接口，已暂缓写入 AAAA",
  DDNS_COOLDOWN_ACTIVE: "距离上次成功更新尚未满冷却期（300 秒），暂缓写入",
  RA_WAN_PROBE_RATE_LIMITED: "网关直连 WAN 探针触发限流，请稍后重试",
  RA_WAN_PROBE_PARAMS_FORBIDDEN: "网关直连 WAN 探针禁止传入自定义参数",
  RA_ACME_PRODUCTION_CERT_REQUIRED: "当前托管模式（Mode B）尚未签发匹配该域名的有效生产证书，请先执行正式签发",
  RA_ACME_STAGING_CERT_FORBIDDEN: "Staging 测试证书仅用于验证 DNS-01 链路，严禁交付、暂存或用于生产发布",
  RA_ACME_TOS_REQUIRED: "注册或使用 ACME 账户前必须显式勾选同意 Let's Encrypt 服务条款",
  RA_ACME_BACKOFF_ACTIVE: "ACME 签发处于限流或失败退避窗口内，请等待退避期满后重试（手动触发不可绕过退避）",
  RA_ACME_CIRCUIT_OPEN: "ACME 签发已因持续认证、CAA 或策略错误触发熔断，请修复配置或凭据后重置熔断再试",
  RA_ACME_RATE_LIMITED: "ACME 服务端触发速率限制 (429/rateLimited)，已进入指数退避并严格遵循 Retry-After",
  RA_ACME_DNS_PROPAGATION_TIMEOUT: "等待 _acme-challenge TXT 记录 DNS 传播超时，已清理挑战记录并进入退避",
  RA_ACME_CHALLENGE_FAILED: "ACME DNS-01 挑战验证失败，已清理挑战记录",
  RA_ACME_CAA_REJECTED: "域名 CAA 记录禁止 Let's Encrypt 签发证书，已触发熔断，请修正 CAA 记录后重置重试",
  RA_ACME_ACCOUNT_REJECTED: "ACME 账户注册或校验被服务端拒绝，已触发熔断",
  RA_ACME_POLICY_REJECTED: "ACME 服务端因策略限制拒绝该域名签发请求，已触发熔断",
  RA_ACME_ORDER_FAILED: "ACME 证书订单创建、提交 CSR 或签发失败",
  RA_ACME_CERT_INVALID: "ACME 返回的证书链 X.509 强校验未通过",
  RA_ACME_DELIVERY_FAILED: "新代证书已本地落盘，但交付至本地网关热更新失败，可重试交付（不会重复向 ACME 下单）",
  RA_ACME_DELIVERY_DRIFT: "证书交付后网关状态未就绪或实际呈现证书指纹漂移，已保留待交付状态以便重试",
  RA_ACME_DELIVERY_UNVERIFIED: "证书交付后无法确认网关最新状态与指纹，已保留待交付状态以便重试",
  RA_ACME_INDEX_CORRUPTED: "生产证书权威索引缺失或已损坏，已拒绝交付",
  RA_ACME_CERT_MISSING: "生产证书权威索引中缺少目标域名的有效证书记录",
  RA_ACME_NETWORK_ERROR: "连接 ACME 服务端失败或超时，已进入退避",
  RA_ACME_ABORTED_SHUTDOWN: "面板正在关闭停机，已中止本次 ACME 证书操作",
  RA_ACME_CREDENTIALS_CHANGED: "DNS 凭据在证书签发期间已变更或被清除，已中止本次写入",
  RA_ACME_CONFIG_CHANGED: "远程接入配置在证书续签期间已停用或变更，已中止本次操作",
  RA_CERT_PAYLOAD_TOO_LARGE: "托管证书交付请求体积超过网关安全上限 (256 KiB)",
  RA_CERT_MODE_MISMATCH: "当前网关不处于托管证书模式 (Mode B)，拒绝覆盖活动证书",
  RA_CERT_FQDN_MISMATCH: "交付证书域名与当前活动托管域名不匹配，已拒绝安装",
  RA_CERT_INTENT_PENDING: "网关存在未完成的证书安装任务，请等待恢复后再试",
};

export interface ParsedRemoteAccessError {
  code: string;
  message: string;
  status?: number;
  isConflict: boolean;
  isFailClosedLocked: boolean;
  emergencyDisablePath?: string;
  retryAfter?: number;
  nextAllowedAt?: string;
}

export function scrubSubmittedSecrets(text: string, secretsToScrub: Iterable<string> = []): string {
  if (!text) return "";
  let out = String(text);
  const ordered = Array.from(new Set(Array.from(secretsToScrub).filter((s) => typeof s === "string" && s.length >= 4))).sort(
    (a, b) => b.length - a.length
  );
  for (const sec of ordered) {
    out = out.split(sec).join("***");
  }
  return out;
}

export function parseRemoteAccessError(err: unknown, secretsToScrub: Iterable<string> = []): ParsedRemoteAccessError {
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
  const retryAfter =
    typeof err === "object" &&
    err !== null &&
    "retryAfter" in err &&
    typeof (err as { retryAfter?: unknown }).retryAfter === "number"
      ? (err as { retryAfter: number }).retryAfter
      : undefined;
  const nextAllowedAt =
    typeof err === "object" &&
    err !== null &&
    "nextAllowedAt" in err &&
    typeof (err as { nextAllowedAt?: unknown }).nextAllowedAt === "string"
      ? (err as { nextAllowedAt: string }).nextAllowedAt
      : undefined;
  const rawDetail =
    typeof err === "object" && err !== null && "detail" in err && typeof (err as { detail?: unknown }).detail === "string"
      ? (err as { detail: string }).detail
      : err instanceof Error
      ? err.message
      : String(err || "未知错误");

  if (!code) {
    const match = rawDetail.match(/\[(RA_[A-Z0-9_]+|GW_[A-Z0-9_]+|DNS_[A-Z0-9_]+|DDNS_[A-Z0-9_]+)\]/);
    if (match) code = match[1];
  }

  const knownLabel = code ? REMOTE_ACCESS_ERROR_LABELS[code] : "";
  const baseMessage =
    rawDetail && rawDetail !== code
      ? rawDetail
      : knownLabel || (status === 401 ? "管理员会话已失效，请重新登录" : status === 429 ? "请求触发速率限制，请稍后重试" : rawDetail || "请求失败");
  const message = scrubSubmittedSecrets(baseMessage, secretsToScrub);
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
    retryAfter,
    nextAllowedAt,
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
        title: "未配置管理员认证（远程接入已锁定）",
        remediation:
          "远程接入曾启用但当前缺少 ADMIN_TOKEN，面板 API 已自动锁定。请恢复非空 ADMIN_TOKEN 重启面板，或在面板容器内执行 policygate remote-access emergency-disable 紧急停用。",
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

// ---------------- Remote access validators ----------------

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

export function parseAllowedGatewayPortsInput(
  rawText: string,
  extraForbiddenPorts: Iterable<number> = []
): { ports: number[]; errors: string[] } {
  const trimmed = rawText.trim();
  if (!trimmed) return { ports: [], errors: [] };
  const tokens = trimmed
    .split(/[\n,，\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const forbidden = new Set<number>(FORBIDDEN_GATEWAY_MGMT_PORTS);
  for (const p of extraForbiddenPorts) {
    if (Number.isInteger(p) && p >= 1 && p <= 65535) forbidden.add(p);
  }
  const seen = new Set<number>();
  const ports: number[] = [];
  const errors: string[] = [];

  for (const tok of tokens) {
    if (!/^\d+$/.test(tok)) {
      errors.push(`宿主机管理端口白名单包含无效端口：${tok}`);
      continue;
    }
    const p = Number(tok);
    if (p < 1 || p > 65535) {
      errors.push(`宿主机管理端口超出范围 (1-65535)：${tok}`);
      continue;
    }
    if (forbidden.has(p)) {
      errors.push(`宿主机管理端口禁止放行保留或监听端口：${p}`);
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
  allow_domain_targets?: boolean;
  lan_cidrs_text: string;
  allowed_ports_text: string;
  allowed_gateway_ports_text?: string;
  selected_devices: string[];
}

export interface RemoteAccessFormDraft {
  enabled: boolean;
  mode: RemoteAccessMode;
  fqdn: string;
  families?: RemoteAccessFamily[];
  ddns_enabled?: boolean;
  ddns_ttl?: number;
  ddns_ip_source?: RemoteAccessDDNSIpSource;
  ddns_unifi_wan?: string;
  external_chain_relpath: string;
  external_key_relpath: string;
  cert_source_provider?: "" | RemoteAccessDNSProvider;
  cert_source_zone?: string;
  cert_source_record_id?: string;
  cert_source_account_ref?: string;
  cert_source_environment?: RemoteAccessACMEEnvironment;
  endpoints: RemoteAccessEndpointDraft[];
  legacy_takeover: RemoteAccessLegacyTakeover;
  existing_grants: RemoteAccessGrantView[];
}

export const DDNS_TTL_MIN = 60;
export const DDNS_TTL_MAX = 86400;
export const DDNS_TTL_DEFAULT = 600;
export const DDNS_COOLDOWN_SEC = 300;
export const DDNS_PAUSED_UNVERIFIED_EXPLANATION =
  "当前公网出口尚未通过多源一致性或防污染核验，DDNS 已自动暂停写入以防误写代理或内网地址，但 ACME 自动证书不受影响。";

export function normalizeFamiliesList(families?: readonly RemoteAccessFamily[] | null): RemoteAccessFamily[] {
  const out: RemoteAccessFamily[] = [];
  for (const fam of families || []) {
    if ((fam === "ipv4" || fam === "ipv6") && !out.includes(fam)) {
      out.push(fam);
    }
  }
  return out;
}

const UNIFI_WAN_KEY_RE = /^wan[1-9][0-9]?$/;

export function normalizeDdnsIpSource(value?: string | null): RemoteAccessDDNSIpSource {
  return value === "unifi_wan" ? "unifi_wan" : "public_probe";
}

export function normalizeUnifiWanKey(value?: string | null): string {
  return String(value || "").trim().toLowerCase();
}

export function validateUnifiWanKeyClient(value: string, required = false): string | null {
  if (typeof value !== "string") return "UniFi WAN 接口名格式无效";
  for (let i = 0; i < value.length; i += 1) {
    const ch = value.charCodeAt(i);
    if (ch < 0x20 || ch === 0x7f) {
      return "UniFi WAN 接口名不能包含控制字符";
    }
  }
  const cleaned = value.trim().toLowerCase();
  if (!cleaned) {
    return required ? "已选择 UniFi 网关 WAN 口作为 DDNS 公网 IP 来源，请先选择目标 WAN 接口（如 wan1、wan2）" : null;
  }
  if (!UNIFI_WAN_KEY_RE.test(cleaned)) {
    return "UniFi WAN 接口名格式无效，仅允许留空或填写 wan1–wan99（如 wan1、wan2）";
  }
  return null;
}

export function validateDdnsTtlClient(value: number): string | null {
  if (!Number.isInteger(value) || value < DDNS_TTL_MIN || value > DDNS_TTL_MAX) {
    return `DDNS TTL 必须为 ${DDNS_TTL_MIN}–${DDNS_TTL_MAX} 之间的整数秒（默认 ${DDNS_TTL_DEFAULT}s）`;
  }
  return null;
}

const ACME_EMAIL_RE = /^[^@\s<>"'`]+@[^@\s<>"'`]+\.[^@\s<>"'`]+$/;

export function validateAcmeEmailClient(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (trimmed.length > 128 || hasControlOrWs(trimmed) || !ACME_EMAIL_RE.test(trimmed)) {
    return "ACME 联系邮箱格式无效（可选，留空则不填）";
  }
  return null;
}

export function emptyLegacyTakeover(): RemoteAccessLegacyTakeover {
  return {
    taken_over: false,
    source_tag: "",
    source_protocol: "",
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
  preferredBindAddress = "",
  defaultFamily: RemoteAccessFamily = "ipv4"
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
    preferredBindAddress && validateExplicitBindAddress(preferredBindAddress, defaultFamily) === null
      ? preferredBindAddress
      : "";

  return {
    id,
    protocol: "trojan",
    bind_address: safeBind,
    listen_port: port,
    public_port: port,
    separate_ports: false,
    family: defaultFamily,
    scope: "lan_only",
    allow_domain_targets: false,
    lan_cidrs_text: "",
    allowed_ports_text: "",
    allowed_gateway_ports_text: "",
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
      allow_domain_targets: ep.scope === "lan_direct_exit" ? Boolean(ep.allow_domain_targets) : false,
      lan_cidrs_text: (ep.lan_cidrs || []).join(", "),
      allowed_ports_text: (ep.allowed_ports || []).join(", "),
      allowed_gateway_ports_text: (ep.allowed_gateway_ports || []).join(", "),
      selected_devices: grantsByEndpoint.get(ep.id) || [],
    };
  });

  const families = normalizeFamiliesList(draft.families);

  return {
    enabled: Boolean(draft.enabled),
    mode: draft.mode || "external",
    fqdn: draft.fqdn || "",
    families: families.length > 0 ? families : ["ipv4"],
    ddns_enabled: draft.ddns_enabled ?? true,
    ddns_ttl: typeof draft.ddns_ttl === "number" ? draft.ddns_ttl : DDNS_TTL_DEFAULT,
    ddns_ip_source: normalizeDdnsIpSource(draft.ddns_ip_source),
    ddns_unifi_wan: normalizeUnifiWanKey(draft.ddns_unifi_wan),
    external_chain_relpath: draft.cert_source?.external_chain_relpath || "",
    external_key_relpath: draft.cert_source?.external_key_relpath || "",
    cert_source_provider: draft.cert_source?.provider || "",
    cert_source_zone: draft.cert_source?.zone || "",
    cert_source_record_id: draft.cert_source?.record_id || "",
    cert_source_account_ref: draft.cert_source?.account_ref || "",
    cert_source_environment: draft.cert_source?.environment || "staging",
    endpoints,
    legacy_takeover: draft.legacy_takeover
      ? { ...emptyLegacyTakeover(), ...draft.legacy_takeover, source_protocol: draft.legacy_takeover.source_protocol || "" }
      : emptyLegacyTakeover(),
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

  if (form.mode !== "external" && form.mode !== "managed") {
    errors.push("不支持的远程接入模式，请选择模式 A（外部证书）或模式 B（自动托管）");
  }

  const isManaged = form.mode === "managed";
  const fqdnTrimmed = form.fqdn.trim();
  const fqdnErr = validateFqdnClient(fqdnTrimmed, !form.enabled);
  if (fqdnErr) errors.push(fqdnErr);

  const chainRel = (form.external_chain_relpath || "").trim();
  const keyRel = (form.external_key_relpath || "").trim();
  if (!isManaged) {
    const chainErr = validateRelativeCertPath(chainRel, "证书链相对路径 (chain_path)", form.enabled);
    const keyErr = validateRelativeCertPath(keyRel, "私钥相对路径 (key_path)", form.enabled);
    if (chainErr) errors.push(chainErr);
    if (keyErr) errors.push(keyErr);
  }

  const ddnsEnabled = form.ddns_enabled ?? true;
  const ddnsTtl = form.ddns_ttl === undefined ? DDNS_TTL_DEFAULT : Number(form.ddns_ttl);
  const ddnsIpSource = normalizeDdnsIpSource(form.ddns_ip_source);
  const ddnsUnifiWan = ddnsIpSource === "unifi_wan" ? normalizeUnifiWanKey(form.ddns_unifi_wan) : "";
  if (isManaged) {
    const ttlErr = validateDdnsTtlClient(ddnsTtl);
    if (ttlErr) errors.push(ttlErr);
  }
  if (ddnsIpSource === "unifi_wan") {
    const requireUnifiWan = Boolean(form.enabled && isManaged && ddnsEnabled);
    const wanErr = validateUnifiWanKeyClient(form.ddns_unifi_wan || "", requireUnifiWan);
    if (wanErr) errors.push(wanErr);
  }

  if (form.enabled && form.endpoints.length === 0) {
    errors.push("启用远程接入时至少需要配置 1 条入站端点");
  }

  const explicitFamilies = form.families !== undefined ? normalizeFamiliesList(form.families) : null;
  if (isManaged && explicitFamilies !== null) {
    if (form.enabled && explicitFamilies.length === 0) {
      errors.push("启用远程接入时请至少开启 IPv4 或 IPv6 之一");
    } else if (ddnsEnabled && explicitFamilies.length === 0) {
      errors.push("启用托管 DDNS 时请至少开启 IPv4 或 IPv6 之一");
    }
  }

  const seenIds = new Set<string>();
  const seenBindings = new Set<string>();
  const allEndpointListenPorts = form.endpoints
    .map((ep) => (ep.separate_ports ? Number(ep.listen_port) : Number(ep.public_port)))
    .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
  const endpointFamiliesSet = new Set<RemoteAccessFamily>();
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

    if (isManaged && explicitFamilies !== null && explicitFamilies.length > 0 && !explicitFamilies.includes(ep.family)) {
      epErrs.push(`端点地址族 ${ep.family.toUpperCase()} 未在托管地址族开关中启用，请先勾选 ${ep.family.toUpperCase()}`);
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

    const { ports: allowedGatewayPorts, errors: gwPortErrs } = parseAllowedGatewayPortsInput(
      ep.allowed_gateway_ports_text || "",
      allEndpointListenPorts
    );
    if (gwPortErrs.length > 0) epErrs.push(...gwPortErrs);

    const allowDomainTargets = ep.scope === "lan_direct_exit" ? Boolean(ep.allow_domain_targets) : false;

    if (epErrs.length > 0) {
      endpointErrors[idx] = epErrs;
      errors.push(...epErrs.map((m) => `端点 ${epId || `#${idx + 1}`}: ${m}`));
    }

    endpointFamiliesSet.add(ep.family);
    builtEndpoints.push({
      id: epId,
      protocol: ep.protocol,
      bind_address: ep.bind_address.trim(),
      listen_port: listenPort,
      public_port: pubPort,
      family: ep.family,
      scope: ep.scope,
      allow_domain_targets: allowDomainTargets,
      lan_cidrs: cidrs,
      allowed_ports: allowedPorts,
      allowed_gateway_ports: allowedGatewayPorts,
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

  let families: RemoteAccessFamily[];
  if (isManaged) {
    if (explicitFamilies !== null) {
      families = explicitFamilies;
    } else if (endpointFamiliesSet.size > 0) {
      families = Array.from(endpointFamiliesSet);
    } else {
      families = ["ipv4"];
    }
  } else {
    families = endpointFamiliesSet.size > 0 ? Array.from(endpointFamiliesSet) : ["ipv4"];
  }

  const certSource: RemoteAccessDraftUpdateRequest["cert_source"] = isManaged
    ? {
        provider: (form.cert_source_provider || "") as "" | RemoteAccessDNSProvider,
        zone: form.cert_source_zone || "",
        record_id: form.cert_source_record_id || "",
        account_ref: form.cert_source_account_ref || "",
        environment: form.cert_source_environment || "staging",
      }
    : {
        external_chain_relpath: chainRel,
        external_key_relpath: keyRel,
        provider: "",
        zone: "",
        record_id: "",
        account_ref: "",
        environment: "staging",
      };

  const payload: RemoteAccessDraftUpdateRequest = {
    schema_version: 1,
    expected_revision: expectedRevision,
    enabled: form.enabled,
    mode: form.mode,
    fqdn: fqdnTrimmed,
    families,
    ddns_enabled: ddnsEnabled,
    ddns_ttl: Number.isInteger(ddnsTtl) && ddnsTtl >= DDNS_TTL_MIN && ddnsTtl <= DDNS_TTL_MAX ? ddnsTtl : DDNS_TTL_DEFAULT,
    ddns_ip_source: ddnsIpSource,
    ddns_unifi_wan: ddnsUnifiWan,
    cert_source: certSource,
    endpoints: builtEndpoints,
    grants: builtGrants,
    legacy_takeover: {
      taken_over: Boolean(form.legacy_takeover.taken_over),
      source_tag: form.legacy_takeover.source_tag || "",
      source_protocol: form.legacy_takeover.source_protocol || "",
      source_fingerprint: form.legacy_takeover.source_fingerprint || "",
      strategy: form.legacy_takeover.strategy || "",
      taken_over_at: form.legacy_takeover.taken_over_at || null,
      suppress_legacy_inbound: form.legacy_takeover.suppress_legacy_inbound ?? true,
    },
  };

  return { ok: true, payload, endpointErrors };
}

function normalizeLegacyProtocol(raw?: string | null): RemoteAccessProtocol {
  const proto = String(raw || "").trim().toLowerCase();
  if (proto === "trojan" || proto === "vmess" || proto === "hysteria2" || proto === "anytls") {
    return proto;
  }
  return "vmess";
}

export function applyLegacyTakeoverToDraft(
  form: RemoteAccessFormDraft,
  inbound: RemoteAccessLegacyInboundSummary,
  preferredBindAddress = ""
): RemoteAccessFormDraft {
  const isIsomorphic = inbound.strategy === "isomorphic_takeover";
  const inboundProto = normalizeLegacyProtocol(inbound.type);
  const nextTakeover: RemoteAccessLegacyTakeover = {
    taken_over: true,
    source_tag: inbound.tag,
    source_protocol: inboundProto,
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
      const isIPv6Listen = Boolean(inbound.listen && inbound.listen.includes(":"));
      const family: RemoteAccessFamily =
        isIPv6Listen && validateExplicitBindAddress(inbound.listen, "ipv6") === null ? "ipv6" : "ipv4";
      const legacyBindSafe =
        inbound.listen && validateExplicitBindAddress(inbound.listen, family) === null
          ? inbound.listen
          : base.bind_address;
      nextEndpoints = [
        {
          ...base,
          id: `home-${inboundProto}`,
          protocol: inboundProto,
          family,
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
    mode: form.mode || "external",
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
      : { known: true, supported: false, reason: "网关 sing-box 缺少 with_quic 编译标签，暂不可用 Hysteria2" };
  }
  const statusTags = opts.gatewayStatus?.singbox_tags;
  if (Array.isArray(statusTags) && statusTags.length > 0) {
    const hasQuic = statusTags.includes("with_quic");
    return hasQuic
      ? { known: true, supported: true, reason: "网关状态已确认包含 with_quic 编译标签" }
      : { known: true, supported: false, reason: "网关 sing-box 缺少 with_quic 编译标签，暂不可用 Hysteria2" };
  }
  if (opts.kernelCaps?.tags_known) {
    const hasQuic = (opts.kernelCaps.tags || []).includes("with_quic");
    return hasQuic
      ? { known: true, supported: true, reason: "内核能力矩阵已确认包含 with_quic 编译标签" }
      : { known: true, supported: false, reason: "目标网关内核缺少 with_quic 编译标签，暂不可用 Hysteria2" };
  }
  return {
    known: false,
    supported: false,
    reason: "尚未确认网关 with_quic 编译标签（请点击预检或探测原生网关）",
  };
}

export interface AnyTLSCapabilityState {
  known: boolean;
  supported: boolean;
  reason: string;
}

const SINGBOX_SEMVER_RE = /^v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?$/;

function isAnyTLSPrereleaseSupported(prerelease: string): boolean {
  const parts = prerelease.trim().toLowerCase().split(".");
  if (!parts[0]) return false;
  const id0 = parts[0];
  if (/^\d+$/.test(id0)) return false;
  if (id0 !== "alpha") return id0 > "alpha";
  if (parts.length < 2 || !/^\d+$/.test(parts[1])) return false;
  return Number(parts[1]) >= 10;
}

function parseSingBoxAnyTLSSupport(raw?: string | null): boolean | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.toLowerCase() === "unknown") return null;
  const m = SINGBOX_SEMVER_RE.exec(trimmed);
  if (!m) return null;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = m[3] ? Number(m[3]) : 0;
  const prerelease = m[4] || "";
  if (major !== 1) return major > 1;
  if (minor !== 12) return minor > 12;
  if (patch > 0 || !prerelease) return true;
  return isAnyTLSPrereleaseSupported(prerelease);
}

export function resolveAnyTLSCapability(opts: {
  preflight?: RemoteAccessGatewayPreflight | null;
  kernelCaps?: GatewayCapabilitiesResponse | null;
}): AnyTLSCapabilityState {
  const candidates: Array<{ raw?: string | null; source: string }> = [
    { raw: opts.preflight?.singbox_version, source: "网关预检" },
    { raw: opts.kernelCaps?.detected_version, source: "内核能力探测" },
    { raw: opts.kernelCaps?.effective_version, source: "目标内核版本" },
  ];
  for (const item of candidates) {
    const supported = parseSingBoxAnyTLSSupport(item.raw);
    if (supported === null) continue;
    return supported
      ? { known: true, supported: true, reason: `${item.source}已确认 sing-box ${item.raw?.trim()} 支持 AnyTLS` }
      : { known: true, supported: false, reason: `${item.source}显示 sing-box ${item.raw?.trim()} 低于 1.12.0，暂不可用 AnyTLS` };
  }
  return {
    known: false,
    supported: true,
    reason: "AnyTLS 需要网关 sing-box 1.12+",
  };
}

export interface ExitDomainCapabilityState {
  known: boolean;
  supported: boolean;
  reason: string;
}

export function parseSingBoxExitDomainSupport(rawVersion?: string | null): boolean | null {
  const v = String(rawVersion || "").trim();
  if (!v || v.toLowerCase() === "unknown") return null;
  const match = v.match(/^v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?$/i);
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  return major > 1 || (major === 1 && minor >= 12);
}

// Fail-Closed: ONLY trust genuinely probed versions (preflight.singbox_version or kernelCaps.detected_version).
// Never trust synthesized safe_baseline_112 / fallback effective_version.
export function resolveExitDomainCapability(opts: {
  preflight?: RemoteAccessGatewayPreflight | null;
  kernelCaps?: GatewayCapabilitiesResponse | null;
}): ExitDomainCapabilityState {
  const candidates: Array<{ raw?: string | null; source: string }> = [
    { raw: opts.preflight?.singbox_version, source: "网关预检" },
    { raw: opts.kernelCaps?.detected_version, source: "内核能力探测" },
  ];
  for (const item of candidates) {
    const supported = parseSingBoxExitDomainSupport(item.raw);
    if (supported === null) continue;
    return supported
      ? {
          known: true,
          supported: true,
          reason: `${item.source}已确认 sing-box ${item.raw?.trim()} 支持公网出口域名目标解析`,
        }
      : {
          known: true,
          supported: false,
          reason: `${item.source}显示 sing-box ${item.raw?.trim()} 低于 1.12.0，不支持公网出口域名目标解析`,
        };
  }
  return {
    known: false,
    supported: false,
    reason: "尚未探测到目标网关 sing-box 实际版本（按 Fail-Closed 策略暂不可开启，需确认 >= 1.12.0）",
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
  currentProtocol?: RemoteAccessProtocol,
  anytls?: AnyTLSCapabilityState
): ProtocolOption[] {
  const hy2Disabled = !quic.supported && currentProtocol !== "hysteria2";
  const anytlsSupported = anytls ? anytls.supported : true;
  const anytlsDisabled = !anytlsSupported && currentProtocol !== "anytls";
  return [
    { value: "trojan", label: "Trojan + TLS（推荐）", transport: "TCP", disabled: false },
    { value: "vmess", label: "VMess + TLS (AEAD)", transport: "TCP", disabled: false },
    {
      value: "anytls",
      label: anytlsSupported ? "AnyTLS + TLS" : "AnyTLS + TLS · 需 sing-box 1.12+",
      transport: "TCP",
      disabled: anytlsDisabled,
      hint: anytlsSupported ? undefined : anytls?.reason,
    },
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
    badges.push({ id: "lifecycle", tone: "warn", label: "发布待确认锁定" });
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

  const isManagedMode = (state.active.enabled ? state.active.mode : state.draft.mode) === "managed";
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
  } else if (isManagedMode && state.acme_status?.production) {
    const prod = state.acme_status.production;
    if (prod.circuit_open) {
      badges.push({ id: "cert", tone: "error", label: "ACME 已熔断" });
    } else if (prod.cert_valid && typeof prod.days_remaining === "number") {
      const rem = prod.days_remaining;
      const win = computeAcmeRenewalWindowDays(prod.total_lifetime_days);
      badges.push({
        id: "cert",
        tone: rem <= 7 ? "error" : rem <= win ? "warn" : "ok",
        label: `托管证书（剩余 ${rem} 天）`,
      });
    } else if (state.draft.enabled || state.active.enabled) {
      badges.push({ id: "cert", tone: "warn", label: "待签发生产证书" });
    }
  }

  if (isManagedMode && state.ddns_status?.families) {
    const effFamilies = state.active.enabled ? state.active.families : state.draft.families;
    const activeFamilyStates = (effFamilies || ["ipv4"])
      .map((f) => state.ddns_status?.families?.[f])
      .filter((fs): fs is RemoteAccessDDNSFamilyState => Boolean(fs));
    if (activeFamilyStates.some((fs) => fs.status === "paused_unverified_wan")) {
      badges.push({ id: "ddns", tone: "warn", label: "DDNS 已暂停（公网 IP 未确认）" });
    } else if (activeFamilyStates.some((fs) => fs.status === "paused_conflict")) {
      badges.push({ id: "ddns", tone: "error", label: "DDNS 记录冲突" });
    } else if (activeFamilyStates.some((fs) => fs.status === "synced")) {
      badges.push({ id: "ddns", tone: "ok", label: "DDNS 已同步" });
    }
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
    | "id"
    | "protocol"
    | "bind_address"
    | "listen_port"
    | "public_port"
    | "separate_ports"
    | "family"
    | "scope"
    | "allow_domain_targets"
  >[]
): RemoteAccessPortForwardingGuide {
  const rules: RemoteAccessPortForwardingRule[] = [];
  let hasIpv6 = false;
  let hasExitDomain = false;
  for (const ep of endpoints) {
    if (ep.scope === "lan_direct_exit" && ep.allow_domain_targets) {
      hasExitDomain = true;
    }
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
      ...(hasExitDomain
        ? [
            "已开启公网出口域名目标解析（仅限 TCP 公网目标，UDP 域名仍拒绝；需网关 sing-box >= 1.12.0 与直连非 FakeIP 上游 DNS；若需外网域名流量走本出口，请在客户端额外配置域名分流规则；若宿主机启用了 policygate_ra_acl，请核对出口与本机 DNS 放行规则）。",
          ]
        : []),
    ],
  };
}

// ---------------- Draft Snapshot Binding, Check Staleness & Token Refresh Merge ----------------

export function computeRemoteAccessDraftFingerprint(
  form: RemoteAccessFormDraft | null,
  revision: number | null
): string {
  if (!form) return `empty::${revision ?? "none"}`;
  const familiesNorm =
    form.families !== undefined
      ? normalizeFamiliesList(form.families).sort()
      : Array.from(new Set(form.endpoints.map((e) => e.family))).sort();
  const ddnsIpSourceNorm = normalizeDdnsIpSource(form.ddns_ip_source);
  const canonical = {
    revision: revision ?? null,
    enabled: Boolean(form.enabled),
    mode: form.mode,
    fqdn: form.fqdn.trim().toLowerCase(),
    families: familiesNorm,
    ddns_enabled: form.ddns_enabled ?? true,
    ddns_ttl: form.ddns_ttl === undefined ? DDNS_TTL_DEFAULT : Number(form.ddns_ttl),
    ddns_ip_source: ddnsIpSourceNorm,
    ddns_unifi_wan: ddnsIpSourceNorm === "unifi_wan" ? normalizeUnifiWanKey(form.ddns_unifi_wan) : "",
    external_chain_relpath: (form.external_chain_relpath || "").trim(),
    external_key_relpath: (form.external_key_relpath || "").trim(),
    legacy_takeover: {
      taken_over: Boolean(form.legacy_takeover?.taken_over),
      source_tag: form.legacy_takeover?.source_tag || "",
      source_protocol: form.legacy_takeover?.source_protocol || "",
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
        allow_domain_targets: ep.scope === "lan_direct_exit" ? Boolean(ep.allow_domain_targets) : false,
        lan_cidrs: ep.lan_cidrs_text
          .split(/[\n,，\s]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        allowed_ports: ep.allowed_ports_text
          .split(/[\n,，\s]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        allowed_gateway_ports: (ep.allowed_gateway_ports_text || "")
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
    dns_credentials_summary:
      refreshed.dns_credentials_summary !== undefined
        ? refreshed.dns_credentials_summary
        : currentState.dns_credentials_summary,
    ddns_status: refreshed.ddns_status !== undefined ? refreshed.ddns_status : currentState.ddns_status,
    acme_status: refreshed.acme_status !== undefined ? refreshed.acme_status : currentState.acme_status,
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

/**
 * Unified alias for all Mode A & Mode B read-only side-operation refreshes
 * (tokens, DNS credentials, verify-provider, ACME issue/renew/cleanup, DDNS sync).
 * Strictly updates ONLY read-only slices and flags remote draft revision drift without ever
 * silently bumping formRevision/ETag onto an old form snapshot.
 */
export const mergeRemoteAccessSideRefresh = mergeTokenRefreshState;

export interface DirectManagedSlicePatch {
  dns_credentials_summary?: RemoteAccessDNSCredentialsSummary;
  ddns_status?: RemoteAccessDDNSStatus;
  acme_status?: RemoteAccessACMEStatus;
}

export function applyDirectManagedSlicePatch(
  currentState: RemoteAccessStateResponse | null,
  patch: DirectManagedSlicePatch
): RemoteAccessStateResponse | null {
  if (!currentState) return currentState;
  return {
    ...currentState,
    ...(patch.dns_credentials_summary !== undefined
      ? { dns_credentials_summary: patch.dns_credentials_summary }
      : {}),
    ...(patch.ddns_status !== undefined ? { ddns_status: patch.ddns_status } : {}),
    ...(patch.acme_status !== undefined ? { acme_status: patch.acme_status } : {}),
  };
}

// ---------------- Mode B: DNS Provider Write-Only Credential Helpers ----------------

export interface DNSProviderFieldSpec {
  key: keyof ManagedDNSCredentialInputs;
  label: string;
  placeholder: string;
}

export interface DNSProviderOptionSpec {
  value: RemoteAccessDNSProvider;
  label: string;
  minFreeTierTtl: number;
  permissionHint: string;
  fields: readonly DNSProviderFieldSpec[];
}

export interface ManagedDNSCredentialInputs {
  api_token: string;
  access_key_id: string;
  access_key_secret: string;
  secret_id: string;
  secret_key: string;
}

export const DNS_PROVIDER_OPTIONS: readonly DNSProviderOptionSpec[] = [
  {
    value: "cloudflare",
    label: "Cloudflare",
    minFreeTierTtl: 60,
    permissionHint: "推荐创建仅授权目标 Zone 的 Scoped API Token（权限：Zone:Read + DNS:Edit）。",
    fields: [
      {
        key: "api_token",
        label: "API Token",
        placeholder: "仅需 Zone:Read + DNS:Edit 权限的 Cloudflare API Token",
      },
    ],
  },
  {
    value: "alidns",
    label: "阿里云 DNS",
    minFreeTierTtl: 600,
    permissionHint: "推荐使用仅授予云解析 DNS 权限（AliyunDNSFullAccess）的 RAM 子账号密钥；免费套餐 TTL ≥ 600 秒。",
    fields: [
      {
        key: "access_key_id",
        label: "AccessKey ID",
        placeholder: "阿里云 RAM AccessKey ID",
      },
      {
        key: "access_key_secret",
        label: "AccessKey Secret",
        placeholder: "阿里云 RAM AccessKey Secret",
      },
    ],
  },
  {
    value: "tencentcloud",
    label: "腾讯云 DNSPod",
    minFreeTierTtl: 600,
    permissionHint: "请使用腾讯云 API 密钥（SecretId / SecretKey），不支持旧版逗号分隔 DNSPod Token；免费套餐 TTL ≥ 600 秒。",
    fields: [
      {
        key: "secret_id",
        label: "SecretId",
        placeholder: "腾讯云 API SecretId（不含逗号）",
      },
      {
        key: "secret_key",
        label: "SecretKey",
        placeholder: "腾讯云 API SecretKey",
      },
    ],
  },
] as const;

export function getDnsProviderSpec(provider: RemoteAccessDNSProvider): DNSProviderOptionSpec {
  return DNS_PROVIDER_OPTIONS.find((p) => p.value === provider) || DNS_PROVIDER_OPTIONS[0];
}

export function getDnsProviderLabel(provider?: string | null): string {
  const found = DNS_PROVIDER_OPTIONS.find((p) => p.value === String(provider || "").toLowerCase());
  return found ? found.label : provider ? provider : "未配置";
}

export function emptyDNSCredentialInputs(): ManagedDNSCredentialInputs {
  return {
    api_token: "",
    access_key_id: "",
    access_key_secret: "",
    secret_id: "",
    secret_key: "",
  };
}

export function getSubmittedDNSSecrets(inputs: ManagedDNSCredentialInputs): string[] {
  return [
    inputs.api_token,
    inputs.access_key_id,
    inputs.access_key_secret,
    inputs.secret_id,
    inputs.secret_key,
  ].filter((v) => typeof v === "string" && v.length > 0);
}

export function buildManagedDNSCredentialsPayload(
  provider: RemoteAccessDNSProvider,
  inputs: ManagedDNSCredentialInputs
): { ok: true; payload: ManagedDNSCredentialsUpdateRequest } | { ok: false; errors: string[] } {
  const spec = getDnsProviderSpec(provider);
  const errors: string[] = [];

  for (const field of spec.fields) {
    const val = inputs[field.key] || "";
    if (!val) {
      errors.push(`请填写 ${spec.label} 的 ${field.label}（留空不会删除已保存凭据，如需删除请点击「清除凭据」）`);
      continue;
    }
    if (hasControlOrWs(val)) {
      errors.push(`${field.label} 不能包含空白或控制字符`);
      continue;
    }
    if (val.length < 4 || val.length > 512) {
      errors.push(`${field.label} 长度必须在 4 到 512 字符之间`);
      continue;
    }
    if (provider === "tencentcloud" && field.key === "secret_id" && val.includes(",")) {
      errors.push("腾讯云 DNSPod 请使用腾讯云 API SecretId / SecretKey，不支持旧版逗号分隔 DNSPod Token");
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  if (provider === "cloudflare") {
    return { ok: true, payload: { provider: "cloudflare", api_token: inputs.api_token } };
  }
  if (provider === "alidns") {
    return {
      ok: true,
      payload: {
        provider: "alidns",
        access_key_id: inputs.access_key_id,
        access_key_secret: inputs.access_key_secret,
      },
    };
  }
  return {
    ok: true,
    payload: {
      provider: "tencentcloud",
      secret_id: inputs.secret_id,
      secret_key: inputs.secret_key,
    },
  };
}

// ---------------- Mode B: ACME Certificate Status & Alignment Evaluators ----------------

export function computeAcmeRenewalWindowDays(totalLifetimeDays?: number | null): number {
  if (typeof totalLifetimeDays !== "number" || !Number.isFinite(totalLifetimeDays) || totalLifetimeDays <= 0) {
    return 30;
  }
  return Math.min(30, totalLifetimeDays / 3);
}

export interface AcmeGatewayAlignmentSummary {
  status: "aligned" | "pending_delivery" | "mismatch" | "not_published" | "none";
  tone: BadgeTone;
  label: string;
  detail: string;
  canRetryDelivery: boolean;
}

export interface EvaluatedAcmeEnvStatus {
  statusBadge: { tone: BadgeTone; label: string };
  expiryBadge: { tone: BadgeTone; label: string; renewalDue: boolean; renewalWindowDays: number } | null;
  backoffActive: boolean;
  backoffDeadline: string | null;
  circuitOpen: boolean;
  circuitReasonLabel: string;
  gatewayAlignment: AcmeGatewayAlignmentSummary;
}

export function evaluateAcmeEnvStatus(
  env?: RemoteAccessACMEEnvSummary | null,
  opts?: { nowMs?: number; activeManagedSameFqdn?: boolean }
): EvaluatedAcmeEnvStatus {
  const nowMs = opts?.nowMs ?? Date.now();
  if (!env) {
    return {
      statusBadge: { tone: "neutral", label: "未配置" },
      expiryBadge: null,
      backoffActive: false,
      backoffDeadline: null,
      circuitOpen: false,
      circuitReasonLabel: "",
      gatewayAlignment: {
        status: "none",
        tone: "neutral",
        label: "尚未签发",
        detail: "尚未签发托管证书",
        canRetryDelivery: false,
      },
    };
  }

  const nextAllowedTs = env.next_allowed_at ? Date.parse(env.next_allowed_at) : Number.NaN;
  const hasParsedNextAllowed = Boolean(env.next_allowed_at && !Number.isNaN(nextAllowedTs));
  const backoffActive = hasParsedNextAllowed && nextAllowedTs > nowMs;
  const backoffExpired = env.status === "backoff" && hasParsedNextAllowed && nextAllowedTs <= nowMs;
  const circuitOpen = Boolean(env.circuit_open);
  const circuitReasonLabel = env.circuit_reason
    ? REMOTE_ACCESS_ERROR_LABELS[env.circuit_reason] || env.circuit_reason
    : "持续认证、CAA 或策略错误";

  let statusBadge: { tone: BadgeTone; label: string };
  if (circuitOpen) {
    statusBadge = { tone: "error", label: "已熔断" };
  } else if (backoffActive || (env.status === "backoff" && !hasParsedNextAllowed)) {
    statusBadge = { tone: "warn", label: "退避等待中" };
  } else if (env.status === "delivery_pending" || Boolean(env.pending_delivery_generation)) {
    statusBadge = { tone: "warn", label: "待交付到网关" };
  } else if (env.status === "valid" || env.cert_valid) {
    statusBadge = { tone: "ok", label: env.environment === "staging" ? "测试签发通过" : "证书有效" };
  } else if (backoffExpired) {
    statusBadge = { tone: "neutral", label: "退避已结束" };
  } else if (env.status === "expired") {
    statusBadge = { tone: "error", label: "证书已过期" };
  } else if (env.status === "idle") {
    statusBadge = { tone: "neutral", label: "就绪" };
  } else {
    statusBadge = { tone: "neutral", label: "未签发" };
  }

  const renewalWindowDays = computeAcmeRenewalWindowDays(env.total_lifetime_days);
  const renewalWindowLabel = Math.max(1, Math.round(renewalWindowDays));
  let expiryBadge: EvaluatedAcmeEnvStatus["expiryBadge"] = null;
  if (typeof env.days_remaining === "number") {
    const rem = env.days_remaining;
    if (!env.cert_valid || rem <= 0) {
      expiryBadge = {
        tone: "error",
        label: "已过期（需立即续签）",
        renewalDue: true,
        renewalWindowDays,
      };
    } else if (rem <= 7) {
      expiryBadge = {
        tone: "error",
        label: `剩余 ${rem} 天（紧急自动续签）`,
        renewalDue: true,
        renewalWindowDays,
      };
    } else if (rem <= renewalWindowDays) {
      expiryBadge = {
        tone: "warn",
        label: `剩余 ${rem} 天（≤${renewalWindowLabel} 天自动续签窗口）`,
        renewalDue: true,
        renewalWindowDays,
      };
    } else {
      expiryBadge = {
        tone: "ok",
        label: `剩余 ${rem} 天（≤${renewalWindowLabel} 天自动续签）`,
        renewalDue: false,
        renewalWindowDays,
      };
    }
  }

  // Gateway fingerprint alignment (Production only; Staging is strictly forbidden from gateway delivery)
  let gatewayAlignment: AcmeGatewayAlignmentSummary;
  if (env.environment === "staging") {
    gatewayAlignment = {
      status: "none",
      tone: "neutral",
      label: "绝不下发网关",
      detail: "Staging 证书仅用于验证 DNS-01 链路，严禁交付至网关或用于发布",
      canRetryDelivery: false,
    };
  } else {
    const localLeaf = (env.leaf_sha256 || "").trim().toLowerCase();
    const gwLeaf = (env.gateway_installed_sha256 || "").trim().toLowerCase();
    const hasPendingDelivery = Boolean((env.pending_delivery_generation || "").trim());

    if (!localLeaf) {
      gatewayAlignment = {
        status: "none",
        tone: "neutral",
        label: "尚未签发生产证书",
        detail: "请先完成生产证书签发后再执行预检与发布",
        canRetryDelivery: false,
      };
    } else if (hasPendingDelivery) {
      gatewayAlignment = {
        status: "pending_delivery",
        tone: "warn",
        label: "待交付到网关 / 可点击重试交付",
        detail: "本地已落盘最新生产证书，但尚未完成向本地网关热更新交付；重试交付不会重复向 ACME 下单。",
        canRetryDelivery: true,
      };
    } else if (gwLeaf && gwLeaf === localLeaf) {
      gatewayAlignment = {
        status: "aligned",
        tone: "ok",
        label: "网关指纹已对齐",
        detail: "网关已安装叶证书指纹与本地生产证书完全一致",
        canRetryDelivery: false,
      };
    } else if (gwLeaf && gwLeaf !== localLeaf) {
      gatewayAlignment = {
        status: "mismatch",
        tone: "error",
        label: "指纹不一致 · 待交付到网关",
        detail: "本地已签发新代生产证书，但网关当前运行指纹仍为旧代，可点击「检查续签 / 重试交付」热更新。",
        canRetryDelivery: true,
      };
    } else if (opts?.activeManagedSameFqdn) {
      gatewayAlignment = {
        status: "pending_delivery",
        tone: "warn",
        label: "待交付到网关 / 可点击重试交付",
        detail: "当前托管模式已生效，但网关尚未回报匹配的已安装证书指纹，可点击重试交付。",
        canRetryDelivery: true,
      };
    } else {
      gatewayAlignment = {
        status: "not_published",
        tone: "accent",
        label: "已签发待发布",
        detail: "生产证书已本地落盘，保存草稿并通过预检后，前往「预演与发布」即可自动安装至网关。",
        canRetryDelivery: false,
      };
    }
  }

  return {
    statusBadge,
    expiryBadge,
    backoffActive,
    backoffDeadline: env.next_allowed_at || null,
    circuitOpen,
    circuitReasonLabel,
    gatewayAlignment,
  };
}

// ---------------- Mode B: Anti-Pollution DDNS & WAN Evidence Evaluators ----------------

export interface EvaluatedDdnsFamilyStatus {
  statusBadge: { tone: BadgeTone; label: string };
  evidenceBadge: { tone: BadgeTone; label: string; detail: string };
  isPausedUnverifiedWan: boolean;
  pausedUnverifiedExplanation: string;
  hasDebounceCandidate: boolean;
  debounceText: string;
  inCooldown: boolean;
  cooldownRemainingSec: number;
  backoffActive: boolean;
  canExplicitTakeover: boolean;
  isHardConflict: boolean;
  errorSummary: string;
}

const TAKEOVER_ELIGIBLE_ERROR_CODES = new Set([
  "DNS_RECORD_TAKEOVER_REQUIRED",
  "DNS_RECORD_MODIFIED_EXTERNALLY",
]);

const HARD_CONFLICT_ERROR_CODES = new Set([
  "DNS_RECORD_CONFLICT_CNAME",
  "DNS_RECORD_CONFLICT_MULTIPLE",
  "DNS_RECORD_CONFLICT_PROXIED",
  "DNS_RECORD_CONFLICT_LINE",
]);

export function evaluateDdnsFamilyStatus(
  fstate?: RemoteAccessDDNSFamilyState | null,
  opts?: { nowMs?: number; cooldownSec?: number }
): EvaluatedDdnsFamilyStatus {
  const nowMs = opts?.nowMs ?? Date.now();
  const cooldownSec = opts?.cooldownSec ?? DDNS_COOLDOWN_SEC;

  if (!fstate) {
    return {
      statusBadge: { tone: "neutral", label: "未启用" },
      evidenceBadge: { tone: "neutral", label: "暂无探测结果", detail: "尚未触发公网 IP 探测" },
      isPausedUnverifiedWan: false,
      pausedUnverifiedExplanation: "",
      hasDebounceCandidate: false,
      debounceText: "",
      inCooldown: false,
      cooldownRemainingSec: 0,
      backoffActive: false,
      canExplicitTakeover: false,
      isHardConflict: false,
      errorSummary: "",
    };
  }

  const st = String(fstate.status || "disabled");
  let statusBadge: { tone: BadgeTone; label: string };
  switch (st) {
    case "synced":
      statusBadge = { tone: "ok", label: "已同步" };
      break;
    case "paused_unverified_wan":
      statusBadge = { tone: "warn", label: "已暂停（公网 IP 未确认）" };
      break;
    case "paused_conflict":
      statusBadge = { tone: "error", label: "记录冲突已暂停" };
      break;
    case "backoff":
      statusBadge = { tone: "warn", label: "限流/异常退避" };
      break;
    case "error":
      statusBadge = { tone: "error", label: "配置或认证异常" };
      break;
    case "idle":
      statusBadge = { tone: "accent", label: fstate.pending_candidate_ip ? "防抖观察中" : "待同步" };
      break;
    default:
      statusBadge = { tone: "neutral", label: "已停用（冻结记录）" };
      break;
  }

  const errCode = String(fstate.last_error_code || "");
  const ev = String(fstate.evidence_level || "unavailable").toLowerCase();
  const isBlockedOrErrorStatus =
    st === "paused_conflict" || st.startsWith("paused_") || st === "error" || st === "backoff";
  let evidenceBadge: { tone: BadgeTone; label: string; detail: string };
  if (errCode === "DDNS_PROXY_IP_DETECTED") {
    evidenceBadge = {
      tone: "error",
      label: "命中上游代理节点 IP（已拦截）",
      detail: "探测结果命中已启用的上游代理节点地址，防污染校验未通过，已拒绝写入 DNS",
    };
  } else if (errCode === "DDNS_PROXY_LIST_UNAVAILABLE") {
    evidenceBadge = {
      tone: "error",
      label: "无法核验上游代理 IP（已暂停写入）",
      detail: "无法读取上游代理节点列表，防污染校验未通过，已暂停写入 DNS",
    };
  } else if (errCode === "DDNS_NON_PUBLIC_IP_REJECTED") {
    evidenceBadge = {
      tone: "error",
      label: "检测到私网 / CGNAT 地址",
      detail: "非公网地址段，已拒绝写入 DNS",
    };
  } else if (errCode.startsWith("DDNS_UNIFI_")) {
    evidenceBadge = {
      tone: errCode === "DDNS_UNIFI_WAN_NOT_PUBLIC" || errCode === "DDNS_UNIFI_WAN_DOWN" ? "error" : "warn",
      label: "UniFi WAN 核验受阻",
      detail:
        fstate.last_error_message ||
        REMOTE_ACCESS_ERROR_LABELS[errCode] ||
        "无法从 UniFi 网关确认有效公网 IP",
    };
  } else {
    switch (ev) {
      case "verified_direct": {
        if (isBlockedOrErrorStatus) {
          evidenceBadge = {
            tone: st === "error" ? "error" : "warn",
            label:
              st === "error"
                ? "同步异常（未验证生效）"
                : st === "paused_conflict"
                ? "记录冲突已暂停（未写入）"
                : "公网出口核验受阻（已暂停）",
            detail:
              fstate.last_error_message ||
              (errCode ? REMOTE_ACCESS_ERROR_LABELS[errCode] || errCode : "当前同步未通过全部防污染校验"),
          };
          break;
        }
        const agreed = `${fstate.sources_agreed || 0}/${fstate.sources_total || 3} 源一致`;
        const iface =
          fstate.direct_interface_match && fstate.matched_interface
            ? ` · 接口 ${fstate.matched_interface}`
            : fstate.direct_interface_match
            ? " · 本机公网接口匹配"
            : "";
        evidenceBadge = {
          tone: "ok",
          label: "直连公网 IP 已确认",
          detail: `${agreed}${iface}`,
        };
        break;
      }
      case "consensus_public": {
        if (isBlockedOrErrorStatus) {
          evidenceBadge = {
            tone: st === "error" ? "error" : "warn",
            label:
              st === "error"
                ? "同步异常（未验证生效）"
                : st === "paused_conflict"
                ? "记录冲突已暂停（未写入）"
                : "公网出口核验受阻（已暂停）",
            detail:
              fstate.last_error_message ||
              (errCode ? REMOTE_ACCESS_ERROR_LABELS[errCode] || errCode : "当前同步未通过全部防污染校验"),
          };
          break;
        }
        const agreed = `${fstate.sources_agreed || 0}/${fstate.sources_total || 3} 国内源一致`;
        evidenceBadge = {
          tone: "ok",
          label: "多源公网 IP 已确认",
          detail: `${agreed} · 已绕过本机代理`,
        };
        break;
      }
      case "unifi_gateway_api": {
        if (isBlockedOrErrorStatus) {
          evidenceBadge = {
            tone: st === "error" ? "error" : "warn",
            label:
              st === "error"
                ? "UniFi WAN 同步异常"
                : st === "paused_conflict"
                ? "记录冲突已暂停（未写入）"
                : "UniFi WAN 核验受阻（已暂停）",
            detail:
              fstate.last_error_message ||
              (errCode ? REMOTE_ACCESS_ERROR_LABELS[errCode] || errCode : "当前同步未通过全部防污染校验"),
          };
          break;
        }
        const iface = fstate.matched_interface ? `接口 ${fstate.matched_interface}` : "UniFi 网关指定 WAN 口";
        evidenceBadge = {
          tone: "ok",
          label: "UniFi 网关接口直读",
          detail: `${iface} · 已通过防污染与代理排除校验`,
        };
        break;
      }
      case "unverified_upstream":
        evidenceBadge = {
          tone: "warn",
          label: "公网出口未确认",
          detail:
            fstate.family === "ipv6"
              ? "IPv6 未匹配本机固定公网网卡地址"
              : "检测到运营商内网或未确认公网出口",
        };
        break;
      case "cgnat_or_private":
        evidenceBadge = {
          tone: "error",
          label: "检测到私网 / CGNAT 地址",
          detail: "非公网地址段，已拒绝写入 DNS",
        };
        break;
      case "inconsistent":
        evidenceBadge = {
          tone: "warn",
          label: "多源探测结果不一致",
          detail: `仅 ${fstate.sources_agreed || 0}/${fstate.sources_succeeded || 0} 源一致，暂缓采信`,
        };
        break;
      default:
        evidenceBadge = {
          tone: "neutral",
          label: "暂无公网探测结果",
          detail: "尚未获取有效的公网 IP 探测响应",
        };
        break;
    }
  }

  const isPausedUnverifiedWan = st === "paused_unverified_wan";
  const hasDebounceCandidate = Boolean(fstate.pending_candidate_ip);
  const debounceText = hasDebounceCandidate
    ? `候选 IP ${fstate.pending_candidate_ip} · 连续命中 ${fstate.consecutive_hits || 1}/2 次（需两轮 ≥60s 确认防抖）`
    : "";

  let cooldownRemainingSec = 0;
  if (fstate.last_updated_at) {
    const updTs = Date.parse(fstate.last_updated_at);
    if (!Number.isNaN(updTs)) {
      const elapsedSec = (nowMs - updTs) / 1000;
      if (elapsedSec >= 0 && elapsedSec < cooldownSec) {
        cooldownRemainingSec = Math.ceil(cooldownSec - elapsedSec);
      }
    }
  }
  const inCooldown = cooldownRemainingSec > 0 || fstate.last_error_code === "DDNS_COOLDOWN_ACTIVE";

  const retryTs = fstate.next_retry_at ? Date.parse(fstate.next_retry_at) : Number.NaN;
  const backoffActive = Boolean(fstate.next_retry_at && !Number.isNaN(retryTs) && retryTs > nowMs);

  const canExplicitTakeover = st === "paused_conflict" && TAKEOVER_ELIGIBLE_ERROR_CODES.has(errCode);
  const isHardConflict = st === "paused_conflict" && HARD_CONFLICT_ERROR_CODES.has(errCode);

  const errorSummary = errCode
    ? fstate.last_error_message
      ? `[${errCode}] ${fstate.last_error_message}`
      : `[${errCode}] ${REMOTE_ACCESS_ERROR_LABELS[errCode] || errCode}`
    : "";

  const pausedUnverifiedExplanation = isPausedUnverifiedWan
    ? errCode.startsWith("DDNS_UNIFI_")
      ? `${fstate.last_error_message || REMOTE_ACCESS_ERROR_LABELS[errCode] || "UniFi 网关 WAN 口状态异常，已暂停写入 DDNS"}；ACME 自动证书不受影响。`
      : DDNS_PAUSED_UNVERIFIED_EXPLANATION
    : "";

  return {
    statusBadge,
    evidenceBadge,
    isPausedUnverifiedWan,
    pausedUnverifiedExplanation,
    hasDebounceCandidate,
    debounceText,
    inCooldown,
    cooldownRemainingSec,
    backoffActive,
    canExplicitTakeover,
    isHardConflict,
    errorSummary,
  };
}

export interface EvaluatedUnifiWanOption {
  summaryText: string;
  ifaceText: string;
  ipText: string;
  badgeLabel: string;
  badgeTone: BadgeTone;
  isRecommendedPublic: boolean;
  cautionMessage: string;
}

export function evaluateUnifiWanOption(wan: RemoteAccessUnifiWanItem): EvaluatedUnifiWanOption {
  const ifaceText = wan.ifname ? `${wan.wan_key} (${wan.ifname})` : wan.wan_key;
  const ipText = wan.ipv4 || (wan.is_public_ipv6 && wan.ipv6.length > 0 ? wan.ipv6[0] : "无 IP");

  let badgeLabel: string;
  let badgeTone: BadgeTone;
  let isRecommendedPublic = false;
  let cautionMessage = "";

  if (!wan.enable) {
    badgeLabel = "已停用";
    badgeTone = "neutral";
    cautionMessage = `接口 ${ifaceText} 在 UniFi 网关中已停用，DDNS 将暂停写入，请勿选择此口。`;
  } else if (!wan.up) {
    badgeLabel = "离线";
    badgeTone = "error";
    cautionMessage = `接口 ${ifaceText} 当前离线，DDNS 将暂停写入，请选择在线公网接口。`;
  } else if (wan.is_public_ipv4) {
    badgeLabel = "在线公网";
    badgeTone = "ok";
    isRecommendedPublic = true;
  } else if (wan.ipv4_category === "cgnat") {
    badgeLabel = "CGNAT 非公网";
    badgeTone = "warn";
    cautionMessage = `接口 ${ifaceText} 获取的是运营商内网 (CGNAT) 地址，DDNS 防污染机制会拒绝写入，请勿选择非公网口。`;
  } else if (wan.ipv4_category === "private") {
    badgeLabel = "内网接口";
    badgeTone = "warn";
    cautionMessage = `接口 ${ifaceText} 为私网/内网地址，DDNS 防污染机制会拒绝写入，请勿选择非公网口。`;
  } else if (wan.ipv4_category === "reserved") {
    badgeLabel = "保留地址非公网";
    badgeTone = "warn";
    cautionMessage = `接口 ${ifaceText} 为保留网段地址，DDNS 会拒绝写入，请勿选择非公网口。`;
  } else if (wan.is_public_ipv6) {
    badgeLabel = "仅公网 IPv6";
    badgeTone = "accent";
    cautionMessage = `接口 ${ifaceText} 无公网 IPv4（仅检测到全局公网 IPv6），如启用了 IPv4 A 记录请改选公网 IPv4 接口。`;
  } else {
    badgeLabel = "无公网 IP";
    badgeTone = "warn";
    cautionMessage = `接口 ${ifaceText} 未获取到公网地址，DDNS 将拒绝写入，请勿选择非公网口。`;
  }

  return {
    summaryText: `${ifaceText} · ${ipText} · ${badgeLabel}`,
    ifaceText,
    ipText,
    badgeLabel,
    badgeTone,
    isRecommendedPublic,
    cautionMessage,
  };
}

// ---------------- P1-1: Conflict-Fingerprint-Bound DDNS Takeover Confirmation ----------------

export type DdnsTakeoverConfirmMap = Record<RemoteAccessFamily, string | null>;

export function emptyDdnsTakeoverConfirmMap(): DdnsTakeoverConfirmMap {
  return { ipv4: null, ipv6: null };
}

function normalizeFqdnKey(fqdn?: string | null): string {
  return String(fqdn || "")
    .trim()
    .toLowerCase()
    .replace(/\.+$/, "");
}

export function normalizeRemoteDnsProvider(
  summary?: RemoteAccessDNSCredentialsSummary | null
): RemoteAccessDNSProvider | null {
  if (!summary || summary.configured === false) return null;
  const raw = summary.provider;
  if (raw === "cloudflare" || raw === "alidns" || raw === "tencentcloud") {
    return raw;
  }
  return null;
}

export interface AuthoritativeDdnsTarget {
  source: "active" | "draft" | "none";
  fqdn: string;
}

/**
 * Strictly resolve the server-authoritative DDNS target FQDN matching backend `POST /managed/ddns/sync`:
 * - If `active.enabled && active.mode === "managed" && active.fqdn`: use `active.fqdn`.
 * - Else if `draft.mode === "managed" && draft.fqdn`: use `draft.fqdn`.
 * - Otherwise empty (`source: "none"`, `fqdn: ""`). NEVER falls back to unsaved local form or `ddns_status.fqdn`.
 */
export function resolveAuthoritativeDdnsTarget(
  state?: Pick<RemoteAccessStateResponse, "active" | "draft"> | null
): AuthoritativeDdnsTarget {
  if (!state) return { source: "none", fqdn: "" };
  const activeFqdn = normalizeFqdnKey(state.active?.fqdn);
  if (state.active?.enabled && state.active?.mode === "managed" && activeFqdn) {
    return { source: "active", fqdn: activeFqdn };
  }
  const draftFqdn = normalizeFqdnKey(state.draft?.fqdn);
  if (state.draft?.mode === "managed" && draftFqdn) {
    return { source: "draft", fqdn: draftFqdn };
  }
  return { source: "none", fqdn: "" };
}

/**
 * Build an exact canonical fingerprint binding a takeover-eligible DDNS conflict to:
 * `(provider, fqdn, family, ddns_ip_source, ddns_unifi_wan, sorted conflict records [record_id, value, type, name])`.
 * Returns null if the family is not in a takeover-eligible conflict state or lacks identifiable conflict records.
 */
export function buildDdnsTakeoverConflictFingerprint(opts: {
  provider?: string | null;
  fqdn?: string | null;
  family: RemoteAccessFamily;
  fstate?: RemoteAccessDDNSFamilyState | null;
  ddnsIpSource?: RemoteAccessDDNSIpSource | string | null;
  ddnsUnifiWan?: string | null;
}): string | null {
  const fstate = opts.fstate;
  if (!fstate) return null;
  const evaluated = evaluateDdnsFamilyStatus(fstate);
  if (!evaluated.canExplicitTakeover) return null;

  const normProvider = String(opts.provider || fstate.owned_provider || "")
    .trim()
    .toLowerCase();
  const normFqdn = normalizeFqdnKey(opts.fqdn || fstate.owned_fqdn || "");
  if (!normProvider || !normFqdn) return null;

  const normIpSource = normalizeDdnsIpSource(opts.ddnsIpSource);
  const normUnifiWan = normIpSource === "unifi_wan" ? normalizeUnifiWanKey(opts.ddnsUnifiWan) : "";

  const rawConflicts = Array.isArray(fstate.conflicts) ? fstate.conflicts : [];
  const normalizedRecords = rawConflicts
    .map((rec) => ({
      record_id: String(rec?.record_id || "").trim(),
      value: String(rec?.value || "")
        .trim()
        .toLowerCase(),
      type: String(rec?.type || "")
        .trim()
        .toUpperCase(),
      name: normalizeFqdnKey(rec?.name || ""),
    }))
    .filter((rec) => rec.record_id !== "" && rec.value !== "");

  if (normalizedRecords.length === 0) return null;

  normalizedRecords.sort((a, b) => {
    const idCmp = a.record_id.localeCompare(b.record_id);
    if (idCmp !== 0) return idCmp;
    const valCmp = a.value.localeCompare(b.value);
    if (valCmp !== 0) return valCmp;
    const typeCmp = a.type.localeCompare(b.type);
    if (typeCmp !== 0) return typeCmp;
    return a.name.localeCompare(b.name);
  });

  return JSON.stringify({
    provider: normProvider,
    fqdn: normFqdn,
    family: opts.family,
    ddns_ip_source: normIpSource,
    ddns_unifi_wan: normUnifiWan,
    records: normalizedRecords,
  });
}

export function buildDdnsTakeoverFingerprintsForState(opts: {
  ddnsStatus?: RemoteAccessDDNSStatus | null;
  dnsCredsSummary?: RemoteAccessDNSCredentialsSummary | null;
  targetFqdn?: string | null;
  targetIpSource?: RemoteAccessDDNSIpSource | string | null;
  targetUnifiWan?: string | null;
}): DdnsTakeoverConfirmMap {
  const statusProvider = String(opts.ddnsStatus?.provider || "")
    .trim()
    .toLowerCase();
  const hasCredsSummary = opts.dnsCredsSummary !== undefined && opts.dnsCredsSummary !== null;
  const credsProvider = normalizeRemoteDnsProvider(opts.dnsCredsSummary) || "";

  let provider = "";
  if (hasCredsSummary) {
    if (!credsProvider) {
      return emptyDdnsTakeoverConfirmMap();
    }
    if (statusProvider && statusProvider !== credsProvider) {
      return emptyDdnsTakeoverConfirmMap();
    }
    provider = credsProvider;
  } else {
    provider = statusProvider;
  }

  const statusFqdn = normalizeFqdnKey(opts.ddnsStatus?.fqdn);
  let fqdn = "";
  if (opts.targetFqdn !== undefined) {
    const targetFqdn = normalizeFqdnKey(opts.targetFqdn);
    if (!targetFqdn || !statusFqdn || targetFqdn !== statusFqdn) {
      return emptyDdnsTakeoverConfirmMap();
    }
    fqdn = targetFqdn;
  } else {
    fqdn = statusFqdn;
  }
  if (!provider || !fqdn) {
    return emptyDdnsTakeoverConfirmMap();
  }

  const statusIpSource = normalizeDdnsIpSource(opts.ddnsStatus?.ip_source);
  const statusUnifiWan = statusIpSource === "unifi_wan" ? normalizeUnifiWanKey(opts.ddnsStatus?.unifi_wan) : "";
  let effectiveIpSource: RemoteAccessDDNSIpSource = statusIpSource;
  let effectiveUnifiWan = statusUnifiWan;
  if (opts.targetIpSource !== undefined) {
    const targetIpSource = normalizeDdnsIpSource(opts.targetIpSource);
    const targetUnifiWan = targetIpSource === "unifi_wan" ? normalizeUnifiWanKey(opts.targetUnifiWan) : "";
    if (opts.ddnsStatus?.ip_source !== undefined) {
      if (targetIpSource !== statusIpSource || (targetIpSource === "unifi_wan" && targetUnifiWan !== statusUnifiWan)) {
        return emptyDdnsTakeoverConfirmMap();
      }
    }
    effectiveIpSource = targetIpSource;
    effectiveUnifiWan = targetUnifiWan;
  }

  return {
    ipv4: buildDdnsTakeoverConflictFingerprint({
      provider,
      fqdn,
      family: "ipv4",
      fstate: opts.ddnsStatus?.families?.ipv4,
      ddnsIpSource: effectiveIpSource,
      ddnsUnifiWan: effectiveUnifiWan,
    }),
    ipv6: buildDdnsTakeoverConflictFingerprint({
      provider,
      fqdn,
      family: "ipv6",
      fstate: opts.ddnsStatus?.families?.ipv6,
      ddnsIpSource: effectiveIpSource,
      ddnsUnifiWan: effectiveUnifiWan,
    }),
  };
}

export interface DdnsTakeoverGuardState {
  allowed: boolean;
  blockReason: string;
  authoritativeTarget: AuthoritativeDdnsTarget;
  fingerprints: DdnsTakeoverConfirmMap;
}

/**
 * Evaluate whether DDNS explicit takeover confirmation & submission are allowed for the current state,
 * strictly anchoring to the server-authoritative target (`active` if active managed, else saved `draft`).
 *
 * Takeover is forbidden (returning `allowed: false` and `{ ipv4: null, ipv6: null }`) whenever:
 * - Remote draft drift or concurrency conflict exists;
 * - Server-authoritative managed target FQDN is empty;
 * - Local form `mode`/`fqdn`/`ddns_ip_source`/`ddns_unifi_wan` diverges from the server-authoritative target;
 * - `ddns_status.fqdn` or `ddns_status.ip_source`/`unifi_wan` diverges from the server-authoritative target;
 * - DNS credentials are unconfigured or diverge from `ddns_status.provider`.
 */
export function evaluateDdnsTakeoverGuard(opts: {
  state?: Pick<RemoteAccessStateResponse, "active" | "draft" | "ddns_status" | "dns_credentials_summary"> | null;
  ddnsStatusOverride?: RemoteAccessDDNSStatus | null;
  form?: Pick<RemoteAccessFormDraft, "mode" | "fqdn" | "ddns_ip_source" | "ddns_unifi_wan"> | null;
  hasRemoteDriftOrConflict?: boolean;
}): DdnsTakeoverGuardState {
  const authoritativeTarget = resolveAuthoritativeDdnsTarget(opts.state);
  const ddnsStatus = opts.ddnsStatusOverride !== undefined ? opts.ddnsStatusOverride : opts.state?.ddns_status;
  const dnsCredsSummary = opts.state?.dns_credentials_summary ?? null;
  const authCfg = authoritativeTarget.source === "active" ? opts.state?.active : opts.state?.draft;
  const authIpSource = normalizeDdnsIpSource(authCfg?.ddns_ip_source);
  const authUnifiWan = authIpSource === "unifi_wan" ? normalizeUnifiWanKey(authCfg?.ddns_unifi_wan) : "";

  if (opts.hasRemoteDriftOrConflict) {
    return {
      allowed: false,
      blockReason:
        "检测到远端草稿版本漂移或并发冲突，已禁用并清除 DDNS 接管确认；请先点击「重新加载最新草稿」后再核对冲突记录。",
      authoritativeTarget,
      fingerprints: emptyDdnsTakeoverConfirmMap(),
    };
  }

  if (!authoritativeTarget.fqdn) {
    return {
      allowed: false,
      blockReason:
        "服务端尚未保存有效的托管模式（Mode B）目标域名，无法确认或发起 DDNS 接管；请先保存草稿并触发一次同步。",
      authoritativeTarget,
      fingerprints: emptyDdnsTakeoverConfirmMap(),
    };
  }

  if (opts.form) {
    const localFqdn = normalizeFqdnKey(opts.form.fqdn);
    if (opts.form.mode !== "managed" || !localFqdn || localFqdn !== authoritativeTarget.fqdn) {
      return {
        allowed: false,
        blockReason: `当前编辑表单目标（${opts.form.mode === "managed" ? opts.form.fqdn?.trim() || "未填写" : "非托管模式"}）与服务端权威目标（${authoritativeTarget.fqdn}）不一致，已禁用并清除 DDNS 接管确认；请先保存草稿并重新同步。`,
        authoritativeTarget,
        fingerprints: emptyDdnsTakeoverConfirmMap(),
      };
    }
    const localIpSource = normalizeDdnsIpSource(opts.form.ddns_ip_source);
    const localUnifiWan = localIpSource === "unifi_wan" ? normalizeUnifiWanKey(opts.form.ddns_unifi_wan) : "";
    if (localIpSource !== authIpSource || (authIpSource === "unifi_wan" && localUnifiWan !== authUnifiWan)) {
      return {
        allowed: false,
        blockReason:
          "当前编辑表单的 DDNS 公网 IP 来源或 UniFi WAN 接口与服务端已保存配置不一致，已禁用并清除 DDNS 接管确认；请先保存草稿并重新同步。",
        authoritativeTarget,
        fingerprints: emptyDdnsTakeoverConfirmMap(),
      };
    }
  }

  const statusFqdn = normalizeFqdnKey(ddnsStatus?.fqdn);
  if (!statusFqdn || statusFqdn !== authoritativeTarget.fqdn) {
    return {
      allowed: false,
      blockReason: `当前冲突快照域名（${ddnsStatus?.fqdn || "未知"}）与服务端权威目标（${authoritativeTarget.fqdn}）不一致，已禁用并清除 DDNS 接管确认；请先点击「立即同步 DDNS」刷新最新冲突记录。`,
      authoritativeTarget,
      fingerprints: emptyDdnsTakeoverConfirmMap(),
    };
  }

  if (ddnsStatus?.ip_source !== undefined) {
    const statusIpSource = normalizeDdnsIpSource(ddnsStatus.ip_source);
    const statusUnifiWan = statusIpSource === "unifi_wan" ? normalizeUnifiWanKey(ddnsStatus.unifi_wan) : "";
    if (statusIpSource !== authIpSource || (authIpSource === "unifi_wan" && statusUnifiWan !== authUnifiWan)) {
      return {
        allowed: false,
        blockReason:
          "当前冲突快照对应的公网 IP 来源或 UniFi WAN 接口已变更，已禁用并清除 DDNS 接管确认；请先点击「立即同步 DDNS」刷新最新冲突记录。",
        authoritativeTarget,
        fingerprints: emptyDdnsTakeoverConfirmMap(),
      };
    }
  }

  const credsProvider = normalizeRemoteDnsProvider(dnsCredsSummary);
  const statusProvider = String(ddnsStatus?.provider || "")
    .trim()
    .toLowerCase();
  if (!credsProvider || (statusProvider && statusProvider !== credsProvider)) {
    return {
      allowed: false,
      blockReason:
        "当前已配置 DNS 服务商与冲突快照不一致或凭据已清除，已禁用并清除 DDNS 接管确认；请重新配置凭据并同步刷新。",
      authoritativeTarget,
      fingerprints: emptyDdnsTakeoverConfirmMap(),
    };
  }

  const fingerprints = buildDdnsTakeoverFingerprintsForState({
    ddnsStatus,
    dnsCredsSummary,
    targetFqdn: authoritativeTarget.fqdn,
    targetIpSource: authIpSource,
    targetUnifiWan: authUnifiWan,
  });

  return {
    allowed: true,
    blockReason: "",
    authoritativeTarget,
    fingerprints,
  };
}

export function isDdnsTakeoverConfirmed(
  confirmedMap: DdnsTakeoverConfirmMap,
  family: RemoteAccessFamily,
  currentFingerprint: string | null
): boolean {
  return Boolean(currentFingerprint && confirmedMap[family] !== null && confirmedMap[family] === currentFingerprint);
}

export function reconcileDdnsTakeoverConfirmMap(
  confirmedMap: DdnsTakeoverConfirmMap,
  currentFingerprints: DdnsTakeoverConfirmMap
): DdnsTakeoverConfirmMap {
  return {
    ipv4: isDdnsTakeoverConfirmed(confirmedMap, "ipv4", currentFingerprints.ipv4) ? currentFingerprints.ipv4 : null,
    ipv6: isDdnsTakeoverConfirmed(confirmedMap, "ipv6", currentFingerprints.ipv6) ? currentFingerprints.ipv6 : null,
  };
}

export function validateDdnsTakeoverSubmission(opts: {
  families: RemoteAccessFamily[];
  confirmedMap: DdnsTakeoverConfirmMap;
  currentFingerprints: DdnsTakeoverConfirmMap;
  guardBlockReason?: string;
}): { ok: true } | { ok: false; reason: string; nextConfirmedMap: DdnsTakeoverConfirmMap } {
  const nextConfirmedMap = reconcileDdnsTakeoverConfirmMap(opts.confirmedMap, opts.currentFingerprints);
  if (opts.guardBlockReason) {
    return {
      ok: false,
      reason: opts.guardBlockReason,
      nextConfirmedMap: emptyDdnsTakeoverConfirmMap(),
    };
  }
  if (!opts.families || opts.families.length === 0) {
    return {
      ok: false,
      reason: "接管确认缺少目标地址族，已拒绝发送接管请求。",
      nextConfirmedMap,
    };
  }
  for (const fam of opts.families) {
    if (!isDdnsTakeoverConfirmed(opts.confirmedMap, fam, opts.currentFingerprints[fam])) {
      return {
        ok: false,
        reason: `当前 ${fam.toUpperCase()} 冲突记录已变更（服务商、域名、记录 ID 或当前值与先前确认不一致），已自动重置接管确认，请核对最新冲突记录后重新勾选确认。`,
        nextConfirmedMap,
      };
    }
  }
  return { ok: true };
}

// ---------------- P1-2: Write-Only DNS Credential Input Lifecycle Transitions ----------------

export function reconcileDnsCredentialInputsOnModeChange(
  _prevMode: RemoteAccessMode | null | undefined,
  nextMode: RemoteAccessMode,
  currentInputs: ManagedDNSCredentialInputs
): { inputs: ManagedDNSCredentialInputs; cleared: boolean } {
  if (nextMode !== "managed") {
    return { inputs: emptyDNSCredentialInputs(), cleared: true };
  }
  return { inputs: currentInputs, cleared: false };
}

export function reconcileDnsCredentialInputsOnProviderSync(
  prevProvider: RemoteAccessDNSProvider,
  nextProvider: RemoteAccessDNSProvider | "" | null | undefined,
  currentInputs: ManagedDNSCredentialInputs,
  opts?: { forceClearOnReload?: boolean }
): { provider: RemoteAccessDNSProvider; inputs: ManagedDNSCredentialInputs; cleared: boolean } {
  const resolvedProvider: RemoteAccessDNSProvider =
    nextProvider === "cloudflare" || nextProvider === "alidns" || nextProvider === "tencentcloud"
      ? nextProvider
      : prevProvider;
  const shouldClear = Boolean(opts?.forceClearOnReload) || resolvedProvider !== prevProvider;
  return {
    provider: resolvedProvider,
    inputs: shouldClear ? emptyDNSCredentialInputs() : currentInputs,
    cleared: shouldClear,
  };
}

export interface RemoteDnsProviderRefreshResult {
  nextLastRemoteProvider: RemoteAccessDNSProvider | null;
  remoteProviderChanged: boolean;
  nextSelectedProvider: RemoteAccessDNSProvider;
  inputs: ManagedDNSCredentialInputs;
  cleared: boolean;
}

/**
 * Unified pure state-transition helper for EVERY remote state merge path
 * (initial load, reload, draft save, post-check refresh accepted/drifted, side refresh).
 *
 * Normalizes the remote provider to `RemoteAccessDNSProvider | null` (empty/unconfigured -> `null`).
 * Whenever `nextLastRemoteProvider !== prevLastRemoteProvider` (including provider -> null,
 * null -> provider, or providerA -> providerB), `forceClearOnReload` is true, or `nextMode !== "managed"`,
 * clears `dnsCredInputs` to `emptyDNSCredentialInputs()`.
 */
export function reconcileDnsCredentialsOnRemoteRefresh(opts: {
  prevLastRemoteProvider: RemoteAccessDNSProvider | null;
  remoteSummary?: RemoteAccessDNSCredentialsSummary | null;
  currentSelectedProvider: RemoteAccessDNSProvider;
  currentInputs: ManagedDNSCredentialInputs;
  forceClearOnReload?: boolean;
  nextMode?: RemoteAccessMode | null;
}): RemoteDnsProviderRefreshResult {
  const nextLastRemoteProvider = normalizeRemoteDnsProvider(opts.remoteSummary);
  const remoteProviderChanged = nextLastRemoteProvider !== opts.prevLastRemoteProvider;
  const exitedManaged = opts.nextMode !== undefined && opts.nextMode !== null && opts.nextMode !== "managed";
  const shouldClear = Boolean(opts.forceClearOnReload) || remoteProviderChanged || exitedManaged;

  const nextSelectedProvider: RemoteAccessDNSProvider =
    nextLastRemoteProvider !== null && (Boolean(opts.forceClearOnReload) || remoteProviderChanged)
      ? nextLastRemoteProvider
      : opts.currentSelectedProvider;

  return {
    nextLastRemoteProvider,
    remoteProviderChanged,
    nextSelectedProvider,
    inputs: shouldClear ? emptyDNSCredentialInputs() : opts.currentInputs,
    cleared: shouldClear,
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
