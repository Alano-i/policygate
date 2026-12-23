import type { DiagnosticCheckItem, DiagnosticCheckStatus } from "../types";

export type DiagnosticTone = "good" | "warning" | "critical" | "muted" | "accent";

export interface DiagnosticCheckLike {
  id?: string;
  title?: string;
  status?: DiagnosticCheckStatus | string;
  latency_ms?: number;
  summary?: string;
  message?: string;
  details?: Record<string, unknown> | null;
}

export interface DiagnosticMetaChip {
  label: string;
  value: string;
  tone?: DiagnosticTone;
}

export interface DiagnosticKeyValueRow {
  label: string;
  value: string;
  tone?: DiagnosticTone;
  mono?: boolean;
}

export interface DiagnosticEntry {
  id: string;
  title: string;
  subtitle?: string;
  statusText: string;
  tone: DiagnosticTone;
  detail?: string;
  mono?: boolean;
}

export interface DiagnosticStructuredView {
  metaChips: DiagnosticMetaChip[];
  rows: DiagnosticKeyValueRow[];
  entriesTitle?: string;
  entries: DiagnosticEntry[];
  emptyNote?: string;
}

const CJK_RE = /[\u4e00-\u9fff]/;

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function asString(v: unknown): string {
  return typeof v === "string" ? v.trim() : "";
}

function asNumber(v: unknown): number | null {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  return null;
}

function asBoolean(v: unknown): boolean | null {
  return typeof v === "boolean" ? v : null;
}

function asStringArray(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.filter((item): item is string => typeof item === "string" && item.trim().length > 0).map((s) => s.trim());
}

function hasKey(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function fallbackSummary(check: DiagnosticCheckLike): string {
  return asString(check.summary) || asString(check.message) || "暂无摘要信息";
}

function formatDriverName(driver?: string): string {
  if (driver === "native_agent") return "原生网关";
  if (driver === "legacy_ssh") return "传统 SSH";
  return driver || "";
}

function formatModeName(mode?: string): string {
  switch (mode) {
    case "pbr_router":
    case "pbr_return":
      return "主路由 PBR";
    case "side_router":
      return "旁路由";
    case "client_only":
      return "仅多端订阅";
    case "none":
      return "仅代理模式";
    default:
      return mode || "";
  }
}

function formatEngineName(engine?: string): string {
  if (!engine) return "";
  const lower = engine.toLowerCase();
  if (lower === "tun") return "TUN";
  if (lower === "tproxy") return "TProxy";
  return engine;
}

function formatVersion(version: string): string {
  const trimmed = version.trim();
  if (!trimmed) return "";
  return /^\d/.test(trimmed) ? `v${trimmed}` : trimmed;
}

function formatCoreVersion(core: string, version: string): string {
  const cleanCore = core.trim();
  let cleanVer = version.trim();
  if (cleanCore && cleanVer) {
    const escapedCore = cleanCore.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    cleanVer = cleanVer.replace(new RegExp(`^${escapedCore}[\\s:/-]+`, "i"), "").trim();
  }
  const formattedVer = formatVersion(cleanVer);
  return [cleanCore, formattedVer].filter(Boolean).join(" ");
}

function isProbeUnavailable(sub: Record<string, unknown> | null): boolean {
  if (!sub) return false;
  const raw = asString(sub.summary).toLowerCase();
  return raw.includes("nft/ip probe unavailable") || raw.includes("probe unavailable on");
}

export function translateDiagnosticError(
  raw: unknown,
  context: "probe" | "dns" | "agent" | "generic" = "generic"
): string {
  const text = asString(raw);
  if (!text) {
    if (context === "probe") return "测速失败";
    if (context === "dns") return "解析失败";
    if (context === "agent") return "连接异常";
    return "未知异常";
  }
  if (CJK_RE.test(text)) {
    return text;
  }
  const lower = text.toLowerCase();
  if (
    lower.includes("timeout") ||
    lower.includes("timed out") ||
    lower.includes("context deadline exceeded") ||
    lower.includes("deadline exceeded")
  ) {
    if (context === "probe") return "测速超时";
    if (context === "dns") return "解析超时";
    if (context === "agent") return "连接超时";
    return "请求超时";
  }
  if (lower.includes("connection refused")) {
    return "连接被拒绝";
  }
  if (lower.includes("no such host") || lower.includes("nxdomain") || lower.includes("server misbehaving")) {
    return "域名解析失败";
  }
  if (lower.includes("eof") || lower.includes("connection reset") || lower.includes("broken pipe")) {
    return "连接被对端中断";
  }
  if (lower.includes("network is unreachable") || lower.includes("no route to host")) {
    return "网络不可达";
  }
  if (lower.includes("x509") || lower.includes("certificate") || lower.includes("tls")) {
    return "TLS 证书校验失败";
  }
  if (lower.includes("unauthorized") || lower.includes("forbidden") || /\b(401|403)\b/.test(lower)) {
    return "认证失败";
  }
  if (
    lower.includes("bad gateway") ||
    lower.includes("service unavailable") ||
    /\b(502|503|504)\b/.test(lower)
  ) {
    return "服务暂时不可用";
  }
  return text;
}

function formatOverflowList(items: string[], maxVisible: number, suffix: string): string {
  if (items.length <= maxVisible) return items.join("、");
  return `${items.slice(0, maxVisible).join("、")} 等 ${items.length} ${suffix}`;
}

interface ParsedProbe {
  group: string;
  target: string;
  delayMs: number | null;
  error: string;
  ok: boolean;
}

function parseGatewayProbes(details: Record<string, unknown>): ParsedProbe[] {
  const raw = details.probes;
  if (!Array.isArray(raw)) return [];
  return raw.filter(isRecord).map((p, idx) => {
    const group = asString(p.group) || `策略组 ${idx + 1}`;
    const target = asString(p.target);
    const delayMs = asNumber(p.delay_ms);
    const error = asString(p.error);
    const ok = !error && delayMs !== null && delayMs > 0;
    return { group, target, delayMs, error, ok };
  });
}

function summarizeGatewayProxy(check: DiagnosticCheckLike, details: Record<string, unknown>): string {
  const probes = parseGatewayProbes(details);
  if (probes.length > 0) {
    const okProbes = probes.filter((p) => p.ok);
    const failedProbes = probes.filter((p) => !p.ok);
    const total = probes.length;

    if (failedProbes.length === 0) {
      const delays = okProbes.map((p) => Math.round(p.delayMs as number));
      const minMs = Math.min(...delays);
      const maxMs = Math.max(...delays);
      const range = minMs === maxMs ? `${minMs} ms` : `${minMs}–${maxMs} ms`;
      return `${total}/${total} 个策略组正常（${range}）`;
    }

    const failedLabels = failedProbes.map((p) => {
      const nodePart = p.target && p.target !== p.group ? `（${p.target}）` : "";
      const reason = translateDiagnosticError(p.error || "timeout", "probe");
      return `${p.group}${nodePart}${reason}`;
    });

    const detailText = formatOverflowList(failedLabels, 2, "项异常");
    if (okProbes.length === 0) {
      return `0/${total} 个策略组正常，${detailText}`;
    }
    return `${okProbes.length}/${total} 个策略组正常，${detailText}`;
  }

  const mode = asString(details.deployment_mode);
  if (check.status === "skipped" && mode === "client_only") {
    return "仅多端订阅模式，已跳过代理网关检查";
  }

  const coreLabel = formatCoreVersion(asString(details.core), asString(details.version));
  if (check.status === "warn" && coreLabel && details.groups_checked === 0) {
    return `网关在线（${coreLabel}），未发现可测速节点`;
  }

  return fallbackSummary(check);
}

type DnsEngineKind = "disabled" | "builtin" | "adguard" | "unknown";

function detectDnsEngineKind(check: DiagnosticCheckLike, details: Record<string, unknown>): DnsEngineKind {
  if (details.configured === false || check.status === "skipped") {
    return "disabled";
  }
  const errText = asString(details.error);
  const hasBuiltinKeys =
    hasKey(details, "listen") ||
    hasKey(details, "rewrites_count") ||
    hasKey(details, "upstreams_source") ||
    hasKey(details, "cache_entries") ||
    (hasKey(details, "enabled") && !asString(details.version)) ||
    errText.includes("内置 DNS");
  if (hasBuiltinKeys) return "builtin";

  const hasAdGuardEvidence =
    Boolean(asString(details.version)) ||
    details.protection_enabled === true ||
    details.filtering_enabled === true ||
    details.cache_hit_ratio != null ||
    details.cache_hit_source != null ||
    errText.toLowerCase().includes("adguard") ||
    (details.reachable === true && hasKey(details, "protection_enabled"));
  if (hasAdGuardEvidence) return "adguard";

  return "unknown";
}

export function formatDiagnosticTitle(check: DiagnosticCheckLike): string {
  if (check.id === "agh") {
    const details = isRecord(check.details) ? check.details : {};
    const kind = detectDnsEngineKind(check, details);
    if (kind === "builtin") return "内置 DNS 服务";
    if (kind === "adguard") return "AdGuard Home DNS 服务";
    return "DNS 服务";
  }
  return asString(check.title) || asString(check.id) || "体检项";
}

function summarizeAgh(check: DiagnosticCheckLike, details: Record<string, unknown>): string {
  const kind = detectDnsEngineKind(check, details);
  if (kind === "disabled") {
    return "尚未启用 DNS 服务，已跳过检查";
  }

  const reachable = asBoolean(details.reachable);
  const running = asBoolean(details.running);
  const errText = asString(details.error);
  const upstreams = asStringArray(details.upstream_dns);

  if (kind === "builtin") {
    if (check.status === "error" || reachable === false || running === false) {
      const reason = errText ? translateDiagnosticError(errText, "dns") : "服务未运行或无法连接";
      return reason.startsWith("内置 DNS") ? reason : `内置 DNS 不可用：${reason}`;
    }
    if (upstreams.length === 0 && check.status === "warn") {
      return "内置 DNS 运行中，但未配置上游 DNS";
    }
    const parts: string[] = [];
    const listen = asString(details.listen);
    if (listen) parts.push(`监听 ${listen}`);
    const rewrites = asNumber(details.rewrites_count);
    if (rewrites !== null) parts.push(`${rewrites} 条重写`);
    const cacheEntries = asNumber(details.cache_entries);
    if (cacheEntries !== null && cacheEntries > 0) parts.push(`${cacheEntries} 条缓存`);
    const degraded = asBoolean(details.primary_degraded);
    if (degraded) {
      const suffix = parts.length > 0 ? `（${parts.join(" · ")}）` : "";
      return `内置 DNS 运行中，主上游已降级${suffix}`;
    }
    return parts.length > 0 ? `内置 DNS 运行正常（${parts.join(" · ")}）` : "内置 DNS 运行正常";
  }

  if (kind === "unknown") {
    if (check.status === "error" || reachable === false || running === false) {
      const reason = errText ? translateDiagnosticError(errText, "dns") : "服务未运行或无法连接";
      return `DNS 服务不可用：${reason}`;
    }
    if (upstreams.length === 0 && check.status === "warn") {
      return "DNS 服务运行中，但未配置上游 DNS";
    }
    return fallbackSummary(check);
  }

  const version = formatVersion(asString(details.version));
  const title = version ? `AdGuard Home ${version}` : "AdGuard Home";
  if (check.status === "error" || reachable === false || running === false) {
    const reason = errText ? translateDiagnosticError(errText, "dns") : "服务未运行或无法连接";
    return reason.includes("AdGuard Home") ? reason : `${title} 不可用：${reason}`;
  }
  if (upstreams.length === 0 && check.status === "warn") {
    return `${title} 运行中，但未配置上游 DNS`;
  }
  const parts: string[] = [];
  const protection = asBoolean(details.protection_enabled);
  if (protection !== null) parts.push(protection ? "防护已开启" : "防护已关闭");
  if (upstreams.length > 0) parts.push(`${upstreams.length} 个上游`);
  const hitRatio = asNumber(details.cache_hit_ratio);
  if (hitRatio !== null) parts.push(`缓存命中 ${hitRatio}%`);
  return parts.length > 0 ? `${title} 运行正常（${parts.join(" · ")}）` : `${title} 运行正常`;
}

interface ParsedDnsSample {
  kind: string;
  kindLabel: string;
  domain: string;
  realIps: string[];
  fakeIps: string[];
  latencyMs: number | null;
  error: string;
}

function parseDnsSamples(details: Record<string, unknown>): ParsedDnsSample[] {
  const raw = details.results;
  if (!Array.isArray(raw)) return [];
  return raw.filter(isRecord).map((row) => {
    const kind = asString(row.kind);
    const kindLabel = kind === "domestic" ? "国内" : kind === "overseas" ? "海外" : "样本";
    return {
      kind,
      kindLabel,
      domain: asString(row.domain) || "未知域名",
      realIps: asStringArray(row.real_ips),
      fakeIps: asStringArray(row.fake_ips),
      latencyMs: asNumber(row.latency_ms),
      error: asString(row.error),
    };
  });
}

function summarizeDnsRealIP(check: DiagnosticCheckLike, details: Record<string, unknown>): string {
  const samples = parseDnsSamples(details);
  if (samples.length === 0) {
    if (check.status === "skipped") return "未配置 DNS 探针，已跳过 RealIP 纯净度校验";
    return fallbackSummary(check);
  }

  const fakeSamples = samples.filter((s) => s.fakeIps.length > 0);
  if (fakeSamples.length > 0) {
    const items = fakeSamples.map((s) => `${s.domain}（${s.fakeIps[0]}）`);
    return `检测到 Fake-IP 网段：${items.join("、")}，透明代理可能异常`;
  }

  const failedSamples = samples.filter((s) => s.realIps.length === 0);
  if (failedSamples.length === samples.length) {
    const items = failedSamples.map((s) => `${s.domain}（${translateDiagnosticError(s.error || "未返回 A 记录", "dns")}）`);
    return `样本域名均解析失败：${items.join("、")}`;
  }
  if (failedSamples.length > 0) {
    const items = failedSamples.map(
      (s) => `${s.kindLabel} ${s.domain}（${translateDiagnosticError(s.error || "未返回 A 记录", "dns")}）`
    );
    return `部分样本解析异常：${items.join("、")}`;
  }

  const parts = samples.map((s) =>
    s.latencyMs !== null ? `${s.kindLabel} ${Math.round(s.latencyMs)} ms` : `${s.kindLabel}正常`
  );
  return `国内与海外样本均解析为真实 IP（${parts.join(" / ")}）`;
}

function summarizePbrReturn(check: DiagnosticCheckLike, details: Record<string, unknown>): string {
  const driver = asString(details.driver);
  const deployMode = asString(details.deployment_mode);
  const netMode = asString(details.network_mode);
  const engineLabel = formatEngineName(asString(details.proxy_engine)) || "TProxy";
  const dp = isRecord(details.dataplane) ? details.dataplane : null;
  const pbr = isRecord(details.pbr_return) ? details.pbr_return : null;
  const sendRedirectsDisabled = asBoolean(details.send_redirects_disabled);

  if (check.status === "skipped") {
    if (netMode === "none") {
      return "原生网关处于仅代理模式，已跳过 PBR 回程与透明代理数据面检查";
    }
    if (netMode === "side_router" || deployMode === "side_router") {
      if (dp && asString(dp.status).toLowerCase() === "ok") {
        return `旁路由模式无需 PBR 回程，${engineLabel} 数据面已激活`;
      }
      return "旁路由模式无需 PBR 对称回程，已跳过";
    }
    if (deployMode === "client_only") {
      return "仅多端订阅模式，已跳过 PBR 对称回程检查";
    }
    if (driver === "legacy_ssh") {
      return "传统 SSH 模式未启用回程探测，已跳过";
    }
    return fallbackSummary(check);
  }

  if (driver === "legacy_ssh" && hasKey(details, "pbr_return_table_present")) {
    const rawFallback = fallbackSummary(check);
    if (CJK_RE.test(rawFallback)) {
      return rawFallback;
    }
    const tableOk = details.pbr_return_table_present === true;
    const rules = asStringArray(details.policy_ip_rules);
    const rulesLabel = rules.length >= 12 ? `至少 ${rules.length} 条` : `${rules.length} 条`;
    if (tableOk && rules.length > 0) {
      return `已检测到 nftables pbr_return 表及 ${rulesLabel}策略路由规则`;
    }
    if (tableOk) {
      return "已检测到 nftables pbr_return 表（未检出自定义策略路由规则）";
    }
    if (rules.length > 0) {
      return `已检测到 ${rulesLabel}策略路由规则，但缺少 nftables pbr_return 表`;
    }
    return "未检测到 nftables pbr_return 表与策略路由规则";
  }

  if (pbr || dp) {
    const pbrStatus = asString(pbr?.status).toLowerCase();
    const dpStatus = asString(dp?.status).toLowerCase();
    const pbrUnavailable = isProbeUnavailable(pbr);
    const dpUnavailable = isProbeUnavailable(dp);

    if (pbrUnavailable || dpUnavailable) {
      const rawFallback = fallbackSummary(check);
      if (CJK_RE.test(rawFallback)) {
        return rawFallback;
      }
      return "当前环境无法执行 nft / ip 只读探测";
    }

    if (netMode === "side_router") {
      if (sendRedirectsDisabled === false) {
        return `旁路由模式已跳过 PBR 回程，但 send_redirects 未关闭（存在重定向环路风险）`;
      }
      if (dp && dpStatus !== "ok" && dpStatus !== "healthy") {
        const dpIssues = collectDataplaneIssues(dp, engineLabel);
        if (dpIssues.length > 0) {
          return `旁路由模式已跳过 PBR 回程，${engineLabel} 数据面异常：${dpIssues.join("、")}`;
        }
      }
      return fallbackSummary(check);
    }

    if (check.status === "ok") {
      const pbrOk = pbrStatus === "ok" || pbrStatus === "healthy";
      const dpOk = dpStatus === "ok" || dpStatus === "healthy";
      if (pbrOk && dpOk) {
        return `PBR 对称回程与 ${engineLabel} 数据面均已就绪`;
      }
      const rawFallback = fallbackSummary(check);
      if (CJK_RE.test(rawFallback)) {
        return rawFallback;
      }
      if (pbrOk && dpStatus === "skipped") {
        return `PBR 对称回程已就绪，${engineLabel} 数据面已跳过`;
      }
      return rawFallback;
    }

    const issues: string[] = [];
    if (pbr && pbrStatus !== "skipped") {
      if (pbr.table_present === false) issues.push("缺少 nftables 回程表");
      if (pbr.rule_present === false) issues.push("缺少策略路由规则");
      if (pbr.route_present === false && pbr.table_present === true && pbr.rule_present === true) {
        issues.push("缺少默认回程路由");
      }
    }
    if (dp && dpStatus !== "skipped") {
      issues.push(...collectDataplaneIssues(dp, engineLabel));
    }
    if (sendRedirectsDisabled === false) {
      issues.push("send_redirects 未关闭");
    }
    if (issues.length > 0) {
      return `对称回程或数据面未完整就绪：${formatOverflowList(issues, 3, "项")}`;
    }
  }

  return fallbackSummary(check);
}

function collectDataplaneIssues(dp: Record<string, unknown>, engineLabel: string): string[] {
  const issues: string[] = [];
  if (dp.hook_installed === false && asString(dp.summary).toLowerCase().includes("hook script not installed")) {
    issues.push(`未安装 ${engineLabel} hook 脚本`);
    return issues;
  }
  if (engineLabel === "TUN") {
    if (dp.tun_iface_up === false) issues.push("TUN 网卡未启动");
    if (dp.tun_table_present === false) issues.push("缺少 TUN nftables 表");
    if (dp.tun_rule_present === false) issues.push("缺少 TUN 策略路由规则");
    if (dp.tun_route_present === false && dp.tun_iface_up === true) issues.push("缺少 TUN 默认路由");
  } else {
    if (dp.tproxy_table_present === false) issues.push("缺少 TProxy nftables 表");
    if (dp.tproxy_rule_present === false) issues.push("缺少 TProxy 策略路由规则");
    if (dp.tproxy_route_present === false && dp.tproxy_table_present === true && dp.tproxy_rule_present === true) {
      issues.push("缺少 TProxy 本地回环路由");
    }
  }
  return issues;
}

interface ParsedAgentHost {
  ip: string;
  url: string;
  label: string;
  online: boolean;
  containersCount: number;
  ctnetlinkOk: boolean | null;
  latencyMs: number | null;
  error: string;
}

function parseConnAgents(details: Record<string, unknown>): ParsedAgentHost[] {
  const raw = details.hosts;
  if (!Array.isArray(raw)) return [];
  return raw.filter(isRecord).map((h, idx) => {
    const ip = asString(h.ip);
    const label = asString(h.host_label) || ip || `探针 ${idx + 1}`;
    return {
      ip,
      url: asString(h.url),
      label,
      online: h.online === true,
      containersCount: asNumber(h.containers_count) ?? 0,
      ctnetlinkOk: asBoolean(h.ctnetlink_ok),
      latencyMs: asNumber(h.latency_ms),
      error: asString(h.error),
    };
  });
}

function summarizeConnAgents(check: DiagnosticCheckLike, details: Record<string, unknown>): string {
  const hosts = parseConnAgents(details);
  const configured = asNumber(details.configured) ?? hosts.length;
  if (configured === 0 || check.status === "skipped") {
    return "未配置容器归因探针，已跳过";
  }

  const onlineHosts = hosts.filter((h) => h.online);
  const offlineHosts = hosts.filter((h) => !h.online);
  const onlineCount = asNumber(details.online) ?? onlineHosts.length;
  const totalContainers = onlineHosts.reduce((sum, h) => sum + h.containersCount, 0);

  if (offlineHosts.length === 0 && onlineCount === configured) {
    if (totalContainers > 0) {
      return `${onlineCount}/${configured} 台探针在线，共识别 ${totalContainers} 个容器`;
    }
    return `${onlineCount}/${configured} 台探针在线，当前无运行中容器`;
  }

  const offlineLabels = offlineHosts.map((h) => {
    const reason = h.error ? translateDiagnosticError(h.error, "agent") : "离线";
    return `${h.label}（${reason}）`;
  });

  if (onlineCount === 0) {
    if (offlineLabels.length > 0) {
      return `0/${configured} 台探针在线：${formatOverflowList(offlineLabels, 2, "台离线")}`;
    }
    return `0/${configured} 台探针在线，全部无法连接`;
  }

  const containerHint = totalContainers > 0 ? `（共 ${totalContainers} 个容器）` : "";
  if (offlineLabels.length > 0) {
    return `${onlineCount}/${configured} 台探针在线${containerHint}，${formatOverflowList(offlineLabels, 2, "台异常")}`;
  }
  return `${onlineCount}/${configured} 台探针在线${containerHint}`;
}

export function formatDiagnosticSummary(check: DiagnosticCheckLike): string {
  const details = isRecord(check.details) ? check.details : {};
  switch (check.id) {
    case "gateway_proxy":
      return summarizeGatewayProxy(check, details);
    case "agh":
      return summarizeAgh(check, details);
    case "dns_realip":
      return summarizeDnsRealIP(check, details);
    case "pbr_return":
      return summarizePbrReturn(check, details);
    case "conn_agents":
      return summarizeConnAgents(check, details);
    default:
      return fallbackSummary(check);
  }
}

function buildGatewayProxyView(check: DiagnosticCheckLike, details: Record<string, unknown>): DiagnosticStructuredView {
  const metaChips: DiagnosticMetaChip[] = [];
  const rows: DiagnosticKeyValueRow[] = [];
  const entries: DiagnosticEntry[] = [];

  const coreVersion = formatCoreVersion(asString(details.core), asString(details.version));
  if (coreVersion) {
    metaChips.push({
      label: "核心",
      value: coreVersion,
      tone: "accent",
    });
  }
  const driver = formatDriverName(asString(details.driver));
  if (driver) metaChips.push({ label: "驱动", value: driver });
  const mode = formatModeName(asString(details.deployment_mode));
  if (mode) metaChips.push({ label: "模式", value: mode });

  const probes = parseGatewayProbes(details);
  for (let i = 0; i < probes.length; i++) {
    const p = probes[i];
    entries.push({
      id: `probe-${i}`,
      title: p.group,
      subtitle: p.target && p.target !== p.group ? p.target : undefined,
      statusText: p.ok ? `${Math.round(p.delayMs as number)} ms` : translateDiagnosticError(p.error || "timeout", "probe"),
      tone: p.ok ? "good" : "critical",
      mono: p.ok,
    });
  }

  if (probes.length === 0) {
    rows.push({
      label: "探测状态",
      value: check.status === "skipped" ? "未启用代理网关" : fallbackSummary(check),
      tone: check.status === "error" ? "critical" : check.status === "warn" ? "warning" : "muted",
    });
  }

  return {
    metaChips,
    rows,
    entriesTitle: entries.length > 0 ? "策略组延迟探测" : undefined,
    entries,
  };
}

function buildAghView(check: DiagnosticCheckLike, details: Record<string, unknown>): DiagnosticStructuredView {
  const kind = detectDnsEngineKind(check, details);
  const metaChips: DiagnosticMetaChip[] = [];
  const rows: DiagnosticKeyValueRow[] = [];

  if (kind === "disabled") {
    metaChips.push({ label: "引擎", value: "未启用", tone: "muted" });
    rows.push({ label: "说明", value: "当前未配置内置 DNS 或 AdGuard Home", tone: "muted" });
    return { metaChips, rows, entries: [] };
  }

  const reachable = asBoolean(details.reachable);
  const running = asBoolean(details.running);
  const upstreams = asStringArray(details.upstream_dns);
  const fallbacks = asStringArray(details.fallback_dns);
  const errText = asString(details.error);

  if (kind === "builtin") {
    metaChips.push({ label: "引擎", value: "内置 DNS", tone: "accent" });
    const listen = asString(details.listen);
    if (listen) metaChips.push({ label: "监听", value: listen });
    const degraded = asBoolean(details.primary_degraded);
    if (degraded !== null) {
      metaChips.push({
        label: "主上游",
        value: degraded ? "已降级" : "正常",
        tone: degraded ? "warning" : "good",
      });
    }

    if (errText) {
      rows.push({ label: "异常原因", value: translateDiagnosticError(errText, "dns"), tone: "critical" });
    }
    rows.push({
      label: "运行状态",
      value: running && reachable !== false ? "运行中" : "未运行 / 不可达",
      tone: running && reachable !== false ? "good" : "critical",
    });
    rows.push({
      label: "主上游 DNS",
      value: upstreams.length > 0 ? upstreams.join("、") : "未配置",
      tone: upstreams.length > 0 ? undefined : "warning",
      mono: upstreams.length > 0,
    });
    if (fallbacks.length > 0) {
      rows.push({ label: "备用上游", value: fallbacks.join("、"), mono: true });
    }
    const rewrites = asNumber(details.rewrites_count);
    if (rewrites !== null) {
      rows.push({ label: "DNS 重写", value: `${rewrites} 条` });
    }
    const cacheEntries = asNumber(details.cache_entries);
    if (cacheEntries !== null) {
      rows.push({ label: "缓存条目", value: `${cacheEntries} 条` });
    }
    const queries = asNumber(details.num_dns_queries);
    const avgMs = asNumber(details.avg_processing_time_ms);
    if (queries !== null) {
      const avgPart = avgMs !== null && queries > 0 ? ` · 平均 ${avgMs.toFixed(1)} ms` : "";
      rows.push({ label: "累计查询", value: `${queries} 次${avgPart}` });
    }
    return { metaChips, rows, entries: [] };
  }

  if (kind === "unknown") {
    metaChips.push({ label: "引擎", value: "DNS 服务", tone: "muted" });
    if (errText) {
      rows.push({ label: "异常原因", value: translateDiagnosticError(errText, "dns"), tone: "critical" });
    }
    rows.push({
      label: "服务状态",
      value: reachable && running ? "运行中" : reachable === false ? "无法连接" : "未运行",
      tone: reachable && running ? "good" : "critical",
    });
    if (upstreams.length > 0) {
      rows.push({ label: "上游 DNS", value: upstreams.join("、"), mono: true });
    }
    return { metaChips, rows, entries: [] };
  }

  metaChips.push({ label: "引擎", value: "AdGuard Home", tone: "accent" });
  const version = formatVersion(asString(details.version));
  if (version) metaChips.push({ label: "版本", value: version });
  const protection = asBoolean(details.protection_enabled);
  if (protection !== null && reachable !== false) {
    metaChips.push({
      label: "保护状态",
      value: protection ? "已开启" : "已关闭",
      tone: protection ? "good" : "warning",
    });
  }

  if (errText) {
    rows.push({ label: "异常原因", value: translateDiagnosticError(errText, "dns"), tone: "critical" });
  }
  rows.push({
    label: "服务状态",
    value: reachable && running ? "在线运行中" : reachable === false ? "无法连接" : "未运行",
    tone: reachable && running ? "good" : "critical",
  });
  rows.push({
    label: "上游 DNS",
    value: upstreams.length > 0 ? upstreams.join("、") : "未配置",
    tone: upstreams.length > 0 ? undefined : "warning",
    mono: upstreams.length > 0,
  });
  if (fallbacks.length > 0) {
    rows.push({ label: "备用上游", value: fallbacks.join("、"), mono: true });
  }
  const filtering = asBoolean(details.filtering_enabled);
  if (filtering !== null && reachable) {
    rows.push({ label: "规则过滤", value: filtering ? "已开启" : "已关闭" });
  }
  const cacheEnabled = asBoolean(details.cache_enabled);
  const hitRatio = asNumber(details.cache_hit_ratio);
  if (cacheEnabled !== null && reachable) {
    const cacheDesc = cacheEnabled
      ? hitRatio !== null
        ? `已开启（命中率 ${hitRatio}%）`
        : "已开启"
      : "已关闭";
    rows.push({ label: "DNS 缓存", value: cacheDesc });
  }
  const queries = asNumber(details.num_dns_queries);
  const blocked = asNumber(details.num_blocked_filtering);
  const avgMs = asNumber(details.avg_processing_time_ms);
  if (queries !== null && reachable) {
    const parts = [`${queries} 次`];
    if (blocked !== null && blocked > 0) parts.push(`拦截 ${blocked}`);
    if (avgMs !== null && avgMs > 0) parts.push(`平均 ${avgMs.toFixed(1)} ms`);
    rows.push({ label: "查询统计", value: parts.join(" · ") });
  }
  if (details.aaaa_disabled === true) {
    rows.push({ label: "IPv6 (AAAA)", value: "已禁用解析" });
  }

  return { metaChips, rows, entries: [] };
}

function buildDnsRealIPView(check: DiagnosticCheckLike, details: Record<string, unknown>): DiagnosticStructuredView {
  const metaChips: DiagnosticMetaChip[] = [];
  const rows: DiagnosticKeyValueRow[] = [];
  const entries: DiagnosticEntry[] = [];

  const server = asString(details.dns_server);
  if (server) {
    metaChips.push({
      label: "探测 DNS",
      value: server === "system-resolver" ? "系统默认解析器" : server,
      tone: "accent",
    });
  } else if (check.status === "skipped") {
    metaChips.push({ label: "探测 DNS", value: "未配置", tone: "muted" });
  }

  const samples = parseDnsSamples(details);
  for (let i = 0; i < samples.length; i++) {
    const s = samples[i];
    const hasFake = s.fakeIps.length > 0;
    const hasReal = s.realIps.length > 0;
    let subtitle: string;
    let statusText: string;
    let tone: DiagnosticTone;

    if (hasFake) {
      subtitle = `Fake-IP: ${s.fakeIps.slice(0, 3).join(", ")}`;
      statusText = "落入 Fake-IP";
      tone = "critical";
    } else if (hasReal) {
      const ipPreview = s.realIps.slice(0, 3).join(", ");
      subtitle = s.realIps.length > 3 ? `${ipPreview} 等 ${s.realIps.length} 个` : ipPreview;
      statusText = s.latencyMs !== null ? `真实 IP · ${Math.round(s.latencyMs)} ms` : "真实 IP";
      tone = "good";
    } else {
      subtitle = "未解析到 IPv4 地址";
      statusText = translateDiagnosticError(s.error || "未返回 A 记录", "dns");
      tone = "critical";
    }

    entries.push({
      id: `dns-${i}`,
      title: `${s.kindLabel} · ${s.domain}`,
      subtitle,
      statusText,
      tone,
      mono: hasReal || hasFake,
    });
  }

  if (entries.length === 0) {
    rows.push({
      label: "探测结果",
      value: check.status === "skipped" ? "未配置 DNS 探针，已跳过" : fallbackSummary(check),
      tone: "muted",
    });
  }

  return {
    metaChips,
    rows,
    entriesTitle: entries.length > 0 ? "样本域名解析结果" : undefined,
    entries,
  };
}

function buildPbrReturnView(check: DiagnosticCheckLike, details: Record<string, unknown>): DiagnosticStructuredView {
  const metaChips: DiagnosticMetaChip[] = [];
  const rows: DiagnosticKeyValueRow[] = [];
  const entries: DiagnosticEntry[] = [];

  const driver = asString(details.driver);
  const netMode = asString(details.network_mode);
  const deployMode = asString(details.deployment_mode);
  const engineLabel = formatEngineName(asString(details.proxy_engine));

  const driverLabel = formatDriverName(driver);
  if (driverLabel) metaChips.push({ label: "驱动", value: driverLabel });
  const modeLabel = formatModeName(netMode || deployMode);
  if (modeLabel) metaChips.push({ label: "网络模式", value: modeLabel, tone: "accent" });
  if (engineLabel) metaChips.push({ label: "数据面引擎", value: engineLabel });

  const dp = isRecord(details.dataplane) ? details.dataplane : null;
  const pbr = isRecord(details.pbr_return) ? details.pbr_return : null;
  const sysctls = isRecord(details.sysctls) ? details.sysctls : null;
  const dnsInbound = isRecord(details.dns_inbound) ? details.dns_inbound : null;
  const sendRedirectsDisabled = asBoolean(details.send_redirects_disabled);
  const policyRules = asStringArray(details.policy_ip_rules);

  if (driver === "legacy_ssh" && hasKey(details, "pbr_return_table_present")) {
    const tableOk = details.pbr_return_table_present === true;
    entries.push({
      id: "ssh-pbr-table",
      title: "nftables pbr_return 表",
      statusText: tableOk ? "已检测到" : "未检测到",
      tone: tableOk ? "good" : "warning",
    });
    entries.push({
      id: "ssh-ip-rules",
      title: "策略路由规则 (ip rule)",
      statusText:
        policyRules.length >= 12
          ? `预览 ${policyRules.length} 条（完整数见摘要）`
          : policyRules.length > 0
            ? `${policyRules.length} 条`
            : "未检出",
      tone: policyRules.length > 0 ? "good" : "warning",
    });
    const nftCount = asNumber(details.nft_tables_count);
    if (nftCount !== null) rows.push({ label: "nftables 表总数", value: `${nftCount} 个` });
    const totalRules = asNumber(details.total_ip_rules);
    if (totalRules !== null) rows.push({ label: "系统 ip rule 总数", value: `${totalRules} 条` });
  } else if (pbr || dp) {
    const pbrSkipped = netMode === "side_router" || netMode === "none" || asString(pbr?.status).toLowerCase() === "skipped";
    if (pbr) {
      if (isProbeUnavailable(pbr)) {
        entries.push({
          id: "pbr-probe-unavailable",
          title: "PBR 对称回程",
          statusText: "无法探测",
          tone: "warning",
          subtitle: "当前环境无法执行 nft / ip 只读探测",
        });
      } else if (pbrSkipped) {
        entries.push({
          id: "pbr-skipped",
          title: "PBR 对称回程",
          statusText: "已跳过",
          tone: "muted",
          subtitle: netMode === "side_router" ? "旁路由模式无需对称回程" : "当前模式无需对称回程",
        });
      } else {
        const tablePresent = pbr.table_present === true;
        const rulePresent = pbr.rule_present === true;
        entries.push({
          id: "pbr-table",
          title: "PBR 回程表 (nftables)",
          statusText: tablePresent ? "已就绪" : "缺失",
          tone: tablePresent ? "good" : "critical",
        });
        entries.push({
          id: "pbr-rule",
          title: "PBR 策略路由规则 (ip rule)",
          statusText: rulePresent ? "已就绪" : "缺失",
          tone: rulePresent ? "good" : "critical",
        });
        if (hasKey(pbr, "route_present")) {
          const routeOk = pbr.route_present === true;
          entries.push({
            id: "pbr-route",
            title: "PBR 默认回程路由",
            statusText: routeOk ? "已就绪" : "缺失",
            tone: routeOk ? "good" : "warning",
          });
        }
      }
    }

    if (dp) {
      const dpStatus = asString(dp.status).toLowerCase();
      const dpTitle = `${engineLabel || "透明代理"} 数据面`;
      if (isProbeUnavailable(dp)) {
        entries.push({
          id: "dp-probe-unavailable",
          title: dpTitle,
          statusText: "无法探测",
          tone: "warning",
          subtitle: "当前环境无法执行 nft / ip 只读探测",
        });
      } else if (dpStatus === "skipped") {
        entries.push({
          id: "dp-skipped",
          title: dpTitle,
          statusText: "已跳过",
          tone: "muted",
        });
      } else {
        const dpIssues = collectDataplaneIssues(dp, engineLabel || "TProxy");
        const dpOk = (dpStatus === "ok" || dpStatus === "healthy") && dpIssues.length === 0;
        entries.push({
          id: "dp-state",
          title: dpTitle,
          subtitle: dpIssues.length > 0 ? dpIssues.join("、") : undefined,
          statusText: dpOk ? "已激活" : dpStatus === "error" ? "异常" : "不完整",
          tone: dpOk ? "good" : dpStatus === "error" ? "critical" : "warning",
        });
      }
    }

    if (sendRedirectsDisabled !== null) {
      entries.push({
        id: "sysctl-redirects",
        title: "ICMP 重定向防护 (send_redirects)",
        statusText: sendRedirectsDisabled ? "已关闭" : "未关闭",
        tone: sendRedirectsDisabled ? "good" : "warning",
        detail: sendRedirectsDisabled ? undefined : "可能引发重定向环路",
      });
    }

    if (sysctls && hasKey(sysctls, "ip_forward") && sysctls.ip_forward !== null) {
      const fwd = asNumber(sysctls.ip_forward);
      if (fwd !== null) {
        entries.push({
          id: "sysctl-forward",
          title: "内核 IPv4 转发 (ip_forward)",
          statusText: fwd === 1 ? "已开启" : "未开启",
          tone: fwd === 1 ? "good" : "critical",
        });
      }
    }

    if (dnsInbound && hasKey(dnsInbound, "port")) {
      const port = asNumber(dnsInbound.port);
      const listening = dnsInbound.listening === true;
      entries.push({
        id: "dns-inbound",
        title: "网关 DNS 入站监听",
        subtitle: port ? `端口 :${port}` : undefined,
        statusText: listening ? "监听中" : "未监听",
        tone: listening ? "good" : "warning",
      });
    }

    const counters = isRecord(details.packet_counters) ? details.packet_counters : null;
    if (counters) {
      const totalPackets = Object.values(counters).reduce<number>((sum, val) => sum + (asNumber(val) ?? 0), 0);
      if (Object.keys(counters).length > 0) {
        rows.push({ label: "回程规则命中计数", value: `${totalPackets} 个数据包` });
      }
    }
    if (policyRules.length > 0) {
      rows.push({ label: "策略路由条数", value: `${policyRules.length} 条` });
    }
  } else {
    rows.push({
      label: "检查状态",
      value: check.status === "skipped" ? summarizePbrReturn(check, details) : fallbackSummary(check),
      tone: check.status === "error" ? "critical" : "muted",
    });
  }

  return {
    metaChips,
    rows,
    entriesTitle: entries.length > 0 ? "数据面与回程校验项" : undefined,
    entries,
  };
}

function buildConnAgentsView(check: DiagnosticCheckLike, details: Record<string, unknown>): DiagnosticStructuredView {
  const metaChips: DiagnosticMetaChip[] = [];
  const rows: DiagnosticKeyValueRow[] = [];
  const entries: DiagnosticEntry[] = [];

  const hosts = parseConnAgents(details);
  const configured = asNumber(details.configured) ?? hosts.length;
  const online = asNumber(details.online) ?? hosts.filter((h) => h.online).length;
  const totalContainers = hosts.filter((h) => h.online).reduce((sum, h) => sum + h.containersCount, 0);

  if (configured === 0 || check.status === "skipped") {
    metaChips.push({ label: "探针数量", value: "0 台", tone: "muted" });
    rows.push({ label: "说明", value: "未配置 conn-agent 容器归因探针，已跳过", tone: "muted" });
    return { metaChips, rows, entries };
  }

  metaChips.push({
    label: "在线状态",
    value: `${online}/${configured} 台在线`,
    tone: online === configured ? "good" : online > 0 ? "warning" : "critical",
  });
  metaChips.push({
    label: "识别容器",
    value: `${totalContainers} 个`,
    tone: "accent",
  });

  for (let i = 0; i < hosts.length; i++) {
    const h = hosts[i];
    const subParts: string[] = [];
    if (h.ip && h.ip !== h.label) subParts.push(h.ip);
    if (h.url) subParts.push(h.url);

    if (h.online) {
      const parts = [`${h.containersCount} 容器`];
      if (h.latencyMs !== null) parts.push(`${Math.round(h.latencyMs)} ms`);
      entries.push({
        id: `agent-${i}`,
        title: h.label,
        subtitle: subParts.join(" · ") || undefined,
        statusText: `在线 · ${parts.join(" · ")}`,
        tone: "good",
        detail: h.ctnetlinkOk === false ? "ctnetlink 未就绪（回退轮询）" : undefined,
      });
    } else {
      entries.push({
        id: `agent-${i}`,
        title: h.label,
        subtitle: subParts.join(" · ") || undefined,
        statusText: `离线 · ${translateDiagnosticError(h.error || "无法连接", "agent")}`,
        tone: "critical",
      });
    }
  }

  return {
    metaChips,
    rows,
    entriesTitle: entries.length > 0 ? "探针节点明细" : undefined,
    entries,
  };
}

function buildGenericView(details: Record<string, unknown>): DiagnosticStructuredView {
  const rows: DiagnosticKeyValueRow[] = [];
  for (const [key, value] of Object.entries(details)) {
    if (value === null || value === undefined) continue;
    if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
      rows.push({
        label: key,
        value: typeof value === "boolean" ? (value ? "是" : "否") : String(value),
        mono: typeof value === "number",
      });
    }
  }
  return {
    metaChips: [],
    rows,
    entries: [],
    emptyNote: rows.length === 0 ? "暂无可展示的结构化字段，可展开下方原始数据查看。" : undefined,
  };
}

export function buildDiagnosticView(check: DiagnosticCheckLike): DiagnosticStructuredView {
  const details = isRecord(check.details) ? check.details : {};
  switch (check.id) {
    case "gateway_proxy":
      return buildGatewayProxyView(check, details);
    case "agh":
      return buildAghView(check, details);
    case "dns_realip":
      return buildDnsRealIPView(check, details);
    case "pbr_return":
      return buildPbrReturnView(check, details);
    case "conn_agents":
      return buildConnAgentsView(check, details);
    default:
      return buildGenericView(details);
  }
}

export function hasDiagnosticDetails(check: DiagnosticCheckItem): boolean {
  return isRecord(check.details) && Object.keys(check.details).length > 0;
}
