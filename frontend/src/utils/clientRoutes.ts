import type {
  ClientRouteMatch,
  ClientRouteRule,
  PolicyDocument,
} from "../types";

export type ClientRouteMode = "non_direct" | "all" | "conditional";
export type ClientRouteTargetKind = "ruleset" | "domain";

export interface ClientRouteFormState {
  tag: string;
  enabled: boolean;
  to: string;
  mode: ClientRouteMode;
  preserveOmittedAllScope: boolean;
  sourceIps: string;
  sourceMacs: string;
  sourceHostnames: string;
  targetKind: ClientRouteTargetKind;
  domainSuffixes: string;
  domains: string;
  geosites: string;
  ruleSets: string;
  targetIpCidrs: string;
  targetPorts: string;
  targetNetwork: "" | "tcp" | "udp";
  strict: boolean;
  why: string;
}

export interface ClientRouteValidationOk {
  ok: true;
  rule: ClientRouteRule;
}

export interface ClientRouteValidationError {
  ok: false;
  error: string;
}

export type ClientRouteValidationResult =
  | ClientRouteValidationOk
  | ClientRouteValidationError;

export interface ClientRouteTargetChip {
  kind: "geosite" | "rule_set" | "domain" | "domain_suffix" | "ip_cidr" | "port" | "network";
  label: string;
}

export interface ClientRouteSourceOption {
  ip: string;
  label: string;
  tags: string[];
}

export interface ClientRouteSourceSummary {
  hasEnabledIpRules: boolean;
  options: ClientRouteSourceOption[];
  subnetHints: string[];
}

export interface ClientRouteItemInspection {
  valid: boolean;
  issues: string[];
  tagLabel: string;
}

export interface ClientRoutesDraftInspection {
  isArray: boolean;
  items: unknown[];
  inspections: ClientRouteItemInspection[];
  hasMalformed: boolean;
}

export interface ClientRouteWriteGuardResult {
  allowed: boolean;
  reason: "yaml_dirty" | "saving" | "malformed_draft" | null;
}

export interface SourceSelectionTransitionInput {
  nextSelection: string;
  customSentinel: string;
  domainInput: string;
  wasTesting: boolean;
  hadResult: boolean;
}

export interface SourceSelectionTransitionResult {
  invalidate: boolean;
  shouldRetest: boolean;
  nextSourceIp: string;
}

const MAC_REGEX = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;
const HOSTNAME_REGEX = /^[a-zA-Z0-9]([a-zA-Z0-9._-]{0,251}[a-zA-Z0-9])?$/;
const SINGLE_PORT_REGEX = /^[1-9]\d{0,4}$/;
const PORT_RANGE_REGEX = /^(\d{1,5})[:-](\d{1,5})$/;

const STRING_LIST_MATCH_FIELDS = [
  "source_ip_cidr",
  "source_mac_address",
  "source_hostname",
  "domain",
  "domain_suffix",
  "geosite",
  "rule_set",
  "ip_cidr",
  "port_range",
] as const;

export const POPULAR_CLIENT_GEOSITES = [
  "netflix",
  "openai",
  "youtube",
  "disney",
  "bilibili",
] as const;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function safeStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string");
}

function safePortArray(value: unknown): number[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is number => typeof item === "number" && Number.isInteger(item)
  );
}

export function splitUniqueTokens(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(/[\n\r,，;；\s]+/)) {
    const token = part.trim();
    if (!token || seen.has(token)) continue;
    seen.add(token);
    out.push(token);
  }
  return out;
}

/**
 * Splits comma / semicolon / newline delimited tags while preserving internal spaces
 * (e.g. rule_set tag "Video Sites").
 */
export function splitDelimitedTokens(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(/[\n\r,，;；]+/)) {
    const token = part.trim();
    if (!token || seen.has(token)) continue;
    seen.add(token);
    out.push(token);
  }
  return out;
}

export function appendUniqueListToken(
  current: string,
  value: string,
  mode: "whitespace" | "delimited" = "whitespace"
): string {
  const clean = value.trim();
  if (!clean) return current;
  const items =
    mode === "delimited"
      ? splitDelimitedTokens(current)
      : splitUniqueTokens(current);
  if (!items.includes(clean)) items.push(clean);
  return items.join(", ");
}

export function isValidSingleIp(raw: string): boolean {
  const value = raw.trim();
  if (!value || value.includes("/") || value.includes("%")) return false;
  if (value.includes(":")) {
    if (!/^[\da-f:.]+$/i.test(value)) return false;
    try {
      return Boolean(new URL(`http://[${value}]/`).hostname);
    } catch {
      return false;
    }
  }
  const parts = value.split(".");
  return (
    parts.length === 4 &&
    parts.every((n) => /^(0|[1-9]\d{0,2})$/.test(n) && Number(n) <= 255)
  );
}

export function isValidIpOrCidr(raw: string): boolean {
  const value = raw.trim();
  if (!value || value.includes("%")) return false;
  const parts = value.split("/");
  if (parts.length > 2) return false;
  const [ip, prefix] = parts;
  if (!isValidSingleIp(ip)) return false;
  if (prefix === undefined) return true;
  if (!/^(0|[1-9]\d{0,2})$/.test(prefix)) return false;
  const maxPrefix = ip.includes(":") ? 128 : 32;
  return Number(prefix) <= maxPrefix;
}

export function isValidClientHostname(raw: string): boolean {
  return HOSTNAME_REGEX.test(raw.trim());
}

export function inspectClientRouteItem(
  raw: unknown,
  index: number
): ClientRouteItemInspection {
  if (!isPlainObject(raw)) {
    return {
      valid: false,
      issues: ["规则项须为对象"],
      tagLabel: `client_routes[${index}]`,
    };
  }

  const issues: string[] = [];
  const tagLabel =
    typeof raw.tag === "string" && raw.tag.trim()
      ? raw.tag.trim()
      : `client_routes[${index}]`;

  if (raw.tag !== undefined && typeof raw.tag !== "string") {
    issues.push("tag 须为字符串");
  }
  if (raw.to !== undefined && typeof raw.to !== "string") {
    issues.push("to 须为字符串");
  }
  if (raw.enabled !== undefined && typeof raw.enabled !== "boolean") {
    issues.push("enabled 须为布尔值");
  }
  if (raw.strict !== undefined && typeof raw.strict !== "boolean") {
    issues.push("strict 须为布尔值");
  }
  if (raw.scope !== undefined && typeof raw.scope !== "string") {
    issues.push("scope 须为字符串");
  }
  if (raw.why !== undefined && typeof raw.why !== "string") {
    issues.push("why 须为字符串");
  }

  if (raw.match !== undefined && !isPlainObject(raw.match)) {
    issues.push("match 须为对象");
  } else if (isPlainObject(raw.match)) {
    const m = raw.match;
    for (const field of STRING_LIST_MATCH_FIELDS) {
      if (m[field] === undefined) continue;
      if (
        !Array.isArray(m[field]) ||
        !(m[field] as unknown[]).every((item) => typeof item === "string")
      ) {
        issues.push(`match.${field} 须为字符串列表`);
      }
    }
    if (m.port !== undefined) {
      if (
        !Array.isArray(m.port) ||
        !(m.port as unknown[]).every(
          (item) => typeof item === "number" && Number.isInteger(item)
        )
      ) {
        issues.push("match.port 须为整数列表");
      }
    }
    if (m.network !== undefined && typeof m.network !== "string") {
      issues.push("match.network 须为字符串");
    }
  }

  return {
    valid: issues.length === 0,
    issues,
    tagLabel,
  };
}

export function inspectClientRoutesDraft(
  raw: unknown
): ClientRoutesDraftInspection {
  if (raw === undefined || raw === null) {
    return {
      isArray: true,
      items: [],
      inspections: [],
      hasMalformed: false,
    };
  }
  if (!Array.isArray(raw)) {
    return {
      isArray: false,
      items: [],
      inspections: [],
      hasMalformed: true,
    };
  }
  const inspections = raw.map((item, idx) => inspectClientRouteItem(item, idx));
  return {
    isArray: true,
    items: raw,
    inspections,
    hasMalformed: inspections.some((item) => !item.valid),
  };
}

export function evaluateClientRouteWriteGuard(input: {
  yamlDirty?: boolean;
  saving?: boolean;
  draftNonArray?: boolean;
}): ClientRouteWriteGuardResult {
  if (input.yamlDirty) {
    return { allowed: false, reason: "yaml_dirty" };
  }
  if (input.saving) {
    return { allowed: false, reason: "saving" };
  }
  if (input.draftNonArray) {
    return { allowed: false, reason: "malformed_draft" };
  }
  return { allowed: true, reason: null };
}

export function resolveSourceSelectionTransition(
  input: SourceSelectionTransitionInput
): SourceSelectionTransitionResult {
  const { nextSelection, customSentinel, domainInput, wasTesting, hadResult } = input;
  const shouldRetest =
    nextSelection !== customSentinel &&
    Boolean(domainInput.trim()) &&
    Boolean(wasTesting || hadResult);
  return {
    invalidate: true,
    shouldRetest,
    nextSourceIp: nextSelection === customSentinel ? "" : nextSelection.trim(),
  };
}

export function hasClientRouteTargetConditions(
  match?: ClientRouteMatch | Record<string, unknown> | null
): boolean {
  if (!isPlainObject(match)) return false;
  return Boolean(
    safeStringArray(match.domain).length > 0 ||
      safeStringArray(match.domain_suffix).length > 0 ||
      safeStringArray(match.geosite).length > 0 ||
      safeStringArray(match.rule_set).length > 0 ||
      safeStringArray(match.ip_cidr).length > 0 ||
      safePortArray(match.port).length > 0 ||
      safeStringArray(match.port_range).length > 0 ||
      match.network === "tcp" ||
      match.network === "udp"
  );
}

export function getClientRouteMode(
  rule?: Pick<ClientRouteRule, "scope" | "match"> | null
): ClientRouteMode {
  if (!isPlainObject(rule)) return "non_direct";
  if (hasClientRouteTargetConditions(rule.match)) return "conditional";
  if (rule.scope === "non_direct") return "non_direct";
  return "all";
}

export function getClientRouteModeMeta(mode: ClientRouteMode): {
  mode: ClientRouteMode;
  badge: string;
  title: string;
  description: string;
} {
  switch (mode) {
    case "non_direct":
      return {
        mode,
        badge: "海外代理",
        title: "海外代理（仅保直连）",
        description: "保留全局直连规则，其余流量走指定出口",
      };
    case "all":
      return {
        mode,
        badge: "全流量",
        title: "全流量（含国内）",
        description: "该设备全部公网流量固定走指定出口",
      };
    case "conditional":
      return {
        mode,
        badge: "条件分流",
        title: "按条件分流",
        description: "设备 × 目标组合，按域名、规则集或端口分流",
      };
  }
}

export function createDefaultClientRouteForm(
  defaultTo: string
): ClientRouteFormState {
  return {
    tag: "",
    enabled: true,
    to: defaultTo || "DIRECT",
    mode: "non_direct",
    preserveOmittedAllScope: false,
    sourceIps: "",
    sourceMacs: "",
    sourceHostnames: "",
    targetKind: "ruleset",
    domainSuffixes: "",
    domains: "",
    geosites: "",
    ruleSets: "",
    targetIpCidrs: "",
    targetPorts: "",
    targetNetwork: "",
    strict: false,
    why: "",
  };
}

function normalizeStoredPortRange(raw: string): string {
  const m = PORT_RANGE_REGEX.exec(raw.trim());
  if (!m) return raw.trim();
  const start = Number(m[1]);
  const end = Number(m[2]);
  if (start >= 1 && start < end && end <= 65535) {
    return `${start}:${end}`;
  }
  return raw.trim();
}

export function readClientRouteForm(
  rule: ClientRouteRule,
  normalizedTo?: string
): ClientRouteFormState {
  const mode = getClientRouteMode(rule);
  const match = isPlainObject(rule?.match) ? rule.match : {};
  const domains = safeStringArray(match.domain);
  const domainSuffixes = safeStringArray(match.domain_suffix);
  const geosites = safeStringArray(match.geosite);
  const ruleSets = safeStringArray(match.rule_set);
  const hasDomain = domains.length > 0 || domainSuffixes.length > 0;
  const hasRuleset = geosites.length > 0 || ruleSets.length > 0;
  const targetKind: ClientRouteTargetKind =
    hasDomain && !hasRuleset ? "domain" : "ruleset";

  const portTokens = [
    ...safePortArray(match.port).map((p) => String(p)),
    ...safeStringArray(match.port_range).map(normalizeStoredPortRange),
  ];

  const rawTo = typeof rule?.to === "string" ? rule.to : "";
  return {
    tag: typeof rule?.tag === "string" ? rule.tag : "",
    enabled: rule?.enabled !== false,
    to: normalizedTo ?? (rawTo || "DIRECT"),
    mode,
    preserveOmittedAllScope: mode === "all" && !rule?.scope,
    sourceIps: safeStringArray(match.source_ip_cidr).join(", "),
    sourceMacs: safeStringArray(match.source_mac_address).join(", "),
    sourceHostnames: safeStringArray(match.source_hostname).join(", "),
    targetKind,
    domainSuffixes: domainSuffixes.join(", "),
    domains: domains.join(", "),
    geosites: geosites.join(", "),
    ruleSets: ruleSets.join(", "),
    targetIpCidrs: safeStringArray(match.ip_cidr).join(", "),
    targetPorts: portTokens.join(", "),
    targetNetwork:
      match.network === "tcp" || match.network === "udp" ? match.network : "",
    strict: Boolean(rule?.strict),
    why: typeof rule?.why === "string" ? rule.why : "",
  };
}

export function switchClientRouteMode(
  form: ClientRouteFormState,
  nextMode: ClientRouteMode
): ClientRouteFormState {
  if (form.mode === nextMode) return form;
  const clearedTargetFields =
    nextMode !== "conditional"
      ? {
          domainSuffixes: "",
          domains: "",
          geosites: "",
          ruleSets: "",
          targetIpCidrs: "",
          targetPorts: "",
          targetNetwork: "" as const,
        }
      : {};
  return {
    ...form,
    ...clearedTargetFields,
    mode: nextMode,
    preserveOmittedAllScope: false,
  };
}

export function switchClientRouteTargetKind(
  form: ClientRouteFormState,
  nextKind: ClientRouteTargetKind
): ClientRouteFormState {
  if (form.targetKind === nextKind) return form;
  if (nextKind === "domain") {
    return {
      ...form,
      targetKind: "domain",
      geosites: "",
      ruleSets: "",
    };
  }
  return {
    ...form,
    targetKind: "ruleset",
    domains: "",
    domainSuffixes: "",
  };
}

/**
 * Preserves a valid single leading dot in domain_suffix (e.g. ".netflix.com"
 * matches subdomains only, whereas "netflix.com" matches root + subdomains).
 */
function normalizeDomainSuffixToken(raw: string): string | null {
  const cleaned = raw.trim();
  if (!cleaned || cleaned === "." || /^\.{2,}/.test(cleaned)) return null;
  if (/[\s/\\:@?#]/.test(cleaned)) return null;
  const core = cleaned.startsWith(".") ? cleaned.slice(1) : cleaned;
  if (!core || core.endsWith(".")) return null;
  return cleaned;
}

function normalizeExactDomainToken(raw: string): string | null {
  const cleaned = raw.trim();
  if (!cleaned || cleaned.startsWith(".") || cleaned.endsWith(".")) return null;
  if (/[\s/\\:@?#]/.test(cleaned)) return null;
  return cleaned;
}

function normalizeGeositeToken(raw: string): string | null {
  const cleaned = raw.trim().replace(/^geosite:/i, "").trim();
  if (!cleaned || /[\s/\\]/.test(cleaned)) return null;
  return cleaned;
}

export function parseTargetPortsInput(raw: string):
  | {
      ok: true;
      ports: number[];
      portRanges: string[];
    }
  | {
      ok: false;
      error: string;
    } {
  const tokens = splitUniqueTokens(raw);
  const ports: number[] = [];
  const portRanges: string[] = [];
  const seenPorts = new Set<number>();
  const seenRanges = new Set<string>();

  for (const token of tokens) {
    const rangeMatch = PORT_RANGE_REGEX.exec(token);
    if (rangeMatch) {
      const start = Number(rangeMatch[1]);
      const end = Number(rangeMatch[2]);
      if (start < 1 || end < 1 || start >= end || end > 65535) {
        return {
          ok: false,
          error: `端口范围无效：${token}（须满足 1 ≤ 起始 < 结束 ≤ 65535，如 6881:6889）`,
        };
      }
      const normalized = `${start}:${end}`;
      if (!seenRanges.has(normalized)) {
        seenRanges.add(normalized);
        portRanges.push(normalized);
      }
      continue;
    }

    if (!SINGLE_PORT_REGEX.test(token)) {
      return {
        ok: false,
        error: `端口或范围格式无效：${token}（应为 1–65535 整数或 起始:结束，如 443, 6881:6889）`,
      };
    }
    const portNum = Number(token);
    if (portNum < 1 || portNum > 65535) {
      return {
        ok: false,
        error: `端口号超出范围：${token}（须为 1–65535 的整数）`,
      };
    }
    if (!seenPorts.has(portNum)) {
      seenPorts.add(portNum);
      ports.push(portNum);
    }
  }

  return { ok: true, ports, portRanges };
}

export function validateAndBuildClientRoute(
  form: ClientRouteFormState,
  existingRules: readonly unknown[],
  editingIndex: number | null
): ClientRouteValidationResult {
  const cleanTag = form.tag.trim();
  if (!cleanTag) {
    return { ok: false, error: "规则标签 (tag) 不能为空" };
  }
  const duplicate = existingRules.some((r, idx) => {
    if (idx === editingIndex || !isPlainObject(r)) return false;
    return typeof r.tag === "string" && r.tag.trim() === cleanTag;
  });
  if (duplicate) {
    return {
      ok: false,
      error: `设备分流标签「${cleanTag}」已存在，请使用唯一标签`,
    };
  }

  const cleanTo = form.to.trim();
  if (!cleanTo) {
    return { ok: false, error: "请选择出口目标 (to)" };
  }

  const sourceIps = splitUniqueTokens(form.sourceIps);
  const sourceMacs = splitUniqueTokens(form.sourceMacs).map((m) =>
    m.toLowerCase()
  );
  const sourceHosts = splitUniqueTokens(form.sourceHostnames);

  for (const ip of sourceIps) {
    if (!isValidIpOrCidr(ip)) {
      return {
        ok: false,
        error: `源 IP / 网段格式无效：${ip}（支持 IPv4 / IPv6 单地址或 CIDR）`,
      };
    }
  }
  for (const mac of sourceMacs) {
    if (!MAC_REGEX.test(mac)) {
      return {
        ok: false,
        error: `MAC 地址格式无效：${mac}（应为 aa:bb:cc:dd:ee:ff）`,
      };
    }
  }
  for (const host of sourceHosts) {
    if (!isValidClientHostname(host)) {
      return {
        ok: false,
        error: `设备主机名格式无效：${host}（仅允许字母、数字、点、横线或下划线）`,
      };
    }
  }
  if (
    sourceIps.length === 0 &&
    sourceMacs.length === 0 &&
    sourceHosts.length === 0
  ) {
    return {
      ok: false,
      error: "请至少填写一项设备匹配条件（源 IP/CIDR、MAC 地址或设备主机名）",
    };
  }

  const match: ClientRouteMatch = {};
  if (sourceIps.length > 0) match.source_ip_cidr = sourceIps;
  if (sourceMacs.length > 0) match.source_mac_address = sourceMacs;
  if (sourceHosts.length > 0) match.source_hostname = sourceHosts;

  if (form.mode === "conditional") {
    if (form.targetKind === "domain") {
      const suffixTokens = splitUniqueTokens(form.domainSuffixes);
      const exactTokens = splitUniqueTokens(form.domains);
      const suffixes: string[] = [];
      const exacts: string[] = [];
      for (const item of suffixTokens) {
        const norm = normalizeDomainSuffixToken(item);
        if (!norm) {
          return {
            ok: false,
            error: `域名后缀格式无效：${item}（如 netflix.com 或 .netflix.com，无需包含协议或路径）`,
          };
        }
        if (!suffixes.includes(norm)) suffixes.push(norm);
      }
      for (const item of exactTokens) {
        const norm = normalizeExactDomainToken(item);
        if (!norm) {
          return {
            ok: false,
            error: `精确域名格式无效：${item}（请填写完整域名如 api.example.com，无需前导点或路径）`,
          };
        }
        if (!exacts.includes(norm)) exacts.push(norm);
      }
      if (suffixes.length > 0) match.domain_suffix = suffixes;
      if (exacts.length > 0) match.domain = exacts;
    } else {
      const geoTokens = splitUniqueTokens(form.geosites);
      const geosites: string[] = [];
      for (const item of geoTokens) {
        const norm = normalizeGeositeToken(item);
        if (!norm) {
          return {
            ok: false,
            error: `Geosite 分类格式无效：${item}`,
          };
        }
        if (!geosites.includes(norm)) geosites.push(norm);
      }
      // rule_set tags may contain internal spaces (e.g. "Video Sites"), so split only on commas/semicolons/newlines.
      const ruleSets = splitDelimitedTokens(form.ruleSets);
      if (geosites.length > 0) match.geosite = geosites;
      if (ruleSets.length > 0) match.rule_set = ruleSets;
    }

    const targetIps = splitUniqueTokens(form.targetIpCidrs);
    for (const ip of targetIps) {
      if (!isValidIpOrCidr(ip)) {
        return {
          ok: false,
          error: `目标 IP / CIDR 格式无效：${ip}（支持 IPv4 / IPv6 地址或掩码前缀）`,
        };
      }
    }
    if (targetIps.length > 0) match.ip_cidr = targetIps;

    const parsedPorts = parseTargetPortsInput(form.targetPorts);
    if (!parsedPorts.ok) {
      return { ok: false, error: parsedPorts.error };
    }
    if (parsedPorts.ports.length > 0) match.port = parsedPorts.ports;
    if (parsedPorts.portRanges.length > 0) {
      match.port_range = parsedPorts.portRanges;
    }

    if (form.targetNetwork === "tcp" || form.targetNetwork === "udp") {
      match.network = form.targetNetwork;
    }

    if (!hasClientRouteTargetConditions(match)) {
      return {
        ok: false,
        error:
          "按条件分流模式下，请至少填写一项目标条件（域名、规则集、目标 IP、端口或协议）",
      };
    }
  }

  const rule: ClientRouteRule = {
    tag: cleanTag,
    enabled: form.enabled,
    match,
    to: cleanTo,
  };

  if (form.mode === "non_direct") {
    rule.scope = "non_direct";
  } else if (form.mode === "all" && !form.preserveOmittedAllScope) {
    rule.scope = "all";
  }

  if (form.strict) rule.strict = true;
  if (form.why.trim()) rule.why = form.why.trim();

  return { ok: true, rule };
}

export function moveClientRoute<T>(
  rules: readonly T[],
  index: number,
  delta: -1 | 1
): T[] {
  const nextIndex = index + delta;
  if (
    index < 0 ||
    index >= rules.length ||
    nextIndex < 0 ||
    nextIndex >= rules.length
  ) {
    return [...rules];
  }
  const copy = [...rules];
  const [item] = copy.splice(index, 1);
  copy.splice(nextIndex, 0, item);
  return copy;
}

export function formatClientRouteTargetChips(
  match?: ClientRouteMatch | Record<string, unknown> | null
): ClientRouteTargetChip[] {
  if (!isPlainObject(match)) return [];
  const chips: ClientRouteTargetChip[] = [];

  for (const cat of safeStringArray(match.geosite)) {
    chips.push({ kind: "geosite", label: `geosite: ${cat}` });
  }
  for (const rs of safeStringArray(match.rule_set)) {
    chips.push({ kind: "rule_set", label: `rule_set: ${rs}` });
  }
  for (const suffix of safeStringArray(match.domain_suffix)) {
    chips.push({ kind: "domain_suffix", label: `domain: ${suffix}` });
  }
  for (const exact of safeStringArray(match.domain)) {
    chips.push({ kind: "domain", label: `exact: ${exact}` });
  }
  for (const cidr of safeStringArray(match.ip_cidr)) {
    chips.push({ kind: "ip_cidr", label: `ip: ${cidr}` });
  }

  const portLabels = [
    ...safePortArray(match.port).map((p) => String(p)),
    ...safeStringArray(match.port_range),
  ];

  if (match.network === "tcp" || match.network === "udp") {
    if (portLabels.length > 0) {
      chips.push({
        kind: "port",
        label: `${match.network}:${portLabels.join(",")}`,
      });
    } else {
      chips.push({ kind: "network", label: match.network.toUpperCase() });
    }
  } else if (portLabels.length > 0) {
    chips.push({ kind: "port", label: `port: ${portLabels.join(",")}` });
  }

  return chips;
}

export function collectKnownRuleSetTags(
  policy?: PolicyDocument | null
): string[] {
  if (!isPlainObject(policy)) return [];
  const seen = new Set<string>();
  const add = (tag: unknown) => {
    if (typeof tag === "string") {
      const clean = tag.trim();
      if (clean) seen.add(clean);
    }
  };

  if (Array.isArray(policy.routes)) {
    for (const r of policy.routes) {
      if (!isPlainObject(r)) continue;
      if (typeof r.geosite === "string" && r.geosite) add(`geosite-${r.geosite}`);
      if (typeof r.geoip === "string" && r.geoip) add(`geoip-${r.geoip}`);
      if (typeof r["geoip-lite"] === "string" && r["geoip-lite"]) {
        add(`geoip-lite-${r["geoip-lite"]}`);
      }
      if (
        typeof r.tag === "string" &&
        r.tag &&
        (r.custom ||
          safeStringArray(r.domain).length > 0 ||
          safeStringArray(r.domain_suffix).length > 0 ||
          safeStringArray(r.domain_keyword).length > 0)
      ) {
        add(r.tag);
      }
    }
  }

  if (isPlainObject(policy.route) && Array.isArray(policy.route.rule_set)) {
    for (const rs of policy.route.rule_set) {
      if (isPlainObject(rs)) add(rs.tag);
    }
  }

  const dnsRuleSets = isPlainObject(policy.dns)
    ? (policy.dns as { rule_set?: unknown }).rule_set
    : undefined;
  if (Array.isArray(dnsRuleSets)) {
    for (const rs of dnsRuleSets) {
      if (isPlainObject(rs)) add(rs.tag);
    }
  }

  if (Array.isArray(policy.client_routes)) {
    for (const cr of policy.client_routes) {
      if (!isPlainObject(cr) || cr.enabled === false) continue;
      if (!isPlainObject(cr.match)) continue;
      for (const cat of safeStringArray(cr.match.geosite)) {
        add(`geosite-${cat}`);
      }
    }
  }

  return [...seen];
}

function extractSingleIpFromSourceEntry(entry: string): {
  singleIp: string | null;
  isSubnet: boolean;
} {
  const clean = entry.trim();
  if (!clean) return { singleIp: null, isSubnet: false };
  if (!clean.includes("/")) {
    return isValidSingleIp(clean)
      ? { singleIp: clean, isSubnet: false }
      : { singleIp: null, isSubnet: false };
  }
  const [ip, prefix, extra] = clean.split("/");
  if (extra !== undefined || !isValidSingleIp(ip)) {
    return { singleIp: null, isSubnet: false };
  }
  const isV6 = ip.includes(":");
  if ((isV6 && prefix === "128") || (!isV6 && prefix === "32")) {
    return { singleIp: ip, isSubnet: false };
  }
  if (isValidIpOrCidr(clean)) {
    return { singleIp: null, isSubnet: true };
  }
  return { singleIp: null, isSubnet: false };
}

export function extractClientRouteSourceOptions(
  clientRoutes?: unknown
): ClientRouteSourceSummary {
  if (!Array.isArray(clientRoutes)) {
    return { hasEnabledIpRules: false, options: [], subnetHints: [] };
  }

  const byIp = new Map<string, string[]>();
  const subnetHints: string[] = [];
  const seenSubnets = new Set<string>();
  let hasEnabledIpRules = false;

  for (const rule of clientRoutes) {
    if (!isPlainObject(rule) || rule.enabled === false) continue;
    if (!isPlainObject(rule.match)) continue;
    const ips = safeStringArray(rule.match.source_ip_cidr);
    const tag = typeof rule.tag === "string" ? rule.tag.trim() : "";

    for (const entry of ips) {
      const { singleIp, isSubnet } = extractSingleIpFromSourceEntry(entry);
      if (singleIp) {
        hasEnabledIpRules = true;
        const tags = byIp.get(singleIp) || [];
        if (tag && !tags.includes(tag)) {
          tags.push(tag);
        }
        byIp.set(singleIp, tags);
      } else if (isSubnet) {
        hasEnabledIpRules = true;
        const clean = entry.trim();
        if (!seenSubnets.has(clean)) {
          seenSubnets.add(clean);
          subnetHints.push(clean);
        }
      }
    }
  }

  const options: ClientRouteSourceOption[] = [];
  for (const [ip, tags] of byIp.entries()) {
    const label = tags.length > 0 ? `${tags.join(" · ")} (${ip})` : ip;
    options.push({ ip, label, tags });
  }

  return { hasEnabledIpRules, options, subnetHints };
}
