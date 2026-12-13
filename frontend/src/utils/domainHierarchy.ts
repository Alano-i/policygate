/**
 * Domain hierarchy helper for parent-domain quick selection in Quick-Add-Rule flows.
 * Respects common multi-part public suffixes so bare TLDs / public suffixes are never suggested.
 */

export interface DomainHierarchyCandidate {
  domain: string;
  isOriginal: boolean;
  isRoot: boolean;
}

const MULTI_PART_PUBLIC_SUFFIXES = new Set<string>([
  // China
  "com.cn",
  "net.cn",
  "org.cn",
  "gov.cn",
  "edu.cn",
  "ac.cn",
  "mil.cn",
  "bj.cn",
  "sh.cn",
  "gd.cn",
  "zj.cn",
  "js.cn",
  "sc.cn",
  "hk.cn",
  "mo.cn",
  "tw.cn",
  // Hong Kong / Macau / Taiwan
  "com.hk",
  "org.hk",
  "net.hk",
  "edu.hk",
  "gov.hk",
  "idv.hk",
  "com.mo",
  "org.mo",
  "edu.mo",
  "gov.mo",
  "com.tw",
  "org.tw",
  "net.tw",
  "edu.tw",
  "gov.tw",
  "idv.tw",
  "club.tw",
  // UK
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "me.uk",
  "net.uk",
  "ltd.uk",
  "plc.uk",
  // Japan
  "co.jp",
  "ne.jp",
  "or.jp",
  "go.jp",
  "ac.jp",
  "ed.jp",
  "gr.jp",
  "lg.jp",
  "ad.jp",
  // Singapore / Australia / New Zealand
  "com.sg",
  "org.sg",
  "net.sg",
  "edu.sg",
  "gov.sg",
  "com.au",
  "net.au",
  "org.au",
  "edu.au",
  "gov.au",
  "asn.au",
  "id.au",
  "co.nz",
  "net.nz",
  "org.nz",
  "govt.nz",
  "ac.nz",
  // Korea / India / SE Asia
  "co.kr",
  "or.kr",
  "ne.kr",
  "go.kr",
  "ac.kr",
  "re.kr",
  "co.in",
  "net.in",
  "org.in",
  "gov.in",
  "ac.in",
  "nic.in",
  "co.id",
  "or.id",
  "ac.id",
  "go.id",
  "web.id",
  "com.my",
  "net.my",
  "org.my",
  "gov.my",
  "edu.my",
  "co.th",
  "or.th",
  "ac.th",
  "go.th",
  "in.th",
  "com.vn",
  "net.vn",
  "org.vn",
  "gov.vn",
  "edu.vn",
  "com.ph",
  "net.ph",
  "org.ph",
  "gov.ph",
  // Americas / Europe / Middle East / Africa
  "com.br",
  "net.br",
  "org.br",
  "gov.br",
  "edu.br",
  "com.mx",
  "org.mx",
  "gob.mx",
  "edu.mx",
  "com.ar",
  "org.ar",
  "gov.ar",
  "edu.ar",
  "co.il",
  "org.il",
  "ac.il",
  "gov.il",
  "co.za",
  "org.za",
  "gov.za",
  "ac.za",
  "com.tr",
  "net.tr",
  "org.tr",
  "gov.tr",
  "edu.tr",
  // Common shared hosting / community suffixes
  "eu.org",
  "github.io",
  "pages.dev",
  "workers.dev",
  "vercel.app",
  "netlify.app",
  "appspot.com",
  "cloudfront.net",
  "amazonaws.com",
  "azurewebsites.net",
]);

const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i;

export function normalizeDomainCandidateInput(raw: string): string {
  let s = (raw || "").trim().toLowerCase();
  if (!s || /[\s,;，；]/.test(s) || s.includes("..")) return "";
  if (!/^https?:\/\//.test(s) && s.includes("/")) return "";
  s = s.replace(/^https?:\/\//i, "");
  s = s.split(/[/?#]/)[0] || "";
  // Reject IPv6 or port-containing bracketed hosts early
  if (s.includes("[") || s.includes("]")) return "";
  // Strip optional :port if only one colon exists
  if (s.includes(":")) {
    const colonParts = s.split(":");
    if (colonParts.length === 2 && /^\d+$/.test(colonParts[1])) {
      s = colonParts[0];
    } else {
      return "";
    }
  }
  s = s.replace(/^\*\./, "").replace(/^\.+/, "").replace(/\.+$/, "");
  return s;
}

/**
 * Compute valid domain hierarchy levels from most-specific to registrable root.
 * Returns [] for IPs, CIDRs, single-label hostnames, comma-separated lists, or bare public suffixes.
 */
export function getDomainHierarchyCandidates(rawDomain: string): DomainHierarchyCandidate[] {
  if (!rawDomain || /[\s,;/]/.test(rawDomain.trim().replace(/^https?:\/\//i, "").split(/[/?#]/)[0] || "")) {
    return [];
  }
  const cleaned = normalizeDomainCandidateInput(rawDomain);
  if (!cleaned || IPV4_RE.test(cleaned) || !cleaned.includes(".")) {
    return [];
  }

  const parts = cleaned.split(".");
  if (parts.length < 2) return [];
  if (parts.some((p) => !LABEL_RE.test(p))) return [];
  // Reject all-numeric last label (e.g. malformed IP)
  if (/^\d+$/.test(parts[parts.length - 1])) return [];

  const lastTwo = parts.length >= 2 ? `${parts[parts.length - 2]}.${parts[parts.length - 1]}` : "";
  // This is deliberately not a complete suffix list. Never infer parents for unknown zones.
  const knownMulti = MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo);
  if (!knownMulti && !/^(com|org|net|edu|gov|mil|int|info|biz|io|app|dev|test|example)$/.test(parts[parts.length - 1])) return [];
  const suffixLen = knownMulti ? 2 : 1;
  const minLabels = suffixLen + 1;
  if (parts.length < minLabels) {
    return [];
  }

  const maxStart = parts.length - minLabels;
  const out: DomainHierarchyCandidate[] = [];
  for (let start = 0; start <= maxStart; start += 1) {
    out.push({
      domain: parts.slice(start).join("."),
      isOriginal: start === 0,
      isRoot: start === maxStart,
    });
  }
  return out;
}

export function isDomainAncestorOrEqual(candidate: string, original: string): boolean {
  const c = normalizeDomainCandidateInput(candidate);
  const o = normalizeDomainCandidateInput(original);
  if (!c || !o) return false;
  return o === c || o.endsWith(`.${c}`);
}

export function formatMatchScopePreview(
  rawInput: string,
  matchType: "domain_suffix" | "domain" | "domain_keyword"
): string {
  const tokens = (rawInput || "")
    .split(/[\n,]+/)
    .map((x) => x.trim())
    .filter(Boolean);
  if (tokens.length === 0) return "";

  const normalized = tokens.map((t) =>
    matchType === "domain_keyword" ? t : normalizeDomainCandidateInput(t) || t.replace(/^\*\./, "").replace(/^\.+/, "")
  );
  const first = normalized[0];

  if (normalized.length === 1) {
    if (matchType === "domain_suffix") {
      return `生效范围：${first} 及所有子域名（*.${first}）`;
    }
    if (matchType === "domain") {
      return `生效范围：仅精确匹配 ${first}`;
    }
    return `生效范围：域名包含关键词 "${first}"`;
  }

  if (matchType === "domain_suffix") {
    return `生效范围：${first} 等 ${normalized.length} 个域名及其所有子域名`;
  }
  if (matchType === "domain") {
    return `生效范围：仅精确匹配 ${first} 等 ${normalized.length} 个域名`;
  }
  const preview = normalized
    .slice(0, 2)
    .map((x) => `"${x}"`)
    .join(" / ");
  return `生效范围：域名包含 ${preview}${normalized.length > 2 ? ` 等 ${normalized.length} 个关键词` : ""}`;
}
