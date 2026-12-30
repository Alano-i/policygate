import type { CustomRuleConfig, RouteRule } from "../types";

export interface CustomRuleUrlsDraft {
  tag: string;
  singbox: string;
  clash: string;
  surge: string;
}

const CLIENT_ORDER: readonly ("singbox" | "clash" | "surge")[] = ["singbox", "clash", "surge"];
const CLIENT_SHORT_LABELS: Record<"singbox" | "clash" | "surge", string> = {
  singbox: "sing-box",
  clash: "Clash",
  surge: "Surge",
};

// 禁止空白/控制字符、引号以及逗号（Surge RULE-SET 以英文逗号分隔列，URL 含逗号会破坏或注入配置）
const UNSAFE_URL_CHARS_RE = /[\x00-\x20\x7f,"'`]/;

/** 校验是否为安全的单行 HTTP(S) 规则集链接（无空白、无逗号、无内嵌凭据、非伪协议）。 */
export function isValidCustomRulesetUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || UNSAFE_URL_CHARS_RE.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    if (!parsed.hostname || parsed.username || parsed.password) return false;
    if (parsed.port !== "") {
      const portNum = Number(parsed.port);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return false;
    }
    return true;
  } catch {
    return false;
  }
}

/** 仅当链接是合法的 http/https URL 时返回去空白后的安全外链，否则返回 null。 */
export function getSafeExternalHref(raw: string): string | null {
  return isValidCustomRulesetUrl(raw) ? raw.trim() : null;
}

interface ParsedUrlMeta {
  repoOrHost: string;
  dirKey: string;
  hasDeepPath: boolean;
  hasFile: boolean;
  fileName: string;
  stem: string;
  ext: string;
  shortDisplay: string;
}

function safeDecodeSegment(seg: string): string {
  try {
    return decodeURIComponent(seg);
  } catch {
    return seg;
  }
}

function splitFileStemAndExt(fileName: string): { stem: string; ext: string } {
  const dot = fileName.lastIndexOf(".");
  if (dot <= 0 || dot === fileName.length - 1) {
    return { stem: fileName, ext: "" };
  }
  return { stem: fileName.slice(0, dot), ext: fileName.slice(dot + 1) };
}

function parseUrlMeta(rawUrl: string): ParsedUrlMeta | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const u = new URL(trimmed);
    const segs = u.pathname
      .split("/")
      .map((s) => safeDecodeSegment(s).trim())
      .filter(Boolean);

    if (segs.length === 0) {
      return {
        repoOrHost: u.hostname,
        dirKey: "",
        hasDeepPath: false,
        hasFile: false,
        fileName: "",
        stem: u.hostname,
        ext: "",
        shortDisplay: u.hostname,
      };
    }

    const fileName = segs[segs.length - 1];
    const { stem, ext } = splitFileStemAndExt(fileName);

    // GitHub raw: raw.githubusercontent.com/<owner>/<repo>/<ref>/.../<file>
    if (u.hostname === "raw.githubusercontent.com" && segs.length >= 4) {
      const repo = `${segs[0]}/${segs[1]}`;
      const dirSegs = segs.slice(2, -1);
      const hasDeepPath = segs.length > 4;
      return {
        repoOrHost: repo,
        dirKey: dirSegs.join("/"),
        hasDeepPath,
        hasFile: true,
        fileName,
        stem,
        ext,
        shortDisplay: hasDeepPath ? `${repo}/…/${fileName}` : `${repo}/${fileName}`,
      };
    }

    // jsDelivr GitHub: cdn.jsdelivr.net/gh/<owner>/<repo>@ref/.../<file>
    if (u.hostname === "cdn.jsdelivr.net" && segs[0] === "gh" && segs.length >= 4) {
      const owner = segs[1];
      const [repoName, refPart = ""] = segs[2].split("@");
      const repo = `${owner}/${repoName}`;
      const dirSegs = [refPart, ...segs.slice(3, -1)].filter(Boolean);
      const hasDeepPath = segs.length > 4;
      return {
        repoOrHost: repo,
        dirKey: dirSegs.join("/"),
        hasDeepPath,
        hasFile: true,
        fileName,
        stem,
        ext,
        shortDisplay: hasDeepPath ? `${repo}/…/${fileName}` : `${repo}/${fileName}`,
      };
    }

    // GitHub blob/raw path: github.com/<owner>/<repo>/.../<file>
    if (u.hostname === "github.com" && segs.length >= 4) {
      const repo = `${segs[0]}/${segs[1]}`;
      return {
        repoOrHost: repo,
        dirKey: segs.slice(2, -1).join("/"),
        hasDeepPath: true,
        hasFile: true,
        fileName,
        stem,
        ext,
        shortDisplay: `${repo}/…/${fileName}`,
      };
    }

    const hasDeepPath = segs.length > 1;
    return {
      repoOrHost: u.hostname,
      dirKey: segs.slice(0, -1).join("/"),
      hasDeepPath,
      hasFile: true,
      fileName,
      stem,
      ext,
      shortDisplay: hasDeepPath ? `${u.hostname}/…/${fileName}` : `${u.hostname}/${fileName}`,
    };
  } catch {
    return {
      repoOrHost: trimmed,
      dirKey: "",
      hasDeepPath: false,
      hasFile: false,
      fileName: "",
      stem: trimmed,
      ext: "",
      shortDisplay: trimmed,
    };
  }
}

/** 将单个外部规则链接缩短为可读的仓库/域名 + 文件名摘要。 */
export function shortenCustomRuleUrl(rawUrl: string): string {
  return parseUrlMeta(rawUrl)?.shortDisplay || "";
}

interface GroupBucket {
  key: string;
  repoOrHost: string;
  stem: string;
  clients: ("singbox" | "clash" | "surge")[];
  exts: string[];
  metas: ParsedUrlMeta[];
}

function formatGroupPath(g: GroupBucket): string {
  if (!g.metas[0].hasFile) {
    return g.metas[0].shortDisplay;
  }
  const distinctDirs = new Set(g.metas.map((m) => m.dirKey));
  const useEllipsis = g.metas.some((m) => m.hasDeepPath) || distinctDirs.size > 1;
  if (g.exts.length <= 1) {
    return useEllipsis ? `${g.repoOrHost}/…/${g.metas[0].fileName}` : g.metas[0].shortDisplay;
  }
  const sep = useEllipsis ? "/…/" : "/";
  return `${g.repoOrHost}${sep}${g.stem}.{${g.exts.join(",")}}`;
}

/**
 * 为规则列表生成直观的 custom 远程规则集摘要：
 * - 同仓库且同文件基名的多端链接自动聚合（如 MetaCubeX/meta-rules-dat/…/anthropic.{srs,yaml}）
 * - 不同来源仓库的端清晰标注客户端前缀（如 sing-box/Clash: ... · Surge: example/rules/…/stream.list）
 */
export function summarizeCustomRuleUrls(custom?: CustomRuleConfig): string {
  const urls = custom?.urls;
  if (!urls) return "未配置远程规则链接";

  const entries: { client: "singbox" | "clash" | "surge"; meta: ParsedUrlMeta }[] = [];
  for (const cli of CLIENT_ORDER) {
    const raw = urls[cli]?.trim();
    if (!raw) continue;
    const meta = parseUrlMeta(raw);
    if (meta) entries.push({ client: cli, meta });
  }
  if (entries.length === 0) return "未配置远程规则链接";

  const groups: GroupBucket[] = [];
  for (const entry of entries) {
    const groupKey = entry.meta.hasFile
      ? `${entry.meta.repoOrHost.toLowerCase()}::file::${entry.meta.stem.toLowerCase()}`
      : `${entry.meta.repoOrHost.toLowerCase()}::root::${entry.meta.shortDisplay.toLowerCase()}`;
    const existing = groups.find((g) => g.key === groupKey);
    if (existing) {
      existing.clients.push(entry.client);
      if (entry.meta.ext && !existing.exts.includes(entry.meta.ext)) {
        existing.exts.push(entry.meta.ext);
      }
      existing.metas.push(entry.meta);
    } else {
      groups.push({
        key: groupKey,
        repoOrHost: entry.meta.repoOrHost,
        stem: entry.meta.stem,
        clients: [entry.client],
        exts: entry.meta.ext ? [entry.meta.ext] : [],
        metas: [entry.meta],
      });
    }
  }

  // 三端均配置且同源同基名时直接展示聚合路径；未配齐三端或单端时带客户端前缀以明确覆盖范围
  if (groups.length === 1) {
    const g = groups[0];
    const pathText = formatGroupPath(g);
    if (g.clients.length === CLIENT_ORDER.length && g.exts.length > 1) {
      return pathText;
    }
    return `${g.clients.map((c) => CLIENT_SHORT_LABELS[c]).join("/")}: ${pathText}`;
  }

  return groups
    .map((g) => `${g.clients.map((c) => CLIENT_SHORT_LABELS[c]).join("/")}: ${formatGroupPath(g)}`)
    .join(" · ");
}

/** 生成悬浮 Tooltip 文本，完整展示各端真实远程 URL。 */
export function formatCustomRuleTooltip(custom?: CustomRuleConfig): string {
  const urls = custom?.urls;
  if (!urls) return "";
  const lines: string[] = [];
  for (const cli of CLIENT_ORDER) {
    const val = urls[cli]?.trim();
    if (val) {
      lines.push(`${CLIENT_SHORT_LABELS[cli]}: ${val}`);
    }
  }
  return lines.join("\n");
}

/** 提取 custom 规则的所有可搜索文本（供规则表顶部搜索框按仓库/域名/文件名过滤）。 */
export function formatCustomRuleSearchText(custom?: CustomRuleConfig): string {
  const urls = custom?.urls;
  if (!urls) return "";
  return [urls.singbox, urls.clash, urls.surge].filter(Boolean).join(" ");
}

/** 从 sing-box URL 自动推导安全、不重名的默认规则 tag。 */
export function suggestCustomRuleTag(singboxUrl: string, existingRoutes: readonly RouteRule[] = []): string {
  const meta = parseUrlMeta(singboxUrl);
  const candidateStem = meta?.hasFile ? meta.stem : "";
  const rawBase = (candidateStem || "custom-ruleset")
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  const base = rawBase ? (rawBase.length > 36 ? rawBase.slice(0, 36).replace(/-+$/g, "") : rawBase) : "custom-ruleset";
  const taken = collectReservedRuleTags(existingRoutes);
  if (!taken.has(base)) return base;
  const withSuffix = `${base}-rules`;
  if (!taken.has(withSuffix)) return withSuffix;
  for (let i = 2; i < 1000; i++) {
    const cand = `${base}-${i}`;
    if (!taken.has(cand)) return cand;
  }
  return `${base}-${Date.now()}`;
}

/** 若填入的是常见 MetaCubeX sing 分支 .srs 链接，可一键推导对应的 Clash meta 分支 .yaml 链接。 */
export function deriveClashUrlFromSingbox(singboxUrl: string): string | null {
  const trimmed = singboxUrl.trim();
  if (!isValidCustomRulesetUrl(trimmed)) return null;
  const metaPrefix = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/";
  if (trimmed.startsWith(metaPrefix) && trimmed.endsWith(".srs")) {
    return (
      "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/" +
      trimmed.slice(metaPrefix.length, -4) +
      ".yaml"
    );
  }
  return null;
}

function collectReservedRuleTags(routes: readonly RouteRule[], excludeIndex?: number): Set<string> {
  // geoip-cn 为 sing-box 渲染器内置固定 rule_set tag
  const set = new Set<string>(["geoip-cn"]);
  routes.forEach((r, idx) => {
    if (excludeIndex !== undefined && idx === excludeIndex) return;
    if (r.tag?.trim()) set.add(r.tag.trim());
    if (r.geosite?.trim()) set.add(`geosite-${r.geosite.trim()}`);
    if (r.geoip?.trim()) set.add(`geoip-${r.geoip.trim()}`);
    if (r["geoip-lite"]?.trim()) set.add(`geoip-lite-${r["geoip-lite"].trim()}`);
  });
  return set;
}

function isMrsUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl.trim());
    return u.pathname.toLowerCase().endsWith(".mrs");
  } catch {
    return false;
  }
}

export interface ValidatedCustomRuleResult {
  ok: true;
  tag: string;
  custom: CustomRuleConfig;
}

export interface InvalidCustomRuleResult {
  ok: false;
  error: string;
}

/**
 * 校验并构建 custom 规则配置（供新增规则与编辑规则弹窗共用，保留原规则的 behavior/format 并在 .mrs 链接下智能同步 format）。
 */
export function validateAndBuildCustomConfig(
  draft: CustomRuleUrlsDraft,
  existingRoutes: readonly RouteRule[],
  options?: { excludeIndex?: number; baseCustom?: CustomRuleConfig; allowAutoTag?: boolean }
): ValidatedCustomRuleResult | InvalidCustomRuleResult {
  const singbox = draft.singbox.trim();
  const clash = draft.clash.trim();
  const surge = draft.surge.trim();

  if (!singbox) {
    return { ok: false, error: "请填写 sing-box 远程规则集 URL（.srs，必填）" };
  }
  if (!isValidCustomRulesetUrl(singbox)) {
    return { ok: false, error: "sing-box 规则集 URL 格式无效（须为无空格、无逗号、不含内嵌凭据的 HTTP(S) 链接）" };
  }
  if (clash && !isValidCustomRulesetUrl(clash)) {
    return { ok: false, error: "Clash 规则集 URL 格式无效（须为无空格、无逗号、不含内嵌凭据的 HTTP(S) 链接）" };
  }
  if (surge && !isValidCustomRulesetUrl(surge)) {
    return { ok: false, error: "Surge 规则集 URL 格式无效（须为无空格、无逗号、不含内嵌凭据的 HTTP(S) 链接）" };
  }

  let tag = draft.tag.trim();
  if (!tag) {
    if (options?.allowAutoTag) {
      tag = suggestCustomRuleTag(singbox, existingRoutes);
    } else {
      return { ok: false, error: "规则标签 (tag) 不能为空" };
    }
  }
  if (!/^[A-Za-z0-9._-]+$/.test(tag)) {
    return { ok: false, error: "规则标签 (tag) 仅支持字母、数字、连字符 (-)、下划线 (_) 与点号 (.)" };
  }

  const taken = collectReservedRuleTags(existingRoutes, options?.excludeIndex);
  if (taken.has(tag)) {
    return { ok: false, error: `规则标签 "${tag}" 已存在或为系统保留名，请更换其他名称以免编译冲突` };
  }

  const urls: NonNullable<CustomRuleConfig["urls"]> = { singbox };
  if (clash) urls.clash = clash;
  if (surge) urls.surge = surge;

  const nextCustom: CustomRuleConfig = {
    ...(options?.baseCustom || {}),
    urls,
  };

  if (clash && isMrsUrl(clash)) {
    nextCustom.format = "mrs";
  } else if (options?.baseCustom?.format === "mrs" && (!clash || !isMrsUrl(clash))) {
    delete nextCustom.format;
  }

  return { ok: true, tag, custom: nextCustom };
}
