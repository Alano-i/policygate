import type { GroupIconsConfig, GroupIconValue, PolicyDocument, SplitGroupIcon } from "../types";
import { autoMatchPresetId, lookupPresetIcon, type PresetIconItem } from "./groupIconCatalog.ts";

export type GroupKind = "service" | "region" | "overlay";

export const defaultQureBaseUrl = "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color";
export const defaultQureFallbackBaseUrl = "https://fastly.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color";
export const defaultClashVergeBaseUrl =
  "https://fastly.jsdelivr.net/gh/clash-verge-rev/clash-verge-rev.github.io@main/docs/assets/icons";
export const defaultTwemojiBaseUrl = "https://fastly.jsdelivr.net/gh/jdecked/twemoji@v17.0.3/assets/72x72";
export const defaultIcons8BaseUrl = "https://img.icons8.com/fluency/96";
export const groupIconPresetPrefix = "preset:";
export const systemGroups = ["🐸 手动选择", "♻️ 自动选择", "🍃 延迟辅助", "GLOBAL", "🎯 全球直连"];

export const QURE_MIRRORS: [label: string, url: string][] = [
  ["GitHub Raw（官方）", defaultQureBaseUrl],
  ["jsDelivr Fastly 镜像", defaultQureFallbackBaseUrl],
  ["jsDelivr 标准镜像", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color"],
];

export const CLASH_VERGE_MIRRORS: [label: string, url: string][] = [
  ["jsDelivr Fastly（默认）", defaultClashVergeBaseUrl],
  ["jsDelivr 标准镜像", "https://cdn.jsdelivr.net/gh/clash-verge-rev/clash-verge-rev.github.io@main/docs/assets/icons"],
  ["GitHub Raw", "https://raw.githubusercontent.com/clash-verge-rev/clash-verge-rev.github.io/main/docs/assets/icons"],
];

export const TWEMOJI_MIRRORS: [label: string, url: string][] = [
  ["jsDelivr Fastly 镜像", defaultTwemojiBaseUrl],
  ["jsDelivr 标准镜像", "https://cdn.jsdelivr.net/gh/jdecked/twemoji@v17.0.3/assets/72x72"],
  ["GitHub Raw", "https://raw.githubusercontent.com/jdecked/twemoji/v17.0.3/assets/72x72"],
];

export function trimTrailingSlashes(url: string): string {
  return url.replace(/\/+$/, "");
}

const QURE_MIRROR_URL_SET = new Set(QURE_MIRRORS.map(([, u]) => trimTrailingSlashes(u)));
const CLASH_VERGE_MIRROR_URL_SET = new Set(CLASH_VERGE_MIRRORS.map(([, u]) => trimTrailingSlashes(u)));

// 切换图标包时归一化尾斜杠后再比对旧包内置镜像，避免带尾斜杠的旧包前缀混拼进新包。
export function normalizeBaseUrlOnPackSwitch(
  currentBaseUrl: string | undefined,
  nextPack: "qure" | "clash-verge"
): string {
  if (!currentBaseUrl) return "";
  const trimmed = trimTrailingSlashes(currentBaseUrl);
  const oldSet = nextPack === "clash-verge" ? QURE_MIRROR_URL_SET : CLASH_VERGE_MIRROR_URL_SET;
  return oldSet.has(trimmed) ? "" : currentBaseUrl;
}

export type GroupIconSource =
  | "preset-native"
  | "preset-image"
  | "surge-native"
  | "emoji-twemoji"
  | "emoji-qure"
  | "emoji-clash-verge"
  | "b1-icons8"
  | "custom-url"
  | "auto-native"
  | "auto-qure"
  | "auto-clash-verge"
  | "disabled"
  | "none";

export interface ResolvedGroupIcon {
  value: string;
  source: GroupIconSource;
  previewUrl: string;
  fallbackPack?: "qure";
}

const utf8 = new TextEncoder();

export function isSplitGroupIcon(value: unknown): value is SplitGroupIcon {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isGroupIconEmpty(value?: GroupIconValue): boolean {
  if (value == null || value === "") return true;
  if (typeof value === "string") return false;
  if (isSplitGroupIcon(value)) {
    const keys = Object.keys(value);
    return keys.length === 0 || (keys.every((k) => k === "surge" || k === "clash") && !value.surge && !value.clash);
  }
  return false;
}

export function hasExplicitGroupIcon(value?: GroupIconValue): boolean {
  return !isGroupIconEmpty(value);
}

// Check the raw authority before the browser can normalize credentials,
// non-canonical IPv4 addresses, whitespace or out-of-range ports.
export function validateGroupIconUrl(raw: string): boolean {
  if (
    typeof raw !== "string" ||
    !raw ||
    raw.length > 512 ||
    utf8.encode(raw).length > 512 ||
    /[,|"'\x60\\<>{}^#\p{C}\p{Z}]|%(?![\da-fA-F]{2})/u.test(raw)
  ) {
    return false;
  }
  const match = /^https?:\/\/(\[[\da-fA-F:.]+\]|[a-zA-Z0-9.-]+)(?::(\d+))?(?=[/?]|$)/.exec(raw);
  if (!match) return false;
  const [, host, port] = match;
  if (port && (Number(port) < 1 || Number(port) > 65535)) return false;
  if (host.startsWith("[")) {
    try {
      return new URL(raw).hostname.startsWith("[");
    } catch {
      return false;
    }
  }
  const labels = host.split(".");
  if (/^\d+$/.test(labels[labels.length - 1])) {
    return labels.length === 4 && labels.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
  }
  return labels.every((part) => /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(part));
}

export function validateGroupIconBaseUrl(raw: string) {
  return validateGroupIconUrl(raw) && utf8.encode(raw).length <= 440 && !raw.includes("?");
}

export function validateGroupIconPreset(raw: unknown): boolean {
  return raw === "" || raw === "qure" || raw === "clash-verge";
}

export function validateGroupIconSurgeMode(raw: unknown): boolean {
  return raw === "" || raw === "image" || raw === "native";
}

export function validatePresetGroupIcon(raw: string): boolean {
  if (typeof raw !== "string" || !raw.startsWith(groupIconPresetPrefix)) return false;
  const id = raw.slice(groupIconPresetPrefix.length);
  return Boolean(id && lookupPresetIcon(id));
}

export function iconDisabled(raw?: GroupIconValue): boolean {
  return typeof raw === "string" && raw.toLowerCase() === "none";
}

function validSurgeB1Part(part: string): boolean {
  if (!part || part !== part.trim() || part.includes("  ")) return false;
  return /^[A-Za-z0-9 ()&._+-]+$/.test(part);
}

function validSurgeSfSymbol(sym: string): boolean {
  if (!sym || sym.length > 96) return false;
  return /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/.test(sym);
}

function isEmojiBaseCode(code: number): boolean {
  return (
    (code >= 0x1f000 && code <= 0x1f1e5) ||
    (code >= 0x1f200 && code <= 0x1f2ff) ||
    (code >= 0x1f300 && code <= 0x1faff && !(code >= 0x1f3fb && code <= 0x1f3ff)) ||
    (code >= 0x2600 && code <= 0x27bf) ||
    (code >= 0x2300 && code <= 0x23ff) ||
    (code >= 0x2b00 && code <= 0x2bff) ||
    code === 0x00a9 ||
    code === 0x00ae ||
    code === 0x203c ||
    code === 0x2049 ||
    code === 0x2122 ||
    code === 0x2139 ||
    (code >= 0x2194 && code <= 0x2199) ||
    code === 0x21a9 ||
    code === 0x21aa ||
    code === 0x24c2 ||
    (code >= 0x25aa && code <= 0x25fe) ||
    code === 0x2934 ||
    code === 0x2935 ||
    code === 0x3030 ||
    code === 0x303d ||
    code === 0x3297 ||
    code === 0x3299
  );
}

function isRegionalIndicator(code: number): boolean {
  return code >= 0x1f1e6 && code <= 0x1f1ff;
}

function isSkinToneModifier(code: number): boolean {
  return code >= 0x1f3fb && code <= 0x1f3ff;
}

// 与 Go 端 isActualStripEmojiRune 1:1 严格对齐的 Unicode 标准 Emoji 基础码点判定（排除 ⌀ U+2300 等非 Emoji 技术符号）。
function isActualStripEmojiCode(code: number): boolean {
  if (code >= 0x1f300 && code <= 0x1faff) {
    if (code >= 0x1f3fb && code <= 0x1f3ff) return false;
    if (code >= 0x1f700 && code <= 0x1f90b) {
      return (code >= 0x1f7e0 && code <= 0x1f7eb) || code === 0x1f7f0;
    }
    return true;
  }
  return (
    code === 0x1f004 ||
    code === 0x1f0cf ||
    code === 0x1f170 ||
    code === 0x1f171 ||
    code === 0x1f17e ||
    code === 0x1f17f ||
    code === 0x1f18e ||
    (code >= 0x1f191 && code <= 0x1f19a) ||
    code === 0x1f201 ||
    code === 0x1f202 ||
    code === 0x1f21a ||
    code === 0x1f22f ||
    (code >= 0x1f232 && code <= 0x1f23a) ||
    code === 0x1f250 ||
    code === 0x1f251 ||
    code === 0x203c ||
    code === 0x2049 ||
    (code >= 0x2194 && code <= 0x2199) ||
    code === 0x21a9 ||
    code === 0x21aa ||
    code === 0x231a ||
    code === 0x231b ||
    code === 0x2328 ||
    code === 0x23cf ||
    (code >= 0x23e9 && code <= 0x23f3) ||
    (code >= 0x23f8 && code <= 0x23fa) ||
    code === 0x24c2 ||
    code === 0x25aa ||
    code === 0x25ab ||
    code === 0x25b6 ||
    code === 0x25c0 ||
    (code >= 0x25fb && code <= 0x25fe) ||
    (code >= 0x2600 && code <= 0x2604) ||
    code === 0x260e ||
    code === 0x2611 ||
    code === 0x2614 ||
    code === 0x2615 ||
    code === 0x2618 ||
    code === 0x261d ||
    code === 0x2620 ||
    code === 0x2622 ||
    code === 0x2623 ||
    code === 0x2626 ||
    code === 0x262a ||
    code === 0x262e ||
    code === 0x262f ||
    (code >= 0x2638 && code <= 0x263a) ||
    code === 0x2640 ||
    code === 0x2642 ||
    (code >= 0x2648 && code <= 0x2653) ||
    code === 0x265f ||
    code === 0x2660 ||
    code === 0x2663 ||
    code === 0x2665 ||
    code === 0x2666 ||
    code === 0x2668 ||
    code === 0x267b ||
    code === 0x267e ||
    code === 0x267f ||
    (code >= 0x2692 && code <= 0x2697) ||
    code === 0x2699 ||
    code === 0x269b ||
    code === 0x269c ||
    code === 0x26a0 ||
    code === 0x26a1 ||
    code === 0x26a7 ||
    code === 0x26aa ||
    code === 0x26ab ||
    code === 0x26b0 ||
    code === 0x26b1 ||
    code === 0x26bd ||
    code === 0x26be ||
    code === 0x26c4 ||
    code === 0x26c5 ||
    code === 0x26c8 ||
    code === 0x26ce ||
    code === 0x26cf ||
    code === 0x26d1 ||
    code === 0x26d3 ||
    code === 0x26d4 ||
    code === 0x26e9 ||
    code === 0x26ea ||
    (code >= 0x26f0 && code <= 0x26f5) ||
    (code >= 0x26f7 && code <= 0x26fa) ||
    code === 0x26fd ||
    code === 0x2702 ||
    code === 0x2705 ||
    (code >= 0x2708 && code <= 0x270d) ||
    code === 0x270f ||
    code === 0x2712 ||
    code === 0x2714 ||
    code === 0x2716 ||
    code === 0x271d ||
    code === 0x2721 ||
    code === 0x2728 ||
    code === 0x2733 ||
    code === 0x2734 ||
    code === 0x2744 ||
    code === 0x2747 ||
    code === 0x274c ||
    code === 0x274e ||
    (code >= 0x2753 && code <= 0x2755) ||
    code === 0x2757 ||
    code === 0x2763 ||
    code === 0x2764 ||
    (code >= 0x2795 && code <= 0x2797) ||
    code === 0x27a1 ||
    code === 0x27b0 ||
    code === 0x27bf ||
    code === 0x2934 ||
    code === 0x2935 ||
    (code >= 0x2b05 && code <= 0x2b07) ||
    code === 0x2b1b ||
    code === 0x2b1c ||
    code === 0x2b50 ||
    code === 0x2b55 ||
    code === 0x3030 ||
    code === 0x303d ||
    code === 0x3297 ||
    code === 0x3299
  );
}

// 与 Go 标准库 unicode.IsSpace 1:1 对齐的空白判定（不包含 U+FEFF BOM）。
function isGoUnicodeSpace(code: number): boolean {
  return (
    (code >= 0x09 && code <= 0x0d) ||
    code === 0x20 ||
    code === 0x85 ||
    code === 0xa0 ||
    code === 0x1680 ||
    (code >= 0x2000 && code <= 0x200a) ||
    code === 0x2028 ||
    code === 0x2029 ||
    code === 0x202f ||
    code === 0x205f ||
    code === 0x3000
  );
}

function consumeEmojiUnit(chars: string[], codes: number[], i: number, strictStrip = false): [number, boolean] {
  if (i >= codes.length) return [i, false];
  const code = codes[i];
  if (code <= 0x7f && /^[0-9#*]$/.test(chars[i])) {
    i++;
    if (i < codes.length && codes[i] === 0xfe0f) i++;
    if (i >= codes.length || codes[i] !== 0x20e3) return [i, false];
    return [i + 1, true];
  }
  if (isRegionalIndicator(code)) {
    if (i + 1 >= codes.length || !isRegionalIndicator(codes[i + 1])) return [i, false];
    return [i + 2, true];
  }
  if (code === 0x1f3f4 && i + 1 < codes.length && codes[i + 1] >= 0xe0020 && codes[i + 1] <= 0xe007e) {
    i++;
    let tags = 0;
    while (i < codes.length && codes[i] >= 0xe0020 && codes[i] <= 0xe007e) {
      tags++;
      i++;
    }
    if (tags === 0 || i >= codes.length || codes[i] !== 0xe007f) return [i, false];
    return [i + 1, true];
  }
  if (strictStrip && (code === 0x00a9 || code === 0x00ae || code === 0x2122 || code === 0x2139)) {
    if (i + 1 >= codes.length || codes[i + 1] !== 0xfe0f) return [i, false];
    return [i + 2, true];
  }
  if ((!strictStrip && isEmojiBaseCode(code)) || (strictStrip && isActualStripEmojiCode(code))) {
    if (strictStrip && i + 1 < codes.length && codes[i + 1] === 0xfe0e) return [i, false];
    i++;
    if (i < codes.length && (codes[i] === 0xfe0e || codes[i] === 0xfe0f)) i++;
    if (i < codes.length && isSkinToneModifier(codes[i])) i++;
    return [i, true];
  }
  return [i, false];
}

function isEmojiContinuationCode(code: number): boolean {
  return (
    code === 0x200d ||
    code === 0xfe0e ||
    code === 0xfe0f ||
    code === 0x20e3 ||
    isRegionalIndicator(code) ||
    isSkinToneModifier(code) ||
    (code >= 0xe0020 && code <= 0xe007f)
  );
}

// 剥离策略组名称开头的装饰性 Emoji 簇及紧随空白（与 Go 端 StripLeadingGroupEmoji 1:1 对齐）。
export function stripLeadingGroupEmoji(name: string): string {
  if (!name) return name;
  const chars = [...name];
  const codes = chars.map((ch) => ch.codePointAt(0) ?? 0);
  let i = 0;
  let matched = false;
  while (i < codes.length) {
    const [next, ok] = consumeEmojiUnit(chars, codes, i, true);
    if (!ok) break;
    matched = true;
    i = next;
    while (i + 1 < codes.length && codes[i] === 0x200d) {
      const [zwjNext, zwjOk] = consumeEmojiUnit(chars, codes, i + 1, true);
      if (!zwjOk) return name;
      i = zwjNext;
    }
  }
  if (!matched) return name;
  let hadSpace = false;
  while (i < codes.length && isGoUnicodeSpace(codes[i])) {
    hadSpace = true;
    i++;
  }
  if (i >= chars.length) return name;
  if (!hadSpace && isEmojiContinuationCode(codes[i])) return name;
  return chars.slice(i).join("");
}

// 仅当开启 strip_emoji 且策略组已配备有效图标时隐藏头部装饰性 Emoji。
export function formatGroupDisplayName(name: string, hasIcon: boolean, stripEmoji = false): string {
  return stripEmoji && hasIcon ? stripLeadingGroupEmoji(name) : name;
}

function validSurgeEmoji(emoji: string): boolean {
  if (!emoji || utf8.encode(emoji).length > 64) return false;
  const chars = [...emoji];
  const codes = chars.map((ch) => ch.codePointAt(0) ?? 0);
  let i = 0;
  let units = 0;
  while (i < codes.length) {
    const code = codes[i];
    if (/\p{Cc}|\p{Z}/u.test(chars[i])) return false;
    if (code === 0x200d) {
      if (units === 0 || i + 1 >= codes.length || codes[i + 1] === 0x200d) return false;
      i++;
      continue;
    }
    const [next, ok] = consumeEmojiUnit(chars, codes, i);
    if (!ok) return false;
    i = next;
    units++;
  }
  return units > 0;
}

// 校验 Surge 原生内置策略组图标（与 Go 端 ValidateSurgeGroupIcon 1:1 对齐）。
export function validateSurgeGroupIcon(raw: string): boolean {
  if (typeof raw !== "string" || !raw || utf8.encode(raw).length > 128) return false;
  if (raw.startsWith("B1::")) {
    const rest = raw.slice(4);
    const idx = rest.indexOf("::");
    if (idx <= 0) return false;
    const cat = rest.slice(0, idx);
    const name = rest.slice(idx + 2);
    if (name.includes("::")) return false;
    return validSurgeB1Part(cat) && validSurgeB1Part(name);
  }
  if (raw.startsWith("EMOJI::")) {
    return validSurgeEmoji(raw.slice("EMOJI::".length));
  }
  if (raw.startsWith("SF::")) {
    return validSurgeSfSymbol(raw.slice(4));
  }
  return false;
}

export function normalizePastedGroupIcon(raw: string): string {
  let s = raw.trim();
  const stripQuotes = (v: string) =>
    v.length >= 2 && ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'")))
      ? v.slice(1, -1).trim()
      : v;
  s = stripQuotes(s);
  if (s.toLowerCase().startsWith("icon-url=")) {
    s = s.slice("icon-url=".length).trim();
  }
  s = stripQuotes(s);
  if (/^b1::/i.test(s)) s = "B1::" + s.slice(4);
  else if (/^emoji::/i.test(s)) s = "EMOJI::" + s.slice(7);
  else if (/^sf::/i.test(s)) s = "SF::" + s.slice(4);
  else if (/^preset:/i.test(s)) s = "preset:" + s.slice(7).toLowerCase();
  return s;
}

export type ParsedSurgeIcon =
  | { kind: "b1"; category: string; name: string; raw: string }
  | { kind: "emoji"; emoji: string; raw: string }
  | { kind: "sf"; symbol: string; raw: string };

export function parseSurgeGroupIcon(raw?: string): ParsedSurgeIcon | null {
  if (!raw || !validateSurgeGroupIcon(raw)) return null;
  if (raw.startsWith("B1::")) {
    const rest = raw.slice(4);
    const idx = rest.indexOf("::");
    return { kind: "b1", category: rest.slice(0, idx), name: rest.slice(idx + 2), raw };
  }
  if (raw.startsWith("EMOJI::")) {
    return { kind: "emoji", emoji: raw.slice("EMOJI::".length), raw };
  }
  return { kind: "sf", symbol: raw.slice(4), raw };
}

const surgeB1NameSlugs = new Map<string, string>([
  ["apple logo", "mac-os"],
  ["app store", "apple-app-store"],
  ["google", "google-logo"],
  ["youtube", "youtube-play"],
  ["discord", "discord-logo"],
  ["instagram", "instagram-new"],
  ["facebook", "facebook-new"],
  ["amazon shopping app", "amazon_shopping_app"],
  ["playstation", "play-station"],
  ["nintendo switch", "nintendo-switch-logo"],
  ["asia", "globe-asia"],
  ["protect", "security-checked"],
  ["notification", "appointment-reminders"],
  ["smart home", "smart-home-automation"],
  ["no rotation", "rotate-right-1-1-1"],
  ["hand", "hand-cursor"],
  ["game controller", "controller"],
  ["wi-fi", "wifi"],
  ["apple fruit", "apple"],
]);

// 与 Go 端 SurgeB1Icons8URL 1:1 对齐：将合法 B1::<Category>::<Name> 转为 Icons8 Fluency 地址。
export function surgeB1Icons8Url(raw: string): string {
  if (!raw.startsWith("B1::") || !validateSurgeGroupIcon(raw)) return "";
  const rest = raw.slice(4);
  const idx = rest.indexOf("::");
  if (idx <= 0) return "";
  const low = rest.slice(idx + 2).trim().toLowerCase();
  const slug =
    surgeB1NameSlugs.get(low) ||
    low
      .replace(/\((\d+)\)$/, "--v$1")
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/^-+|-+$/g, "");
  if (!slug) return "";
  const url = `${defaultIcons8BaseUrl}/${slug}.png`;
  return validateGroupIconUrl(url) ? url : "";
}

export function validateGroupIconValue(raw: string): boolean {
  return (
    raw === "" ||
    iconDisabled(raw) ||
    validateGroupIconUrl(raw) ||
    validatePresetGroupIcon(raw) ||
    validateSurgeGroupIcon(raw)
  );
}

export function validateGroupIconValueFor(target: "surge" | "clash", raw: string): boolean {
  if (
    raw === "" ||
    iconDisabled(raw) ||
    validateGroupIconUrl(raw) ||
    validatePresetGroupIcon(raw)
  ) {
    return true;
  }
  if (target === "surge") {
    return validateSurgeGroupIcon(raw);
  }
  return raw.startsWith("EMOJI::") && validateSurgeGroupIcon(raw);
}

export function validateGroupIconSpec(value: unknown): boolean {
  if (typeof value === "string") {
    return validateGroupIconValue(value);
  }
  if (isSplitGroupIcon(value)) {
    for (const [key, item] of Object.entries(value)) {
      if (key !== "surge" && key !== "clash") return false;
      if (item === undefined) continue;
      if (typeof item !== "string" || !validateGroupIconValueFor(key, item)) return false;
    }
    return true;
  }
  return false;
}

// 与 Go 端 twemojiCodepoints 1:1 对齐（对齐 jdecked/twemoji@v17.0.3 grabTheRightIcon）。
export function twemojiCodepoints(emoji: string): string {
  const codes = Array.from(emoji, (ch) => ch.codePointAt(0) ?? 0);
  const hasZwj = codes.includes(0x200d);
  const parts: string[] = [];
  for (const cp of codes) {
    if (cp === 0xfe0e || (cp === 0xfe0f && !hasZwj)) continue;
    parts.push(cp.toString(16));
  }
  return parts.join("-");
}

export function twemojiUrl(emoji: string, baseUrl?: string): string {
  if (!validateSurgeGroupIcon("EMOJI::" + emoji)) return "";
  const base = baseUrl || defaultTwemojiBaseUrl;
  if (!validateGroupIconBaseUrl(base)) return "";
  const cp = twemojiCodepoints(emoji);
  if (!cp) return "";
  const url = `${base.replace(/\/+$/, "")}/${cp}.png`;
  return validateGroupIconUrl(url) ? url : "";
}

export function activeGroupIconPack(cfg?: GroupIconsConfig): { pack: "qure" | "clash-verge"; ok: boolean } {
  const raw = cfg?.preset;
  if (raw === undefined || raw === "") return { pack: "qure", ok: true };
  if (raw === "qure" || raw === "clash-verge") return { pack: raw, ok: true };
  return { pack: "qure", ok: false };
}

export function effectiveSurgeMode(cfg?: GroupIconsConfig): { mode: "image" | "native"; ok: boolean } {
  const { pack, ok: packOk } = activeGroupIconPack(cfg);
  if (!packOk) return { mode: "native", ok: false };
  const raw = cfg?.surge_mode;
  if (raw !== undefined && raw !== "" && raw !== "image" && raw !== "native") {
    return { mode: "native", ok: false };
  }
  if (raw === "native" || raw === "image") return { mode: raw, ok: true };
  if (cfg?.auto_match === true && pack === "qure") return { mode: "image", ok: true };
  return { mode: "native", ok: true };
}

export function presetThumbnailUrl(item: PresetIconItem, cfg?: GroupIconsConfig): string {
  const { pack } = activeGroupIconPack(cfg);
  const customBase = cfg?.base_url && validateGroupIconBaseUrl(cfg.base_url) ? cfg.base_url : "";
  if (pack === "clash-verge") {
    if (item.clashVerge) {
      return `${(customBase || defaultClashVergeBaseUrl).replace(/\/+$/, "")}/${item.clashVerge}`;
    }
    return `${defaultQureFallbackBaseUrl.replace(/\/+$/, "")}/${item.qure}`;
  }
  return `${(customBase || defaultQureBaseUrl).replace(/\/+$/, "")}/${item.qure}`;
}

export function groupOverride(name: string, cfg?: GroupIconsConfig): GroupIconValue | "" {
  const overrides = cfg?.system_overrides;
  if (!overrides) return "";
  return Object.prototype.hasOwnProperty.call(overrides, name) ? overrides[name] : "";
}

const EMPTY_RESOLVED: ResolvedGroupIcon = { value: "", source: "none", previewUrl: "" };
const DISABLED_RESOLVED: ResolvedGroupIcon = { value: "", source: "disabled", previewUrl: "" };

function surgePreviewFor(val: string): string {
  if (val.startsWith("B1::")) {
    return surgeB1Icons8Url(val) || val;
  }
  return val;
}

function resolvePresetDetailed(
  target: "surge" | "clash",
  id: string,
  cfg: GroupIconsConfig | undefined,
  isAuto: boolean
): ResolvedGroupIcon {
  const entry = lookupPresetIcon(id);
  if (!entry) return EMPTY_RESOLVED;
  const { pack, ok: packOk } = activeGroupIconPack(cfg);
  const { mode: surgeMode, ok: modeOk } = effectiveSurgeMode(cfg);
  if (!packOk || !modeOk) return EMPTY_RESOLVED;

  let customBase = "";
  if (cfg?.base_url !== undefined && cfg.base_url !== "") {
    if (typeof cfg.base_url !== "string" || !validateGroupIconBaseUrl(cfg.base_url)) {
      return EMPTY_RESOLVED;
    }
    customBase = cfg.base_url;
  }

  if (target === "surge") {
    if (surgeMode === "native") {
      if (!validateSurgeGroupIcon(entry.surgeNative)) return EMPTY_RESOLVED;
      return {
        value: entry.surgeNative,
        source: isAuto ? "auto-native" : "preset-native",
        previewUrl: surgePreviewFor(entry.surgeNative),
      };
    }
    const base = pack === "qure" ? customBase || defaultQureBaseUrl : defaultQureFallbackBaseUrl;
    const url = `${base.replace(/\/+$/, "")}/${entry.qure}`;
    if (!validateGroupIconUrl(url)) return EMPTY_RESOLVED;
    return {
      value: url,
      source: isAuto ? "auto-qure" : "preset-image",
      previewUrl: url,
      ...(pack === "clash-verge" ? { fallbackPack: "qure" as const } : {}),
    };
  }

  if (pack === "clash-verge") {
    if (entry.clashVerge) {
      const base = customBase || defaultClashVergeBaseUrl;
      const url = `${base.replace(/\/+$/, "")}/${entry.clashVerge}`;
      if (!validateGroupIconUrl(url)) return EMPTY_RESOLVED;
      return {
        value: url,
        source: isAuto ? "auto-clash-verge" : "preset-image",
        previewUrl: url,
      };
    }
    const url = `${defaultQureFallbackBaseUrl.replace(/\/+$/, "")}/${entry.qure}`;
    if (!validateGroupIconUrl(url)) return EMPTY_RESOLVED;
    return {
      value: url,
      source: isAuto ? "auto-qure" : "preset-image",
      previewUrl: url,
      fallbackPack: "qure",
    };
  }

  const base = customBase || defaultQureBaseUrl;
  const url = `${base.replace(/\/+$/, "")}/${entry.qure}`;
  if (!validateGroupIconUrl(url)) return EMPTY_RESOLVED;
  return {
    value: url,
    source: isAuto ? "auto-qure" : "preset-image",
    previewUrl: url,
  };
}

function resolveClashEmojiDetailed(
  emoji: string,
  kind: GroupKind,
  cfg: GroupIconsConfig | undefined,
  fromSplit: boolean
): ResolvedGroupIcon {
  let customEmojiBase = "";
  if (cfg?.emoji_base_url !== undefined && cfg.emoji_base_url !== "") {
    if (typeof cfg.emoji_base_url !== "string" || !validateGroupIconBaseUrl(cfg.emoji_base_url)) {
      return EMPTY_RESOLVED;
    }
    customEmojiBase = cfg.emoji_base_url;
  }
  if (fromSplit || customEmojiBase) {
    const url = twemojiUrl(emoji, customEmojiBase);
    return url ? { value: url, source: "emoji-twemoji", previewUrl: url } : EMPTY_RESOLVED;
  }
  if (cfg?.auto_match === true) {
    const id = autoMatchPresetId(emoji, kind, false);
    if (id) {
      const resolved = resolvePresetDetailed("clash", id, cfg, false);
      if (!resolved.value) return EMPTY_RESOLVED;
      const { pack } = activeGroupIconPack(cfg);
      const source: GroupIconSource =
        pack === "clash-verge" && !resolved.fallbackPack ? "emoji-clash-verge" : "emoji-qure";
      return { ...resolved, source };
    }
  }
  const url = twemojiUrl(emoji, defaultTwemojiBaseUrl);
  return url ? { value: url, source: "emoji-twemoji", previewUrl: url } : EMPTY_RESOLVED;
}

export function resolveGroupIconDetailed(
  target: "surge" | "clash",
  name: string,
  kind: GroupKind,
  explicit?: GroupIconValue,
  cfg?: GroupIconsConfig
): ResolvedGroupIcon {
  for (const slot of [explicit, groupOverride(name, cfg)]) {
    if (slot == null || slot === "") continue;
    if (isSplitGroupIcon(slot)) {
      for (const [k, v] of Object.entries(slot)) {
        if (k !== "surge" && k !== "clash") return EMPTY_RESOLVED;
        if (v !== undefined && typeof v !== "string") return EMPTY_RESOLVED;
      }
      const side = slot[target] ?? "";
      if (side === "") continue;
      if (iconDisabled(side)) return DISABLED_RESOLVED;
      if (validateGroupIconUrl(side)) {
        return { value: side, source: "custom-url", previewUrl: side };
      }
      if (validatePresetGroupIcon(side)) {
        return resolvePresetDetailed(target, side.slice(groupIconPresetPrefix.length), cfg, false);
      }
      if (validateSurgeGroupIcon(side)) {
        if (target === "surge") {
          return { value: side, source: "surge-native", previewUrl: surgePreviewFor(side) };
        }
        if (side.startsWith("EMOJI::")) {
          return resolveClashEmojiDetailed(side.slice("EMOJI::".length), kind, cfg, true);
        }
        return EMPTY_RESOLVED;
      }
      return EMPTY_RESOLVED;
    }

    if (typeof slot !== "string") return EMPTY_RESOLVED;
    if (iconDisabled(slot)) return DISABLED_RESOLVED;
    if (validateGroupIconUrl(slot)) {
      return { value: slot, source: "custom-url", previewUrl: slot };
    }
    if (validatePresetGroupIcon(slot)) {
      return resolvePresetDetailed(target, slot.slice(groupIconPresetPrefix.length), cfg, false);
    }
    if (validateSurgeGroupIcon(slot)) {
      if (target === "surge") {
        return { value: slot, source: "surge-native", previewUrl: surgePreviewFor(slot) };
      }
      if (slot.startsWith("EMOJI::")) {
        return resolveClashEmojiDetailed(slot.slice("EMOJI::".length), kind, cfg, false);
      }
      if (cfg?.clash_b1_icons === true) {
        const mapped = surgeB1Icons8Url(slot);
        if (mapped) return { value: mapped, source: "b1-icons8", previewUrl: mapped };
      }
      continue;
    }
    return EMPTY_RESOLVED;
  }

  if (cfg?.auto_match === true) {
    const id = autoMatchPresetId(name, kind, true);
    if (id) {
      return resolvePresetDetailed(target, id, cfg, true);
    }
  }
  return EMPTY_RESOLVED;
}

export function resolveGroupIconForTarget(
  target: "surge" | "clash",
  name: string,
  kind: GroupKind,
  explicit?: GroupIconValue,
  cfg?: GroupIconsConfig
): string {
  return resolveGroupIconDetailed(target, name, kind, explicit, cfg).value;
}

export function resolveGroupIcon(
  name: string,
  kind: GroupKind,
  explicit?: GroupIconValue,
  cfg?: GroupIconsConfig
): string {
  return resolveGroupIconForTarget("surge", name, kind, explicit, cfg);
}

export function seedSplitFromScalar(raw?: string): SplitGroupIcon {
  if (!raw || typeof raw !== "string") return {};
  const out: SplitGroupIcon = {};
  if (validateGroupIconValueFor("surge", raw)) out.surge = raw;
  if (validateGroupIconValueFor("clash", raw)) out.clash = raw;
  return out;
}

export function applySplitIconPatch(
  current: GroupIconValue | undefined,
  patch: Partial<SplitGroupIcon>
): SplitGroupIcon {
  const base: SplitGroupIcon = isSplitGroupIcon(current)
    ? { ...current }
    : seedSplitFromScalar(typeof current === "string" ? current : "");
  const merged: SplitGroupIcon = { ...base, ...patch };
  const out: SplitGroupIcon = {};
  if (merged.surge !== undefined && merged.surge !== "") out.surge = merged.surge;
  if (merged.clash !== undefined && merged.clash !== "") out.clash = merged.clash;
  return out;
}

// 顶卡仅管理 5 个内置系统组覆写：保存或恢复默认时以最新策略中的非系统组覆写为基底，
// 防止期间通过级联重命名迁移的自定义覆写键被旧草稿缓存覆盖或还原。
export function mergeSystemOverridesForSave(
  latestPolicyOverrides: Record<string, GroupIconValue> | undefined,
  draftOverrides: Record<string, GroupIconValue> | undefined,
  knownSystemGroups: readonly string[] = systemGroups
): Record<string, GroupIconValue> {
  const sysSet = new Set(knownSystemGroups);
  const merged: Record<string, GroupIconValue> = {};
  for (const [key, val] of Object.entries(latestPolicyOverrides || {})) {
    if (!sysSet.has(key)) {
      merged[key] = val;
    }
  }
  for (const name of knownSystemGroups) {
    if (draftOverrides && Object.prototype.hasOwnProperty.call(draftOverrides, name)) {
      merged[name] = draftOverrides[name];
    }
  }
  return merged;
}

// 编辑系统组覆写时剔除该组旧键，使弹窗清空/单侧清空的实时预览与保存后的真实结果严格一致。
export function excludeSystemOverrideKey(
  cfg: GroupIconsConfig | undefined,
  groupName: string
): GroupIconsConfig | undefined {
  if (!cfg?.system_overrides || !Object.prototype.hasOwnProperty.call(cfg.system_overrides, groupName)) {
    return cfg;
  }
  const rest = Object.fromEntries(
    Object.entries(cfg.system_overrides).filter(([k]) => k !== groupName)
  );
  return { ...cfg, system_overrides: rest };
}

export function cleanGroupIconValue(value?: GroupIconValue): GroupIconValue | undefined {
  if (value == null || value === "") return undefined;
  if (typeof value === "string") {
    return iconDisabled(value) ? "none" : value;
  }
  if (isSplitGroupIcon(value)) {
    const out: SplitGroupIcon = {};
    if (typeof value.surge === "string" && value.surge !== "") {
      out.surge = iconDisabled(value.surge) ? "none" : value.surge;
    }
    if (typeof value.clash === "string" && value.clash !== "") {
      out.clash = iconDisabled(value.clash) ? "none" : value.clash;
    }
    return Object.keys(out).length ? out : undefined;
  }
  return undefined;
}

export function cleanGroupIcons(policy: PolicyDocument): PolicyDocument {
  function clean<T extends { icon?: GroupIconValue }>(group: T): T {
    if (!("icon" in group)) return group;
    const copy = { ...group };
    const cleaned = cleanGroupIconValue(group.icon);
    if (cleaned === undefined) delete copy.icon;
    else copy.icon = cleaned;
    return copy;
  }
  const next: PolicyDocument = {
    ...policy,
    scenes: policy.scenes.map(clean),
    regions: { ...policy.regions, list: policy.regions.list.map(clean) },
  };
  const cfg: GroupIconsConfig = { ...policy.group_icons };
  if (!cfg.auto_match) delete cfg.auto_match;
  if (!cfg.clash_b1_icons) delete cfg.clash_b1_icons;
  if (!cfg.strip_emoji) delete cfg.strip_emoji;
  if (!cfg.preset) delete cfg.preset;
  if (!cfg.base_url) delete cfg.base_url;
  if (!cfg.surge_mode) delete cfg.surge_mode;
  if (!cfg.emoji_base_url) delete cfg.emoji_base_url;
  const overrides: Record<string, GroupIconValue> = {};
  for (const [k, v] of Object.entries(cfg.system_overrides || {})) {
    const cleaned = cleanGroupIconValue(v);
    if (cleaned !== undefined) {
      overrides[k] = cleaned;
    }
  }
  if (Object.keys(overrides).length) {
    cfg.system_overrides = overrides;
  } else {
    delete cfg.system_overrides;
  }
  if (Object.keys(cfg).length) next.group_icons = cfg;
  else delete next.group_icons;
  return next;
}
