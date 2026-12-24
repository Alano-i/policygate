import type { GroupIconsConfig, PolicyDocument } from "../types";

export type GroupKind = "service" | "region" | "overlay";
export const defaultQureBaseUrl = "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color";
export const systemGroups = ["🐸 手动选择", "♻️ 自动选择", "🍃 延迟辅助", "GLOBAL", "🎯 全球直连"];

const utf8 = new TextEncoder();

// Check the raw authority before the browser can normalize credentials,
// non-canonical IPv4 addresses, whitespace or out-of-range ports.
export function validateGroupIconUrl(raw: string): boolean {
  if (typeof raw !== "string" || !raw || raw.length > 512 || utf8.encode(raw).length > 512 ||
      /[,|"'\x60\\<>{}^#\p{C}\p{Z}]|%(?![\da-fA-F]{2})/u.test(raw)) return false;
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

export function iconDisabled(raw?: string) {
  return typeof raw === "string" && raw.toLowerCase() === "none";
}

export function validateGroupIconValue(raw: string) {
  return raw === "" || iconDisabled(raw) || validateGroupIconUrl(raw);
}

// Match the ordered rules and filename casing in gateway/pkg/render/icons.go.
const exact = new Map([
  ["🚀 默认代理", "Proxy.png"],
  ["🐸 手动选择", "Static.png"],
  ["♻️ 自动选择", "Auto.png"],
  ["🍃 延迟辅助", "Speedtest.png"],
  ["GLOBAL", "Global.png"],
  ["🎯 全球直连", "Direct.png"],
  ["🐠 漏网之鱼", "Final.png"],
  ["🏠 Home", "WiFi.png"],
]);

const services: [RegExp, string][] = [
  [/\byoutube\b|油管/, "YouTube.png"],
  [/\bnetflix\b|奈飞|网飞/, "Netflix.png"],
  [/\bdisney\b|迪士尼/, "Disney.png"],
  [/\btiktok\b/, "TikTok.png"],
  [/\bspotify\b/, "Spotify.png"],
  [/\bbilibili\b|哔哩哔哩|b站/, "bilibili.png"],
  [/\bemby\b/, "Emby.png"],
  [/\bbahamut\b|巴哈姆特/, "Bahamut.png"],
  [/港台媒体|港澳台/, "HKMTMedia.png"],
  [/国内媒体|国内影音/, "DomesticMedia.png"],
  [/\b(streaming|media)\b|流媒体|国际媒体|海外媒体|国外媒体|📺/, "Streaming.png"],
  [/\b(ai|openai|llm|bot|gpt|anthropic|perplexity)\b|人工智能|大模型|🧠|🤖/, "AI.png"],
  [/\bonedrive\b/, "OneDrive.png"],
  [/\bdownload\b|下载|网盘|⬇️/, "Download.png"],
  [/\bicloud\b/, "iCloud.png"],
  [/\bapple\b|苹果|🍏|🍎/, "Apple.png"],
  [/\b(final|fallback)\b|漏网之鱼|兜底|🐠/, "Final.png"],
  [/\b(adblock|advertising)\b|广告/, "Advertising.png"],
  [/\breject\b|拦截|拒绝|🛑/, "Reject.png"],
  [/\b(telegram|tg)\b|电报/, "Telegram.png"],
  [/\bgoogle\b|谷歌/, "Google.png"],
  [/\bgithub\b/, "GitHub.png"],
  [/\bmicrosoft\b|微软/, "Microsoft.png"],
  [/\bsteam\b/, "Steam.png"],
  [/\bnintendo\b|任天堂/, "Nintendo.png"],
  [/\b(playstation|psn)\b/, "PlayStation.png"],
  [/\bxbox\b/, "Xbox.png"],
  [/\bgame\b|游戏|🎮/, "Game.png"],
  [/\btwitter\b|推特/, "Twitter.png"],
  [/\bdiscord\b/, "Discord.png"],
  [/\binstagram\b/, "Instagram.png"],
  [/\bfacebook\b/, "Facebook.png"],
  [/\bpaypal\b|支付|金融/, "PayPal.png"],
  [/\bscholar\b|学术/, "Scholar.png"],
  [/自动测速/, "Auto.png"], // More specific than 测速.
  [/\bspeedtest\b|延迟辅助|测速/, "Speedtest.png"],
  [/\bdirect\b|全球直连|国内直连|直连|🎯/, "Direct.png"],
  [/\bauto\b|自动选择|♻️|⚡/, "Auto.png"],
  [/\bmanual\b|手动选择|节点切换|🐸/, "Static.png"],
  [/\bglobal\b|全局/, "Global.png"],
  [/\bproxy\b|默认代理|节点选择|代理|🚀/, "Proxy.png"],
  [/\b(home|lan)\b|回家|内网|🏠/, "WiFi.png"],
];

const regions: [RegExp, string][] = [
  [/\b(hong kong|hongkong|hk)\b|香港|🇭🇰/, "Hong_Kong.png"],
  [/\b(taiwan|tw)\b|台湾|台灣|🇹🇼/, "Taiwan.png"],
  [/\b(japan|tokyo|osaka|jp)\b|日本|东京|大阪|🇯🇵/, "Japan.png"],
  [/\b(singapore|sg)\b|新加坡|狮城|🇸🇬/, "Singapore.png"],
  [/\b(united states|america|usa?)\b|美国|美國|🇺🇸|🇺🇲/, "United_States.png"],
  [/\b(korea|seoul|kr)\b|韩国|韓國|🇰🇷/, "Korea.png"],
  [/\b(united kingdom|britain|london|uk|gb)\b|英国|英國|🇬🇧/, "United_Kingdom.png"],
  [/\b(germany|frankfurt|de)\b|德国|德國|🇩🇪/, "Germany.png"],
  [/\b(france|paris|fr)\b|法国|法國|🇫🇷/, "France.png"],
  [/\b(canada|ca)\b|加拿大|🇨🇦/, "Canada.png"],
  [/\b(australia|sydney|au)\b|澳大利亚|澳洲|🇦🇺/, "Australia.png"],
  [/\b(russia|ru)\b|俄罗斯|俄羅斯|🇷🇺/, "Russia.png"],
  [/\bindia\b|印度|🇮🇳/, "India.png"],
  [/\b(turkey|tr)\b|土耳其|🇹🇷/, "Turkey.png"],
  [/\bmalaysia\b|马来西亚|馬來西亞|🇲🇾/, "Malaysia.png"],
  [/\b(thailand|th)\b|泰国|泰國|🇹🇭/, "Thailand.png"],
  [/\bphilippines\b|菲律宾|菲律賓|🇵🇭/, "Philippines.png"],
  [/\bbrazil\b|巴西|🇧🇷/, "Brazil.png"],
  [/\bargentina\b|阿根廷|🇦🇷/, "Argentina.png"],
  [/\bfinland\b|芬兰|🇫🇮/, "Finland.png"],
  [/\bukraine\b|乌克兰|🇺🇦/, "Ukraine.png"],
  [/\b(macao|macau)\b|澳门|澳門|🇲🇴/, "Macao.png"],
  [/\b(china|cn)\b|中国|中國|🇨🇳/, "China.png"],
  [/\b(europe|eu)\b|欧洲|歐洲|🇪🇺/, "Europe_Map.png"],
  [/\basia\b|亚洲|亞洲/, "Asia_Map.png"],
  [/美洲/, "America_Map.png"],
  [/\boceania\b|大洋洲/, "Oceania_Map.png"],
  [/\bafrica\b|非洲/, "Africa_Map.png"],
];

function qureFile(name: string, kind: GroupKind) {
  if (name.startsWith("🏠 Home (")) return "WiFi.png";
  const file = exact.get(name);
  if (file) return file;
  const lower = name.toLowerCase();
  for (const rules of kind === "region" ? [regions, services] : [services, regions]) {
    for (const [pattern, filename] of rules) {
      if (pattern.test(lower)) return filename;
    }
  }
  return kind === "region" ? "World_Map.png" : "";
}

export function groupOverride(name: string, cfg?: GroupIconsConfig) {
  const overrides = cfg?.system_overrides;
  return overrides && Object.prototype.hasOwnProperty.call(overrides, name) ? overrides[name] : "";
}

export function resolveGroupIcon(name: string, kind: GroupKind, explicit?: string, cfg?: GroupIconsConfig) {
  for (const value of [explicit, groupOverride(name, cfg)]) {
    if (value != null && value !== "") return validateGroupIconUrl(value) ? value : "";
  }
  if (cfg?.auto_match !== true || (cfg.preset !== undefined && cfg.preset !== "" && cfg.preset !== "qure")) return "";
  const base = cfg.base_url === undefined || cfg.base_url === "" ? defaultQureBaseUrl : cfg.base_url;
  if (!validateGroupIconBaseUrl(base)) return "";
  const file = qureFile(name, kind);
  if (!file) return "";
  const url = base.replace(/\/+$/, "") + "/" + file;
  return validateGroupIconUrl(url) ? url : "";
}

export function cleanGroupIcons(policy: PolicyDocument): PolicyDocument {
  function clean<T extends { icon?: string }>(group: T) {
    if (!("icon" in group)) return group;
    const copy = { ...group };
    if (!group.icon) delete copy.icon;
    else if (iconDisabled(group.icon)) copy.icon = "none";
    return copy;
  }
  const next = {
    ...policy,
    scenes: policy.scenes.map(clean),
    regions: { ...policy.regions, list: policy.regions.list.map(clean) },
  };
  const cfg = { ...policy.group_icons };
  if (!cfg.auto_match) delete cfg.auto_match;
  if (!cfg.preset) delete cfg.preset;
  if (!cfg.base_url) delete cfg.base_url;
  const entries = Object.entries(cfg.system_overrides || {}).filter(([, value]) => value);
  if (entries.length) {
    cfg.system_overrides = Object.fromEntries(entries.map(([k, v]) => [k, iconDisabled(v) ? "none" : v]));
  } else delete cfg.system_overrides;
  if (Object.keys(cfg).length) next.group_icons = cfg;
  else delete next.group_icons;
  return next;
}
