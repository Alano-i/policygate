import { test } from "node:test";
import assert from "node:assert/strict";
import {
  cleanGroupIcons, defaultQureBaseUrl, defaultSystemGroupIcon, normalizePastedGroupIcon, parseSurgeGroupIcon,
  resolveGroupIcon, resolveGroupIconForTarget, surgeB1Icons8Url, systemGroups,
  validateGroupIconBaseUrl, validateGroupIconUrl, validateGroupIconValue, validateSurgeGroupIcon,
} from "../src/utils/groupIcons.ts";
import { searchLocalSurgeB1, SURGE_B1_CURATED, surgeB1PreviewUrl } from "../src/utils/surgeIconCatalog.ts";
import { applyRegionPatch, buildRegionConfig } from "../src/utils/policyForms.ts";

const base = "https://cdn.example.test/icons";
const custom = base + "/icon.png?v=1&key=two";

test("icon URLs are literal, printable, bounded HTTP(S) addresses with legal hosts and ports", () => {
  for (const value of [custom, base + "/图.png?x=%20", "http://localhost:1", "https://192.0.2.1:65535/a",
    "http://[2001:db8::1]/i", base.padEnd(512, "a")]) {
    assert.equal(validateGroupIconUrl(value), true, value);
    assert.equal(validateGroupIconValue(value), true, value);
  }
  for (const value of [
    ...Array.from(",|\"'\x60\\<>{}^# \r\n\t\x00\x7f\u200b\u2028\u2029\u00a0", (ch) => base + "/a" + ch),
    "javascript:alert(1)", "file:///doc", "ftp://example.test", "data:text/plain,example", "HTTP://example.test",
    "https://", "https://@x", "https://u:p@x", "https://x:", "https://x:0", "https://x:65536", "http://x:+1",
    "https://-a.test", "https://a-.test", "https://a..test", "https://例.test", "https://a.123",
    "http://[192.0.2.1]", "http://2001:db8::1", "https://[fe80::1%25en1]/", "https://a_b.test",
    "http://192.0.2.256", "http://192.0.02.1", "http://" + "a".repeat(64) + ".test",
    base + "/%xy", base + "/?v=%", base + ",hidden=1", base.padEnd(513, "a"), base + "中".repeat(170),
  ]) {
    assert.equal(validateGroupIconUrl(value), false, value);
    assert.equal(validateGroupIconBaseUrl(value), false, value);
    assert.equal(validateGroupIconValue(value), false, value);
  }
  assert.equal(validateGroupIconBaseUrl(base.padEnd(440, "a")), true);
  for (const v of [base.padEnd(441, "a"), custom, base + "?", ""]) assert.equal(validateGroupIconBaseUrl(v), false);
  for (const v of ["", "NoNe"]) {
    assert.equal(validateGroupIconValue(v), true);
    assert.equal(validateGroupIconUrl(v), false);
  }
});

test("Qure filenames, starter groups and precedence match the render cases", () => {
  const cfg = { auto_match: true, base_url: base + "///" };
  for (const [name, kind, file] of [
    ["🚀 默认代理", "service", "Proxy.png"],
    ["🐸 手动选择", "service", "Static.png"],
    ["♻️ 自动选择", "service", "Auto.png"],
    ["🍃 延迟辅助", "service", "Speedtest.png"],
    ["GLOBAL", "service", "Global.png"],
    ["🎯 全球直连", "service", "Direct.png"],
    ["🐠 漏网之鱼", "service", "Final.png"],
    ["🏠 Home", "service", "WiFi.png"],
    ["youtube", "service", "YouTube.png"],
    ["netflix", "service", "Netflix.png"],
    ["disney", "service", "Disney.png"],
    ["tiktok", "service", "TikTok.png"],
    ["spotify", "service", "Spotify.png"],
    ["bilibili", "service", "bilibili.png"],
    ["emby", "service", "Emby.png"],
    ["bahamut", "service", "Bahamut.png"],
    ["港台媒体", "service", "HKMTMedia.png"],
    ["国内媒体", "service", "DomesticMedia.png"],
    ["流媒体", "service", "Streaming.png"],
    ["ai", "service", "AI.png"],
    ["onedrive", "service", "OneDrive.png"],
    ["下载", "service", "Download.png"],
    ["icloud", "service", "iCloud.png"],
    ["apple", "service", "Apple.png"],
    ["漏网之鱼", "service", "Final.png"],
    ["广告", "service", "Advertising.png"],
    ["拦截", "service", "Reject.png"],
    ["telegram", "service", "Telegram.png"],
    ["google", "service", "Google.png"],
    ["github", "service", "GitHub.png"],
    ["microsoft", "service", "Microsoft.png"],
    ["steam", "service", "Steam.png"],
    ["nintendo", "service", "Nintendo.png"],
    ["playstation", "service", "PlayStation.png"],
    ["xbox", "service", "Xbox.png"],
    ["游戏", "service", "Game.png"],
    ["twitter", "service", "Twitter.png"],
    ["discord", "service", "Discord.png"],
    ["instagram", "service", "Instagram.png"],
    ["facebook", "service", "Facebook.png"],
    ["paypal", "service", "PayPal.png"],
    ["scholar", "service", "Scholar.png"],
    ["延迟辅助", "service", "Speedtest.png"],
    ["全球直连", "service", "Direct.png"],
    ["自动选择", "service", "Auto.png"],
    ["手动选择", "service", "Static.png"],
    ["全局", "service", "Global.png"],
    ["默认代理", "service", "Proxy.png"],
    ["回家", "service", "WiFi.png"],
    ["香港", "region", "Hong_Kong.png"],
    ["台湾", "region", "Taiwan.png"],
    ["日本", "region", "Japan.png"],
    ["新加坡", "region", "Singapore.png"],
    ["美国", "region", "United_States.png"],
    ["韩国", "region", "Korea.png"],
    ["英国", "region", "United_Kingdom.png"],
    ["德国", "region", "Germany.png"],
    ["法国", "region", "France.png"],
    ["加拿大", "region", "Canada.png"],
    ["澳大利亚", "region", "Australia.png"],
    ["俄罗斯", "region", "Russia.png"],
    ["印度", "region", "India.png"],
    ["土耳其", "region", "Turkey.png"],
    ["马来西亚", "region", "Malaysia.png"],
    ["泰国", "region", "Thailand.png"],
    ["菲律宾", "region", "Philippines.png"],
    ["巴西", "region", "Brazil.png"],
    ["阿根廷", "region", "Argentina.png"],
    ["芬兰", "region", "Finland.png"],
    ["乌克兰", "region", "Ukraine.png"],
    ["澳门", "region", "Macao.png"],
    ["中国", "region", "China.png"],
    ["欧洲", "region", "Europe_Map.png"],
    ["亚洲", "region", "Asia_Map.png"],
    ["美洲", "region", "America_Map.png"],
    ["大洋洲", "region", "Oceania_Map.png"],
    ["非洲", "region", "Africa_Map.png"],
    ["其他地区", "region", "World_Map.png"],
    ["📺 流媒体", "service", "Streaming.png"],
    ["🧠 AI", "service", "AI.png"],
    ["⬇️ 下载", "service", "Download.png"],
    ["🍏 Apple", "service", "Apple.png"],
    ["🇺🇲 美国", "region", "United_States.png"],
    ["🇺🇸", "region", "United_States.png"],
    ["🇺🇲", "region", "United_States.png"],
    ["🇭🇰 香港", "region", "Hong_Kong.png"],
    ["🇯🇵 日本", "region", "Japan.png"],
    ["🇸🇬 新加坡", "region", "Singapore.png"],
    ["🇹🇼 台湾", "region", "Taiwan.png"],
    ["🏠 Home (Remote)", "overlay", "WiFi.png"],
    ["🏠 Home (US)", "overlay", "WiFi.png"],
    ["hk 日本 netflix", "service", "Netflix.png"],
    ["HK netflix", "region", "Hong_Kong.png"],
    ["disney+", "service", "Disney.png"],
    ["my in mail australia12", "service", ""],
    ["AU", "service", "Australia.png"],
    ["DE FR", "service", "Germany.png"],
    ["🌐", "service", ""],
    ["Streaming", "service", "Streaming.png"],
    ["Final", "service", "Final.png"],
    ["自动测速", "service", "Auto.png"],
  ]) {
    assert.equal(resolveGroupIcon(name, kind, "", cfg), file ? base + "/" + file : "", name);
  }
});

test("only an explicit URL, matching override or opt-in can produce a request", () => {
  for (const name of [...systemGroups, "🚀 默认代理", "🇺🇲 美国", "🏠 Home (Remote)", "unknown"]) {
    assert.equal(resolveGroupIcon(name, "region"), "");
    assert.equal(resolveGroupIcon(name, "service", "", { base_url: base }), "");
  }
  const config = { auto_match: true, system_overrides: { GLOBAL: custom } };
  const resolve = (value, cfg = config) => resolveGroupIcon("GLOBAL", "service", value, cfg);
  assert.equal(resolve("", { auto_match: true }), defaultQureBaseUrl + "/Global.png");
  assert.equal(resolve("", config), custom);
  assert.equal(resolve("", { ...config, auto_match: false }), custom);
  assert.equal(resolve("", { ...config, system_overrides: { GLOBAL: "None" } }), "");
  assert.equal(resolve("NONE"), "");
  assert.equal(resolve(base), base);
  assert.equal(resolve(base + ",hidden=1"), "");
  assert.equal(resolve("", { auto_match: true, base_url: custom }), "");
  assert.equal(resolve("", { auto_match: true, preset: "unknown" }), "");
  assert.equal(resolveGroupIcon("constructor", "region", "", config), defaultQureBaseUrl + "/World_Map.png");
});

test("policy cleanup preserves unrelated settings and overlay overrides without mutating the input", () => {
  const region = { name: "JP", filter: "JP", icon: custom };
  assert.deepEqual(buildRegionConfig(region), region);
  assert.equal(applyRegionPatch(region, { prefer: "test" }).icon, custom);
  assert.deepEqual(applyRegionPatch(region, { icon: "" }), { name: "JP", filter: "JP" });
  const policy = { settings: { block_quic: true }, regions: { list: [region] },
    scenes: [{ name: "Media", options: ["JP"], icon: "" }],
    group_icons: { auto_match: false, preset: "", base_url: "", system_overrides: { GLOBAL: "" } } };
  assert.deepEqual(cleanGroupIcons(policy), { settings: policy.settings, regions: policy.regions, scenes: [{ name: "Media", options: ["JP"] }] });
  policy.group_icons.system_overrides = { GLOBAL: "None", custom };
  policy.scenes[0].icon = "NONE";
  const next = cleanGroupIcons(policy);
  assert.deepEqual(next.group_icons, { system_overrides: { GLOBAL: "none", custom } });
  assert.equal(next.scenes[0].icon, "none");
  assert.equal(policy.scenes[0].icon, "NONE");
});

test("Surge built-in icons (B1 / EMOJI / SF) validate strictly, support catalog search, and resolve per client", () => {
  for (const valid of [
    "B1::Arrows::Chevron",
    "B1::User Interface::In Progress",
    "B1::Security::Smart Home Checked",
    "B1::Folders::Movies Folder(2)",
    "B1::Logos::Apple Logo",
    "EMOJI::🇭🇰",
    "EMOJI::🇨🇳",
    "EMOJI::1️⃣",
    "EMOJI::🀄",
    "EMOJI::🃏",
    "EMOJI::🆘",
    "EMOJI::🏴󠁧󠁢󠁥󠁮󠁧󠁿",
    "SF::globe",
    "SF::paperplane.fill",
  ]) {
    assert.equal(validateSurgeGroupIcon(valid), true, valid);
    assert.equal(validateGroupIconValue(valid), true, valid);
    assert.equal(validateGroupIconUrl(valid), false, valid);
  }

  for (const bad of [
    "b1::Arrows::Chevron",
    "B1::",
    "B1::Arrows::",
    "B1::Arrows::Double  Space",
    "B1::Arrows::Comma,Inject",
    'B1::Arrows::Quote"Inject',
    "EMOJI::plain",
    "EMOJI::中文",
    "EMOJI::\u202e",
    "EMOJI::\u200b",
    "EMOJI::🇭🇰,hidden=1",
    "SF::bad space",
  ]) {
    assert.equal(validateSurgeGroupIcon(bad), false, bad);
    assert.equal(validateGroupIconValue(bad), false, bad);
  }

  assert.equal(
    normalizePastedGroupIcon('  icon-url="B1::Security::Smart Home Checked" '),
    "B1::Security::Smart Home Checked"
  );
  assert.deepEqual(parseSurgeGroupIcon("B1::Maps::America"), {
    kind: "b1",
    category: "Maps",
    name: "America",
    raw: "B1::Maps::America",
  });

  // Catalog integrity & keyword search (English + Chinese).
  for (const item of SURGE_B1_CURATED) {
    assert.equal(validateSurgeGroupIcon(item.value), true, item.value);
    assert.equal(
      surgeB1PreviewUrl(item.value),
      `https://img.icons8.com/fluency/96/${item.slug}.png`,
      item.value
    );
  }
  assert.equal(searchLocalSurgeB1("apple").some((x) => x.value === "B1::Logos::Apple Logo"), true);
  assert.equal(searchLocalSurgeB1("漏网之鱼").some((x) => x.value === "B1::Animals::Clown Fish"), true);

  // Per-client resolution: Surge uses B1:: directly; Clash skips when auto_match=false and falls back to Qure when auto_match=true.
  assert.equal(resolveGroupIconForTarget("surge", "🍏 Apple", "service", "B1::Logos::Apple Logo", {}), "B1::Logos::Apple Logo");
  assert.equal(resolveGroupIconForTarget("clash", "🍏 Apple", "service", "B1::Logos::Apple Logo", {}), "");
  assert.equal(
    resolveGroupIconForTarget("clash", "🍏 Apple", "service", "B1::Logos::Apple Logo", { auto_match: true }),
    defaultQureBaseUrl + "/Apple.png"
  );

  // With clash_b1_icons enabled, Clash reuses the exact Icons8 Fluency URL even for custom groups outside Qure.
  assert.equal(
    resolveGroupIconForTarget("clash", "安安", "service", "B1::Baby::Fairytale", { clash_b1_icons: true }),
    "https://img.icons8.com/fluency/96/fairytale.png"
  );
  assert.equal(
    resolveGroupIconForTarget("clash", "Apple", "service", "B1::Logos::Apple Logo", { auto_match: true, clash_b1_icons: true }),
    "https://img.icons8.com/fluency/96/mac-os.png"
  );
  // Stripping the leading Emoji from a group name still matches Qure in Clash when EMOJI:: is configured.
  assert.equal(
    resolveGroupIconForTarget("clash", "HKZone", "region", "EMOJI::🇭🇰", { auto_match: true }),
    defaultQureBaseUrl + "/Hong_Kong.png"
  );

  // Built-in system groups have clean Emoji-free names, default EMOJI:: icons in Surge, and can be overridden or disabled.
  assert.deepEqual(systemGroups, ["手动选择", "自动选择", "延迟辅助", "GLOBAL", "全球直连"]);
  assert.equal(defaultSystemGroupIcon("手动选择"), "EMOJI::🐸");
  assert.equal(defaultSystemGroupIcon("GLOBAL"), "EMOJI::🌍");
  assert.equal(resolveGroupIconForTarget("surge", "手动选择", "service", "", {}), "EMOJI::🐸");
  assert.equal(resolveGroupIconForTarget("surge", "GLOBAL", "service", "", {}), "EMOJI::🌍");
  assert.equal(resolveGroupIconForTarget("clash", "手动选择", "service", "", {}), "");
  assert.equal(resolveGroupIconForTarget("clash", "GLOBAL", "service", "", {}), "");
  assert.equal(
    resolveGroupIconForTarget("surge", "手动选择", "service", "", {
      system_overrides: { 手动选择: "B1::User Interface::In Progress" },
    }),
    "B1::User Interface::In Progress"
  );
  assert.equal(
    resolveGroupIconForTarget("surge", "手动选择", "service", "", {
      system_overrides: { 手动选择: "none" },
    }),
    ""
  );

  // ZWJ Emoji sequences, pasted HTTP icon-url, legacy Emoji-prefixed system_overrides, and invalid-override Surge defaults.
  assert.equal(validateSurgeGroupIcon("EMOJI::👨‍👩‍👧‍👦"), true);
  assert.equal(
    validateGroupIconValue(normalizePastedGroupIcon(' icon-url="https://cdn.example.test/icon.png" ')),
    true
  );
  assert.equal(
    resolveGroupIcon("手动选择", "service", "", { system_overrides: { "🐸 手动选择": custom } }),
    custom
  );
  assert.equal(
    resolveGroupIconForTarget("surge", "手动选择", "service", "", {
      system_overrides: { "🐸 手动选择": "B1::User Interface::In Progress" },
    }),
    "B1::User Interface::In Progress"
  );
  assert.equal(resolveGroupIconForTarget("surge", "手动选择", "service", "bad|value", {}), "EMOJI::🐸");
  assert.equal(resolveGroupIconForTarget("clash", "手动选择", "service", "bad|value", {}), "");

  // Every curated Surge B1 item preview URL must 1:1 match surgeB1Icons8Url used by Clash export.
  for (const item of SURGE_B1_CURATED) {
    assert.equal(surgeB1Icons8Url(item.value), surgeB1PreviewUrl(item.value), item.value);
  }
});
