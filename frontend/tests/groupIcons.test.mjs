import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  applySplitIconPatch,
  cleanGroupIcons,
  defaultClashVergeBaseUrl,
  defaultQureBaseUrl,
  defaultQureFallbackBaseUrl,
  defaultTwemojiBaseUrl,
  effectiveSurgeMode,
  excludeSystemOverrideKey,
  formatGroupDisplayName,
  hasExplicitGroupIcon,
  isGroupIconEmpty,
  mergeSystemOverridesForSave,
  normalizeBaseUrlOnPackSwitch,
  normalizePastedGroupIcon,
  parseSurgeGroupIcon,
  resolveGroupIcon,
  resolveGroupIconDetailed,
  resolveGroupIconForTarget,
  seedSplitFromScalar,
  stripLeadingGroupEmoji,
  surgeB1Icons8Url,
  systemGroups,
  trimTrailingSlashes,
  twemojiCodepoints,
  twemojiUrl,
  validateGroupIconBaseUrl,
  validateGroupIconPreset,
  validateGroupIconSpec,
  validateGroupIconSurgeMode,
  validateGroupIconUrl,
  validateGroupIconValue,
  validateGroupIconValueFor,
  validatePresetGroupIcon,
  validateSurgeGroupIcon,
} from "../src/utils/groupIcons.ts";
import { PRESET_ICON_CATALOG, searchPresetIcons } from "../src/utils/groupIconCatalog.ts";
import { searchLocalSurgeB1, SURGE_B1_CURATED, surgeB1PreviewUrl } from "../src/utils/surgeIconCatalog.ts";
import { applyRegionPatch, applyScenePatch, buildRegionConfig } from "../src/utils/policyForms.ts";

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
    "EMOJI::\u20e31",
    "EMOJI::\u200d🚀",
    "EMOJI::🚀\u200d",
    "EMOJI::🇭",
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
    resolveGroupIconForTarget("clash", "CustomGroup", "service", "B1::Baby::Fairytale", { clash_b1_icons: true }),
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

  // Built-in system groups preserve original names and keep 0 external requests when auto_match=false, while supporting Surge built-in overrides.
  assert.deepEqual(systemGroups, ["🐸 手动选择", "♻️ 自动选择", "🍃 延迟辅助", "GLOBAL", "🎯 全球直连"]);
  assert.equal(resolveGroupIconForTarget("surge", "🐸 手动选择", "service", "", {}), "");
  assert.equal(resolveGroupIconForTarget("surge", "GLOBAL", "service", "", {}), "");
  assert.equal(resolveGroupIconForTarget("clash", "🐸 手动选择", "service", "", {}), "");
  assert.equal(
    resolveGroupIconForTarget("surge", "🐸 手动选择", "service", "", {
      system_overrides: { "🐸 手动选择": "B1::User Interface::In Progress" },
    }),
    "B1::User Interface::In Progress"
  );
  assert.equal(
    resolveGroupIconForTarget("surge", "🐸 手动选择", "service", "", {
      auto_match: true,
      system_overrides: { "🐸 手动选择": "none" },
    }),
    ""
  );

  // ZWJ Emoji sequences, pasted HTTP icon-url, and invalid override safety.
  assert.equal(validateSurgeGroupIcon("EMOJI::👨‍👩‍👧‍👦"), true);
  assert.equal(
    validateGroupIconValue(normalizePastedGroupIcon(' icon-url="https://cdn.example.test/icon.png" ')),
    true
  );
  assert.equal(resolveGroupIconForTarget("surge", "🐸 手动选择", "service", "bad|value", {}), "");
  assert.equal(resolveGroupIconForTarget("clash", "🐸 手动选择", "service", "bad|value", {}), "");

  // Every curated Surge B1 item preview URL must 1:1 match surgeB1Icons8Url used by Clash export.
  for (const item of SURGE_B1_CURATED) {
    assert.equal(surgeB1Icons8Url(item.value), surgeB1PreviewUrl(item.value), item.value);
  }
});

test("106-item built-in preset catalog is valid and matches Go gateway/pkg/render/icon_catalog.go 1:1", () => {
  assert.equal(PRESET_ICON_CATALOG.length, 106);
  const seen = new Set();
  let clashVergeCount = 0;
  for (const item of PRESET_ICON_CATALOG) {
    assert.match(item.id, /^[a-z0-9-]+$/);
    assert.equal(seen.has(item.id), false, `duplicate id ${item.id}`);
    seen.add(item.id);
    assert.equal(validatePresetGroupIcon(`preset:${item.id}`), true, item.id);
    assert.equal(validateGroupIconValue(`preset:${item.id}`), true, item.id);
    assert.equal(validateSurgeGroupIcon(item.surgeNative), true, item.surgeNative);
    assert.equal(validateSurgeGroupIcon(`EMOJI::${item.emoji}`), true, item.emoji);
    assert.ok(twemojiUrl(item.emoji), `twemojiUrl failed for ${item.id}`);
    assert.ok(item.qure.endsWith(".png"), item.qure);
    if (item.clashVerge) {
      clashVergeCount++;
      assert.ok(item.clashVerge.endsWith(".svg"), item.clashVerge);
    }
  }
  assert.equal(clashVergeCount, 61);
  assert.equal(searchPresetIcons("油管").some((x) => x.id === "youtube"), true);
  assert.equal(searchPresetIcons("日本").some((x) => x.id === "jp"), true);

  // Strict Go <-> TS parity check against gateway/pkg/render/icon_catalog.go.
  const dir = path.dirname(fileURLToPath(import.meta.url));
  const goPath = path.resolve(dir, "../../gateway/pkg/render/icon_catalog.go");
  const goSrc = fs.readFileSync(goPath, "utf8");
  const goEntries = [];
  const entryRe = /\{ID:\s*"([^"]+)",\s*Qure:\s*"([^"]+)",\s*ClashVerge:\s*"([^"]*)",\s*SurgeNative:\s*"([^"]+)",\s*Emoji:\s*"([^"]+)"\}/g;
  for (const m of goSrc.matchAll(entryRe)) {
    goEntries.push({
      id: m[1],
      qure: m[2],
      clashVerge: m[3],
      surgeNative: m[4],
      emoji: m[5],
    });
  }
  assert.equal(goEntries.length, PRESET_ICON_CATALOG.length, "Go/TS catalog count mismatch");
  for (let i = 0; i < goEntries.length; i++) {
    const ts = PRESET_ICON_CATALOG[i];
    assert.deepEqual(
      { id: ts.id, qure: ts.qure, clashVerge: ts.clashVerge, surgeNative: ts.surgeNative, emoji: ts.emoji },
      goEntries[i],
      `Go/TS catalog entry mismatch at index ${i}`
    );
  }
});

test("Twemoji deterministic codepoint conversion matches jdecked/twemoji@v17.0.3 across all edge categories", () => {
  const cases = [
    ["🇯🇵", "1f1ef-1f1f5"],
    ["🇭🇰", "1f1ed-1f1f0"],
    ["🇺🇸", "1f1fa-1f1f8"],
    ["🇺🇲", "1f1fa-1f1f2"],
    ["🇪🇺", "1f1ea-1f1fa"],
    ["♻️", "267b"],
    ["🛡️", "1f6e1"],
    ["⬇️", "2b07"],
    ["❤️", "2764"],
    ["🎯", "1f3af"],
    ["🚀", "1f680"],
    ["⚡", "26a1"],
    ["🀄", "1f004"],
    ["🆘", "1f198"],
    ["©️", "a9"],
    ["1️⃣", "31-20e3"],
    ["#️⃣", "23-20e3"],
    ["👨‍💻", "1f468-200d-1f4bb"],
    ["👨‍👩‍👧‍👦", "1f468-200d-1f469-200d-1f467-200d-1f466"],
    ["🏳️‍🌈", "1f3f3-fe0f-200d-1f308"],
    ["❤️‍🔥", "2764-fe0f-200d-1f525"],
    ["🕵️‍♀️", "1f575-fe0f-200d-2640-fe0f"],
    ["🏴‍☠️", "1f3f4-200d-2620-fe0f"],
    ["👍🏽", "1f44d-1f3fd"],
    ["🏴󠁧󠁢󠁥󠁮󠁧󠁿", "1f3f4-e0067-e0062-e0065-e006e-e0067-e007f"],
    ["🏴󠁧󠁢󠁳󠁣󠁴󠁿", "1f3f4-e0067-e0062-e0073-e0063-e0074-e007f"],
    ["❤\ufe0e", "2764"],
  ];
  for (const [emoji, cp] of cases) {
    assert.equal(twemojiCodepoints(emoji), cp, emoji);
    assert.equal(twemojiUrl(emoji), `${defaultTwemojiBaseUrl}/${cp}.png`, emoji);
  }
  assert.equal(twemojiUrl("🇯🇵", "https://tw.example.test///"), "https://tw.example.test/1f1ef-1f1f5.png");
  assert.equal(twemojiUrl("plain"), "");
  assert.equal(twemojiUrl("🇯🇵", "https://tw.example.test?v=1"), "");
});

test("unified resolution truth table (18 rows), effectiveSurgeMode, validators, and split-object cleanup", () => {
  // Validators
  for (const p of ["", "qure", "clash-verge"]) assert.equal(validateGroupIconPreset(p), true);
  assert.equal(validateGroupIconPreset("other"), false);
  for (const m of ["", "image", "native"]) assert.equal(validateGroupIconSurgeMode(m), true);
  assert.equal(validateGroupIconSurgeMode("svg"), false);
  assert.equal(validateGroupIconValueFor("surge", "SF::sparkles"), true);
  assert.equal(validateGroupIconValueFor("surge", "B1::Arrows::Chevron"), true);
  assert.equal(validateGroupIconValueFor("clash", "EMOJI::🇯🇵"), true);
  assert.equal(validateGroupIconValueFor("clash", "preset:ai"), true);
  assert.equal(validateGroupIconValueFor("clash", "SF::sparkles"), false);
  assert.equal(validateGroupIconValueFor("clash", "B1::Arrows::Chevron"), false);
  assert.equal(validateGroupIconSpec({ surge: "SF::sparkles", clash: "preset:ai" }), true);
  assert.equal(validateGroupIconSpec({}), true);
  assert.equal(validateGroupIconSpec({ clash: "SF::sparkles" }), false);
  assert.equal(validateGroupIconSpec({ clash: "B1::Arrows::Chevron" }), false);
  assert.equal(validateGroupIconSpec({ surge: "SF::sparkles", extra: "none" }), false);
  assert.equal(normalizePastedGroupIcon("  PRESET:YouTube "), "preset:youtube");

  // effectiveSurgeMode all 6 combinations
  assert.deepEqual(effectiveSurgeMode({ surge_mode: "native", auto_match: true, preset: "qure" }), { mode: "native", ok: true });
  assert.deepEqual(effectiveSurgeMode({ surge_mode: "image", preset: "qure" }), { mode: "image", ok: true });
  assert.deepEqual(effectiveSurgeMode({ surge_mode: "image", preset: "clash-verge" }), { mode: "image", ok: true });
  assert.deepEqual(effectiveSurgeMode({ auto_match: true, preset: "qure" }), { mode: "image", ok: true });
  assert.deepEqual(effectiveSurgeMode({ auto_match: false }), { mode: "native", ok: true });
  assert.deepEqual(effectiveSurgeMode({ auto_match: true, preset: "clash-verge" }), { mode: "native", ok: true });

  // All 18 rows of Blueprint Section 4.2 Truth Table
  const rows = [
    [1, "YouTube", "service", "", {}, "", "none", "", "none"],
    [2, "YouTube", "service", "none", { auto_match: true }, "", "disabled", "", "disabled"],
    [3, "YouTube", "service", "", { auto_match: true }, `${defaultQureBaseUrl}/YouTube.png`, "auto-qure", `${defaultQureBaseUrl}/YouTube.png`, "auto-qure"],
    [4, "Custom", "service", "preset:youtube", {}, "B1::Logos::YouTube", "preset-native", `${defaultQureBaseUrl}/YouTube.png`, "preset-image"],
    [5, "Custom", "service", "preset:youtube", { surge_mode: "native", preset: "clash-verge" }, "B1::Logos::YouTube", "preset-native", `${defaultClashVergeBaseUrl}/youtube.svg`, "preset-image"],
    [6, "Custom", "service", "preset:youtube", { surge_mode: "image", preset: "qure", base_url: "https://m.test" }, "https://m.test/YouTube.png", "preset-image", "https://m.test/YouTube.png", "preset-image"],
    [7, "Custom", "service", "preset:emby", { preset: "clash-verge", surge_mode: "image", base_url: "https://cv.test" }, `${defaultQureFallbackBaseUrl}/Emby.png`, "preset-image", `${defaultQureFallbackBaseUrl}/Emby.png`, "preset-image"],
    [8, "日本", "region", "EMOJI::🇯🇵", { auto_match: false }, "EMOJI::🇯🇵", "surge-native", `${defaultTwemojiBaseUrl}/1f1ef-1f1f5.png`, "emoji-twemoji"],
    [9, "日本", "region", "EMOJI::🇯🇵", { auto_match: true, preset: "qure", base_url: "https://q.test" }, "EMOJI::🇯🇵", "surge-native", "https://q.test/Japan.png", "emoji-qure"],
    [10, "日本", "region", "EMOJI::🇯🇵", { auto_match: true, preset: "clash-verge" }, "EMOJI::🇯🇵", "surge-native", `${defaultClashVergeBaseUrl}/flags/jp.svg`, "emoji-clash-verge"],
    [11, "其他地区", "region", "EMOJI::🦄", { auto_match: true, preset: "qure" }, "EMOJI::🦄", "surge-native", `${defaultTwemojiBaseUrl}/1f984.png`, "emoji-twemoji"],
    [12, "日本", "region", "EMOJI::🇯🇵", { auto_match: true, emoji_base_url: "https://tw.test" }, "EMOJI::🇯🇵", "surge-native", "https://tw.test/1f1ef-1f1f5.png", "emoji-twemoji"],
    [13, "Custom", "service", "SF::sparkles", { auto_match: false }, "SF::sparkles", "surge-native", "", "none"],
    [14, "AI", "service", "SF::sparkles", { auto_match: true }, "SF::sparkles", "surge-native", `${defaultQureBaseUrl}/AI.png`, "auto-qure"],
    [15, "AI", "service", { surge: "SF::sparkles" }, { auto_match: true }, "SF::sparkles", "surge-native", `${defaultQureBaseUrl}/AI.png`, "auto-qure"],
    [16, "AI", "service", { surge: "SF::sparkles", clash: "none" }, { auto_match: true }, "SF::sparkles", "surge-native", "", "disabled"],
    [17, "Custom", "service", { clash: "EMOJI::🇯🇵" }, { auto_match: false }, "", "none", `${defaultTwemojiBaseUrl}/1f1ef-1f1f5.png`, "emoji-twemoji"],
    [18, "YouTube", "service", "preset:unknown", { auto_match: true }, "", "none", "", "none"],
  ];

  for (const [id, name, kind, explicit, cfg, wantS, wantSSrc, wantC, wantCSrc] of rows) {
    const s = resolveGroupIconDetailed("surge", name, kind, explicit, cfg);
    const c = resolveGroupIconDetailed("clash", name, kind, explicit, cfg);
    assert.equal(s.value, wantS, `row #${id} surge value`);
    assert.equal(s.source, wantSSrc, `row #${id} surge source`);
    assert.equal(c.value, wantC, `row #${id} clash value`);
    assert.equal(c.source, wantCSrc, `row #${id} clash source`);
  }

  // Row #7 fallbackPack assertion
  const row7Clash = resolveGroupIconDetailed("clash", "Custom", "service", "preset:emby", {
    preset: "clash-verge",
    surge_mode: "image",
    base_url: "https://cv.test",
  });
  assert.equal(row7Clash.fallbackPack, "qure");

  // Split object emptiness, policyForms, and cleanGroupIcons
  assert.equal(isGroupIconEmpty(undefined), true);
  assert.equal(isGroupIconEmpty(""), true);
  assert.equal(isGroupIconEmpty({}), true);
  assert.equal(isGroupIconEmpty({ surge: "", clash: "" }), true);
  assert.equal(hasExplicitGroupIcon({ surge: "SF::sparkles" }), true);
  assert.equal(hasExplicitGroupIcon({}), false);

  const splitIcon = { surge: "SF::sparkles", clash: "preset:ai" };
  assert.deepEqual(applyScenePatch({ name: "AI", options: ["DIRECT"] }, { icon: splitIcon }), {
    name: "AI",
    options: ["DIRECT"],
    icon: splitIcon,
  });
  assert.deepEqual(applyScenePatch({ name: "AI", options: ["DIRECT"], icon: splitIcon }, { icon: {} }), {
    name: "AI",
    options: ["DIRECT"],
  });

  const policy = {
    regions: { list: [{ name: "JP", filter: "JP", icon: { surge: "", clash: "" } }] },
    scenes: [
      { name: "AI", options: ["JP"], icon: { surge: "SF::sparkles", clash: "NoNe" } },
      { name: "Media", options: ["JP"], icon: { surge: "preset:youtube", clash: "" } },
    ],
    group_icons: {
      auto_match: false,
      preset: "clash-verge",
      surge_mode: "",
      emoji_base_url: "",
      system_overrides: {
        GLOBAL: { surge: "SF::globe", clash: "NONE" },
        "🐸 手动选择": { surge: "", clash: "" },
      },
    },
  };
  const cleaned = cleanGroupIcons(policy);
  assert.equal("icon" in cleaned.regions.list[0], false);
  assert.deepEqual(cleaned.scenes[0].icon, { surge: "SF::sparkles", clash: "none" });
  assert.deepEqual(cleaned.scenes[1].icon, { surge: "preset:youtube" });
  assert.deepEqual(cleaned.group_icons, {
    preset: "clash-verge",
    system_overrides: {
      GLOBAL: { surge: "SF::globe", clash: "none" },
    },
  });
  // Input must not be mutated
  assert.equal(policy.scenes[0].icon.clash, "NoNe");
});

test("R1 fixes: split scalar seeding (P1-1), non-system override merge (P1-2), system preview isolation (P2-2), and trailing-slash pack switch (P2-3)", () => {
  // P1-1: Editing Clash from SF:: or B1:: scalar preserves Surge and never leaks SF/B1 into Clash.
  assert.deepEqual(seedSplitFromScalar("SF::sparkles"), { surge: "SF::sparkles" });
  assert.deepEqual(seedSplitFromScalar("B1::Logos::YouTube"), { surge: "B1::Logos::YouTube" });
  assert.deepEqual(seedSplitFromScalar("preset:youtube"), { surge: "preset:youtube", clash: "preset:youtube" });
  assert.deepEqual(applySplitIconPatch("SF::sparkles", { clash: "preset:ai" }), {
    surge: "SF::sparkles",
    clash: "preset:ai",
  });
  assert.deepEqual(applySplitIconPatch("B1::Logos::YouTube", { clash: "preset:youtube" }), {
    surge: "B1::Logos::YouTube",
    clash: "preset:youtube",
  });
  assert.deepEqual(applySplitIconPatch("SF::sparkles", { surge: "SF::globe" }), {
    surge: "SF::globe",
  });
  assert.deepEqual(applySplitIconPatch("preset:youtube", { surge: "SF::play.rectangle" }), {
    surge: "SF::play.rectangle",
    clash: "preset:youtube",
  });
  assert.deepEqual(applySplitIconPatch({ surge: "SF::sparkles", clash: "preset:ai" }, { clash: "" }), {
    surge: "SF::sparkles",
  });
  assert.deepEqual(applySplitIconPatch({ surge: "SF::sparkles" }, { surge: "" }), {});

  // P1-2: Unsaved GroupIconsCard draft preserves newly renamed non-system overrides from latest policy on save & reset.
  const staleDraftOverrides = {
    "🧠 AI": { surge: "SF::bolt", clash: "preset:ai" },
    GLOBAL: "preset:global",
  };
  const latestAfterRename = {
    AI: { surge: "SF::bolt", clash: "preset:ai" },
    GLOBAL: "preset:global",
  };
  assert.deepEqual(mergeSystemOverridesForSave(latestAfterRename, staleDraftOverrides), {
    AI: { surge: "SF::bolt", clash: "preset:ai" },
    GLOBAL: "preset:global",
  });
  // Reset clears the 5 system groups while still keeping latest renamed non-system overrides.
  assert.deepEqual(mergeSystemOverridesForSave(latestAfterRename, {}), {
    AI: { surge: "SF::bolt", clash: "preset:ai" },
  });

  // P2-2: Excluding currently edited system group prevents stale override from leaking into cleared modal preview.
  const sysCfg = {
    auto_match: false,
    system_overrides: {
      GLOBAL: { surge: "SF::globe", clash: "preset:global" },
      "🐸 手动选择": "preset:manual",
    },
  };
  const previewCfg = excludeSystemOverrideKey(sysCfg, "GLOBAL");
  assert.equal(resolveGroupIconForTarget("clash", "GLOBAL", "service", { surge: "SF::globe" }, previewCfg), "");
  assert.equal(resolveGroupIconForTarget("surge", "GLOBAL", "service", "", previewCfg), "");
  assert.equal(resolveGroupIconForTarget("clash", "GLOBAL", "service", "", previewCfg), "");
  assert.equal(resolveGroupIconForTarget("surge", "🐸 手动选择", "service", "", previewCfg), "B1::User Interface::In Progress");

  // P2-3: Trailing slashes on built-in mirrors are trimmed before matching on pack switch.
  assert.equal(trimTrailingSlashes(`${defaultQureFallbackBaseUrl}///`), defaultQureFallbackBaseUrl);
  assert.equal(normalizeBaseUrlOnPackSwitch(`${defaultQureFallbackBaseUrl}/`, "clash-verge"), "");
  assert.equal(normalizeBaseUrlOnPackSwitch(`${defaultQureBaseUrl}///`, "clash-verge"), "");
  assert.equal(normalizeBaseUrlOnPackSwitch(`${defaultClashVergeBaseUrl}/`, "qure"), "");
  assert.equal(
    normalizeBaseUrlOnPackSwitch("https://custom.mirror.example.test/icons/", "clash-verge"),
    "https://custom.mirror.example.test/icons/"
  );
});

test("stripLeadingGroupEmoji, formatGroupDisplayName and cleanGroupIcons strip_emoji parity with Go", () => {
  const cases = [
    ["🐸 手动选择", "手动选择"],
    ["♻️ 自动选择", "自动选择"],
    ["🍃 延迟辅助", "延迟辅助"],
    ["🎯 全球直连", "全球直连"],
    ["GLOBAL", "GLOBAL"],
    ["🚀 默认代理", "默认代理"],
    ["🇭🇰 香港", "香港"],
    ["🇭🇰香港", "香港"],
    ["🇭🇰🔥 热门香港", "热门香港"],
    ["👨‍💻 开发者", "开发者"],
    ["1️⃣ 专线", "专线"],
    ["🏴󠁧󠁢󠁥󠁮󠁧󠁿 英格兰", "英格兰"],
    ["©️ 版权专线", "版权专线"],
    ["© 文本版权", "© 文本版权"],
    ["⌀ Servers", "⌀ Servers"],
    ["⌘ Mac", "⌘ Mac"],
    ["★ VIP", "★ VIP"],
    ["\u{1F6D8} Unassigned", "\u{1F6D8} Unassigned"],
    ["🐸\uFEFF手动选择", "\uFEFF手动选择"],
    ["5G 专线", "5G 专线"],
    ["123 节点", "123 节点"],
    ["🇭🇰", "🇭🇰"],
    ["♻️   ", "♻️   "],
    ["", ""],
  ];
  for (const [input, expected] of cases) {
    assert.equal(stripLeadingGroupEmoji(input), expected, `stripLeadingGroupEmoji(${JSON.stringify(input)})`);
  }
  for (const item of PRESET_ICON_CATALOG) {
    assert.equal(stripLeadingGroupEmoji(`${item.emoji} 测试`), "测试", `preset emoji ${item.id}: ${item.emoji}`);
  }
  assert.equal(formatGroupDisplayName("🐸 手动选择", true, true), "手动选择");
  assert.equal(formatGroupDisplayName("🐸 手动选择", true, false), "🐸 手动选择");
  assert.equal(formatGroupDisplayName("🐸 手动选择", true), "🐸 手动选择");
  assert.equal(formatGroupDisplayName("🐸 手动选择", false, true), "🐸 手动选择");

  const basePolicy = {
    version: 1,
    regions: { list: [] },
    scenes: [{ name: "默认代理", options: ["DIRECT"] }],
    routes: [],
    final: "默认代理",
  };
  const kept = cleanGroupIcons({ ...basePolicy, group_icons: { strip_emoji: true } });
  assert.deepEqual(kept.group_icons, { strip_emoji: true });
  const dropped = cleanGroupIcons({ ...basePolicy, group_icons: { strip_emoji: false } });
  assert.equal(dropped.group_icons, undefined);
});
