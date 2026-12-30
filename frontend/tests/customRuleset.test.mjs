import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  deriveClashUrlFromSingbox,
  formatCustomRuleSearchText,
  formatCustomRuleTooltip,
  getSafeExternalHref,
  isValidCustomRulesetUrl,
  shortenCustomRuleUrl,
  suggestCustomRuleTag,
  summarizeCustomRuleUrls,
  validateAndBuildCustomConfig,
} from "../src/utils/customRuleset.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test("summarizeCustomRuleUrls aggregates same-repo stems, handles malformed percent and root URLs safely", () => {
  // 三端均来自同一仓库且同文件基名
  assert.equal(
    summarizeCustomRuleUrls({
      urls: {
        singbox: "https://raw.githubusercontent.com/QuixoticHeart/rule-set/refs/heads/ruleset/singbox/version1/apns.srs",
        clash: "https://raw.githubusercontent.com/QuixoticHeart/rule-set/refs/heads/ruleset/egern/apns.yaml",
        surge: "https://raw.githubusercontent.com/QuixoticHeart/rule-set/refs/heads/ruleset/surge/apns.list",
      },
    }),
    "QuixoticHeart/rule-set/…/apns.{srs,yaml,list}",
  );

  // 同仓库 4 段路径但位于不同分支（sing vs meta），无论多扩展名还是单扩展名均应显示 /…/ 省略提示
  assert.equal(
    summarizeCustomRuleUrls({
      urls: {
        singbox: "https://raw.githubusercontent.com/Owner/Repo/sing/apns.srs",
        clash: "https://raw.githubusercontent.com/Owner/Repo/meta/apns.yaml",
      },
    }),
    "sing-box/Clash: Owner/Repo/…/apns.{srs,yaml}",
  );
  assert.equal(
    summarizeCustomRuleUrls({
      urls: {
        clash: "https://raw.githubusercontent.com/Owner/Repo/clash/apns.list",
        surge: "https://raw.githubusercontent.com/Owner/Repo/surge/apns.list",
      },
    }),
    "Clash/Surge: Owner/Repo/…/apns.list",
  );

  // singbox/clash 来自 MetaCubeX，surge 来自个人仓库
  assert.equal(
    summarizeCustomRuleUrls({
      urls: {
        singbox: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/apple-intelligence.srs",
        clash: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/apple-intelligence.yaml",
        surge: "https://raw.githubusercontent.com/Alano-i/Script/refs/heads/main/net/appleai.list",
      },
    }),
    "sing-box/Clash: MetaCubeX/meta-rules-dat/…/apple-intelligence.{srs,yaml} · Surge: Alano-i/Script/…/appleai.list",
  );

  // 含非标准 % 的路径段不应触发 URIError 退化；无路径纯域名根 URL 不应把 .com 误拆成扩展名
  assert.equal(shortenCustomRuleUrl("https://rules.example.org/v1/100%raw/ai.srs"), "rules.example.org/…/ai.srs");
  assert.equal(summarizeCustomRuleUrls({ urls: { singbox: "https://rules.example.com/" } }), "sing-box: rules.example.com");
  assert.equal(summarizeCustomRuleUrls({}), "未配置远程规则链接");
});

test("URL security validation rejects commas, spaces, embedded credentials, and non-HTTP schemes", () => {
  assert.equal(isValidCustomRulesetUrl("javascript:alert(1)"), false);
  assert.equal(isValidCustomRulesetUrl("https://example.org/a b.srs"), false);
  assert.equal(isValidCustomRulesetUrl("https://example.org/a,DIRECT/b.list"), false);
  assert.equal(isValidCustomRulesetUrl("https://user:pass@example.org/a.srs"), false);
  assert.equal(isValidCustomRulesetUrl("https://example.org:65536/a.srs"), false);
  assert.equal(isValidCustomRulesetUrl("https://example.org:0/a.srs"), false);
  assert.equal(getSafeExternalHref("https://example.org/a,DIRECT/b.list"), null);
  assert.equal(getSafeExternalHref(" https://example.org/ok.srs "), "https://example.org/ok.srs");

  const custom = {
    urls: {
      singbox: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/anthropic.srs",
      surge: "https://raw.githubusercontent.com/example/rules/refs/heads/main/net/stream.list",
    },
  };
  assert.equal(
    formatCustomRuleTooltip(custom),
    "sing-box: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/anthropic.srs\nSurge: https://raw.githubusercontent.com/example/rules/refs/heads/main/net/stream.list",
  );
  assert.match(formatCustomRuleSearchText(custom), /example\/rules/);
  assert.equal(
    deriveClashUrlFromSingbox(custom.urls.singbox),
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/anthropic.yaml",
  );
});

test("validateAndBuildCustomConfig enforces required singbox URL, reserved tags, and mrs format sync", () => {
  const existing = [
    { tag: "apple-ai", to: "苹果AI", custom: { urls: { singbox: "https://example.org/a.srs" } } },
    { geosite: "telegram", to: "Telegram" },
  ];

  assert.equal(
    validateAndBuildCustomConfig({ tag: "new-tag", singbox: "  ", clash: "", surge: "" }, existing).ok,
    false,
  );
  assert.equal(
    validateAndBuildCustomConfig({ tag: "apple-ai", singbox: "https://example.org/b.srs", clash: "", surge: "" }, existing).ok,
    false,
  );
  assert.equal(
    validateAndBuildCustomConfig({ tag: "geosite-telegram", singbox: "https://example.org/b.srs", clash: "", surge: "" }, existing).ok,
    false,
  );
  // 系统内置保留 rule_set tag geoip-cn 必须被拦截
  assert.equal(
    validateAndBuildCustomConfig({ tag: "geoip-cn", singbox: "https://example.org/b.srs", clash: "", surge: "" }, existing).ok,
    false,
  );

  // 编辑自身（excludeIndex=0）允许保持原 tag，且即使原规则为 format: "yaml"，将 Clash 改为 .mrs 链接也会强制同步为 format: "mrs"
  const editedMrs = validateAndBuildCustomConfig(
    {
      tag: "apple-ai",
      singbox: "https://example.org/a.srs",
      clash: "https://example.org/a.mrs",
      surge: "",
    },
    existing,
    { excludeIndex: 0, baseCustom: { behavior: "domain", format: "yaml" } },
  );
  assert.equal(editedMrs.ok, true);
  if (editedMrs.ok) {
    assert.deepEqual(editedMrs.custom, {
      behavior: "domain",
      format: "mrs",
      urls: { singbox: "https://example.org/a.srs", clash: "https://example.org/a.mrs" },
    });
  }

  // 从 .mrs 改回 .yaml 时自动移除过期的 format: "mrs"
  const revertedYaml = validateAndBuildCustomConfig(
    {
      tag: "apple-ai",
      singbox: "https://example.org/a.srs",
      clash: "https://example.org/a.yaml",
      surge: "https://example.org/a.list",
    },
    existing,
    { excludeIndex: 0, baseCustom: { behavior: "domain", format: "mrs" } },
  );
  assert.equal(revertedYaml.ok, true);
  if (revertedYaml.ok) {
    assert.deepEqual(revertedYaml.custom, {
      behavior: "domain",
      urls: {
        singbox: "https://example.org/a.srs",
        clash: "https://example.org/a.yaml",
        surge: "https://example.org/a.list",
      },
    });
  }

  assert.equal(suggestCustomRuleTag("https://example.org/apple-ai.srs", existing), "apple-ai-rules");
  assert.equal(suggestCustomRuleTag("https://example.org/", existing), "custom-ruleset");
});

test("RulesWorkbench replaces static custom placeholder and wires custom add & edit branches safely", () => {
  const src = fs.readFileSync(path.resolve(__dirname, "../src/pages/RulesWorkbench.tsx"), "utf8");
  assert.equal(src.includes('"custom remote ruleset"'), false, "static placeholder must be removed");
  assert.equal(src.includes('mode: "new_custom"'), true, "standalone add must support new_custom mode");
  assert.equal(
    src.includes('getRuleKind(editingRoute) === "custom"'),
    true,
    "edit modal must handle custom rules separately from geosite",
  );
  assert.equal(
    src.includes("editingRoute && editIdx !== null") && src.includes("open={Boolean(editingRoute && editDraft)}"),
    true,
    "edit modal open/title/children must all guard against concurrent route removal via editingRoute",
  );
});
