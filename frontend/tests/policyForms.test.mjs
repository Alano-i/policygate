import { test } from "node:test";
import assert from "node:assert/strict";
import {
  applyAutoRegionType,
  applyRegionPatch,
  applyScenePatch,
  buildRegionConfig,
  clientTarget,
  clientTargets,
  compileError,
  deriveEffectiveDnsFinal,
  draftWarning,
  evaluateDnsEnhancementsCardState,
  evaluateEvalFallbackWarning,
  formatEvalFallbackDefaultOption,
  needsEvaluationRepair,
  normalizeAutoRegionType,
  normalizeRegionType,
  normalizeSceneType,
  readDnsForm,
  saveDnsForm,
} from "../src/utils/policyForms.ts";
import { controlTransport, gatewayStepAction, mixedLoopbackPatch, requiresControllerSecret } from "../src/utils/settingsMeta.ts";

test("HTTP probes and writes explicitly clear UDS and reject incomplete endpoints", () => {
  const url = "https://gateway.example.test";
  const socket = "/run/test.sock";
  assert.deepEqual(controlTransport(true, socket, url), { gateway_ctl_socket: "", gateway_ctl_url: url });
  assert.deepEqual(controlTransport(false, socket, url), { gateway_ctl_socket: socket, gateway_ctl_url: "" });
  assert.throws(() => controlTransport(true, socket, ""));
  assert.throws(() => controlTransport(false, "", url));
});

test("optimistic inheritance and explicit overrides survive timeout-only edits", () => {
  for (const dns of [{}, { optimistic: false }, { optimistic: true }, { optimistic: { enabled: false, timeout: "3d" } }]) {
    const form = readDnsForm(dns);
    assert.deepEqual(saveDnsForm(dns, { ...form, timeout: "5s" }), { ...dns, timeout: "5s" });
  }
  assert.deepEqual(saveDnsForm({ optimistic: false }, { ...readDnsForm({}), mode: "inherit" }), {});
});

test("evaluation defaults to a real upstream and retains parameters when disabled", () => {
  const servers = { primary: {}, backup: {} };
  assert.equal(readDnsForm({ servers }).server, "primary");
  assert.equal(readDnsForm({}).server, "");
  const evaluation = { enabled: true, server: "primary", fallback_server: "backup", race: false };
  const dns = { servers, evaluate_cn_fallback: evaluation };
  const saved = saveDnsForm(dns, { ...readDnsForm(dns), evalEnabled: false });
  assert.deepEqual(saved.evaluate_cn_fallback, { ...evaluation, enabled: false });
});

test("HTTP success with compile failure remains an invalid draft", () => {
  assert.equal(compileError({ compile: { ok: false, errors: ["invalid IP"] } }), "invalid IP");
  assert.equal(compileError({ compile: { ok: false, errors: [] } }), draftWarning);
  assert.equal(compileError({ compile: { ok: true } }), "");
});

test("client route targets normalize aliases and preserve unknown names", () => {
  assert.equal(clientTarget("direct"), "DIRECT");
  assert.equal(clientTarget("reject"), "REJECT");
  assert.equal(clientTarget("custom"), "custom");
  assert.deepEqual(clientTargets(["direct", "DIRECT"]), ["DIRECT", "REJECT", "🐸 手动选择", "♻️ 自动选择"]);
});

test("public listeners require an effective secret", () => {
  assert.equal(requiresControllerSecret("0.0.0.0:9095", "", false, false), true);
  assert.equal(requiresControllerSecret("0.0.0.0:9095", "", true, true), true);
  assert.equal(requiresControllerSecret("[::1]:9095", "", false, false), false);
});

test("a deleted evaluation server enables Save and can be repaired without unrelated edits", () => {
  const dns = {
    servers: { primary: {}, backup: {} },
    evaluate_cn_fallback: { enabled: true, server: "removed", fallback_server: "old-backup" },
  };
  const form = readDnsForm(dns);
  assert.equal(form.server, "primary");
  assert.equal(form.fallback, "old-backup");
  assert.equal(needsEvaluationRepair(dns, form.evalEnabled, form.server), true);
  assert.equal(needsEvaluationRepair(dns, false, form.server), false);
  const saved = saveDnsForm(dns, { ...form, fallback: "backup" });
  assert.deepEqual(saved.evaluate_cn_fallback, { enabled: true, server: "primary", fallback_server: "backup" });
  assert.equal(needsEvaluationRepair(saved, true, "primary"), false);
  assert.equal(saveDnsForm(dns, form).evaluate_cn_fallback.server, "primary");
});

test("Mixed listener recovery is explicit and only sends a loopback address", () => {
  assert.deepEqual(mixedLoopbackPatch(null), {});
  assert.deepEqual(mixedLoopbackPatch(false), {});
  assert.deepEqual(mixedLoopbackPatch(true), { mixed_listen: "127.0.0.1" });
});

test("legacy wizard skips overlay validation without a target or template edits", () => {
  for (const gateway of ["openwrt_momo", "linux_singbox"]) {
    assert.equal(gatewayStepAction(gateway, false, false, false), "skip");
    assert.equal(gatewayStepAction(gateway, false, false, true), "settings");
    assert.equal(gatewayStepAction(gateway, true, false, false), "overlay");
    assert.equal(gatewayStepAction(gateway, false, true, false), "overlay");
  }
  assert.equal(gatewayStepAction("native_gateway", false, false, false), "overlay");
});

test("region group type normalizes aliases and omits default fallback on save", () => {
  assert.equal(normalizeRegionType(undefined), "fallback");
  assert.equal(normalizeRegionType(""), "fallback");
  assert.equal(normalizeRegionType("fallback"), "fallback");
  assert.equal(normalizeRegionType("selector"), "selector");
  assert.equal(normalizeRegionType("select"), "selector");
  assert.equal(normalizeRegionType("urltest"), "urltest");
  assert.equal(normalizeRegionType("url-test"), "urltest");
  assert.equal(normalizeRegionType("smart"), "smart");
  assert.equal(normalizeRegionType(" Smart "), "smart");

  const existing = { name: "🇯🇵 日本", filter: "JP", prefer: "IEPL", url: "http://cp.cloudflare.com/generate_204" };
  const asSelector = applyRegionPatch(existing, { type: "selector" });
  assert.deepEqual(asSelector, { ...existing, type: "selector" });

  const asSmart = applyRegionPatch(existing, { type: "smart" });
  assert.deepEqual(asSmart, { ...existing, type: "smart" });
  assert.deepEqual(buildRegionConfig({ name: " 🇭🇰 香港 ", filter: " HK ", type: "smart" }), {
    name: "🇭🇰 香港",
    filter: "HK",
    type: "smart",
  });

  // Editing unrelated fields preserves existing type without stripping unknown properties.
  assert.deepEqual(applyRegionPatch(asSelector, { filter: "JP|Tokyo" }), {
    ...asSelector,
    filter: "JP|Tokyo",
  });

  // Switching back to default fallback removes the redundant type key while keeping other fields.
  const backToDefault = applyRegionPatch(asSelector, { type: "fallback" });
  assert.equal("type" in backToDefault, false);
  assert.deepEqual(backToDefault, existing);

  assert.deepEqual(buildRegionConfig({ name: " 🇹🇼 台湾 ", filter: " TW ", prefer: "  ", type: "fallback" }), {
    name: "🇹🇼 台湾",
    filter: "TW",
  });
  assert.deepEqual(buildRegionConfig({ name: " 🇯🇵 日本 ", filter: " JP ", prefer: " CN2 ", type: "selector" }), {
    name: "🇯🇵 日本",
    filter: "JP",
    prefer: "CN2",
    type: "selector",
  });
});

test("DNS enhancements card auto-expands and shows fallback summary on 1.12 when evaluate_cn_fallback is enabled", () => {
  const base = {
    loadingCaps: false,
    evalConfiguredInPolicy: true,
    evalEnabled: true,
    optSupported: false,
    optConfiguredInPolicy: false,
    optEnabled: false,
    timeoutSupported: false,
    timeoutConfiguredInPolicy: false,
    dnsTimeout: "",
    hasCacheConflict: false,
    hasUnsavedChanges: false,
    hasErrors: false,
  };

  // sing-box 1.12.x: unsupported evaluate_cn_fallback must auto-expand and warn if manually collapsed.
  const v112 = evaluateDnsEnhancementsCardState({ ...base, evalSupported: false });
  assert.equal(v112.evalDowngraded, true);
  assert.equal(v112.defaultCardOpen, true);
  assert.equal(v112.collapsedSummaryWarning, true);
  assert.equal(v112.collapsedSummaryText, "RealIP 防污染：当前内核不支持，已回退");

  // sing-box 1.14+: supported evaluate_cn_fallback stays cleanly collapsed with active summary.
  const v114 = evaluateDnsEnhancementsCardState({
    ...base,
    evalSupported: true,
    optSupported: true,
    timeoutSupported: true,
  });
  assert.equal(v114.evalDowngraded, false);
  assert.equal(v114.defaultCardOpen, false);
  assert.equal(v114.collapsedSummaryWarning, false);
  assert.equal(v114.collapsedSummaryText, "RealIP 防污染已开");
});

test("scene group types default to selector and omit default fields cleanly", () => {
  assert.equal(normalizeSceneType(undefined), "selector");
  assert.equal(normalizeSceneType("select"), "selector");
  assert.equal(normalizeSceneType("url-test"), "urltest");
  assert.equal(normalizeSceneType("fallback"), "fallback");

  const base = { name: "YouTube", options: ["香港", "新加坡"] };
  const withUrlTest = applyScenePatch(base, { type: "urltest", note: "  流媒体分流  " });
  assert.deepEqual(withUrlTest, {
    name: "YouTube",
    options: ["香港", "新加坡"],
    type: "urltest",
    note: "流媒体分流",
  });

  const backToSelector = applyScenePatch(withUrlTest, { type: "selector", note: "   " });
  assert.deepEqual(backToSelector, {
    name: "YouTube",
    options: ["香港", "新加坡"],
  });

  // Split object icons are preserved on patch/build and stripped cleanly when emptied.
  const splitIcon = { surge: "SF::sparkles", clash: "preset:ai" };
  const withSplit = applyScenePatch(base, { icon: splitIcon });
  assert.deepEqual(withSplit.icon, splitIcon);
  assert.equal("icon" in applyScenePatch(withSplit, { icon: { surge: "", clash: "" } }), false);
  assert.deepEqual(buildRegionConfig({ name: "日本", filter: "JP", icon: { surge: "EMOJI::🇯🇵", clash: "preset:jp" } }), {
    name: "日本",
    filter: "JP",
    icon: { surge: "EMOJI::🇯🇵", clash: "preset:jp" },
  });
  assert.deepEqual(buildRegionConfig({ name: "日本", filter: "JP", icon: {} }), {
    name: "日本",
    filter: "JP",
  });
});

test("auto region type normalizes smart/urltest and omits default urltest on save", () => {
  assert.equal(normalizeAutoRegionType(undefined), "urltest");
  assert.equal(normalizeAutoRegionType(""), "urltest");
  assert.equal(normalizeAutoRegionType("url-test"), "urltest");
  assert.equal(normalizeAutoRegionType("smart"), "smart");
  assert.equal(normalizeAutoRegionType(" Smart "), "smart");

  const regions = { probe_interval: "60s", list: [] };
  const withSmart = applyAutoRegionType(regions, "smart");
  assert.deepEqual(withSmart, { probe_interval: "60s", list: [], auto_type: "smart" });

  const backToDefault = applyAutoRegionType(withSmart, "urltest");
  assert.equal("auto_type" in backToDefault, false);
  assert.deepEqual(backToDefault, regions);
});

test("deriveEffectiveDnsFinal aligns with backend resolver derivation across explicit and custom tags", () => {
  // Explicit dns.final always takes precedence.
  assert.equal(
    deriveEffectiveDnsFinal({
      final: "foreign",
      servers: {
        local: { type: "udp", server: "192.0.2.53" },
        foreign: { type: "tls", server: "8.8.8.8", detour: "🐸 手动选择" },
      },
    }),
    "foreign"
  );

  // route.default_domain_resolver takes precedence over dns.default_domain_resolver and supports string/object form.
  assert.equal(
    deriveEffectiveDnsFinal(
      {
        default_domain_resolver: "cn_isp",
        servers: {
          cn_isp: { type: "udp", server: "192.0.2.53" },
          route_dns: { type: "udp", server: "198.51.100.53" },
        },
      },
      { default_domain_resolver: { server: "route_dns" } }
    ),
    "route_dns"
  );
  assert.equal(
    deriveEffectiveDnsFinal({
      default_domain_resolver: "cn_isp",
      servers: {
        cn_isp: { type: "udp", server: "192.0.2.53" },
        public: { type: "https", server: "1.1.1.1" },
      },
    }),
    "cn_isp"
  );

  // Priority order: public -> local -> custom bootstrapable direct tags.
  assert.equal(
    deriveEffectiveDnsFinal({
      servers: {
        local: { type: "udp", server: "192.0.2.53" },
        public: { type: "https", server: "1.1.1.1" },
      },
    }),
    "public"
  );
  assert.equal(
    deriveEffectiveDnsFinal({
      servers: {
        local: { type: "udp", server: "192.0.2.53" },
        foreign: { type: "tls", server: "8.8.8.8", detour: "🐸 手动选择" },
      },
    }),
    "local"
  );

  // Custom direct tag + proxy server (no public/local) derives to custom direct tag.
  assert.equal(
    deriveEffectiveDnsFinal({
      servers: {
        foreign: { type: "tls", server: "8.8.8.8", detour: "🐸 手动选择" },
        cn_isp: { type: "udp", server: "192.0.2.53" },
      },
    }),
    "cn_isp"
  );

  // Explicit direct detour constant and chained domain_resolver qualify; fakeip/rcode/unresolvable domain do not.
  assert.equal(
    deriveEffectiveDnsFinal({
      servers: {
        fake: { type: "fakeip" },
        bad_domain: { type: "https", server: "dns.example.test" },
        direct_bootstrap: { type: "udp", server: "192.0.2.53", detour: "🎯 全球直连" },
      },
    }),
    "direct_bootstrap"
  );
  assert.equal(
    deriveEffectiveDnsFinal({
      servers: {
        doh_cn: { type: "https", server: "dns.example.test", domain_resolver: "seed_ip" },
        seed_ip: { type: "udp", server: "192.0.2.53" },
      },
    }),
    "doh_cn"
  );

  // Single-server fallback when no bootstrapable server exists.
  assert.equal(
    deriveEffectiveDnsFinal({
      servers: {
        only_proxy: { type: "tls", server: "8.8.8.8", detour: "🐸 手动选择" },
      },
    }),
    "only_proxy"
  );
});

test("evaluate_cn_fallback default option and self-fallback warning match derived dns.final", () => {
  assert.equal(formatEvalFallbackDefaultOption("foreign"), "默认沿用 dns.final (foreign)");
  assert.equal(formatEvalFallbackDefaultOption("  "), "自动推导（建议显式指定）");
  assert.equal(formatEvalFallbackDefaultOption(undefined), "自动推导（建议显式指定）");
  assert.equal(formatEvalFallbackDefaultOption(undefined).includes("public"), false);

  const localAndPublic = {
    servers: {
      local: { type: "udp", server: "192.0.2.53" },
      public: { type: "https", server: "1.1.1.1" },
    },
  };
  const localAndProxy = {
    servers: {
      local: { type: "udp", server: "192.0.2.53" },
      foreign: { type: "tls", server: "8.8.8.8", detour: "🐸 手动选择" },
    },
  };
  const customDirectAndProxy = {
    servers: {
      cn_isp: { type: "udp", server: "192.0.2.53" },
      foreign: { type: "tls", server: "8.8.8.8", detour: "🐸 手动选择" },
    },
  };

  // Disabled evaluation produces no warning.
  assert.equal(
    evaluateEvalFallbackWarning(false, "local", "local", { ...localAndPublic, final: "local" }).kind,
    null
  );

  // Explicit fallback_server == server warns immediately.
  const sameExplicit = evaluateEvalFallbackWarning(true, "local", "local", {
    ...localAndProxy,
    final: "foreign",
  });
  assert.equal(sameExplicit.kind, "same_server");
  assert.match(sameExplicit.message, /不能与国内评估服务器相同/);

  // Omitted fallback_server with explicit dns.final == server warns immediately.
  const sameExplicitFinal = evaluateEvalFallbackWarning(true, "local", "", {
    ...localAndPublic,
    final: "local",
  });
  assert.equal(sameExplicitFinal.kind, "same_server");
  assert.match(sameExplicitFinal.message, /dns\.final 与国内评估服务器相同/);

  // Omitted fallback_server and omitted dns.final where derived final == evalServer ("local" or custom direct tag)
  // triggers same_server instead of a weak implicit warning.
  const sameDerivedLocal = evaluateEvalFallbackWarning(true, "local", "", localAndProxy);
  assert.equal(sameDerivedLocal.kind, "same_server");
  assert.match(sameDerivedLocal.message, /自动推导默认 DNS 为当前评估服务器（local）/);

  const sameDerivedCustom = evaluateEvalFallbackWarning(true, "cn_isp", "", customDirectAndProxy);
  assert.equal(sameDerivedCustom.kind, "same_server");
  assert.match(sameDerivedCustom.message, /自动推导默认 DNS 为当前评估服务器（cn_isp）/);

  // Route default_domain_resolver pointing to evalServer also triggers same_server when dns.final is omitted.
  const sameViaRouteResolver = evaluateEvalFallbackWarning(
    true,
    "cn_isp",
    "",
    {
      servers: {
        cn_isp: { type: "udp", server: "192.0.2.53" },
        public: { type: "https", server: "1.1.1.1" },
      },
    },
    { default_domain_resolver: "cn_isp" }
  );
  assert.equal(sameViaRouteResolver.kind, "same_server");

  // Double omission where derived final differs ("public" != "local") produces implicit_final naming the derived tag.
  const implicitFinal = evaluateEvalFallbackWarning(true, "local", "", localAndPublic);
  assert.equal(implicitFinal.kind, "implicit_final");
  assert.match(implicitFinal.message, /自动推导为 public/);

  // Double omission when no server can be derived still produces implicit_final.
  const implicitUnknown = evaluateEvalFallbackWarning(true, "local", "", {});
  assert.equal(implicitUnknown.kind, "implicit_final");
  assert.match(implicitUnknown.message, /自动推导/);

  // Distinct explicit fallback_server or distinct explicit dns.final produces no warning.
  assert.equal(evaluateEvalFallbackWarning(true, "local", "foreign", localAndProxy).kind, null);
  assert.equal(
    evaluateEvalFallbackWarning(true, "local", "", { ...localAndProxy, final: "foreign" }).kind,
    null
  );
});
