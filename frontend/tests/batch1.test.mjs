import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { api, HttpError } from "../src/api/client.ts";
import { canMoveRule, compileError, matchesTestedRoute, readDnsForm, saveDnsForm, visualPolicyReady } from "../src/utils/policyForms.ts";
import { capabilityState, previewKey, requestGate, validLink } from "../src/utils/requestState.ts";
import { dnsFields, dnsPayload, mergeSubmitted, ports, probeRows, secretStatus, unifiFields } from "../src/utils/settingsState.ts";

test("section acknowledgement preserves edits newer than the request and unrelated fields", () => {
  const submitted = { name: " old ", password: "replacement" };
  const current = { ...submitted, name: "edited during request", other: "local" };
  const accepted = { name: "old", password: "", other: "unrelated response" };
  assert.deepEqual(mergeSubmitted(current, submitted, accepted), { name: current.name, password: "", other: "local" });
  assert.equal(current.password, submitted.password);
});

test("wizard and settings preserve custom DNS timeout and UniFi site/TLS when rotating credentials", () => {
  const fields = dnsFields({ url: "https://dns.example.test", username: "user", timeout_seconds: 9 });
  assert.equal(dnsPayload(fields).timeout_seconds, 9);
  assert.equal(dnsPayload({ ...fields, clearPassword: true }).clear_password, true);
  assert.equal(dnsPayload({ ...fields, aghPassword: "replacement" }).timeout_seconds, 9);
  assert.throws(() => dnsPayload({ ...fields, aghTimeout: "" }));
  assert.throws(() => dnsPayload({ ...fields, aghTimeout: "61" }));
  const connection = unifiFields({ url: "https://devices.example.test", site: "test", verify_ssl: true });
  assert.equal(connection.unifiSite, "test");
  assert.equal(connection.unifiVerifySsl, true);
  assert.equal(connection.unifiApiKey, "");
});

test("ports reject missing, fractional, out-of-range and conflicting values before serialization", () => {
  const values = ["7895", "1053", "7890", "localhost:9095"];
  assert.deepEqual(ports(...values), { tproxy_port: 7895, dns_port: 1053, mixed_port: 7890 });
  for (const bad of ["", "0", "65536", "1.5", "2e3", "7890", "9095"]) {
    assert.throws(() => ports(bad, ...values.slice(1)));
  }
  assert.throws(() => ports(...values.slice(0, 3), "localhost"));
  assert.throws(() => probeRows([{ name: "partial", url: " " }]), /第 1 个探针/);
  assert.throws(() => probeRows([{ name: "", url: "https://probe.example.test" }]));
  assert.deepEqual(probeRows([{ name: " ", url: "" }]), []);
  assert.deepEqual([secretStatus("", false, false), secretStatus("", false, false, true),
    secretStatus("", false, true), secretStatus("new", false, true), secretStatus("", true, true)],
    ["未配置", "文件提供", "已保存", "待替换", "待清空"]);
});

test("missing or malformed nested lists require repair without normalizing the persisted policy", () => {
  const valid = { routes: [{ domain: ["example.test"], to: "DIRECT" }], scenes: [], regions: { list: [] } };
  assert.equal(visualPolicyReady(valid), true);
  const broken = [{ routes: undefined }, { routes: [null] }, { routes: [{ to: "a", domain: {} }] },
    { scenes: [{}] }, { scenes: null }, { regions: { list: "bad" } }, { client_routes: {} },
    { client_routes: [{ tag: "x", to: "x", match: { source_hostname: false } }] }];
  for (const patch of broken) {
    const policy = { ...valid, ...patch };
    const before = structuredClone(policy);
    assert.equal(visualPolicyReady(policy), false);
    assert.deepEqual(policy, before);
  }
  assert.ok(compileError({ compile: { ok: false, errors: [] } }));
});

test("table order cannot change under a filter, search or pending save", () => {
  assert.ok(canMoveRule("all", "", false));
  assert.ok(!canMoveRule("all", "example", false));
  assert.ok(!canMoveRule("inline", "", false));
  assert.ok(!canMoveRule("all", "", true));
});

test("whole-document writes never overlap or queue a stale replacement", async t => {
  let finish;
  const mock = t.mock.method(globalThis, "fetch", () => new Promise(resolve => { finish = resolve; }));
  const first = api.savePolicy({ routes: [] });
  await assert.rejects(api.saveRawYaml("routes: []"), /正在保存/);
  assert.equal(mock.mock.callCount(), 1);
  finish(Response.json({ compile: { ok: false, errors: ["invalid"] } }));
  assert.equal(compileError(await first), "invalid");
  mock.mock.mockImplementation(async () => Response.json({ compile: { ok: true } }));
  assert.equal(compileError(await api.saveRawYaml("routes: []")), "");
});

test("each effective preview input invalidates a previous validation", () => {
  const key = previewKey(1, "live", 2, false, true);
  for (const args of [[2, "live", 2, false, true], [1, "other", 2, false, true], [1, "live", 3, false, true],
    [1, "live", 2, true, true], [1, "live", 2, false, false]]) assert.notEqual(previewKey(...args), key);
});

test("downgraded MAC input stays editable after clearing, while an empty hostname remains locked", () => {
  const saved = { mac: ["02:00:00:00:00:01"], hostname: [] };
  const initial = { mac: Boolean(saved.mac.length), host: Boolean(saved.hostname.length) };
  saved.mac.length = 0;
  assert.equal(capabilityState(false, initial.mac), "configured");
  assert.equal(capabilityState(false, initial.host), "locked");
  assert.equal(capabilityState(undefined, initial.host), "unknown");
  assert.equal(capabilityState(true, initial.host), "supported");
  const dns = { servers: { local: {}, backup: {} }, evaluate_cn_fallback: { enabled: false, server: "local" } };
  const result = saveDnsForm(dns, { ...readDnsForm(dns), server: "backup" });
  assert.deepEqual(result.evaluate_cn_fallback, { enabled: false, server: "backup" });
});

test("latest request wins even after a return to the original key, and hiding cancels reveal", () => {
  const gate = requestGate();
  const old = gate.begin("7d");
  const next = gate.begin("30d");
  assert.equal(old.current(), false);
  assert.equal(old.signal.aborted, true);
  assert.equal(next.current(), true);
  gate.begin("7d");
  assert.equal(old.current(), false);
  const reveal = gate.begin("reveal");
  gate.cancel();
  assert.equal(reveal.current(), false);
  assert.equal(reveal.signal.aborted, true);
});

test("plain text 503 and JSON 422 keep status and read the body once", async t => {
  const response = new Response(" service\nunavailable ", { status: 503 });
  const read = t.mock.method(response, "text");
  const mock = t.mock.method(globalThis, "fetch", async () => response);
  await assert.rejects(api.getTrafficLeaks("7d"), e => e instanceof HttpError && e.status === 503 && e.message === "HTTP 503 · service unavailable");
  assert.equal(read.mock.callCount(), 1);
  mock.mock.mockImplementation(async () => Response.json({ detail: [{ msg: "invalid" }] }, { status: 422 }));
  await assert.rejects(api.rollbackHistory("old", true), e => e.status === 422 && e.message.includes("invalid"));
  assert.ok(new HttpError(500, "x".repeat(400)).message.length <= 255);
});

test("masked and placeholder subscription URLs are never copyable", () => {
  const base = "https://panel.example.test";
  for (const suffix of ["", "?token=", "?token=<TOKEN>", "?token=%3CTOKEN%3E", "?token=%20", "?token=***", "?token=masked"]) {
    assert.equal(validLink(base + "/sub" + suffix), false);
  }
  assert.equal(validLink(base + "/<LEGACY_PREFIX>/share/file/proxy-config", true), false);
  assert.equal(validLink(base + "/test/share/file/proxy-config", true), true);
  assert.equal(validLink(base + "/sub?token=example"), true);
});

test("form examples use documentation addresses and catalog totals use the response", () => {
  for (const file of ["pages/SystemSettings", "components/SetupWizard", "pages/DnsManager"]) {
    const text = readFileSync(new URL("../src/" + file + ".tsx", import.meta.url), "utf8");
    assert.doesNotMatch(text, /placeholder=.*(?:192\.168\.|10\.\d+\.|172\.(?:1[6-9]|2\d|3[01])\.)/);
  }
  const rules = readFileSync(new URL("../src/pages/RulesWorkbench.tsx", import.meta.url), "utf8");
  assert.match(rules, /indexStatus\.geosite_categories/);
  assert.doesNotMatch(rules, /搜索应用分类或域名.{0,30}\d{3,} 个合集/);
});

test("the domain test must identify the same destination and rule, even if the index still exists", () => {
  const routes = [{ tag: "main", to: "DIRECT" }];
  const match = { ident: "main", index: 0, kind: "inline", to: "DIRECT" };
  assert.equal(matchesTestedRoute(routes, match), true);
  assert.equal(matchesTestedRoute(routes, { ...match, ident: "old" }), false);
  assert.equal(matchesTestedRoute(routes, { ...match, to: "REJECT" }), false);
  assert.equal(matchesTestedRoute([], match), false);
});

test("unsupported kernel toggles stay locked for explicit false defaults and editable for saved true", () => {
  const featureToggles = { dns_optimistic: false, ruleset_initial_path: false };
  for (const id of Object.keys(featureToggles)) {
    assert.equal(capabilityState(false, featureToggles[id]), "locked");
    featureToggles[id] = true;
    assert.equal(capabilityState(false, featureToggles[id]), "configured");
    featureToggles[id] = false;
    assert.equal(capabilityState(false, featureToggles[id]), "locked");
  }
});

test("active connection filters use a fill with sufficient white text contrast in both themes", () => {
  const css = readFileSync(new URL("../src/index.css", import.meta.url), "utf8");
  const fills = [...css.matchAll(/--primary-fill:\s*#([0-9a-f]{6});/gi)];
  assert.equal(fills.length, 2);
  for (const [, hex] of fills) {
    const [red, green, blue] = hex.match(/../g).map(pair => {
      const channel = parseInt(pair, 16) / 255;
      return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
    });
    const luminance = 0.2126 * red + 0.7152 * green + 0.0722 * blue;
    assert.ok(1.05 / (luminance + 0.05) >= 4.5);
  }
  const page = readFileSync(new URL("../src/pages/Connections.tsx", import.meta.url), "utf8");
  const filters = page.slice(page.indexOf("{sourcePills.length > 0"));
  assert.match(filters, /background:\s*sourceFilter === "ALL"\s*\?\s*"var\(--primary-fill\)"/);
  assert.match(filters, /background:\s*active\s*\?\s*"var\(--primary-fill\)"/);
});
