import { test } from "node:test";
import assert from "node:assert/strict";
import { api } from "../src/api/client.ts";
import { DELAY_TEST_URL_PRESETS } from "../src/utils/settingsMeta.ts";

test("probe presets put the Cloudflare default first", () => {
  assert.deepEqual(DELAY_TEST_URL_PRESETS, [
    { label: "Cloudflare (推荐)", value: "http://cp.cloudflare.com/generate_204" },
    { label: "Google gstatic", value: "http://www.gstatic.com/generate_204" },
    { label: "Apple Captive", value: "http://captive.apple.com/hotspot-detect.html" },
  ]);
});

test("probes inherit the saved URL unless explicitly overridden", async (t) => {
  const requests = [];
  t.mock.method(globalThis, "fetch", async (path, { method, body }) => {
    requests.push([method, path, JSON.parse(body)]);
    return Response.json({});
  });

  const url = "https://probe.example.test/check?a=1&b=2";
  await api.updateRuntimeSettings({ delay_test_url: url });
  await api.testProxyDelays(["A"]);
  await api.testProxyDelays(["B"], url);
  await api.updateRuntimeSettings({ delay_test_url: "" });
  await api.testProxyDelays(["C"], "");
  assert.deepEqual(requests, [
    ["PUT", "/api/settings/runtime", { delay_test_url: url }],
    ["POST", "/api/runtime/delay-test", { names: ["A"] }],
    ["POST", "/api/runtime/delay-test", { names: ["B"], url }],
    ["PUT", "/api/settings/runtime", { delay_test_url: "" }],
    ["POST", "/api/runtime/delay-test", { names: ["C"] }],
  ]);
});
