import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

test("worker bypasses every non-shell request without even calling respondWith", () => {
  const handlers = {};
  const origin = "https://example.test";
  vm.runInNewContext(fs.readFileSync(new URL("../public/sw.js", import.meta.url), "utf8"), {
    self: { location: { origin }, addEventListener: (event, handler) => { handlers[event] = handler; } }, URL,
    caches: { open: async () => ({ match: async () => ({}) }) },
    fetch: async () => { throw new Error("offline"); },
  });
  const handles = (path, method = "GET", mode = "cors") => {
    let handled = false;
    handlers.fetch({ request: { url: new URL(path, origin).href, method, mode, headers: new Headers() },
      respondWith: () => { handled = true; } });
    return handled;
  };
  for (const path of ["/api", "/api/backup/export", "/sub", "/sub/token", "/ra/x", "/iptv/a", "/health",
    "/assets/unhashed.js", "/?token=1", "/sw.js", "/icons/secret", "https://other.example/"]) {
    assert.equal(handles(path), false, path);
  }
  for (const path of ["/", "/index.html", "/theme-init.js", "/manifest.webmanifest", "/icons/icon-512.png", "/assets/index-Ab_c1234.js"]) {
    assert.equal(handles(path), true, path);
    assert.equal(handles(path, "POST"), false);
    assert.equal(handles(path, "GET", "websocket"), false);
  }
});

test("worker bumps cache name to v2 and purges legacy v1 cache on activate", async () => {
  const handlers = {};
  const deleted = [];
  let claimed = false;
  const swSource = fs.readFileSync(new URL("../public/sw.js", import.meta.url), "utf8");
  assert.match(swSource, /const CACHE = "policygate-pwa-v2";/);
  vm.runInNewContext(swSource, {
    self: {
      location: { origin: "https://example.test" },
      addEventListener: (event, handler) => { handlers[event] = handler; },
      clients: { claim: async () => { claimed = true; } },
    },
    URL,
    caches: {
      keys: async () => ["policygate-pwa-v1", "policygate-pwa-v2", "unrelated-cache"],
      delete: async (key) => { deleted.push(key); return true; },
    },
    fetch: async () => { throw new Error("offline"); },
  });
  let waitPromise;
  handlers.activate({ waitUntil: (p) => { waitPromise = p; } });
  await waitPromise;
  assert.deepEqual(deleted, ["policygate-pwa-v1"]);
  assert.equal(claimed, true);
});
