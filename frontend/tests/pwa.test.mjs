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
  for (const path of ["/", "/index.html", "/manifest.webmanifest", "/icons/icon-512.png", "/assets/index-Ab_c1234.js"]) {
    assert.equal(handles(path), true, path);
    assert.equal(handles(path, "POST"), false);
    assert.equal(handles(path, "GET", "websocket"), false);
  }
});
