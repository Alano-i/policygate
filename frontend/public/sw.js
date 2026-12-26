const CACHE = "policygate-pwa-v2";
const files = ["/theme-init.js", "/manifest.webmanifest", "/icon.svg", "/icons/icon-192.png", "/icons/icon-512.png", "/icons/apple-touch-icon.png"];
const asset = /^\/assets\/[\w.-]+-[\w-]{8,}\.(js|css|woff2?|png|svg)$/;

async function update(cache, path) {
  const response = await fetch(path, { cache: "no-cache", redirect: "error", credentials: "omit" });
  if (response.ok && response.type === "basic") {
    await cache.put(path, response.clone()).catch(() => {});
  }
  return response;
}

self.addEventListener("install", event => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    // The first visit is not yet controlled. Include the current Vite entry
    // points now so the very next launch can open the offline guide.
    const shell = await fetch("/", { cache: "no-cache", redirect: "error", credentials: "omit" });
    if (!shell.ok) throw new Error("Shell unavailable");
    const html = await shell.clone().text();
    const entries = [...html.matchAll(/(?:src|href)="([^"]+)"/g)].map(m => m[1]).filter(path => asset.test(path));
    await cache.addAll([...files, ...entries].map(path => new Request(path, { redirect: "error", credentials: "omit" })));
    await cache.put("/", shell);
    await self.skipWaiting();
  })());
});

self.addEventListener("activate", event => {
  event.waitUntil((async () => {
    for (const key of await caches.keys()) {
      if (key.startsWith("policygate-pwa-") && key !== CACHE) await caches.delete(key);
    }
    await self.clients.claim();
  })());
});

self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.method !== "GET" || request.mode === "websocket" || request.headers.has("Range") || request.headers.has("Authorization")) return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || url.search) return;
  const path = url.pathname;
  const shell = path === "/" || path === "/index.html";
  const immutable = asset.test(path);
  // All other paths, including subscriptions and authenticated APIs, bypass us.
  if (!shell && !immutable && !files.includes(path)) return;
  event.respondWith((async () => {
    const key = shell ? "/" : path;
    const cache = await caches.open(CACHE);
    const cached = await cache.match(key);
    if (immutable && cached) return cached;
    try {
      const fresh = await update(cache, key);
      return fresh.ok || !cached ? fresh : cached;
    } catch {
      return cached || Response.error();
    }
  })());
});
