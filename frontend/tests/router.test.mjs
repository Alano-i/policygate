import { test } from "node:test";
import assert from "node:assert/strict";
import {
  TAB_PATHS,
  buildRouteUrl,
  createBrowserRouter,
  formatPageTitle,
  normalizeRouteState,
  parseRoute,
} from "../src/utils/router.ts";

function createMockBrowserEnv(initialUrl = "/") {
  const stack = [initialUrl];
  let index = 0;
  let pushCalls = 0;
  let replaceCalls = 0;
  const listeners = new Set();

  function splitUrl(url) {
    const parsed = new URL(url, "http://policygate.test");
    return {
      pathname: parsed.pathname,
      search: parsed.search,
      hash: parsed.hash,
    };
  }

  const env = {
    location: splitUrl(initialUrl),
    document: { title: "" },
    history: {
      pushState(_data, _unused, url) {
        const nextUrl = String(url ?? "/");
        stack.splice(index + 1);
        stack.push(nextUrl);
        index = stack.length - 1;
        env.location = splitUrl(nextUrl);
        pushCalls += 1;
      },
      replaceState(_data, _unused, url) {
        const nextUrl = String(url ?? "/");
        stack[index] = nextUrl;
        env.location = splitUrl(nextUrl);
        replaceCalls += 1;
      },
    },
    addEventListener(type, fn) {
      if (type === "popstate") listeners.add(fn);
    },
    removeEventListener(type, fn) {
      if (type === "popstate") listeners.delete(fn);
    },
  };

  const dispatchPopState = () => {
    for (const fn of [...listeners]) fn();
  };

  return {
    env,
    get stack() {
      return [...stack];
    },
    get index() {
      return index;
    },
    get pushCalls() {
      return pushCalls;
    },
    get replaceCalls() {
      return replaceCalls;
    },
    goBack() {
      if (index > 0) {
        index -= 1;
        env.location = splitUrl(stack[index]);
        dispatchPopState();
      }
    },
    goForward() {
      if (index < stack.length - 1) {
        index += 1;
        env.location = splitUrl(stack[index]);
        dispatchPopState();
      }
    },
    simulateExternalUrl(url) {
      stack.splice(index + 1);
      stack.push(url);
      index = stack.length - 1;
      env.location = splitUrl(url);
      dispatchPopState();
    },
  };
}

test("all primary tabs map bidirectionally between route state and canonical path", () => {
  for (const [tab, path] of Object.entries(TAB_PATHS)) {
    const parsed = parseRoute(path);
    assert.deepEqual(parsed.route, { tab });
    assert.equal(parsed.canonicalUrl, path);
    assert.equal(parsed.needsNormalize, false);
    assert.equal(parsed.isUnknownPath, false);
    assert.equal(buildRouteUrl({ tab }), path);
  }
});

test("parseRoute handles aliases, trailing slashes, uppercase paths, and unknown paths cleanly", () => {
  const overviewAlias = parseRoute("/overview");
  assert.deepEqual(overviewAlias.route, { tab: "overview" });
  assert.equal(overviewAlias.canonicalUrl, "/");
  assert.equal(overviewAlias.needsNormalize, true);
  assert.equal(overviewAlias.isUnknownPath, false);

  const trailingSlash = parseRoute("/DNS/");
  assert.deepEqual(trailingSlash.route, { tab: "dns" });
  assert.equal(trailingSlash.canonicalUrl, "/dns");
  assert.equal(trailingSlash.needsNormalize, true);
  assert.equal(trailingSlash.isUnknownPath, false);

  const unknown = parseRoute("/nonexistent/page", "?foo=bar");
  assert.deepEqual(unknown.route, { tab: "overview" });
  assert.equal(unknown.canonicalUrl, "/");
  assert.equal(unknown.needsNormalize, true);
  assert.equal(unknown.isUnknownPath, true);
});

test("sub-tabs and cross-page query parameters round-trip cleanly", () => {
  assert.equal(buildRouteUrl({ tab: "rules", domain: "example.com" }), "/rules?domain=example.com");
  const rulesDomain = parseRoute("/rules", "?domain=example.com");
  assert.deepEqual(rulesDomain.route, { tab: "rules", domain: "example.com" });
  assert.equal(rulesDomain.needsNormalize, false);

  assert.equal(buildRouteUrl({ tab: "rules", rulesTarget: "默认代理" }), "/rules?to=%E9%BB%98%E8%AE%A4%E4%BB%A3%E7%90%86");
  const rulesTarget = parseRoute("/rules", "?to=%E9%BB%98%E8%AE%A4%E4%BB%A3%E7%90%86");
  assert.deepEqual(rulesTarget.route, { tab: "rules", rulesTarget: "默认代理" });
  assert.equal(rulesTarget.needsNormalize, false);

  assert.equal(buildRouteUrl({ tab: "rules", rulesView: "devices" }), "/rules?view=devices");
  assert.equal(buildRouteUrl({ tab: "rules", rulesView: "yaml" }), "/rules?view=yaml");
  assert.equal(buildRouteUrl({ tab: "rules", rulesView: "visual" }), "/rules");

  // Non-visual rulesView takes precedence over stale domain parameter
  const conflict = parseRoute("/rules", "?view=yaml&domain=example.com");
  assert.deepEqual(conflict.route, { tab: "rules", rulesView: "yaml" });
  assert.equal(conflict.canonicalUrl, "/rules?view=yaml");
  assert.equal(conflict.needsNormalize, true);

  assert.equal(buildRouteUrl({ tab: "dns", dnsTab: "rewrites" }), "/dns?tab=rewrites");
  assert.equal(buildRouteUrl({ tab: "dns", dnsTab: "querylog" }), "/dns");
  const dnsRewrites = parseRoute("/dns", "?tab=rewrites");
  assert.deepEqual(dnsRewrites.route, { tab: "dns", dnsTab: "rewrites" });
  assert.equal(dnsRewrites.needsNormalize, false);

  const dnsDefaultQuery = parseRoute("/dns", "?tab=querylog");
  assert.deepEqual(dnsDefaultQuery.route, { tab: "dns" });
  assert.equal(dnsDefaultQuery.canonicalUrl, "/dns");
  assert.equal(dnsDefaultQuery.needsNormalize, true);

  assert.equal(buildRouteUrl({ tab: "nodes", nodesTab: "subscriptions" }), "/nodes?tab=subscriptions");
  assert.equal(buildRouteUrl({ tab: "nodes", nodesTab: "manual" }), "/nodes?tab=manual");
  assert.deepEqual(parseRoute("/nodes", "?tab=manual").route, { tab: "nodes", nodesTab: "manual" });

  // Unrelated params are stripped by normalizeRouteState
  assert.deepEqual(normalizeRouteState({ tab: "settings", domain: "example.com", dnsTab: "rewrites" }), {
    tab: "settings",
  });
});

test("navigate pushes history, deduplicates identical URLs, and updates document title", () => {
  const browser = createMockBrowserEnv("/");
  const router = createBrowserRouter(browser.env);
  const initial = router.syncInitialRoute();
  assert.deepEqual(initial, { tab: "overview" });
  assert.equal(browser.pushCalls, 0);
  assert.equal(browser.replaceCalls, 0);
  assert.equal(browser.env.document.title, formatPageTitle("overview"));

  const first = router.navigate({ tab: "dns" });
  assert.equal(first.changed, true);
  assert.equal(first.url, "/dns");
  assert.equal(browser.pushCalls, 1);
  assert.equal(browser.env.document.title, formatPageTitle("dns"));

  // Navigating to the exact same URL must NOT push duplicate history entry
  const duplicate = router.navigate({ tab: "dns" });
  assert.equal(duplicate.changed, false);
  assert.equal(browser.pushCalls, 1);
  assert.deepEqual(browser.stack, ["/", "/dns"]);

  const subTab = router.navigate({ tab: "dns", dnsTab: "rewrites" });
  assert.equal(subTab.changed, true);
  assert.equal(subTab.url, "/dns?tab=rewrites");
  assert.equal(browser.pushCalls, 2);

  const sameSubTab = router.navigate({ tab: "dns", dnsTab: "rewrites" });
  assert.equal(sameSubTab.changed, false);
  assert.equal(browser.pushCalls, 2);

  const replaceRes = router.navigate({ tab: "settings" }, { replace: true });
  assert.equal(replaceRes.changed, true);
  assert.equal(browser.pushCalls, 2);
  assert.equal(browser.replaceCalls, 1);
  assert.deepEqual(browser.stack, ["/", "/dns", "/settings"]);
});

test("popstate back/forward restores routes and query state without pushing new history entries", () => {
  const browser = createMockBrowserEnv("/");
  const router = createBrowserRouter(browser.env);
  router.syncInitialRoute();

  const observed = [];
  const unsubscribe = router.subscribe((nextRoute) => observed.push(nextRoute));

  router.navigate({ tab: "connections" });
  router.navigate({ tab: "rules", domain: "api.example.test" });
  router.navigate({ tab: "rules", rulesView: "yaml" });
  assert.equal(browser.pushCalls, 3);
  assert.deepEqual(browser.stack, ["/", "/connections", "/rules?domain=api.example.test", "/rules?view=yaml"]);

  browser.goBack();
  assert.deepEqual(observed.at(-1), { tab: "rules", domain: "api.example.test" });
  assert.equal(browser.pushCalls, 3);
  assert.equal(browser.replaceCalls, 0);
  assert.equal(browser.env.document.title, formatPageTitle("rules"));

  browser.goBack();
  assert.deepEqual(observed.at(-1), { tab: "connections" });
  assert.equal(browser.pushCalls, 3);
  assert.equal(browser.env.document.title, formatPageTitle("connections"));

  browser.goBack();
  assert.deepEqual(observed.at(-1), { tab: "overview" });
  assert.equal(browser.pushCalls, 3);
  assert.equal(browser.env.document.title, formatPageTitle("overview"));

  browser.goForward();
  assert.deepEqual(observed.at(-1), { tab: "connections" });
  browser.goForward();
  assert.deepEqual(observed.at(-1), { tab: "rules", domain: "api.example.test" });
  browser.goForward();
  assert.deepEqual(observed.at(-1), { tab: "rules", rulesView: "yaml" });
  assert.equal(browser.pushCalls, 3);

  unsubscribe();
  browser.goBack();
  assert.equal(observed.length, 6);
});

test("unknown initial URL falls back to overview with replaceState instead of pushState", () => {
  const browser = createMockBrowserEnv("/totally/unknown");
  const router = createBrowserRouter(browser.env);
  const initial = router.syncInitialRoute();

  assert.deepEqual(initial, { tab: "overview" });
  assert.equal(browser.env.location.pathname, "/");
  assert.equal(browser.env.location.search, "");
  assert.equal(browser.pushCalls, 0);
  assert.equal(browser.replaceCalls, 1);
  assert.deepEqual(browser.stack, ["/"]);

  // Unknown path arriving via popstate also normalizes via replaceState without pushState
  const observed = [];
  router.subscribe((r) => observed.push(r));
  browser.simulateExternalUrl("/mystery/route");
  assert.deepEqual(observed.at(-1), { tab: "overview" });
  assert.equal(browser.env.location.pathname, "/");
  assert.equal(browser.pushCalls, 0);
  assert.equal(browser.replaceCalls, 2);
});

test("dashboard has its own title and browser history entry", () => {
  const browser = createMockBrowserEnv();
  const router = createBrowserRouter(browser.env);
  router.syncInitialRoute();
  const seen = [];
  router.subscribe((route) => seen.push(route.tab));
  router.navigate({ tab: "dashboard" });
  assert.equal(browser.env.location.pathname, "/dashboard");
  browser.goBack();
  browser.goForward();
  assert.deepEqual(seen.slice(-2), ["overview", "dashboard"]);
  assert.equal(browser.env.document.title, "态势大屏 - PolicyGate");
});
