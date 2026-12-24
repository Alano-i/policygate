import test from "node:test";
import assert from "node:assert/strict";
import { setImmediate } from "node:timers/promises";
import { api, recheckSession, subscribeAuthChanges } from "../src/api/client.ts";

function browser(t, fetch) {
  const expired = [];
  globalThis.window = new EventTarget();
  window.addEventListener("policygate:unauthorized", (event) => expired.push(event.detail.reason));
  t.mock.method(globalThis, "fetch", fetch);
  t.after(() => { delete globalThis.window; });
  return expired;
}

const signedOut = { auth_required: true, authenticated: false };
const signedIn = { auth_required: true, authenticated: true };
const denied = () => Response.json({ detail: "unauthorized" }, { status: 401, headers: { "X-PolicyGate-Auth": "required" } });

test("only marked panel 401s outside auth endpoints immediately lock the screen", async (t) => {
  const expired = browser(t, async () => denied());
  await assert.rejects(api.getStatus(), { status: 401 });
  await assert.rejects(api.login("incorrect"), { status: 401 });
  await assert.rejects(api.authStatus(), { status: 401 });
  assert.deepEqual(expired, ["expired"]);
  assert.equal(fetch.mock.callCount(), 3);
});

test("unmarked 401 needs explicit confirmation, and gateway errors skip the check", async (t) => {
  let status;
  const expired = browser(t, async (path) => {
    if (path === "/api/auth/status") return status();
    if (path === "/api/clash/connections") return Response.json({code: "GATEWAY_AUTH_FAILED"}, {status: 502});
    return new Response("<html>proxy authentication</html>", { status: 401 });
  });
  await assert.rejects(api.getClashConnections(), { status: 502, code: "GATEWAY_AUTH_FAILED" });
  assert.equal(fetch.mock.callCount(), 1);
  for (status of [
    () => Response.json(signedIn),
    () => Response.json({ auth_required: false, authenticated: false }),
    () => Response.json({ auth_required: true }),
    () => Response.json(signedOut, { status: 502 }),
    () => { throw new Error("offline"); },
  ]) {
    await assert.rejects(api.getStatus(), { status: 401, message: "HTTP 401" });
    await setImmediate();
    assert.deepEqual(expired, []);
  }
  status = () => Response.json(signedOut);
  await assert.rejects(api.getStatus(), { status: 401 });
  await setImmediate();
  assert.deepEqual(expired, ["expired"]);
});

test("WebSocket and HTTP checks share one promise and release it on settlement", async (t) => {
  const pending = Promise.withResolvers();
  let checks = 0;
  const expired = browser(t, async (path) => {
    if (path !== "/api/auth/status") return Response.json({}, {status: 401});
    return ++checks === 1 ? pending.promise : Response.json(signedIn);
  });
  const first = recheckSession();
  assert.equal(first, recheckSession());
  assert.equal(first, recheckSession());
  await assert.rejects(api.getStatus(), { status: 401 });
  assert.equal(checks, 1);
  pending.resolve(Response.json(signedOut));
  await first;
  assert.deepEqual(expired, ["expired"]);
  await recheckSession();
  assert.equal(checks, 2);
});

test("cross-tab messages carry only the action and invalidate stale checks", async (t) => {
  const pending = Promise.withResolvers();
  const sent = [], received = [];
  const expired = browser(t, async (path, init) => {
    if (path === "/api/auth/status") return pending.promise;
    if (path === "/api/auth/logout") {
      assert.equal(init.method, "POST");
      assert.deepEqual(JSON.parse(init.body), { all: true });
    }
    return Response.json({ ok: true, revoked_all: true });
  });
  let channel;
  window.BroadcastChannel = class {
    constructor(name) { assert.equal(name, "policygate-auth"); channel = this; }
    postMessage(data) { sent.push(data); }
    close() { channel = null; }
  };
  const stop = subscribeAuthChanges((change) => received.push(change));
  const old = recheckSession();
  channel.onmessage({data: "ignore"});
  channel.onmessage({data: "login"});
  pending.resolve(Response.json(signedOut));
  await old;
  assert.deepEqual(expired, []);
  await api.logout({ all: true });
  channel.onmessage({data: "logout"});
  assert.deepEqual(sent, ["logout"]);
  assert.deepEqual(received, ["login", "logout"]);
  stop();
  assert.equal(channel, null);
});

test("storage fallback handles repeated sign-ins and ordinary logout without retaining credentials", async (t) => {
  const sent = [], received = [];
  browser(t, async (path, init) => {
    if (path === "/api/auth/status") return Response.json(signedIn);
    if (path === "/api/auth/logout") assert.equal(init.body, undefined);
    return Response.json({ ok: true });
  });
  window.localStorage = {
    setItem(key, value) { assert.equal(key, "policygate-auth"); sent.push(value); },
    removeItem(key) { assert.equal(key, "policygate-auth"); sent.push(null); },
  };
  const stop = subscribeAuthChanges((change) => received.push(change));
  await api.login("fixture");
  await api.login("fixture");
  await api.logout();
  assert.deepEqual(sent, ["login", null, "login", null, "logout", null]);
  const fire = (key, newValue) => window.dispatchEvent(Object.assign(new Event("storage"), {key, newValue}));
  fire("other", "logout");
  for (const change of sent) fire("policygate-auth", change);
  stop();
  fire("policygate-auth", "login");
  assert.deepEqual(received, ["login", "login", "logout"]);
});

test("an unconfirmed global logout is not announced as successful", async (t) => {
  browser(t, async () => Response.json({ ok: true }));
  const sent = [];
  window.localStorage = { setItem: (_, value) => sent.push(value), removeItem() {} };
  await assert.rejects(api.logout({ all: true }), /未确认/);
  assert.deepEqual(sent, []);
});
