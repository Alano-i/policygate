import { test } from "node:test";
import assert from "node:assert/strict";
import { ApiError, streamPublishSSE } from "../src/api/client.ts";
import {
  hasEnteredPublishStep5,
  settlePublishStream,
  shouldRecoverPublishDisconnect,
  waitForPublishRecovery,
} from "../src/utils/publishRecovery.ts";

const makeStatus = (commitSha, overrides = {}) => ({
  dirty: false,
  has_live: Boolean(commitSha),
  live: commitSha
    ? {
        commit_sha: commitSha,
        short_sha: commitSha.slice(0, 7),
        published_at: "2026-12-26T04:00:00Z",
        message: "test",
      }
    : null,
  gateway_synced: true,
  gateway_out_of_sync: false,
  capabilities: {
    node: false,
    mihomo: false,
    singbox: false,
    router_ssh_configured: false,
    gateway_control_available: true,
  },
  features: {
    iptv_enabled: false,
    unifi_configured: false,
    conn_agents_configured: false,
    agh_configured: false,
    vps_monitors_count: 0,
    home_wg_configured: false,
    gateway_configured: true,
    remote_access_locked: false,
  },
  ...overrides,
});

const makeDiff = (commitSha) => ({
  dirty: false,
  compile_ok: true,
  compile_errors: [],
  compile_warnings: [],
  diff: {
    has_changes: false,
    has_live: Boolean(commitSha),
    groups: { added: [], removed: [], changed: [] },
    rules: { added: [], removed: [], order_changed: false },
    final_changed: null,
    yaml_diff: "",
    sizes: {},
  },
  live: makeStatus(commitSha).live,
});

test("shouldRecoverPublishDisconnect only triggers on non-ApiError stream drops after step 5 starts", () => {
  const dropErr = new TypeError("Load failed");

  assert.equal(
    shouldRecoverPublishDisconnect({
      endpoint: "/api/publish/preview",
      error: dropErr,
      isApiError: false,
      receivedResult: false,
      enteredStep5: true,
    }),
    false
  );
  assert.equal(
    shouldRecoverPublishDisconnect({
      endpoint: "/api/publish/apply",
      error: dropErr,
      isApiError: true,
      receivedResult: false,
      enteredStep5: true,
    }),
    false
  );
  assert.equal(
    shouldRecoverPublishDisconnect({
      endpoint: "/api/publish/apply",
      error: dropErr,
      isApiError: false,
      receivedResult: true,
      enteredStep5: true,
    }),
    false
  );
  assert.equal(
    shouldRecoverPublishDisconnect({
      endpoint: "/api/publish/apply",
      error: dropErr,
      isApiError: false,
      receivedResult: false,
      enteredStep5: false,
    }),
    false
  );
  assert.equal(
    shouldRecoverPublishDisconnect({
      endpoint: "/api/publish/apply",
      error: dropErr,
      isApiError: false,
      receivedResult: false,
      enteredStep5: true,
    }),
    true
  );

  assert.equal(hasEnteredPublishStep5({ step: 3, title: "校验", status: "running", detail: "" }, true), false);
  assert.equal(hasEnteredPublishStep5({ step: 4, title: "差异", status: "ok", detail: "与线上一致" }, true), false);
  assert.equal(hasEnteredPublishStep5({ step: 4, title: "差异", status: "ok", detail: "策略配置有变更" }, false), false);
  assert.equal(hasEnteredPublishStep5({ step: 4, title: "差异", status: "ok", detail: "策略配置有变更" }, true), true);
  assert.equal(hasEnteredPublishStep5({ step: 5, title: "发布", status: "running", detail: "正在发布" }, false), true);
});

test("waitForPublishRecovery waits through publish_busy even after commit_sha advances", async () => {
  let attempt = 0;
  const slept = [];
  const outcome = await waitForPublishRecovery({
    previousCommitSha: "old0000000",
    expectReload: true,
    delaysMs: [10, 20, 30, 40, 50],
    sleep: async (ms) => {
      slept.push(ms);
    },
    pollStatus: async () => {
      attempt += 1;
      if (attempt <= 2) throw new TypeError("Load failed");
      if (attempt === 3) return makeStatus("old0000000", { publish_busy: true });
      if (attempt === 4) {
        return makeStatus("new1111111", { publish_busy: true, gateway_synced: false });
      }
      return makeStatus("new1111111", { publish_busy: false, gateway_synced: true });
    },
    pollDiff: async () => (attempt >= 4 ? makeDiff("new1111111") : makeDiff("old0000000")),
  });

  assert.equal(outcome.status, "committed");
  assert.equal(outcome.reloaded, true);
  assert.equal(outcome.nextStatus.live?.commit_sha, "new1111111");
  assert.deepEqual(slept, [10, 20, 30, 40, 50]);
});

test("waitForPublishRecovery aborts immediately on idle stale sha and times out otherwise", async () => {
  let abortedPolls = 0;
  const aborted = await waitForPublishRecovery({
    previousCommitSha: "old0000000",
    expectReload: true,
    delaysMs: [5, 5, 5],
    sleep: async () => {},
    pollStatus: async () => {
      abortedPolls += 1;
      return makeStatus("old0000000", { publish_busy: false });
    },
    pollDiff: async () => makeDiff("old0000000"),
  });
  assert.equal(aborted.status, "aborted");
  assert.equal(abortedPolls, 1);

  const timedOutUnknown = await waitForPublishRecovery({
    previousCommitSha: "old0000000",
    expectReload: true,
    delaysMs: [5, 5, 5],
    sleep: async () => {},
    pollStatus: async () => makeStatus("old0000000"),
    pollDiff: async () => makeDiff("old0000000"),
  });
  assert.equal(timedOutUnknown.status, "timeout");
  assert.equal(timedOutUnknown.nextStatus?.live?.commit_sha, "old0000000");

  const timedOutBusy = await waitForPublishRecovery({
    previousCommitSha: "old0000000",
    expectReload: true,
    delaysMs: [5, 5],
    sleep: async () => {},
    pollStatus: async () => makeStatus("new1111111", { publish_busy: true, gateway_synced: false }),
    pollDiff: async () => makeDiff("new1111111"),
  });
  assert.equal(timedOutBusy.status, "timeout");

  let cancelled = false;
  const stopped = await waitForPublishRecovery({
    previousCommitSha: "old0000000",
    expectReload: true,
    delaysMs: [5, 5],
    isCancelled: () => cancelled,
    sleep: async () => {
      cancelled = true;
    },
    pollStatus: async () => makeStatus("new1111111", { publish_busy: false }),
    pollDiff: async () => makeDiff("new1111111"),
  });
  assert.equal(stopped.status, "cancelled");
});

test("waitForPublishRecovery marks reloaded false when committed and idle without gateway sync", async () => {
  const outcome = await waitForPublishRecovery({
    previousCommitSha: "old0000000",
    expectReload: true,
    delaysMs: [5],
    sleep: async () => {},
    pollStatus: async () =>
      makeStatus("new2222222", {
        publish_busy: false,
        gateway_synced: false,
        gateway_out_of_sync: true,
      }),
    pollDiff: async () => makeDiff("new2222222"),
  });
  assert.equal(outcome.status, "committed");
  assert.equal(outcome.reloaded, false);
});

test("streamPublishSSE throws non-ApiError on clean EOF without result event", async (t) => {
  const encoder = new TextEncoder();
  const makeSSEResponse = (chunks) =>
    new Response(
      new ReadableStream({
        start(controller) {
          for (const chunk of chunks) controller.enqueue(chunk);
          controller.close();
        },
      }),
      { status: 200, headers: { "Content-Type": "text/event-stream; charset=utf-8" } }
    );

  // Step 5 entered before clean EOF: must trigger recovery.
  const step5Bytes = encoder.encode(
    'event: step\ndata: {"step":5,"title":"发布与生效","status":"running","detail":"正在发布"}\n\n'
  );
  const splitAt = step5Bytes.length - 8;
  let call = 0;
  t.mock.method(globalThis, "fetch", async () => {
    call += 1;
    if (call === 1) {
      return makeSSEResponse([step5Bytes.slice(0, splitAt), step5Bytes.slice(splitAt)]);
    }
    return makeSSEResponse([
      encoder.encode(
        'event: step\ndata: {"step":3,"title":"校验","status":"running","detail":"校验中"}\n\n'
      ),
    ]);
  });

  let enteredStep5 = false;
  let eofErr;
  try {
    await streamPublishSSE(
      "/api/publish/apply",
      {},
      {
        onStep: (st) => {
          if (hasEnteredPublishStep5(st, true)) enteredStep5 = true;
        },
      }
    );
  } catch (err) {
    eofErr = err;
  }
  assert.equal(enteredStep5, true);
  assert.ok(eofErr instanceof Error);
  assert.equal(eofErr instanceof ApiError, false);
  assert.match(eofErr.message, /未收到服务端结果/);
  assert.equal(
    shouldRecoverPublishDisconnect({
      endpoint: "/api/publish/apply",
      error: eofErr,
      isApiError: eofErr instanceof ApiError,
      receivedResult: false,
      enteredStep5,
    }),
    true
  );

  // Before step 5: must NOT trigger step 5 recovery.
  let earlyEntered = false;
  let earlyErr;
  try {
    await streamPublishSSE(
      "/api/publish/apply",
      {},
      {
        onStep: (st) => {
          if (hasEnteredPublishStep5(st, true)) earlyEntered = true;
        },
      }
    );
  } catch (err) {
    earlyErr = err;
  }
  assert.equal(earlyEntered, false);
  assert.ok(earlyErr instanceof Error);
  assert.equal(earlyErr instanceof ApiError, false);
  assert.equal(
    shouldRecoverPublishDisconnect({
      endpoint: "/api/publish/apply",
      error: earlyErr,
      isApiError: earlyErr instanceof ApiError,
      receivedResult: false,
      enteredStep5: earlyEntered,
    }),
    false
  );
});

test("settlePublishStream preserves delivered result when trailing stream read fails", async (t) => {
  const encoder = new TextEncoder();
  const payload = { passed: true, applied: true, short_sha: "abc1234" };
  const makeTrailingErrorResponse = () => {
    let pulls = 0;
    return new Response(
      new ReadableStream({
        pull(controller) {
          pulls += 1;
          if (pulls === 1) {
            controller.enqueue(
              encoder.encode(`event: result\ndata: ${JSON.stringify(payload)}\n\n`)
            );
            return;
          }
          controller.error(new TypeError("network error"));
        },
      }),
      { status: 200, headers: { "Content-Type": "text/event-stream; charset=utf-8" } }
    );
  };

  t.mock.method(globalThis, "fetch", async () => makeTrailingErrorResponse());

  let delivered = null;
  const settled = await settlePublishStream(
    () =>
      streamPublishSSE(
        "/api/publish/apply",
        {},
        {
          onResult: (r) => {
            delivered = r;
          },
        }
      ),
    () => delivered
  );
  assert.deepEqual(delivered, payload);
  assert.deepEqual(settled, payload);
  assert.equal(
    shouldRecoverPublishDisconnect({
      endpoint: "/api/publish/apply",
      error: new TypeError("network error"),
      isApiError: false,
      receivedResult: delivered !== null,
      enteredStep5: true,
    }),
    false
  );

  // Confirm raw streamPublishSSE still surfaces the trailing error when unwrapped.
  await assert.rejects(streamPublishSSE("/api/publish/apply", {}, {}), TypeError);
});

test("streamPublishSSE ignores keepalive comments including chunks split across boundaries", async (t) => {
  const encoder = new TextEncoder();
  const stepPayload = { step: 1, title: "编译策略", status: "running", detail: "正在编译 policy.yaml" };
  const logPayload = { step: 1, level: "ok", message: "2 个场景 · 4 条路由" };
  const resultPayload = { passed: true, applied: false, short_sha: "abc1234" };

  const chunks = [
    encoder.encode(": keep"),
    encoder.encode(`alive\n\nevent: step\ndata: ${JSON.stringify(stepPayload)}\n\n`),
    encoder.encode(": keepalive\n\n: keep"),
    encoder.encode("alive\n\n"),
    encoder.encode(`: keepalive\nevent: log\ndata: ${JSON.stringify(logPayload)}\n\n`),
    encoder.encode(`: keepalive\n\nevent: result\ndata: ${JSON.stringify(resultPayload)}\n\n`),
  ];

  t.mock.method(globalThis, "fetch", async () =>
    new Response(
      new ReadableStream({
        start(controller) {
          for (const chunk of chunks) controller.enqueue(chunk);
          controller.close();
        },
      }),
      { status: 200, headers: { "Content-Type": "text/event-stream; charset=utf-8" } }
    )
  );

  const steps = [];
  const logs = [];
  const results = [];
  const ret = await streamPublishSSE(
    "/api/publish/preview",
    { check_remote: false },
    {
      onStep: (s) => steps.push(s),
      onLog: (l) => logs.push(l),
      onResult: (r) => results.push(r),
    }
  );

  assert.deepEqual(steps, [stepPayload]);
  assert.deepEqual(logs, [logPayload]);
  assert.deepEqual(results, [resultPayload]);
  assert.deepEqual(ret, resultPayload);
});
