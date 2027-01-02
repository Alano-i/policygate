import test from "node:test";
import assert from "node:assert/strict";
import {
  createSerialUpdatePoller,
  createSilentRefreshController,
  displayVer,
  evaluateUpdatePollError,
  formatBackupTime,
  formatKernelRestartHint,
  formatKernelTaskStartToast,
  formatKernelUpgradeConfirm,
  formatShortTime,
  getUpdatePollBackoffMs,
  isKernelTask,
  isTransientUpdatePollError,
  parseMarkdownBlocks,
  resolveKernelSpanBadge,
  resolveKernelUpdateBadge,
  resolveUpdateBadge,
  runWithRequestTimeout,
  shouldShowKernelUpdateBadge,
  UPDATE_POLL_BASE_MS,
  UPDATE_POLL_MAX_CONSECUTIVE_ERRORS,
  UPDATE_POLL_MAX_FAILURE_WINDOW_MS,
  UPDATE_POLL_REQUEST_TIMEOUT_MS,
  UpdateRequestTimeoutError,
} from "../src/utils/systemUpdate.ts";

function createFakeTimerEnv(startMs = 0) {
  let nowMs = startMs;
  let nextId = 1;
  const timers = new Map();
  return {
    env: {
      setTimeout(fn, ms) {
        const id = nextId++;
        timers.set(id, { fn, ms, fireAt: nowMs + ms });
        return id;
      },
      clearTimeout(id) {
        timers.delete(id);
      },
      now: () => nowMs,
    },
    now: () => nowMs,
    advance(ms) {
      nowMs += ms;
    },
    count: () => timers.size,
    delays: () => Array.from(timers.values()).map((t) => t.ms),
    flushNext() {
      let chosen = null;
      for (const [id, entry] of timers.entries()) {
        if (!chosen || entry.fireAt < chosen.entry.fireAt) {
          chosen = { id, entry };
        }
      }
      if (!chosen) return null;
      timers.delete(chosen.id);
      nowMs = Math.max(nowMs, chosen.entry.fireAt);
      chosen.entry.fn();
      return chosen.entry.ms;
    },
  };
}

function createDeferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

test("parseMarkdownBlocks preserves original author & PR labels and parses headings, lists, paragraphs, and fences", () => {
  const body = [
    "* feat: ✨ 新增爱快 (iKuai) 局域网设备名称同步支持 by @Alano-i in #18",
    "* fix(ui): make subscription link copy work over plain HTTP by @anlostyle in #9",
    "",
    "### 升级提示",
    "本次升级保持配置兼容。",
    "```bash",
    "policygate-manage status",
    "```",
  ].join("\n");

  const blocks = parseMarkdownBlocks(body);
  assert.deepEqual(blocks, [
    {
      kind: "list",
      items: [
        "feat: ✨ 新增爱快 (iKuai) 局域网设备名称同步支持 by @Alano-i in #18",
        "fix(ui): make subscription link copy work over plain HTTP by @anlostyle in #9",
      ],
    },
    { kind: "heading", text: "升级提示" },
    { kind: "paragraph", text: "本次升级保持配置兼容。" },
    { kind: "paragraph", text: "`policygate-manage status`" },
  ]);
});

test("resolveUpdateBadge distinguishes update available, latest, failed, and unchecked states", () => {
  assert.deepEqual(
    resolveUpdateBadge({ has_update: true, latest_tag: "v2.1.0", check_error: "" }),
    { label: "新版本 v2.1.0", tone: "good" }
  );
  assert.deepEqual(
    resolveUpdateBadge({ has_update: false, latest_tag: "v2.1.0", check_error: "" }),
    { label: "已是最新", tone: "neutral" }
  );
  assert.deepEqual(
    resolveUpdateBadge({ has_update: false, latest_tag: "", check_error: "HTTP 502" }),
    { label: "检查失败", tone: "warning" }
  );
  assert.deepEqual(
    resolveUpdateBadge({ has_update: false, latest_tag: "", check_error: "" }),
    { label: "未检查", tone: "neutral" }
  );
});

test("displayVer and timestamp formatters handle edge values cleanly", () => {
  assert.equal(displayVer("2.1.0"), "v2.1.0");
  assert.equal(displayVer("v2.1.0"), "v2.1.0");
  assert.equal(displayVer("V2.1.0"), "v2.1.0");
  assert.equal(displayVer("  2.1.0-rc1  "), "v2.1.0-rc1");
  assert.equal(displayVer("dev"), "dev");
  assert.equal(displayVer("   "), "");
  assert.equal(displayVer(""), "");
  assert.equal(displayVer(undefined), "");

  const now = new Date(2026, 11, 26, 16, 0, 0);
  const today = new Date(2026, 11, 26, 15, 30, 0).toISOString();
  const yesterday = new Date(2026, 11, 25, 23, 15, 0).toISOString();
  assert.equal(formatShortTime(today, now), "15:30");
  assert.equal(formatShortTime(yesterday, now), "昨天 23:15");
  assert.equal(formatShortTime("", now), "未检查");
  assert.equal(formatBackupTime(today, now), "今天 15:30");
});

test("kernel update helper badges, span classification, and manual confirm copy", () => {
  assert.equal(isKernelTask({ action: "kernel_upgrade" }), true);
  assert.equal(isKernelTask({ action: "kernel_rollback" }), true);
  assert.equal(isKernelTask({ action: "upgrade" }), false);
  assert.equal(isKernelTask(null), false);

  assert.deepEqual(resolveKernelSpanBadge("patch"), { label: "补丁更新", tone: "good" });
  assert.deepEqual(resolveKernelSpanBadge("minor"), { label: "次版本更新", tone: "warning" });
  assert.deepEqual(resolveKernelSpanBadge("major"), { label: "大版本更新", tone: "warning" });
  assert.equal(resolveKernelSpanBadge(""), null);

  assert.deepEqual(
    resolveKernelUpdateBadge({ has_update: true, latest_tag: "v1.14.12", check_error: "", enabled: true }),
    { label: "新版本 v1.14.12", tone: "good" }
  );
  assert.deepEqual(
    resolveKernelUpdateBadge({ has_update: false, latest_tag: "v1.14.12", check_error: "", enabled: true }),
    { label: "已是最新", tone: "neutral" }
  );
  assert.deepEqual(
    resolveKernelUpdateBadge({ has_update: false, latest_tag: "", check_error: "timeout", enabled: true }),
    { label: "检查失败", tone: "warning" }
  );
  assert.deepEqual(
    resolveKernelUpdateBadge({ has_update: true, latest_tag: "v1.14.12", check_error: "", enabled: false }),
    { label: "已禁用", tone: "neutral" }
  );

  const patchConfirm = formatKernelUpgradeConfirm("1.14.9", "v1.14.12", "patch", false);
  assert.match(patchConfirm.summary, /policygate-gateway/);
  assert.match(patchConfirm.summary, /面板保持在线/);
  assert.match(patchConfirm.summary, /自动回滚/);
  assert.equal(patchConfirm.caution, undefined);

  const aioConfirm = formatKernelUpgradeConfirm("1.14.9", "v1.14.12", "patch", true);
  assert.match(aioConfirm.summary, /policygate-aio/);
  assert.match(aioConfirm.summary, /短暂断连/);
  assert.doesNotMatch(aioConfirm.summary, /面板保持在线/);
  assert.doesNotMatch(aioConfirm.summary, /仅重启/);

  assert.match(formatKernelRestartHint(false), /stack 模式/);
  assert.match(formatKernelRestartHint(false), /面板保持在线/);
  assert.match(formatKernelRestartHint(true), /AIO 模式/);
  assert.match(formatKernelRestartHint(true), /短暂断连/);
  assert.doesNotMatch(formatKernelRestartHint(true), /面板保持在线/);

  assert.match(formatKernelTaskStartToast("kernel_upgrade", "1.14.12", false), /仅重启网关，面板保持在线/);
  assert.match(formatKernelTaskStartToast("kernel_upgrade", "1.14.12", true), /AIO 模式将重启一体化服务/);
  assert.doesNotMatch(formatKernelTaskStartToast("kernel_rollback", "1.14.9", true), /面板保持在线/);

  const minorConfirm = formatKernelUpgradeConfirm("1.14.9", "v1.15.0", "minor");
  assert.match(minorConfirm.caution || "", /次版本更新/);
  assert.match(minorConfirm.caution || "", /sing-box check/);

  const majorConfirm = formatKernelUpgradeConfirm("1.14.9", "v2.0.0", "major");
  assert.match(majorConfirm.caution || "", /大版本更新/);
  assert.match(majorConfirm.caution || "", /5 个历史版本/);
});

test("shouldShowKernelUpdateBadge hides green dot badge for Docker, remote, and disabled environments", () => {
  assert.equal(
    shouldShowKernelUpdateBadge({ enabled: true, can_update: true, has_update: true, latest_tag: "v1.15.0" }),
    true
  );
  assert.equal(
    shouldShowKernelUpdateBadge({ enabled: true, can_update: false, has_update: true, latest_tag: "v1.15.0" }),
    false
  );
  assert.equal(
    shouldShowKernelUpdateBadge({ enabled: false, can_update: true, has_update: true, latest_tag: "v1.15.0" }),
    false
  );
  assert.equal(
    shouldShowKernelUpdateBadge({ enabled: true, can_update: true, has_update: false, latest_tag: "v1.15.0" }),
    false
  );
  assert.equal(
    shouldShowKernelUpdateBadge({ enabled: true, can_update: true, has_update: true, latest_tag: "" }),
    false
  );
  assert.equal(shouldShowKernelUpdateBadge(null), false);
});

test("update poll backoff and error classification step 2s -> 3s -> 5s, honor failure window, and exit immediately on non-transient HTTP errors", () => {
  assert.equal(getUpdatePollBackoffMs(0), UPDATE_POLL_BASE_MS);
  assert.equal(getUpdatePollBackoffMs(1), 2000);
  assert.equal(getUpdatePollBackoffMs(2), 3000);
  assert.equal(getUpdatePollBackoffMs(3), 5000);
  assert.equal(getUpdatePollBackoffMs(10), 5000);

  // Network errors, request timeouts, and gateway/restart statuses are transient.
  assert.equal(isTransientUpdatePollError(new TypeError("Failed to fetch")), true);
  assert.equal(isTransientUpdatePollError(new UpdateRequestTimeoutError(UPDATE_POLL_REQUEST_TIMEOUT_MS)), true);
  for (const status of [408, 429, 500, 502, 503, 504]) {
    assert.equal(isTransientUpdatePollError({ status, message: `HTTP ${status}` }), true);
  }

  // Non-transient client/permission/not-found errors stop immediately.
  for (const status of [400, 401, 403, 404, 405, 422]) {
    assert.equal(isTransientUpdatePollError({ status, message: `HTTP ${status}` }), false);
    const decision = evaluateUpdatePollError({ status, message: `HTTP ${status}` }, 1);
    assert.equal(decision.action, "stop");
    assert.match(decision.errorMessage, new RegExp(`HTTP ${status}`));
  }

  // Transient error stops once consecutive error cap OR elapsed failure window is reached.
  const beforeCap = evaluateUpdatePollError(
    { status: 502, message: "HTTP 502" },
    UPDATE_POLL_MAX_CONSECUTIVE_ERRORS - 1,
    { elapsedMs: 50_000 }
  );
  assert.equal(beforeCap.action, "continue");
  assert.equal(beforeCap.delayMs, 5000);

  const atCap = evaluateUpdatePollError(
    { status: 502, message: "HTTP 502" },
    UPDATE_POLL_MAX_CONSECUTIVE_ERRORS,
    { elapsedMs: 55_000 }
  );
  assert.equal(atCap.action, "stop");
  assert.match(atCap.errorMessage, /HTTP 502/);

  const atWindowCap = evaluateUpdatePollError(
    new UpdateRequestTimeoutError(UPDATE_POLL_REQUEST_TIMEOUT_MS),
    5,
    { elapsedMs: 55_000, maxFailureWindowMs: UPDATE_POLL_MAX_FAILURE_WINDOW_MS }
  );
  assert.equal(atWindowCap.action, "stop");
  assert.match(atWindowCap.errorMessage, /状态查询超时/);
});

test("runWithRequestTimeout distinguishes timeout from active parent cancellation and always clears timers", async () => {
  // 1. Timeout aborts inner signal and rejects with UpdateRequestTimeoutError.
  {
    const timers = createFakeTimerEnv();
    let capturedSignal = null;
    const p = runWithRequestTimeout(
      (signal) => {
        capturedSignal = signal;
        return new Promise(() => {});
      },
      { timeoutMs: 8000, timerEnv: timers.env }
    );
    await new Promise((r) => setImmediate(r));
    assert.ok(capturedSignal);
    assert.equal(capturedSignal.aborted, false);
    assert.deepEqual(timers.delays(), [8000]);

    timers.flushNext();
    await assert.rejects(p, (err) => err instanceof UpdateRequestTimeoutError);
    assert.equal(capturedSignal.aborted, true);
    assert.equal(timers.count(), 0);
  }

  // 2. Parent abort cancels immediately with AbortError and clears timeout timer.
  {
    const timers = createFakeTimerEnv();
    const parent = new AbortController();
    let capturedSignal = null;
    const p = runWithRequestTimeout(
      (signal) => {
        capturedSignal = signal;
        return new Promise(() => {});
      },
      { timeoutMs: 8000, parentSignal: parent.signal, timerEnv: timers.env }
    );
    await new Promise((r) => setImmediate(r));
    assert.equal(timers.count(), 1);
    parent.abort();
    await assert.rejects(p, (err) => err && err.name === "AbortError");
    assert.equal(capturedSignal.aborted, true);
    assert.equal(timers.count(), 0);
  }
});

test("createSerialUpdatePoller enforces single in-flight request, backoff recovery, non-transient exit, and abort on stop", async () => {
  // 1. Strict serial scheduling + backoff progression + restart recovery to terminal state.
  {
    const timers = createFakeTimerEnv();
    let inFlight = 0;
    let maxInFlight = 0;
    let attempts = 0;
    let reconnectingCalls = 0;
    const received = [];
    const errorExits = [];
    const pending = [];

    const poller = createSerialUpdatePoller({
      timerEnv: timers.env,
      maxConsecutiveErrors: 5,
      fetchStatus: () => {
        attempts += 1;
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        const d = createDeferred();
        pending.push(d);
        return d.promise.finally(() => {
          inFlight -= 1;
        });
      },
      onData: (data) => {
        received.push(data);
        return data.state === "running";
      },
      onReconnecting: () => {
        reconnectingCalls += 1;
      },
      onErrorExit: (msg) => {
        errorExits.push(msg);
      },
    });

    poller.start();
    assert.deepEqual(timers.delays(), [2000]);

    // Trigger poll #1; while still in-flight, only the per-attempt timeout timer exists.
    assert.equal(timers.flushNext(), 2000);
    await new Promise((r) => setImmediate(r));
    assert.equal(attempts, 1);
    assert.equal(inFlight, 1);
    assert.deepEqual(timers.delays(), [UPDATE_POLL_REQUEST_TIMEOUT_MS]);

    // Fail #1 (network error) -> reconnect + 2000ms backoff.
    pending.shift().reject(new TypeError("Failed to fetch"));
    await new Promise((r) => setImmediate(r));
    assert.equal(reconnectingCalls, 1);
    assert.deepEqual(timers.delays(), [2000]);

    // Fail #2 (HTTP 502) -> reconnect + 3000ms backoff.
    assert.equal(timers.flushNext(), 2000);
    await new Promise((r) => setImmediate(r));
    pending.shift().reject(Object.assign(new Error("HTTP 502"), { status: 502 }));
    await new Promise((r) => setImmediate(r));
    assert.equal(reconnectingCalls, 2);
    assert.deepEqual(timers.delays(), [3000]);

    // Fail #3 (HTTP 503) -> reconnect + 5000ms backoff.
    assert.equal(timers.flushNext(), 3000);
    await new Promise((r) => setImmediate(r));
    pending.shift().reject(Object.assign(new Error("HTTP 503"), { status: 503 }));
    await new Promise((r) => setImmediate(r));
    assert.equal(reconnectingCalls, 3);
    assert.deepEqual(timers.delays(), [5000]);

    // Poll #4 succeeds while still running -> resets backoff to 2000ms.
    assert.equal(timers.flushNext(), 5000);
    await new Promise((r) => setImmediate(r));
    pending.shift().resolve({ state: "running", progress: 80 });
    await new Promise((r) => setImmediate(r));
    assert.equal(received.length, 1);
    assert.deepEqual(timers.delays(), [2000]);

    // Poll #5 succeeds with terminal state -> stops polling cleanly.
    assert.equal(timers.flushNext(), 2000);
    await new Promise((r) => setImmediate(r));
    pending.shift().resolve({ state: "succeeded", progress: 100 });
    await new Promise((r) => setImmediate(r));
    assert.equal(received.length, 2);
    assert.equal(timers.count(), 0);
    assert.equal(maxInFlight, 1, "must never issue concurrent poll requests");
    assert.deepEqual(errorExits, []);
  }

  // 2. Non-transient 403 exits immediately without scheduling retries or faking reconnect.
  {
    const timers = createFakeTimerEnv();
    let reconnectingCalls = 0;
    const errorExits = [];

    const poller = createSerialUpdatePoller({
      timerEnv: timers.env,
      fetchStatus: async () => {
        throw Object.assign(new Error("HTTP 403 Forbidden"), { status: 403 });
      },
      onData: () => true,
      onReconnecting: () => {
        reconnectingCalls += 1;
      },
      onErrorExit: (msg) => {
        errorExits.push(msg);
      },
    });

    poller.start();
    assert.equal(timers.flushNext(), 2000);
    await new Promise((r) => setImmediate(r));
    assert.equal(reconnectingCalls, 0);
    assert.equal(timers.count(), 0);
    assert.equal(errorExits.length, 1);
    assert.match(errorExits[0], /403/);
  }

  // 3. Persistent transient errors exit cleanly at maxConsecutiveErrors cap.
  {
    const timers = createFakeTimerEnv();
    let reconnectingCalls = 0;
    const errorExits = [];

    const poller = createSerialUpdatePoller({
      timerEnv: timers.env,
      maxConsecutiveErrors: 3,
      fetchStatus: async () => {
        throw Object.assign(new Error("HTTP 502"), { status: 502 });
      },
      onData: () => true,
      onReconnecting: () => {
        reconnectingCalls += 1;
      },
      onErrorExit: (msg) => {
        errorExits.push(msg);
      },
    });

    poller.start();
    assert.equal(timers.flushNext(), 2000);
    await new Promise((r) => setImmediate(r));
    assert.equal(timers.flushNext(), 2000);
    await new Promise((r) => setImmediate(r));
    assert.equal(timers.flushNext(), 3000);
    await new Promise((r) => setImmediate(r));

    assert.equal(reconnectingCalls, 2);
    assert.equal(timers.count(), 0);
    assert.equal(errorExits.length, 1);
    assert.match(errorExits[0], /HTTP 502/);
  }

  // 4. stop() aborts in-flight AbortSignal, clears all timers, and suppresses late callbacks.
  {
    const timers = createFakeTimerEnv();
    const deferred = createDeferred();
    let capturedSignal = null;
    let dataCalls = 0;
    let errorCalls = 0;

    const poller = createSerialUpdatePoller({
      timerEnv: timers.env,
      fetchStatus: (signal) => {
        capturedSignal = signal;
        return deferred.promise;
      },
      onData: () => {
        dataCalls += 1;
        return true;
      },
      onReconnecting: () => {
        errorCalls += 1;
      },
      onErrorExit: () => {
        errorCalls += 1;
      },
    });

    poller.start();
    assert.equal(timers.flushNext(), 2000);
    await new Promise((r) => setImmediate(r));
    assert.ok(capturedSignal);
    assert.equal(capturedSignal.aborted, false);

    poller.stop();
    assert.equal(capturedSignal.aborted, true);
    assert.equal(timers.count(), 0);

    // Late resolution after stop must be ignored.
    deferred.resolve({ state: "running" });
    await new Promise((r) => setImmediate(r));
    assert.equal(dataCalls, 0);
    assert.equal(errorCalls, 0);
    assert.equal(timers.count(), 0);
  }
});

test("createSerialUpdatePoller recovers from hung TCP socket via per-request timeout and exits to manual refresh once recovery window expires", async () => {
  // Case A: R1 repro — poll #1 returns 502, poll #2 hangs forever, poll #3 succeeds with terminal state.
  {
    const timers = createFakeTimerEnv();
    let attempts = 0;
    let hungSignal = null;
    let reconnectingCalls = 0;
    const received = [];
    const errorExits = [];

    const poller = createSerialUpdatePoller({
      timerEnv: timers.env,
      requestTimeoutMs: 8000,
      fetchStatus: (signal) => {
        attempts += 1;
        if (attempts === 1) {
          return Promise.reject(Object.assign(new Error("HTTP 502"), { status: 502 }));
        }
        if (attempts === 2) {
          hungSignal = signal;
          // Simulate a hung TCP socket that never resolves on its own.
          return new Promise(() => {});
        }
        return Promise.resolve({ state: "succeeded", version: "1.14.12" });
      },
      onData: (data) => {
        received.push(data);
        return data.state === "running";
      },
      onReconnecting: () => {
        reconnectingCalls += 1;
      },
      onErrorExit: (msg) => {
        errorExits.push(msg);
      },
    });

    poller.start();
    // Poll #1 at t=2s -> 502 -> backoff 2s.
    assert.equal(timers.flushNext(), 2000);
    await new Promise((r) => setImmediate(r));
    assert.equal(reconnectingCalls, 1);
    assert.deepEqual(timers.delays(), [2000]);

    // Poll #2 at t=4s -> hangs -> request timeout fires at t=12s (8s) -> aborts hung socket & backs off 3s.
    assert.equal(timers.flushNext(), 2000);
    await new Promise((r) => setImmediate(r));
    assert.ok(hungSignal);
    assert.equal(hungSignal.aborted, false);
    assert.deepEqual(timers.delays(), [8000]);

    assert.equal(timers.flushNext(), 8000);
    await new Promise((r) => setImmediate(r));
    assert.equal(hungSignal.aborted, true, "hung TCP socket must be aborted on request timeout");
    assert.equal(reconnectingCalls, 2);
    assert.deepEqual(timers.delays(), [3000]);

    // Poll #3 at t=15s -> succeeds with terminal state -> stops polling cleanly.
    assert.equal(timers.flushNext(), 3000);
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(received, [{ state: "succeeded", version: "1.14.12" }]);
    assert.deepEqual(errorExits, []);
    assert.equal(timers.count(), 0);
  }

  // Case B: Persistent hung sockets keep retrying through >= 45s AIO recovery window, then exit cleanly to manual refresh.
  {
    const timers = createFakeTimerEnv();
    const signals = [];
    let reconnectingCalls = 0;
    const errorExits = [];

    const poller = createSerialUpdatePoller({
      timerEnv: timers.env,
      requestTimeoutMs: 8000,
      maxFailureWindowMs: 60_000,
      fetchStatus: (signal) => {
        signals.push(signal);
        return new Promise(() => {});
      },
      onData: () => true,
      onReconnecting: () => {
        reconnectingCalls += 1;
      },
      onErrorExit: (msg) => {
        errorExits.push(msg);
      },
    });

    poller.start();
    let safety = 0;
    while (timers.count() > 0 && safety < 50) {
      safety += 1;
      timers.flushNext();
      await new Promise((r) => setImmediate(r));
    }

    assert.equal(errorExits.length, 1, "continuous hung sockets must exit to error state");
    assert.match(errorExits[0], /状态查询超时/);
    assert.equal(timers.count(), 0);
    assert.ok(signals.every((s) => s.aborted), "every timed-out attempt must abort its fetch signal");
    // Total elapsed from first poll start (t=2000ms) must preserve >= 45s recovery window and stay <= 60s.
    const failureElapsedMs = timers.now() - 2000;
    assert.ok(
      failureElapsedMs >= 45_000 && failureElapsedMs <= 60_000,
      `expected failure window in [45s, 60s], got ${failureElapsedMs}ms`
    );
    assert.equal(reconnectingCalls, signals.length - 1);
  }

  // Case C: Active stop() during a hung socket aborts immediately and fires zero callbacks.
  {
    const timers = createFakeTimerEnv();
    let capturedSignal = null;
    let callbacks = 0;

    const poller = createSerialUpdatePoller({
      timerEnv: timers.env,
      requestTimeoutMs: 8000,
      fetchStatus: (signal) => {
        capturedSignal = signal;
        return new Promise(() => {});
      },
      onData: () => {
        callbacks += 1;
        return true;
      },
      onReconnecting: () => {
        callbacks += 1;
      },
      onErrorExit: () => {
        callbacks += 1;
      },
    });

    poller.start();
    assert.equal(timers.flushNext(), 2000);
    await new Promise((r) => setImmediate(r));
    assert.ok(capturedSignal);
    assert.equal(timers.count(), 1);

    poller.stop();
    await new Promise((r) => setImmediate(r));
    assert.equal(capturedSignal.aborted, true);
    assert.equal(timers.count(), 0);
    assert.equal(callbacks, 0);
  }
});

test("reopen running-task polling (initialDelayMs: 0) queries immediately once and silent refresh cancellation prevents stale idle overwrite", async () => {
  // 1. Reopening drawer on a cached running task starts immediately (initialDelayMs: 0),
  // keeps maxInFlight === 1 even if slow (>2s), and delivers terminal state cleanly.
  {
    const timers = createFakeTimerEnv();
    const first = createDeferred();
    let attempts = 0;
    let inFlight = 0;
    let maxInFlight = 0;
    const terminalHandled = [];

    const poller = createSerialUpdatePoller({
      initialDelayMs: 0,
      timerEnv: timers.env,
      fetchStatus: () => {
        attempts += 1;
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        return first.promise.finally(() => {
          inFlight -= 1;
        });
      },
      onData: (data) => {
        if (data.state !== "running") terminalHandled.push(data);
        return data.state === "running";
      },
      onReconnecting: () => {},
      onErrorExit: () => {},
    });

    poller.start();
    await new Promise((r) => setImmediate(r));
    assert.equal(attempts, 1, "initialDelayMs: 0 must fire first GET immediately");
    assert.equal(inFlight, 1);

    // Even after 3s elapses while the first GET is slow, no second concurrent GET is issued.
    timers.advance(3000);
    assert.equal(attempts, 1);
    assert.equal(maxInFlight, 1);

    first.resolve({ state: "succeeded", action: "kernel_upgrade", target: "1.14.12" });
    await new Promise((r) => setImmediate(r));
    assert.equal(terminalHandled.length, 1);
    assert.equal(timers.count(), 0, "terminal state stops polling without extra requests");
  }

  // 2. Non-running silent refresh cancelled when user starts upgrade/rollback never writes stale idle back.
  {
    const timers = createFakeTimerEnv();
    const silent = createSilentRefreshController({ timeoutMs: 8000, timerEnv: timers.env });
    const staleGet = createDeferred();
    let capturedSignal = null;
    const applied = [];

    const refreshPromise = silent.run(
      (signal) => {
        capturedSignal = signal;
        return staleGet.promise;
      },
      (fresh) => {
        applied.push(fresh);
      }
    );

    await new Promise((r) => setImmediate(r));
    assert.ok(capturedSignal);
    assert.equal(capturedSignal.aborted, false);

    // User clicks "立即更新" before silent GET returns -> cancels silent refresh and writes running state.
    silent.cancel();
    assert.equal(capturedSignal.aborted, true);
    assert.equal(timers.count(), 0);

    // Even if the stale GET resolves later with old idle snapshot, it is discarded.
    staleGet.resolve({ task: { state: "idle" } });
    const didApply = await refreshPromise;
    assert.equal(didApply, false);
    assert.deepEqual(applied, []);
  }

  // 3. Uncancelled silent refresh applies fresh data and clears its timeout timer.
  {
    const timers = createFakeTimerEnv();
    const silent = createSilentRefreshController({ timeoutMs: 8000, timerEnv: timers.env });
    const applied = [];
    const didApply = await silent.run(
      async () => ({ current_version: "2.3.1", task: { state: "idle" } }),
      (fresh) => applied.push(fresh)
    );
    assert.equal(didApply, true);
    assert.deepEqual(applied, [{ current_version: "2.3.1", task: { state: "idle" } }]);
    assert.equal(timers.count(), 0);
  }
});
