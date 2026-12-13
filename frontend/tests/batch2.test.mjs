import { test } from "node:test";
import assert from "node:assert/strict";
import { readPublishStream } from "../src/api/client.ts";
import { getDomainHierarchyCandidates, normalizeDomainCandidateInput } from "../src/utils/domainHierarchy.ts";
import { formatBytes, formatSpeed } from "../src/utils/format.ts";
import { copyToClipboard } from "../src/utils/settingsMeta.ts";
import { compactQuery, enqueueToast, hostCidr, pageOf, pageSlice, retryDelay, syncOutcome } from "../src/utils/viewState.ts";

test("1,000 rules keep original index and jump to a conflict across pages and filters", () => {
  const rows = Array.from({ length: 1000 }, (_, index) => ({ index }));
  const last = pageSlice(rows, 42, 50);
  assert.equal(last.page, 20);
  assert.equal(last.rows.length, 50);
  assert.equal(last.rows.at(-1).index, 999);
  assert.equal(pageOf(50, 50), 2);
  assert.equal(pageOf(949, 100), 10);
  for (const list of [rows, rows.filter(row => row.index % 3 === 0)]) {
    const position = list.findIndex(row => row.index === 987);
    const page = pageSlice(list, pageOf(position, 50), 50);
    assert.equal(page.rows[position - page.start].index, 987);
  }
  assert.deepEqual(pageSlice([], 3, 50), { page: 1, pages: 1, rows: [], start: 0 });
});

function stream(text) {
  return new ReadableStream({
    start(controller) {
      for (const byte of new TextEncoder().encode(text)) controller.enqueue(Uint8Array.of(byte));
      controller.close();
    },
  });
}

test("publish stream decodes fragmented Unicode, CRLF and LF frames and trailing result", async () => {
  const input = stream('event: log\r\ndata: {"message":"校验中"}\r\n\r\nevent: step\ndata: {"step":1}\n\nevent: result\r\ndata: {"passed":\r\ndata: true}');
  const seen = [];
  const result = await readPublishStream(input, { onLog: log => seen.push(log.message), onStep: step => seen.push(step.step),
    onResult: r => seen.push(r.passed) });
  assert.deepEqual(seen, ["校验中", 1, true]);
  assert.equal(result.passed, true);
  assert.equal(input.locked, false);
});

test("stream without a terminal result cannot authorize publishing and releases its reader even on error", async () => {
  const input = stream('event: log\ndata: {"message":"done"}\n\n');
  assert.equal(await readPublishStream(input, {}), null);
  assert.equal(input.locked, false);
  const malformed = stream("event: result\ndata: {\n\n");
  await assert.rejects(readPublishStream(malformed, {}), SyntaxError);
  assert.equal(malformed.locked, false);
});

test("sub-byte speeds use a valid unit", () => {
  for (const value of [Number.MIN_VALUE, 0.01, 0.5, 0.99]) {
    assert.match(formatBytes(value), /^\d+ B$/);
    assert.match(formatSpeed(value), /^\d+ B\/s$/);
  }
  assert.equal(formatSpeed(1024), "1.0 KB/s");
});

test("clipboard fallback honors a false result and removes the textarea", async t => {
  const original = Object.getOwnPropertyDescriptors(globalThis);
  const globals = { navigator: {}, HTMLElement: class {}, document: {
    body: { appendChild() {} }, createElement: () => ({ style: {}, select() {}, remove() { removed++; } }),
    execCommand: () => allowed,
  }};
  let allowed = false, removed = 0;
  for (const [name, value] of Object.entries(globals)) {
    Object.defineProperty(globalThis, name, { value, configurable: true });
    t.after(() => original[name] ? Object.defineProperty(globalThis, name, original[name]) : delete globalThis[name]);
  }
  await assert.rejects(copyToClipboard("example"), /复制失败/);
  allowed = true;
  await copyToClipboard("example");
  assert.equal(removed, 2);
  globals.navigator.clipboard = { async writeText() { throw Error("denied"); } };
  await assert.rejects(copyToClipboard("example"), /denied/);
  assert.equal(removed, 2);
});

test("toast queue coalesces matching messages without evicting distinct levels and caps at four", () => {
  let queue = [{ kind: "ok", text: "done" }];
  assert.equal(enqueueToast(queue, { ...queue[0] }), queue);
  queue = enqueueToast(queue, { kind: "warn", text: "done" });
  assert.equal(queue.length, 2);
  for (let i = 1; i <= 5; i++) queue = enqueueToast(queue, { kind: "info", text: String(i) });
  assert.deepEqual(queue.map(item => item.text), ["2", "3", "4", "5"]);
});

test("compact layout ends before desktop and retry delay is bounded", () => {
  assert.equal(compactQuery, "(max-width: 1023px)");
  assert.deepEqual([0, 1, 2, 30].map(retryDelay), [1500, 3000, 6000, 30000]);
});

test("domain promotion rejects ambiguous and unknown suffixes and stops before shared registries", () => {
  for (const raw of ["a..example.com", "...example.com", "a.example.com..", "a.example.com, b.org",
    "https://a.example.com/test\nb.example.com", "a.example.com/b.org", "a.b.unknown", "a.b.co.zz",
    "org.uk", "github.io", "203.0.113.1/32"]) assert.deepEqual(getDomainHierarchyCandidates(raw), [], raw);
  assert.equal(normalizeDomainCandidateInput("a..example.com"), "");
  assert.deepEqual(getDomainHierarchyCandidates("https://a.docs.example.co.uk:443/path").map(c => c.domain),
    ["a.docs.example.co.uk", "docs.example.co.uk", "example.co.uk"]);
  assert.equal(getDomainHierarchyCandidates("a.demo.github.io").at(-1).domain, "demo.github.io");
});

test("subscription sync outcomes are mutually exclusive, including a failed publish after a successful fetch", () => {
  const base = { ok: true, changed: false, auto_published: false };
  assert.equal(syncOutcome(base).label, "无变化");
  assert.equal(syncOutcome({ ...base, changed: true }).label, "待发布");
  assert.equal(syncOutcome({ ...base, changed: true, auto_published: true }).label, "已自动发布");
  assert.deepEqual(syncOutcome({ ...base, changed: true, auto_publish_error: "failed" }), { label: "自动发布失败", error: "failed" });
  assert.equal(syncOutcome({ ...base, ok: false, error: "failed" }).label, "拉取失败");
});

test("device addresses deduplicate against equivalent host masks without changing networks", () => {
  const ips = ["192.0.2.3", "192.0.2.3/32", "2001:DB8::1", "2001:db8::1/128", "192.0.2.0/24"];
  assert.deepEqual([...new Set(ips.map(hostCidr))], ["192.0.2.3/32", "2001:db8::1/128", "192.0.2.0/24"]);
});
