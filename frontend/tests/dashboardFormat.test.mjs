import test from "node:test";
import assert from "node:assert/strict";
import {
  stripLeadingFlagEmoji,
  curve,
  pushRate,
  bytes,
  duration,
  testLabel,
  trafficLabel,
  ms,
} from "../src/utils/dashboardFormat.ts";
test("no artificial samples or overshoot", () => {
  const id = (x) => x;
  for (const series of [[], [1], [NaN, 2]]) assert.equal(curve(series, id, id), "");
  const path = curve([1, 4, 1], id, id);
  assert.match(path, /^M0 1C/);
  assert.ok(path.includes(" 4 1 4C"));
  let rates = [];
  for (let up = 0; up < 50; up++) rates = pushRate(rates, { up, down: 0 });
  assert.equal(rates.length, 48);
  assert.equal(rates[0].up, 2);
  assert.equal(pushRate(rates, { up: -1 }), rates);
});
test("format fields with their measured source", () => {
  assert.equal(duration(90061), "1d 01h");
  assert.equal(duration(null), "—");
  assert.equal(bytes(0), "0 B");
  assert.equal(bytes(1536, true), "1.5 KB/s");
  assert.equal(ms(NaN), "—");
  assert.equal(testLabel("https://check.example.test/path?q=x"), "check.example.test");
  assert.equal(testLabel("invalid"), "—");
  assert.equal(trafficLabel("runtime_total"), "本次运行");
});

test("strip flags only from the leading display prefix", () => {
  for (const [name, display] of [
    ["🇺🇸US-CN2-GIA", "US-CN2-GIA"],
    ["🇯🇵 JP-CN2-GIA", "JP-CN2-GIA"],
    ["🇬🇧UK-Ali", "UK-Ali"],
    ["🇭🇰HK-Ali-1", "HK-Ali-1"],
    ["TYO-Edge-01", "TYO-Edge-01"],
    ["🇺🇸", "🇺🇸"],
    ["🇬🇧\uFE0F 🇺🇸 Edge 🇯🇵", "Edge 🇯🇵"],
    ["\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F} UK", "UK"],
  ])
    assert.equal(stripLeadingFlagEmoji(name), display);
});
