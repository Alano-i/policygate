import assert from "node:assert/strict";
import test from "node:test";
import { asnLabel, availability, countryPill, downloadRate, exitBadge, serviceBadge } from "../src/utils/exitProbe.ts";

test("compact identity labels tolerate incomplete providers", () => {
  assert.equal(countryPill("jp", true), "🇯🇵 JP");
  assert.equal(countryPill("USA"), "");
  assert.equal(asnLabel(0), "");
  assert.equal(exitBadge({ country_code: "us", asn: 13335 }), "US · AS13335");
  assert.equal(exitBadge({ country_code: "CA", asn: 0 }), "CA");
  assert.equal(exitBadge({ country_code: "", asn: 64500 }), "AS64500");
});

test("download units have independent precision", () => {
  assert.equal(downloadRate(184.62, "Mbps"), "184.6 Mbps");
  assert.equal(downloadRate(23.08, "MB/s"), "23.08 MB/s");
  assert.equal(downloadRate(NaN, "MB/s"), "—");
});

test("service tones and summary distinguish partial access from failed samples", () => {
  assert.deepEqual(serviceBadge({ id: "netflix", status: "limited", detail: "仅自制剧" }), { label: "仅自制剧", tone: "warning" });
  assert.equal(serviceBadge({ status: "available" }).tone, "good");
  assert.equal(serviceBadge({ status: "blocked" }).tone, "critical");
  assert.equal(serviceBadge({ status: "error" }).tone, "muted");
  assert.deepEqual(availability(["available", "blocked", "limited", "error", "available"].map(status => ({ status }))),
    { available: 2, limited: 1, blocked: 1, error: 1 });
});
