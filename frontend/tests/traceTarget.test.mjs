import assert from "node:assert/strict";
import test from "node:test";
import { normalizeTraceTarget } from "../src/utils/traceTarget.ts";

test("normalizeTraceTarget handles bare domains, casing, trailing dots, and whitespace", () => {
  assert.equal(normalizeTraceTarget("example.com"), "example.com");
  assert.equal(normalizeTraceTarget("  Sub.Example.ORG.  "), "sub.example.org");
  assert.equal(normalizeTraceTarget("  \t\n  "), "");
  assert.equal(normalizeTraceTarget(""), "");
});

test("normalizeTraceTarget extracts clean host from full URLs and host:port", () => {
  assert.equal(normalizeTraceTarget("https://a.b:8443/x"), "a.b");
  assert.equal(normalizeTraceTarget("http://user:pass@Sub.Example.COM:8080/path?q=1#top"), "sub.example.com");
  assert.equal(normalizeTraceTarget("//cdn.example.net/static/app.js"), "cdn.example.net");
  assert.equal(normalizeTraceTarget("example.org/docs?tab=1#sec"), "example.org");
  assert.equal(normalizeTraceTarget("example.org:443"), "example.org");
  assert.equal(normalizeTraceTarget("https://"), "");
  assert.equal(normalizeTraceTarget("https:///only-path"), "");
});

test("normalizeTraceTarget preserves bare IPv4 and strips URL wrappers/ports", () => {
  assert.equal(normalizeTraceTarget("1.1.1.1"), "1.1.1.1");
  assert.equal(normalizeTraceTarget("  8.8.8.8  "), "8.8.8.8");
  assert.equal(normalizeTraceTarget("203.0.113.50:443"), "203.0.113.50");
  assert.equal(normalizeTraceTarget("https://1.1.1.1:8443/dns-query?name=example.com"), "1.1.1.1");
});

test("normalizeTraceTarget preserves bare IPv6 and unwraps bracketed IPv6 URLs", () => {
  assert.equal(normalizeTraceTarget("2606:4700:4700::1111"), "2606:4700:4700::1111");
  assert.equal(normalizeTraceTarget("  2001:4860:4860::8888  "), "2001:4860:4860::8888");
  assert.equal(normalizeTraceTarget("2001:DB8::1"), "2001:db8::1");
  assert.equal(normalizeTraceTarget("::1"), "::1");
  assert.equal(normalizeTraceTarget("[2606:4700:4700::1111]"), "2606:4700:4700::1111");
  assert.equal(normalizeTraceTarget("[2606:4700:4700::1111]:443"), "2606:4700:4700::1111");
  assert.equal(normalizeTraceTarget("https://[2606:4700:4700::1111]:8443/x?a=1#frag"), "2606:4700:4700::1111");
});
