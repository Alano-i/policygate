import assert from "node:assert/strict";
import test from "node:test";
import {
  formatServerEndpoint,
  maskNodeLabel,
  maskServerEndpoint,
  maskServerHost,
  maskSni,
} from "../src/utils/serverMask.ts";

test("maskServerHost masks IPv4 preserving first and last octet", () => {
  assert.equal(maskServerHost("198.51.100.124"), "198.•••.•••.124");
  assert.equal(maskServerHost("203.0.113.7"), "203.•••.•••.7");
  assert.equal(maskServerHost("  192.0.2.1  "), "192.•••.•••.1");
});

test("maskServerHost masks IPv6 and IPv4-mapped IPv6 without leaking full IPv4", () => {
  assert.equal(maskServerHost("2001:db8:85a3::7334"), "2001:•••:7334");
  assert.equal(maskServerHost("[2001:db8:85a3::7334]"), "2001:•••:7334");
  assert.equal(maskServerHost("::1"), "•••:1");
  assert.equal(maskServerHost("::"), "•••");
  assert.equal(maskServerHost("::ffff:198.51.100.124"), "ffff:•••:198.•••.•••.124");
  assert.equal(maskServerHost("0:0:0:0:0:ffff:198.51.100.124"), "0:•••:198.•••.•••.124");
  assert.equal(maskServerHost("::198.51.100.124"), "•••:198.•••.•••.124");
});

test("maskServerHost masks multi-label and 2-label domains to first char cue", () => {
  assert.equal(maskServerHost("shop.example.org"), "s•••.•••");
  assert.equal(maskServerHost("example.com"), "e•••.•••");
  assert.equal(maskServerHost("a.b.c.example.net"), "a•••.•••");
  assert.equal(maskServerHost("shop.example.org."), "s•••.•••");
});

test("maskServerHost handles single-label hostnames, short hosts, and empty/dash inputs", () => {
  assert.equal(maskServerHost("localhost"), "l•••t");
  assert.equal(maskServerHost("vps"), "v•••s");
  assert.equal(maskServerHost("db"), "•••");
  assert.equal(maskServerHost("a"), "•••");
  assert.equal(maskServerHost(""), "");
  assert.equal(maskServerHost("   "), "");
  assert.equal(maskServerHost("-"), "-");
});

test("maskServerEndpoint formats host and port for IPv4, IPv6, IPv4-mapped IPv6, and domains", () => {
  assert.equal(maskServerEndpoint("198.51.100.124", 51719), "198.•••.•••.124:51719");
  assert.equal(maskServerEndpoint("2001:db8:85a3::7334", 443), "[2001:•••:7334]:443");
  assert.equal(maskServerEndpoint("[2001:db8:85a3::7334]", 443), "[2001:•••:7334]:443");
  assert.equal(maskServerEndpoint("::ffff:198.51.100.124", 443), "[ffff:•••:198.•••.•••.124]:443");
  assert.equal(maskServerEndpoint("shop.example.org", 443), "s•••.•••:443");
  assert.equal(maskServerEndpoint("example.com", "8443"), "e•••.•••:8443");
  assert.equal(maskServerEndpoint("shop.example.org"), "s•••.•••");
});

test("maskServerEndpoint parses pre-combined host:port even when a separate port is also passed", () => {
  assert.equal(maskServerEndpoint("198.51.100.124:51719"), "198.•••.•••.124:51719");
  assert.equal(maskServerEndpoint("[2001:db8:85a3::7334]:443"), "[2001:•••:7334]:443");
  assert.equal(maskServerEndpoint("shop.example.org:443"), "s•••.•••:443");
  assert.equal(maskServerEndpoint("shop.example.org:443", 443), "s•••.•••:443");
  assert.equal(maskServerEndpoint("198.51.100.124:51719", 51719), "198.•••.•••.124:51719");
  assert.equal(maskServerEndpoint("example.com:443"), "e•••.•••:443");
  assert.equal(maskServerEndpoint("2001:db8:85a3::7334"), "2001:•••:7334");
  assert.equal(maskServerEndpoint(""), "-");
  assert.equal(maskServerEndpoint("-"), "-");
});

test("maskSni masks SNI hostnames including accidental host:port values", () => {
  assert.equal(maskSni("shop.example.org"), "s•••.•••");
  assert.equal(maskSni("shop.example.org:443"), "s•••.•••");
  assert.equal(maskSni("www.example.com"), "w•••.•••");
  assert.equal(maskSni(""), "");
  assert.equal(maskSni("-"), "-");
});

test("maskNodeLabel masks auto-generated nameless import tags while preserving custom labels", () => {
  assert.equal(
    maskNodeLabel("trojan-shop.example.org:443", "shop.example.org", "shop.example.org"),
    "trojan-s•••.•••:443"
  );
  assert.equal(
    maskNodeLabel("[A] trojan-shop.example.org:443", "shop.example.org"),
    "[A] trojan-s•••.•••:443"
  );
  assert.equal(
    maskNodeLabel("vless-198.51.100.124:51719", "198.51.100.124", "www.example.com"),
    "vless-198.•••.•••.124:51719"
  );
  assert.equal(
    maskNodeLabel("hy2-[2001:db8:85a3::7334]:443", "2001:db8:85a3::7334", "edge.example.net"),
    "hy2-[2001:•••:7334]:443"
  );
  assert.equal(
    maskNodeLabel("node-www.example.com", "198.51.100.124", "www.example.com"),
    "node-w•••.•••"
  );
  assert.equal(
    maskNodeLabel("🇯🇵 日本-东京-01", "shop.example.org", "shop.example.org"),
    "🇯🇵 日本-东京-01"
  );
});

test("formatServerEndpoint formats unmasked endpoints cleanly including IPv6 brackets and pre-combined input", () => {
  assert.equal(formatServerEndpoint("shop.example.org", 443), "shop.example.org:443");
  assert.equal(formatServerEndpoint("shop.example.org:443", 443), "shop.example.org:443");
  assert.equal(formatServerEndpoint("198.51.100.124", 51719), "198.51.100.124:51719");
  assert.equal(formatServerEndpoint("2001:db8:85a3::7334", 443), "[2001:db8:85a3::7334]:443");
  assert.equal(formatServerEndpoint("[2001:db8:85a3::7334]", 443), "[2001:db8:85a3::7334]:443");
  assert.equal(formatServerEndpoint(""), "-");
});
