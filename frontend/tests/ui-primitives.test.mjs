import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  hasRenderableNode,
  isDrawerModal,
  MOBILE_DRAWER_MEDIA_QUERY,
  resolveOptionCardNextIndex,
  resolveSegmentedNextIndex,
} from "../src/components/ui/helpers.ts";

function readSrc(relPath) {
  return fs.readFileSync(new URL(`../src/${relPath}`, import.meta.url), "utf8");
}

function hexToRgb(hex) {
  const clean = hex.replace("#", "");
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function mixSrgb(c1, c2, ratio1) {
  return [
    c1[0] * ratio1 + c2[0] * (1 - ratio1),
    c1[1] * ratio1 + c2[1] * (1 - ratio1),
    c1[2] * ratio1 + c2[2] * (1 - ratio1),
  ];
}

function relativeLuminance(rgb) {
  const toLin = (v) => {
    const s = v / 255;
    return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  const [r, g, b] = rgb.map(toLin);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(c1, c2) {
  const l1 = relativeLuminance(c1);
  const l2 = relativeLuminance(c2);
  const [hi, lo] = l1 >= l2 ? [l1, l2] : [l2, l1];
  return (hi + 0.05) / (lo + 0.05);
}

test("UI primitive pure helpers handle non-renderable nodes, drawer modal mode, and keyboard focus navigation", () => {
  // SectionCard / SubSection renderability guard
  assert.equal(hasRenderableNode(undefined), false);
  assert.equal(hasRenderableNode(null), false);
  assert.equal(hasRenderableNode(false), false);
  assert.equal(hasRenderableNode(true), false);
  assert.equal(hasRenderableNode(0), true);
  assert.equal(hasRenderableNode("Title"), true);
  assert.equal(hasRenderableNode({ type: "span" }), true);

  // Drawer mobile-modal resolution aligns with Drawer lg:hidden backdrop (<= 1023px)
  assert.equal(MOBILE_DRAWER_MEDIA_QUERY, "(max-width: 1023px)");
  assert.equal(isDrawerModal("dialog", "always", false), true);
  assert.equal(isDrawerModal("dialog", "none", false), true);
  assert.equal(isDrawerModal("complementary", "mobile", false), false);
  assert.equal(isDrawerModal("complementary", "mobile", true), true);
  assert.equal(isDrawerModal("complementary", "none", true), false);

  // SegmentedControl keyboard navigation: skips disabled, wraps around, honors Home/End and focusedIndex
  const segOptions = [
    { value: "a" },
    { value: "b", disabled: true },
    { value: "c" },
    { value: "d" },
  ];
  assert.equal(resolveSegmentedNextIndex(segOptions, "a", 0, "ArrowRight"), 2);
  assert.equal(resolveSegmentedNextIndex(segOptions, "d", 3, "ArrowRight"), 0);
  assert.equal(resolveSegmentedNextIndex(segOptions, "a", 0, "ArrowLeft"), 3);
  assert.equal(resolveSegmentedNextIndex(segOptions, "c", 2, "Home"), 0);
  assert.equal(resolveSegmentedNextIndex(segOptions, "a", 0, "End"), 3);
  assert.equal(resolveSegmentedNextIndex(segOptions, "a", 3, "ArrowLeft"), 2);
  assert.equal(resolveSegmentedNextIndex(segOptions, "a", 0, "Enter"), -1);
  assert.equal(
    resolveSegmentedNextIndex([{ value: "x", disabled: true }], "x", -1, "ArrowRight"),
    -1
  );

  // OptionCardGrid radiogroup keyboard navigation: all 4 arrow keys, skips disabled, wraps around
  const cardOptions = [
    { value: "tun" },
    { value: "pbr", disabled: true },
    { value: "redirect" },
  ];
  assert.equal(resolveOptionCardNextIndex(cardOptions, "tun", 0, "ArrowRight"), 2);
  assert.equal(resolveOptionCardNextIndex(cardOptions, "tun", 0, "ArrowDown"), 2);
  assert.equal(resolveOptionCardNextIndex(cardOptions, "tun", 0, "ArrowLeft"), 2);
  assert.equal(resolveOptionCardNextIndex(cardOptions, "tun", 0, "ArrowUp"), 2);
  assert.equal(resolveOptionCardNextIndex(cardOptions, "redirect", 2, "ArrowRight"), 0);
  assert.equal(resolveOptionCardNextIndex(cardOptions, "tun", 0, "Home"), -1);
  assert.equal(
    resolveOptionCardNextIndex([{ value: "only", disabled: true }], "only", -1, "ArrowDown"),
    -1
  );
});

test("StatusBanner info variant achieves WCAG AA normal-text contrast (>= 4.5:1) in both light and dark themes", () => {
  const statusBannerSource = readSrc("components/ui/StatusBanner.tsx");
  const cssSource = readSrc("index.css");

  const mixMatch = statusBannerSource.match(
    /info:\s*\{[\s\S]*?color:\s*"color-mix\(in srgb,\s*var\(--accent\)\s*(\d+)%,\s*var\(--text-primary\)\)"/
  );
  assert.ok(mixMatch, "StatusBanner info tone must mix --accent with --text-primary for AA contrast");
  const pct = Number(mixMatch[1]) / 100;

  const [lightBlock, darkBlock] = cssSource.split(':root[data-theme="dark"]');
  assert.ok(lightBlock && darkBlock, "index.css must define both light and dark theme tokens");

  const readHex = (block, token) => {
    const m = block.match(new RegExp(`${token}:\\s*(#[0-9a-fA-F]{6})`));
    assert.ok(m, `Missing token ${token}`);
    return hexToRgb(m[1]);
  };

  const lightFg = mixSrgb(readHex(lightBlock, "--accent"), readHex(lightBlock, "--text-primary"), pct);
  const lightBg = readHex(lightBlock, "--accent-soft");
  const darkFg = mixSrgb(readHex(darkBlock, "--accent"), readHex(darkBlock, "--text-primary"), pct);
  const darkBg = readHex(darkBlock, "--accent-soft");

  assert.ok(contrastRatio(lightFg, lightBg) >= 4.5, `Light info contrast too low: ${contrastRatio(lightFg, lightBg)}`);
  assert.ok(contrastRatio(darkFg, darkBg) >= 4.5, `Dark info contrast too low: ${contrastRatio(darkFg, darkBg)}`);
});
