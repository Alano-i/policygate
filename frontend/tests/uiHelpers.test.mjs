import { test } from "node:test";
import assert from "node:assert/strict";
import {
  computeDragPreviewOrder,
  formatArtifactBytes,
  formatArtifactDeltaBytes,
  formatGatewayLogDisplay,
  formatRenderTargetName,
  hasOrderChanged,
  isGatewayWarnOrError,
  reorderList,
  sliceWithPinnedItem,
} from "../src/utils/uiHelpers.ts";

test("reorderList moves items without mutating the source array", () => {
  const source = ["HK", "JP", "SG", "US"];
  assert.deepEqual(reorderList(source, 2, 0), ["SG", "HK", "JP", "US"]);
  assert.deepEqual(reorderList(source, 0, 3), ["JP", "SG", "US", "HK"]);
  assert.deepEqual(reorderList(source, 1, 1), ["HK", "JP", "SG", "US"]);
  assert.deepEqual(reorderList(source, -1, 2), ["HK", "JP", "SG", "US"]);
  assert.deepEqual(source, ["HK", "JP", "SG", "US"]);
});

test("computeDragPreviewOrder enforces direction-aware midpoint threshold and avoids ping-pong", () => {
  const initial = ["A", "B", "C", "D"];

  // Dragging forward (A over B): before B's midpoint -> no swap (same reference)
  const stayForward = computeDragPreviewOrder(initial, "A", "B", 120, 150);
  assert.equal(stayForward, initial);

  // Dragging forward past B's midpoint -> swaps to ["B", "A", "C", "D"]
  const movedForward = computeDragPreviewOrder(initial, "A", "B", 160, 150);
  assert.deepEqual(movedForward, ["B", "A", "C", "D"]);
  assert.equal(hasOrderChanged(initial, movedForward), true);

  // Immediately after swap with unequal widths, pointer at 160 is still right of B's shifted midpoint (110) -> no ping-pong back!
  const noPingPong = computeDragPreviewOrder(movedForward, "A", "B", 160, 110);
  assert.equal(noPingPong, movedForward);

  // Dragging backward (D over B): after B's midpoint -> no swap; before midpoint -> moves up/left
  const stayBack = computeDragPreviewOrder(initial, "D", "B", 180, 150);
  assert.equal(stayBack, initial);
  const movedBack = computeDragPreviewOrder(initial, "D", "B", 130, 150);
  assert.deepEqual(movedBack, ["A", "D", "B", "C"]);

  // Hovering over self or crossing wrapped rows
  assert.equal(computeDragPreviewOrder(initial, "B", "B", 10, 100), initial);
  assert.deepEqual(computeDragPreviewOrder(initial, "A", "C", 40, 200, true), ["B", "C", "A", "D"]);

  // Cancel / revert check
  assert.equal(hasOrderChanged(initial, ["A", "B", "C", "D"]), false);
});

test("sliceWithPinnedItem keeps the active item visible even when beyond the default cap", () => {
  const nodes = ["n1", "n2", "n3", "n4", "n5", "n6", "n7", "n8"];
  const pinnedInside = sliceWithPinnedItem(nodes, 6, (n) => n === "n2");
  assert.deepEqual(pinnedInside.visible, ["n1", "n2", "n3", "n4", "n5", "n6"]);
  assert.equal(pinnedInside.hiddenCount, 2);

  const pinnedOutside = sliceWithPinnedItem(nodes, 6, (n) => n === "n8");
  assert.equal(pinnedOutside.visible.length, 6);
  assert.equal(pinnedOutside.visible.includes("n8"), true);
  assert.equal(pinnedOutside.hiddenCount, 2);

  const short = sliceWithPinnedItem(["a", "b"], 6, (n) => n === "b");
  assert.deepEqual(short.visible, ["a", "b"]);
  assert.equal(short.hiddenCount, 0);
});

test("artifact size, delta, and render target formatting produce human-readable labels", () => {
  assert.equal(formatRenderTargetName("singbox"), "sing-box");
  assert.equal(formatRenderTargetName("clash"), "Clash");
  assert.equal(formatRenderTargetName("surge"), "Surge");
  assert.equal(formatArtifactBytes(512), "512 B");
  assert.equal(formatArtifactBytes(18895), "18.5 KB");
  assert.equal(formatArtifactBytes(1024 * 1024 * 2), "2.00 MB");
  assert.equal(formatArtifactDeltaBytes(0), "未变化");
  assert.equal(formatArtifactDeltaBytes(410), "+410 B");
  assert.equal(formatArtifactDeltaBytes(-2048), "-2.0 KB");
});

test("gateway log display deduplicates embedded timestamps and detects warn/error levels", () => {
  const deduped = formatGatewayLogDisplay(
    "+0800 2026-12-17 00:43:59 INFO [123 0ms] outbound/direct[DIRECT]: connection",
    "2026-12-16T16:43:59.940492309Z"
  );
  assert.equal(deduped.time, "2026-12-17 00:43:59");
  assert.equal(deduped.message, "INFO [123 0ms] outbound/direct[DIRECT]: connection");
  assert.equal(deduped.isWarnOrError, false);

  const warn = formatGatewayLogDisplay(
    "+0800 2026-12-17 00:44:01 WARN router: fallback outbound triggered",
    "2026-12-16T16:44:01Z"
  );
  assert.equal(warn.isWarnOrError, true);
  assert.equal(isGatewayWarnOrError("normal line", "down"), true);
  assert.equal(isGatewayWarnOrError("normal line", "info"), false);
});
