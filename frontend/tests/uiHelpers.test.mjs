import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  buildStableItemKeys,
  classifyLatencyBucket,
  computeDragPreviewOrder,
  computeSpotlightCoords,
  deriveControlChannelBridge,
  deriveMonitorChannelBridge,
  FINE_HOVER_MEDIA_QUERY,
  formatArtifactBytes,
  formatArtifactDeltaBytes,
  formatGatewayLogDisplay,
  formatRenderTargetName,
  formatRuntimeGroupTypeLabel,
  getRouteRuleFingerprint,
  hasAnyTrendTraffic,
  hasOrderChanged,
  hasTrendPointTraffic,
  isGatewayWarnOrError,
  moveItemByStep,
  parseEffectiveUrlPort,
  parseListenPort,
  REDUCED_MOTION_MEDIA_QUERY,
  reorderItemsByKeyOrder,
  reorderList,
  resolveTrendHoverIndex,
  sliceWithPinnedItem,
  summarizeLatencyBuckets,
  TOUCH_OR_COMPACT_MEDIA_QUERY,
} from "../src/utils/uiHelpers.ts";

test("latency buckets follow delay color thresholds", () => {
  assert.deepEqual(
    [null, -1, 0, 149, 150, 349, 350].map(classifyLatencyBucket),
    ["untested", "untested", "untested", "good", "warn", "warn", "bad"]
  );
});

test("latency bar weights preserve member proportions including untested members", () => {
  const delays = [10, 70, 149, 150, 349, 350, null, 0];
  const counts = summarizeLatencyBuckets(delays);
  assert.deepEqual(counts, { good: 3, warn: 2, bad: 1, untested: 2 });
  assert.deepEqual(Object.values(counts).map((n) => n / delays.length), [0.375, 0.25, 0.125, 0.25]);
  assert.deepEqual(summarizeLatencyBuckets([]), { good: 0, warn: 0, bad: 0, untested: 0 });
});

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

test("moveItemByStep swaps adjacent items safely for touch arrow sorting without mutating source", () => {
  const source = ["HK", "JP", "SG", "US"];

  const moveRight = moveItemByStep(source, 0, 1);
  assert.equal(moveRight.moved, true);
  assert.equal(moveRight.targetIndex, 1);
  assert.deepEqual(moveRight.next, ["JP", "HK", "SG", "US"]);

  const moveLeft = moveItemByStep(source, 3, -1);
  assert.equal(moveLeft.moved, true);
  assert.equal(moveLeft.targetIndex, 2);
  assert.deepEqual(moveLeft.next, ["HK", "JP", "US", "SG"]);

  // Boundary guards: first item cannot move left/up, last item cannot move right/down
  const atStart = moveItemByStep(source, 0, -1);
  assert.equal(atStart.moved, false);
  assert.equal(atStart.targetIndex, 0);
  assert.deepEqual(atStart.next, source);

  const atEnd = moveItemByStep(source, 3, 1);
  assert.equal(atEnd.moved, false);
  assert.equal(atEnd.targetIndex, 3);
  assert.deepEqual(atEnd.next, source);

  // Out-of-bounds and empty list safety
  assert.equal(moveItemByStep(source, -1, 1).moved, false);
  assert.equal(moveItemByStep(source, 9, -1).moved, false);
  assert.equal(moveItemByStep([], 0, 1).moved, false);

  // Source array remains untouched
  assert.deepEqual(source, ["HK", "JP", "SG", "US"]);
});

test("computeSpotlightCoords clamps local coordinates and rejects invalid rects", () => {
  const rect = { left: 100, top: 50, width: 240, height: 120 };
  assert.deepEqual(computeSpotlightCoords(160, 80, rect), { x: 60, y: 30 });
  assert.deepEqual(computeSpotlightCoords(50, 10, rect), { x: 0, y: 0 });
  assert.deepEqual(computeSpotlightCoords(500, 300, rect), { x: 240, y: 120 });
  assert.equal(computeSpotlightCoords(120, 60, { left: 0, top: 0, width: 0, height: 100 }), null);
  assert.equal(computeSpotlightCoords(120, 60, { left: 0, top: 0, width: 100, height: -5 }), null);
});

test("responsive and motion media query contracts stay aligned with CSS rules", () => {
  assert.equal(
    TOUCH_OR_COMPACT_MEDIA_QUERY,
    "(hover: none), (pointer: coarse), (max-width: 767px)"
  );
  assert.equal(FINE_HOVER_MEDIA_QUERY, "(hover: hover) and (pointer: fine)");
  assert.equal(REDUCED_MOTION_MEDIA_QUERY, "(prefers-reduced-motion: reduce)");
});

test("buildStableItemKeys and reorderItemsByKeyOrder preserve exact route order including duplicates", () => {
  const routes = [
    { geosite: "cn", to: "DIRECT" },
    { tag: "custom-a", domain_suffix: ["example.com"], to: "🚀 默认代理" },
    { geosite: "cn", to: "DIRECT" }, // identical duplicate
    { geoip: "private", to: "DIRECT", why: "LAN" },
  ];

  const keys = buildStableItemKeys(routes, getRouteRuleFingerprint);
  assert.equal(new Set(keys).size, routes.length);
  assert.notEqual(keys[0], keys[2]);

  // Simulate live drag preview moving rule 3 above rule 1
  const preview = computeDragPreviewOrder(keys, keys[3], keys[1], 100, 140);
  assert.equal(hasOrderChanged(keys, preview), true);

  const reordered = reorderItemsByKeyOrder(routes, keys, preview);
  assert.deepEqual(reordered, [routes[0], routes[3], routes[1], routes[2]]);
  // Source array remains unmutated
  assert.deepEqual(routes.map((r) => r.to), ["DIRECT", "🚀 默认代理", "DIRECT", "DIRECT"]);

  // Nested object key order invariance
  const fpA = getRouteRuleFingerprint({
    to: "DIRECT",
    surge: { list: "a", note: "same" },
  });
  const fpB = getRouteRuleFingerprint({
    to: "DIRECT",
    surge: { note: "same", list: "a" },
  });
  assert.equal(fpA, fpB);

  // Leftover items not in orderedKeys are safely preserved
  const partial = reorderItemsByKeyOrder(routes, keys, [keys[2], keys[0]]);
  assert.deepEqual(partial, [routes[2], routes[0], routes[1], routes[3]]);
});

test("trend chart hover helpers suppress hover on empty buckets and all-zero datasets", () => {
  const allZero = [
    { total_bytes: 0, metered_bytes: 0, other_proxy_bytes: 0, direct_bytes: 0 },
    { total_bytes: 0, metered_bytes: 0, other_proxy_bytes: 0, direct_bytes: 0 },
  ];
  assert.equal(hasAnyTrendTraffic(allZero), false);
  assert.equal(resolveTrendHoverIndex(allZero, 0), null);
  assert.equal(resolveTrendHoverIndex(allZero, 1), null);
  assert.equal(resolveTrendHoverIndex(allZero, null), null);

  const mixed = [
    { total_bytes: 0, metered_bytes: 0, other_proxy_bytes: 0, direct_bytes: 0 },
    { total_bytes: 2048, metered_bytes: 512, other_proxy_bytes: 1024, direct_bytes: 512 },
    { total_bytes: -10, metered_bytes: 0, other_proxy_bytes: 0, direct_bytes: 0 },
    { total_bytes: 0, metered_bytes: 0, other_proxy_bytes: 0, direct_bytes: 128 },
  ];
  assert.equal(hasAnyTrendTraffic(mixed), true);
  assert.equal(hasTrendPointTraffic(mixed[0]), false);
  assert.equal(hasTrendPointTraffic(mixed[1]), true);
  assert.equal(hasTrendPointTraffic(mixed[2]), false);
  assert.equal(hasTrendPointTraffic(mixed[3]), true);
  assert.equal(hasTrendPointTraffic(null), false);
  assert.equal(hasTrendPointTraffic({ total_bytes: Number.NaN }), false);

  assert.equal(resolveTrendHoverIndex(mixed, 0), null);
  assert.equal(resolveTrendHoverIndex(mixed, 1), 1);
  assert.equal(resolveTrendHoverIndex(mixed, 2), null);
  assert.equal(resolveTrendHoverIndex(mixed, 3), 3);
  assert.equal(resolveTrendHoverIndex(mixed, -1), null);
  assert.equal(resolveTrendHoverIndex(mixed, 99), null);
  assert.equal(resolveTrendHoverIndex(mixed, 1.5), null);
  assert.equal(resolveTrendHoverIndex([], 0), null);
});

test("formatRuntimeGroupTypeLabel maps smart groups consistently across runtime and configured types", () => {
  assert.equal(formatRuntimeGroupTypeLabel("smart"), "智能选路");
  assert.equal(formatRuntimeGroupTypeLabel("Smart"), "智能选路");
  assert.equal(formatRuntimeGroupTypeLabel("urltest", "smart"), "智能选路");
  assert.equal(formatRuntimeGroupTypeLabel("url-test", "smart"), "智能选路");
  assert.equal(formatRuntimeGroupTypeLabel("selector", "smart"), "智能选路");
  assert.equal(formatRuntimeGroupTypeLabel("urltest", "urltest"), "自动测速");
  assert.equal(formatRuntimeGroupTypeLabel("urltest"), "自动测速");
  assert.equal(formatRuntimeGroupTypeLabel("selector", "fallback"), "故障转移");
  assert.equal(formatRuntimeGroupTypeLabel("selector", "urltest"), "自动测速");
  assert.equal(formatRuntimeGroupTypeLabel("selector"), "手动选择");
});

test("gateway connection bridge derivation stays deterministic across UDS/HTTP/HTTPS/SSH and port forwarding", () => {
  // Port parsing helpers
  assert.deepEqual(parseEffectiveUrlPort("http://127.0.0.1:19095"), { protocol: "http", port: 19095 });
  assert.deepEqual(parseEffectiveUrlPort("https://gw.example.test"), { protocol: "https", port: 443 });
  assert.deepEqual(parseEffectiveUrlPort("http://gw.example.test"), { protocol: "http", port: 80 });
  assert.deepEqual(parseEffectiveUrlPort(""), { protocol: null, port: null });
  assert.deepEqual(parseEffectiveUrlPort("ftp://gw.example.test:21"), { protocol: null, port: null });
  assert.deepEqual(parseEffectiveUrlPort("https://gw.example.test:99999"), { protocol: "https", port: null });

  assert.equal(parseListenPort("127.0.0.1:9095"), 9095);
  assert.equal(parseListenPort("0.0.0.0:9095"), 9095);
  assert.equal(parseListenPort("[::1]:9095"), 9095);
  assert.equal(parseListenPort(":9095"), 9095);
  assert.equal(parseListenPort("::1"), null);
  assert.equal(parseListenPort("127.0.0.1:0"), null);
  assert.equal(parseListenPort("127.0.0.1:70000"), null);
  assert.equal(parseListenPort("no-port"), null);

  // Row 1: Control / publish channel
  assert.deepEqual(
    deriveControlChannelBridge({ gatewayDriver: "native_agent", httpControl: false, gatewayCtlUrl: "" }),
    { label: "Unix Socket", forwarded: false }
  );
  assert.deepEqual(
    deriveControlChannelBridge({
      gatewayDriver: "native_agent",
      httpControl: true,
      gatewayCtlUrl: "https://gw.example.test:9096",
    }),
    { label: "HTTPS", forwarded: false }
  );
  assert.deepEqual(
    deriveControlChannelBridge({
      gatewayDriver: "native_agent",
      httpControl: true,
      gatewayCtlUrl: "http://127.0.0.1:9096",
    }),
    { label: "HTTP", forwarded: false }
  );
  assert.deepEqual(
    deriveControlChannelBridge({
      gatewayDriver: "native_agent",
      httpControl: true,
      gatewayCtlUrl: "",
    }),
    { label: "未配置", forwarded: false }
  );
  assert.deepEqual(
    deriveControlChannelBridge({
      gatewayDriver: "native_agent",
      httpControl: true,
      gatewayCtlUrl: "not-a-valid-url",
    }),
    { label: "未配置", forwarded: false }
  );
  assert.deepEqual(
    deriveControlChannelBridge({
      gatewayDriver: "legacy_ssh",
      httpControl: false,
      gatewayCtlUrl: "https://gw.example.test",
    }),
    { label: "SSH", forwarded: false }
  );

  // Row 2: Real-time monitor channel
  assert.deepEqual(
    deriveMonitorChannelBridge({ gatewayApiUrl: "http://127.0.0.1:19095", clashApiListen: "127.0.0.1:9095" }),
    { label: "端口转发", forwarded: true }
  );
  assert.deepEqual(
    deriveMonitorChannelBridge({ gatewayApiUrl: "https://gw.example.test", clashApiListen: "127.0.0.1:9095" }),
    { label: "端口转发", forwarded: true }
  );
  assert.deepEqual(
    deriveMonitorChannelBridge({ gatewayApiUrl: "http://host.docker.internal:9095", clashApiListen: "127.0.0.1:9095" }),
    { label: "HTTP", forwarded: false }
  );
  assert.deepEqual(
    deriveMonitorChannelBridge({ gatewayApiUrl: "https://gw.example.test:9095", clashApiListen: "[::]:9095" }),
    { label: "HTTPS", forwarded: false }
  );
  assert.deepEqual(
    deriveMonitorChannelBridge({ gatewayApiUrl: "http://127.0.0.1:19095", clashApiListen: "" }),
    { label: "HTTP", forwarded: false }
  );
  assert.deepEqual(
    deriveMonitorChannelBridge({ gatewayApiUrl: "   ", clashApiListen: "127.0.0.1:9095" }),
    { label: "未配置", forwarded: false }
  );
});

test("PR #44 polish contracts stay intact across GatewayOverlayPanel, SystemSettings, and RemoteAccessCard", () => {
  const overlaySrc = fs.readFileSync(
    new URL("../src/components/GatewayOverlayPanel.tsx", import.meta.url),
    "utf8"
  );
  const settingsSrc = fs.readFileSync(
    new URL("../src/pages/SystemSettings.tsx", import.meta.url),
    "utf8"
  );
  const raSrc = fs.readFileSync(
    new URL("../src/components/RemoteAccessCard.tsx", import.meta.url),
    "utf8"
  );

  // 1. Single 「保存网关模板」 button lives in the eyebrow row before the collapsible drawer
  const saveClickMatches = overlaySrc.match(/onClick=\{\(\) => void onSaveOverlay\(\)\}/g) || [];
  assert.equal(saveClickMatches.length, 1, "GatewayOverlayPanel should expose one unified save-template button");
  const eyebrowIdx = overlaySrc.indexOf('className="pg-v3-eyebrow"');
  const saveClickIdx = overlaySrc.indexOf("onClick={() => void onSaveOverlay()}");
  const drawerIdx = overlaySrc.indexOf("{showAdvanced && (");
  assert.ok(
    eyebrowIdx > 0 && saveClickIdx > eyebrowIdx && drawerIdx > saveClickIdx,
    "Save-template button must remain visible in the eyebrow row when port drawer is collapsed"
  );

  // 2. No hover:underline on action buttons; mixed toggle uses pg-inline-action
  assert.equal(overlaySrc.includes("hover:underline"), false);
  assert.equal(settingsSrc.includes("hover:underline"), false);
  assert.equal(raSrc.includes("hover:underline"), false);
  assert.ok(overlaySrc.includes("pg-inline-action"), "Mixed loopback inline toggle should use pg-inline-action");

  // 3. SystemSettings header divider hides on narrow viewports & preserves deployment-arch-pill
  assert.ok(
    settingsSrc.includes('className="hidden sm:inline-block w-px h-3 shrink-0"'),
    "Card 2 header divider must hide on mobile viewports"
  );
  assert.ok(settingsSrc.includes('data-testid="deployment-arch-pill"'));

  // 4. RemoteAccessCard hides the staging log toggle while forced-expanded by stagingNeedsAttention
  assert.ok(
    raSrc.includes("{!stagingNeedsAttention && ("),
    "Staging log toggle button must be omitted when forced expanded by active backoff or circuit breaker"
  );
  const acmeTestIds = raSrc.match(/data-testid="ra-acme-[^"]+"/g) || [];
  assert.equal(acmeTestIds.length, 24, "All 24 ra-acme-* data-testid attributes must remain intact");
});
