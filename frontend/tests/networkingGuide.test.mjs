import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  AIO_TO_SPLIT_MIGRATION_STEPS,
  OFFLINE_TRIAGE_CARDS,
  ROUTER_GUIDES,
  TOPOLOGY_MODES,
  ZERO_DROP_PANEL_BUILD_UPGRADE_CMD,
  ZERO_DROP_PANEL_UPGRADE_CMD,
  deriveGuideNetworkInfo,
  formatDnsSummary,
  guideDnsProvider,
  isPrivateIpv4,
  mapDeploymentToGuideMode,
  renderGuideTemplate,
} from "../src/utils/networkingGuideData.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test("guide displays the effective DNS engine and supports older panels", () => {
  const dnsProvider = guideDnsProvider({ dns_provider: "auto", effective_dns_provider: "builtin" });
  assert.equal(formatDnsSummary({ dnsProvider }), "内置 DNS (:53)");
  assert.equal(guideDnsProvider({ dns_provider: "auto" }), "auto");
});

test("private IPv4 detection, transit overlap guard, and fallback network info work cleanly offline", () => {
  assert.equal(isPrivateIpv4("192.168.1.2"), true);
  assert.equal(isPrivateIpv4("10.0.0.2"), true);
  assert.equal(isPrivateIpv4("172.28.10.5"), true);
  assert.equal(isPrivateIpv4("127.0.0.1"), false);
  assert.equal(isPrivateIpv4("localhost"), false);
  assert.equal(isPrivateIpv4("8.8.8.8"), false);
  assert.equal(isPrivateIpv4("192.168.1.999"), false);
  assert.equal(isPrivateIpv4("192.168.01.2"), false);

  const fallback = deriveGuideNetworkInfo({ windowHostname: "localhost", subBaseUrl: "" });
  assert.equal(fallback.gatewayIp, "192.168.1.2");
  assert.equal(fallback.lanGatewayIp, "192.168.1.1");
  assert.equal(fallback.lanSubnet, "192.168.1.0/24");
  assert.equal(fallback.canaryIp, "192.168.1.100");
  assert.equal(fallback.detectedFromHost, false);
  assert.equal(fallback.transitOverlapFallback, false);

  // Host IP inside default transit 10.0.0.0/24 must fall back to disjoint LAN & Transit examples.
  const overlap = deriveGuideNetworkInfo({ windowHostname: "10.0.0.2", subBaseUrl: "" });
  assert.equal(overlap.gatewayIp, "192.168.1.2");
  assert.equal(overlap.lanSubnet, "192.168.1.0/24");
  assert.equal(overlap.transitSubnet, "10.0.0.0/24");
  assert.notEqual(overlap.lanSubnet, overlap.transitSubnet);
  assert.equal(overlap.detectedFromHost, false);
  assert.equal(overlap.transitOverlapFallback, true);

  const fromHost = deriveGuideNetworkInfo({
    windowHostname: "192.168.10.25",
    subBaseUrl: "http://192.168.1.50:8080",
  });
  assert.equal(fromHost.gatewayIp, "192.168.10.25");
  assert.equal(fromHost.lanGatewayIp, "192.168.10.1");
  assert.equal(fromHost.lanSubnet, "192.168.10.0/24");
  assert.equal(fromHost.canaryIp, "192.168.10.100");
  assert.equal(fromHost.detectedFromHost, true);

  // Canary avoids colliding when gateway host itself is .100.
  const at100 = deriveGuideNetworkInfo({ windowHostname: "192.168.10.100" });
  assert.equal(at100.canaryIp, "192.168.10.101");

  const fromSub = deriveGuideNetworkInfo({
    windowHostname: "policygate.example.test",
    subBaseUrl: "http://192.168.1.88:8080",
  });
  assert.equal(fromSub.gatewayIp, "192.168.1.88");
  assert.equal(fromSub.lanGatewayIp, "192.168.1.1");
  assert.equal(fromSub.detectedFromHost, true);
});

test("deployment mode mapping, DNS summary, and template substitution preserve exact semantics", () => {
  assert.equal(mapDeploymentToGuideMode("client_only"), "client_only");
  assert.equal(mapDeploymentToGuideMode("side_router"), "side_router");
  assert.equal(mapDeploymentToGuideMode("pbr_router"), "pbr_return");
  assert.equal(mapDeploymentToGuideMode("pbr_return"), "pbr_return");
  assert.equal(mapDeploymentToGuideMode(undefined), null);

  assert.deepEqual(
    TOPOLOGY_MODES.map((m) => m.id),
    ["client_only", "side_router", "pbr_return"]
  );

  const net = deriveGuideNetworkInfo({ windowHostname: "192.168.10.50" });
  const rendered = renderGuideTemplate(
    "GW={{GW_IP}} LAN={{LAN_GW}} NET={{LAN_SUBNET}} CANARY={{CANARY_IP}} TRANSIT={{TRANSIT_SUBNET}}",
    net
  );
  assert.equal(
    rendered,
    "GW=192.168.10.50 LAN=192.168.10.1 NET=192.168.10.0/24 CANARY=192.168.10.100 TRANSIT=10.0.0.0/24"
  );

  assert.equal(formatDnsSummary({ dnsProvider: "builtin" }), "内置 DNS (:53)");
  assert.equal(formatDnsSummary({ dnsProvider: "adguard" }), "外接 AdGuard Home");
  assert.equal(formatDnsSummary({ dnsProvider: "disabled" }), "已停用面板 DNS");
  assert.equal(formatDnsSummary({ dnsProvider: "auto", aghConfigured: false }), "自动（内置 DNS :53）");
  assert.equal(formatDnsSummary({ dnsProvider: "auto", aghConfigured: true }), "自动（AdGuard Home）");
  assert.equal(formatDnsSummary({ dnsProvider: "auto" }), "自动（状态待检测）");
  assert.equal(formatDnsSummary({ dnsProvider: undefined }), "未连接 / 未知");
  assert.equal(formatDnsSummary({ dnsProvider: "none" }), "未连接 / 未知");
});

test("all 6 router guides, safe RouterOS mangle, upgrade commands with --env-file, and 100% offline contract hold", () => {
  assert.deepEqual(
    ROUTER_GUIDES.map((r) => r.id),
    ["unifi", "ikuai", "openwrt", "routeros", "opnsense", "consumer-router"]
  );
  for (const r of ROUTER_GUIDES) {
    assert.ok(r.variants.length >= 2, `${r.id} should provide mode variants`);
    for (const v of r.variants) {
      assert.ok(v.steps.length >= 2, `${r.id}/${v.id} missing steps`);
      assert.ok(v.verifyCommands.trim().length > 0, `${r.id}/${v.id} missing verify commands`);
      assert.ok(v.pitfall.trim().length > 0, `${r.id}/${v.id} missing pitfall`);
      assert.ok(v.rollback.trim().length > 0, `${r.id}/${v.id} missing rollback`);
    }
  }

  // Verify RouterOS PBR mangle restricts BOTH rules to LAN ingress & new connections (P1-4).
  const rosPbr = ROUTER_GUIDES.find((r) => r.id === "routeros")?.variants.find((v) => v.id === "pbr_return");
  const rosCode = rosPbr?.commands?.[0]?.code || "";
  const mangleLines = rosCode
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.startsWith("/ip firewall mangle add "));
  assert.equal(mangleLines.length, 2);
  for (const line of mangleLines) {
    assert.ok(line.includes("in-interface-list=LAN"), `mangle line missing in-interface-list=LAN: ${line}`);
  }
  assert.ok(mangleLines[0].includes("connection-state=new"));
  assert.ok(rosCode.includes("connection-mark=no-mark"));

  // Verify OpenWrt side-router apply & rollback reload odhcpd alongside dnsmasq (R2 P2 #1).
  const openwrtSide = ROUTER_GUIDES.find((r) => r.id === "openwrt")?.variants.find((v) => v.id === "side_router");
  assert.ok(openwrtSide?.commands?.[0]?.code.includes("/etc/init.d/odhcpd restart"));
  assert.ok(openwrtSide?.rollback.includes("/etc/init.d/odhcpd restart"));

  // Verify RouterOS PBR canary rollback restores manual test-device DNS override (R2 P2 #2).
  assert.ok(rosPbr?.rollback.includes("手动覆写"));

  assert.equal(OFFLINE_TRIAGE_CARDS.length, 4);
  assert.equal(
    ZERO_DROP_PANEL_UPGRADE_CMD,
    "PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> docker compose -f docker-compose.stack.yml --env-file .env.stack pull panel && PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --no-deps --force-recreate panel"
  );
  assert.equal(
    ZERO_DROP_PANEL_BUILD_UPGRADE_CMD,
    "docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build --no-deps --force-recreate panel"
  );
  assert.ok(AIO_TO_SPLIT_MIGRATION_STEPS.length >= 4);

  // Verify zero external CDN/script/image/fetch URLs in guide components & data.
  const files = [
    path.resolve(__dirname, "../src/utils/networkingGuideData.ts"),
    path.resolve(__dirname, "../src/components/NetworkingTopologySvg.tsx"),
    path.resolve(__dirname, "../src/components/NetworkingGuideModal.tsx"),
  ];
  for (const file of files) {
    const src = fs.readFileSync(file, "utf8");
    assert.equal(/\bfetch\s*\(/.test(src), false, `${path.basename(file)} must not call fetch()`);
    assert.equal(
      /https?:\/\/(cdn\.|unpkg\.|jsdelivr\.|fonts\.|raw\.githubusercontent|github\.com)/i.test(src),
      false,
      `${path.basename(file)} must not reference external CDN/docs URLs`
    );
  }
});
