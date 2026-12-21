import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  AIO_TO_SPLIT_MIGRATION_STEPS,
  DEFAULT_TRANSIT_GATEWAY_IP,
  DEFAULT_TRANSIT_ROUTER_IP,
  DEFAULT_TRANSIT_SUBNET,
  FALLBACK_TRANSIT_GATEWAY_IP,
  FALLBACK_TRANSIT_ROUTER_IP,
  FALLBACK_TRANSIT_SUBNET,
  OFFLINE_TRIAGE_CARDS,
  ROUTER_GUIDES,
  TOPOLOGY_MODES,
  ZERO_DROP_PANEL_BUILD_UPGRADE_CMD,
  ZERO_DROP_PANEL_UPGRADE_CMD,
  applyGuideNetworkOverrides,
  cidrsOverlap,
  deriveGuideNetworkInfo,
  formatDnsSummary,
  guideDnsProvider,
  isPrivateIpv4,
  mapDeploymentToGuideMode,
  parseIpv4Cidr,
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
  assert.equal(fallback.transitSubnet, DEFAULT_TRANSIT_SUBNET);
  assert.equal(fallback.transitRouterIp, DEFAULT_TRANSIT_ROUTER_IP);
  assert.equal(fallback.transitGatewayIp, DEFAULT_TRANSIT_GATEWAY_IP);
  assert.equal(fallback.detectedFromHost, false);
  assert.equal(fallback.transitOverlapFallback, false);

  // Real LAN in 10.0.0.x is preserved (no longer falls back to 192.168.1.2) and uses default 172.28.90.0/24 transit.
  const tenLan = deriveGuideNetworkInfo({ windowHostname: "10.0.0.6", subBaseUrl: "" });
  assert.equal(tenLan.gatewayIp, "10.0.0.6");
  assert.equal(tenLan.lanGatewayIp, "10.0.0.1");
  assert.equal(tenLan.lanSubnet, "10.0.0.0/24");
  assert.equal(tenLan.canaryIp, "10.0.0.100");
  assert.equal(tenLan.transitSubnet, "172.28.90.0/24");
  assert.equal(tenLan.transitRouterIp, "172.28.90.1");
  assert.equal(tenLan.transitGatewayIp, "172.28.90.2");
  assert.equal(tenLan.detectedFromHost, true);
  assert.equal(tenLan.transitOverlapFallback, false);

  // Real LAN inside default transit 172.28.90.0/24 preserves real LAN and auto-shifts transit to 172.28.10.0/24.
  const overlap = deriveGuideNetworkInfo({ windowHostname: "172.28.90.6", subBaseUrl: "" });
  assert.equal(overlap.gatewayIp, "172.28.90.6");
  assert.equal(overlap.lanGatewayIp, "172.28.90.1");
  assert.equal(overlap.lanSubnet, "172.28.90.0/24");
  assert.equal(overlap.canaryIp, "172.28.90.100");
  assert.equal(overlap.transitSubnet, FALLBACK_TRANSIT_SUBNET);
  assert.equal(overlap.transitRouterIp, FALLBACK_TRANSIT_ROUTER_IP);
  assert.equal(overlap.transitGatewayIp, FALLBACK_TRANSIT_GATEWAY_IP);
  assert.notEqual(overlap.lanSubnet, overlap.transitSubnet);
  assert.equal(overlap.detectedFromHost, true);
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
    "GW=192.168.10.50 LAN=192.168.10.1 NET=192.168.10.0/24 CANARY=192.168.10.100 TRANSIT=172.28.90.0/24"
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

test("parseIpv4Cidr, cidrsOverlap, and applyGuideNetworkOverrides handle custom subnets and conflict detection", () => {
  const p24 = parseIpv4Cidr("172.28.10.0/24");
  assert.ok(p24);
  assert.equal(p24.cidr, "172.28.10.0/24");
  assert.equal(p24.routerIp, "172.28.10.1");
  assert.equal(p24.gatewayIp, "172.28.10.2");

  const p30 = parseIpv4Cidr("172.28.10.4/30");
  assert.ok(p30);
  assert.equal(p30.cidr, "172.28.10.4/30");
  assert.equal(p30.routerIp, "172.28.10.5");
  assert.equal(p30.gatewayIp, "172.28.10.6");

  // Reject invalid prefixes, public ranges, or ranges spilling outside RFC 1918.
  assert.equal(parseIpv4Cidr("172.28.10.0/31"), null);
  assert.equal(parseIpv4Cidr("172.28.10.0/7"), null);
  assert.equal(parseIpv4Cidr("8.8.8.0/24"), null);
  assert.equal(parseIpv4Cidr("172.16.0.0/8"), null);

  assert.equal(cidrsOverlap("192.168.1.0/24", "192.168.1.0/24"), true);
  assert.equal(cidrsOverlap("172.28.0.0/16", "172.28.90.0/24"), true);
  assert.equal(cidrsOverlap("192.168.0.0/16", "192.168.1.0/24"), true);
  assert.equal(cidrsOverlap("172.28.90.0/24", "172.28.10.0/24"), false);

  const base = deriveGuideNetworkInfo({ windowHostname: "localhost" });

  // Custom .254 router + custom /24 transit.
  const custom = applyGuideNetworkOverrides(base, {
    lanGatewayIp: "192.168.1.254",
    transitSubnet: "172.28.10.0/24",
  });
  assert.equal(custom.hasCustomOverrides, true);
  assert.deepEqual(custom.fieldErrors, {});
  assert.deepEqual(custom.conflicts, []);
  assert.equal(custom.net.lanGatewayIp, "192.168.1.254");
  assert.equal(custom.net.transitSubnet, "172.28.10.0/24");
  assert.equal(custom.net.transitRouterIp, "172.28.10.1");
  assert.equal(custom.net.transitGatewayIp, "172.28.10.2");

  // Custom /30 transit derives exact point-to-point endpoints.
  const custom30 = applyGuideNetworkOverrides(base, {
    transitSubnet: "172.28.10.0/30",
  });
  assert.equal(custom30.net.transitSubnet, "172.28.10.0/30");
  assert.equal(custom30.net.transitRouterIp, "172.28.10.1");
  assert.equal(custom30.net.transitGatewayIp, "172.28.10.2");

  // Overriding gatewayIp without lanGatewayIp auto-derives /24 subnet, .1 (or .254 if host is .1), and canary.
  const hostDot1 = applyGuideNetworkOverrides(base, {
    gatewayIp: "192.168.10.1",
  });
  assert.equal(hostDot1.net.gatewayIp, "192.168.10.1");
  assert.equal(hostDot1.net.lanSubnet, "192.168.10.0/24");
  assert.equal(hostDot1.net.lanGatewayIp, "192.168.10.254");
  assert.equal(hostDot1.net.canaryIp, "192.168.10.100");
  assert.deepEqual(hostDot1.conflicts, []);

  // Conflict: exact subnet overlap.
  const sameSubnet = applyGuideNetworkOverrides(base, {
    transitSubnet: "192.168.1.0/24",
  });
  assert.ok(sameSubnet.conflicts.some((c) => c.level === "error" && c.message.includes("重叠")));

  // Conflict: supernet /16 contains LAN /24.
  const supernetOverlap = applyGuideNetworkOverrides(base, {
    transitSubnet: "192.168.0.0/16",
  });
  assert.ok(supernetOverlap.conflicts.some((c) => c.level === "error" && c.message.includes("重叠")));

  // Conflict: lanGatewayIp === gatewayIp.
  const sameIp = applyGuideNetworkOverrides(base, {
    lanGatewayIp: "192.168.1.2",
  });
  assert.ok(sameIp.conflicts.some((c) => c.level === "error" && c.message.includes("不能同为")));

  // Warning: lanGatewayIp outside current /24 lanSubnet.
  const crossSubnet = applyGuideNetworkOverrides(base, {
    lanGatewayIp: "192.168.10.1",
  });
  assert.ok(crossSubnet.conflicts.some((c) => c.level === "warning" && c.message.includes("不在同一")));

  // Invalid inputs report fieldErrors without polluting rendered net values.
  const invalid = applyGuideNetworkOverrides(base, {
    lanGatewayIp: "not-an-ip",
    gatewayIp: "8.8.8.8",
    transitSubnet: "bad/cidr",
  });
  assert.ok(invalid.fieldErrors.lanGatewayIp);
  assert.ok(invalid.fieldErrors.gatewayIp);
  assert.ok(invalid.fieldErrors.transitSubnet);
  assert.equal(invalid.net.gatewayIp, base.gatewayIp);
  assert.equal(invalid.net.lanGatewayIp, base.lanGatewayIp);
  assert.equal(invalid.net.transitSubnet, base.transitSubnet);
  assert.equal(invalid.net.transitRouterIp, base.transitRouterIp);
  assert.equal(invalid.net.transitGatewayIp, base.transitGatewayIp);
});

test("gateway PBR overrides the host, renders both interfaces and restores measured values", () => {
  const base = deriveGuideNetworkInfo({ windowHostname: "10.0.0.5", gatewayNetwork: {
    network_mode: "pbr_return", lan_ip: "192.168.1.37", lan_iface: "eth1",
    lan_subnet: "192.168.1.0/25", lan_gateway_ip: "192.168.1.9",
    transit_iface: "eth1.42", transit_ip: "172.28.10.7", transit_subnet: "172.28.10.0/26", pbr_gw: "172.28.10.6",
  }});
  assert.deepEqual([base.lanSource, base.lanGatewaySource, base.transitSource], ["live", "live", "live"]);
  assert.equal(renderGuideTemplate("{{GW_IP}}/{{LAN_PREFIX}} {{LAN_IFACE}} {{LAN_GW}} {{TRANSIT_IFACE}} {{TRANSIT_PG}}/{{TRANSIT_PREFIX}} {{TRANSIT_GW}}", base),
    "192.168.1.37/25 eth1 192.168.1.9 eth1.42 172.28.10.7/26 172.28.10.6");
  assert.equal(applyGuideNetworkOverrides(base, { transitSubnet: "192.168.1.64/26" }).conflicts[0].level, "error");
  assert.deepEqual(applyGuideNetworkOverrides(base, {}).net, base);
});

test("LAN-only gateway avoids overlapping examples and ignores public values", () => {
  const lan = deriveGuideNetworkInfo({ gatewayNetwork: { lan_ip: "172.28.90.8", lan_gateway_ip: "172.28.90.9", pbr_gw: "8.8.8.8" } });
  assert.deepEqual([lan.lanSource, lan.lanGatewaySource, lan.transitSource], ["live", "live", "example"]);
  assert.equal(lan.transitSubnet, FALLBACK_TRANSIT_SUBNET);
  const host = deriveGuideNetworkInfo({ windowHostname: "10.0.0.7" });
  assert.deepEqual([host.lanSource, host.lanGatewaySource, host.transitSource], ["host", "inferred", "example"]);
  const offline = deriveGuideNetworkInfo();
  assert.deepEqual([offline.lanSource, offline.lanGatewaySource, offline.transitSource], ["example", "example", "example"]);
  assert.equal(renderGuideTemplate("{{LAN_IFACE}} {{TRANSIT_IFACE}}", offline), "eth0 eth0.90");
});

test("side router SVG uses the selected LAN interface", () => {
  const svg = fs.readFileSync(path.resolve(__dirname, "../src/components/NetworkingTopologySvg.tsx"), "utf8");
  assert.doesNotMatch(svg, /\(eth0\)/);
  assert.match(svg, /LAN: \{net.gatewayIp\} \(\{net.lanIface\}\)/);
});

test("LAN ignores other interfaces when using measured or host IPs", () => {
  for (const lan_ip of [undefined, "192.168.1.37"]) {
    for (const lan_gateway_ip of ["10.0.0.1", "192.168.1.37"]) {
      const base = deriveGuideNetworkInfo({ windowHostname: "192.168.1.37",
        gatewayNetwork: { lan_ip, lan_gateway_ip, lan_subnet: "10.0.0.0/16" } });
      assert.equal(base.lanSubnet, "192.168.1.0/24");
      assert.equal(base.lanGatewayIp, "192.168.1.1");
      assert.equal(base.lanGatewaySource, "inferred");
      assert.deepEqual(applyGuideNetworkOverrides(base).conflicts, []);
    }
  }
});

test("partial transit data is inferred and valid same-value overrides are custom", () => {
  const full = { transit_subnet: "172.28.10.0/26", pbr_gw: "172.28.10.6", transit_ip: "172.28.10.7" };
  for (const key of Object.keys(full)) {
    for (const gatewayNetwork of [{ ...full, [key]: undefined }, { [key]: full[key] }]) {
      assert.equal(deriveGuideNetworkInfo({ gatewayNetwork }).transitSource, "inferred");
    }
  }
  const modal = fs.readFileSync(path.resolve(__dirname, "../src/components/NetworkingGuideModal.tsx"), "utf8");
  assert.match(modal, /gwIpInput\.trim\(\) && !fieldErrors\.gatewayIp \? "自定义"/);
  assert.match(modal, /lanGwInput\.trim\(\) && !fieldErrors\.lanGatewayIp \? "自定义"/);
  assert.match(modal, /transitInput\.trim\(\) && !fieldErrors\.transitSubnet \? "自定义"/);
});

test("consumer single-device instructions use the effective LAN netmask", () => {
  const variant = ROUTER_GUIDES.find(r => r.id === "consumer-router").variants.find(v => v.id === "single_device");
  const detail = variant.steps.find(s => s.detail.includes("子网掩码")).detail;
  const base = deriveGuideNetworkInfo({ gatewayNetwork: { lan_ip: "192.168.1.37", lan_subnet: "192.168.1.0/25" } });
  assert.ok(renderGuideTemplate(detail, base).includes("子网掩码 255.255.255.128"));
  const { net } = applyGuideNetworkOverrides(base, { gatewayIp: base.gatewayIp });
  assert.ok(renderGuideTemplate(detail, net).includes("子网掩码 255.255.255.0"));
});

test("guide modal hides preview overrides when all base network fields are live and clarifies preview copy", () => {
  const modal = fs.readFileSync(path.resolve(__dirname, "../src/components/NetworkingGuideModal.tsx"), "utf8");
  assert.match(
    modal,
    /const baseAllLive =\s*baseNet\.lanSource === "live" &&\s*baseNet\.lanGatewaySource === "live" &&\s*baseNet\.transitSource === "live";/
  );
  assert.match(modal, /applyGuideNetworkOverrides\(\s*baseNet,\s*baseAllLive\s*\?\s*\{\}/);
  assert.match(modal, /\{!baseAllLive && customExpanded && \(/);
  assert.ok(modal.includes("按规划预览"));
  assert.ok(modal.includes("仅替换手册图解与步骤预览，不会修改实际运行中的网络或网关配置。"));
  assert.ok(modal.includes("来自网关实测（仅改手册预览）"));
  assert.equal(modal.includes("可手动覆写"), false);
  assert.equal(modal.includes("自定义网段"), false);
});
