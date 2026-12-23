import assert from "node:assert/strict";
import test from "node:test";
import {
  buildDiagnosticView,
  formatDiagnosticSummary,
  formatDiagnosticTitle,
  translateDiagnosticError,
} from "../src/utils/diagnosticsView.ts";

test("translateDiagnosticError maps common English errors to concise Chinese", () => {
  assert.equal(translateDiagnosticError("timeout", "probe"), "测速超时");
  assert.equal(translateDiagnosticError("context deadline exceeded", "dns"), "解析超时");
  assert.equal(translateDiagnosticError("i/o timeout", "agent"), "连接超时");
  assert.equal(translateDiagnosticError("context deadline exceeded"), "请求超时");
  assert.equal(translateDiagnosticError("dial tcp 192.0.2.10:9095: connection refused"), "连接被拒绝");
  assert.equal(translateDiagnosticError("lookup example.invalid: no such host", "dns"), "域名解析失败");
  assert.equal(translateDiagnosticError("unexpected EOF"), "连接被对端中断");
  assert.equal(translateDiagnosticError("x509: certificate signed by unknown authority"), "TLS 证书校验失败");
  assert.equal(translateDiagnosticError("HTTP 401 Unauthorized"), "认证失败");
  assert.equal(translateDiagnosticError("503 Service Unavailable"), "服务暂时不可用");
  assert.equal(translateDiagnosticError("未返回 A 记录", "dns"), "未返回 A 记录");
  assert.equal(translateDiagnosticError("", "probe"), "测速失败");
});

test("gateway_proxy formats partial timeout, all-ok range, all-fail, overflow, and skipped", () => {
  const partialCheck = {
    id: "gateway_proxy",
    status: "warn",
    summary: "部分节点测速失败",
    details: {
      driver: "native_agent",
      deployment_mode: "pbr_router",
      core: "sing-box",
      version: "1.12.1",
      groups_checked: 3,
      probes: [
        { group: "🇯🇵 日本", target: "🇯🇵JP-Tokyo-1", delay_ms: 224, error: null },
        { group: "🇸🇬 新加坡", target: "🇸🇬SG-Edge-2", delay_ms: 294, error: null },
        { group: "🇭🇰 香港", target: "🇭🇰HK-Edge-1", delay_ms: null, error: "timeout" },
      ],
    },
  };
  assert.equal(
    formatDiagnosticSummary(partialCheck),
    "2/3 个策略组正常，🇭🇰 香港（🇭🇰HK-Edge-1）测速超时"
  );
  const partialView = buildDiagnosticView(partialCheck);
  assert.equal(partialView.metaChips[0].value, "sing-box v1.12.1");
  assert.equal(partialView.entries.length, 3);
  assert.equal(partialView.entries[0].tone, "good");
  assert.equal(partialView.entries[0].statusText, "224 ms");
  assert.equal(partialView.entries[2].tone, "critical");
  assert.equal(partialView.entries[2].statusText, "测速超时");

  const allOkCheck = {
    id: "gateway_proxy",
    status: "ok",
    summary: "网关在线，测速通过",
    details: {
      core: "sing-box",
      version: "v1.12.1",
      probes: [
        { group: "🇯🇵 日本", target: "JP-1", delay_ms: 224, error: null },
        { group: "🇸🇬 新加坡", target: "SG-1", delay_ms: 294, error: null },
        { group: "🇭🇰 香港", target: "HK-1", delay_ms: 240, error: null },
      ],
    },
  };
  assert.equal(formatDiagnosticSummary(allOkCheck), "3/3 个策略组正常（224–294 ms）");

  const overflowFailCheck = {
    id: "gateway_proxy",
    status: "error",
    summary: "全部节点测速失败",
    details: {
      probes: [
        { group: "🇭🇰 香港", target: "HK-1", delay_ms: null, error: "timeout" },
        { group: "🇺🇸 美国", target: "US-1", delay_ms: null, error: "connection refused" },
        { group: "🇯🇵 日本", target: "JP-1", delay_ms: null, error: "timeout" },
      ],
    },
  };
  assert.equal(
    formatDiagnosticSummary(overflowFailCheck),
    "0/3 个策略组正常，🇭🇰 香港（HK-1）测速超时、🇺🇸 美国（US-1）连接被拒绝 等 3 项异常"
  );

  const skippedCheck = {
    id: "gateway_proxy",
    status: "skipped",
    summary: "未配置代理网关",
    details: { driver: "native_agent", deployment_mode: "client_only" },
  };
  assert.equal(formatDiagnosticSummary(skippedCheck), "仅多端订阅模式，已跳过代理网关检查");

  // P2-1: core prefix already embedded in version string must not duplicate ("sing-box vsing-box 1.14.9")
  const prefixedVersionCheck = {
    id: "gateway_proxy",
    status: "warn",
    summary: "网关在线，未发现可测速节点",
    details: {
      driver: "native_agent",
      deployment_mode: "pbr_router",
      core: "sing-box",
      version: "sing-box 1.14.9",
      groups_checked: 0,
      probes: [],
    },
  };
  assert.equal(
    formatDiagnosticSummary(prefixedVersionCheck),
    "网关在线（sing-box v1.14.9），未发现可测速节点"
  );
  assert.equal(buildDiagnosticView(prefixedVersionCheck).metaChips[0].value, "sing-box v1.14.9");
});

test("agh handles builtin DNS, AdGuard Home, disabled, and error modes", () => {
  const builtinOk = {
    id: "agh",
    status: "ok",
    summary: "DNS 服务运行正常",
    details: {
      configured: true,
      reachable: true,
      running: true,
      enabled: true,
      listen: "127.0.0.1:5353",
      upstream_dns: ["127.0.0.1:1053"],
      fallback_dns: ["203.0.113.53:53"],
      rewrites_count: 14,
      cache_entries: 128,
      primary_degraded: false,
      num_dns_queries: 3200,
      avg_processing_time_ms: 2.4,
    },
  };
  assert.equal(
    formatDiagnosticSummary(builtinOk),
    "内置 DNS 运行正常（监听 127.0.0.1:5353 · 14 条重写 · 128 条缓存）"
  );
  const builtinView = buildDiagnosticView(builtinOk);
  assert.equal(builtinView.metaChips[0].value, "内置 DNS");
  assert.ok(builtinView.rows.some((r) => r.label === "DNS 重写" && r.value === "14 条"));

  const builtinDegraded = {
    ...builtinOk,
    details: { ...builtinOk.details, primary_degraded: true },
  };
  assert.match(formatDiagnosticSummary(builtinDegraded), /主上游已降级/);

  const aghOk = {
    id: "agh",
    status: "ok",
    summary: "DNS 服务运行正常",
    details: {
      configured: true,
      reachable: true,
      running: true,
      version: "v0.107.52",
      protection_enabled: true,
      filtering_enabled: true,
      upstream_dns: ["127.0.0.1:1053"],
      cache_enabled: true,
      cache_hit_ratio: 62.5,
      num_dns_queries: 10240,
      num_blocked_filtering: 840,
      avg_processing_time_ms: 4.1,
    },
  };
  assert.equal(
    formatDiagnosticSummary(aghOk),
    "AdGuard Home v0.107.52 运行正常（防护已开启 · 1 个上游 · 缓存命中 62.5%）"
  );
  const aghView = buildDiagnosticView(aghOk);
  assert.equal(aghView.metaChips[0].value, "AdGuard Home");
  assert.equal(aghView.metaChips[1].value, "v0.107.52");

  const aghErr = {
    id: "agh",
    status: "error",
    summary: "DNS 服务不可用",
    details: {
      configured: true,
      reachable: false,
      running: false,
      error: "connection refused",
    },
  };
  // P1-3: without AGH/builtin evidence, stay neutral instead of mislabeling as AdGuard Home
  assert.equal(formatDiagnosticTitle(aghErr), "DNS 服务");
  assert.equal(formatDiagnosticSummary(aghErr), "DNS 服务不可用：连接被拒绝");
  assert.equal(buildDiagnosticView(aghErr).metaChips[0].value, "DNS 服务");

  const builtinErrNoKeys = {
    id: "agh",
    title: "AdGuard Home DNS 服务",
    status: "error",
    summary: "DNS 服务不可用",
    details: {
      configured: true,
      reachable: false,
      running: false,
      error: "内置 DNS 未启用或无法连接",
    },
  };
  assert.equal(formatDiagnosticTitle(builtinErrNoKeys), "内置 DNS 服务");
  assert.equal(formatDiagnosticSummary(builtinErrNoKeys), "内置 DNS 未启用或无法连接");
  assert.equal(buildDiagnosticView(builtinErrNoKeys).metaChips[0].value, "内置 DNS");

  assert.equal(formatDiagnosticTitle(builtinOk), "内置 DNS 服务");
  assert.equal(formatDiagnosticTitle(aghOk), "AdGuard Home DNS 服务");

  const disabled = {
    id: "agh",
    title: "AdGuard Home DNS 服务",
    status: "skipped",
    summary: "尚未配置 DNS 服务",
    details: { configured: false },
  };
  assert.equal(formatDiagnosticTitle(disabled), "DNS 服务");
  assert.equal(formatDiagnosticSummary(disabled), "尚未启用 DNS 服务，已跳过检查");
});

test("dns_realip handles ok, partial failure, fake-ip detection, and skipped", () => {
  const okCheck = {
    id: "dns_realip",
    status: "ok",
    summary: "样本域名均返回真实 IPv4 地址",
    details: {
      dns_server: "127.0.0.1:53",
      results: [
        { kind: "domestic", domain: "example.cn", real_ips: ["192.0.2.11"], fake_ips: [], latency_ms: 12, error: null },
        { kind: "overseas", domain: "example.com", real_ips: ["198.51.100.22"], fake_ips: [], latency_ms: 38, error: null },
      ],
    },
  };
  assert.equal(
    formatDiagnosticSummary(okCheck),
    "国内与海外样本均解析为真实 IP（国内 12 ms / 海外 38 ms）"
  );
  const okView = buildDiagnosticView(okCheck);
  assert.equal(okView.entries.length, 2);
  assert.equal(okView.entries[0].tone, "good");

  const fakeCheck = {
    id: "dns_realip",
    status: "error",
    summary: "检测到 FakeIP 地址",
    details: {
      dns_server: "127.0.0.1:53",
      results: [
        { kind: "domestic", domain: "example.cn", real_ips: ["192.0.2.11"], fake_ips: [], latency_ms: 10, error: null },
        { kind: "overseas", domain: "example.com", real_ips: [], fake_ips: ["198.18.0.42"], latency_ms: 5, error: null },
      ],
    },
  };
  assert.equal(
    formatDiagnosticSummary(fakeCheck),
    "检测到 Fake-IP 网段：example.com（198.18.0.42），透明代理可能异常"
  );
  assert.equal(buildDiagnosticView(fakeCheck).entries[1].statusText, "落入 Fake-IP");

  const warnCheck = {
    id: "dns_realip",
    status: "warn",
    summary: "部分样本解析失败",
    details: {
      dns_server: "system-resolver",
      results: [
        { kind: "domestic", domain: "example.cn", real_ips: ["192.0.2.11"], fake_ips: [], latency_ms: 11, error: null },
        { kind: "overseas", domain: "example.com", real_ips: [], fake_ips: [], latency_ms: 3000, error: "context deadline exceeded" },
      ],
    },
  };
  assert.equal(
    formatDiagnosticSummary(warnCheck),
    "部分样本解析异常：海外 example.com（解析超时）"
  );

  const skippedCheck = {
    id: "dns_realip",
    status: "skipped",
    summary: "未配置 DNS 探针",
    details: { dns_server: "" },
  };
  assert.equal(formatDiagnosticSummary(skippedCheck), "未配置 DNS 探针，已跳过 RealIP 纯净度校验");
});

test("pbr_return handles native_agent modes and legacy_ssh", () => {
  const nativeOk = {
    id: "pbr_return",
    status: "ok",
    summary: "PBR 对称回程已就绪，TProxy 数据面已激活",
    details: {
      driver: "native_agent",
      deployment_mode: "pbr_router",
      network_mode: "pbr_return",
      proxy_engine: "tproxy",
      send_redirects_disabled: true,
      pbr_return: { status: "ok", table_present: true, rule_present: true, route_present: true },
      dataplane: {
        status: "ok",
        tproxy_table_present: true,
        tproxy_rule_present: true,
        tproxy_route_present: true,
      },
      sysctls: { ip_forward: 1 },
      dns_inbound: { port: 1053, listening: true },
      policy_ip_rules: ["100: from all fwmark 0x1000 lookup 90"],
      packet_counters: { mark_return: 420 },
    },
  };
  assert.equal(formatDiagnosticSummary(nativeOk), "PBR 对称回程与 TProxy 数据面均已就绪");
  const nativeOkView = buildDiagnosticView(nativeOk);
  assert.ok(nativeOkView.entries.some((e) => e.id === "pbr-table" && e.tone === "good"));
  assert.ok(nativeOkView.entries.some((e) => e.id === "dns-inbound" && e.statusText === "监听中"));

  const nativeMissing = {
    id: "pbr_return",
    status: "warn",
    summary: "PBR 对称回程存在告警",
    details: {
      driver: "native_agent",
      network_mode: "pbr_return",
      proxy_engine: "tproxy",
      pbr_return: { status: "warn", table_present: true, rule_present: false },
      dataplane: { status: "warn", tproxy_table_present: true, tproxy_rule_present: false },
    },
  };
  assert.equal(
    formatDiagnosticSummary(nativeMissing),
    "对称回程或数据面未完整就绪：缺少策略路由规则、缺少 TProxy 策略路由规则"
  );

  // P1-1: pbr ok + dataplane skipped must not claim both are ready
  const pbrOkDpSkipped = {
    id: "pbr_return",
    status: "ok",
    summary: "PBR 对称回程已就绪（policygate_pbr / 路由表 90），TProxy 数据面未安装 hook 脚本",
    details: {
      driver: "native_agent",
      network_mode: "pbr_return",
      proxy_engine: "tproxy",
      pbr_return: { status: "ok", table_present: true, rule_present: true, route_present: true },
      dataplane: { status: "skipped", summary: "dataplane hook script not installed" },
    },
  };
  assert.equal(formatDiagnosticSummary(pbrOkDpSkipped), pbrOkDpSkipped.summary);
  assert.ok(!formatDiagnosticSummary(pbrOkDpSkipped).includes("均已就绪"));

  // P1-2: nft/ip probe unavailable must not be inferred as missing tables/rules
  const probeUnavailable = {
    id: "pbr_return",
    status: "warn",
    summary: "PBR 对称回程无法执行 nft / ip 探测，TProxy 数据面无法执行 nft / ip 探测",
    details: {
      driver: "native_agent",
      network_mode: "pbr_return",
      proxy_engine: "tproxy",
      pbr_return: { status: "warn", table_present: false, rule_present: false, summary: "nft/ip probe unavailable" },
      dataplane: { status: "warn", tproxy_table_present: false, tproxy_rule_present: false, summary: "nft/ip probe unavailable" },
    },
  };
  assert.equal(formatDiagnosticSummary(probeUnavailable), probeUnavailable.summary);
  const unavailableView = buildDiagnosticView(probeUnavailable);
  assert.ok(unavailableView.entries.some((e) => e.id === "pbr-probe-unavailable" && e.statusText === "无法探测"));
  assert.ok(unavailableView.entries.some((e) => e.id === "dp-probe-unavailable" && e.statusText === "无法探测"));
  assert.ok(!unavailableView.entries.some((e) => e.statusText === "缺失"));

  // P2-3: TUN interface down must not produce double-negative ("缺少TUN 网卡未启动")
  const tunDown = {
    id: "pbr_return",
    status: "warn",
    summary: "PBR 对称回程已就绪，TUN 网卡（singtun0）未启动",
    details: {
      driver: "native_agent",
      network_mode: "pbr_return",
      proxy_engine: "tun",
      pbr_return: { status: "ok", table_present: true, rule_present: true, route_present: true },
      dataplane: { status: "warn", tun_iface_up: false, tun_table_present: true, tun_rule_present: true },
    },
  };
  assert.equal(formatDiagnosticSummary(tunDown), "对称回程或数据面未完整就绪：TUN 网卡未启动");
  assert.ok(!formatDiagnosticSummary(tunDown).includes("缺少TUN"));
  const tunDownView = buildDiagnosticView(tunDown);
  const dpEntry = tunDownView.entries.find((e) => e.id === "dp-state");
  assert.equal(dpEntry?.subtitle, "TUN 网卡未启动");

  const sideRouterSkipped = {
    id: "pbr_return",
    status: "skipped",
    summary: "旁路由模式已跳过",
    details: {
      driver: "native_agent",
      deployment_mode: "side_router",
      network_mode: "side_router",
      proxy_engine: "tproxy",
      pbr_return: { status: "skipped" },
      dataplane: { status: "ok" },
    },
  };
  assert.equal(formatDiagnosticSummary(sideRouterSkipped), "旁路由模式无需 PBR 回程，TProxy 数据面已激活");

  const sshWarn = {
    id: "pbr_return",
    status: "warn",
    summary: "检测到 2 条策略路由规则，但未发现 nftables pbr_return 表",
    details: {
      driver: "legacy_ssh",
      pbr_return_table_present: false,
      nft_tables_count: 3,
      policy_ip_rules: ["rule1", "rule2"],
      total_ip_rules: 5,
    },
  };
  assert.equal(
    formatDiagnosticSummary(sshWarn),
    "检测到 2 条策略路由规则，但未发现 nftables pbr_return 表"
  );
  assert.equal(buildDiagnosticView(sshWarn).entries.length, 2);

  // P2-2: SSH preview caps at 12 rules; preserve full count from Go summary and mark detail as preview
  const sshTruncated = {
    id: "pbr_return",
    status: "ok",
    summary: "已检测到 nftables pbr_return 表及 15 条策略路由规则",
    details: {
      driver: "legacy_ssh",
      pbr_return_table_present: true,
      nft_tables_count: 4,
      policy_ip_rules: Array.from({ length: 12 }, (_, i) => `rule-${i + 1}`),
      total_ip_rules: 18,
    },
  };
  assert.equal(formatDiagnosticSummary(sshTruncated), "已检测到 nftables pbr_return 表及 15 条策略路由规则");
  const sshTruncView = buildDiagnosticView(sshTruncated);
  assert.equal(
    sshTruncView.entries.find((e) => e.id === "ssh-ip-rules")?.statusText,
    "预览 12 条（完整数见摘要）"
  );
});

test("conn_agents handles all online, partial offline, all offline, and unconfigured", () => {
  const allOnline = {
    id: "conn_agents",
    status: "ok",
    summary: "2/2 台 conn-agent 节点在线",
    details: {
      configured: 2,
      online: 2,
      hosts: [
        { ip: "192.0.2.20", url: "http://192.0.2.20:9800", host_label: "nas-alpha", online: true, containers_count: 11, ctnetlink_ok: true, latency_ms: 8 },
        { ip: "192.0.2.21", url: "http://192.0.2.21:9800", host_label: "nas-beta", online: true, containers_count: 7, ctnetlink_ok: false, latency_ms: 14 },
      ],
    },
  };
  assert.equal(formatDiagnosticSummary(allOnline), "2/2 台探针在线，共识别 18 个容器");
  const onlineView = buildDiagnosticView(allOnline);
  assert.equal(onlineView.entries.length, 2);
  assert.equal(onlineView.entries[1].detail, "ctnetlink 未就绪（回退轮询）");

  const partial = {
    id: "conn_agents",
    status: "warn",
    summary: "1/2 台 conn-agent 节点在线",
    details: {
      configured: 2,
      online: 1,
      hosts: [
        { ip: "192.0.2.20", url: "http://192.0.2.20:9800", host_label: "nas-alpha", online: true, containers_count: 11, latency_ms: 8 },
        { ip: "192.0.2.21", url: "http://192.0.2.21:9800", host_label: "nas-beta", online: false, containers_count: 0, error: "connection refused" },
      ],
    },
  };
  assert.equal(
    formatDiagnosticSummary(partial),
    "1/2 台探针在线（共 11 个容器），nas-beta（连接被拒绝）"
  );

  const skipped = {
    id: "conn_agents",
    status: "skipped",
    summary: "未配置 conn-agent 容器归因节点，已跳过",
    details: { configured: 0, online: 0, hosts: [] },
  };
  assert.equal(formatDiagnosticSummary(skipped), "未配置容器归因探针，已跳过");
});

test("gracefully handles missing details, message fallback, and unknown check IDs without undefined/NaN", () => {
  const unknownCheck = {
    id: "future_check",
    status: "ok",
    message: "自定义检查通过",
    details: { region: "ap-east", count: 4, active: true, nested: { ignore: 1 } },
  };
  assert.equal(formatDiagnosticSummary(unknownCheck), "自定义检查通过");
  const genericView = buildDiagnosticView(unknownCheck);
  assert.equal(genericView.rows.length, 3);

  const emptyBroken = {
    id: "gateway_proxy",
    status: "error",
    summary: "无法连接网关 Clash API",
    details: null,
  };
  const sum = formatDiagnosticSummary(emptyBroken);
  assert.equal(sum, "无法连接网关 Clash API");
  assert.ok(!sum.includes("undefined") && !sum.includes("NaN"));
  const view = buildDiagnosticView(emptyBroken);
  assert.equal(view.entries.length, 0);
});
