import { test } from "node:test";
import assert from "node:assert/strict";
import { api, ApiError } from "../src/api/client.ts";
import {
  DDNS_PAUSED_UNVERIFIED_EXPLANATION,
  REMOTE_ACCESS_ERROR_LABELS,
  applyDirectManagedSlicePatch,
  applyLegacyTakeoverToDraft,
  buildBearerAuthHeader,
  buildCleanDeviceSubscriptionUrl,
  buildDdnsTakeoverConflictFingerprint,
  buildDdnsTakeoverFingerprintsForState,
  buildLocalPortForwardingGuide,
  buildManagedDNSCredentialsPayload,
  buildRemoteAccessUpdatePayload,
  clearOneTimeTokenRevealState,
  computeAcmeRenewalWindowDays,
  computeRemoteAccessDraftFingerprint,
  computeRemoteAccessStatusBadges,
  createDefaultEndpointDraft,
  createOneTimeTokenRevealState,
  emptyDNSCredentialInputs,
  emptyDdnsTakeoverConfirmMap,
  emptyLegacyTakeover,
  evaluateAcmeEnvStatus,
  evaluateCertBadge,
  evaluateCheckSnapshotState,
  evaluateDdnsFamilyStatus,
  evaluateDdnsTakeoverGuard,
  evaluateUnifiWanOption,
  formatBlockingReasonGuide,
  formatConflictBanner,
  getDnsProviderLabel,
  getProtocolOptions,
  getSubmittedDNSSecrets,
  isDdnsTakeoverConfirmed,
  mergeRemoteAccessSideRefresh,
  mergeTokenRefreshState,
  normalizeRemoteDnsProvider,
  parseAllowedGatewayPortsInput,
  parseAllowedPortsInput,
  parseLanCidrsInput,
  parseRemoteAccessError,
  parseSingBoxExitDomainSupport,
  reconcileDdnsTakeoverConfirmMap,
  reconcileDnsCredentialInputsOnModeChange,
  reconcileDnsCredentialInputsOnProviderSync,
  reconcileDnsCredentialsOnRemoteRefresh,
  reconcilePostCheckState,
  resolveAnyTLSCapability,
  resolveAuthoritativeDdnsTarget,
  resolveExitDomainCapability,
  resolveQuicCapability,
  scrubSubmittedSecrets,
  stateToRemoteAccessDraft,
  validateAcmeEmailClient,
  validateDdnsTakeoverSubmission,
  validateExplicitBindAddress,
  validateFqdnClient,
  validateRelativeCertPath,
} from "../src/utils/remoteAccess.ts";

const SAMPLE_DEVICES = {
  "iphone-pro": { name: "iPhone Pro", clients: ["surge", "clash"], wg_conf: "" },
  "macbook-air": { name: "MacBook Air", clients: ["clash"], wg_conf: "" },
  "ipad-pro": { name: "iPad Pro", clients: ["surge", "clash"], wg_conf: "" },
};

function makeBaseState(overrides = {}) {
  return {
    draft: {
      schema_version: 1,
      revision: 3,
      enabled: true,
      mode: "external",
      fqdn: "home.example.test",
      families: ["ipv4"],
      cert_source: {
        external_chain_relpath: "fullchain.pem",
        external_key_relpath: "privkey.pem",
      },
      endpoints: [
        {
          id: "home-trojan",
          protocol: "trojan",
          bind_address: "192.0.2.10",
          listen_port: 8443,
          public_port: 9443,
          family: "ipv4",
          scope: "lan_only",
          lan_cidrs: ["192.0.2.0/24"],
          allowed_ports: [22, 443],
        },
      ],
      grants: [
        {
          id: "grant-active-1",
          device_id: "iphone-pro",
          targets: ["surge", "clash"],
          endpoint_id: "home-trojan",
          opaque_user_id: "ra-u-111111",
          enabled: true,
          revoked: false,
          expires_at: null,
          has_credential: true,
          credential_fingerprint_short: "aabbccddeeff",
          active_token_count: 1,
        },
        {
          id: "grant-revoked-2",
          device_id: "macbook-air",
          targets: ["clash"],
          endpoint_id: "home-trojan",
          opaque_user_id: "ra-u-222222",
          enabled: false,
          revoked: true,
          expires_at: null,
          has_credential: true,
          credential_fingerprint_short: "112233445566",
          active_token_count: 0,
        },
      ],
      legacy_takeover: emptyLegacyTakeover(),
      needs_cert_source: false,
    },
    active: {
      schema_version: 1,
      revision: 2,
      enabled: true,
      mode: "external",
      fqdn: "home.example.test",
      families: ["ipv4"],
      cert_source: {
        external_chain_relpath: "fullchain.pem",
        external_key_relpath: "privkey.pem",
      },
      endpoints: [
        {
          id: "home-trojan",
          protocol: "trojan",
          bind_address: "192.0.2.10",
          listen_port: 8443,
          public_port: 9443,
          family: "ipv4",
          scope: "lan_only",
          lan_cidrs: ["192.0.2.0/24"],
          allowed_ports: [],
        },
      ],
      grants: [
        {
          id: "grant-active-1",
          device_id: "iphone-pro",
          targets: ["surge", "clash"],
          endpoint_id: "home-trojan",
          opaque_user_id: "ra-u-111111",
          enabled: true,
          revoked: false,
          expires_at: null,
          has_credential: true,
          credential_fingerprint_short: "aabbccddeeff",
          active_token_count: 1,
        },
      ],
      legacy_takeover: emptyLegacyTakeover(),
      needs_cert_source: false,
    },
    needs_cert_source: false,
    warnings: [],
    active_generation: "gen-20261214000001-a1b2c3d4",
    activated_at: "2026-12-14T00:00:01Z",
    migrated: true,
    emergency_disabled: false,
    capabilities: {
      ready_to_enable: true,
      admin_auth_configured: true,
      driver_is_native_agent: true,
      gateway_driver: "native_agent",
      deployment_mode: "pbr_router",
      deployment_mode_supported: true,
      transport_is_uds: true,
      panel_platform: "linux",
      is_linux: true,
      blocking_reasons: [],
      gateway_status: null,
    },
    tokens: [],
    revocations_summary: {
      opaque_user_ids: 1,
      credential_refs: 1,
      token_ids: 0,
      grant_ids: 1,
    },
    intent: { status: "clean", generation: "", updated_at: null },
    locked: false,
    lock_code: null,
    ...overrides,
  };
}

test("FQDN, relative cert paths, explicit bind_address, and strict LAN CIDRs validation", () => {
  // FQDN
  assert.equal(validateFqdnClient("home.example.test"), null);
  assert.ok(validateFqdnClient("https://home.example.test"));
  assert.ok(validateFqdnClient("*.example.test"));
  assert.ok(validateFqdnClient("192.0.2.10"));
  assert.ok(validateFqdnClient("2001:db8::10"));
  assert.ok(validateFqdnClient("home.123"));
  assert.equal(validateFqdnClient("", true), null);

  // Relative certificate paths
  assert.equal(validateRelativeCertPath("fullchain.pem", "chain"), null);
  assert.equal(validateRelativeCertPath("live/home/fullchain.pem", "chain"), null);
  assert.ok(validateRelativeCertPath("/etc/certs/fullchain.pem", "chain"));
  assert.ok(validateRelativeCertPath("../privkey.pem", "key"));
  assert.ok(validateRelativeCertPath("a\\b.pem", "key"));
  assert.ok(validateRelativeCertPath("", "chain", true));
  assert.equal(validateRelativeCertPath("", "chain", false), null);

  // Explicit bind_address (RFC 5737 & RFC 3849 allowed; wildcard/loopback/link-local/family mismatch rejected)
  assert.equal(validateExplicitBindAddress("192.0.2.10", "ipv4"), null);
  assert.equal(validateExplicitBindAddress("2001:db8::10", "ipv6"), null);
  assert.ok(validateExplicitBindAddress("0.0.0.0", "ipv4"));
  assert.ok(validateExplicitBindAddress("::", "ipv6"));
  assert.ok(validateExplicitBindAddress("127.0.0.1", "ipv4"));
  assert.ok(validateExplicitBindAddress("::1", "ipv6"));
  assert.ok(validateExplicitBindAddress("169.254.169.254", "ipv4"));
  assert.ok(validateExplicitBindAddress("fe80::1", "ipv6"));
  assert.ok(validateExplicitBindAddress("192.0.2.10", "ipv6"));
  assert.ok(validateExplicitBindAddress("2001:db8::10", "ipv4"));

  // Strict LAN CIDRs
  const goodCidrs = parseLanCidrsInput("192.0.2.0/24, 198.51.100.0/24, 2001:db8:1::/48");
  assert.deepEqual(goodCidrs.errors, []);
  assert.deepEqual(goodCidrs.cidrs, ["192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48"]);

  const badCidrs = parseLanCidrsInput("0.0.0.0/0, 192.0.2.1/24, 127.0.0.0/8, 169.254.169.254/32");
  assert.equal(badCidrs.cidrs.length, 0);
  assert.equal(badCidrs.errors.length, 4);

  // Allowed ports
  const goodPorts = parseAllowedPortsInput("443, 22, 80, 443");
  assert.deepEqual(goodPorts.errors, []);
  assert.deepEqual(goodPorts.ports, [22, 80, 443]);
  assert.ok(parseAllowedPortsInput("70000").errors.length > 0);
});

test("buildRemoteAccessUpdatePayload preserves active grant IDs, allocates fresh ID for previously revoked device, and emits zero extra fields", () => {
  const state = makeBaseState();
  const form = stateToRemoteAccessDraft(state);

  assert.deepEqual(form.endpoints[0].selected_devices, ["iphone-pro"]);
  assert.equal(form.endpoints[0].separate_ports, true);

  // Re-authorize macbook-air (which previously had a permanently revoked grant)
  form.endpoints[0].selected_devices.push("macbook-air");

  const built = buildRemoteAccessUpdatePayload(form, state.draft.revision, SAMPLE_DEVICES);
  assert.equal(built.ok, true);
  if (!built.ok) return;

  assert.equal(built.payload.expected_revision, 3);
  assert.deepEqual(built.payload.families, ["ipv4"]);
  assert.equal(built.payload.endpoints[0].public_port, 9443);
  assert.equal(built.payload.endpoints[0].listen_port, 8443);

  const gIphone = built.payload.grants.find((g) => g.device_id === "iphone-pro");
  const gMac = built.payload.grants.find((g) => g.device_id === "macbook-air");
  assert.equal(gIphone?.id, "grant-active-1");
  assert.equal(gIphone?.opaque_user_id, "ra-u-111111");
  assert.deepEqual(gIphone?.targets, ["surge", "clash"]);

  // Revoked device MUST NOT reuse revoked grant_id or opaque_user_id
  assert.equal(gMac?.id, "");
  assert.equal(gMac?.opaque_user_id, "");
  assert.deepEqual(gMac?.targets, ["clash"]);

  // Strict extra="forbid" field check
  for (const grant of built.payload.grants) {
    assert.equal("revoked" in grant, false);
    assert.equal("has_credential" in grant, false);
    assert.equal("credential_fingerprint_short" in grant, false);
    assert.equal("active_token_count" in grant, false);
  }
  assert.equal("needs_cert_source" in built.payload, false);
  assert.equal("revision" in built.payload, false);
});

test("buildRemoteAccessUpdatePayload rejects reserved gateway ports, wildcard bind address, and duplicate bindings", () => {
  const form = {
    enabled: true,
    mode: "external",
    fqdn: "home.example.test",
    external_chain_relpath: "fullchain.pem",
    external_key_relpath: "privkey.pem",
    endpoints: [
      {
        ...createDefaultEndpointDraft([]),
        id: "ep-a",
        bind_address: "0.0.0.0",
        public_port: 8080,
        listen_port: 8080,
        lan_cidrs_text: "192.0.2.0/24",
      },
      {
        ...createDefaultEndpointDraft([]),
        id: "ep-b",
        bind_address: "192.0.2.10",
        public_port: 8443,
        listen_port: 8443,
        lan_cidrs_text: "192.0.2.0/24",
      },
      {
        ...createDefaultEndpointDraft([]),
        id: "ep-c",
        bind_address: "192.0.2.10",
        public_port: 8443,
        listen_port: 8443,
        lan_cidrs_text: "192.0.2.0/24",
      },
    ],
    legacy_takeover: emptyLegacyTakeover(),
    existing_grants: [],
  };

  const built = buildRemoteAccessUpdatePayload(form, 1, SAMPLE_DEVICES);
  assert.equal(built.ok, false);
  if (built.ok) return;
  assert.ok(built.errors.some((e) => e.includes("0.0.0.0")));
  assert.ok(built.errors.some((e) => e.includes("8080")));
  assert.ok(built.errors.some((e) => e.includes("端口冲突")));
});

test("Hysteria2 protocol gating strictly follows gateway with_quic build tag", () => {
  const noQuic = resolveQuicCapability({
    kernelCaps: {
      tags_known: true,
      tags: ["with_gvisor", "with_utls"],
    },
  });
  assert.equal(noQuic.known, true);
  assert.equal(noQuic.supported, false);

  const optsDisabled = getProtocolOptions(noQuic, "trojan");
  const hy2Disabled = optsDisabled.find((o) => o.value === "hysteria2");
  assert.equal(hy2Disabled?.disabled, true);

  // If draft already had hysteria2, keep option selectable while warning user
  const optsExisting = getProtocolOptions(noQuic, "hysteria2");
  assert.equal(optsExisting.find((o) => o.value === "hysteria2")?.disabled, false);

  // Preflight takes precedence when available
  const withQuic = resolveQuicCapability({
    preflight: { ok: true, quic_supported: true },
    kernelCaps: { tags_known: true, tags: ["with_gvisor"] },
  });
  assert.equal(withQuic.supported, true);
  assert.equal(getProtocolOptions(withQuic, "trojan").find((o) => o.value === "hysteria2")?.disabled, false);
});

test("AnyTLS protocol option, sing-box 1.12+ version gating, TCP collision and port guide", () => {
  const withQuic = resolveQuicCapability({
    preflight: { ok: true, quic_supported: true },
  });

  // Unknown version defaults to selectable (PolicyGate baseline is sing-box 1.12+)
  const unknownCap = resolveAnyTLSCapability({});
  assert.equal(unknownCap.known, false);
  assert.equal(unknownCap.supported, true);

  // sing-box < 1.12.0-alpha.10 (including 1.11.x and 1.12.0-alpha.1..9) disables AnyTLS for new selections
  const oldCap = resolveAnyTLSCapability({
    preflight: { ok: false, singbox_version: "1.11.15" },
  });
  assert.equal(oldCap.known, true);
  assert.equal(oldCap.supported, false);
  const alpha9Cap = resolveAnyTLSCapability({
    preflight: { ok: false, singbox_version: "1.12.0-alpha.9" },
  });
  assert.equal(alpha9Cap.known, true);
  assert.equal(alpha9Cap.supported, false);
  const optsOld = getProtocolOptions(withQuic, "trojan", oldCap);
  const anytlsOld = optsOld.find((o) => o.value === "anytls");
  assert.equal(anytlsOld?.disabled, true);
  assert.equal(anytlsOld?.transport, "TCP");
  assert.equal(getProtocolOptions(withQuic, "anytls", oldCap).find((o) => o.value === "anytls")?.disabled, false);

  // sing-box >= 1.12.0-alpha.10 enables AnyTLS
  const alpha10Cap = resolveAnyTLSCapability({
    preflight: { ok: true, singbox_version: "1.12.0-alpha.10" },
  });
  assert.equal(alpha10Cap.known, true);
  assert.equal(alpha10Cap.supported, true);
  const modernCap = resolveAnyTLSCapability({
    kernelCaps: { detected_version: "1.12.25", effective_version: "1.12" },
  });
  assert.equal(modernCap.known, true);
  assert.equal(modernCap.supported, true);
  assert.equal(getProtocolOptions(withQuic, "trojan", modernCap).find((o) => o.value === "anytls")?.disabled, false);

  // AnyTLS (TCP) collides with Trojan (TCP) on same family + port, but coexists with Hysteria2 (UDP)
  const collideForm = {
    enabled: true,
    mode: "external",
    fqdn: "home.example.test",
    external_chain_relpath: "fullchain.pem",
    external_key_relpath: "privkey.pem",
    endpoints: [
      {
        id: "home-anytls",
        protocol: "anytls",
        bind_address: "192.0.2.10",
        listen_port: 8443,
        public_port: 8443,
        separate_ports: false,
        family: "ipv4",
        scope: "lan_only",
        lan_cidrs_text: "192.0.2.0/24",
        allowed_ports_text: "",
        selected_devices: ["iphone-pro"],
      },
      {
        id: "home-trojan",
        protocol: "trojan",
        bind_address: "192.0.2.10",
        listen_port: 8443,
        public_port: 8443,
        separate_ports: false,
        family: "ipv4",
        scope: "lan_only",
        lan_cidrs_text: "192.0.2.0/24",
        allowed_ports_text: "",
        selected_devices: ["iphone-pro"],
      },
    ],
    legacy_takeover: emptyLegacyTakeover(),
    existing_grants: [],
  };
  const collideBuilt = buildRemoteAccessUpdatePayload(collideForm, 1, SAMPLE_DEVICES);
  assert.equal(collideBuilt.ok, false);
  if (!collideBuilt.ok) {
    assert.ok(collideBuilt.errors.some((e) => e.includes("端口冲突")));
  }

  const coexistForm = {
    ...collideForm,
    endpoints: [
      collideForm.endpoints[0],
      { ...collideForm.endpoints[1], id: "home-hy2", protocol: "hysteria2" },
    ],
  };
  const coexistBuilt = buildRemoteAccessUpdatePayload(coexistForm, 1, SAMPLE_DEVICES);
  assert.equal(coexistBuilt.ok, true);

  // Port forwarding guide treats AnyTLS as TCP
  const guide = buildLocalPortForwardingGuide("home.example.test", [
    {
      id: "home-anytls",
      protocol: "anytls",
      bind_address: "192.0.2.10",
      public_port: 9443,
      listen_port: 8443,
      separate_ports: true,
      family: "ipv4",
      scope: "lan_only",
    },
  ]);
  assert.equal(guide.rules[0].rule_text, "TCP 9443 → 192.0.2.10:8443");

  // Error code label is mapped cleanly
  const parsedErr = parseRemoteAccessError({
    status: 200,
    code: "RA_ANYTLS_VERSION_UNSUPPORTED",
    detail: "RA_ANYTLS_VERSION_UNSUPPORTED",
  });
  assert.ok(REMOTE_ACCESS_ERROR_LABELS.RA_ANYTLS_VERSION_UNSUPPORTED.includes("1.12.0"));
  assert.ok(parsedErr.message.includes("1.12.0"));
});

test("legacy vmess-in takeover prefill handles isomorphic and parallel strategies without exposing secrets", () => {
  const emptyForm = {
    enabled: false,
    mode: "external",
    fqdn: "",
    external_chain_relpath: "",
    external_key_relpath: "",
    endpoints: [],
    legacy_takeover: emptyLegacyTakeover(),
    existing_grants: [],
  };

  const isoInbound = {
    tag: "vmess-in",
    type: "vmess",
    listen: "0.0.0.0",
    listen_port: 10443,
    user_count: 2,
    tls_enabled: true,
    tls_cert_path_set: true,
    tls_key_path_set: true,
    has_transport: false,
    transport_type: null,
    has_legacy_sniff: false,
    has_nonzero_alter_id: false,
    source_fingerprint: "a".repeat(64),
    strategy: "isomorphic_takeover",
    strategy_reasons: ["支持同形接管"],
  };

  const isoForm = applyLegacyTakeoverToDraft(emptyForm, isoInbound, "192.0.2.10");
  assert.equal(isoForm.enabled, true);
  assert.equal(isoForm.legacy_takeover.taken_over, true);
  assert.equal(isoForm.legacy_takeover.source_tag, "vmess-in");
  assert.equal(isoForm.endpoints[0].protocol, "vmess");
  assert.equal(isoForm.endpoints[0].listen_port, 10443);
  // Wildcard 0.0.0.0 from legacy inbound MUST NOT be copied; falls back to safe hint
  assert.equal(isoForm.endpoints[0].bind_address, "192.0.2.10");

  const parInbound = { ...isoInbound, listen_port: 8443, strategy: "parallel_migration" };
  const parForm = applyLegacyTakeoverToDraft(emptyForm, parInbound, "192.0.2.10");
  assert.equal(parForm.endpoints[0].protocol, "trojan");
  assert.notEqual(parForm.endpoints[0].listen_port, 8443);
});

test("certificate expiry tiered badge evaluation and honest independent status badges", () => {
  assert.equal(evaluateCertBadge({ valid: true, days_remaining: 45, status: "ok" }).tone, "ok");
  assert.equal(evaluateCertBadge({ valid: true, days_remaining: 20, status: "renew_soon" }).tone, "warn");
  assert.equal(evaluateCertBadge({ valid: true, days_remaining: 5, status: "expiring" }).tone, "error");
  assert.equal(evaluateCertBadge({ valid: false, days_remaining: 0, status: "expired" }).tone, "error");
  assert.equal(
    evaluateCertBadge({ valid: true, days_remaining: 60, status: "ok" }, { matchesDisk: false }).tone,
    "error"
  );

  const badges = computeRemoteAccessStatusBadges(makeBaseState(), null, null);
  assert.ok(badges.some((b) => b.id === "lifecycle" && b.label === "网关已生效"));
  assert.ok(badges.some((b) => b.id === "public" && b.label === "公网未验证"));
  assert.ok(badges.some((b) => b.id === "devices" && b.label === "已授权 1 台设备"));
});

test("port forwarding guide formats IPv4/IPv6 rules and forbids exposing management ports", () => {
  const guide = buildLocalPortForwardingGuide("home.example.test", [
    {
      id: "home-trojan",
      protocol: "trojan",
      bind_address: "192.0.2.10",
      public_port: 9443,
      listen_port: 8443,
      separate_ports: true,
      family: "ipv4",
      scope: "lan_only",
    },
    {
      id: "home-hy2",
      protocol: "hysteria2",
      bind_address: "2001:db8::10",
      public_port: 8443,
      listen_port: 8443,
      separate_ports: false,
      family: "ipv6",
      scope: "lan_only",
    },
  ]);

  assert.equal(guide.rules[0].rule_text, "TCP 9443 → 192.0.2.10:8443");
  assert.equal(guide.rules[1].rule_text, "IPv6 允许入站 UDP → [2001:db8::10]:8443");
  assert.ok(guide.copyable_text.includes("TCP 9443 → 192.0.2.10:8443"));
  assert.ok(guide.security_warnings.some((w) => w.includes(":8080") && w.includes(":9095")));
});

test("conflict & Fail-Closed error parsing", () => {
  const conflict = parseRemoteAccessError({
    status: 412,
    code: "RA_REVISION_CONFLICT",
    detail: "草稿版本不匹配：期望 2，当前 3",
  });
  assert.equal(conflict.isConflict, true);
  assert.ok(formatConflictBanner(conflict).includes("并发保存冲突"));

  const locked = parseRemoteAccessError({
    status: 403,
    code: "RA_ADMIN_AUTH_MISSING",
    detail: "管理员认证未配置，远程接入已 Fail-Closed 锁定",
    emergencyDisablePath: "/api/remote-access/emergency-disable",
  });
  assert.equal(locked.isFailClosedLocked, true);
  assert.ok(formatBlockingReasonGuide("RA_ADMIN_AUTH_MISSING").remediation.includes("ADMIN_TOKEN"));
});

test("P1-4: createOneTimeTokenRevealState strictly separates clean URL, plaintext token, and Bearer header with zero URL plaintext", () => {
  const rawSecret = "test-ephemeral-token-placeholder-001";
  const issued = {
    token_id: "rat-test0001",
    token: rawSecret,
    grant_id: "grant-active-1",
    device_id: "iphone-pro",
    target: "surge",
    generation_policy: "active",
    created_at: "2026-12-14T00:00:00Z",
    expires_at: "2027-03-14T00:00:00Z",
  };
  const reveal = createOneTimeTokenRevealState(issued, "http://192.0.2.50:8080/", "http://127.0.0.1:8080");
  assert.equal(reveal.clean_subscription_url, "http://192.0.2.50:8080/sub?target=surge&device=iphone-pro");
  assert.equal(reveal.clean_subscription_url.includes("token="), false);
  assert.equal(reveal.clean_subscription_url.includes(rawSecret), false);
  assert.equal(reveal.token, rawSecret);
  assert.equal(reveal.authorization_header, `Authorization: Bearer ${rawSecret}`);
  assert.equal(buildBearerAuthHeader(rawSecret), `Authorization: Bearer ${rawSecret}`);
  assert.equal(
    buildCleanDeviceSubscriptionUrl("", "https://panel.example.test", "macbook-air", "clash"),
    "https://panel.example.test/sub?target=clash&device=macbook-air"
  );
  assert.equal(clearOneTimeTokenRevealState(), null);
});

test("P1-1: mergeTokenRefreshState refreshes tokens without overwriting form revision/ETag and flags concurrent drift", () => {
  const baseState = makeBaseState();
  const formRevision = baseState.draft.revision; // r3

  // Case 1: Remote draft did NOT advance (still r3), token list updated
  const refreshedSameRev = makeBaseState({
    tokens: [
      {
        token_id: "rat-new-1",
        grant_id: "grant-active-1",
        device_id: "iphone-pro",
        target: "surge",
        generation_policy: "active",
        created_at: "2026-12-14T03:00:00Z",
        expires_at: "2027-03-14T03:00:00Z",
        revoked: false,
        revoked_at: null,
      },
    ],
  });
  refreshedSameRev.draft.grants[0].active_token_count = 2;
  const sameMerge = mergeTokenRefreshState(baseState, refreshedSameRev, formRevision);
  assert.equal(sameMerge.remoteDraftChanged, false);
  assert.equal(sameMerge.conflictNotice, "");
  assert.equal(sameMerge.nextState.tokens.length, 1);
  assert.equal(sameMerge.nextState.draft.grants[0].active_token_count, 2);
  assert.equal(sameMerge.nextState.draft.revision, 3);

  // Case 2: Another session saved r4 concurrently while form is still editing r3
  const refreshedDrifted = makeBaseState({
    tokens: refreshedSameRev.tokens,
  });
  refreshedDrifted.draft.revision = 4;
  refreshedDrifted.etag = '"4"';
  refreshedDrifted.draft.grants[0].active_token_count = 2;

  const driftMerge = mergeTokenRefreshState(baseState, refreshedDrifted, formRevision);
  assert.equal(driftMerge.remoteDraftChanged, true);
  assert.equal(driftMerge.remoteRevision, 4);
  assert.ok(driftMerge.conflictNotice.includes("r4"));
  assert.ok(driftMerge.conflictNotice.includes("r3"));
  // Form baseline draft revision MUST stay pinned at r3 (never silently bumped to r4)
  assert.equal(driftMerge.nextState.draft.revision, 3);
  // Read-only token list & active_token_count ARE refreshed
  assert.equal(driftMerge.nextState.tokens.length, 1);
  assert.equal(driftMerge.nextState.draft.grants[0].active_token_count, 2);
});

test("P1-2: buildRemoteAccessUpdatePayload preserves existing grant targets without expanding dual-client device scope", () => {
  const state = makeBaseState();
  // iphone-pro declares ["surge", "clash"] in SAMPLE_DEVICES, but existing grant ONLY authorized ["surge"]
  state.draft.grants[0].targets = ["surge"];
  const form = stateToRemoteAccessDraft(state);
  // Also newly authorize ipad-pro (dual-client device ["surge", "clash"] with NO prior grant)
  form.endpoints[0].selected_devices.push("ipad-pro");

  const built = buildRemoteAccessUpdatePayload(form, state.draft.revision, SAMPLE_DEVICES);
  assert.equal(built.ok, true);
  if (!built.ok) return;

  const gIphone = built.payload.grants.find((g) => g.device_id === "iphone-pro");
  const gIpad = built.payload.grants.find((g) => g.device_id === "ipad-pro");
  // Existing grant MUST preserve ["surge"] verbatim and NOT expand to ["surge", "clash"]
  assert.deepEqual(gIphone?.targets, ["surge"]);
  assert.equal(gIphone?.id, "grant-active-1");
  // New grant defaults to the device's full declared client targets
  assert.deepEqual(gIpad?.targets, ["surge", "clash"]);
  assert.equal(gIpad?.id, "");
});

test("P1-3: evaluateCheckSnapshotState invalidates stale preflight/guide on form edit or revision change and distinguishes gateway_preflight=null", () => {
  const state = makeBaseState();
  const form = stateToRemoteAccessDraft(state);
  const rev = state.draft.revision;
  const savedFp = computeRemoteAccessDraftFingerprint(form, rev);

  const passingCheckResult = {
    ok: true,
    error_code: "",
    checked_at: "2026-12-14T03:00:00Z",
    capabilities: state.capabilities,
    config_errors: [],
    gateway_preflight: { ok: true, quic_supported: false },
    client_overlay_conflicts: [],
    legacy_inventory: { found: false, overlay_file: "", inbounds: [], takeover_state: emptyLegacyTakeover() },
    port_forwarding_guide: buildLocalPortForwardingGuide(form.fqdn, form.endpoints),
  };
  const boundSnap = {
    result: passingCheckResult,
    draftFingerprint: savedFp,
    draftRevision: rev,
  };

  // 1. Fresh matching draft + executed gateway preflight -> passed & copy allowed
  const fresh = evaluateCheckSnapshotState(boundSnap, savedFp, rev, savedFp);
  assert.equal(fresh.status, "passed");
  assert.equal(fresh.isStale, false);
  assert.equal(fresh.gatewayPreflightExecuted, true);
  assert.equal(fresh.canCopyForwardingGuide, true);
  assert.ok(fresh.headline.includes("全部通过"));

  // 2. Editing port immediately invalidates old check & disables copy
  const editedForm = {
    ...form,
    endpoints: [{ ...form.endpoints[0], public_port: 10443 }],
  };
  const editedFp = computeRemoteAccessDraftFingerprint(editedForm, rev);
  const staleAfterEdit = evaluateCheckSnapshotState(boundSnap, editedFp, rev, savedFp);
  assert.equal(staleAfterEdit.status, "stale");
  assert.equal(staleAfterEdit.isStale, true);
  assert.equal(staleAfterEdit.canCopyForwardingGuide, false);
  assert.equal(staleAfterEdit.freshResult, null);

  // 3. Saving new revision (r4) also invalidates prior r3 snapshot
  const savedRev4Fp = computeRemoteAccessDraftFingerprint(editedForm, rev + 1);
  const staleAfterSave = evaluateCheckSnapshotState(boundSnap, savedRev4Fp, rev + 1, savedRev4Fp);
  assert.equal(staleAfterSave.status, "stale");
  assert.equal(staleAfterSave.isStale, true);
  assert.equal(staleAfterSave.canCopyForwardingGuide, false);

  // 4. Backend ok=true with gateway_preflight=null (e.g., empty/disabled draft) MUST NOT say "全部通过"
  const skippedGatewaySnap = {
    result: {
      ...passingCheckResult,
      gateway_preflight: null,
      port_forwarding_guide: buildLocalPortForwardingGuide("", []),
    },
    draftFingerprint: savedFp,
    draftRevision: rev,
  };
  const skippedEval = evaluateCheckSnapshotState(skippedGatewaySnap, savedFp, rev, savedFp);
  assert.equal(skippedEval.status, "gateway_not_run");
  assert.equal(skippedEval.gatewayPreflightExecuted, false);
  assert.equal(skippedEval.canCopyForwardingGuide, false);
  assert.ok(skippedEval.headline.includes("未执行网关预检"));
  assert.equal(skippedEval.headline.includes("全部通过"), false);
});

test("P1-3 concurrency: remote revision drift (r3 -> r4) or conflict immediately invalidates check and disables check & guide copy", () => {
  const state = makeBaseState(); // draft revision = 3
  const form = stateToRemoteAccessDraft(state);
  const rev = state.draft.revision;
  const savedFp = computeRemoteAccessDraftFingerprint(form, rev);

  const passingCheckResult = {
    ok: true,
    error_code: "",
    checked_at: "2026-12-14T03:00:00Z",
    capabilities: state.capabilities,
    config_errors: [],
    gateway_preflight: { ok: true, quic_supported: false },
    client_overlay_conflicts: [],
    legacy_inventory: { found: false, overlay_file: "", inbounds: [], takeover_state: emptyLegacyTakeover() },
    port_forwarding_guide: buildLocalPortForwardingGuide(form.fqdn, form.endpoints),
  };
  const boundSnap = {
    result: passingCheckResult,
    draftFingerprint: savedFp,
    draftRevision: rev,
  };

  // Baseline r3 with remoteRevision === 3 -> check valid, both run-check and copy-guide allowed
  const okEval = evaluateCheckSnapshotState(boundSnap, savedFp, rev, savedFp, {
    remoteRevision: 3,
    hasConflict: false,
  });
  assert.equal(okEval.status, "passed");
  assert.equal(okEval.canRunCheck, true);
  assert.equal(okEval.canCopyForwardingGuide, true);
  assert.equal(okEval.blockedByRemoteDrift, false);

  // Remote drifts r3 -> r4: existing checkResult MUST immediately invalidate and BOTH check & copy MUST disable
  const driftedEval = evaluateCheckSnapshotState(boundSnap, savedFp, rev, savedFp, {
    remoteRevision: 4,
    hasConflict: false,
  });
  assert.equal(driftedEval.status, "stale");
  assert.equal(driftedEval.isStale, true);
  assert.equal(driftedEval.blockedByRemoteDrift, true);
  assert.equal(driftedEval.freshResult, null);
  assert.equal(driftedEval.canRunCheck, false);
  assert.equal(driftedEval.canCopyForwardingGuide, false);

  // Active conflict banner (even without prior snapshot) MUST also disable check & copy
  const conflictNoSnap = evaluateCheckSnapshotState(null, savedFp, rev, savedFp, {
    remoteRevision: 3,
    hasConflict: true,
  });
  assert.equal(conflictNoSnap.blockedByRemoteDrift, true);
  assert.equal(conflictNoSnap.canRunCheck, false);
  assert.equal(conflictNoSnap.canCopyForwardingGuide, false);
});

test("P1-3 concurrency: in-flight /check drift (r3 -> r4) discards mismatched checkResult and surfaces conflict notice", () => {
  const r3State = makeBaseState(); // draft revision = 3
  const r3Form = stateToRemoteAccessDraft(r3State);
  const r3Fp = computeRemoteAccessDraftFingerprint(r3Form, 3);

  const r4CheckResult = {
    ok: true,
    error_code: "",
    checked_at: "2026-12-14T03:05:00Z",
    capabilities: r3State.capabilities,
    config_errors: [],
    gateway_preflight: { ok: true, quic_supported: false },
    client_overlay_conflicts: [],
    legacy_inventory: { found: false, overlay_file: "", inbounds: [], takeover_state: emptyLegacyTakeover() },
    port_forwarding_guide: buildLocalPortForwardingGuide("home.example.test", [
      { ...r3Form.endpoints[0], public_port: 19443, listen_port: 19443, separate_ports: false },
    ]),
  };

  // Case 1: Post-check GET reveals server moved to r4 while form is r3 -> MUST discard r4 checkResult!
  const latestAtR4 = makeBaseState();
  latestAtR4.draft.revision = 4;
  const rejected = reconcilePostCheckState(r4CheckResult, latestAtR4, 3, r3Fp);
  assert.equal(rejected.accepted, false);
  assert.equal(rejected.snapshot, null);
  assert.equal(rejected.remoteRevision, 4);
  assert.ok(rejected.conflictNotice.includes("r4"));
  assert.ok(rejected.conflictNotice.includes("r3"));

  // Case 2: Post-check GET confirms server still at r3 -> accept snapshot cleanly
  const latestAtR3 = makeBaseState();
  const accepted = reconcilePostCheckState(r4CheckResult, latestAtR3, 3, r3Fp);
  assert.equal(accepted.accepted, true);
  assert.equal(accepted.remoteRevision, 3);
  assert.equal(accepted.conflictNotice, "");
  assert.equal(accepted.snapshot?.draftRevision, 3);
  assert.equal(accepted.snapshot?.draftFingerprint, r3Fp);
  assert.equal(accepted.snapshot?.result, r4CheckResult);
});

// ---------------- Phase 2B-UI Mode B Unit Tests ----------------

test("Phase 2B: Mode B draft serialization omits external_*_relpath, validates DDNS TTL/families, and preserves Mode A", () => {
  const state = makeBaseState();
  const form = stateToRemoteAccessDraft(state);

  // Switch to Mode B (managed) with empty external cert paths
  form.mode = "managed";
  form.external_chain_relpath = "";
  form.external_key_relpath = "";
  form.families = ["ipv4", "ipv6"];
  form.ddns_enabled = true;
  form.ddns_ttl = 600;

  const built = buildRemoteAccessUpdatePayload(form, state.draft.revision, SAMPLE_DEVICES);
  assert.equal(built.ok, true);
  if (!built.ok) return;

  assert.equal(built.payload.mode, "managed");
  assert.deepEqual(built.payload.families, ["ipv4", "ipv6"]);
  assert.equal(built.payload.ddns_enabled, true);
  assert.equal(built.payload.ddns_ttl, 600);
  // Mode B serialization omits external_chain_relpath & external_key_relpath
  assert.equal("external_chain_relpath" in built.payload.cert_source, false);
  assert.equal("external_key_relpath" in built.payload.cert_source, false);
  // Existing dual-client grant preserved verbatim
  assert.equal(built.payload.grants[0].id, "grant-active-1");
  assert.deepEqual(built.payload.grants[0].targets, ["surge", "clash"]);

  // Invalid TTL (<60 or >86400) rejected
  const badTtl = buildRemoteAccessUpdatePayload({ ...form, ddns_ttl: 30 }, 3, SAMPLE_DEVICES);
  assert.equal(badTtl.ok, false);
  if (!badTtl.ok) {
    assert.ok(badTtl.errors.some((e) => e.includes("TTL")));
  }

  // Endpoint family not present in enabled families rejected
  const mismatchedFam = buildRemoteAccessUpdatePayload({ ...form, families: ["ipv6"] }, 3, SAMPLE_DEVICES);
  assert.equal(mismatchedFam.ok, false);
  if (!mismatchedFam.ok) {
    assert.ok(mismatchedFam.errors.some((e) => e.includes("IPV4")));
  }

  // Switching back to Mode A still strictly requires external cert paths when enabled
  const backToModeA = buildRemoteAccessUpdatePayload({ ...form, mode: "external" }, 3, SAMPLE_DEVICES);
  assert.equal(backToModeA.ok, false);
  if (!backToModeA.ok) {
    assert.ok(backToModeA.errors.some((e) => e.includes("chain_path")));
    assert.ok(backToModeA.errors.some((e) => e.includes("key_path")));
  }

  // Mode B draft fingerprint changes when families / ddns_enabled / ddns_ttl / mode change
  const fp1 = computeRemoteAccessDraftFingerprint(form, 3);
  const fp2 = computeRemoteAccessDraftFingerprint({ ...form, ddns_ttl: 300 }, 3);
  const fp3 = computeRemoteAccessDraftFingerprint({ ...form, ddns_enabled: false }, 3);
  const fp4 = computeRemoteAccessDraftFingerprint({ ...form, families: ["ipv4"] }, 3);
  assert.notEqual(fp1, fp2);
  assert.notEqual(fp1, fp3);
  assert.notEqual(fp1, fp4);
});

test("Phase 2B: write-only DNS credential builder, cleanup, and secret scrubbing across all 3 providers", () => {
  // Cloudflare: strictly 1 field
  const cfInputs = { ...emptyDNSCredentialInputs(), api_token: "synth-cf-token-0001" };
  const cfBuilt = buildManagedDNSCredentialsPayload("cloudflare", cfInputs);
  assert.equal(cfBuilt.ok, true);
  if (cfBuilt.ok) {
    assert.deepEqual(Object.keys(cfBuilt.payload).sort(), ["api_token", "provider"]);
    assert.equal(cfBuilt.payload.provider, "cloudflare");
  }

  // AliDNS: strictly 2 fields
  const aliInputs = {
    ...emptyDNSCredentialInputs(),
    access_key_id: "synth-ali-id-0001",
    access_key_secret: "synth-ali-secret-0001",
  };
  const aliBuilt = buildManagedDNSCredentialsPayload("alidns", aliInputs);
  assert.equal(aliBuilt.ok, true);
  if (aliBuilt.ok) {
    assert.deepEqual(Object.keys(aliBuilt.payload).sort(), ["access_key_id", "access_key_secret", "provider"]);
    assert.equal(aliBuilt.payload.provider, "alidns");
  }

  // TencentCloud DNSPod: strictly 2 fields + rejects legacy comma token format
  const tcLegacy = buildManagedDNSCredentialsPayload("tencentcloud", {
    ...emptyDNSCredentialInputs(),
    secret_id: "12345,legacytoken",
    secret_key: "synth-tc-key-0001",
  });
  assert.equal(tcLegacy.ok, false);
  if (!tcLegacy.ok) {
    assert.ok(tcLegacy.errors.some((e) => e.includes("DNSPod")));
  }

  const tcGood = buildManagedDNSCredentialsPayload("tencentcloud", {
    ...emptyDNSCredentialInputs(),
    secret_id: "synth-tc-id-0001",
    secret_key: "synth-tc-key-0001",
  });
  assert.equal(tcGood.ok, true);
  if (tcGood.ok) {
    assert.deepEqual(Object.keys(tcGood.payload).sort(), ["provider", "secret_id", "secret_key"]);
  }

  // Empty inputs rejected with write-only guidance
  const emptyCheck = buildManagedDNSCredentialsPayload("cloudflare", emptyDNSCredentialInputs());
  assert.equal(emptyCheck.ok, false);
  if (!emptyCheck.ok) {
    assert.ok(emptyCheck.errors[0].includes("清除凭据"));
  }

  // Cleanup empties all inputs and scrubs errors completely
  const cleared = emptyDNSCredentialInputs();
  assert.deepEqual(getSubmittedDNSSecrets(cleared), []);
  assert.equal(getDnsProviderLabel("cloudflare"), "Cloudflare");
  assert.equal(getDnsProviderLabel("alidns"), "阿里云 DNS");
  assert.equal(getDnsProviderLabel("tencentcloud"), "腾讯云 DNSPod");

  const leakedSecret = "SYNTH_SECRET_VALUE_9999";
  assert.equal(scrubSubmittedSecrets(`failed with ${leakedSecret} in body`, [leakedSecret]), "failed with *** in body");
  const parsed = parseRemoteAccessError(
    { status: 422, code: "DNS_CREDENTIALS_INVALID", detail: `invalid token ${leakedSecret}` },
    [leakedSecret]
  );
  assert.equal(parsed.message.includes(leakedSecret), false);
  assert.equal(parsed.code, "DNS_CREDENTIALS_INVALID");
});

test("Phase 2B: Mode B API wrappers send exact paths, methods, payloads, X-PolicyGate-CSRF: 1, and parse 429/409 errors", async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];

  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url: String(url), method: init.method || "GET", headers: init.headers || {}, body: init.body });
    if (String(url).endsWith("/managed/acme/issue") && String(init.body || "").includes("rate-limit-test")) {
      return new Response(
        JSON.stringify({
          detail: {
            code: "RA_ACME_BACKOFF_ACTIVE",
            detail: "ACME 处于退避期",
            retry_after: 900,
            next_allowed_at: "2026-12-15T00:00:00Z",
          },
        }),
        { status: 429, headers: { "Content-Type": "application/json", "Retry-After": "900" } }
      );
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  try {
    await api.updateManagedDnsCredentials({ provider: "cloudflare", api_token: "synth-cf-token-0001" });
    await api.deleteManagedDnsCredentials();
    await api.verifyManagedDnsProvider({ fqdn: "home.example.test" });
    await api.syncManagedDdns({ allow_takeover: true, families: ["ipv4"] });
    await api.issueManagedAcmeCert({
      environment: "staging",
      tos_accepted: true,
      contact_email: "admin@example.test",
      fqdn: "home.example.test",
    });
    await api.renewManagedAcmeCertNow({ force_renew: false, reset_circuit: false });
    await api.cleanupManagedAcmeTxt();

    assert.equal(calls.length, 7);
    assert.deepEqual(
      calls.map((c) => `${c.method} ${c.url}`),
      [
        "PUT /api/remote-access/managed/credentials",
        "DELETE /api/remote-access/managed/credentials",
        "POST /api/remote-access/managed/verify-provider",
        "POST /api/remote-access/managed/ddns/sync",
        "POST /api/remote-access/managed/acme/issue",
        "POST /api/remote-access/managed/acme/renew-now",
        "POST /api/remote-access/managed/acme/cleanup-txt",
      ]
    );
    for (const c of calls) {
      assert.equal(c.headers["X-PolicyGate-CSRF"], "1");
    }

    // Verify 429 backoff metadata parsing
    let caught = null;
    try {
      await api.issueManagedAcmeCert({
        environment: "production",
        tos_accepted: true,
        fqdn: "rate-limit-test.example.test",
      });
    } catch (err) {
      caught = err;
    }
    assert.ok(caught instanceof ApiError);
    assert.equal(caught.status, 429);
    assert.equal(caught.code, "RA_ACME_BACKOFF_ACTIVE");
    assert.equal(caught.retryAfter, 900);
    assert.equal(caught.nextAllowedAt, "2026-12-15T00:00:00Z");

    const parsed429 = parseRemoteAccessError(caught);
    assert.equal(parsed429.retryAfter, 900);
    assert.equal(parsed429.nextAllowedAt, "2026-12-15T00:00:00Z");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Phase 2B: side-operation refresh merges ONLY read-only Mode B slices and locks check/copy on remote drift", () => {
  const base = makeBaseState({
    dns_credentials_summary: { configured: false, provider: "", fields_present: [], fingerprint_short: null, updated_at: null },
  });
  base.draft.mode = "managed";
  base.draft.revision = 5;
  base.etag = '"5"';

  // Direct slice patch updates dns_credentials_summary without mutating draft.revision
  const patched = applyDirectManagedSlicePatch(base, {
    dns_credentials_summary: {
      configured: true,
      provider: "cloudflare",
      fields_present: ["api_token"],
      fingerprint_short: "a1b2c3d4",
      updated_at: "2026-12-14T10:00:00Z",
    },
  });
  assert.equal(patched?.draft.revision, 5);
  assert.equal(patched?.dns_credentials_summary?.fingerprint_short, "a1b2c3d4");

  // Remote session concurrently bumps draft revision r5 -> r6 while side op refreshes ACME/DDNS
  const refreshedDrifted = makeBaseState({
    dns_credentials_summary: patched?.dns_credentials_summary,
    acme_status: {
      staging: { environment: "staging", status: "valid", cert_valid: true },
      production: { environment: "production", status: "valid", cert_valid: true, days_remaining: 89 },
      pending_txt_cleanup_count: 0,
      pending_txt_cleanups: [],
      production_ready_for_fqdn: true,
    },
  });
  refreshedDrifted.draft.mode = "managed";
  refreshedDrifted.draft.revision = 6;
  refreshedDrifted.etag = '"6"';

  const merged = mergeRemoteAccessSideRefresh(patched, refreshedDrifted, 5);
  assert.equal(merged.remoteDraftChanged, true);
  assert.equal(merged.remoteRevision, 6);
  assert.ok(merged.conflictNotice.includes("r6"));
  assert.ok(merged.conflictNotice.includes("r5"));
  // Form baseline stays pinned at r5; read-only acme_status IS updated
  assert.equal(merged.nextState.draft.revision, 5);
  assert.equal(merged.nextState.etag, '"5"');
  assert.equal(merged.nextState.acme_status?.production_ready_for_fqdn, true);

  // Feeding drifted remoteRevision immediately invalidates prior preflight & locks check/copy
  const form = stateToRemoteAccessDraft(base);
  const fp = computeRemoteAccessDraftFingerprint(form, 5);
  const evalDrift = evaluateCheckSnapshotState(
    {
      draftRevision: 5,
      draftFingerprint: fp,
      result: {
        ok: true,
        error_code: "",
        checked_at: "2026-12-14T10:00:00Z",
        capabilities: base.capabilities,
        config_errors: [],
        gateway_preflight: { ok: true, quic_supported: false },
        client_overlay_conflicts: [],
        legacy_inventory: { found: false, overlay_file: "", inbounds: [], takeover_state: emptyLegacyTakeover() },
        port_forwarding_guide: buildLocalPortForwardingGuide(form.fqdn, form.endpoints),
      },
    },
    fp,
    5,
    fp,
    { remoteRevision: merged.remoteRevision, hasConflict: true }
  );
  assert.equal(evalDrift.isStale, true);
  assert.equal(evalDrift.canRunCheck, false);
  assert.equal(evalDrift.canCopyForwardingGuide, false);
});

test("Phase 2B: ACME status evaluator covers backoff, circuit breaker, renewal window, and gateway fingerprint alignment", () => {
  const nowMs = Date.parse("2026-12-14T12:00:00Z");

  assert.equal(computeAcmeRenewalWindowDays(90), 30);
  assert.equal(computeAcmeRenewalWindowDays(6), 2);
  assert.equal(validateAcmeEmailClient(""), null);
  assert.equal(validateAcmeEmailClient("ops@example.test"), null);
  assert.ok(validateAcmeEmailClient("not-an-email"));

  // Staging is NEVER deliverable to gateway
  const stgEval = evaluateAcmeEnvStatus(
    {
      environment: "staging",
      status: "valid",
      fqdn: "home.example.test",
      has_account: true,
      account_registered_at: "2026-12-14T10:00:00Z",
      active_generation: "acme-stg-20261214100000-aaaaaaaa",
      by_fqdn_count: 1,
      leaf_sha256: "a".repeat(64),
      not_before: "2026-12-14T10:00:00Z",
      not_after: "2027-03-14T10:00:00Z",
      total_lifetime_days: 90,
      days_remaining: 89,
      cert_valid: true,
      gateway_installed_sha256: "",
      gateway_installed_generation: "",
      pending_delivery_generation: "",
      delivery_next_retry_at: null,
      next_allowed_at: null,
      consecutive_failures: 0,
      circuit_open: false,
      circuit_reason: "",
      last_error_code: "",
      last_error_message: "",
      last_attempt_at: null,
      last_success_at: null,
    },
    { nowMs }
  );
  assert.equal(stgEval.statusBadge.tone, "ok");
  assert.equal(stgEval.gatewayAlignment.canRetryDelivery, false);
  assert.ok(stgEval.gatewayAlignment.label.includes("绝不下发"));

  // Production: backoff + circuit_open + mismatched gateway fingerprint
  const prodCircuitEval = evaluateAcmeEnvStatus(
    {
      environment: "production",
      status: "circuit_open",
      fqdn: "home.example.test",
      has_account: true,
      account_registered_at: "2026-12-14T10:00:00Z",
      active_generation: "acme-prod-20261214100000-bbbbbbbb",
      by_fqdn_count: 1,
      leaf_sha256: "b".repeat(64),
      not_before: "2026-10-01T10:00:00Z",
      not_after: "2027-01-03T10:00:00Z",
      total_lifetime_days: 90,
      days_remaining: 20,
      cert_valid: true,
      gateway_installed_sha256: "c".repeat(64),
      gateway_installed_generation: "acme-prod-20261001100000-cccccccc",
      pending_delivery_generation: "",
      delivery_next_retry_at: null,
      next_allowed_at: "2026-12-14T13:00:00Z",
      consecutive_failures: 2,
      circuit_open: true,
      circuit_reason: "RA_ACME_CAA_REJECTED",
      last_error_code: "RA_ACME_CAA_REJECTED",
      last_error_message: "CAA forbids issuance",
      last_attempt_at: "2026-12-14T11:55:00Z",
      last_success_at: "2026-10-01T10:00:00Z",
    },
    { nowMs, activeManagedSameFqdn: true }
  );
  assert.equal(prodCircuitEval.circuitOpen, true);
  assert.equal(prodCircuitEval.backoffActive, true);
  assert.equal(prodCircuitEval.expiryBadge?.tone, "warn");
  assert.equal(prodCircuitEval.expiryBadge?.renewalDue, true);
  assert.equal(prodCircuitEval.gatewayAlignment.status, "mismatch");
  assert.equal(prodCircuitEval.gatewayAlignment.canRetryDelivery, true);

  // Production: aligned fingerprint
  const prodAligned = evaluateAcmeEnvStatus(
    {
      environment: "production",
      status: "valid",
      fqdn: "home.example.test",
      has_account: true,
      account_registered_at: "2026-12-14T10:00:00Z",
      active_generation: "acme-prod-20261214100000-bbbbbbbb",
      by_fqdn_count: 1,
      leaf_sha256: "b".repeat(64),
      not_before: "2026-12-14T10:00:00Z",
      not_after: "2027-03-14T10:00:00Z",
      total_lifetime_days: 90,
      days_remaining: 89,
      cert_valid: true,
      gateway_installed_sha256: "b".repeat(64),
      gateway_installed_generation: "acme-prod-20261214100000-bbbbbbbb",
      pending_delivery_generation: "",
      delivery_next_retry_at: null,
      next_allowed_at: null,
      consecutive_failures: 0,
      circuit_open: false,
      circuit_reason: "",
      last_error_code: "",
      last_error_message: "",
      last_attempt_at: null,
      last_success_at: null,
    },
    { nowMs, activeManagedSameFqdn: true }
  );
  assert.equal(prodAligned.gatewayAlignment.status, "aligned");
  assert.equal(prodAligned.gatewayAlignment.tone, "ok");
  assert.equal(prodAligned.gatewayAlignment.canRetryDelivery, false);

  // Backoff active (future deadline) stays warn
  const stgBackoffActive = evaluateAcmeEnvStatus(
    {
      environment: "staging",
      status: "backoff",
      fqdn: "home.example.test",
      has_account: true,
      account_registered_at: "2026-12-10T10:00:00Z",
      active_generation: "",
      by_fqdn_count: 0,
      leaf_sha256: "",
      not_before: null,
      not_after: null,
      total_lifetime_days: null,
      days_remaining: null,
      cert_valid: false,
      gateway_installed_sha256: "",
      gateway_installed_generation: "",
      pending_delivery_generation: "",
      delivery_next_retry_at: null,
      next_allowed_at: "2026-12-14T12:30:00Z",
      consecutive_failures: 1,
      circuit_open: false,
      circuit_reason: "",
      last_error_code: "RA_ACME_DNS_PROPAGATION_TIMEOUT",
      last_error_message: "DNS propagation timeout",
      last_attempt_at: "2026-12-14T11:55:00Z",
      last_success_at: null,
    },
    { nowMs }
  );
  assert.equal(stgBackoffActive.backoffActive, true);
  assert.equal(stgBackoffActive.statusBadge.tone, "warn");
  assert.equal(stgBackoffActive.statusBadge.label, "退避等待中");

  // Backoff expired (past deadline) clears false warn state
  const stgBackoffExpired = evaluateAcmeEnvStatus(
    {
      environment: "staging",
      status: "backoff",
      fqdn: "home.example.test",
      has_account: true,
      account_registered_at: "2026-12-10T10:00:00Z",
      active_generation: "",
      by_fqdn_count: 0,
      leaf_sha256: "",
      not_before: null,
      not_after: null,
      total_lifetime_days: null,
      days_remaining: null,
      cert_valid: false,
      gateway_installed_sha256: "",
      gateway_installed_generation: "",
      pending_delivery_generation: "",
      delivery_next_retry_at: null,
      next_allowed_at: "2026-12-12T10:00:00Z",
      consecutive_failures: 1,
      circuit_open: false,
      circuit_reason: "",
      last_error_code: "RA_ACME_DNS_PROPAGATION_TIMEOUT",
      last_error_message: "DNS propagation timeout",
      last_attempt_at: "2026-12-12T09:50:00Z",
      last_success_at: null,
    },
    { nowMs }
  );
  assert.equal(stgBackoffExpired.backoffActive, false);
  assert.equal(stgBackoffExpired.statusBadge.tone, "neutral");
  assert.equal(stgBackoffExpired.statusBadge.label, "退避已结束");

  // Backoff expired with valid cert shows ok state
  const prodBackoffExpiredValid = evaluateAcmeEnvStatus(
    {
      environment: "production",
      status: "backoff",
      fqdn: "home.example.test",
      has_account: true,
      account_registered_at: "2026-12-10T10:00:00Z",
      active_generation: "acme-prod-20261210100000-dddddddd",
      by_fqdn_count: 1,
      leaf_sha256: "d".repeat(64),
      not_before: "2026-12-10T10:00:00Z",
      not_after: "2027-03-10T10:00:00Z",
      total_lifetime_days: 90,
      days_remaining: 85,
      cert_valid: true,
      gateway_installed_sha256: "d".repeat(64),
      gateway_installed_generation: "acme-prod-20261210100000-dddddddd",
      pending_delivery_generation: "",
      delivery_next_retry_at: null,
      next_allowed_at: "2026-12-12T10:00:00Z",
      consecutive_failures: 1,
      circuit_open: false,
      circuit_reason: "",
      last_error_code: "RA_ACME_DNS_PROPAGATION_TIMEOUT",
      last_error_message: "Transient timeout",
      last_attempt_at: "2026-12-12T09:50:00Z",
      last_success_at: "2026-12-10T10:00:00Z",
    },
    { nowMs, activeManagedSameFqdn: true }
  );
  assert.equal(prodBackoffExpiredValid.backoffActive, false);
  assert.equal(prodBackoffExpiredValid.statusBadge.tone, "ok");
  assert.equal(prodBackoffExpiredValid.statusBadge.label, "证书有效");

  // Backoff without next_allowed_at stays conservative warn
  const stgBackoffNoDeadline = evaluateAcmeEnvStatus(
    {
      environment: "staging",
      status: "backoff",
      fqdn: "home.example.test",
      has_account: true,
      account_registered_at: "2026-12-10T10:00:00Z",
      active_generation: "",
      by_fqdn_count: 0,
      leaf_sha256: "",
      not_before: null,
      not_after: null,
      total_lifetime_days: null,
      days_remaining: null,
      cert_valid: false,
      gateway_installed_sha256: "",
      gateway_installed_generation: "",
      pending_delivery_generation: "",
      delivery_next_retry_at: null,
      next_allowed_at: null,
      consecutive_failures: 1,
      circuit_open: false,
      circuit_reason: "",
      last_error_code: "RA_ACME_RATE_LIMITED",
      last_error_message: "Rate limited",
      last_attempt_at: "2026-12-14T11:55:00Z",
      last_success_at: null,
    },
    { nowMs }
  );
  assert.equal(stgBackoffNoDeadline.backoffActive, false);
  assert.equal(stgBackoffNoDeadline.statusBadge.tone, "warn");
  assert.equal(stgBackoffNoDeadline.statusBadge.label, "退避等待中");
});

test("Phase 2B: DDNS evaluator covers paused_unverified_wan, debounce/cooldown, explicit allow_takeover, and hard conflicts", () => {
  const nowMs = Date.parse("2026-12-14T12:00:00Z");

  // 1. paused_unverified_wan must surface clear plain-language copy that ACME is unaffected
  const pausedWan = evaluateDdnsFamilyStatus(
    {
      family: "ipv4",
      status: "paused_unverified_wan",
      current_ip: "",
      pending_candidate_ip: "",
      consecutive_hits: 0,
      first_seen_at: null,
      last_seen_at: "2026-12-14T11:59:00Z",
      last_updated_at: null,
      last_remote_verified_at: null,
      next_retry_at: null,
      consecutive_errors: 0,
      owned_record_id: "",
      owned_provider: "",
      owned_fqdn: "",
      zone_id: "",
      zone_name: "",
      last_error_code: "DDNS_WAN_UNVERIFIED_UPSTREAM",
      last_error_message: "缺少可信直连 WAN 证据",
      evidence_level: "unverified_upstream",
      sources_succeeded: 3,
      sources_agreed: 3,
      sources_total: 3,
      direct_interface_match: false,
      matched_interface: "",
      conflicts: [],
    },
    { nowMs }
  );
  assert.equal(pausedWan.isPausedUnverifiedWan, true);
  assert.equal(pausedWan.pausedUnverifiedExplanation, DDNS_PAUSED_UNVERIFIED_EXPLANATION);
  assert.ok(pausedWan.pausedUnverifiedExplanation.includes("ACME 自动证书不受影响"));
  assert.equal(pausedWan.evidenceBadge.tone, "warn");
  assert.equal(pausedWan.evidenceBadge.label.includes("NAT"), false);
  assert.equal(pausedWan.evidenceBadge.detail.includes("NAT"), false);
  assert.equal(pausedWan.canExplicitTakeover, false);

  // 1b. consensus_public (normal home router NAT with >=2 consistent China HTTPS sources) renders normal green ok badge
  const consensusPublic = evaluateDdnsFamilyStatus(
    {
      family: "ipv4",
      status: "synced",
      current_ip: "93.184.216.34",
      pending_candidate_ip: "",
      consecutive_hits: 0,
      first_seen_at: null,
      last_seen_at: "2026-12-14T11:59:00Z",
      last_updated_at: "2026-12-14T11:50:00Z",
      last_remote_verified_at: "2026-12-14T11:50:00Z",
      next_retry_at: null,
      consecutive_errors: 0,
      owned_record_id: "rec-nat-1",
      owned_provider: "cloudflare",
      owned_fqdn: "home.example.test",
      zone_id: "zone-1",
      zone_name: "example.test",
      last_error_code: "",
      last_error_message: "",
      evidence_level: "consensus_public",
      sources_succeeded: 3,
      sources_agreed: 3,
      sources_total: 3,
      direct_interface_match: false,
      matched_interface: "",
      conflicts: [],
    },
    { nowMs }
  );
  assert.equal(consensusPublic.statusBadge.tone, "ok");
  assert.equal(consensusPublic.statusBadge.label, "已同步");
  assert.equal(consensusPublic.evidenceBadge.tone, "ok");
  assert.equal(consensusPublic.evidenceBadge.label, "多源公网 IP 已确认");
  assert.ok(consensusPublic.evidenceBadge.detail.includes("3/3 国内源一致"));
  assert.equal(consensusPublic.evidenceBadge.label.includes("NAT"), false);
  assert.equal(consensusPublic.evidenceBadge.detail.includes("NAT"), false);
  assert.equal(consensusPublic.isPausedUnverifiedWan, false);

  // 2. Non-owned record conflict enables explicit takeover ONLY (not hard conflicts)
  const takeoverEval = evaluateDdnsFamilyStatus(
    {
      family: "ipv4",
      status: "paused_conflict",
      current_ip: "",
      pending_candidate_ip: "198.51.100.20",
      consecutive_hits: 2,
      first_seen_at: "2026-12-14T11:50:00Z",
      last_seen_at: "2026-12-14T11:59:00Z",
      last_updated_at: null,
      last_remote_verified_at: null,
      next_retry_at: null,
      consecutive_errors: 0,
      owned_record_id: "",
      owned_provider: "",
      owned_fqdn: "",
      zone_id: "zone-1",
      zone_name: "example.test",
      last_error_code: "DNS_RECORD_TAKEOVER_REQUIRED",
      last_error_message: "目标域名已存在非本系统归属的 A 记录",
      evidence_level: "verified_direct",
      sources_succeeded: 3,
      sources_agreed: 3,
      sources_total: 3,
      direct_interface_match: true,
      matched_interface: "eth0",
      conflicts: [
        { record_id: "rec-99", name: "home.example.test", rr_name: "home", type: "A", value: "203.0.113.5", ttl: 600, proxied: false, line: "default" },
      ],
    },
    { nowMs }
  );
  assert.equal(takeoverEval.canExplicitTakeover, true);
  assert.equal(takeoverEval.isHardConflict, false);
  assert.notEqual(takeoverEval.evidenceBadge.tone, "ok");
  assert.equal(takeoverEval.evidenceBadge.tone, "warn");

  // 3. Proxied / CNAME conflict MUST NOT allow takeover
  const proxiedEval = evaluateDdnsFamilyStatus(
    {
      ...takeoverEval,
      family: "ipv4",
      status: "paused_conflict",
      current_ip: "",
      pending_candidate_ip: "",
      consecutive_hits: 0,
      first_seen_at: null,
      last_seen_at: null,
      last_updated_at: "2026-12-14T11:58:00Z",
      last_remote_verified_at: null,
      next_retry_at: null,
      consecutive_errors: 0,
      owned_record_id: "",
      owned_provider: "",
      owned_fqdn: "",
      zone_id: "zone-1",
      zone_name: "example.test",
      last_error_code: "DNS_RECORD_CONFLICT_PROXIED",
      last_error_message: "存在已开启 Cloudflare 代理记录",
      evidence_level: "verified_direct",
      sources_succeeded: 3,
      sources_agreed: 3,
      sources_total: 3,
      direct_interface_match: true,
      matched_interface: "eth0",
      conflicts: [],
    },
    { nowMs }
  );
  assert.equal(proxiedEval.canExplicitTakeover, false);
  assert.equal(proxiedEval.isHardConflict, true);
  assert.equal(proxiedEval.inCooldown, true);
  assert.equal(proxiedEval.cooldownRemainingSec, 180);

  // 4. Status strip reflects Mode B DDNS paused_unverified_wan & ACME production cert
  const modeBState = makeBaseState({
    acme_status: {
      staging: { environment: "staging", status: "unconfigured", cert_valid: false },
      production: { environment: "production", status: "valid", cert_valid: true, days_remaining: 75, total_lifetime_days: 90, circuit_open: false },
      pending_txt_cleanup_count: 0,
      pending_txt_cleanups: [],
      production_ready_for_fqdn: true,
    },
    ddns_status: {
      schema_version: 1,
      updated_at: "2026-12-14T12:00:00Z",
      last_sync_at: "2026-12-14T12:00:00Z",
      fqdn: "home.example.test",
      provider: "cloudflare",
      provider_next_retry_at: null,
      provider_consecutive_rate_limits: 0,
      provider_last_rate_limit_code: "",
      families: {
        ipv4: { family: "ipv4", status: "paused_unverified_wan", evidence_level: "unverified_upstream", conflicts: [] },
        ipv6: { family: "ipv6", status: "disabled", evidence_level: "unavailable", conflicts: [] },
      },
    },
  });
  modeBState.draft.mode = "managed";
  modeBState.active.mode = "managed";
  const badges = computeRemoteAccessStatusBadges(modeBState, null, null);
  assert.ok(badges.some((b) => b.id === "cert" && b.label.includes("托管证书")));
  assert.ok(badges.some((b) => b.id === "ddns" && b.label.includes("DDNS 已暂停")));
});

test("DDNS takeover confirmation binds exact conflict fingerprint and rejects stale reuse on record_id/value/fqdn/provider change", () => {
  const makeConflictDdnsStatus = ({
    provider = "cloudflare",
    fqdn = "home.example.test",
    v4RecordId = "rec-v4-101",
    v4Value = "203.0.113.42",
    v6RecordId = "rec-v6-201",
    v6Value = "2001:db8::42",
  } = {}) => ({
    schema_version: 1,
    updated_at: "2026-12-14T12:00:00Z",
    last_sync_at: "2026-12-14T12:00:00Z",
    fqdn,
    provider,
    provider_next_retry_at: null,
    provider_consecutive_rate_limits: 0,
    provider_last_rate_limit_code: "",
    families: {
      ipv4: {
        family: "ipv4",
        status: "paused_conflict",
        current_ip: "",
        pending_candidate_ip: "198.51.100.10",
        consecutive_hits: 2,
        first_seen_at: "2026-12-14T11:55:00Z",
        last_seen_at: "2026-12-14T12:00:00Z",
        last_updated_at: null,
        last_remote_verified_at: null,
        next_retry_at: null,
        consecutive_errors: 0,
        owned_record_id: "",
        owned_provider: "",
        owned_fqdn: "",
        zone_id: "zone-1",
        zone_name: "example.test",
        last_error_code: "DNS_RECORD_TAKEOVER_REQUIRED",
        last_error_message: "存在已有非托管 A 记录",
        evidence_level: "verified_direct",
        sources_succeeded: 3,
        sources_agreed: 3,
        sources_total: 3,
        direct_interface_match: true,
        matched_interface: "eth0",
        conflicts: [
          {
            record_id: v4RecordId,
            name: fqdn,
            rr_name: fqdn.split(".")[0],
            type: "A",
            value: v4Value,
            ttl: 600,
            proxied: false,
            line: "default",
          },
        ],
      },
      ipv6: {
        family: "ipv6",
        status: "paused_conflict",
        current_ip: "",
        pending_candidate_ip: "2001:db8::10",
        consecutive_hits: 2,
        first_seen_at: "2026-12-14T11:55:00Z",
        last_seen_at: "2026-12-14T12:00:00Z",
        last_updated_at: null,
        last_remote_verified_at: null,
        next_retry_at: null,
        consecutive_errors: 0,
        owned_record_id: "",
        owned_provider: "",
        owned_fqdn: "",
        zone_id: "zone-1",
        zone_name: "example.test",
        last_error_code: "DNS_RECORD_TAKEOVER_REQUIRED",
        last_error_message: "存在已有非托管 AAAA 记录",
        evidence_level: "verified_direct",
        sources_succeeded: 3,
        sources_agreed: 3,
        sources_total: 3,
        direct_interface_match: true,
        matched_interface: "eth0",
        conflicts: [
          {
            record_id: v6RecordId,
            name: fqdn,
            rr_name: fqdn.split(".")[0],
            type: "AAAA",
            value: v6Value,
            ttl: 600,
            proxied: false,
            line: "default",
          },
        ],
      },
    },
  });

  const baseCreds = {
    configured: true,
    provider: "cloudflare",
    fields_present: ["api_token"],
    fingerprint_short: "aabbccdd",
    updated_at: "2026-12-14T11:00:00Z",
  };

  // Baseline: confirm both ipv4 and ipv6 against exact initial conflict fingerprints
  const initialStatus = makeConflictDdnsStatus();
  const initialFps = buildDdnsTakeoverFingerprintsForState({
    ddnsStatus: initialStatus,
    dnsCredsSummary: baseCreds,
    targetFqdn: "home.example.test",
  });
  assert.ok(initialFps.ipv4 && initialFps.ipv6);
  const directV4Fp = buildDdnsTakeoverConflictFingerprint({
    provider: "cloudflare",
    fqdn: "home.example.test",
    family: "ipv4",
    fstate: initialStatus.families.ipv4,
  });
  assert.equal(initialFps.ipv4, directV4Fp);

  const confirmedMap = {
    ...emptyDdnsTakeoverConfirmMap(),
    ipv4: initialFps.ipv4,
    ipv6: initialFps.ipv6,
  };
  assert.equal(isDdnsTakeoverConfirmed(confirmedMap, "ipv4", initialFps.ipv4), true);
  assert.equal(
    validateDdnsTakeoverSubmission({
      families: ["ipv4"],
      confirmedMap,
      currentFingerprints: initialFps,
    }).ok,
    true
  );

  // 1. Same family (ipv4) conflict record_id changes -> confirmation immediately invalidated & submission rejected
  const changedIdFps = buildDdnsTakeoverFingerprintsForState({
    ddnsStatus: makeConflictDdnsStatus({ v4RecordId: "rec-v4-999" }),
    dnsCredsSummary: baseCreds,
    targetFqdn: "home.example.test",
  });
  assert.equal(isDdnsTakeoverConfirmed(confirmedMap, "ipv4", changedIdFps.ipv4), false);
  const idCheck = validateDdnsTakeoverSubmission({
    families: ["ipv4"],
    confirmedMap,
    currentFingerprints: changedIdFps,
  });
  assert.equal(idCheck.ok, false);
  assert.equal(idCheck.nextConfirmedMap.ipv4, null);
  assert.equal(idCheck.nextConfirmedMap.ipv6, initialFps.ipv6);

  // 2. Same family (ipv4) conflict record value changes -> invalidated & rejected
  const changedValueFps = buildDdnsTakeoverFingerprintsForState({
    ddnsStatus: makeConflictDdnsStatus({ v4Value: "203.0.113.99" }),
    dnsCredsSummary: baseCreds,
    targetFqdn: "home.example.test",
  });
  assert.equal(isDdnsTakeoverConfirmed(confirmedMap, "ipv4", changedValueFps.ipv4), false);
  const valCheck = validateDdnsTakeoverSubmission({
    families: ["ipv4"],
    confirmedMap,
    currentFingerprints: changedValueFps,
  });
  assert.equal(valCheck.ok, false);
  assert.equal(valCheck.nextConfirmedMap.ipv4, null);
  assert.equal(valCheck.nextConfirmedMap.ipv6, initialFps.ipv6);

  // 3a. Domain (fqdn) changes across snapshot & target -> invalidated & rejected
  const changedFqdnFps = buildDdnsTakeoverFingerprintsForState({
    ddnsStatus: makeConflictDdnsStatus({ fqdn: "vpn.example.test" }),
    dnsCredsSummary: baseCreds,
    targetFqdn: "vpn.example.test",
  });
  assert.equal(isDdnsTakeoverConfirmed(confirmedMap, "ipv4", changedFqdnFps.ipv4), false);
  const fqdnCheck = validateDdnsTakeoverSubmission({
    families: ["ipv4"],
    confirmedMap,
    currentFingerprints: changedFqdnFps,
  });
  assert.equal(fqdnCheck.ok, false);
  assert.deepEqual(fqdnCheck.nextConfirmedMap, { ipv4: null, ipv6: null });

  // 3b. Target fqdn diverges from stale ddns_status.fqdn -> fingerprints collapse to null, refusing stale takeover
  const divergedFqdnFps = buildDdnsTakeoverFingerprintsForState({
    ddnsStatus: initialStatus,
    dnsCredsSummary: baseCreds,
    targetFqdn: "vpn.example.test",
  });
  assert.deepEqual(divergedFqdnFps, { ipv4: null, ipv6: null });
  assert.equal(
    validateDdnsTakeoverSubmission({
      families: ["ipv4"],
      confirmedMap,
      currentFingerprints: divergedFqdnFps,
    }).ok,
    false
  );

  // 4a. Provider changes across credentials & ddns_status -> invalidated & rejected
  const changedProviderFps = buildDdnsTakeoverFingerprintsForState({
    ddnsStatus: makeConflictDdnsStatus({ provider: "alidns" }),
    dnsCredsSummary: { ...baseCreds, provider: "alidns" },
    targetFqdn: "home.example.test",
  });
  assert.equal(isDdnsTakeoverConfirmed(confirmedMap, "ipv4", changedProviderFps.ipv4), false);
  const provCheck = validateDdnsTakeoverSubmission({
    families: ["ipv4"],
    confirmedMap,
    currentFingerprints: changedProviderFps,
  });
  assert.equal(provCheck.ok, false);
  assert.deepEqual(provCheck.nextConfirmedMap, { ipv4: null, ipv6: null });

  // 4b. Credentials switched to another provider (or cleared) while ddns_status still shows stale conflict -> null
  const divergedProviderFps = buildDdnsTakeoverFingerprintsForState({
    ddnsStatus: initialStatus,
    dnsCredsSummary: { ...baseCreds, provider: "tencentcloud" },
    targetFqdn: "home.example.test",
  });
  assert.deepEqual(divergedProviderFps, { ipv4: null, ipv6: null });
  const clearedCredsFps = buildDdnsTakeoverFingerprintsForState({
    ddnsStatus: initialStatus,
    dnsCredsSummary: { configured: false, provider: "", fields_present: [], fingerprint_short: null, updated_at: null },
    targetFqdn: "home.example.test",
  });
  assert.deepEqual(clearedCredsFps, { ipv4: null, ipv6: null });
  assert.deepEqual(reconcileDdnsTakeoverConfirmMap(confirmedMap, clearedCredsFps), { ipv4: null, ipv6: null });
});

test("write-only DNS credential inputs clear completely on reload provider sync and when exiting Mode B", () => {
  const populatedInputs = {
    api_token: "test-placeholder-cf-token-value",
    access_key_id: "test-placeholder-ali-id",
    access_key_secret: "test-placeholder-ali-secret",
    secret_id: "test-placeholder-tc-id",
    secret_key: "test-placeholder-tc-key",
  };
  assert.equal(getSubmittedDNSSecrets(populatedInputs).length, 5);

  // 1. Reload switching provider (cloudflare -> alidns) clears all write-only inputs
  const reloadSwitch = reconcileDnsCredentialInputsOnProviderSync(
    "cloudflare",
    "alidns",
    populatedInputs,
    { forceClearOnReload: true }
  );
  assert.equal(reloadSwitch.provider, "alidns");
  assert.equal(reloadSwitch.cleared, true);
  assert.deepEqual(reloadSwitch.inputs, emptyDNSCredentialInputs());
  assert.equal(getSubmittedDNSSecrets(reloadSwitch.inputs).length, 0);

  // 2. Reload keeping same provider still clears write-only inputs so zero stale plaintext lingers
  const reloadSame = reconcileDnsCredentialInputsOnProviderSync(
    "cloudflare",
    "cloudflare",
    populatedInputs,
    { forceClearOnReload: true }
  );
  assert.equal(reloadSame.provider, "cloudflare");
  assert.equal(reloadSame.cleared, true);
  assert.deepEqual(reloadSame.inputs, emptyDNSCredentialInputs());

  // 3. Remote side-refresh or manual switch changing provider clears write-only inputs
  const providerSwitch = reconcileDnsCredentialInputsOnProviderSync(
    "cloudflare",
    "tencentcloud",
    populatedInputs
  );
  assert.equal(providerSwitch.provider, "tencentcloud");
  assert.equal(providerSwitch.cleared, true);
  assert.deepEqual(providerSwitch.inputs, emptyDNSCredentialInputs());
  assert.equal(getSubmittedDNSSecrets(providerSwitch.inputs).length, 0);

  // 4. Selecting already-active provider without reload does not wipe active user typing
  const sameProviderNoReload = reconcileDnsCredentialInputsOnProviderSync(
    "cloudflare",
    "cloudflare",
    populatedInputs
  );
  assert.equal(sameProviderNoReload.provider, "cloudflare");
  assert.equal(sameProviderNoReload.cleared, false);
  assert.equal(sameProviderNoReload.inputs, populatedInputs);

  // 5. Exiting Mode B (managed -> external) completely wipes all write-only credential fields
  const exitModeB = reconcileDnsCredentialInputsOnModeChange("managed", "external", populatedInputs);
  assert.equal(exitModeB.cleared, true);
  assert.deepEqual(exitModeB.inputs, emptyDNSCredentialInputs());
  assert.equal(getSubmittedDNSSecrets(exitModeB.inputs).length, 0);

  // 6. Entering or staying in Mode B keeps current inputs untouched
  const enterModeB = reconcileDnsCredentialInputsOnModeChange("external", "managed", populatedInputs);
  assert.equal(enterModeB.cleared, false);
  assert.equal(enterModeB.inputs, populatedInputs);
});

test("unified remote DNS provider refresh clears write-only inputs on provider->empty, empty->provider, provider switch, reload, and mode exit", () => {
  const populatedInputs = {
    api_token: "test-placeholder-cf-token-value",
    access_key_id: "test-placeholder-ali-id",
    access_key_secret: "test-placeholder-ali-secret",
    secret_id: "test-placeholder-tc-id",
    secret_key: "test-placeholder-tc-key",
  };
  const emptySummary = {
    configured: false,
    provider: "",
    fields_present: [],
    fingerprint_short: null,
    updated_at: null,
  };
  const cfSummary = {
    configured: true,
    provider: "cloudflare",
    fields_present: ["api_token"],
    fingerprint_short: "11223344",
    updated_at: "2026-12-14T12:00:00Z",
  };
  const aliSummary = {
    configured: true,
    provider: "alidns",
    fields_present: ["access_key_id", "access_key_secret"],
    fingerprint_short: "55667788",
    updated_at: "2026-12-14T12:05:00Z",
  };

  assert.equal(normalizeRemoteDnsProvider(cfSummary), "cloudflare");
  assert.equal(normalizeRemoteDnsProvider(emptySummary), null);
  assert.equal(normalizeRemoteDnsProvider({ ...cfSummary, configured: false }), null);
  assert.equal(normalizeRemoteDnsProvider(null), null);

  // 1. Remote credentials cleared (cloudflare -> null) on post-check / side refresh / draft save MUST clear inputs & track null
  const becameEmpty = reconcileDnsCredentialsOnRemoteRefresh({
    prevLastRemoteProvider: "cloudflare",
    remoteSummary: emptySummary,
    currentSelectedProvider: "cloudflare",
    currentInputs: populatedInputs,
  });
  assert.equal(becameEmpty.nextLastRemoteProvider, null);
  assert.equal(becameEmpty.remoteProviderChanged, true);
  assert.equal(becameEmpty.cleared, true);
  assert.equal(becameEmpty.nextSelectedProvider, "cloudflare");
  assert.deepEqual(becameEmpty.inputs, emptyDNSCredentialInputs());
  assert.equal(getSubmittedDNSSecrets(becameEmpty.inputs).length, 0);

  // 2. Subsequent refresh where another tab configures a provider (null -> alidns) switches selector & clears inputs
  const emptyToAli = reconcileDnsCredentialsOnRemoteRefresh({
    prevLastRemoteProvider: becameEmpty.nextLastRemoteProvider,
    remoteSummary: aliSummary,
    currentSelectedProvider: "cloudflare",
    currentInputs: populatedInputs,
  });
  assert.equal(emptyToAli.nextLastRemoteProvider, "alidns");
  assert.equal(emptyToAli.remoteProviderChanged, true);
  assert.equal(emptyToAli.cleared, true);
  assert.equal(emptyToAli.nextSelectedProvider, "alidns");
  assert.deepEqual(emptyToAli.inputs, emptyDNSCredentialInputs());

  // 3. Direct provider switch (alidns -> cloudflare) clears inputs & syncs selector
  const aliToCf = reconcileDnsCredentialsOnRemoteRefresh({
    prevLastRemoteProvider: "alidns",
    remoteSummary: cfSummary,
    currentSelectedProvider: "alidns",
    currentInputs: populatedInputs,
  });
  assert.equal(aliToCf.nextLastRemoteProvider, "cloudflare");
  assert.equal(aliToCf.remoteProviderChanged, true);
  assert.equal(aliToCf.cleared, true);
  assert.equal(aliToCf.nextSelectedProvider, "cloudflare");
  assert.deepEqual(aliToCf.inputs, emptyDNSCredentialInputs());

  // 4. Unchanged remote provider on side/post-check refresh does not clobber in-progress user edits
  const unchanged = reconcileDnsCredentialsOnRemoteRefresh({
    prevLastRemoteProvider: "cloudflare",
    remoteSummary: cfSummary,
    currentSelectedProvider: "tencentcloud",
    currentInputs: populatedInputs,
  });
  assert.equal(unchanged.nextLastRemoteProvider, "cloudflare");
  assert.equal(unchanged.remoteProviderChanged, false);
  assert.equal(unchanged.cleared, false);
  assert.equal(unchanged.nextSelectedProvider, "tencentcloud");
  assert.equal(unchanged.inputs, populatedInputs);

  // 5. Reload with unchanged or empty provider still clears write-only inputs
  const reloadEmpty = reconcileDnsCredentialsOnRemoteRefresh({
    prevLastRemoteProvider: null,
    remoteSummary: emptySummary,
    currentSelectedProvider: "alidns",
    currentInputs: populatedInputs,
    forceClearOnReload: true,
  });
  assert.equal(reloadEmpty.nextLastRemoteProvider, null);
  assert.equal(reloadEmpty.cleared, true);
  assert.deepEqual(reloadEmpty.inputs, emptyDNSCredentialInputs());

  // 6. Refresh/save leaving Mode B (nextMode="external") clears inputs even if remote provider did not change
  const exitedModeB = reconcileDnsCredentialsOnRemoteRefresh({
    prevLastRemoteProvider: "cloudflare",
    remoteSummary: cfSummary,
    currentSelectedProvider: "cloudflare",
    currentInputs: populatedInputs,
    nextMode: "external",
  });
  assert.equal(exitedModeB.cleared, true);
  assert.deepEqual(exitedModeB.inputs, emptyDNSCredentialInputs());
});

test("DDNS takeover guard uses server-authoritative target only and blocks takeover on drift, empty target, local form mismatch, or status fqdn mismatch", () => {
  const makeManagedState = ({
    activeEnabled = false,
    activeMode = "external",
    activeFqdn = "",
    draftMode = "managed",
    draftFqdn = "domain-a.example.test",
    statusFqdn = "domain-a.example.test",
    statusProvider = "cloudflare",
    credsProvider = "cloudflare",
    credsConfigured = true,
  } = {}) => {
    const base = makeBaseState({
      dns_credentials_summary: {
        configured: credsConfigured,
        provider: credsConfigured ? credsProvider : "",
        fields_present: credsConfigured ? ["api_token"] : [],
        fingerprint_short: credsConfigured ? "aabbccdd" : null,
        updated_at: credsConfigured ? "2026-12-14T11:00:00Z" : null,
      },
      ddns_status: {
        schema_version: 1,
        updated_at: "2026-12-14T12:00:00Z",
        last_sync_at: "2026-12-14T12:00:00Z",
        fqdn: statusFqdn,
        provider: statusProvider,
        provider_next_retry_at: null,
        provider_consecutive_rate_limits: 0,
        provider_last_rate_limit_code: "",
        families: {
          ipv4: {
            family: "ipv4",
            status: "paused_conflict",
            current_ip: "",
            pending_candidate_ip: "198.51.100.10",
            consecutive_hits: 2,
            first_seen_at: "2026-12-14T11:55:00Z",
            last_seen_at: "2026-12-14T12:00:00Z",
            last_updated_at: null,
            last_remote_verified_at: null,
            next_retry_at: null,
            consecutive_errors: 0,
            owned_record_id: "",
            owned_provider: "",
            owned_fqdn: "",
            zone_id: "zone-1",
            zone_name: "example.test",
            last_error_code: "DNS_RECORD_TAKEOVER_REQUIRED",
            last_error_message: "存在已有非托管 A 记录",
            evidence_level: "verified_direct",
            sources_succeeded: 3,
            sources_agreed: 3,
            sources_total: 3,
            direct_interface_match: true,
            matched_interface: "eth0",
            conflicts: [
              {
                record_id: "rec-a-101",
                name: statusFqdn || "domain-a.example.test",
                rr_name: "domain-a",
                type: "A",
                value: "203.0.113.42",
                ttl: 600,
                proxied: false,
                line: "default",
              },
            ],
          },
          ipv6: {
            family: "ipv6",
            status: "disabled",
            current_ip: "",
            pending_candidate_ip: "",
            consecutive_hits: 0,
            first_seen_at: null,
            last_seen_at: null,
            last_updated_at: null,
            last_remote_verified_at: null,
            next_retry_at: null,
            consecutive_errors: 0,
            owned_record_id: "",
            owned_provider: "",
            owned_fqdn: "",
            zone_id: "",
            zone_name: "",
            last_error_code: "",
            last_error_message: "",
            evidence_level: "unavailable",
            sources_succeeded: 0,
            sources_agreed: 0,
            sources_total: 3,
            direct_interface_match: false,
            matched_interface: "",
            conflicts: [],
          },
        },
      },
    });
    base.active.enabled = activeEnabled;
    base.active.mode = activeMode;
    base.active.fqdn = activeFqdn;
    base.draft.mode = draftMode;
    base.draft.fqdn = draftFqdn;
    return base;
  };

  // Authoritative target resolution matches backend active > draft > none strictly
  assert.deepEqual(
    resolveAuthoritativeDdnsTarget(
      makeManagedState({
        activeEnabled: true,
        activeMode: "managed",
        activeFqdn: "active.example.test",
        draftFqdn: "draft.example.test",
      })
    ),
    { source: "active", fqdn: "active.example.test" }
  );
  assert.deepEqual(
    resolveAuthoritativeDdnsTarget(
      makeManagedState({ activeEnabled: false, draftMode: "managed", draftFqdn: "domain-a.example.test" })
    ),
    { source: "draft", fqdn: "domain-a.example.test" }
  );
  assert.deepEqual(
    resolveAuthoritativeDdnsTarget(makeManagedState({ activeEnabled: false, draftMode: "managed", draftFqdn: "" })),
    { source: "none", fqdn: "" }
  );

  // Baseline valid state: server draft, local form, and ddns_status all align on domain-a.example.test
  const validState = makeManagedState();
  const validGuard = evaluateDdnsTakeoverGuard({
    state: validState,
    form: { mode: "managed", fqdn: "domain-a.example.test" },
    hasRemoteDriftOrConflict: false,
  });
  assert.equal(validGuard.allowed, true);
  assert.ok(validGuard.fingerprints.ipv4);
  const confirmedForDomainA = { ...emptyDdnsTakeoverConfirmMap(), ipv4: validGuard.fingerprints.ipv4 };
  assert.equal(
    validateDdnsTakeoverSubmission({
      families: ["ipv4"],
      confirmedMap: confirmedForDomainA,
      currentFingerprints: validGuard.fingerprints,
    }).ok,
    true
  );

  // 1. Unsaved local form fqdn when server authoritative target is empty -> MUST forbid takeover (never mint fingerprint from unsaved form)
  const emptyServerTargetState = makeManagedState({
    activeEnabled: false,
    draftMode: "managed",
    draftFqdn: "",
    statusFqdn: "domain-a.example.test",
  });
  const emptyTargetGuard = evaluateDdnsTakeoverGuard({
    state: emptyServerTargetState,
    form: { mode: "managed", fqdn: "domain-a.example.test" },
    hasRemoteDriftOrConflict: false,
  });
  assert.equal(emptyTargetGuard.allowed, false);
  assert.deepEqual(emptyTargetGuard.fingerprints, { ipv4: null, ipv6: null });
  const emptyTargetSubmit = validateDdnsTakeoverSubmission({
    families: ["ipv4"],
    confirmedMap: confirmedForDomainA,
    currentFingerprints: emptyTargetGuard.fingerprints,
    guardBlockReason: emptyTargetGuard.blockReason,
  });
  assert.equal(emptyTargetSubmit.ok, false);
  assert.deepEqual(emptyTargetSubmit.nextConfirmedMap, { ipv4: null, ipv6: null });

  // 2. Remote draft drift -> MUST forbid takeover, clear confirmation, and block submission even when local/status still show domain-a
  const driftGuard = evaluateDdnsTakeoverGuard({
    state: validState,
    form: { mode: "managed", fqdn: "domain-a.example.test" },
    hasRemoteDriftOrConflict: true,
  });
  assert.equal(driftGuard.allowed, false);
  assert.deepEqual(driftGuard.fingerprints, { ipv4: null, ipv6: null });
  assert.deepEqual(reconcileDdnsTakeoverConfirmMap(confirmedForDomainA, driftGuard.fingerprints), {
    ipv4: null,
    ipv6: null,
  });
  const driftSubmit = validateDdnsTakeoverSubmission({
    families: ["ipv4"],
    confirmedMap: confirmedForDomainA,
    currentFingerprints: driftGuard.fingerprints,
    guardBlockReason: driftGuard.blockReason,
  });
  assert.equal(driftSubmit.ok, false);
  assert.deepEqual(driftSubmit.nextConfirmedMap, { ipv4: null, ipv6: null });

  // 3. Local form fqdn diverges from server authoritative target (user typed domain-b without saving) -> MUST block & clear
  const localMismatchGuard = evaluateDdnsTakeoverGuard({
    state: validState,
    form: { mode: "managed", fqdn: "domain-b.example.test" },
    hasRemoteDriftOrConflict: false,
  });
  assert.equal(localMismatchGuard.allowed, false);
  assert.deepEqual(localMismatchGuard.fingerprints, { ipv4: null, ipv6: null });
  assert.equal(
    validateDdnsTakeoverSubmission({
      families: ["ipv4"],
      confirmedMap: confirmedForDomainA,
      currentFingerprints: localMismatchGuard.fingerprints,
      guardBlockReason: localMismatchGuard.blockReason,
    }).ok,
    false
  );

  // 4. Server authoritative target changed to domain-b while ddns_status still holds domain-a conflict -> MUST block & never reuse domain-a confirmation
  const staleStatusState = makeManagedState({
    draftFqdn: "domain-b.example.test",
    statusFqdn: "domain-a.example.test",
  });
  const staleStatusGuard = evaluateDdnsTakeoverGuard({
    state: staleStatusState,
    form: { mode: "managed", fqdn: "domain-b.example.test" },
    hasRemoteDriftOrConflict: false,
  });
  assert.equal(staleStatusGuard.allowed, false);
  assert.deepEqual(staleStatusGuard.fingerprints, { ipv4: null, ipv6: null });
  const reuseOnDomainB = validateDdnsTakeoverSubmission({
    families: ["ipv4"],
    confirmedMap: confirmedForDomainA,
    currentFingerprints: staleStatusGuard.fingerprints,
    guardBlockReason: staleStatusGuard.blockReason,
  });
  assert.equal(reuseOnDomainB.ok, false);
  assert.deepEqual(reuseOnDomainB.nextConfirmedMap, { ipv4: null, ipv6: null });
});

// ---------------- Item 442: Mode B DDNS Optional UniFi Local API WAN Source Tests ----------------

test("Item 442: Mode B UniFi WAN draft serialization, validation, and fingerprint invalidation", () => {
  const state = makeBaseState();
  state.capabilities.unifi_configured = true;
  state.draft.mode = "managed";
  state.draft.ddns_enabled = true;
  state.draft.ddns_ip_source = "unifi_wan";
  state.draft.ddns_unifi_wan = "WAN1";

  const form = stateToRemoteAccessDraft(state);
  assert.equal(form.ddns_ip_source, "unifi_wan");
  assert.equal(form.ddns_unifi_wan, "wan1");

  // Valid serialization normalizes ddns_unifi_wan to lowercase
  const built = buildRemoteAccessUpdatePayload({ ...form, ddns_unifi_wan: " WAN2 " }, 3, SAMPLE_DEVICES);
  assert.equal(built.ok, true);
  if (built.ok) {
    assert.equal(built.payload.ddns_ip_source, "unifi_wan");
    assert.equal(built.payload.ddns_unifi_wan, "wan2");
  }

  // Enabled + managed + ddns_enabled + unifi_wan with empty ddns_unifi_wan -> rejected
  const emptyWan = buildRemoteAccessUpdatePayload({ ...form, enabled: true, ddns_unifi_wan: "" }, 3, SAMPLE_DEVICES);
  assert.equal(emptyWan.ok, false);
  if (!emptyWan.ok) {
    assert.ok(emptyWan.errors.some((e) => e.includes("WAN")));
  }

  // Invalid WAN format rejected even when disabled
  for (const badWan of ["wan0", "wan100", "eth4", "wan-1"]) {
    const res = buildRemoteAccessUpdatePayload({ ...form, enabled: false, ddns_unifi_wan: badWan }, 3, SAMPLE_DEVICES);
    assert.equal(res.ok, false, `expected ${badWan} to be rejected`);
  }

  // Disabled draft with empty ddns_unifi_wan allowed
  const disabledEmpty = buildRemoteAccessUpdatePayload(
    { ...form, enabled: false, ddns_unifi_wan: "" },
    3,
    SAMPLE_DEVICES
  );
  assert.equal(disabledEmpty.ok, true);

  // Fingerprint changes when ddns_ip_source or ddns_unifi_wan changes, invalidating old preflight & guide copy
  const savedFp = computeRemoteAccessDraftFingerprint(form, 3);
  const changedSourceFp = computeRemoteAccessDraftFingerprint({ ...form, ddns_ip_source: "public_probe" }, 3);
  const changedWanFp = computeRemoteAccessDraftFingerprint({ ...form, ddns_unifi_wan: "wan2" }, 3);
  assert.notEqual(savedFp, changedSourceFp);
  assert.notEqual(savedFp, changedWanFp);

  const boundSnapshot = {
    draftFingerprint: savedFp,
    draftRevision: 3,
    result: {
      ok: true,
      error_code: "",
      checked_at: "2026-12-15T01:00:00Z",
      capabilities: state.capabilities,
      config_errors: [],
      gateway_preflight: { ok: true, quic_supported: false },
      client_overlay_conflicts: [],
      legacy_inventory: {
        found: false,
        overlay_file: "singbox-overlay.json",
        inbounds: [],
        takeover_state: emptyLegacyTakeover(),
      },
      port_forwarding_guide: buildLocalPortForwardingGuide(form.fqdn, form.endpoints),
    },
  };
  const freshEval = evaluateCheckSnapshotState(boundSnapshot, savedFp, 3, savedFp);
  assert.equal(freshEval.canCopyForwardingGuide, true);

  const staleAfterWanSwitch = evaluateCheckSnapshotState(boundSnapshot, changedWanFp, 3, savedFp);
  assert.equal(staleAfterWanSwitch.isStale, true);
  assert.equal(staleAfterWanSwitch.canCopyForwardingGuide, false);
});

test("Item 442: DDNS evaluator recognizes unifi_gateway_api green badge, DDNS_UNIFI_* errors, and WAN option labels", () => {
  const baseFam = {
    family: "ipv4",
    status: "synced",
    current_ip: "203.0.114.10",
    pending_candidate_ip: "",
    consecutive_hits: 0,
    first_seen_at: null,
    last_seen_at: "2026-12-15T01:00:00Z",
    last_updated_at: "2026-12-15T00:00:00Z",
    last_remote_verified_at: "2026-12-15T01:00:00Z",
    next_retry_at: null,
    consecutive_errors: 0,
    owned_record_id: "cf-rec-1",
    owned_provider: "cloudflare",
    owned_fqdn: "home.example.test",
    zone_id: "z1",
    zone_name: "example.test",
    last_error_code: "",
    last_error_message: "",
    evidence_level: "unifi_gateway_api",
    sources_succeeded: 1,
    sources_agreed: 1,
    sources_total: 1,
    direct_interface_match: true,
    matched_interface: "wan1 (eth4)",
    conflicts: [],
  };

  const evOk = evaluateDdnsFamilyStatus(baseFam, { nowMs: Date.parse("2026-12-15T01:10:00Z") });
  assert.equal(evOk.evidenceBadge.tone, "ok");
  assert.equal(evOk.evidenceBadge.label, "UniFi 网关接口直读");
  assert.ok(evOk.evidenceBadge.detail.includes("wan1 (eth4)"));

  // All DDNS_UNIFI_* error codes mapped in Chinese
  for (const code of [
    "DDNS_UNIFI_UNCONFIGURED",
    "DDNS_UNIFI_API_ERROR",
    "DDNS_UNIFI_WAN_NOT_FOUND",
    "DDNS_UNIFI_WAN_DOWN",
    "DDNS_UNIFI_WAN_NOT_PUBLIC",
  ]) {
    assert.ok(REMOTE_ACCESS_ERROR_LABELS[code], `missing error label for ${code}`);
    const parsed = parseRemoteAccessError({ status: 400, code, detail: code });
    assert.equal(parsed.code, code);
    assert.equal(parsed.message, REMOTE_ACCESS_ERROR_LABELS[code]);
  }

  // Paused UniFi non-public WAN explanation
  const evPaused = evaluateDdnsFamilyStatus({
    ...baseFam,
    status: "paused_unverified_wan",
    evidence_level: "cgnat_or_private",
    last_error_code: "DDNS_UNIFI_WAN_NOT_PUBLIC",
    last_error_message: "所选 UniFi WAN 口 wan2 (eth3) 无公网 IPv4（CGNAT 运营商内网），已拒绝写入 DDNS",
  });
  assert.equal(evPaused.isPausedUnverifiedWan, true);
  assert.ok(evPaused.pausedUnverifiedExplanation.includes("CGNAT"));
  assert.ok(evPaused.pausedUnverifiedExplanation.includes("ACME"));

  // WAN option formatting labels
  const pubOpt = evaluateUnifiWanOption({
    wan_key: "wan1",
    ifname: "eth4",
    port_idx: 5,
    up: true,
    enable: true,
    ipv4: "203.0.114.10",
    ipv4_category: "public",
    is_public_ipv4: true,
    ipv6: [],
    is_public_ipv6: false,
    device_name: "Lab-Gateway",
  });
  assert.equal(pubOpt.summaryText, "wan1 (eth4) · 203.0.114.10 · 在线公网");
  assert.equal(pubOpt.badgeTone, "ok");
  assert.equal(pubOpt.isRecommendedPublic, true);

  const cgnatOpt = evaluateUnifiWanOption({
    wan_key: "wan2",
    ifname: "eth3",
    port_idx: 4,
    up: true,
    enable: true,
    ipv4: "100.64.20.5",
    ipv4_category: "cgnat",
    is_public_ipv4: false,
    ipv6: [],
    is_public_ipv6: false,
    device_name: "Lab-Gateway",
  });
  assert.equal(cgnatOpt.badgeLabel, "CGNAT 非公网");
  assert.equal(cgnatOpt.isRecommendedPublic, false);
  assert.ok(cgnatOpt.cautionMessage.includes("非公网"));

  const privOpt = evaluateUnifiWanOption({
    wan_key: "wan3",
    ifname: "eth2",
    port_idx: 3,
    up: true,
    enable: true,
    ipv4: "192.168.10.2",
    ipv4_category: "private",
    is_public_ipv4: false,
    ipv6: [],
    is_public_ipv6: false,
    device_name: "Lab-Gateway",
  });
  assert.equal(privOpt.badgeLabel, "内网接口");
  assert.equal(privOpt.isRecommendedPublic, false);

  const downOpt = evaluateUnifiWanOption({
    wan_key: "wan4",
    ifname: "eth1",
    port_idx: 2,
    up: false,
    enable: true,
    ipv4: "198.51.101.20",
    ipv4_category: "public",
    is_public_ipv4: true,
    ipv6: [],
    is_public_ipv6: false,
    device_name: "Lab-Gateway",
  });
  assert.equal(downOpt.badgeLabel, "离线");
  assert.equal(downOpt.badgeTone, "error");
  assert.equal(downOpt.isRecommendedPublic, false);
});

test("Item 442: api.getManagedUnifiWans calls GET /api/remote-access/managed/unifi-wans", async () => {
  const origFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), method: init?.method || "GET" });
    return new Response(
      JSON.stringify({
        ok: true,
        configured: true,
        device_name: "Lab-Gateway",
        wans: [
          {
            wan_key: "wan1",
            ifname: "eth4",
            port_idx: 5,
            up: true,
            enable: true,
            ipv4: "203.0.114.10",
            ipv4_category: "public",
            is_public_ipv4: true,
            ipv6: [],
            is_public_ipv6: false,
            device_name: "Lab-Gateway",
          },
        ],
        fetched_at: "2026-12-15T01:00:00Z",
        error_code: "",
        error: null,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };
  try {
    const res = await api.getManagedUnifiWans();
    assert.equal(res.configured, true);
    assert.equal(res.wans.length, 1);
    assert.equal(res.wans[0].wan_key, "wan1");
    assert.deepEqual(calls, [{ url: "/api/remote-access/managed/unifi-wans", method: "GET" }]);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("R1-Review P1-3: evaluateDdnsFamilyStatus NEVER displays green ok badge when proxy exclusion fails or status is blocked/error", () => {
  const baseFam = {
    family: "ipv4",
    status: "paused_unverified_wan",
    current_ip: "",
    pending_candidate_ip: "",
    consecutive_hits: 0,
    first_seen_at: null,
    last_seen_at: "2026-12-15T01:00:00Z",
    last_updated_at: null,
    last_remote_verified_at: null,
    next_retry_at: null,
    consecutive_errors: 0,
    owned_record_id: "",
    owned_provider: "",
    owned_fqdn: "",
    zone_id: "",
    zone_name: "",
    last_error_code: "DDNS_PROXY_IP_DETECTED",
    last_error_message: "探测到的公网 IP 命中已知上游代理节点地址，已拒绝写入 DDNS",
    evidence_level: "unifi_gateway_api",
    sources_succeeded: 1,
    sources_agreed: 1,
    sources_total: 1,
    direct_interface_match: true,
    matched_interface: "wan1 (eth4)",
    conflicts: [],
  };

  // 1. unifi_gateway_api + DDNS_PROXY_IP_DETECTED -> error badge, never green ok
  const unifiProxy = evaluateDdnsFamilyStatus(baseFam);
  assert.equal(unifiProxy.evidenceBadge.tone, "error");
  assert.notEqual(unifiProxy.evidenceBadge.tone, "ok");
  assert.ok(unifiProxy.evidenceBadge.label.includes("代理"));

  // 2. unifi_gateway_api + DDNS_PROXY_LIST_UNAVAILABLE -> error badge, never green ok
  const unifiProxyList = evaluateDdnsFamilyStatus({
    ...baseFam,
    last_error_code: "DDNS_PROXY_LIST_UNAVAILABLE",
    last_error_message: "无法读取已知上游代理节点列表",
  });
  assert.equal(unifiProxyList.evidenceBadge.tone, "error");
  assert.ok(unifiProxyList.evidenceBadge.label.includes("已暂停写入"));

  // 3. consensus_public + DDNS_PROXY_IP_DETECTED -> error badge, never green ok
  const consensusProxy = evaluateDdnsFamilyStatus({
    ...baseFam,
    evidence_level: "consensus_public",
  });
  assert.equal(consensusProxy.evidenceBadge.tone, "error");

  // 4. unifi_gateway_api / consensus_public with error or paused_unverified_wan status -> never green ok
  const errStatus = evaluateDdnsFamilyStatus({
    ...baseFam,
    status: "error",
    last_error_code: "DNS_AUTH_FAILED",
    last_error_message: "凭据认证失败",
  });
  assert.notEqual(errStatus.evidenceBadge.tone, "ok");
  assert.equal(errStatus.evidenceBadge.tone, "error");

  const pausedConsensus = evaluateDdnsFamilyStatus({
    ...baseFam,
    status: "paused_unverified_wan",
    evidence_level: "consensus_public",
    last_error_code: "",
    last_error_message: "",
  });
  assert.notEqual(pausedConsensus.evidenceBadge.tone, "ok");
  assert.equal(pausedConsensus.evidenceBadge.tone, "warn");
});

test("R1-Review P1-4: switching back to public_probe ignores hidden invalid WAN and takeover confirmation binds IP source & WAN", () => {
  const state = makeBaseState();
  state.draft.mode = "managed";
  state.draft.enabled = true;
  state.draft.ddns_enabled = true;
  state.draft.ddns_ip_source = "unifi_wan";
  state.draft.ddns_unifi_wan = "wan1";

  const form = stateToRemoteAccessDraft(state);

  // Switching back to public_probe while a hidden invalid ddns_unifi_wan lingers MUST NOT block save and MUST emit ""
  const switchedBack = buildRemoteAccessUpdatePayload(
    { ...form, ddns_ip_source: "public_probe", ddns_unifi_wan: "bad-eth4!" },
    3,
    SAMPLE_DEVICES
  );
  assert.equal(switchedBack.ok, true);
  if (switchedBack.ok) {
    assert.equal(switchedBack.payload.ddns_ip_source, "public_probe");
    assert.equal(switchedBack.payload.ddns_unifi_wan, "");
  }

  // Fingerprint under public_probe also ignores hidden dirty ddns_unifi_wan
  const fpClean = computeRemoteAccessDraftFingerprint(
    { ...form, ddns_ip_source: "public_probe", ddns_unifi_wan: "" },
    3
  );
  const fpHiddenDirty = computeRemoteAccessDraftFingerprint(
    { ...form, ddns_ip_source: "public_probe", ddns_unifi_wan: "bad-eth4!" },
    3
  );
  assert.equal(fpClean, fpHiddenDirty);

  // DDNS takeover confirmation binds ddns_ip_source + ddns_unifi_wan
  const conflictFamily = {
    family: "ipv4",
    status: "paused_conflict",
    current_ip: "",
    pending_candidate_ip: "203.0.114.10",
    consecutive_hits: 2,
    first_seen_at: "2026-12-15T00:50:00Z",
    last_seen_at: "2026-12-15T01:00:00Z",
    last_updated_at: null,
    last_remote_verified_at: null,
    next_retry_at: null,
    consecutive_errors: 0,
    owned_record_id: "",
    owned_provider: "",
    owned_fqdn: "",
    zone_id: "z1",
    zone_name: "example.test",
    last_error_code: "DNS_RECORD_TAKEOVER_REQUIRED",
    last_error_message: "需显式确认接管",
    evidence_level: "unifi_gateway_api",
    sources_succeeded: 1,
    sources_agreed: 1,
    sources_total: 1,
    direct_interface_match: true,
    matched_interface: "wan1 (eth4)",
    conflicts: [
      {
        record_id: "rec-ext-1",
        name: "home.example.test",
        rr_name: "home",
        type: "A",
        value: "198.51.101.20",
        ttl: 600,
        proxied: false,
        line: "default",
      },
    ],
  };

  const makeTakeoverState = (cfgSource, cfgWan, statusSource, statusWan) => {
    const s = makeBaseState({
      dns_credentials_summary: {
        configured: true,
        provider: "cloudflare",
        fields_present: ["api_token"],
        fingerprint_short: "a1b2c3d4",
        updated_at: "2026-12-15T00:00:00Z",
      },
      ddns_status: {
        schema_version: 1,
        updated_at: "2026-12-15T01:00:00Z",
        last_sync_at: "2026-12-15T01:00:00Z",
        fqdn: "home.example.test",
        provider: "cloudflare",
        ip_source: statusSource,
        unifi_wan: statusWan,
        provider_next_retry_at: null,
        provider_consecutive_rate_limits: 0,
        provider_last_rate_limit_code: "",
        families: {
          ipv4: conflictFamily,
          ipv6: { ...conflictFamily, family: "ipv6", status: "disabled", conflicts: [] },
        },
      },
    });
    s.active.enabled = false;
    s.draft.mode = "managed";
    s.draft.fqdn = "home.example.test";
    s.draft.ddns_ip_source = cfgSource;
    s.draft.ddns_unifi_wan = cfgWan;
    return s;
  };

  const wan1State = makeTakeoverState("unifi_wan", "wan1", "unifi_wan", "wan1");
  const wan1Guard = evaluateDdnsTakeoverGuard({
    state: wan1State,
    form: { mode: "managed", fqdn: "home.example.test", ddns_ip_source: "unifi_wan", ddns_unifi_wan: "wan1" },
  });
  assert.equal(wan1Guard.allowed, true);
  assert.ok(wan1Guard.fingerprints.ipv4);
  const confirmedWan1 = { ...emptyDdnsTakeoverConfirmMap(), ipv4: wan1Guard.fingerprints.ipv4 };

  // 1. Local form switches to wan2 or public_probe before saving -> guard blocks & clears confirmation
  const localSwitchWan2 = evaluateDdnsTakeoverGuard({
    state: wan1State,
    form: { mode: "managed", fqdn: "home.example.test", ddns_ip_source: "unifi_wan", ddns_unifi_wan: "wan2" },
  });
  assert.equal(localSwitchWan2.allowed, false);
  assert.deepEqual(localSwitchWan2.fingerprints, { ipv4: null, ipv6: null });

  const localSwitchPublic = evaluateDdnsTakeoverGuard({
    state: wan1State,
    form: { mode: "managed", fqdn: "home.example.test", ddns_ip_source: "public_probe", ddns_unifi_wan: "" },
  });
  assert.equal(localSwitchPublic.allowed, false);
  assert.deepEqual(localSwitchPublic.fingerprints, { ipv4: null, ipv6: null });

  // 2. Server draft saved to wan2 while ddns_status still reflects wan1 -> blocked!
  const staleStatusWan2 = makeTakeoverState("unifi_wan", "wan2", "unifi_wan", "wan1");
  const staleGuard = evaluateDdnsTakeoverGuard({
    state: staleStatusWan2,
    form: { mode: "managed", fqdn: "home.example.test", ddns_ip_source: "unifi_wan", ddns_unifi_wan: "wan2" },
  });
  assert.equal(staleGuard.allowed, false);
  assert.deepEqual(staleGuard.fingerprints, { ipv4: null, ipv6: null });

  // 3. Even after wan2 syncs and reproduces the same conflict record, old wan1 confirmation CANNOT be reused!
  const freshWan2State = makeTakeoverState("unifi_wan", "wan2", "unifi_wan", "wan2");
  const freshWan2Guard = evaluateDdnsTakeoverGuard({
    state: freshWan2State,
    form: { mode: "managed", fqdn: "home.example.test", ddns_ip_source: "unifi_wan", ddns_unifi_wan: "wan2" },
  });
  assert.equal(freshWan2Guard.allowed, true);
  assert.notEqual(freshWan2Guard.fingerprints.ipv4, wan1Guard.fingerprints.ipv4);
  const reuseSubmit = validateDdnsTakeoverSubmission({
    families: ["ipv4"],
    confirmedMap: confirmedWan1,
    currentFingerprints: freshWan2Guard.fingerprints,
  });
  assert.equal(reuseSubmit.ok, false);
  assert.deepEqual(reuseSubmit.nextConfirmedMap, { ipv4: null, ipv6: null });
});

test("R2-Review: paused_conflict and any paused_* status NEVER display green ok evidence badge", () => {
  const baseFam = {
    family: "ipv4",
    status: "paused_conflict",
    current_ip: "203.0.114.10",
    pending_candidate_ip: "203.0.114.10",
    consecutive_hits: 2,
    first_seen_at: "2026-12-15T00:50:00Z",
    last_seen_at: "2026-12-15T01:00:00Z",
    last_updated_at: null,
    last_remote_verified_at: null,
    next_retry_at: null,
    consecutive_errors: 0,
    owned_record_id: "",
    owned_provider: "",
    owned_fqdn: "",
    zone_id: "z1",
    zone_name: "example.test",
    last_error_code: "DNS_RECORD_TAKEOVER_REQUIRED",
    last_error_message: "目标域名已存在非本系统归属的 A 记录",
    evidence_level: "unifi_gateway_api",
    sources_succeeded: 1,
    sources_agreed: 1,
    sources_total: 1,
    direct_interface_match: true,
    matched_interface: "wan1 (eth4)",
    conflicts: [
      {
        record_id: "rec-ext-1",
        name: "home.example.test",
        rr_name: "home",
        type: "A",
        value: "198.51.101.20",
        ttl: 600,
        proxied: false,
        line: "default",
      },
    ],
  };

  for (const evLevel of ["unifi_gateway_api", "consensus_public", "verified_direct"]) {
    const conflictRes = evaluateDdnsFamilyStatus({ ...baseFam, evidence_level: evLevel });
    assert.notEqual(conflictRes.evidenceBadge.tone, "ok", `${evLevel} paused_conflict must not be green`);
    assert.equal(conflictRes.evidenceBadge.tone, "warn");
    assert.ok(conflictRes.evidenceBadge.label.includes("记录冲突已暂停"));
    assert.equal(conflictRes.canExplicitTakeover, true);

    // Arbitrary future paused_* status MUST also be blocked from green ok
    const genericPausedRes = evaluateDdnsFamilyStatus({
      ...baseFam,
      status: "paused_source_reverify",
      evidence_level: evLevel,
      last_error_code: "",
      last_error_message: "",
      conflicts: [],
    });
    assert.notEqual(genericPausedRes.evidenceBadge.tone, "ok", `${evLevel} paused_* must not be green`);
    assert.equal(genericPausedRes.evidenceBadge.tone, "warn");
  }

  // Healthy synced state remains green ok
  const healthyRes = evaluateDdnsFamilyStatus({
    ...baseFam,
    status: "synced",
    last_error_code: "",
    last_error_message: "",
    conflicts: [],
  });
  assert.equal(healthyRes.evidenceBadge.tone, "ok");
  assert.equal(healthyRes.evidenceBadge.label, "UniFi 网关接口直读");
});

test("legacy takeover multi-protocol prefill, payload serialization, v1 fallback, and fingerprint sensitivity", () => {
  const emptyForm = {
    enabled: false,
    mode: "external",
    fqdn: "home.example.test",
    external_chain_relpath: "fullchain.pem",
    external_key_relpath: "privkey.pem",
    endpoints: [],
    legacy_takeover: emptyLegacyTakeover(),
    existing_grants: [],
  };

  for (const tc of [
    { type: "anytls", tag: "anytls-in", listen: "192.0.2.10", port: 34531, family: "ipv4", bind: "192.0.2.10" },
    { type: "trojan", tag: "trojan-in", listen: "0.0.0.0", port: 14443, family: "ipv4", bind: "192.0.2.10" },
    { type: "hysteria2", tag: "hy2-in", listen: "2001:db8::10", port: 24443, family: "ipv6", bind: "2001:db8::10" },
  ]) {
    const inbound = {
      tag: tc.tag,
      type: tc.type,
      listen: tc.listen,
      listen_port: tc.port,
      user_count: 1,
      tls_enabled: true,
      tls_cert_path_set: true,
      tls_key_path_set: true,
      has_transport: false,
      transport_type: null,
      has_legacy_sniff: false,
      has_nonzero_alter_id: false,
      source_fingerprint: "b".repeat(64),
      strategy: "isomorphic_takeover",
      strategy_reasons: ["支持同形接管"],
    };
    const next = applyLegacyTakeoverToDraft(emptyForm, inbound, "192.0.2.10");
    assert.equal(next.legacy_takeover.taken_over, true);
    assert.equal(next.legacy_takeover.source_tag, tc.tag);
    assert.equal(next.legacy_takeover.source_protocol, tc.type);
    assert.equal(next.endpoints[0].id, `home-${tc.type}`);
    assert.equal(next.endpoints[0].protocol, tc.type);
    assert.equal(next.endpoints[0].family, tc.family);
    assert.equal(next.endpoints[0].bind_address, tc.bind);
    assert.equal(next.endpoints[0].listen_port, tc.port);

    next.endpoints[0].lan_cidrs_text = tc.family === "ipv6" ? "2001:db8:1::/48" : "192.0.2.0/24";
    const built = buildRemoteAccessUpdatePayload(next, 1, SAMPLE_DEVICES);
    assert.equal(built.ok, true);
    if (built.ok) {
      assert.equal(built.payload.legacy_takeover.source_protocol, tc.type);
    }
  }

  // Fingerprint changes when source_protocol changes, and v1 state without source_protocol normalizes cleanly
  const state = makeBaseState();
  delete state.draft.legacy_takeover.source_protocol;
  const form = stateToRemoteAccessDraft(state);
  assert.equal(form.legacy_takeover.source_protocol, "");
  const fpEmpty = computeRemoteAccessDraftFingerprint(form, 3);
  const fpAnyTLS = computeRemoteAccessDraftFingerprint(
    { ...form, legacy_takeover: { ...form.legacy_takeover, source_protocol: "anytls" } },
    3
  );
  assert.notEqual(fpEmpty, fpAnyTLS);
});

test("allowed_gateway_ports parser, payload builder, draft round-trip, and fingerprint sensitivity", () => {
  assert.equal(parseAllowedGatewayPortsInput("").ports.length, 0);
  assert.equal(parseAllowedGatewayPortsInput("").errors.length, 0);

  // Allows panel 8080 and SSH 22, sorts and deduplicates.
  const ok = parseAllowedGatewayPortsInput("8080, 22, 8080");
  assert.deepEqual(ok.ports, [22, 8080]);
  assert.deepEqual(ok.errors, []);

  // Rejects hard-blacklisted gateway/control/proxy ports and extra listen ports.
  for (const bad of ["53", "1053", "7890", "7895", "9095", "8443", "0", "65536", "abc"]) {
    const res = parseAllowedGatewayPortsInput(bad, [8443]);
    assert.ok(res.errors.length > 0, `expected port ${bad} to be rejected`);
  }

  assert.ok(REMOTE_ACCESS_ERROR_LABELS.RA_GATEWAY_PORT_FORBIDDEN);

  const state = makeBaseState();
  state.draft.endpoints = [
    {
      id: "home-anytls",
      protocol: "anytls",
      bind_address: "192.0.2.10",
      listen_port: 8443,
      public_port: 8443,
      family: "ipv4",
      scope: "lan_only",
      lan_cidrs: ["192.0.2.0/24"],
      allowed_ports: [],
      allowed_gateway_ports: [22, 8080],
    },
  ];
  const draft = stateToRemoteAccessDraft(state);
  assert.equal(draft.endpoints[0].allowed_gateway_ports_text, "22, 8080");

  const fpWithMgmt = computeRemoteAccessDraftFingerprint(draft);
  const built = buildRemoteAccessUpdatePayload(draft, 1, SAMPLE_DEVICES);
  assert.equal(built.ok, true);
  assert.deepEqual(built.payload.endpoints[0].allowed_gateway_ports, [22, 8080]);

  // Changing allowed_gateway_ports_text changes the draft fingerprint.
  const draftOff = {
    ...draft,
    endpoints: [{ ...draft.endpoints[0], allowed_gateway_ports_text: "" }],
  };
  assert.notEqual(computeRemoteAccessDraftFingerprint(draftOff), fpWithMgmt);

  // Colliding with endpoint listen_port is rejected on client build.
  const draftCollide = {
    ...draft,
    endpoints: [{ ...draft.endpoints[0], allowed_gateway_ports_text: "8443" }],
  };
  const badBuilt = buildRemoteAccessUpdatePayload(draftCollide, 1, SAMPLE_DEVICES);
  assert.equal(badBuilt.ok, false);
  assert.ok(badBuilt.errors.some((e) => e.includes("8443")));
});

test("allow_domain_targets capability detection (Fail-Closed), payload scoping, round-trip, fingerprint, and warnings", () => {
  // Semver parser
  assert.equal(parseSingBoxExitDomainSupport("1.12.0"), true);
  assert.equal(parseSingBoxExitDomainSupport("1.12.25"), true);
  assert.equal(parseSingBoxExitDomainSupport("1.14.9"), true);
  assert.equal(parseSingBoxExitDomainSupport("1.11.15"), false);
  assert.equal(parseSingBoxExitDomainSupport(""), null);
  assert.equal(parseSingBoxExitDomainSupport("unknown"), null);

  // Fail-Closed capability resolver: safe_baseline_112 / unknown / unprobed manual_override MUST NOT be treated as supported.
  assert.equal(resolveExitDomainCapability({ preflight: null, kernelCaps: null }).known, false);
  assert.equal(resolveExitDomainCapability({ preflight: null, kernelCaps: null }).supported, false);
  assert.equal(resolveExitDomainCapability({ kernelCaps: { version_source: "safe_baseline_112", effective_version: "1.12.0" } }).supported, false);
  assert.equal(resolveExitDomainCapability({ kernelCaps: { version_source: "fallback", effective_version: "1.12.0" } }).supported, false);
  assert.equal(resolveExitDomainCapability({ kernelCaps: { version_source: "manual_override", effective_version: "1.14.9", detected_version: "" } }).supported, false);
  assert.equal(resolveExitDomainCapability({ kernelCaps: { version_source: "detected", detected_version: "1.11.15" } }).known, true);
  assert.equal(resolveExitDomainCapability({ kernelCaps: { version_source: "detected", detected_version: "1.11.15" } }).supported, false);
  assert.equal(resolveExitDomainCapability({ kernelCaps: { version_source: "detected", detected_version: "1.12.25" } }).supported, true);
  assert.equal(resolveExitDomainCapability({ preflight: { singbox_version: "1.14.9" }, kernelCaps: { version_source: "safe_baseline_112", effective_version: "1.12.0" } }).supported, true);
  assert.equal(resolveExitDomainCapability({ preflight: { singbox_version: "1.11.15" } }).supported, false);

  // Error labels
  assert.ok(REMOTE_ACCESS_ERROR_LABELS.RA_EXIT_DOMAIN_VERSION_UNSUPPORTED.includes("1.12.0"));
  assert.ok(REMOTE_ACCESS_ERROR_LABELS.RA_EXIT_DOMAIN_SCOPE_INVALID.includes("lan_direct_exit"));
  assert.ok(REMOTE_ACCESS_ERROR_LABELS.RA_EXIT_DOMAIN_DNS_UNAVAILABLE.includes("DNS"));

  // Round-trip & fingerprint sensitivity
  const state = makeBaseState();
  state.draft.endpoints = [
    {
      id: "home-anytls",
      protocol: "anytls",
      bind_address: "192.0.2.10",
      listen_port: 8443,
      public_port: 8443,
      family: "ipv4",
      scope: "lan_direct_exit",
      lan_cidrs: ["192.0.2.0/24"],
      allowed_ports: [],
      allow_domain_targets: true,
    },
  ];
  const draft = stateToRemoteAccessDraft(state);
  assert.equal(draft.endpoints[0].allow_domain_targets, true);
  const fpOn = computeRemoteAccessDraftFingerprint(draft);
  const builtOn = buildRemoteAccessUpdatePayload(draft, 1, SAMPLE_DEVICES);
  assert.equal(builtOn.ok, true);
  assert.equal(builtOn.payload.endpoints[0].allow_domain_targets, true);

  // Switching scope to lan_only forces allow_domain_targets to false in submitted payload.
  const draftLanOnly = {
    ...draft,
    endpoints: [{ ...draft.endpoints[0], scope: "lan_only", allow_domain_targets: true }],
  };
  const builtLanOnly = buildRemoteAccessUpdatePayload(draftLanOnly, 1, SAMPLE_DEVICES);
  assert.equal(builtLanOnly.ok, true);
  assert.equal(builtLanOnly.payload.endpoints[0].allow_domain_targets, false);

  const draftOff = {
    ...draft,
    endpoints: [{ ...draft.endpoints[0], allow_domain_targets: false }],
  };
  assert.notEqual(computeRemoteAccessDraftFingerprint(draftOff), fpOn);

  // Port forwarding guide appends advisory warning only when enabled on lan_direct_exit.
  const guideOn = buildLocalPortForwardingGuide("home.example.test", state.draft.endpoints);
  assert.ok(guideOn.security_warnings.some((w) => w.includes("UDP 域名仍拒绝") && w.includes("policygate_ra_acl")));
  const guideOff = buildLocalPortForwardingGuide("home.example.test", [{ ...state.draft.endpoints[0], allow_domain_targets: false }]);
  assert.ok(!guideOff.security_warnings.some((w) => w.includes("UDP 域名仍拒绝")));
});
