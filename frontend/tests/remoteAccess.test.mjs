import { test } from "node:test";
import assert from "node:assert/strict";
import {
  applyLegacyTakeoverToDraft,
  buildBearerAuthHeader,
  buildCleanDeviceSubscriptionUrl,
  buildLocalPortForwardingGuide,
  buildRemoteAccessUpdatePayload,
  clearOneTimeTokenRevealState,
  computeRemoteAccessDraftFingerprint,
  computeRemoteAccessStatusBadges,
  createDefaultEndpointDraft,
  createOneTimeTokenRevealState,
  emptyLegacyTakeover,
  evaluateCertBadge,
  evaluateCheckSnapshotState,
  formatBlockingReasonGuide,
  formatConflictBanner,
  getProtocolOptions,
  mergeTokenRefreshState,
  parseAllowedPortsInput,
  parseLanCidrsInput,
  parseRemoteAccessError,
  reconcilePostCheckState,
  resolveQuicCapability,
  stateToRemoteAccessDraft,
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
