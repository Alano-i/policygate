import { test } from "node:test";
import assert from "node:assert/strict";
import {
  applyOpenWrtTestResponse,
  buildOpenWrtSavePayload,
  buildOpenWrtTestPayload,
  canSaveOpenWrtForm,
  createEmptyOpenWrtFormState,
  hydrateOpenWrtFormFromResponse,
  resetOpenWrtFormAfterDelete,
  updateOpenWrtFormField,
} from "../src/utils/openwrtForm.ts";

const hostASavedResponse = {
  configured: true,
  auth_mode: "password",
  host: "192.168.10.1",
  port: 22,
  username: "root",
  key_source: "pasted",
  key_path: "",
  has_private_key: false,
  key_fingerprint: "",
  has_password: true,
  host_key_trusted: true,
  host_key_fingerprint: "SHA256:HostAOldFingerprint1111",
  synced_count: 12,
  synced_at: "2026-12-27T00:00:00Z",
  last_error: null,
};

const mismatchResponse = {
  ok: false,
  auth_mode: "password",
  device_count: 0,
  named_count: 0,
  latency_ms: 42,
  host_key_saved: false,
  host_key_mismatch: true,
  host_key_fingerprint: "SHA256:HostANewReflashedFP2222",
  old_host_key_fingerprint: "SHA256:HostAOldFingerprint1111",
  sources_present: { dhcp_leases: false, arp: false, uci_dhcp: false },
  sample_devices: [],
  error: "OpenWrt SSH 主机指纹已变更",
};

test("refreshing or restoring clears draft credentials, visibility, trust flags, and test output", () => {
  // 1. Start hydrated with saved Host A
  let state = hydrateOpenWrtFormFromResponse(hostASavedResponse);

  // 2. User edits target to Host B, types draft password/private key, toggles visibility, gets mismatch
  state = updateOpenWrtFormField(state, { host: "192.168.10.2", password: "HostB-Draft-Password!", showPassword: true });
  state = applyOpenWrtTestResponse(state, mismatchResponse);
  state = updateOpenWrtFormField(state, { resetHostKey: true });
  assert.equal(state.password, "HostB-Draft-Password!");
  assert.equal(state.showPassword, true);
  assert.equal(state.resetHostKey, true);
  assert.equal(state.mismatchFingerprint, "SHA256:HostANewReflashedFP2222");

  // 3. User clicks Refresh (or snapshot restore triggers loadAll) -> hydrate Host A from GET
  const refreshed = hydrateOpenWrtFormFromResponse(hostASavedResponse);
  assert.equal(refreshed.host, "192.168.10.1");
  assert.equal(refreshed.password, "");
  assert.equal(refreshed.privateKey, "");
  assert.equal(refreshed.showPassword, false);
  assert.equal(refreshed.resetHostKey, false);
  assert.equal(refreshed.mismatchFingerprint, "");
  assert.equal(refreshed.mismatchOldFingerprint, "");
  assert.equal(refreshed.testRes, null);

  // 4. Subsequent Test request targets Host A using saved password and NEVER sends Host B's draft password
  const built = buildOpenWrtTestPayload(refreshed);
  assert.equal(built.error, undefined);
  assert.equal(built.payload.host, "192.168.10.1");
  assert.equal(built.payload.password, undefined);
  assert.equal(built.payload.use_saved_password, true);
  assert.equal(built.payload.reset_host_key, undefined);
  assert.equal(built.payload.expected_host_key_fingerprint, undefined);
});

test("changing host, port, username, authMode, or keySource clears mismatch, resetHostKey, and testRes", () => {
  const armed = () => {
    let s = hydrateOpenWrtFormFromResponse(hostASavedResponse);
    s = applyOpenWrtTestResponse(s, mismatchResponse);
    s = updateOpenWrtFormField(s, { resetHostKey: true });
    assert.equal(s.resetHostKey, true);
    assert.equal(s.mismatchFingerprint, "SHA256:HostANewReflashedFP2222");
    assert.ok(s.testRes);
    return s;
  };

  for (const patch of [
    { host: "192.168.10.99" },
    { port: "2222" },
    { username: "admin" },
    { authMode: "key" },
    { keySource: "managed" },
  ]) {
    const next = updateOpenWrtFormField(armed(), patch);
    assert.equal(next.resetHostKey, false, `resetHostKey must clear on ${JSON.stringify(patch)}`);
    assert.equal(next.mismatchFingerprint, "", `mismatchFingerprint must clear on ${JSON.stringify(patch)}`);
    assert.equal(next.mismatchOldFingerprint, "", `mismatchOldFingerprint must clear on ${JSON.stringify(patch)}`);
    assert.equal(next.testRes, null, `testRes must clear on ${JSON.stringify(patch)}`);
  }

  // Cannot arm resetHostKey without an active mismatch fingerprint
  const empty = createEmptyOpenWrtFormState();
  const attempted = updateOpenWrtFormField(empty, { resetHostKey: true });
  assert.equal(attempted.resetHostKey, false);
});

test("re-trust payloads bind reset_host_key to expected_host_key_fingerprint and clear after completion", () => {
  let state = hydrateOpenWrtFormFromResponse(hostASavedResponse);
  state = applyOpenWrtTestResponse(state, mismatchResponse);
  assert.equal(state.resetHostKey, false);
  assert.equal(state.mismatchFingerprint, "SHA256:HostANewReflashedFP2222");
  assert.equal(state.mismatchOldFingerprint, "SHA256:HostAOldFingerprint1111");

  state = updateOpenWrtFormField(state, { resetHostKey: true });

  const testBuilt = buildOpenWrtTestPayload(state);
  assert.equal(testBuilt.error, undefined);
  assert.equal(testBuilt.payload.reset_host_key, true);
  assert.equal(testBuilt.payload.expected_host_key_fingerprint, "SHA256:HostANewReflashedFP2222");

  const saveBuilt = buildOpenWrtSavePayload(state);
  assert.equal(saveBuilt.error, undefined);
  assert.equal(saveBuilt.payload.reset_host_key, true);
  assert.equal(saveBuilt.payload.expected_host_key_fingerprint, "SHA256:HostANewReflashedFP2222");

  // If retry returns another mismatch with a different key, checkbox resets to false and updates mismatchFingerprint
  const secondMismatch = applyOpenWrtTestResponse(state, {
    ...mismatchResponse,
    host_key_fingerprint: "SHA256:ThirdKeyFingerprint3333",
  });
  assert.equal(secondMismatch.resetHostKey, false);
  assert.equal(secondMismatch.mismatchFingerprint, "SHA256:ThirdKeyFingerprint3333");

  // On successful re-trust test, resetHostKey & mismatchFingerprint clear and trusted fingerprint updates
  const okState = applyOpenWrtTestResponse(state, {
    ok: true,
    auth_mode: "password",
    device_count: 5,
    named_count: 4,
    latency_ms: 55,
    host_key_saved: true,
    host_key_mismatch: false,
    host_key_fingerprint: "SHA256:HostANewReflashedFP2222",
    sources_present: { dhcp_leases: true, arp: true, uci_dhcp: true },
    sample_devices: [],
    error: null,
  });
  assert.equal(okState.resetHostKey, false);
  assert.equal(okState.mismatchFingerprint, "");
  assert.equal(okState.hostKeyTrusted, true);
  assert.equal(okState.hostKeyFingerprint, "SHA256:HostANewReflashedFP2222");

  // Delete resets everything cleanly
  const deleted = resetOpenWrtFormAfterDelete({ configured: false });
  assert.equal(deleted.configured, false);
  assert.equal(deleted.host, "");
  assert.equal(deleted.password, "");
  assert.equal(deleted.testRes, null);
});

test("wizardMode preserves existing managed/path key source when left blank and switches to pasted on new key", () => {
  // 1. Existing managed key config reopened in SetupWizard
  const managedState = hydrateOpenWrtFormFromResponse({
    ...hostASavedResponse,
    auth_mode: "key",
    key_source: "managed",
    key_path: "",
    has_private_key: true,
    has_password: false,
  });

  assert.equal(canSaveOpenWrtForm(managedState, { hasManagedKey: true, wizardMode: true }), true);
  const managedTest = buildOpenWrtTestPayload(managedState, { wizardMode: true });
  assert.equal(managedTest.payload.key_source, "managed");
  assert.equal(managedTest.payload.use_saved_private_key, undefined);
  const managedSave = buildOpenWrtSavePayload(managedState, { hasManagedKey: true, wizardMode: true });
  assert.equal(managedSave.payload.key_source, "managed");

  // 2. Existing path key config reopened in SetupWizard
  const pathState = hydrateOpenWrtFormFromResponse({
    ...hostASavedResponse,
    auth_mode: "key",
    key_source: "path",
    key_path: "/secrets/custom_router_key",
    has_private_key: true,
    has_password: false,
  });
  assert.equal(canSaveOpenWrtForm(pathState, { wizardMode: true }), true);
  const pathTest = buildOpenWrtTestPayload(pathState, { wizardMode: true });
  assert.equal(pathTest.payload.key_source, "path");
  assert.equal(pathTest.payload.key_path, "/secrets/custom_router_key");
  const pathSave = buildOpenWrtSavePayload(pathState, { wizardMode: true });
  assert.equal(pathSave.payload.key_source, "path");
  assert.equal(pathSave.payload.key_path, "/secrets/custom_router_key");

  // 3. Typing a new private key in SetupWizard switches source to pasted
  const pastedOverride = updateOpenWrtFormField(pathState, {
    privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO\n-----END OPENSSH PRIVATE KEY-----",
  });
  const overrideSave = buildOpenWrtSavePayload(pastedOverride, { wizardMode: true });
  assert.equal(overrideSave.payload.key_source, "pasted");
  assert.equal(overrideSave.payload.key_path, undefined);
  assert.ok(overrideSave.payload.private_key.includes("BEGIN OPENSSH PRIVATE KEY"));
});
