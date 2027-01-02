import test from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_SNELL_FIELDS,
  applySnellVersionChange,
  buildSnellPayloadFields,
  isSnellClashCompatible,
  isSnellSingboxCompatible,
  isSnellSurgeCompatible,
  normalizeSnellVersion,
  validateSnellForm,
} from "../src/utils/snellForm.ts";

test("normalizeSnellVersion clamps invalid values to fallback", () => {
  assert.equal(normalizeSnellVersion(6), 6);
  assert.equal(normalizeSnellVersion("3"), 3);
  assert.equal(normalizeSnellVersion(0, 1), 1);
  assert.equal(normalizeSnellVersion(7, 6), 6);
  assert.equal(normalizeSnellVersion(undefined, 1), 1);
});

test("applySnellVersionChange cleans incompatible fields across v1-v3, v4-v5, and v6", () => {
  const v3Tls = {
    ...DEFAULT_SNELL_FIELDS,
    snell_version: 3,
    snell_obfs: "tls",
    obfs_host: "cdn.example.com",
  };
  const toV4 = applySnellVersionChange(v3Tls, 4);
  assert.equal(toV4.snell_version, 4);
  assert.equal(toV4.snell_obfs, "");
  assert.equal(toV4.obfs_host, "");

  const v5Http = {
    ...DEFAULT_SNELL_FIELDS,
    snell_version: 5,
    snell_obfs: "http",
    obfs_host: "example.com",
    obfs_uri: "/health",
  };
  const toV6 = applySnellVersionChange(v5Http, 6);
  assert.equal(toV6.snell_version, 6);
  assert.equal(toV6.snell_obfs, "");
  assert.equal(toV6.obfs_host, "");
  assert.equal(toV6.obfs_uri, "");

  const v6WithMode = {
    ...toV6,
    snell_mode: "unshaped",
    dns_ip_preference: "prefer-ipv4",
  };
  const backToV5 = applySnellVersionChange(v6WithMode, 5);
  assert.equal(backToV5.snell_mode, "");
  assert.equal(backToV5.dns_ip_preference, "");
});

test("validateSnellForm enforces v6 12-255 byte PSK, comma injection guard, and UDP port range", () => {
  assert.match(validateSnellForm(DEFAULT_SNELL_FIELDS, false, false) || "", /PSK/);
  assert.equal(validateSnellForm(DEFAULT_SNELL_FIELDS, true, true), null);

  assert.match(
    validateSnellForm({ ...DEFAULT_SNELL_FIELDS, snell_version: 6, psk: "   short11byte   " }, false, false) || "",
    /12～255/
  );
  assert.equal(
    validateSnellForm({ ...DEFAULT_SNELL_FIELDS, snell_version: 6, psk: "  Valid12Bytes  " }, false, false),
    null
  );
  assert.match(
    validateSnellForm({ ...DEFAULT_SNELL_FIELDS, snell_version: 6, psk: "x".repeat(256) }, false, false) || "",
    /12～255/
  );
  assert.equal(
    validateSnellForm({ ...DEFAULT_SNELL_FIELDS, snell_version: 5, psk: "short" }, false, false),
    null
  );
  assert.match(
    validateSnellForm({ ...DEFAULT_SNELL_FIELDS, snell_version: 6, psk: "abcdefghijkl,tfo=true" }, false, false) || "",
    /逗号/
  );
  assert.match(
    validateSnellForm({ ...DEFAULT_SNELL_FIELDS, psk: "Valid12Bytes", udp_port: "70000" }, false, false) || "",
    /UDP/
  );
  assert.equal(
    validateSnellForm({ ...DEFAULT_SNELL_FIELDS, psk: "Valid12Bytes", udp_port: "6161" }, false, false),
    null
  );
});

test("isSnellClashCompatible, isSnellSingboxCompatible, and buildSnellPayloadFields reflect v1-v6 capabilities", () => {
  const v3 = {
    ...DEFAULT_SNELL_FIELDS,
    psk: "  v3SecretKey  ",
    snell_version: 3,
    snell_reuse: "false",
    tfo: true,
    snell_obfs: "tls",
    obfs_host: " cdn.example.com ",
  };
  assert.equal(isSnellClashCompatible(v3), true);
  assert.equal(isSnellSingboxCompatible(v3, true), false);

  const v5 = { ...DEFAULT_SNELL_FIELDS, psk: "v5Secret", snell_version: 5 };
  assert.equal(isSnellClashCompatible(v5), true);
  assert.equal(isSnellSingboxCompatible(v5, true), true);
  assert.equal(isSnellSingboxCompatible(v5, false), false);
  assert.equal(isSnellClashCompatible({ ...v5, udp_port: "6161" }), false);
  assert.equal(isSnellSingboxCompatible({ ...v5, udp_port: "6161" }, true), false);
  assert.equal(isSnellSurgeCompatible({ ...v5, udp_port: "6161" }), true);
  assert.equal(isSnellSurgeCompatible({ ...v5, udp_port: "70000" }), false);
  assert.equal(isSnellSurgeCompatible({ ...v5, udp_port: "abc" }), false);

  const v6 = { ...DEFAULT_SNELL_FIELDS, psk: "Valid12Bytes", snell_version: 6, snell_mode: "unshaped" };
  assert.equal(isSnellClashCompatible(v6), true);
  assert.equal(isSnellSingboxCompatible(v6, true), true);
  assert.equal(isSnellSurgeCompatible(v6), true);

  // v6 rejects any stale obfs or obfs_host across all three predicates
  assert.equal(isSnellClashCompatible({ ...v6, snell_obfs: "http" }), false);
  assert.equal(isSnellSingboxCompatible({ ...v6, obfs_host: "stale.example.com" }, true), false);
  assert.equal(isSnellSurgeCompatible({ ...v6, snell_obfs: "http" }), false);

  // v4/v5 TLS obfs is rejected by Surge while accepted by sing-box 1.14+ and Mihomo
  const v4Tls = { ...DEFAULT_SNELL_FIELDS, psk: "v4Secret", snell_version: 4, snell_obfs: "tls" };
  assert.equal(isSnellSurgeCompatible(v4Tls), false);
  assert.equal(isSnellClashCompatible(v4Tls), true);
  assert.equal(isSnellSingboxCompatible(v4Tls, true), true);

  const payload = buildSnellPayloadFields(v3);
  assert.deepEqual(payload, {
    psk: "v3SecretKey",
    snell_version: 3,
    reuse: false,
    tfo: true,
    udp_port: 0,
    snell_obfs: "tls",
    obfs_host: "cdn.example.com",
    obfs_uri: "",
    snell_mode: "",
    dns_ip_preference: "",
  });
});
