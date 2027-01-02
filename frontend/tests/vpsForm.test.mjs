import test from "node:test";
import assert from "node:assert/strict";
import {
  EMPTY_VPS_FORM,
  applyVpsProviderChange,
  buildVpsSavePayload,
  buildVpsTestPayload,
} from "../src/utils/vpsForm.ts";

test("applyVpsProviderChange clears stale credentials and endpoint fields on switch", () => {
  const solus = {
    ...EMPTY_VPS_FORM,
    name: "US Node",
    node_name: "us-1",
    provider: "solusvm",
    veid: "999",
    api_host: "ctrl.example.test",
    api_key: "solus-secret-key",
    api_hash: "solus-secret-hash",
  };

  const switched = applyVpsProviderChange(solus, "nezha");
  assert.equal(switched.provider, "nezha");
  assert.equal(switched.name, "US Node");
  assert.equal(switched.node_name, "us-1");
  assert.equal(switched.api_key, "");
  assert.equal(switched.api_hash, "");
  assert.equal(switched.api_host, "");
  assert.equal(switched.veid, "");

  // No-op when selecting the same provider preserves typed fields
  assert.equal(applyVpsProviderChange(solus, "solusvm"), solus);
});

test("buildVpsTestPayload and buildVpsSavePayload only include provider-applicable credentials", () => {
  const nezhaForm = {
    ...EMPTY_VPS_FORM,
    name: "Nezha Box",
    provider: "nezha",
    api_host: " nz.example.test ",
    veid: " 44 ",
    api_key: " nz-token ",
    api_hash: "stale-hash-must-not-send",
  };
  const nezhaTest = buildVpsTestPayload(nezhaForm, "mon-1");
  assert.deepEqual(nezhaTest, {
    id: "mon-1",
    provider: "nezha",
    veid: "44",
    api_host: "nz.example.test",
    api_key: "nz-token",
  });
  assert.equal("api_hash" in nezhaTest, false);

  const nezhaSave = buildVpsSavePayload({ ...nezhaForm, api_key: "" });
  assert.equal("api_key" in nezhaSave, false);
  assert.equal("api_hash" in nezhaSave, false);

  const dstatusPayload = buildVpsTestPayload(
    {
      ...EMPTY_VPS_FORM,
      provider: "dstatus",
      api_host: "ds.example.test",
      veid: "node-a",
      api_key: "stale-key",
      api_hash: "stale-hash",
    },
    null
  );
  assert.deepEqual(dstatusPayload, {
    provider: "dstatus",
    api_host: "ds.example.test",
    veid: "node-a",
  });
  assert.equal("api_key" in dstatusPayload, false);
  assert.equal("api_hash" in dstatusPayload, false);

  const kiwivmSave = buildVpsSavePayload({
    ...EMPTY_VPS_FORM,
    name: "BWH",
    provider: "kiwivm",
    veid: "123456",
    api_host: "stale.example.test",
    api_key: "private_demo",
    api_hash: "stale-hash",
  });
  assert.equal(kiwivmSave.veid, "123456");
  assert.equal(kiwivmSave.api_key, "private_demo");
  assert.equal("api_hash" in kiwivmSave, false);
  assert.equal("api_host" in kiwivmSave, false);

  const solusSave = buildVpsSavePayload({
    ...EMPTY_VPS_FORM,
    name: "Solus",
    provider: "solusvm",
    api_host: "ctrl.example.test",
    veid: "stale-veid",
    api_key: "k1",
    api_hash: "h1",
  });
  assert.equal(solusSave.api_host, "ctrl.example.test");
  assert.equal(solusSave.api_key, "k1");
  assert.equal(solusSave.api_hash, "h1");
  assert.equal("veid" in solusSave, false);
});
