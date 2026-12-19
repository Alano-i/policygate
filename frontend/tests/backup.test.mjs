import test from "node:test";
import assert from "node:assert/strict";
import { checkSnapshotFile, restoreBody, restoreCount, snapshotLimit } from "../src/utils/backup.ts";

test("snapshot picker enforces the byte limit and JSON extension", () => {
  checkSnapshotFile({ name: "PolicyGate.JSON", size: snapshotLimit });
  for (const size of [0, snapshotLimit + 1]) assert.throws(() => checkSnapshotFile({ name: "a.json", size }));
  assert.throws(() => checkSnapshotFile({ name: "a.json.zip", size: 20 }));
  assert.throws(() => restoreBody(JSON.stringify("内".repeat(snapshotLimit / 2)), false));
});

test("restore selects secrets independently and always preserves authentication", () => {
  const preview = { files: [
    { path: "data/policy.yaml", is_secret: false },
    { path: "secrets/tokens.json", is_secret: true },
    { path: "secrets/nodes.json", is_secret: true },
  ] };
  for (const yes of [false, true]) {
    assert.equal(restoreCount(preview, yes), yes ? 2 : 1);
    assert.deepEqual(JSON.parse(restoreBody('{"schema_version":1}', yes)), {
      bundle: { schema_version: 1 }, preserve_auth: true, restore_secrets: yes,
    });
  }
});
