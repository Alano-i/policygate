import { test } from "node:test";
import assert from "node:assert/strict";
import { copyToClipboard } from "../src/utils/settingsMeta.ts";

// Node has no navigator.clipboard, like a browser on a plain-HTTP LAN address.
test("copy falls back to execCommand and reports its result", async (t) => {
  t.after(() => { delete globalThis.document; });
  for (const ok of [true, false]) {
    const copied = [];
    const area = { style: {}, select() { copied.push(this.value); } };
    let attached = 0;
    globalThis.document = {
      createElement: () => area,
      execCommand: () => ok,
      body: { appendChild: () => attached++, removeChild: () => attached-- },
    };
    assert.equal(await copyToClipboard("http://192.0.2.1/sub"), ok);
    assert.deepEqual(copied, ["http://192.0.2.1/sub"]);
    assert.equal(area.value, "");
    assert.equal(attached, 0);
  }

  // Fallback throwing must still detach and scrub the temporary textarea
  const throwingArea = { value: "", style: {}, select() {} };
  let throwingAttached = 0;
  globalThis.document = {
    createElement: () => throwingArea,
    execCommand: () => {
      throw new Error("execCommand blocked");
    },
    body: {
      appendChild: () => throwingAttached++,
      removeChild: () => throwingAttached--,
    },
  };
  assert.equal(await copyToClipboard("pgj_secret_token"), false);
  assert.equal(throwingArea.value, "");
  assert.equal(throwingAttached, 0);
});
