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
    assert.equal(attached, 0);
  }
});
