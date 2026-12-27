import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { iconSuggestionRequest, loadIconSuggestions } from "../src/utils/deviceIconSuggestions.ts";

const device = (extra) => ({ kind: "device", ip: "192.168.1.20", name: "iPhone-15-Pro", ...extra });
const icon = (id) => ({ source: "unifi", id, name: id, icon_url: `/api/devices/icon/${id}` });

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

test("suggestions query the current name in the matching catalog", () => {
  assert.deepEqual(iconSuggestionRequest(device()), { source: "all", q: "iPhone-15-Pro", limit: 8 });
  assert.deepEqual(
    iconSuggestionRequest(device({ kind: "container", container_host: "docker-host", name: " portainer " })),
    { source: "app", q: "portainer", limit: 8 },
  );
  for (const name of ["", "  ", "192.168.1.20", "192.168.1.0/24", "fd00::1", "00:00:5e:00:53:01", "---"]) {
    assert.equal(iconSuggestionRequest(device({ name })), null, name);
  }
  assert.equal(iconSuggestionRequest(null), null);
});

test("a late suggestion response never replaces the current one", async () => {
  // Same guard as the picker: every new run or cleanup bumps the sequence.
  let seq = 0;
  let shown = null;
  const run = (request, pending) => {
    const mine = ++seq;
    return loadIconSuggestions(request, () => pending.promise, () => mine === seq).then((items) => {
      if (items) shown = items.map((item) => item.id);
    });
  };
  const first = deferred();
  const second = deferred();
  const a = run(iconSuggestionRequest(device()), first);
  const b = run(iconSuggestionRequest(device({ name: "AppleTV" })), second);
  second.resolve({ items: [icon("2")] });
  await b;
  first.resolve({ items: [icon("1")] });
  await a;
  assert.deepEqual(shown, ["2"]);

  // Closing the picker or typing a query also invalidates the request in flight.
  const third = deferred();
  const c = run(iconSuggestionRequest(device()), third);
  seq++;
  third.resolve({ items: [icon("3")] });
  await c;
  assert.deepEqual(shown, ["2"]);
});

test("suggestions stay optional and bounded", async () => {
  const request = iconSuggestionRequest(device());
  const load = (fetchCatalog, current = true) => loadIconSuggestions(request, fetchCatalog, () => current);
  assert.deepEqual(await load(() => Promise.reject(new Error("offline"))), []);
  assert.equal(await load(() => Promise.reject(new Error("offline")), false), null);
  assert.deepEqual(await load(async () => ({})), []);
  const many = Array.from({ length: 20 }, (_, i) => icon(String(i + 1)));
  assert.equal((await load(async () => ({ items: many }))).length, 8);
});

test("the picker guards suggestions by open and request sequence", () => {
  const picker = fs.readFileSync(new URL("../src/components/DeviceIconPickerModal.tsx", import.meta.url), "utf8");
  assert.match(picker, /const suggestActive = Boolean\(device\) && tab !== "custom" && query\.trim\(\) === "";/);
  assert.match(picker, /const open = openSeq\.current;\s*const rec = \+\+recSeq\.current;/);
  assert.match(picker, /\(\) => open === openSeq\.current && rec === recSeq\.current/);
  assert.match(picker, /return \(\) => \{\s*recSeq\.current\+\+;\s*\};/);
  // Items are shown only for the device they were requested for.
  assert.match(picker, /suggestActive && suggestions\?\.device === device \? suggestions\.items : \[\]/);
  // A source tab never offers another source's icons.
  assert.match(picker, /\.filter\(\(item\) => tab === "all" \|\| item\.source === tab\)/);
  assert.match(picker, /suggestedItems\.length > 0 && \(/);
});
