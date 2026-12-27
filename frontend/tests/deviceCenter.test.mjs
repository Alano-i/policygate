import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { countdown, isSafeDeviceIconUrl, routeBadge, validDeviceIP, visibleDevices } from "../src/utils/deviceCenter.ts";
import { buildRouteUrl, parseRoute } from "../src/utils/router.ts";

test("route URLs retain device filters through history", () => {
  assert.deepEqual(parseRoute("/devices").route, { tab: "devices" });
  for (const q of ["192.168.1.50", "2001:db8::1"]) {
    const route = { tab: "connections", q };
    const url = new URL(buildRouteUrl(route), "https://example.test");
    assert.deepEqual(parseRoute(url.pathname, url.search).route, route);
  }
});

test("IP validation rejects wildcard and malformed CIDRs", () => {
  for (const ip of ["192.168.1.8", "10.0.0.1/32", "10.0.0.0/16", "::1", "2001:db8::1/128", "2001:db8::/64"]) {
    assert.equal(validDeviceIP(ip), true, ip);
  }
  for (const ip of ["", "0.0.0.0/0", "::/0", "::ffff:192.168.1.5/96", "10.0.0.1/33", "1.2.3.400", "10.0.0.01",
    "10.0.0.1/1/1", "2001:db8::/129", "2001::db8::", "10.0.0.1/", "name.test", "10.0.0.1/00"]) {
    assert.equal(validDeviceIP(ip), false, ip);
  }
});

test("countdown handles last seconds and expiry", () => {
  assert.equal(countdown(6120), "剩余 1h 42m");
  assert.equal(countdown(600), "剩余 10m");
  assert.equal(countdown(9), "剩余 9s");
  assert.equal(countdown(-1), "已到期");
});

test("boost takes precedence while fixed policy stays searchable", () => {
  const idle = { name: "A", ip: "192.168.1.50", connections: 0, upload: 0, download: 0 };
  const container = { name: "C", kind: "container", connections: 4, online: true, upload: 5, download: 4 };
  const boosted = { name: "B", online: true, connections: 2, mac: "aa:bb", vendor: "Example", download: 12, upload: 0,
    permanent_outbound: "fixed", boost: { target_outbound: "video" } };
  const all = [idle, container, boosted];
  assert.equal(routeBadge(idle).kind, "default");
  assert.equal(routeBadge(boosted).label, "临时 → video");
  assert.equal(routeBadge({ ...boosted, boost: undefined }).kind, "fixed");
  assert.deepEqual(visibleDevices(all, "all", "default", ""), [boosted, container, idle]);
  assert.deepEqual(visibleDevices(all, "container", "name", ""), [container]);
  assert.deepEqual(visibleDevices(all, "active", "connections", ""), [container, boosted]);
  assert.deepEqual(visibleDevices(all, "active", "traffic", ""), [boosted, container]);
  assert.deepEqual(visibleDevices(all, "all", "name", ""), [idle, boosted, container]);
  for (const q of ["AA:bb", "example", "VIDEO", "fixed"]) {
    assert.deepEqual(visibleDevices(all, "fixed", "default", q), [boosted]);
  }
  assert.deepEqual(visibleDevices(all, "boost", "default", "192.168"), []);
  assert.deepEqual(all, [idle, container, boosted]);
});

test("mobile device card uses semantic 3-row layout without 145px traffic clamp", () => {
  const css = fs.readFileSync(new URL("../src/pages/DevicesCenter.css", import.meta.url), "utf8");
  const tsx = fs.readFileSync(new URL("../src/pages/DevicesCenter.tsx", import.meta.url), "utf8");
  for (const cls of ["device-identity", "device-policy", "device-traffic", "device-actions"]) {
    assert.ok(tsx.includes(cls), `DevicesCenter.tsx missing ${cls}`);
    assert.ok(css.includes(`.${cls}`), `DevicesCenter.css missing .${cls}`);
  }
  assert.doesNotMatch(css, /:nth-child\(3\)|max-width:\s*145px/);
  assert.match(css, /@media\s*\(max-width:\s*520px\)[\s\S]*\.device-row\[data-boost="true"\]\s*\.device-policy/);
  assert.match(css, /@media\s*\(max-width:\s*520px\)[\s\S]*\.device-row\[data-boost="true"\]\s*\.device-actions/);
});

test("DeviceIcon defaults to frameless immersive style and DevicesCenter falls back cleanly on error", () => {
  const iconTsx = fs.readFileSync(new URL("../src/components/DeviceIcon.tsx", import.meta.url), "utf8");
  const pickerTsx = fs.readFileSync(new URL("../src/components/DeviceIconPickerModal.tsx", import.meta.url), "utf8");
  const indexCss = fs.readFileSync(new URL("../src/index.css", import.meta.url), "utf8");
  const centerCss = fs.readFileSync(new URL("../src/pages/DevicesCenter.css", import.meta.url), "utf8");
  const centerTsx = fs.readFileSync(new URL("../src/pages/DevicesCenter.tsx", import.meta.url), "utf8");

  assert.match(iconTsx, /framed\s*=\s*false/);
  // A failed image must flip the error state, not merely declare it.
  assert.match(iconTsx, /onError=\{\(\) => \{\s*setFailedUrl\(normalized\);\s*onError\?\.\(\);\s*\}\}/);
  assert.match(iconTsx, /fallback != null \? <>\{fallback\}<\/> : null/);
  assert.match(indexCss, /\.pg-device-icon\s*\{[\s\S]*background:\s*transparent/);
  assert.match(centerCss, /\.device-icon\.has-real-icon\s*\{[\s\S]*background:\s*transparent[\s\S]*border-color:\s*transparent/);
  assert.match(centerTsx, /has-real-icon/);
  assert.match(centerTsx, /<DeviceIcon\b[\s\S]*?onError=\{\(\) => \{\s*if \(candidateIconUrl\) setFailedIconUrl\(candidateIconUrl\);\s*\}\}/);
  assert.match(centerTsx, /failedIconUrl !== candidateIconUrl/);
  assert.match(centerTsx, /DeviceIconPickerModal/);
  assert.match(pickerTsx, /getDeviceIconCatalog/);
  assert.match(pickerTsx, /setDeviceIconOverride/);
  assert.match(pickerTsx, /deleteDeviceIconOverride/);
  assert.match(pickerTsx, /importDeviceIconUrl/);
  assert.match(pickerTsx, /uploadDeviceIcon/);
  assert.match(pickerTsx, /listCustomDeviceIcons/);

  for (const good of [
    "/api/devices/icon/4456",
    "/api/devices/icon/4456?engine=2",
    "/api/devices/icon/ui/1ec20a87-b6e0-74f4-6a7b-b85bd507200e",
    "/api/devices/icon/app/flaresolverr",
    "/api/devices/icon/app/adguard-home",
    "/api/devices/icon/custom/0123456789abcdef0123456789abcdef.png",
    "/api/devices/icon/custom/0123456789abcdef0123456789abcdef.webp",
    "/api/devices/icon/custom/0123456789abcdef0123456789abcdef.jpg",
    "/api/devices/icon/custom/0123456789abcdef0123456789abcdef.gif",
    "/api/devices/icon/custom/0123456789abcdef0123456789abcdef.ico",
    "/api/devices/icon/custom/0123456789abcdef0123456789abcdef.svg",
  ]) {
    assert.equal(isSafeDeviceIconUrl(good), true, good);
  }
  for (const bad of [
    "",
    "https://static.ui.com/fingerprint/0/4456_101x101.png",
    "javascript:alert(1)",
    "data:image/png;base64,abc",
    "/api/devices/icon/ui/INVALID-UUID",
    "/api/devices/icon/app/foo..bar",
    "/api/devices/icon/app/UpperCase",
    "/api/devices/icon/0",
    "/api/devices/icon/custom/0123456789abcdef0123456789abcdef.html",
    "/api/devices/icon/custom/0123456789ABCDEF0123456789ABCDEF.png",
    "/api/devices/icon/custom/short.png",
    "/api/devices/icon/custom/0123456789abcdef0123456789abcdef.png?x=1",
    "/api/devices/icon/custom/../0123456789abcdef0123456789abcdef.png",
  ]) {
    assert.equal(isSafeDeviceIconUrl(bad), false, bad);
  }
});

test("device icons next to a visible name are decorative for screen readers", () => {
  for (const file of ["pages/Connections", "pages/TrafficDashboard", "pages/DnsManager", "pages/DevicesCenter", "components/ConnectionInspectorDrawer"]) {
    const tsx = fs.readFileSync(new URL(`../src/${file}.tsx`, import.meta.url), "utf8");
    const icons = tsx.split(/<DeviceIcon\s/).slice(1);
    assert.ok(icons.length > 0, file);
    for (const icon of icons) assert.match(icon.slice(0, icon.indexOf("/>")), /\balt=""/, file);
  }
  // In the picker, only an imported icon has no visible name of its own.
  const picker = fs.readFileSync(new URL("../src/components/DeviceIconPickerModal.tsx", import.meta.url), "utf8");
  const alts = picker.split(/<DeviceIcon\s/).slice(1).map((icon) => icon.match(/\balt=(""|\{[^}]*\})/)?.[1]);
  assert.deepEqual(alts, ['""', "{item.file}", '""', '""']);
});

test("icon picker blocks actions while deleting and never shows another source's icons", () => {
  const picker = fs.readFileSync(new URL("../src/components/DeviceIconPickerModal.tsx", import.meta.url), "utf8");
  assert.match(picker, /const busyAction = [^;]*Boolean\(deletingFile\)/);
  assert.match(picker, /if \(!busyAction\) onClose\(\)/);
  // A delete that finishes after the modal moved to another device keeps that device's selection.
  assert.match(picker, /openSeq\.current\+\+;\s*if \(!device\) return;/);
  const remove = picker.slice(picker.indexOf("async function handleDeleteCustom"), picker.indexOf("async function handleSave"));
  assert.match(remove, /const seq = openSeq\.current;[\s\S]*await api\.deleteCustomDeviceIcon/);
  assert.match(remove, /if \(seq === openSeq\.current\) \{\s*setSelectedUrl\(/);
  assert.match(remove, /if \(seq === openSeq\.current\) \{\s*setError\(/);
  // Displayed items belong to the tab they were requested for.
  assert.match(picker, /setCatalog\(res\);\s*setCatalogSource\(tab\);/);
  assert.match(picker, /const items = catalogSource === tab \? /);
  assert.match(picker, /catalogPending && items\.length === 0/);
});

test("icon override targets require the identifying fields of their kind", () => {
  const types = fs.readFileSync(new URL("../src/types/index.ts", import.meta.url), "utf8");
  assert.match(types, /DeviceIconOverrideTarget =\s*\| \{ kind: "device"; ip: string \}\s*\| \{ kind: "container"; container_host: string; container_name: string \};/);
});
