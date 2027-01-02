import test from "node:test";
import assert from "node:assert/strict";
import { eventNames, eventOrder, notificationPayload, guardBadge, validateGuard } from "../src/utils/automation.ts";

test("notification settings omit preserved credentials, respect explicit clearing and never send masks", () => {
  const config = {
    telegram: { enabled: true, chat_id: "42", bot_token_set: true, bot_token_masked: "••••", bot_token: " ", use_proxy: true },
    feishu: { enabled: true, clear_secret: true, secret: "old", webhook_url_set: true },
    bark: { enabled: false, device_key: " new ", group: "custom" },
    webhook: { enabled: false, clear_url: true, auth_header: "", auth_header_masked: "••••" },
    events: { gateway_health: false }, cooldown_minutes: 42,
  };
  assert.deepEqual(notificationPayload(config), {
    telegram: { enabled: true, chat_id: "42", api_base: "", use_proxy: true },
    feishu: { enabled: true, clear_secret: true },
    bark: { enabled: false, device_key: "new", group: "custom", server_url: "" },
    webhook: { enabled: false, clear_url: true },
    events: { gateway_health: false }, cooldown_minutes: 42,
  });
});

test("guard percentages accept a zero reset and enforce both threshold orders", () => {
  const rule = { name: "demo", vps_id: "id", warn_percent: 99, offload_percent: 100, restore_percent: 0,
    actions: [{ group: "video", offload_to: "backup" }] };
  assert.equal(validateGuard(rule), "");
  for (const change of [{ warn_percent: 0 }, { offload_percent: 99 }, { restore_percent: 100 }, { restore_percent: -1 },
    { warn_percent: 80.5 }, { offload_percent: 101 }, { vps_id: "" }, { name: " " }, { actions: [] },
    { actions: [{ group: "video", offload_to: "" }] }, { actions: [...rule.actions, ...rule.actions] }]) {
    assert.ok(validateGuard({ ...rule, ...change }));
  }
  const groups = { video: { all: ["backup", "original"] } };
  assert.equal(validateGuard(rule, groups), "");
  assert.ok(validateGuard(rule, {}));
  assert.ok(validateGuard({ ...rule, actions: [{ ...rule.actions[0], restore_to: "absent" }] }, groups));
});

test("guard badges distinguish offload, disabled, pending and normal states", () => {
  assert.equal(guardBadge({ enabled: false, state: "normal" }).label, "已停用");
  assert.equal(guardBadge({ enabled: true, state: "normal" }).label, "监控中");
  assert.equal(guardBadge({ enabled: true, state: "offloaded" }).label, "已降级护航");
  assert.equal(guardBadge({ enabled: true, pending: true }).label, "切换未完成");
});

test("notification event catalog includes sysupdate_succeeded and sysupdate_rolled_back", () => {
  for (const key of ["sysupdate_succeeded", "sysupdate_rolled_back"]) {
    assert.ok(eventOrder.includes(key), `eventOrder missing ${key}`);
    assert.ok(typeof eventNames[key] === "string" && eventNames[key].length > 0, `eventNames missing label for ${key}`);
  }
  const payload = notificationPayload({
    telegram: { enabled: false },
    feishu: { enabled: false },
    bark: { enabled: false },
    webhook: { enabled: false },
    events: { sysupdate_succeeded: false, sysupdate_rolled_back: true },
    cooldown_minutes: 30,
  });
  assert.deepEqual(payload.events, { sysupdate_succeeded: false, sysupdate_rolled_back: true });
});
