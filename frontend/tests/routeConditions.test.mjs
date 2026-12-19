import { test } from "node:test";
import assert from "node:assert/strict";
import { applyConditions, conditionDraft, conditionLabels } from "../src/utils/routeConditions.ts";
import { getRouteRuleFingerprint } from "../src/utils/uiHelpers.ts";

test("conditions round-trip without losing domain rules or drag identity", () => {
  const base = { tag: "docs", domain: ["example.test"], to: "DIRECT" };
  const rule = applyConditions(base, {
    addresses: "192.0.2.10, 2001:db8::/32",
    ports: "443，6881-6889 80", protocols: ["quic"], network: "udp",
  });
  assert.deepEqual(rule.port, [443, 80]);
  assert.deepEqual(rule.port_range, ["6881:6889"]);
  assert.deepEqual(conditionLabels(rule), ["IP-CIDR", "PORT", "PROTOCOL", "UDP"]);
  assert.deepEqual(applyConditions(rule, conditionDraft(rule)), rule);
  assert.deepEqual(applyConditions(rule, conditionDraft()), base);
  assert.notEqual(getRouteRuleFingerprint(rule), getRouteRuleFingerprint({ ...rule, network: "tcp" }));
});

test("invalid or empty conditions cannot become a catch-all", () => {
  const apply = (patch) => applyConditions({ to: "REJECT" }, { ...conditionDraft(), ...patch });
  assert.throws(() => apply({}));
  assert.throws(() => apply({ network: "invalid" }));
  assert.throws(() => apply({ protocols: ["invalid"] }));
  for (const ports of ["0","65536","1:1","4-2","3.14","1:65536"]) assert.throws(() => apply({ ports }));
  for (const addresses of ["192.0.2.300","192.0.2.0/33","2001:db8::/129","::x","127.1"]) assert.throws(() => apply({ addresses }));
  assert.deepEqual(apply({ network: "tcp" }), { network: "tcp", to: "REJECT" });
});
