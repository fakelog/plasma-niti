import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const RULES = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "10-plasma-niti.rules"), "utf8");

const FAMILIES = ["org.freedesktop.network1.", "org.freedesktop.resolve1.",
  "org.freedesktop.iwd.", "org.freedesktop.NetworkManager."];
const FAMILY_PROBES = FAMILIES.map((p) => p + "fixture-operation");
const MANAGE = "org.freedesktop.systemd1.manage-units";
const UNITS = ["systemd-networkd.service", "systemd-resolved.service",
  "iwd.service", "NetworkManager.service", "strongswan.service"];
const NETD = "systemd-networkd.service";
const NO_GRANT = [
  ["org.niti.v1.connection.connect"], ["org.niti.v1.connection.disconnect"], ["org.niti.v1.connection.cancel"],
  ["org.niti.v1.profile.save"], ["org.niti.v1.profile.delete"], ["org.niti.v1.profile.connect"],
  ["org.niti.v1.profile.disconnect"], ["org.niti.v1.credential.import"], ["org.niti.v1.credential.delete"],
  ["org.niti.v1.credential.trust"], ["org.niti.v1.secret.authorize"], ["org.niti.v1.policy.set"],
  ["org.kde.niti.vpn"], ["org.kde.niti.vpn.read"], ["org.kde.niti.cert"], ["org.kde.niti.cert.read"],
  ["org.kde.niti.trust"], ["org.kde.niti.trust.read"],
  ["org.freedesktop.network1"], ["org.freedesktop.network1x.link"], ["org.freedesktop.iwd"],
  ["org.freedesktop.iwdx.agent"], ["org.freedesktop.resolve1"], ["org.freedesktop.resolve1x"],
  ["org.freedesktop.NetworkManager"], ["org.freedesktop.NetworkManagerX.settings"],
  ["org.freedesktop.UPower.Device"], ["org.freedesktop.Accounts.User"], ["net.connman.iwd.agent"],
  ["org.example.test"],
  [MANAGE, "dbus.service"], [MANAGE, "niti-daemon.service"], [MANAGE, "systemd-networkd-wait-online.service"],
  [MANAGE, "systemd-networkd.service "], [MANAGE, "Systemd-networkd.service"], [MANAGE, undefined],
  ["org.freedesktop.systemd1.get-unit", NETD],
];

const polkit = { Result: { YES: "YES", NO: "NO", NOT_HANDLED: "NOT_HANDLED" } };
const rules = [];
polkit.addRule = (fn) => rules.push(fn);
vm.runInNewContext(RULES, { polkit });

const evaluate = (groups, id, unit) => {
  const action = { id, lookup(k) { return k === "unit" ? unit : undefined; } };
  const subject = { isInGroup(g) { return groups.includes(g); } };
  for (const rule of rules) {
    const r = rule(action, subject);
    if (r !== polkit.Result.NOT_HANDLED) return r;
  }
  return polkit.Result.NOT_HANDLED;
};

test("ordinary users get NOT_HANDLED for suffixed family probes, all five documented units and every negative case", () => {
  const cases = FAMILY_PROBES.map((id) => [id]).concat(UNITS.map((u) => [MANAGE, u]), NO_GRANT);
  for (const [id, unit] of cases) assert.equal(evaluate([], id, unit), polkit.Result.NOT_HANDLED, [id, unit]);
});

test("wheel/sudo members: only the required manage-units grant is pinned; documented families and transitional units may narrow, nothing else grants", () => {
  for (const groups of [["wheel"], ["sudo"], ["wheel", "sudo"]]) {
    assert.equal(evaluate(groups, MANAGE, NETD), polkit.Result.YES);
    for (const id of FAMILY_PROBES) {
      const r = evaluate(groups, id, undefined);
      assert.ok(r === polkit.Result.YES || r === polkit.Result.NOT_HANDLED, [id, r]);
    }
    for (const u of UNITS) {
      const r = evaluate(groups, MANAGE, u);
      assert.ok(r === polkit.Result.YES || r === polkit.Result.NOT_HANDLED, u);
    }
    for (const [id, unit] of NO_GRANT) assert.equal(evaluate(groups, id, unit), polkit.Result.NOT_HANDLED, [id, unit]);
  }
});
