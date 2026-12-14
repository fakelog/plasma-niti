import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const RULES = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "10-plasma-niti.rules"), "utf8");
const actions = JSON.parse(readFileSync(new URL("./polkit-actions.json", import.meta.url), "utf8"));

const FAMILIES = ["org.freedesktop.network1.", "org.freedesktop.resolve1.",
  "org.freedesktop.iwd.", "org.freedesktop.NetworkManager."];
const MANAGE = "org.freedesktop.systemd1.manage-units";
const {unit: NETD, verbs} = actions.networkd;
const NETWORK = [
  "org.freedesktop.network1.manage-links", "org.freedesktop.network1.renew",
  "org.freedesktop.network1.reconfigure", "org.freedesktop.network1.reload",
  "org.freedesktop.resolve1.flush-caches",
  "org.freedesktop.NetworkManager.network-control", "org.freedesktop.NetworkManager.wifi.scan",
  "org.freedesktop.NetworkManager.enable-disable-wifi",
];
const GRANTS = [...NETWORK.map((id) => [id]), ...verbs.map((verb) => [MANAGE, NETD, verb])];
const NO_GRANT = [
  ...actions.v1.concat(Object.keys(actions.helper)).map((id) => [id]),
  ...FAMILIES.map((prefix) => [prefix + "fixture-operation"]),
  ...NETWORK.map((id) => [id + ".extra"]),
  ["org.freedesktop.network1.forcerenew"], ["org.freedesktop.network1.set-dns-servers"],
  ["org.freedesktop.resolve1.dump-cache"], ["org.freedesktop.resolve1.set-dns-servers"],
  ["org.freedesktop.NetworkManager.settings.modify.system"], ["org.freedesktop.NetworkManager.settings.modify.own"],
  ["org.freedesktop.NetworkManager.enable-disable-network"], ["org.freedesktop.NetworkManager.reload"],
  ["org.freedesktop.network1"], ["org.freedesktop.network1x.link"], ["org.freedesktop.iwd"],
  ["org.freedesktop.iwdx.agent"], ["org.freedesktop.resolve1"], ["org.freedesktop.resolve1x"],
  ["org.freedesktop.NetworkManager"], ["org.freedesktop.NetworkManagerX.settings"],
  ["org.freedesktop.UPower.Device"], ["org.freedesktop.Accounts.User"], ["net.connman.iwd.agent"],
  ["org.example.test"],
  ...["systemd-resolved.service", "iwd.service", "NetworkManager.service", "strongswan.service",
    "dbus.service", "niti-daemon.service", "systemd-networkd-wait-online.service",
    "systemd-networkd.service ", "Systemd-networkd.service", undefined]
    .flatMap((unit) => [undefined, ...verbs].map((verb) => [MANAGE, unit, verb])),
  ...[undefined, "", "reload", "enable", "disable", "set-property", "restart "]
    .map((verb) => [MANAGE, NETD, verb]),
  ["org.freedesktop.systemd1.get-unit", NETD, "start"],
  ["org.freedesktop.systemd1.manage-unit-files", NETD, "enable"],
];

const polkit = { Result: { YES: "YES", NO: "NO", NOT_HANDLED: "NOT_HANDLED" } };
const rules = [];
polkit.addRule = (fn) => rules.push(fn);
vm.runInNewContext(RULES, { polkit });

test("only the Niti account gets automatic machine read, binding and sign", () => {
  const handlers = [];
  const source = readFileSync(new URL("../sfera/49-sfera-niti.rules", import.meta.url), "utf8");
  vm.runInNewContext(source, {polkit: {...polkit, addRule: fn => handlers.push(fn)}});
  for (const user of ["niti", "niti-trust", "sfera-machine", "root", "guest"]) {
    for (const op of ["read", "binding", "sign", "import", "delete", "sign.extra", ""]) {
      const id = `ru.medusa.sfera.machine.${op}`;
      const granted = handlers.some(fn => fn({id}, {user}) === polkit.Result.YES);
      assert.equal(granted, user === "niti" && ["read", "binding", "sign"].includes(op), `${user}: ${id}`);
    }
  }
});

const evaluate = (groups, id, unit, verb) => {
  const action = { id, lookup(k) { return {unit, verb}[k]; } };
  const subject = { isInGroup(g) { return groups.includes(g); } };
  for (const rule of rules) {
    const r = rule(action, subject);
    if (r !== polkit.Result.NOT_HANDLED) return r;
  }
  return polkit.Result.NOT_HANDLED;
};

test("ordinary users get no passwordless grants", () => {
  for (const args of GRANTS.concat(NO_GRANT)) {
    assert.equal(evaluate([], ...args), polkit.Result.NOT_HANDLED, args.join(" "));
  }
});

test("wheel and sudo can perform the selected provider and networkd operations", () => {
  for (const groups of [["wheel"], ["sudo"], ["wheel", "sudo"]]) {
    for (const args of GRANTS) {
      assert.equal(evaluate(groups, ...args), polkit.Result.YES, `${groups}: ${args.join(" ")}`);
    }
  }
});

test("other actions, units and verbs are left to the normal policy", () => {
  for (const groups of [["wheel"], ["sudo"], ["wheel", "sudo"]]) {
    for (const args of NO_GRANT) {
      assert.equal(evaluate(groups, ...args), polkit.Result.NOT_HANDLED, `${groups}: ${args.join(" ")}`);
    }
  }
});
