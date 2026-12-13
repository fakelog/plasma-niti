#!/usr/bin/env python3
"""Run the personal panel with a private discovery double, then the broker harness."""

from contextlib import contextmanager
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent / "e2e" / "harness"))
import cases
import fixtures
from gi.repository import Gio, GLib


@contextmanager
def observed_calls(address):
    observer = Gio.DBusConnection.new_for_address_sync(
        address, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
        | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
    calls = []
    interface = "ru.medusa.sfera.Credentials1"

    def observe(connection, message, incoming, *unused):
        if (incoming and message.get_message_type() == Gio.DBusMessageType.METHOD_CALL
                and message.get_interface() == interface):
            calls.append((message.get_member(), message.get_destination()))
            return None
        return message

    def daemon(method, value=None):
        return observer.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus",
                                  "org.freedesktop.DBus", method,
                                  None if value is None else GLib.Variant("(s)", (value,)),
                                  None, Gio.DBusCallFlags.NONE, -1, None)

    token = observer.add_filter(observe, None)
    try:
        daemon("AddMatch", f"type='method_call',interface='{interface}',eavesdrop='true'")
        yield calls
        # Drain the observer after the panel and its separate import sender have exited.
        daemon("GetId")
    finally:
        observer.remove_filter(token)
        observer.close_sync(None)


def run(root, capabilities, panel, broker):
    harness = cases.Harness(root, broker)
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, harness.on_signal)
    try:
        harness.check_dependencies()
        harness.start()
        harness.stop_broker()
        env = cases.clean_env(root, "panel")
        env.update(DBUS_SESSION_BUS_ADDRESS=harness.address,
                   DBUS_SYSTEM_BUS_ADDRESS=harness.address,
                   SFERA_PERSONAL_TEST_DIR=root, QT_QPA_PLATFORM="offscreen")
        with observed_calls(harness.address) as calls:
            subprocess.run([capabilities], cwd=root, env=env, check=True)
        sensitive = ("BeginImport", "AuthorizeSecret", "FinishImport", "Cancel")
        import_calls = [(member, destination) for member, destination in calls
                        if member in sensitive]
        cases.require([member for member, _ in import_calls] ==
                      ["BeginImport", "AuthorizeSecret", "FinishImport"],
                      "unexpected sensitive request sequence in the capabilities lane")
        owners = {destination for _, destination in import_calls}
        cases.require(len(owners) == 1 and next(iter(owners)).startswith(":"),
                      "import sequence must reach a single unique owner")
        cases.require(any(member == "List" for member, _ in calls), "missing panel traffic")
        cases.require(all(member in ("GetCapabilities", "List", "Delete") for member, _ in calls
                          if member not in sensitive),
                      "unexpected sensitive request during dialog cancellation or owner change")

        harness.start_broker()
        identity = fixtures.make_keypair(root, "personal", "rsa")
        fixtures.make_empty_password_container(identity, root)
        env["SFERA_EXPECTED_ID"] = cases.credential_id(identity["der"])
        payload = b"personal panel detached signature fixture"
        Path(root, "payload.bin").write_bytes(payload)

        def exercise(name, action, decision, present):
            harness.auth.call("Reset")
            if action:
                harness.auth.call("SetDecision", action, decision)
            expected = {cases.IMPORT_ACTION: "BeginImport", cases.SIGN_ACTION: "Sign",
                        cases.DELETE_ACTION: "Delete", None: None}
            owner = harness.auth.bus.call_blocking(
                "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                "GetNameOwner", "s", (cases.sfera_client.SERVICE,))
            with observed_calls(harness.address) as calls:
                subprocess.run([panel, name], cwd=root, env=env, check=True)
            cases.require(("List", owner) in calls, f"{name}: no owner-bound listing")
            cases.require(all(destination == owner for _, destination in calls),
                          f"{name}: unpinned broker call")
            if name == "exportPublicCertificate":
                cases.require([member for member, _ in calls] == ["GetCapabilities", "List"],
                              "public export requested more than discovery and listing")
                exported = Path(root, "exported.pem").read_bytes()
                certificate = Path(identity["certificate"]).read_bytes()
                cases.require(exported.split() == certificate.split(),
                              "export is not solely the selected public PEM certificate")
            actions = [member for member, _ in calls if member in ("BeginImport", "Sign", "Delete")]
            cases.require(actions == ([expected[action]] if action else []),
                          f"{name}: unexpected broker request")
            checks = [entry["action_id"] for entry in harness.auth_calls()
                      if entry["method"] == "Describe"]
            cases.require(checks == ([action] if action else []), f"{name}: unexpected authorization")
            cases.require(harness.item_count() == int(present), f"{name}: unexpected store size")
            client = harness.client()
            try:
                cases.require(client.list() == ([identity["der"]] if present else []),
                              f"{name}: unexpected personal certificate list")
            finally:
                client.close()

        exercise("cancelImport", None, None, False)
        exercise("denyImport", cases.IMPORT_ACTION, "deny", False)
        exercise("importIdentity", cases.IMPORT_ACTION, "allow", True)
        harness.store.call("ClearCalls")
        exercise("reimportIdentity", cases.IMPORT_ACTION, "allow", True)
        writes = {"create_item", "set_secret", "delete"}
        cases.require(not any(writes.intersection(call) for call in harness.calls()),
                      "re-import attempted to change the stored identity")
        exercise("exportPublicCertificate", None, None, True)
        exercise("cancelDelete", None, None, True)
        exercise("denyDelete", cases.DELETE_ACTION, "deny", True)
        exercise("signFile", cases.SIGN_ACTION, "allow", True)
        signature = Path(root, "payload.bin.sig").read_bytes()
        verified, _ = fixtures.verify_signature(root, identity, payload, signature)
        cases.require(verified, "detached signature failed independent verification")
        exercise("deleteIdentity", cases.DELETE_ACTION, "allow", False)
    finally:
        harness.stop()


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: run-personal-client-test.py CAPABILITIES_TEST PANEL_TEST BROKER")
    binaries = []
    for arg in sys.argv[1:]:
        binary, problem = cases.checked_broker(arg, str(Path(__file__).resolve().parents[1]))
        if problem:
            raise SystemExit(problem)
        binaries.append(binary)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="sfera-personal-", dir="/tmp") as work:
        os.chdir(work)
        run(work, *binaries)
