import os
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET

import dbus


POLICIES = Path(__file__).resolve().parents[1] / "dbus"
DRIVER = "org.freedesktop.DBus"
OTHER = "org.example.Other"
METHODS = {
    "TrustLauncher1": {"TrustLauncher1": ("Ready", "Launch")},
    "UserSecret1": {
        "UserSecret1": ("Open",),
        "UserWifi1": ("Prepare", "AwaitInput", "Run", "Save", "Discard", "Cancel", "RevokeInput"),
    },
}


@contextmanager
def echo(env, name):
    with subprocess.Popen(["dbus-test-tool", "echo", f"--name={name}"], env=env) as process:
        try:
            subprocess.run(["gdbus", "wait", "--session", "--timeout=5", name],
                           env=env, check=True)
            yield
        finally:
            process.terminate()


def config(root, services, authorized):
    tree = ET.fromstring(f"""<busconfig>
      <type>session</type>
      <listen>unix:path={root}/bus</listen>
      <policy context="default">
        <allow user="*"/>
        <allow receive_sender="*"/>
        <allow send_requested_reply="true" send_type="method_return"/>
        <allow send_requested_reply="true" send_type="error"/>
        <deny own="*"/>
        <allow own="{OTHER}"/>
        <deny send_type="method_call"/>
        <allow send_destination="{DRIVER}"/>
        <allow send_destination="{OTHER}" send_interface="{OTHER}"/>
        <allow send_path="/org/niti/TrustLauncher1" send_type="method_call"/>
        <allow send_path="/org/niti/UserSecret1" send_type="method_call"/>
        <allow send_path="/org/niti/UserWifi1" send_type="method_call"/>
      </policy>
    </busconfig>""")
    for service in services:
        for rule in ET.parse(POLICIES / f"org.niti.{service}.conf").getroot():
            if rule.get("user") == "niti":
                rule.set("user", str(os.getuid()) if authorized else "root")
            tree.append(rule)
    ET.ElementTree(tree).write(root / "bus.conf", encoding="utf-8")


class SessionBusPolicy(unittest.TestCase):
    def test_broker_preserves_unrelated_calls_and_scopes_session_methods(self):
        self.assertNotEqual(os.getuid(), 0)
        fixture = Path(tempfile.gettempdir()) / "journal"
        self.assertTrue(fixture.samefile("/run/systemd/journal"))
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as journal:
            address = str(fixture / "socket")
            journal.bind(address)
            self.addCleanup((fixture / "socket").unlink)
            # The broker blocks if denials fill the journal's datagram queue.
            messages = []
            reader = threading.Thread(target=messages.extend,
                                      args=(iter(lambda: journal.recv(65536), b""),))
            reader.start()
            try:
                self.check_policies(broker=True)
            finally:
                journal.sendto(b"", address)
                reader.join()
            self.assertNotIn(b"Unknown attribute", b"".join(messages))

    def test_daemon_scopes_session_methods(self):
        self.assertNotEqual(os.getuid(), 0)
        self.check_policies(broker=False)

    def check_policies(self, broker):
        for services in (("TrustLauncher1",), ("UserSecret1",), tuple(METHODS)):
            for authorized in (False, True):
                with self.subTest(services=services, authorized=authorized):
                    self.check_bus(services, authorized, broker)

    def check_bus(self, services, authorized, broker):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config(root, services, authorized)
            address = f"unix:path={root}/bus"
            env = dict(PATH=os.environ["PATH"], LC_ALL="C", HOME=str(root),
                       XDG_RUNTIME_DIR=str(root), DBUS_SESSION_BUS_ADDRESS=address,
                       DBUS_SYSTEM_BUS_ADDRESS=f"unix:path={root}/absent")
            command = [
                "systemd-socket-activate", "-l", str(root / "bus"),
                "-E", "DBUS_SESSION_BUS_ADDRESS", "-E", "DBUS_SYSTEM_BUS_ADDRESS",
                "-E", "XDG_RUNTIME_DIR", "dbus-broker-launch", "--scope", "user",
                "--config-file", str(root / "bus.conf"),
            ]
            if not broker:
                command = ["dbus-daemon", "--nofork", "--print-address=2",
                           f"--config-file={root}/bus.conf"]
            with subprocess.Popen(command, env=env, stderr=subprocess.PIPE) as launcher:
                try:
                    self.assertTrue(select.select([launcher.stderr], [], [], 10)[0])
                    first = launcher.stderr.readline()
                    self.assertIn(b"Listening on" if broker else address.encode(), first, first)
                    with ExitStack() as peers:
                        client = peers.enter_context(closing(dbus.bus.BusConnection(address)))
                        owners = {}
                        for service in (OTHER, *services):
                            name = OTHER if service == OTHER else f"org.niti.{service}.u{os.getuid()}"
                            peers.enter_context(echo(env, name))
                            owners[service] = client.get_name_owner(name)
                        self.check_calls(client, owners, authorized)
                        config(root, services, not authorized)
                        client.call_blocking(DRIVER, "/org/freedesktop/DBus", DRIVER,
                                             "ReloadConfig", "", (), timeout=5)
                        self.check_calls(client, owners, not authorized)
                finally:
                    launcher.terminate()
                    log = launcher.communicate()[1]
                    self.assertNotIn(b"Unknown attribute", log)

    def check_calls(self, client, owners, authorized):
        self.assertIn(OTHER, client.list_names())
        client.call_blocking(owners[OTHER], "/org/example/Other", OTHER, "Check", "", (), timeout=5)
        for service, owner in owners.items():
            if service == OTHER:
                continue
            for interface, methods in METHODS[service].items():
                path = f"/org/niti/{interface}"
                api = f"org.niti.{interface}"
                for member in methods:
                    if authorized:
                        client.call_blocking(owner, path, api, member, "", (), timeout=5)
                    else:
                        self.denied(client, owner, path, api, member)
                    self.denied(client, owner, path, OTHER, member)
                    self.denied(client, owners[OTHER], "/org/example/Other", api, member)
                self.denied(client, owner, path, api, "Unrelated")

    def denied(self, client, owner, path, interface, member):
        with self.assertRaises(dbus.DBusException) as error:
            client.call_blocking(owner, path, interface, member, "", (), timeout=5)
        self.assertEqual(error.exception.get_dbus_name(), DRIVER + ".Error.AccessDenied")
