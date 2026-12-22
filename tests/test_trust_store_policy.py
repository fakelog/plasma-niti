"""Exercise the packaged Trust Store name policy without system accounts or activation."""
import os
import select
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]


def lines(text, comments):
    text = text.replace("\r\n", "\n")
    if "\r" in text or "\0" in text:
        raise ValueError("invalid line separator")
    for raw in text.split("\n"):
        line = raw.strip(" \t")
        if line and not line.startswith(comments):
            if "\\" in line:
                raise ValueError("unsupported escape or continuation")
            yield line


def records(text):
    for line in lines(text, "#"):
        yield shlex.split(line)


def sections(text):
    # Accept the package's single-line subset, not INI defaults, interpolation
    # or last-value-wins parsing of repeated systemd capability/path lists.
    result = {}
    section = None
    for line in lines(text, ("#", ";")):
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1]
            if name in result:
                raise ValueError("duplicate section")
            section = result[name] = {}
        else:
            key, sep, value = line.partition("=")
            key = key.strip(" \t")
            if section is None or not sep or not key or key in section:
                raise ValueError("invalid or repeated service directive")
            section[key] = value.strip(" \t")
    return result

NAME = "org.niti.TrustStore1"
EXECUTOR = "niti-trust"
DAEMON = "niti"


class TrustStorePolicy(unittest.TestCase):
    def test_activation_uses_a_separate_locked_executor(self):
        activation = sections((ROOT / f"dbus/{NAME}.service").read_text())["D-BUS Service"]
        self.assertEqual(activation["Name"], NAME)
        self.assertEqual(activation["Exec"], "/bin/false")
        self.assertEqual(activation["User"], EXECUTOR)
        self.assertEqual(activation["SystemdService"], "niti-trust-store.service")
        unit = sections((ROOT / "systemd" / activation["SystemdService"]).read_text())["Service"]
        self.assertEqual(unit["Type"], "dbus")
        self.assertEqual(unit["BusName"], NAME)
        self.assertEqual(unit["User"], EXECUTOR)
        self.assertEqual(unit["Group"], EXECUTOR)
        self.assertEqual(unit["ExecStart"], "/usr/lib/niti/niti-trust-store")
        daemon = sections((ROOT / "systemd/niti-daemon.service").read_text())["Service"]
        self.assertEqual(daemon["User"], DAEMON)
        users = records((ROOT / "systemd/niti.conf").read_text())
        self.assertCountEqual([entry[:3] for entry in users if entry[1] in (DAEMON, EXECUTOR)],
                              [["u!", DAEMON, "-"], ["u!", EXECUTOR, "-"]])

    def test_only_executor_can_own_trust_store_name(self):
        policy = ET.parse(ROOT / f"dbus/{NAME}.conf").getroot()
        roles = {rule.attrib["user"] for rule in policy if "user" in rule.attrib}
        for role in [*sorted(roles | {EXECUTOR, DAEMON}), None]:
            with self.subTest(role=role):
                with tempfile.TemporaryDirectory(prefix="niti-owner-") as folder:
                    self.check_owner(role, Path(folder))

    def check_owner(self, role, root):
        address = f"unix:path={root / 'bus'}"
        config = ET.fromstring("""<busconfig>
            <type>session</type>
            <auth>EXTERNAL</auth>
            <policy context="default">
                <allow user="*"/>
                <allow send_destination="org.freedesktop.DBus"/>
                <allow receive_sender="*"/>
                <deny own="*"/>
            </policy>
        </busconfig>""")
        ET.SubElement(config, "listen").text = address
        policy = ET.parse(ROOT / f"dbus/{NAME}.conf").getroot()
        uid = os.getuid()
        # dbus-daemon ignores rules for unknown accounts. Only substitute identities in the copy.
        other = "root" if uid else "nobody"
        for rule in policy:
            self.assertEqual(rule.tag, "policy")
            if "user" in rule.attrib and rule.get("user") != "*":
                rule.set("user", str(uid) if role == rule.get("user") else other)
            config.append(rule)
        path = root / "bus.conf"
        ET.ElementTree(config).write(path, encoding="utf-8")
        env = dict(PATH=os.environ["PATH"], HOME=str(root), TMPDIR=str(root), LC_ALL="C",
                   DBUS_SYSTEM_BUS_ADDRESS=address, DBUS_SESSION_BUS_ADDRESS=address)
        with subprocess.Popen(
            ["dbus-daemon", f"--config-file={path}", "--nofork", "--print-address=1"],
            cwd=root, env=env, stdout=subprocess.PIPE, text=True,
        ) as bus:
            try:
                self.assertTrue(select.select([bus.stdout], [], [], 15)[0], "bus did not start")
                self.assertEqual(bus.stdout.readline().strip().partition(",guid=")[0], address)
                for name in (NAME, NAME + ".Other"):
                    result = subprocess.run(
                        ["dbus-send", f"--bus={address}", "--dest=org.freedesktop.DBus",
                         "--print-reply=literal", "/org/freedesktop/DBus",
                         "org.freedesktop.DBus.RequestName", f"string:{name}", "uint32:4"],
                        cwd=root, env=env, capture_output=True, text=True,
                    )
                    if role == EXECUTOR and name == NAME:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(result.stdout.strip(), "uint32 1")
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("org.freedesktop.DBus.Error.AccessDenied", result.stderr)
            finally:
                bus.terminate()
                bus.wait()
