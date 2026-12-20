"""Stage package() with stub build outputs and exercise its machine policy on private buses.

Broker-name replacement tests routing. Daemon-name continuity belongs to machine_wifi.rs.
"""
import configparser
import ctypes
import os
import re
import select
import subprocess
import tempfile
import unittest
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
BROKER = "org.niti.MachineSecret1"
WIFI = "org.niti.MachineWifi1"
SECRET_PATH = "/org/niti/MachineSecret1"
WIFI_PATH = "/org/niti/MachineWifi1"
POLICY = f"usr/share/dbus-1/system.d/{BROKER}.conf"
METHODS = (
    (WIFI_PATH, WIFI, "Prepare", "prepared"),
    (WIFI_PATH, WIFI, "Cancel", "cancelled"),
    (SECRET_PATH, BROKER, "Apply", "applied"),
)
ACCESS_DENIED = "org.freedesktop.DBus.Error.AccessDenied"

# Credential file names are never shipped in any package tree (the broker reads
# them only from the supervisor-supplied CREDENTIALS_DIRECTORY).
CREDENTIAL_NAME = re.compile(
    r"^(niti\.(wifi-psk|wifi-eap|vpn-eap)\.[0-9a-f]{64}|machine-wifi\.conf)$"
)

try:
    import dbus.service
    from dbus.mainloop.glib import DBusGMainLoop
    glib = ctypes.CDLL("libglib-2.0.so.0")
    glib.g_main_context_iteration.argtypes = [ctypes.c_void_p, ctypes.c_int]
    glib.g_main_context_iteration.restype = ctypes.c_int
except (ImportError, OSError) as exc:
    BUS_IMPORT_ERROR = str(exc)
else:
    BUS_IMPORT_ERROR = None


def export_broker(conn, received, stack):
    def record(message, reply):
        received.append((conn.get_unique_name(), message.get_sender(), message.get_path(),
                         message.get_interface(), message.get_member()))
        return reply

    class Wifi(dbus.service.Object):
        @dbus.service.method(WIFI, in_signature="", out_signature="s", message_keyword="message")
        def Prepare(self, message=None):
            return record(message, "prepared")

        @dbus.service.method(WIFI, in_signature="", out_signature="s", message_keyword="message")
        def Cancel(self, message=None):
            return record(message, "cancelled")

    class Secret(dbus.service.Object):
        @dbus.service.method(BROKER, in_signature="", out_signature="s", message_keyword="message")
        def Apply(self, message=None):
            return record(message, "applied")

    stack.callback(Wifi(conn, WIFI_PATH).remove_from_connection)
    stack.callback(Secret(conn, SECRET_PATH).remove_from_connection)


def call_method(client, destination, path, interface, member):
    result = []

    def finish(*args):
        result.append(args)

    client.call_async(destination, path, interface, member, "", (), finish, finish, timeout=15)
    while not result:
        glib.g_main_context_iteration(None, True)
    reply, = result[0]
    if isinstance(reply, dbus.DBusException):
        raise reply
    return reply


def parse_unit(path: Path) -> dict[str, str]:
    config = configparser.ConfigParser(interpolation=None, strict=False)
    config.optionxform = str
    config.read(path)
    return config["Service"]


def stage_machine_artifacts(work: Path, stage: Path) -> list[str]:
    srcdir = work / "src"
    source = srcdir / "plasma-niti"
    source.mkdir(parents=True)
    for name in ("systemd", "dbus", "polkit", "package", "sfera", "10-plasma-niti.rules", "LICENSE"):
        (source / name).symlink_to(ROOT / name)
    env = dict(PATH=os.environ["PATH"], HOME=str(work), TMPDIR=str(work), LC_ALL="C",
               srcdir=str(srcdir), pkgdir=str(stage))
    binaries = subprocess.check_output(
        ["bash", "-ec", r'source ./PKGBUILD; printf "%s\n" "${binaries[@]}"'],
        cwd=ROOT, text=True, env=env,
    ).splitlines()
    release = srcdir / "target/release"
    release.mkdir(parents=True)
    for binary in binaries:
        (release / binary).write_text(binary)
    kcm = source / "kcm"
    kcm.mkdir()
    (kcm / "kcm_networkmanagement.desktop").symlink_to(ROOT / "kcm" / "kcm_networkmanagement.desktop")
    (kcm / "kcm_networkmanagement.so").touch()
    qml = srcdir / "org.niti.qml/qml/org/niti/qml"
    qml.mkdir(parents=True)
    for output in ("libnitiqmlplugin.so", "qmldir", "plugins.qmltypes"):
        (qml / output).touch()
    sfera = srcdir / "sfera-build"
    sfera.mkdir()
    for output in ("client.moc", "moc_broker.cpp", "moc_machine_service.cpp",
                   "kcm_sfera.so", "sfera-broker", "sfera-machine-certificates"):
        (sfera / output).touch()
    subprocess.run(
        ["bash", "-ec", 'umask 022; source "$1"; package', "bash", ROOT / "PKGBUILD"],
        cwd=srcdir, check=True, env=env,
    )
    return binaries


class MachinePackage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory(prefix="machine-stage-", dir="/tmp")
        cls.addClassCleanup(work.cleanup)
        cls.stage = Path(work.name) / "arch"
        cls.binaries = stage_machine_artifacts(Path(work.name), cls.stage)
        cls.paths = {str(p.relative_to(cls.stage)): p for p in cls.stage.rglob("*")}
        cls.files = {name: path for name, path in cls.paths.items() if path.is_file()}

    def test_binary_is_staged_executable_and_matches_pkgbuild_list(self):
        self.assertIn("niti-machine-secret", self.binaries)
        self.assertIn("niti-network", self.binaries)
        for binary in self.binaries:
            path = f"usr/lib/niti/{binary}"
            self.assertIn(path, self.files)
            self.assertEqual(self.files[path].read_bytes(), binary.encode())
            self.assertEqual(self.files[path].stat().st_mode & 0o7777, 0o755, path)

    def test_pkgbuild_installs_machine_secret_artifacts(self):
        recipe = (ROOT / "PKGBUILD").read_text()
        self.assertIn("niti-machine-secret", recipe)
        self.assertIn('systemd/niti-secret.service', recipe)
        self.assertIn('systemd/niti-secret.conf', recipe)
        self.assertIn('dbus/org.niti.MachineSecret1.conf', recipe)
        self.assertIn('dbus/org.niti.MachineSecret1.service', recipe)

    def test_systemd_unit(self):
        unit = "usr/lib/systemd/system/niti-secret.service"
        self.assertIn(unit, self.files)
        self.assertEqual(self.files[unit].read_bytes(), (ROOT / "systemd/niti-secret.service").read_bytes())
        service = parse_unit(self.stage / unit)
        self.assertEqual(service["Type"], "dbus")
        self.assertEqual(service["BusName"], "org.niti.MachineSecret1")
        self.assertEqual(service["User"], "niti-secret")
        self.assertEqual(service["Group"], "niti-secret")
        self.assertEqual(service["ExecStart"], "/usr/lib/niti/niti-machine-secret")
        self.assertEqual(service["StateDirectory"], "niti-secret/credentials")
        self.assertEqual(service["StateDirectoryMode"], "0700")
        self.assertEqual(service["NoNewPrivileges"], "yes")
        # The credentials descriptor comes from the supervisor; the unit does
        # not fake the CREDENTIALS_DIRECTORY variable and declares no
        # credential-import directive (Phase 1 fail-closed boundary).
        self.assertNotIn("Environment", service)
        self.assertNotIn("LoadCredential", service)
        self.assertNotIn("ImportCredential", service)
        self.assertNotIn("SetCredential", service)
        self.assertIn("PrivateTmp", service)
        self.assertIn("ProtectHome", service)
        self.assertIn("ProtectSystem", service)
        self.assertIn("RestrictAddressFamilies", service)

    def test_sysusers_record(self):
        sysusers = "usr/lib/sysusers.d/niti-secret.conf"
        self.assertIn(sysusers, self.files)
        self.assertEqual(self.files[sysusers].read_bytes(), (ROOT / "systemd/niti-secret.conf").read_bytes())
        lines = [line for line in (self.stage / sysusers).read_text().splitlines() if line.strip()]
        self.assertEqual(lines, ['u! niti-secret - "Niti machine secret broker"'])

    def test_dbus_policy_deny_by_default_with_exact_methods(self):
        self.assertIn(POLICY, self.files)
        self.assertEqual(self.files[POLICY].read_bytes(), (ROOT / f"dbus/{BROKER}.conf").read_bytes())
        root = ET.parse(self.files[POLICY]).getroot()
        self.assertEqual((root.tag, root.attrib), ("busconfig", {}))
        self.assertFalse("".join(root.itertext()).strip())
        expected = {
            ("user", "niti-secret"): [("allow", {"own": BROKER})],
            ("user", "niti"): [
                ("allow", dict(send_destination=BROKER, send_path=path, send_interface=interface,
                               send_member=member, send_type="method_call"))
                for path, interface, member, _ in METHODS
            ],
            ("context", "default"): [("deny", {"own": BROKER}), ("deny", {"send_destination": BROKER})],
        }
        for policy in root:
            self.assertEqual(policy.tag, "policy")
            self.assertEqual(len(policy.attrib), 1)
            subject, = policy.items()
            self.assertIn(subject, expected)
            self.assertCountEqual([(rule.tag, rule.attrib) for rule in policy], expected.pop(subject))
            for rule in policy:
                self.assertEqual(len(rule), 0)
        self.assertEqual(expected, {})

    def test_dbus_activation_service_stub(self):
        activation = "usr/share/dbus-1/system-services/org.niti.MachineSecret1.service"
        self.assertIn(activation, self.files)
        self.assertEqual(self.files[activation].read_bytes(), (ROOT / "dbus/org.niti.MachineSecret1.service").read_bytes())
        config = configparser.ConfigParser(interpolation=None)
        config.optionxform = str
        config.read(self.stage / activation)
        service = config["D-BUS Service"]
        self.assertEqual(service["Name"], "org.niti.MachineSecret1")
        self.assertEqual(service["Exec"], "/bin/false")
        self.assertEqual(service["User"], "niti-secret")
        self.assertEqual(service["SystemdService"], "niti-secret.service")

    @contextmanager
    def private_bus(self, *roles):
        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="machine-bus-", dir="/tmp")))
            address = f"unix:path={root / 'bus'}"
            config = ET.fromstring("""<busconfig>
                <type>session</type>
                <auth>EXTERNAL</auth>
                <policy context="default">
                    <allow user="*"/>
                    <allow send_destination="org.freedesktop.DBus"/>
                    <allow send_type="method_return" send_requested_reply="true"/>
                    <allow send_type="error" send_requested_reply="true"/>
                    <allow receive_sender="*"/>
                    <deny own="*"/>
                </policy>
            </busconfig>""")
            ET.SubElement(config, "listen").text = address
            uid = os.getuid()
            for policy in ET.parse(self.files[POLICY]).getroot():
                self.assertEqual(policy.tag, "policy")
                user = policy.get("user")
                if user not in (None, "*"):
                    policy.set("user", str(uid if user in roles else uid + 1))
                config.append(policy)
            path = root / "bus.conf"
            ET.ElementTree(config).write(path, encoding="utf-8")
            env = dict(PATH=os.environ["PATH"], HOME=str(root), TMPDIR=str(root), LC_ALL="C",
                       DBUS_SYSTEM_BUS_ADDRESS=address, DBUS_SESSION_BUS_ADDRESS=address)
            bus = stack.enter_context(subprocess.Popen(
                ["dbus-daemon", f"--config-file={path}", "--nofork", "--print-address=1"],
                cwd=root, env=env, stdout=subprocess.PIPE, text=True,
            ))
            stack.callback(bus.terminate)
            self.assertTrue(select.select([bus.stdout], [], [], 15)[0], "private bus did not start")
            self.assertEqual(bus.stdout.readline().strip().partition(",guid=")[0], address)

            def connect(received=None):
                conn = stack.enter_context(closing(dbus.bus.BusConnection(address, mainloop=DBusGMainLoop())))
                if received is not None:
                    export_broker(conn, received, stack)
                return conn

            yield connect

    def assert_access_denied(self, operation, *args):
        with self.assertRaises(dbus.DBusException, msg=str(args)) as error:
            operation(*args)
        self.assertEqual(error.exception.get_dbus_name(), ACCESS_DENIED, args)

    def test_private_bus_dispatch_policy_and_live_owner_replacement(self):
        self.assertIsNone(BUS_IMPORT_ERROR, f"python-dbus and GLib required: {BUS_IMPORT_ERROR}")
        no_queue = dbus.bus.NAME_FLAG_DO_NOT_QUEUE
        primary = dbus.bus.REQUEST_NAME_REPLY_PRIMARY_OWNER
        for role in (None, "niti-secret", "niti", "nobody", "root"):
            with self.subTest(role=role, phase="ownership"), self.private_bus(role) as connect:
                client = connect()
                for name in (BROKER, BROKER + ".Other", "org.niti.v1"):
                    if role == "niti-secret" and name == BROKER:
                        self.assertEqual(client.request_name(name, no_queue), primary)
                        self.assertEqual(client.get_name_owner(name), client.get_unique_name())
                    else:
                        self.assert_access_denied(client.request_name, name, no_queue)

            # On a single UID, dispatch also needs the broker's own-only rule.
            with self.subTest(role=role, phase="dispatch"), self.private_bus(role, "niti-secret") as connect:
                received, expected = [], []
                client = connect()
                a, b = connect(received), connect(received)
                self.assertNotEqual(a.get_unique_name(), b.get_unique_name())
                flags = no_queue | dbus.bus.NAME_FLAG_ALLOW_REPLACEMENT
                for owner in ((a, b, a) if role == "niti" else (a,)):
                    self.assertEqual(owner.request_name(BROKER, flags), primary)
                    self.assertEqual(client.get_name_owner(BROKER), owner.get_unique_name())
                    flags |= dbus.bus.NAME_FLAG_REPLACE_EXISTING
                    for path, interface, member, reply in METHODS:
                        if role == "niti":
                            self.assertEqual(call_method(client, BROKER, path, interface, member), reply)
                            expected.append((owner.get_unique_name(), client.get_unique_name(), path, interface, member))
                        else:
                            self.assert_access_denied(call_method, client, BROKER, path, interface, member)
                        self.assertEqual(received, expected)

                    # An unowned destination could fail before the bus checks send policy.
                    other = b if owner is a else a
                    for call in (
                        (BROKER, WIFI_PATH, WIFI, "PrepareOther"),
                        (BROKER, SECRET_PATH, WIFI, "Prepare"),
                        (BROKER, WIFI_PATH, BROKER, "Prepare"),
                        (other.get_unique_name(), WIFI_PATH, WIFI, "Prepare"),
                    ):
                        self.assert_access_denied(call_method, client, *call)
                    self.assertEqual(received, expected)

    def test_no_bindings_or_credentials_shipped(self):
        # No /etc/niti binding table and no credential file anywhere in the
        # staged tree — as a path prefix (directory or file) and by name —
        # including every descendant.
        paths = set(self.paths)
        self.assertNotIn("etc/niti", paths)
        for name, path in self.paths.items():
            self.assertFalse(name == "etc/niti" or name.startswith("etc/niti/"), name)
            self.assertFalse(name.startswith("var/lib/niti-secret/credentials"), name)
            self.assertFalse(CREDENTIAL_NAME.match(Path(name).name), name)
            self.assertNotIn("credentials", Path(name).parts, name)
            self.assertNotIn("machine-wifi.conf", Path(name).parts, name)

    def test_staged_modes(self):
        plasmoid = "usr/share/plasma/plasmoids/org.kde.plasma.networkmanagement/"
        backend = self.files[plasmoid + "contents/scripts/backend.py"]
        self.assertEqual(backend.stat().st_mode & 0o111, 0o111)
        kcms = "usr/lib/qt6/plugins/plasma/kcms/systemsettings/"
        executables = {
            "usr/lib/qt6/qml/org/niti/qml/libnitiqmlplugin.so",
            kcms + "kcm_networkmanagement.so",
            kcms + "kcm_sfera.so",
            "usr/libexec/sfera-broker",
            "usr/libexec/sfera-machine-certificates",
        }
        self.assertLessEqual(executables, self.files.keys())
        for name, path in self.paths.items():
            if name.startswith(plasmoid):
                # cp -r inherits the source archive's permissions, unlike install -m.
                continue
            if path.is_dir() or name in executables or name.startswith("usr/lib/niti/"):
                mode = 0o755
            else:
                mode = 0o644
            self.assertEqual(path.stat().st_mode & 0o7777, mode, name)

    def test_existing_trust_files_unchanged_in_recipe(self):
        # The sysusers record for niti/niti-trust and the trust package files
        # remain part of the recipe (the machine broker adds a second record).
        recipe = (ROOT / "PKGBUILD").read_text()
        self.assertIn("systemd/niti.conf", recipe)
        self.assertIn("systemd/niti-trust-store.service", recipe)
        self.assertIn("systemd/niti-trust-tmpfiles.conf", recipe)


if __name__ == "__main__":
    unittest.main()
