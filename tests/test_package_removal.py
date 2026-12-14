"""Read-only removal rehearsal for a staged plasma-niti package and fake host."""
import configparser
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUTOSTART = Path("etc/xdg/autostart/org.niti.TrustLauncher1.desktop")
sys.path.insert(0, str(ROOT / "sfera/tests"))
from verify_packaged_tree import BINARY, DELIVERABLES


def inventory(package):
    owned = set()
    for path in package.rglob("*"):
        relative = path.relative_to(package)
        if path.is_symlink() or (relative.parts[0] != "usr" and not (
            (relative == AUTOSTART and path.is_file()) or (relative in AUTOSTART.parents and path.is_dir())
        )):
            raise ValueError(f"Unexpected package entry: {relative}")
        if not path.is_dir():
            owned.add(relative)
    return owned


def removal_plan(package):
    owned = inventory(package)
    required = {
        Path("usr/lib/niti/niti-helper"),
        Path("usr/lib/sysusers.d/niti.conf"),
        Path("usr/share/polkit-1/actions/org.kde.niti.helper.policy"),
        Path("usr/share/polkit-1/actions/org.niti.v1.policy"),
        Path("usr/share/polkit-1/rules.d/10-plasma-niti.rules"),
        *(Path(dest) for dest, *_ in DELIVERABLES),
    }
    system_bus = Path("usr/share/dbus-1")
    for name in ("org.niti.v1", "org.niti.SystemAgent", "org.niti.TrustStore1",
                 "ru.medusa.sfera.MachineCertificates1"):
        activation = system_bus / "system-services" / (name + ".service")
        config = configparser.ConfigParser(interpolation=None)
        config.read(package / activation)
        service = config["D-BUS Service"]
        unit = Path("usr/lib/systemd/system") / service["SystemdService"]
        if unit not in owned or service["Name"] != name:
            raise ValueError(f"Missing activation target for {name}")
        # systemd allows multiple Environment= assignments in one Service.
        definition = configparser.ConfigParser(interpolation=None, strict=False)
        definition.read(package / unit)
        if definition["Service"]["BusName"] != name:
            raise ValueError(f"Wrong unit for {name}")
        executable = Path(definition["Service"]["ExecStart"]).relative_to("/")
        required.update((activation, system_bus / "system.d" / (name + ".conf"), unit, executable))
    if required - owned:
        raise ValueError(f"Incomplete system package: {sorted(required - owned)}")
    return owned


class PackageRemoval(unittest.TestCase):
    def setUp(self):
        self.package = Path(tempfile.mkdtemp(prefix="niti-package-"))
        for dest, _, kind, source in DELIVERABLES:
            self.stage(dest, None if kind == BINARY else ROOT / "sfera" / source)
        for unit in (ROOT / "systemd").glob("niti-*.service"):
            self.stage("usr/lib/systemd/system/" + unit.name, unit)
        for name in ("niti-daemon", "niti-system-agent", "niti-trust-store", "niti-helper"):
            self.stage("usr/lib/niti/" + name)
        self.stage("usr/lib/sysusers.d/niti.conf", ROOT / "systemd/niti.conf")
        for config in (ROOT / "dbus").glob("org.niti.*"):
            folder = "system-services" if config.suffix == ".service" else "system.d"
            self.stage(f"usr/share/dbus-1/{folder}/{config.name}", config)
        for policy in (ROOT / "polkit").glob("*.policy"):
            self.stage("usr/share/polkit-1/actions/" + policy.name, policy)
        self.stage("usr/share/polkit-1/rules.d/10-plasma-niti.rules", ROOT / "10-plasma-niti.rules")

    def stage(self, relative, source=None):
        target = self.package / relative
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_bytes(source.read_bytes() if source else b"fixture")

    def test_remove_package_registrations_not_runtime_data_or_foreign_files(self):
        retained = {
            Path("var/lib/niti/state/state.sqlite3"),
            Path("var/lib/niti/state/state.sqlite3-wal"),
            Path("var/lib/niti/credentials/metadata/sfera/catalog.sqlite3"),
            Path("var/lib/niti/credentials/certificates/sfera/fixture.der"),
            Path("etc/swanctl/conf.d/niti-lab.conf"),
            Path("etc/ca-certificates/trust-source/anchors/niti-lab.pem"),
            Path("home/fixture/.local/state/plasma-niti/overlay-v1.json"),
            Path("usr/lib/systemd/system/unrelated.service"),
            Path("usr/share/polkit-1/actions/foreign.policy"),
            Path("usr/share/dbus-1/services/foreign.service"),
            Path("usr/lib/sysusers.d/foreign.conf"),
        }
        host = retained | {p.relative_to(self.package) for p in self.package.rglob("*") if p.is_file()}
        self.assertEqual(host - removal_plan(self.package), retained)

    def test_reject_package_claiming_catalog_data(self):
        self.stage("var/lib/niti/credentials/metadata/sfera/catalog.sqlite3")
        with self.assertRaisesRegex(ValueError, "Unexpected package entry"):
            removal_plan(self.package)

    def test_only_niti_launcher_may_be_removed_from_autostart(self):
        self.stage(AUTOSTART, ROOT / "systemd" / AUTOSTART.name)
        self.assertIn(AUTOSTART, removal_plan(self.package))
        self.stage(AUTOSTART.with_name("other.desktop"))
        with self.assertRaisesRegex(ValueError, "Unexpected package entry"):
            removal_plan(self.package)

    def test_missing_systemd_target_cannot_pass_as_complete_package(self):
        self.stage("usr/share/dbus-1/system-services/org.niti.v1.service",
                   ROOT / "dbus/org.niti.SystemAgent.service")
        with self.assertRaisesRegex(ValueError, "activation target"):
            removal_plan(self.package)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Expected a staged package directory, not an installed system")
    root = Path(sys.argv[1]).absolute()
    if (root.resolve(strict=True) != root or not root.is_dir() or not (root / "usr").is_dir()
            or not any(p in root.parents for p in (ROOT, Path("/tmp")))):
        sys.exit("Expected a private staging directory under the checkout or /tmp")
    for entry in sorted(removal_plan(root)):
        print(entry)
