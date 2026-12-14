"""Stage the Niti binaries and trust files; never install them."""
import configparser
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class TrustPackage(unittest.TestCase):
    def test_workspace_build_enables_arch_writer(self):
        invocation = subprocess.check_output(
            ["bash", "-ec", r'source ./PKGBUILD; cargo() { printf "%s\n" "$@"; }; _build_niti'],
            cwd=ROOT, text=True, env=dict(os.environ, srcdir=str(ROOT)),
        ).splitlines()
        self.assertEqual(invocation[0], "build")
        self.assertIn("--workspace", invocation)
        self.assertIn("trust-arch", invocation[invocation.index("--features") + 1].split(","))

    def test_session_and_policy_ship_together(self):
        work = Path(tempfile.mkdtemp(prefix="trust-stage-"))
        release = work / "target/release"
        release.mkdir(parents=True)
        common = {"niti-helper", "niti-trust-store", "niti-system-agent", "niti-daemon"}
        for binary in common | {"niti-trust-session"}:
            (release / binary).write_text(binary)
        stage = work / "arch"
        subprocess.run(
            ["bash", "-ec", "source ./PKGBUILD; _package_niti"],
            cwd=ROOT, check=True, env=dict(os.environ, srcdir=str(work), pkgdir=str(stage)),
        )
        expected = {f"usr/lib/niti/{binary}": binary.encode() for binary in common}
        autostart = "etc/xdg/autostart/org.niti.TrustLauncher1.desktop"
        entry = configparser.ConfigParser(interpolation=None)
        entry.read(stage / autostart)
        launcher = entry["Desktop Entry"]
        self.assertEqual(launcher["OnlyShowIn"], "KDE;")
        self.assertEqual(launcher["Exec"], "/usr/lib/niti/niti-trust-session")
        self.assertEqual(launcher["TryExec"], launcher["Exec"])
        self.assertTrue((stage / launcher["Exec"].lstrip("/")).is_file())
        expected.update({
            autostart: (ROOT / "systemd/org.niti.TrustLauncher1.desktop").read_bytes(),
            "usr/lib/niti/niti-trust-session": b"niti-trust-session",
            "usr/share/dbus-1/system.d/org.niti.TrustLauncher1.conf":
                (ROOT / "dbus/org.niti.TrustLauncher1.conf").read_bytes(),
            "usr/lib/tmpfiles.d/niti-trust.conf":
                (ROOT / "systemd/niti-trust-tmpfiles.conf").read_bytes(),
        })
        files = {str(p.relative_to(stage)): p for p in stage.rglob("*") if p.is_file()}
        self.assertEqual({name: path.read_bytes() for name, path in files.items()}, expected)
        for name, path in files.items():
            self.assertEqual(path.stat().st_mode & 0o7777, 0o755 if name.startswith("usr/lib/niti/") else 0o644)
