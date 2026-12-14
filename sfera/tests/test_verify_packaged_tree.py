"""Temporary package fixtures; no installation, account lookup or service activation."""

import tempfile
import unittest
from pathlib import Path

if __package__:
    from .verify_packaged_tree import BINARY, DELIVERABLES, RULES, check
else:
    from verify_packaged_tree import BINARY, DELIVERABLES, RULES, check


class PackagedCatalogTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="sfera-staging-", dir="/tmp")
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.dest = base / "dest"
        self.build = base / "build"
        self.source = base / "source"
        self.dest.mkdir(mode=0o700)
        self.build.mkdir()
        self.metadata = {}
        for rel, mode, kind, reference in DELIVERABLES:
            path = self.dest / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            if kind == BINARY:
                data = reference.encode("ascii")
                (self.build / reference).write_bytes(data)
            else:
                data = (Path(__file__).resolve().parents[1] / reference).read_bytes()
                source = self.source / reference
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(data)
                self.metadata[reference] = (source, path)
            path.write_bytes(data)
            path.chmod(mode)
        for path in self.dest.rglob("*"):
            if path.is_dir():
                path.chmod(0o755)
        self.assertEqual(check(self.dest, self.build, self.source), [])

    def assert_rejected(self, path):
        failures = check(self.dest, self.build, self.source)
        self.assertTrue(any(str(path.relative_to(self.dest)) in failure for failure in failures), failures)

    def test_unsafe_parent_and_linked_policy(self):
        _, policy = self.metadata["ru.medusa.sfera.machine.policy"]
        for mode in (0o775, 0o750, 0o711):
            with self.subTest(mode=mode):
                policy.parent.chmod(mode)
                self.assert_rejected(policy.parent)
        policy.parent.chmod(0o755)
        (self.build / "alias").hardlink_to(policy)
        self.assert_rejected(policy)

    def test_unsafe_rules_mode_parent_and_link(self):
        _, rules = self.metadata[RULES]
        for mode in (0o775, 0o750, 0o664):
            with self.subTest(mode=mode):
                rules.chmod(mode)
                self.assert_rejected(rules)
        rules.chmod(0o644)
        for mode in (0o775, 0o750, 0o711):
            with self.subTest(parent_mode=mode):
                rules.parent.chmod(mode)
                self.assert_rejected(rules.parent)
        rules.parent.chmod(0o755)
        (self.build / "rules-alias").hardlink_to(rules)
        self.assert_rejected(rules)

    def test_staged_metadata_must_still_match_source(self):
        _, unit = self.metadata["systemd/sfera-machine-certificates.service"]
        unit.write_bytes(unit.read_bytes() + b"\n# same declarations, different package\n")
        self.assert_rejected(unit)

    def test_unsafe_declarations_even_when_packaged_verbatim(self):
        sysusers = "systemd/sfera-sysusers.conf"
        tmpfiles = "systemd/sfera-tmpfiles.conf"
        unit = "systemd/sfera-machine-certificates.service"
        bus = "ru.medusa.sfera.MachineCertificates1.conf"
        activation = "ru.medusa.sfera.MachineCertificates1.service"
        policy = "ru.medusa.sfera.machine.policy"
        for reference, old, new in (
            (sysusers, "u! sfera-machine", "u sfera-machine"),
            (sysusers, "u!", "m other sfera-machine\nu!"),
            (tmpfiles, "0755 root root", "0775 root root"),
            (tmpfiles, "0700 sfera-machine", "0700 other"),
            (tmpfiles, "certificates/sfera 0700", "certificates/sfera 0750"),
            (tmpfiles, "d /var/lib/niti ", "d /var/lib/niti 0755 root root\nd /var/lib/niti "),
            (unit, "User=sfera-machine", "User=root"),
            (unit, "Group=sfera-machine", "Group=other"),
            (unit, "UMask=0077", "UMask=0022"),
            (unit, "NoNewPrivileges=yes", "NoNewPrivileges=yes\n# comment\rUser=root"),
            (unit, "CapabilityBoundingSet=", "CapabilityBoundingSet=CAP_DAC_OVERRIDE"),
            (unit, "ReadWritePaths=", "ReadWritePaths=/var/lib/niti\nReadWritePaths="),
            (unit, "ProtectSystem=strict", "ProtectSystem=full"),
            (activation, "Exec=/bin/false", "Exec=/usr/libexec/sfera-machine-certificates"),
            (activation, "User=sfera-machine", "User=root"),
            ("ru.medusa.sfera.Credentials1.service", "sfera-broker", "sfera-machine-certificates"),
            (bus, 'user="sfera-machine"', 'user="other"'),
            (bus, "<deny ", "<allow "),
            (bus, 'send_member="GetCertificate"', 'send_member="ListCertificates"'),
            (bus, "</busconfig>", '<policy context="default"><allow own="*"/></policy></busconfig>'),
            (policy, "machine.delete", "machine.import"),
            (policy, "unix-user:sfera-machine", "unix-user:other"),
            (policy, ">auth_admin<", ">auth_admin_keep<"),
            (policy, "<allow_any>no", "<allow_any>yes"),
            (policy, "</defaults>", "<allow_active>yes</allow_active></defaults>"),
            (policy, "</action>", '<annotate key="org.freedesktop.policykit.imply">other</annotate></action>'),
            ("ru.medusa.sfera.policy", ">auth_self<", ">yes<"),
            ("ru.medusa.sfera.MachineCertificates1.conf", '<policy user="niti">', '<policy user="sfera-machine">'),
            ("ru.medusa.sfera.MachineCertificates1.conf", 'send_member="GetBinding"', 'send_member="ListCertificates"'),
            ("ru.medusa.sfera.MachineCertificates1.conf", 'MachineKeys1"', 'MachineCertificates1"'),
            ("ru.medusa.sfera.MachineCertificates1.conf", 'send_interface="ru.medusa.sfera.MachineKeys1"', 'send_interface="ru.medusa.sfera.MachineCertificates1"'),
            ("ru.medusa.sfera.MachineCertificates1.conf", '<allow send_destination="ru.medusa.sfera.MachineCertificates1"', '<allow own="ru.medusa.sfera.MachineCertificates1"'),
            ("ru.medusa.sfera.machine.policy", "machine.binding", "machine.import"),
            ("ru.medusa.sfera.machine.policy", "machine.sign", "machine.delete"),
            ("ru.medusa.sfera.machine.policy", "<allow_active>no", "<allow_active>yes"),
            ("ru.medusa.sfera.machine.policy", "unix-user:sfera-machine", "unix-user:niti"),
        ):
            with self.subTest(reference=reference, replacement=new):
                source, staged = self.metadata[reference]
                original = source.read_bytes()
                changed = original.replace(old.encode(), new.encode(), 1)
                self.assertNotEqual(changed, original)
                try:
                    source.write_bytes(changed)
                    staged.write_bytes(changed)
                    self.assert_rejected(staged)
                finally:
                    source.write_bytes(original)
                    staged.write_bytes(original)


if __name__ == "__main__":
    unittest.main()
