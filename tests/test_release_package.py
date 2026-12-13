import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github/scripts/check-release-package.sh"


class CheckReleasePackage(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="niti-release-package-"))
        self.sha = "a" * 64
        self.info = ("pkgbase = fixture\n\turl = https://example.invalid/fixture\n"
                     f"\tsource = git+https://example.invalid/fixture.git#commit={self.sha}\n")
        self.built = self.work / "built"
        (self.work / "PKGBUILD").touch()
        fake = self.work / "makepkg"
        fake.write_text("""#!/bin/bash
if [[ $# == 1 && $1 == --printsrcinfo ]]; then
    cat metadata
    exit "$METADATA_STATUS"
fi
[[ $# == 0 ]] || exit 99
echo build >> built
exit "$BUILD_STATUS"
""")
        fake.chmod(0o700)

    def check_package(self, *, sha=None, metadata=None, supplied=None, build=0, read=0):
        (self.work / ".SRCINFO").write_text(self.info if supplied is None else supplied)
        (self.work / "metadata").write_text(self.info if metadata is None else metadata)
        env = dict(PATH=f"{self.work}:{os.environ['PATH']}", HOME=str(self.work),
                   GITHUB_SHA=self.sha if sha is None else sha,
                   BUILD_STATUS=str(build), METADATA_STATUS=str(read))
        return subprocess.run(["bash", SCRIPT], cwd=self.work, env=env,
                              capture_output=True, text=True)

    def test_builds_once_with_default_dependency_checks(self):
        result = self.check_package()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.built.read_text(), "build\n")

    def test_rejects_stale_metadata_and_failed_generation_before_build(self):
        for case in (dict(supplied=""), dict(read=1)):
            with self.subTest(case=case):
                self.assertNotEqual(self.check_package(**case).returncode, 0)
                self.assertFalse(self.built.exists())

    def test_rejects_missing_or_different_revision_before_build(self):
        for sha in ("", "b" * 64):
            with self.subTest(sha=sha):
                self.assertNotEqual(self.check_package(sha=sha).returncode, 0)
                self.assertFalse(self.built.exists())

    def test_rejects_extra_source_even_when_last_pin_matches(self):
        info = "\tsource = git+https://example.invalid/other.git#branch=main\n" + self.info
        self.assertNotEqual(self.check_package(metadata=info, supplied=info).returncode, 0)
        self.assertFalse(self.built.exists())

    def test_missing_dependency_and_failed_build_block_release(self):
        for status in (8, 4):
            with self.subTest(status=status):
                self.assertEqual(self.check_package(build=status).returncode, status)