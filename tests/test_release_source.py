import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github/scripts/pin-release-source.sh"


class ReleaseSource(unittest.TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp(prefix="niti-release-"))
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.repo),
                        GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="file")
        self.git("init", "-q", "-b", "main", "--object-format=sha256")
        self.git("config", "user.name", "fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        for name in ("PKGBUILD", ".SRCINFO"):
            shutil.copyfile(ROOT / name, self.repo / name)
        self.git("add", "PKGBUILD", ".SRCINFO")
        self.git("commit", "-qm", "baseline")
        self.base = self.git("rev-parse", "HEAD")
        self.git("commit", "--allow-empty", "-qm", "release")
        self.sha = self.git("rev-parse", "HEAD")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo,
                                       env=self.env, text=True).strip()

    def pin(self, sha):
        return subprocess.run(["bash", SCRIPT, "0.1.0"], cwd=self.repo,
                              env=dict(self.env, GITHUB_SHA=sha), capture_output=True, text=True)

    def test_rejects_other_checkout_and_conflicting_tag(self):
        self.assertNotEqual(self.pin(self.base).returncode, 0)
        self.git("tag", "v0.1.0", self.base)
        self.assertNotEqual(self.pin(self.sha).returncode, 0)

    def test_recipe_and_metadata_keep_ci_revision_after_main_moves(self):
        self.git("tag", "v0.1.0", self.sha)
        result = self.pin(self.sha)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.git("commit", "--allow-empty", "-qm", "later")
        self.assertNotEqual(self.git("rev-parse", "main"), self.sha)
        source = subprocess.check_output(
            ["bash", "-c", 'source ./PKGBUILD && printf "%s" "${source[*]}"'],
            cwd=self.repo, env=self.env, text=True)
        self.assertEqual(source.partition("#")[2], f"commit={self.sha}")
        fields = (self.repo / ".SRCINFO").read_text().splitlines()
        self.assertEqual([s.strip() for s in fields if s.strip().startswith("source = ")],
                         [f"source = {source}"])

    def test_prepare_rejects_dirty_or_wrong_checkout(self):
        result = self.pin(self.sha)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.git("clone", "-q", ".", "plasma-niti")

        def prepare():
            return subprocess.run(["bash", "-c", "source ./PKGBUILD && prepare"],
                                  cwd=self.repo, env=self.env, capture_output=True, text=True)

        clean = prepare()
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.git("-C", "plasma-niti", "switch", "-q", "--detach", self.base)
        self.assertNotEqual(prepare().returncode, 0)
        self.git("-C", "plasma-niti", "switch", "-q", "--detach", self.sha)
        (self.repo / "plasma-niti" / "extra").write_text("untracked\n")
        self.assertNotEqual(prepare().returncode, 0)
