"""Offline checks of sync from a synthetic SHA-1 upstream into a private fork checkout.

Only the file protocol is allowed, so any attempt to reach a network remote fails.
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/upstream-sync.sh"
BASE_TAG = "v6.8.3"


class UpstreamSync(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="niti-upstream-sync-")).resolve()
        home = self.root / "home"
        home.mkdir()
        self.env = dict(PATH=os.environ["PATH"], HOME=str(home), TMPDIR=str(self.root),
                        GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="file")
        self.upstream = self.root / "upstream"
        self.fork = self.root / "fork"
        self.upstream.mkdir()
        self.fork.mkdir()
        self.git(self.upstream, "init", "-q", "-b", "main", "--object-format=sha1")
        self.git(self.fork, "init", "-q", "-b", "main", "--object-format=sha256")
        for repo in (self.upstream, self.fork):
            self.git(repo, "config", "user.name", "fixture")
            self.git(repo, "config", "user.email", "fixture@example.invalid")
        self.commit(self.upstream, {"package/applet/main.qml": "base\n"}, "upstream base")
        self.git(self.upstream, "tag", BASE_TAG)
        self.fork_base = self.commit(self.fork, {
            "package/applet/main.qml": "base\n",
            "package/contents/ui/niti.qml": "fork-only change\n",
            ".gitignore": ".upstream/\n",
            "scripts/upstream-sync.sh": SCRIPT.read_text(),
        }, "fork baseline")

    def git(self, repo, *args):
        result = subprocess.run(["git", *args], cwd=repo, env=self.env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip("\n")

    def commit(self, repo, files, message):
        for name, content in files.items():
            path = repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(content)
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-qm", message)
        return self.git(repo, "rev-parse", "HEAD")

    def sync(self, *args, base_ref=BASE_TAG):
        env = dict(self.env, UPSTREAM_REPO=str(self.upstream))
        if base_ref is not None:
            env["UPSTREAM_BASE_REF"] = base_ref
        return subprocess.run(["bash", str(self.fork / "scripts/upstream-sync.sh"), *args],
                              cwd=self.fork, env=env, capture_output=True, text=True)

    def status(self):
        return self.git(self.fork, "status", "--porcelain").splitlines()

    def head(self):
        return self.git(self.fork, "rev-parse", "HEAD")

    def commits(self):
        return int(self.git(self.fork, "rev-list", "--count", "HEAD"))

    def checkpoint(self):
        marker = self.fork / ".upstream/SYNCED_UPSTREAM"
        return marker.read_text() if marker.exists() else None

    def assert_checkpoint(self, tip):
        self.assertEqual(self.checkpoint(), f"{tip} {self.head()}\n")

    def patches(self):
        folder = self.fork / ".upstream/patches"
        return sorted(path.name for path in folder.iterdir()) if folder.exists() else []

    def mirror(self, *args):
        return self.git(self.fork / ".upstream/mirror", *args)

    def test_initial_and_subsequent_sync_follow_upstream_and_keep_fork_change(self):
        first = self.commit(self.upstream, {
            "package/applet/main.qml": "first\n",
            "package/nested/deep/settings.txt": "nested\n",
        }, "upstream first")
        initial = self.sync()
        self.assertEqual(initial.returncode, 0, initial.stderr)
        self.assert_checkpoint(first)
        self.assertEqual(self.git(self.fork, "rev-parse", "--show-object-format"), "sha256")
        self.assertEqual(self.mirror("rev-parse", "--show-object-format"), "sha1")
        self.assertEqual(self.mirror("rev-parse", "FETCH_HEAD"), first)
        self.assertEqual((self.fork / "package/applet/main.qml").read_text(), "first\n")
        self.assertEqual((self.fork / "package/nested/deep/settings.txt").read_text(), "nested\n")
        self.assertEqual((self.fork / "package/contents/ui/niti.qml").read_text(),
                         "fork-only change\n")
        self.assertEqual(self.commits(), 2)
        self.assertEqual(sorted(self.git(self.fork, "diff-tree", "--no-commit-id",
                                         "--name-only", "-r", "HEAD").splitlines()),
                         ["package/applet/main.qml", "package/nested/deep/settings.txt"])
        self.assertEqual(len(self.patches()), 1)

        second = self.commit(self.upstream, {"package/applet/main.qml": "second\n"},
                             "upstream second")
        follow_up = self.sync("--target", "main")
        self.assertEqual(follow_up.returncode, 0, follow_up.stderr)
        self.assert_checkpoint(second)
        self.assertEqual(self.mirror("rev-parse", "FETCH_HEAD"), second)
        self.assertEqual((self.fork / "package/applet/main.qml").read_text(), "second\n")
        self.assertEqual((self.fork / "package/contents/ui/niti.qml").read_text(),
                         "fork-only change\n")
        self.assertEqual(self.commits(), 3)
        self.assertEqual(self.status(), [])
        self.assertEqual(len(self.patches()), 2)

    def test_repeat_after_sync_changes_nothing(self):
        tip = self.commit(self.upstream, {"package/applet/main.qml": "first\n"}, "upstream first")
        self.assertEqual(self.sync().returncode, 0)
        self.assert_checkpoint(tip)
        head = self.head()
        patches = self.patches()
        repeat = self.sync()
        self.assertEqual(repeat.returncode, 0, repeat.stderr)
        self.assertIn(f"Already synced: {tip}", repeat.stdout)
        self.assertEqual(self.head(), head)
        self.assert_checkpoint(tip)
        self.assertEqual(self.patches(), patches)
        self.assertEqual(self.status(), [])

    def test_dry_run_previews_without_touching_fork_or_checkpoint(self):
        tip = self.commit(self.upstream, {"package/applet/main.qml": "first\n"}, "upstream first")
        head = self.head()
        preview = self.sync("--dry-run")
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertIsNone(self.checkpoint())
        self.assertEqual(self.head(), head)
        self.assertEqual((self.fork / "package/applet/main.qml").read_text(), "base\n")
        self.assertEqual(self.status(), [])
        self.assertEqual(len(self.patches()), 1)
        self.assertEqual(self.mirror("rev-parse", "FETCH_HEAD"), tip)
        applied = self.sync()
        self.assertEqual(applied.returncode, 0, applied.stderr)
        self.assert_checkpoint(tip)
        self.assertEqual((self.fork / "package/applet/main.qml").read_text(), "first\n")

    def test_local_conflict_applies_nothing_and_keeps_checkpoint(self):
        first = self.commit(self.upstream, {"package/applet/main.qml": "upstream\n"},
                            "upstream first")
        self.assertEqual(self.sync().returncode, 0)
        self.assert_checkpoint(first)
        marker = self.checkpoint()
        self.commit(self.fork, {"package/applet/main.qml": "fork\n"}, "fork fix")
        self.commit(self.upstream, {"package/applet/main.qml": "upstream next\n",
                                    "package/new/file.txt": "new\n"}, "upstream second")
        head = self.head()
        blocked = self.sync()
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("Conflict", blocked.stderr)
        self.assertEqual(self.checkpoint(), marker)
        self.assertEqual((self.fork / "package/applet/main.qml").read_text(), "fork\n")
        self.assertFalse((self.fork / "package/new").exists())
        self.assertEqual(self.head(), head)
        self.assertEqual(self.status(), [])
        self.assertEqual(self.commits(), 3)

    def test_dirty_worktree_and_index_are_preserved(self):
        self.commit(self.upstream, {"package/applet/main.qml": "upstream\n"}, "upstream first")
        (self.fork / "package/applet/main.qml").write_text("local work\n")
        unstaged = self.sync()
        self.assertNotEqual(unstaged.returncode, 0)
        self.assertIn("Commit local changes", unstaged.stderr)
        self.assertEqual(self.status(), [" M package/applet/main.qml"])
        self.assertIsNone(self.checkpoint())

        self.git(self.fork, "add", "package/applet/main.qml")
        (self.fork / "package/contents/ui/niti.qml").write_text("local edit\n")
        staged = self.sync()
        self.assertNotEqual(staged.returncode, 0)
        self.assertEqual(self.status(), ["M  package/applet/main.qml",
                                         " M package/contents/ui/niti.qml"])
        self.assertEqual(self.git(self.fork, "show", ":package/applet/main.qml"), "local work")
        self.assertEqual((self.fork / "package/applet/main.qml").read_text(), "local work\n")
        self.assertEqual((self.fork / "package/contents/ui/niti.qml").read_text(), "local edit\n")
        self.assertIsNone(self.checkpoint())
        self.assertEqual(self.commits(), 1)

    def test_binary_and_nested_paths_apply_despite_fork_prefix_config(self):
        self.git(self.fork, "config", "--global", "diff.noprefix", "true")
        binary = bytes(range(256))
        self.commit(self.upstream, {
            "assets/icons/nested/tray.png": binary,
            "ui/nested/pages/settings.txt": "nested first\n",
        }, "upstream assets")
        initial = self.sync()
        self.assertEqual(initial.returncode, 0, initial.stderr)
        self.assertEqual((self.fork / "assets/icons/nested/tray.png").read_bytes(), binary)
        self.assertEqual((self.fork / "ui/nested/pages/settings.txt").read_text(),
                         "nested first\n")

        updated = bytes(reversed(range(256))) + b"\x00\x01"
        added = b"\x00\xff\x10" + bytes(reversed(range(128)))
        tip = self.commit(self.upstream, {
            "assets/icons/nested/tray.png": updated,
            "assets/icons/nested/extra.bin": added,
            "ui/nested/pages/settings.txt": "nested second\n",
        }, "upstream assets update")
        second = self.sync()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assert_checkpoint(tip)
        self.assertEqual((self.fork / "assets/icons/nested/tray.png").read_bytes(), updated)
        self.assertEqual((self.fork / "assets/icons/nested/extra.bin").read_bytes(), added)
        self.assertEqual((self.fork / "ui/nested/pages/settings.txt").read_text(),
                         "nested second\n")
        self.assertFalse((self.fork / "icons/nested/tray.png").exists())
        self.assertEqual(self.status(), [])

    def test_empty_first_range_then_repeat_without_base_ref(self):
        base = self.commit(self.upstream, {"package/applet/main.qml": "custom\n"}, "custom base")
        self.commit(self.fork, {"package/applet/main.qml": "custom\n"}, "fork custom base")
        head = self.head()
        empty = self.sync(base_ref=base)
        self.assertEqual(empty.returncode, 0, empty.stderr)
        self.assertIn("Already synced", empty.stdout)
        self.assert_checkpoint(base)
        self.assertEqual(self.head(), head)
        self.assertEqual(self.patches(), [])
        repeat = self.sync(base_ref=None)
        self.assertEqual(repeat.returncode, 0, repeat.stderr)
        self.assertIn("Already synced", repeat.stdout)
        self.assert_checkpoint(base)
        self.assertEqual(self.head(), head)

        tip = self.commit(self.upstream, {"package/applet/main.qml": "later\n"},
                          "upstream later")
        applied = self.sync(base_ref=None)
        self.assertEqual(applied.returncode, 0, applied.stderr)
        self.assert_checkpoint(tip)
        self.assertEqual((self.fork / "package/applet/main.qml").read_text(), "later\n")
        self.assertEqual(self.commits(), 3)

    def test_stale_checkpoint_after_divergent_branch_is_refused(self):
        synced = self.commit(self.upstream, {"package/applet/main.qml": "synced\n"},
                             "upstream synced")
        self.assertEqual(self.sync().returncode, 0)
        self.assert_checkpoint(synced)
        marker = self.checkpoint()
        self.git(self.fork, "switch", "-q", "-c", "divergent", self.fork_base)
        divergent_head = self.head()
        refused = self.sync()
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("does not descend from the checkpoint", refused.stderr)
        self.assertEqual(self.checkpoint(), marker)
        self.assertEqual(self.head(), divergent_head)
        self.assertEqual(self.git(self.fork, "branch", "--show-current"), "divergent")
        self.assertEqual(self.status(), [])
        self.assertEqual(self.commits(), 1)
        self.assertEqual((self.fork / "package/applet/main.qml").read_text(), "base\n")

    def test_rewritten_upstream_is_refused(self):
        synced = self.commit(self.upstream, {"package/applet/main.qml": "synced\n"}, "synced")
        self.assertEqual(self.sync().returncode, 0)
        head = self.head()
        self.git(self.upstream, "switch", "-q", "-c", "rewritten", BASE_TAG)
        self.commit(self.upstream, {"package/applet/main.qml": "rewritten\n"}, "rewritten")
        refused = self.sync("--target", "rewritten")
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(self.head(), head)
        self.assert_checkpoint(synced)
        self.assertEqual(self.status(), [])

    def test_conflict_does_not_relocate_to_identical_block(self):
        name = "package/applet/main.qml"
        block = "a\nb\nc\nd\noriginal\ne\nf\ng\nh\n"
        baseline = block + "separator\n" + block
        base = self.commit(self.upstream, {name: baseline}, "two identical blocks")
        local = baseline.replace("original", "fork", 1)
        head = self.commit(self.fork, {name: local}, "edit first block locally")
        self.commit(self.upstream, {name: baseline.replace("original", "upstream", 1)},
                    "edit same first block upstream")
        result = self.sync(base_ref=base)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Conflict", result.stderr)
        self.assertEqual((self.fork / name).read_text(), local)
        self.assertEqual(self.head(), head)
        self.assertIsNone(self.checkpoint())
        self.assertEqual(self.status(), [])

    def test_disjoint_edits_in_one_file_merge(self):
        name = "package/applet/main.qml"
        base = self.commit(self.upstream, {name: "top\nmiddle\nbottom\n"}, "shared base")
        self.commit(self.fork, {name: "local\nmiddle\nbottom\n"}, "edit top")
        tip = self.commit(self.upstream, {name: "top\nmiddle\nremote\n"}, "edit bottom")
        result = self.sync("--target", tip, base_ref=base)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.fork / name).read_text(), "local\nmiddle\nremote\n")
        self.assert_checkpoint(tip)
        self.assertEqual(self.status(), [])

    def test_detached_head_is_not_updated(self):
        self.git(self.fork, "switch", "--detach", "-q", self.fork_base)
        self.assert_refused_destination()

    def test_sha1_destination_is_not_updated(self):
        self.fork = self.root / "other"
        self.git(self.root, "init", "-q", "--object-format=sha1", str(self.fork))
        self.git(self.fork, "config", "user.name", "fixture")
        self.git(self.fork, "config", "user.email", "fixture@example.invalid")
        self.commit(self.fork, {"scripts/upstream-sync.sh": SCRIPT.read_text(),
                                ".gitignore": ".upstream/\n",
                                "package/applet/main.qml": "base\n"}, "SHA-1 fork")
        self.assert_refused_destination()

    def assert_refused_destination(self):
        head = self.head()
        self.commit(self.upstream, {"package/applet/main.qml": "new\n"}, "change")
        self.assertNotEqual(self.sync().returncode, 0)
        self.assertEqual(self.head(), head)
        self.assertEqual((self.fork / "package/applet/main.qml").read_text(), "base\n")
        self.assertIsNone(self.checkpoint())
        self.assertEqual(self.status(), [])


if __name__ == "__main__":
    unittest.main()
