"""Local overlay ownership checks on synthetic trees, without running either installer."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import overlay


class OverlayOwnership(unittest.TestCase):
    def setUp(self):
        root = Path(tempfile.mkdtemp(prefix="overlay-"))
        self.home = root / "home"
        self.source = root / "source"
        self.plugin = "org.kde.plasma.networkmanagement"
        self.share = self.home / ".local/share"
        self.applet = self.share / "plasma/plasmoids" / self.plugin
        self.state = self.home / ".local/state/plasma-niti/overlay-v1.json"
        self.tray = self.home / ".config/plasma-org.kde.plasma.desktop-appletsrc"
        self.initial = "[Containments][1][General]\nknownItems=clock\nextraItems=clock\n"
        self.put(self.tray, self.initial)
        package = self.source / "package"
        self.put(package / "metadata.json", json.dumps({"KPlugin": {"Id": self.plugin}}))
        self.put(package / "contents/scripts/backend.py", "fixture")
        self.desktop = Path("applications/kcm_networkmanagement.desktop")
        self.put(self.source / "kcm" / self.desktop.name, "desktop")
        self.catalogs = [Path(f"locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.{suffix}.mo")
                         for suffix in ("networkmanagement", "networkd")]
        for catalog in self.catalogs:
            self.put(package / "contents" / catalog, "translation")

    def put(self, path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def stage_fixture(self):
        sources, receipt, (_, updated) = overlay.prepare(self.source, self.home, translations=True)
        for relative, source in sources.items():
            self.put(self.share / relative, source.read_text())
        self.put(self.state, json.dumps(receipt))
        self.state.chmod(0o600)
        self.put(self.tray, updated)

    def test_removal_targets_only_recorded_files_and_reverses_tray(self):
        self.stage_fixture()
        foreign = self.applet / "contents/user-note"
        self.put(foreign, "local")
        self.put(self.share / "locale/de/LC_MESSAGES" / self.catalogs[0].name, "foreign")
        self.assertIn(self.plugin, self.tray.read_text())
        self.put(self.tray, self.tray.read_text() + "[Other]\ncolor=blue\n")
        removed = []
        with patch.object(Path, "unlink", autospec=True, side_effect=removed.append), \
                patch.object(Path, "rmdir", autospec=True):
            overlay.remove(self.home)
        expected = [self.applet / "metadata.json", self.applet / "contents/scripts/backend.py",
                    self.share / self.desktop, self.state]
        for catalog in self.catalogs:
            expected.extend([self.share / catalog, self.applet / "contents" / catalog])
        self.assertCountEqual(removed, expected)
        self.assertEqual(self.tray.read_text(), self.initial + "[Other]\ncolor=blue\n")

    def test_shared_id_and_unowned_files_do_not_authorize_replacement(self):
        self.put(self.applet / "metadata.json", json.dumps({"KPlugin": {"Id": self.plugin}}))
        with self.assertRaises(FileExistsError):
            overlay.prepare(self.source, self.home, translations=True)
        with self.assertRaises(FileNotFoundError):
            overlay.remove(self.home)
        self.assertEqual(self.tray.read_text(), self.initial)

    def test_modified_catalog_blocks_removal_before_any_changes(self):
        self.stage_fixture()
        before = self.tray.read_text()
        self.put(self.share / self.catalogs[1], "changed")
        with patch.object(Path, "unlink", autospec=True) as unlink, self.assertRaises(ValueError):
            overlay.remove(self.home)
        unlink.assert_not_called()
        self.assertEqual(self.tray.read_text(), before)

    def test_manifest_cannot_claim_unrelated_or_escaping_paths(self):
        self.stage_fixture()
        original = self.state.read_text()
        for name in ("applications/foreign.desktop", "../other", "/tmp/other",
                     f"plasma/plasmoids/{self.plugin}/contents/../../other"):
            with self.subTest(name=name):
                receipt = json.loads(original)
                receipt["files"][name] = hashlib.sha256(b"foreign").hexdigest()
                self.put(self.state, json.dumps(receipt))
                with patch.object(Path, "unlink", autospec=True) as unlink, self.assertRaises(ValueError):
                    overlay.remove(self.home)
                unlink.assert_not_called()

    def test_existing_translation_is_not_taken_over(self):
        self.put(self.share / self.catalogs[1], "foreign")
        with self.assertRaises(FileExistsError):
            overlay.prepare(self.source, self.home, translations=True)
        self.assertEqual((self.share / self.catalogs[1]).read_text(), "foreign")

    def test_writable_receipt_cannot_authorize_removal(self):
        self.stage_fixture()
        self.state.chmod(0o666)
        with patch.object(Path, "unlink", autospec=True) as unlink, self.assertRaises(ValueError):
            overlay.remove(self.home)
        unlink.assert_not_called()

    def test_interrupted_copy_does_not_claim_an_identical_collision(self):
        def write_fixture(path, content, mode):
            self.put(path, content.decode())
            path.chmod(mode)
            if path == self.share / self.desktop:
                raise FileExistsError

        removed = []
        with patch.object(overlay, "publish", side_effect=write_fixture), \
                patch.object(Path, "unlink", autospec=True, side_effect=removed.append), \
                patch.object(Path, "rmdir", autospec=True), self.assertRaises(FileExistsError):
            overlay.install(self.source, self.home, translations=True)
        self.assertCountEqual(removed, [self.applet / "metadata.json"])
        self.assertEqual(self.tray.read_text(), self.initial)

    def test_redirected_directory_is_rejected_before_removal(self):
        self.stage_fixture()
        original = Path.is_symlink
        redirected = self.share / "locale"
        with patch.object(Path, "is_symlink", lambda p: p == redirected or original(p)), \
                patch.object(Path, "unlink", autospec=True) as unlink, self.assertRaises(ValueError):
            overlay.remove(self.home)
        unlink.assert_not_called()

    def test_receipt_write_failure_rolls_back_published_files_only(self):
        copied = []
        removed = []

        def write_fixture(path, content, mode):
            if path == self.state:
                raise OSError("fixture write failure")
            self.put(path, content.decode())
            copied.append(path)

        with patch.object(overlay, "publish", side_effect=write_fixture), \
                patch.object(Path, "unlink", autospec=True, side_effect=removed.append), \
                patch.object(Path, "rmdir", autospec=True), self.assertRaises(OSError):
            overlay.install(self.source, self.home, translations=False)
        self.assertTrue(copied)
        self.assertCountEqual(removed, copied)
        self.assertEqual(self.tray.read_text(), self.initial)

    def test_first_copy_failure_releases_empty_applet_directory(self):
        with patch.object(overlay, "publish", side_effect=OSError("fixture write failure")), \
                patch.object(Path, "rmdir", autospec=True) as rmdir, self.assertRaises(OSError):
            overlay.install(self.source, self.home, translations=False)
        rmdir.assert_called_once_with(self.applet)
        self.assertFalse(self.state.exists())

    def test_missing_compiler_does_not_adopt_old_translations(self):
        self.put(self.share / self.catalogs[0], "unrelated")
        sources, _, _ = overlay.prepare(self.source, self.home, translations=False)
        self.assertFalse(any(path.suffix == ".mo" for path in sources))
