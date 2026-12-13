"""Tray configuration changes survive a local overlay round trip."""
import json
import unittest

from overlay_tray import prepare_tray, restore_tray

PLUGIN = "org.kde.plasma.networkmanagement"
TRAY = ("[Containments][2][Applets][3]\nplugin=org.kde.plasma.systemtray\n"
        "[Containments][2][Applets][3][Configuration]\nSystrayContainmentId=7\n"
        "[Containments][7]\nplugin=org.kde.plasma.private.systemtray")
GENERAL = "[Containments][7][General]\n"


class OverlayTray(unittest.TestCase):
    def test_new_general_reverts_without_touching_other_sections(self):
        for suffix in ("", "\n", "\n[Other]\ncolor=blue\n"):
            with self.subTest(suffix=suffix):
                original = TRAY + suffix
                updated, changes = prepare_tray(original, PLUGIN)
                self.assertIn(GENERAL, updated)
                for key in ("knownItems", "extraItems", "shownItems"):
                    self.assertIn(key + "=" + PLUGIN + "\n", updated)
                self.assertEqual(restore_tray(updated, PLUGIN, json.loads(json.dumps(changes))), original)

    def test_user_changes_in_created_section_survive(self):
        updated, changes = prepare_tray(TRAY + "\n", PLUGIN)
        edited = updated.replace(f"shownItems={PLUGIN}", f"shownItems={PLUGIN},clock") + "other=keep\n"
        self.assertEqual(restore_tray(edited, PLUGIN, changes),
                         TRAY + "\n" + GENERAL + "shownItems=clock\nother=keep\n")

    def test_existing_membership_and_subsequent_additions_survive(self):
        original = TRAY + "\n" + GENERAL + f"knownItems={PLUGIN}\nextraItems=clock\ncolor=blue\n"
        updated, changes = prepare_tray(original, PLUGIN)
        self.assertNotIn("color", json.dumps(changes))
        edited = updated.replace("extraItems=clock,", "extraItems=clock,calendar,")
        self.assertEqual(restore_tray(edited, PLUGIN, changes),
                         original.replace("extraItems=clock", "extraItems=clock,calendar"))

    def test_unrelated_edit_and_prior_duplicates_survive(self):
        original = TRAY + "\n" + GENERAL + f"shownItems={PLUGIN},{PLUGIN}\nother=a\n"
        updated, changes = prepare_tray(original, PLUGIN)
        self.assertEqual(restore_tray(updated.replace("other=a", "other=b"), PLUGIN, changes),
                         original.replace("other=a", "other=b"))

    def test_no_tray_and_already_configured_tray_are_unchanged(self):
        for text in ("[Other]\nshownItems=other\n", prepare_tray(TRAY, PLUGIN)[0]):
            updated, changes = prepare_tray(text, PLUGIN)
            self.assertEqual(updated, text)
            self.assertEqual(restore_tray(text, PLUGIN, changes), text)

    def test_invalid_changes_cannot_write_arbitrary_keys(self):
        updated, changes = prepare_tray(TRAY, PLUGIN)
        changes["edits"][0]["key"] = "unrelated"
        with self.assertRaises(ValueError):
            restore_tray(updated, PLUGIN, changes)

    def test_reused_containment_is_not_a_tray(self):
        updated, changes = prepare_tray(TRAY, PLUGIN)
        replaced = updated.replace("org.kde.plasma.private.systemtray", "org.kde.panel")
        self.assertEqual(restore_tray(replaced, PLUGIN, changes), replaced)

    def test_last_duplicate_key_and_no_final_newline(self):
        original = TRAY + "\n" + GENERAL + "shownItems=first\nshownItems=clock"
        updated, changes = prepare_tray(original, PLUGIN)
        self.assertIn("shownItems=clock," + PLUGIN, updated)
        self.assertEqual(restore_tray(updated, PLUGIN, changes), original)
