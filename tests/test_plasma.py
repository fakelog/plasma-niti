"""Package and tray contract checks, using only repository files and fixtures."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "package/contents/scripts"))
from niti.tray import configure_tray

PLUGIN = "org.kde.plasma.networkmanagement"


class PlasmaCompatibility(unittest.TestCase):
    def test_metadata(self):
        metadata = json.loads((ROOT / "package/metadata.json").read_text())
        self.assertEqual(metadata["KPlugin"]["Id"], PLUGIN)
        self.assertEqual(metadata["KPackageStructure"], "Plasma/Applet")
        self.assertEqual(metadata["X-Plasma-API-Minimum-Version"], "6.0")
        self.assertEqual(str(metadata["X-Plasma-NotificationArea"]).lower(), "true")
        for name, folder, category in (("kcm_networkmanagement", "kcm", "networksettings"),
                                       ("kcm_certificates", "kcm_certificates", "security-privacy")):
            plugin = json.loads((ROOT / folder / (name + ".json")).read_text())
            self.assertEqual(plugin["X-KDE-System-Settings-Parent-Category"], category)
            self.assertEqual(plugin["X-KDE-ParentApp"], "kcontrol")
            desktop = (ROOT / folder / (name + ".desktop")).read_text().splitlines()
            self.assertIn("Exec=systemsettings " + name, desktop)
            self.assertIn("NoDisplay=true", desktop)

    def test_tray_round_trip(self):
        unrelated = "[Containments][2][Applets][3]\nplugin=clock\n[Containments][2][Applets][3][General]\nshownItems=clock\n"
        header = "[Containments][5][Applets][11]\nplugin=org.kde.plasma.systemtray\n[Containments][5][Applets][11][General]\n"
        fixture = unrelated + header + f"shownItems=other,{PLUGIN},{PLUGIN}\nextraItems=other\nknownItems=\nother=untouched\n"
        result = configure_tray(fixture, PLUGIN)
        self.assertEqual(configure_tray(result, PLUGIN), result)
        self.assertTrue(result.startswith(unrelated + header))
        self.assertEqual(result.count(PLUGIN), 3)
        for key in ("shownItems", "knownItems", "extraItems"):
            self.assertIn(key + "=", result)
        self.assertIn("extraItems=other," + PLUGIN, result)
        self.assertIn("other=untouched", result)

    def test_missing_lists_and_non_tray_sections(self):
        self.assertEqual(configure_tray("[General]\nkey=42\n", PLUGIN), "[General]\nkey=42\n")
        fixture = "[Containments][3][Applets][2][General]\nknownItems=existing\nextraItems=existing\n"
        result = configure_tray(fixture, PLUGIN)
        self.assertIn("shownItems=" + PLUGIN, result)
        self.assertEqual(result.count(PLUGIN), 3)

    def test_systray_containment_id_targets_containment_general(self):
        fixture = (
            "[Containments][1][General]\nplugin=org.kde.panel\n"
            "[Containments][2][Applets][3]\nplugin=org.kde.plasma.systemtray\n"
            "[Containments][2][Applets][3][Configuration]\nSystrayContainmentId=7\n"
            "[Containments][7][General]\nshownItems=org.kde.plasma.volume,org.kde.plasma.volume,"
            + PLUGIN + "," + PLUGIN + "\nextraItems=org.kde.plasma.volume\nknownItems=\n"
            "[Containments][1][Applets][9][General]\nshownItems=org.kde.plasma.digitalclock\n"
        )
        result = configure_tray(fixture, PLUGIN)
        self.assertEqual(configure_tray(result, PLUGIN), result)
        self.assertIn("shownItems=org.kde.plasma.volume,org.kde.plasma.volume," + PLUGIN + "\n", result)
        self.assertIn("extraItems=org.kde.plasma.volume," + PLUGIN + "\n", result)
        self.assertIn("knownItems=" + PLUGIN + "\n", result)
        self.assertIn("[Containments][1][Applets][9][General]\nshownItems=org.kde.plasma.digitalclock\n", result)
        self.assertIn("[Containments][1][General]\nplugin=org.kde.panel\n", result)
        self.assertNotIn("org.kde.plasma.digitalclock," + PLUGIN, result)
        self.assertEqual(result.count(PLUGIN), 3)

    def test_missing_containment_general_group_is_created_idempotently(self):
        fixture = (
            "[Containments][1][General]\nplugin=org.kde.panel\n"
            "[Containments][2][Applets][3]\nplugin=org.kde.plasma.systemtray\n"
            "[Containments][2][Applets][3][Configuration]\nSystrayContainmentId=7\n"
            "[Containments][7]\nplugin=org.kde.plasma.private.systemtray\n"
            "[Containments][1][Applets][9][General]\nshownItems=org.kde.plasma.digitalclock"
        )
        result = configure_tray(fixture, PLUGIN)
        group = (f"[Containments][7][General]\nshownItems={PLUGIN}\n"
                 f"extraItems={PLUGIN}\nknownItems={PLUGIN}\n")
        self.assertIn(group, result)
        self.assertEqual(result.replace(group, "", 1), fixture)
        self.assertEqual(configure_tray(result, PLUGIN), result)

    def test_stale_containment_reference_leaves_unrelated_containment_unchanged(self):
        reference = (
            "[Containments][2][Applets][3]\nplugin=org.kde.plasma.systemtray\n"
            "[Containments][2][Applets][3][Configuration]\nSystrayContainmentId=99\n")
        panel = "[Containments][99]\nplugin=org.kde.panel\n"
        for other in ("", panel, panel + "[Containments][99][General]\nknownItems=clock\nextraItems=clock"):
            with self.subTest(other=other):
                self.assertEqual(configure_tray(reference + other, PLUGIN), reference + other)

    def test_missing_group_creation_when_parent_is_last_section_without_trailing_newline(self):
        fixture = (
            "[Containments][2][Applets][3]\nplugin=org.kde.plasma.systemtray\n"
            "[Containments][2][Applets][3][Configuration]\nSystrayContainmentId=7\n"
            "[Containments][7]\nlastScreen=1")
        result = configure_tray(fixture, PLUGIN)
        self.assertEqual(result, fixture + f"\n[Containments][7][General]\nshownItems={PLUGIN}\n"
                         f"extraItems={PLUGIN}\nknownItems={PLUGIN}\n")
        self.assertEqual(configure_tray(result, PLUGIN), result)

    def test_other_containments_keep_their_items(self):
        fixture = ("[Containments][4][General]\nplugin=org.kde.panel\nshownItems=org.kde.plasma.digitalclock\n")
        self.assertEqual(configure_tray(fixture, PLUGIN), fixture)

    def test_local_overlay_requires_packaged_network_adapter(self):
        installer = (ROOT / "install.sh").read_text()
        self.assertIn("NETWORK_ADAPTER=/usr/lib/niti/niti-network", installer)
        self.assertIn('[[ ! -f "$NETWORK_ADAPTER" || ! -x "$NETWORK_ADAPTER" ]]', installer)

    def test_package(self):
        package = (ROOT / "PKGBUILD").read_text()
        info = (ROOT / ".SRCINFO").read_text()
        self.assertIn("conflicts=('plasma-nm')", package)
        self.assertIn("provides=('plasma-nm' 'plasma-nm-networkd')", package)
        self.assertIn("'python'", package)
        fields = [line.strip() for line in info.splitlines()]
        self.assertIn("depends = python", fields)
        binaries = package.split("binaries=(", 1)[1].split(")", 1)[0].split()
        self.assertIn("niti-network", binaries)
        self.assertIn("conflicts = plasma-nm", fields)
        self.assertEqual({line for line in fields if line.startswith("provides = ")},
                         {"provides = plasma-nm", "provides = plasma-nm-networkd"})
        self.assertIn("/plasmoids/" + PLUGIN, package)
        for artifact in ("libnitiqmlplugin.so", "qmldir"):
            self.assertIn("/usr/lib/qt6/qml/org/niti/qml/" + artifact, package)
        for file in ("package/contents/ui/main.qml", "kcm/ui/main.qml"):
            qml = (ROOT / file).read_text()
            self.assertIn("import org.niti.qml 1.0", qml)
            self.assertIn("NitiClient {", qml)
            self.assertNotIn("NITI_SECRET_B64", qml)
            self.assertNotIn("repeat: true", qml)
