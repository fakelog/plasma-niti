"""Polkit contracts: local policy XML and mocked networkd commands."""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "package/contents/scripts"))
import backend

HELPER_XML = ROOT / "polkit" / "org.kde.niti.helper.policy"
V1_XML = ROOT / "polkit" / "org.niti.v1.policy"

HELPER_BIN = "/usr/lib/niti/niti-helper"
ACTIONS = json.loads(Path(__file__).with_name("polkit-actions.json").read_text(encoding="utf-8"))
BASE_DEFAULTS = [("allow_any", "no"), ("allow_inactive", "no")]

def _items(path):
    raw = path.read_text(encoding="utf-8")
    assert "<!ENTITY" not in raw
    return ET.fromstring(raw).findall("action")  # expat never fetches the external DTD

def _defaults(action):
    containers = action.findall("defaults")
    assert len(containers) == 1, "expected exactly one defaults container"
    return sorted((c.tag, c.text or "") for c in containers[0])

def _annotates(action):
    return sorted((c.get("key"), c.text or "") for c in action.findall("annotate"))


class Contract(unittest.TestCase):
    @patch.object(backend, "run_cmd", return_value=(0, "", ""))
    def test_networkd_unit_grants_match_service_commands(self, run):
        service = ACTIONS["networkd"]
        for verb in service["verbs"]:
            with self.subTest(verb=verb):
                self.assertTrue(backend.service_action(verb)["success"])
                self.assertEqual(run.call_args.args[0], ["systemctl", verb, service["unit"].removesuffix(".service")])
        self.assertTrue(backend.service_action("reload")["success"])
        self.assertEqual(run.call_args.args[0], ["networkctl", "reload"])

    def test_helper(self):
        actions = _items(HELPER_XML)
        groups = ACTIONS["helper"]
        self.assertEqual(sorted(a.get("id") for a in actions), sorted(groups))
        self.assertEqual(len({row["argv1"] for row in groups.values()}), len(groups))
        for action in actions:
            row = groups[action.get("id")]
            self.assertEqual(_defaults(action), sorted(BASE_DEFAULTS + [("allow_active", row["active"])]))
            self.assertEqual(_annotates(action), sorted([
                ("org.freedesktop.policykit.exec.path", HELPER_BIN),
                ("org.freedesktop.policykit.exec.argv1", row["argv1"])]))

    def test_v1(self):
        actions = _items(V1_XML)
        self.assertEqual(sorted(a.get("id") for a in actions), sorted(ACTIONS["v1"]))
        for action in actions:
            active = "auth_admin" if action.get("id") in {
                "org.niti.v1.connection.reconfigure",
                "org.niti.v1.credential.trust",
                "org.niti.v1.diagnostics.read",
            } else "auth_admin_keep"
            self.assertEqual(_defaults(action), sorted(BASE_DEFAULTS + [("allow_active", active)]))
            self.assertEqual(_annotates(action), [("org.freedesktop.policykit.owner", "unix-user:niti")])
