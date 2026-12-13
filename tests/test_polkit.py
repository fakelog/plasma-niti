"""Polkit action XML contract: helper contour and org.niti.v1, parsed locally."""
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
HELPER_XML = ROOT / "polkit" / "org.kde.niti.helper.policy"
V1_XML = ROOT / "polkit" / "org.niti.v1.policy"

HELPER_BIN = "/usr/lib/niti/niti-helper"
HELPER_ROWS = {
    "org.kde.niti.vpn": ("vpn", "auth_admin_keep"),
    "org.kde.niti.vpn.read": ("vpn-read", "yes"),
    "org.kde.niti.cert": ("cert", "auth_admin_keep"),
    "org.kde.niti.cert.read": ("cert-read", "yes"),
    "org.kde.niti.trust": ("trust", "auth_admin_keep"),
    "org.kde.niti.trust.read": ("trust-read", "yes"),
}
V1_ROWS = {
    "org.niti.v1.connection.connect": "auth_admin_keep",
    "org.niti.v1.connection.disconnect": "auth_admin_keep",
    "org.niti.v1.connection.cancel": "auth_admin_keep",
    "org.niti.v1.profile.save": "auth_admin_keep",
    "org.niti.v1.profile.delete": "auth_admin_keep",
    "org.niti.v1.profile.connect": "auth_admin_keep",
    "org.niti.v1.profile.disconnect": "auth_admin_keep",
    "org.niti.v1.credential.import": "auth_admin_keep",
    "org.niti.v1.credential.delete": "auth_admin_keep",
    "org.niti.v1.credential.trust": "auth_admin_keep",
    "org.niti.v1.secret.authorize": "auth_admin_keep",
    "org.niti.v1.policy.set": "auth_admin_keep",
}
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
    def test_helper(self):
        actions = _items(HELPER_XML)
        self.assertEqual(sorted(a.get("id") for a in actions), sorted(HELPER_ROWS))
        for action in actions:
            argv1, active = HELPER_ROWS[action.get("id")]
            self.assertEqual(_defaults(action), sorted(BASE_DEFAULTS + [("allow_active", active)]))
            self.assertEqual(_annotates(action), sorted([
                ("org.freedesktop.policykit.exec.path", HELPER_BIN),
                ("org.freedesktop.policykit.exec.argv1", argv1)]))

    def test_v1(self):
        actions = _items(V1_XML)
        self.assertEqual(sorted(a.get("id") for a in actions), sorted(V1_ROWS))
        for action in actions:
            self.assertEqual(_defaults(action), sorted(BASE_DEFAULTS + [("allow_active", "auth_admin_keep")]))
            self.assertEqual(_annotates(action), [("org.freedesktop.policykit.owner", "unix-user:niti")])
