"""NetworkManager Wi-Fi profile contract with isolated provider doubles."""
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "package/contents/scripts"))
import backend
from niti.network import NetworkError

PSK = "fixture-passphrase"


class Nmcli:
    def __init__(self, known=(), up_code=0):
        self.calls = []
        self.known = set(known)
        self.up_code = up_code
        self.passwd_files = []

    def __call__(self, cmd, timeout=10, input_data=None, *, pass_fds=()):
        self.calls.append(list(cmd))
        if cmd[:5] == ["nmcli", "-g", "NAME", "connection", "show"]:
            name = cmd[5]
            return (0, name, "") if name in self.known else (10, "", "not found")
        if cmd[:3] == ["nmcli", "connection", "add"]:
            self.known.add(cmd[cmd.index("con-name") + 1])
            return 0, "", ""
        if cmd[:3] == ["nmcli", "connection", "up"]:
            path = cmd[cmd.index("passwd-file") + 1]
            self.passwd_files.append((cmd, Path(path).read_text()))
            if self.up_code:
                return self.up_code, "", "activation rejected"
            return 0, "activated", ""
        if cmd[:3] == ["nmcli", "connection", "delete"]:
            self.known.discard(cmd[3])
            return 0, "", ""
        if cmd[:3] == ["nmcli", "device", "reapply"]:
            return 0, "applied", ""
        raise AssertionError(cmd)


class NmWifiProfile(unittest.TestCase):
    def setUp(self):
        self.nmcli = Nmcli()
        self.check_owner = Mock()
        patcher = patch.object(backend, "run_cmd", self.nmcli)
        patcher.start()
        self.addCleanup(patcher.stop)

    def connect(self, iface):
        return backend.nm_wifi_connect("Lab", PSK, iface, self.check_owner)

    def test_profile_is_created_unbound(self):
        self.assertTrue(self.connect("wlan0")["success"])
        add = self.nmcli.calls[1]
        self.assertEqual(add[:5], ["nmcli", "connection", "add", "type", "wifi"])
        options = dict(zip(add[5::2], add[6::2]))
        self.assertEqual(options["con-name"], "niti-Lab")
        self.assertEqual(options["ssid"], "Lab")
        # Unbound: no adapter in the profile, so any adapter can activate it.
        self.assertNotIn("ifname", options)
        self.assertNotIn("wlan0", add)
        # No activation until the caller names the adapter.
        self.assertEqual(options["autoconnect"], "no")

    def test_activation_names_the_selected_adapter(self):
        self.connect("wlan0")
        up = self.nmcli.calls[2]
        self.assertEqual(up[:5], ["nmcli", "connection", "up", "id", "niti-Lab"])
        self.assertEqual(up[up.index("ifname") + 1], "wlan0")
        self.assertIn("passwd-file", up)

    def test_profile_named_for_ssid_serves_another_adapter(self):
        self.nmcli.known.add("niti-Lab")
        self.assertTrue(self.connect("wlan1")["success"])
        self.assertEqual(len(self.nmcli.calls), 2)
        show, up = self.nmcli.calls
        self.assertEqual(show, ["nmcli", "-g", "NAME", "connection", "show", "niti-Lab"])
        arguments = up[up.index("ifname") + 1:]
        self.assertEqual(arguments[0], "wlan1")
        self.assertEqual(arguments[1], "passwd-file")

    def test_psk_reaches_nmcli_only_through_the_passwd_file(self):
        self.connect("wlan0")
        for cmd in self.nmcli.calls:
            self.assertTrue(PSK not in " ".join(cmd))
        cmd, content = self.nmcli.passwd_files[0]
        self.assertTrue(content == f"802-11-wireless-security.psk:{PSK}\n")
        self.assertFalse(Path(cmd[-1]).exists())

    def test_failed_activation_of_a_created_profile_deletes_it(self):
        self.nmcli.up_code = 4
        self.assertFalse(self.connect("wlan0")["success"])
        self.assertEqual(self.nmcli.calls[-1], ["nmcli", "connection", "delete", "niti-Lab"])

    def test_conflict_after_profile_creation_blocks_activation(self):
        def check_owner():
            if "niti-Lab" in self.nmcli.known:
                raise NetworkError("owner_conflict")

        self.check_owner = check_owner
        with self.assertRaisesRegex(NetworkError, "owner_conflict"):
            self.connect("wlan0")
        self.assertEqual(self.nmcli.calls[-1][:3], ["nmcli", "connection", "add"])
        self.assertEqual(self.nmcli.passwd_files, [])


class NmWifiSecretProcess(unittest.TestCase):
    def test_activation_inherits_only_anonymous_password_file_and_never_relays_echo(self):
        run = subprocess.run
        probe = """
import os, sys
from pathlib import Path
path = Path(sys.argv[-1])
assert path.stat().st_nlink == 0
record = path.read_bytes()
key, value = record.rstrip(b'\\n').split(b':', 1)
assert key == b'802-11-wireless-security.psk' and value
assert value not in Path('/proc/self/cmdline').read_bytes()
assert value not in Path('/proc/self/environ').read_bytes()
sys.stdout.buffer.write(value)
sys.stderr.buffer.write(value)
sys.exit(int(sys.argv[1]))
"""
        for status in (0, 4):
            observed = []

            def provider(cmd, **kwargs):
                if cmd[:3] == ["nmcli", "-g", "NAME"]:
                    return subprocess.CompletedProcess(cmd, 0, "niti-Lab", "")
                if cmd[:3] != ["nmcli", "connection", "up"]:
                    observed.append(False)
                    return subprocess.CompletedProcess(cmd, 1, "", "")
                result = run([sys.executable, "-I", "-B", "-c", probe, str(status), *cmd], **kwargs)
                observed.append(result.returncode == status and result.stdout == result.stderr == PSK)
                return result

            with patch.object(backend.subprocess, "run", provider):
                reply = backend.nm_wifi_connect("Lab", PSK, "wlan0", Mock())
            self.assertEqual(observed, [True])
            self.assertTrue(PSK not in str(reply))
            self.assertEqual(reply["success"], status == 0)

    def test_password_file_failure_blocks_creation_and_activation(self):
        for lookup in [(0, "niti-Lab", ""), (10, "", "not found")]:
            with (patch.object(backend, "run_cmd", return_value=lookup) as command,
                  patch.object(os, "memfd_create", side_effect=OSError)):
                with self.assertRaises(OSError):
                    backend.nm_wifi_connect("Lab", PSK, "wlan0", Mock())
            self.assertEqual(command.call_count, 1)


class NmLinkActions(unittest.TestCase):
    def setUp(self):
        self.nmcli = Nmcli()
        patcher = patch.object(backend, "run_cmd", self.nmcli)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_renew_is_not_reported_as_reapply(self):
        result = backend.nm_link_action("renew", "eth0")
        self.assertEqual(self.nmcli.calls, [])
        self.assertEqual(result, {"success": False, "action": "renew", "link": "eth0",
                                  "error": "renew_unsupported"})

    def test_reconfigure_reapplies_the_connection(self):
        result = backend.nm_link_action("reconfigure", "eth0")
        self.assertEqual(self.nmcli.calls, [["nmcli", "device", "reapply", "eth0"]])
        self.assertTrue(result["success"])


class NetworkdLinkActions(unittest.TestCase):
    def test_conflict_after_up_blocks_reconfigure_and_renew(self):
        def check_owner():
            if command.called:
                raise NetworkError("owner_conflict")

        with patch.object(backend, "run_cmd", return_value=(0, "", "")) as command:
            with self.assertRaisesRegex(NetworkError, "owner_conflict"):
                backend.netd_link_action("up", "eth0", check_owner)
        command.assert_called_once_with(["networkctl", "up", "eth0"])


if __name__ == "__main__":
    unittest.main()
