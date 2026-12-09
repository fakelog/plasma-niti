import base64
import contextlib
import io
import json
import os
import sys
import unittest
from unittest import mock

SCRIPTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "package", "contents", "scripts",
)
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import backend  # noqa: E402


SECRET = "S3cret-Pass!word"
SECRET_B64 = base64.b64encode(SECRET.encode()).decode()
CERT_ID = "sha256:" + "ab" * 32


def run_main(*argv, stdin=None, env=None):
    """Run backend.main() and return its single JSON document.

    `env` is merged into the environment; pass {"NITI_SECRET_B64": ""} to make
    sure no secret is visible to the command.
    """
    out = io.StringIO()
    with mock.patch.object(sys, "argv", ["backend.py", *argv]), \
            mock.patch.dict(os.environ, env or {}), \
            contextlib.redirect_stdout(out):
        if env is not None and not env.get("NITI_SECRET_B64"):
            os.environ.pop("NITI_SECRET_B64", None)
        if stdin is not None:
            raw = stdin if isinstance(stdin, str) else json.dumps(stdin)
            with mock.patch.object(sys, "stdin", io.StringIO(raw)):
                backend.main()
        else:
            backend.main()
    return json.loads(out.getvalue())


def helper_proc(payload, returncode=0, stderr=""):
    return mock.Mock(returncode=returncode, stdout=json.dumps(payload), stderr=stderr)


def cmds_of(run_mock):
    return [call.args[0] for call in run_mock.call_args_list]


@contextlib.contextmanager
def helper_available(which=("pkexec",)):
    with mock.patch("backend.os.access",
                    side_effect=lambda path, mode: path == backend.HELPER_BIN), \
            mock.patch("backend.shutil.which",
                       side_effect=lambda name: "/usr/bin/" + name if name in which else None):
        yield


class HelperBridgeTest(unittest.TestCase):
    def setUp(self):
        backend.reset_helper_state()

    def test_request_goes_to_pkexec_over_stdin(self):
        with helper_available(), mock.patch(
            "backend.subprocess.run",
            return_value=helper_proc({"ok": True, "data": {"id": "corp-vpn"}}),
        ) as run:
            result = backend.run_helper("vpn", "delete", {"id": "corp-vpn"})

        self.assertEqual(result, {"ok": True, "data": {"id": "corp-vpn"}})
        self.assertEqual(run.call_args.args[0], ["pkexec", backend.HELPER_BIN, "vpn"])
        self.assertEqual(json.loads(run.call_args.kwargs["input"]),
                         {"action": "delete", "payload": {"id": "corp-vpn"}})

    def test_denied_maps_to_auth_required_with_russian_detail(self):
        with helper_available(), mock.patch(
            "backend.subprocess.run",
            return_value=helper_proc({"ok": False, "error": "denied"}),
        ):
            res = backend.run_helper("vpn", "save", {"name": "x"})

        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "auth_required")
        self.assertIn("права администратора", res["detail"])

    def test_pkexec_dismissal_maps_to_auth_required(self):
        for code in (126, 127):
            with self.subTest(returncode=code):
                backend.reset_helper_state()
                with helper_available(), mock.patch(
                    "backend.subprocess.run",
                    return_value=mock.Mock(returncode=code, stdout="", stderr=""),
                ):
                    res = backend.run_helper("cert", "list")
                self.assertEqual(res["error"], "auth_required")

    def test_not_installed_and_service_unavailable_are_mapped(self):
        with helper_available(), mock.patch(
            "backend.subprocess.run",
            return_value=helper_proc({"ok": False, "error": "not_installed"}),
        ):
            res = backend.run_helper("vpn", "status")
        self.assertEqual(res["error"], "not_installed")
        self.assertIn("strongSwan", res["detail"])

        backend.reset_helper_state()
        with helper_available(), mock.patch(
            "backend.subprocess.run",
            return_value=helper_proc({"ok": False, "error": "service_unavailable"}),
        ):
            res = backend.run_helper("vpn", "connect", {"id": "corp-vpn"})
        self.assertEqual(res["error"], "service_unavailable")
        self.assertIn("strongswan.service", res["detail"])

    def test_helper_detail_is_passed_through_and_secret_is_not_exported(self):
        with helper_available(), mock.patch(
            "backend.subprocess.run",
            return_value=helper_proc({"ok": False, "error": "invalid_arg",
                                      "detail": "server_id обязателен"}),
        ) as run, mock.patch.dict(os.environ, {"NITI_SECRET_B64": SECRET_B64}):
            res = backend.run_helper("vpn", "save", {"name": "x"})

        self.assertEqual(res["detail"], "server_id обязателен")
        self.assertNotIn("NITI_SECRET_B64", run.call_args.kwargs["env"])

    def test_missing_helper_degrades_and_is_not_retried(self):
        with mock.patch("backend.os.access", return_value=False), \
                mock.patch("backend.subprocess.run") as run:
            first = backend.run_helper("vpn", "status")
            second = backend.run_helper("cert", "list")

        self.assertEqual(first["error"], "not_installed")
        self.assertIn("niti-helper", first["detail"])
        self.assertEqual(second["error"], "not_installed")
        run.assert_not_called()

    def test_unavailable_helper_skips_further_calls_in_the_process(self):
        with mock.patch("backend.os.access", return_value=False), \
                mock.patch("backend.subprocess.run") as run:
            backend.run_helper("cert", "list")
            result = backend.run_helper("trust", "list")

        run.assert_not_called()
        self.assertEqual(result["error"], "not_installed")

    def test_unknown_group_is_rejected(self):
        with self.assertRaises(ValueError):
            backend.run_helper("network", "status")


class VpnCommandsTest(unittest.TestCase):
    def setUp(self):
        backend.reset_helper_state()

    def test_vpn_status_shape(self):
        service = {"installed": True, "active": True, "vici": True}
        profiles = [{"id": "corp-vpn", "name": "Corporate VPN"}]
        sas = [{"id": "corp-vpn", "state": "ESTABLISHED"}]
        with mock.patch.object(backend, "run_helper",
                               return_value={"ok": True, "data": {
                                   "service": service, "profiles": profiles, "sas": sas,
                               }}) as run:
            res = backend.vpn_status()

        self.assertEqual(res, {"service": service, "profiles": profiles, "sas": sas})
        self.assertEqual(run.call_args.args[:2], ("vpn-read", "status"))

    def test_vpn_commands_return_documented_keys(self):
        data = {"id": "corp-vpn", "initiated": True, "terminated": True}
        cases = [
            ("vpn_delete", "delete", {"ok": True, "id": "corp-vpn"}),
            ("vpn_connect", "connect", {"ok": True, "id": "corp-vpn", "initiated": True}),
            ("vpn_disconnect", "disconnect",
             {"ok": True, "id": "corp-vpn", "terminated": True}),
        ]
        for command, action, expected in cases:
            with self.subTest(command=command):
                with mock.patch.object(backend, "run_helper",
                                       return_value={"ok": True, "data": data}) as run:
                    res = getattr(backend, command)("corp-vpn")
                self.assertEqual(res, expected)
                self.assertEqual(run.call_args.args[:3],
                                 ("vpn", action, {"id": "corp-vpn"}))

    def test_vpn_diagnostics_asks_for_200_lines(self):
        with mock.patch.object(backend, "run_helper",
                               return_value={"ok": True, "data": {"entries": []}}) as run:
            res = backend.vpn_diagnostics("corp-vpn")
        self.assertEqual(res, {"entries": []})
        self.assertEqual(run.call_args.args[2], {"id": "corp-vpn", "lines": 200})

    def test_invalid_id_is_rejected_before_the_helper(self):
        with mock.patch.object(backend, "run_helper") as run:
            res = backend.vpn_delete("../etc/passwd")
        self.assertEqual(res["error"], "invalid_arg")
        run.assert_not_called()

    def test_vpn_save_reads_body_from_stdin_and_secret_from_env(self):
        profile = {"name": "Corporate VPN", "gateway": "vpn.example.com",
                   "eap_secret": "from-body"}
        with mock.patch.object(backend, "run_helper",
                               return_value={"ok": True, "data": {"id": "corp-vpn"}}) as run, \
                mock.patch("backend.detect_backend", return_value="NetworkManager"):
            res = run_main("vpn_save", stdin=profile, env={"NITI_SECRET_B64": SECRET_B64})

        self.assertEqual(res, {"ok": True, "id": "corp-vpn"})
        payload = run.call_args.args[2]
        self.assertEqual(payload["name"], "Corporate VPN")
        self.assertEqual(payload["eap_secret"], SECRET)
        self.assertNotIn(SECRET, json.dumps(res))

    def test_vpn_save_without_body_is_invalid_arg(self):
        with mock.patch.object(backend, "run_helper") as run, \
                mock.patch("backend.detect_backend", return_value="NetworkManager"):
            res = run_main("vpn_save", stdin="")
        self.assertEqual(res["error"], "invalid_arg")
        run.assert_not_called()

    def test_secret_is_ignored_by_commands_that_do_not_accept_it(self):
        with mock.patch.object(backend, "run_helper",
                               return_value={"ok": True, "data": {"id": "corp-vpn"}}) as run, \
                mock.patch("backend.detect_backend", return_value="NetworkManager"):
            run_main("vpn_delete", "corp-vpn", env={"NITI_SECRET_B64": SECRET_B64})

        self.assertEqual(run.call_args.args[2], {"id": "corp-vpn"})
        self.assertNotIn(SECRET, json.dumps(run.call_args.args[2]))


class CertTrustCommandsTest(unittest.TestCase):
    def setUp(self):
        backend.reset_helper_state()

    def test_certs_list_shape(self):
        personal = [{"id": CERT_ID, "kind": "personal"}]
        ca = [{"id": "sha256:" + "cd" * 32, "kind": "ca"}]
        with mock.patch.object(backend, "run_helper",
                               return_value={"ok": True, "data": {
                                   "personal": personal, "ca": ca}}) as run:
            res = backend.certs_list()
        self.assertEqual(res, {"personal": personal, "ca": ca})
        self.assertEqual(run.call_args.args[:2], ("cert-read", "list"))

    def test_trust_list_shape(self):
        anchors = [{"id": CERT_ID, "label": "Example CA"}]
        with mock.patch.object(backend, "run_helper",
                               return_value={"ok": True, "data": {"anchors": anchors}}) as run:
            res = backend.trust_list()
        self.assertEqual(res, {"anchors": anchors})
        self.assertEqual(run.call_args.args[:2], ("trust-read", "list"))

    def test_trust_add_and_remove(self):
        with mock.patch.object(backend, "run_helper",
                               return_value={"ok": True, "data": {"id": CERT_ID,
                                                                  "added": True}}) as run:
            res = backend.trust_add(CERT_ID)
        self.assertEqual(res, {"ok": True, "id": CERT_ID})
        self.assertEqual(run.call_args.args[:3], ("trust", "add", {"id": CERT_ID}))

        with mock.patch.object(backend, "run_helper",
                               return_value={"ok": True, "data": {"id": CERT_ID,
                                                                  "removed": True}}) as run:
            res = backend.trust_remove(CERT_ID)
        self.assertEqual(res, {"ok": True, "id": CERT_ID})
        self.assertEqual(run.call_args.args[:3], ("trust", "remove", {"id": CERT_ID}))

    def test_cert_import_passes_password_only_in_the_stdin_payload(self):
        body = {"filename": "corp.p12", "content_b64": "MIIB", "kind": "auto"}
        imported = [{"id": CERT_ID}]
        with mock.patch.object(backend, "run_helper",
                               return_value={"ok": True, "data": {"imported": imported}}) as run, \
                mock.patch("backend.detect_backend", return_value="NetworkManager"):
            res = run_main("cert_import", stdin=body, env={"NITI_SECRET_B64": SECRET_B64})

        self.assertEqual(res, {"ok": True, "imported": imported})
        payload = run.call_args.args[2]
        self.assertEqual(payload["filename"], "corp.p12")
        self.assertEqual(payload["password"], SECRET)
        self.assertNotIn(SECRET, json.dumps(res))

    def test_cert_import_without_content_is_invalid_arg(self):
        with mock.patch.object(backend, "run_helper") as run, \
                mock.patch("backend.detect_backend", return_value="NetworkManager"):
            res = run_main("cert_import", stdin={"filename": "corp.p12"})
        self.assertEqual(res["error"], "invalid_arg")
        run.assert_not_called()

    def test_cert_delete_rejects_non_fingerprint_ids(self):
        with mock.patch.object(backend, "run_helper") as run:
            res = backend.cert_delete("corp.p12")
        self.assertEqual(res["error"], "invalid_arg")
        run.assert_not_called()


class StatusVpnTest(unittest.TestCase):
    def setUp(self):
        backend.reset_helper_state()
        self.base_status = {"backend": "NetworkManager", "online": True,
                            "active_link": "wlan0", "links": [], "wifi": {}}

    def test_status_carries_vpn_summary_from_one_helper_call(self):
        data = {
            "service": {"installed": True, "active": True, "vici": True},
            "profiles": [{"id": "corp-vpn", "name": "Corporate VPN"}],
            "sas": [{"id": "corp-vpn", "state": "ESTABLISHED"}],
        }
        with mock.patch("backend.detect_backend", return_value="NetworkManager"), \
                mock.patch.object(backend, "nm_get_status",
                                  return_value=dict(self.base_status)), \
                mock.patch.object(backend, "run_helper",
                                  return_value={"ok": True, "data": data}) as run:
            res = run_main("status")

        self.assertEqual(res["vpn"], {
            "installed": True, "active": True, "established": 1,
            "connected": [{"id": "corp-vpn", "name": "Corporate VPN"}],
        })
        self.assertEqual(run.call_count, 1)

    def test_status_degrades_when_strongswan_is_absent(self):
        with mock.patch("backend.detect_backend", return_value="NetworkManager"), \
                mock.patch.object(backend, "nm_get_status",
                                  return_value=dict(self.base_status)), \
                mock.patch.object(backend, "run_helper",
                                  return_value={"ok": False, "error": "not_installed",
                                                "detail": "strongSwan не установлен."}), \
                mock.patch("backend.shutil.which", return_value=None):
            res = run_main("status")

        self.assertFalse(res["vpn"]["installed"])
        self.assertEqual(res["vpn"]["established"], 0)
        self.assertEqual(res["vpn"]["connected"], [])
        self.assertIn("strongSwan", res["vpn"]["error"])

    def test_status_degrades_when_helper_is_missing(self):
        with mock.patch("backend.detect_backend", return_value="systemd-networkd"), \
                mock.patch.object(backend, "netd_get_status",
                                  return_value=dict(self.base_status)), \
                mock.patch("backend.os.access", return_value=False):
            res = run_main("status")

        self.assertEqual(res["vpn"]["established"], 0)
        self.assertIn("niti-helper", res["vpn"]["error"])


class WifiSecretTest(unittest.TestCase):
    def test_nmcli_receives_the_psk_via_passwd_file_only(self):
        seen = []

        def fake_run_cmd(cmd, timeout=10, input_data=None):
            seen.append(list(cmd))
            return (0, "Connection activated", "")

        with mock.patch("backend.run_cmd", side_effect=fake_run_cmd), \
                mock.patch("backend.detect_backend", return_value="NetworkManager"), \
                mock.patch.dict(os.environ, {"NITI_SECRET_B64": SECRET_B64}):
            res = run_main("wifi_connect", "Corp")

        self.assertTrue(res["success"])
        self.assertNotIn(SECRET, json.dumps(seen))
        self.assertTrue(any("passwd-file" in cmd for cmd in seen))
        up = next(cmd for cmd in seen if "passwd-file" in cmd)
        self.assertIn("up", up)

    def test_nmcli_error_text_never_echoes_the_secret(self):
        def fake_run_cmd(cmd, timeout=10, input_data=None):
            if "add" in cmd:
                return (0, "", "")
            if "up" in cmd:
                return (10, "", f"Error: secrets were required ({SECRET})")
            return (0, "", "")

        with mock.patch("backend.run_cmd", side_effect=fake_run_cmd), \
                mock.patch("backend.detect_backend", return_value="NetworkManager"), \
                mock.patch.dict(os.environ, {"NITI_SECRET_B64": SECRET_B64}):
            res = run_main("wifi_connect", "Corp")

        self.assertFalse(res["success"])
        self.assertNotIn(SECRET, json.dumps(res))

    def test_iwctl_passphrase_goes_over_stdin_not_argv(self):
        seen = []

        def fake_run_cmd(cmd, timeout=10, input_data=None):
            seen.append((list(cmd), input_data))
            return (0, "", "")

        wifi = {"available": True, "primary_interface": "wlan0", "backend": "iwd",
                "interfaces": ["wlan0"], "connected": None}
        with mock.patch("backend.run_cmd", side_effect=fake_run_cmd), \
                mock.patch.object(backend, "netd_get_status", return_value={"wifi": wifi}), \
                mock.patch("backend.detect_backend", return_value="systemd-networkd"), \
                mock.patch("backend.time.sleep"), \
                mock.patch("backend.shutil.which", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch.dict(os.environ, {"NITI_SECRET_B64": SECRET_B64}):
            res = run_main("wifi_connect", "Corp")

        self.assertTrue(res["success"])
        argv, stdin_data = next((cmd, inp) for cmd, inp in seen
                                if cmd[:3] == ["iwctl", "station", "wlan0"])
        self.assertNotIn("-P", argv)
        self.assertNotIn("--passphrase", json.dumps(argv))
        self.assertNotIn(SECRET, json.dumps(argv))
        self.assertEqual(stdin_data, SECRET + "\n")

    def test_invalid_secret_encoding_is_reported_without_echoing_it(self):
        with mock.patch("backend.run_cmd") as run, \
                mock.patch("backend.detect_backend", return_value="NetworkManager"), \
                mock.patch.dict(os.environ, {"NITI_SECRET_B64": "not base64!!"}):
            res = run_main("wifi_connect", "Corp")

        self.assertFalse(res["success"])
        self.assertIn("NITI_SECRET_B64", res["error"])
        run.assert_not_called()


class WifiScanDispatchTest(unittest.TestCase):
    def test_dispatcher_passes_the_interface_to_netd_wifi_scan(self):
        with mock.patch("backend.detect_backend", return_value="systemd-networkd"), \
                mock.patch.object(backend, "netd_wifi_scan",
                                  return_value={"success": True, "networks": []}) as scan:
            res = run_main("wifi_scan", "wlan1")

        self.assertTrue(res["success"])
        self.assertEqual(scan.call_args.args[0], "wlan1")

    def test_dispatcher_passes_the_interface_to_nm_wifi_scan(self):
        with mock.patch("backend.detect_backend", return_value="NetworkManager"), \
                mock.patch.object(backend, "nm_wifi_scan",
                                  return_value={"success": True, "networks": []}) as scan:
            run_main("wifi_scan", "wlan1")

        self.assertEqual(scan.call_args.args[0], "wlan1")


class NetdStatusTest(unittest.TestCase):
    def test_malformed_ip_json_does_not_abort_status(self):
        def fake_run_cmd(cmd, timeout=10, input_data=None):
            if cmd[:3] == ["systemctl", "is-active", "systemd-networkd"]:
                return (0, "active", "")
            if cmd == ["networkctl", "--json=short"]:
                return (0, '{"OperationalState": "routable"}', "")
            if cmd == ["networkctl", "status", "--json=short"]:
                return (0, '{"Interfaces": []}', "")
            if cmd == ["ip", "-j", "addr"]:
                return (0, "this is not json", "")
            if cmd == ["ip", "-j", "route"]:
                return (0, "[]", "")
            if cmd == ["resolvectl", "status", "--json=short"]:
                return (0, "[]", "")
            return (1, "", "")

        with mock.patch("backend.run_cmd", side_effect=fake_run_cmd), \
                mock.patch("backend.get_netd_wifi_iface_info",
                           return_value={"usable": False, "backend": "none", "ssid": None,
                                         "signal": 0, "security": ""}), \
                mock.patch("backend.os.listdir", return_value=["lo"]):
            res = backend.netd_get_status()

        self.assertEqual(res["backend"], "systemd-networkd")
        self.assertEqual(res["links"], [])
        self.assertFalse(res["online"])


class NetdWifiTest(unittest.TestCase):
    def setUp(self):
        self.wifi_iwd = {"available": True, "primary_interface": "wlan0", "backend": "iwd",
                         "interfaces": ["wlan0"], "connected": None}
        self.wifi_wpa = dict(self.wifi_iwd, backend="wpa_supplicant")

    def test_iwd_scan_reports_failure_instead_of_an_empty_success(self):
        def fake_run_cmd(cmd, timeout=10, input_data=None):
            if cmd[3] == "scan":
                return (0, "", "")
            if cmd[3] == "show":
                return (0, "  Scanning  no\n  State     disconnected\n", "")
            if cmd[3] == "get-networks":
                return (1, "", "iwd is not running")
            return (0, "", "")

        with mock.patch("backend.run_cmd", side_effect=fake_run_cmd), \
                mock.patch.object(backend, "netd_get_status",
                                  return_value={"wifi": self.wifi_iwd}), \
                mock.patch("backend.shutil.which", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch("backend.time.sleep"):
            res = backend.netd_wifi_scan("wlan0")

        self.assertFalse(res["success"])
        self.assertEqual(res["networks"], [])
        self.assertIn("iwd is not running", res["error"])

    def test_iwd_scan_waits_for_the_station_to_stop_scanning(self):
        order = []
        states = iter(["yes", "yes", "no"])

        def fake_run_cmd(cmd, timeout=10, input_data=None):
            order.append(list(cmd))
            if cmd[3] == "scan":
                return (0, "", "")
            if cmd[3] == "show":
                return (0, f"  Scanning  {next(states)}\n", "")
            if cmd[3] == "get-networks":
                return (0, "  Techgard  psk  ****\n", "")
            return (0, "", "")

        with mock.patch("backend.run_cmd", side_effect=fake_run_cmd), \
                mock.patch.object(backend, "netd_get_status",
                                  return_value={"wifi": self.wifi_iwd}), \
                mock.patch("backend.shutil.which", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch("backend.time.sleep"):
            res = backend.netd_wifi_scan("wlan0")

        self.assertTrue(res["success"])
        names = [cmd[3] for cmd in order if cmd[:3] == ["iwctl", "station", "wlan0"]]
        self.assertEqual(names, ["scan", "show", "show", "show", "get-networks"])
        self.assertEqual(res["networks"][0]["ssid"], "Techgard")

    def test_iwd_scan_polling_is_bounded(self):
        def fake_run_cmd(cmd, timeout=10, input_data=None):
            if cmd[3] == "scan":
                return (0, "", "")
            if cmd[3] == "show":
                return (0, "  Scanning  yes\n", "")
            return (1, "", "unexpected")

        with mock.patch("backend.run_cmd", side_effect=fake_run_cmd), \
                mock.patch.object(backend, "netd_get_status",
                                  return_value={"wifi": self.wifi_iwd}), \
                mock.patch("backend.shutil.which", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch("backend.time.sleep"), mock.patch("backend.time.monotonic") as clock:
            clock.side_effect = [0.0, 0.0] + [float(i) for i in range(1, 200)]
            res = backend.netd_wifi_scan("wlan0")

        self.assertFalse(res["success"])
        self.assertIn("did not finish", res["error"])

    def test_wpa_scan_failure_is_reported(self):
        def fake_run_cmd(cmd, timeout=10, input_data=None):
            if cmd[-1] == "scan":
                return (1, "", "Could not connect to wpa_supplicant")
            return (0, "", "")

        with mock.patch("backend.run_cmd", side_effect=fake_run_cmd), \
                mock.patch.object(backend, "netd_get_status",
                                  return_value={"wifi": self.wifi_wpa}), \
                mock.patch("backend.shutil.which", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch("backend.time.sleep"):
            res = backend.netd_wifi_scan("wlan0")

        self.assertFalse(res["success"])
        self.assertEqual(res["networks"], [])
        self.assertIn("wpa_supplicant", res["error"])

    def test_wpa_scan_returns_networks_from_scan_results(self):
        def fake_run_cmd(cmd, timeout=10, input_data=None):
            if cmd[-1] == "scan":
                return (0, "OK", "")
            if cmd[-1] == "scan_results":
                return (0, "bssid / frequency / signal level / flags / ssid\n"
                            "aa:bb:cc:dd:ee:ff\t2412\t-60\t[WPA2-PSK-CCMP][ESS]\tTechgard", "")
            return (0, "", "")

        with mock.patch("backend.run_cmd", side_effect=fake_run_cmd), \
                mock.patch.object(backend, "netd_get_status",
                                  return_value={"wifi": self.wifi_wpa}), \
                mock.patch("backend.shutil.which", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch("backend.time.sleep"):
            res = backend.netd_wifi_scan("wlan0")

        self.assertTrue(res["success"])
        self.assertEqual(res["networks"][0]["ssid"], "Techgard")
        self.assertEqual(res["networks"][0]["security"], "wpa2")
        self.assertGreater(res["networks"][0]["signal"], 0)

    def test_connect_does_not_use_iwctl_when_wpa_supplicant_is_active(self):
        seen = []

        def fake_run_cmd(cmd, timeout=10, input_data=None):
            seen.append(list(cmd))
            return (0, "", "")

        with mock.patch("backend.run_cmd", side_effect=fake_run_cmd), \
                mock.patch.object(backend, "netd_get_status",
                                  return_value={"wifi": self.wifi_wpa}), \
                mock.patch("backend.shutil.which", side_effect=lambda n: "/usr/bin/" + n), \
                mock.patch("backend.time.sleep"):
            res = backend.netd_wifi_connect("Corp", "pw", "wlan0")

        self.assertFalse(res["success"])
        self.assertFalse(any(cmd[:1] == ["iwctl"] for cmd in seen))


class WifiRadioTest(unittest.TestCase):
    def test_nm_radio_uses_nmcli_with_the_requested_state(self):
        with mock.patch("backend.run_cmd", return_value=(0, "", "")) as run, \
                mock.patch("backend.detect_backend", return_value="NetworkManager"):
            off = run_main("wifi_radio", "off")
            on = run_main("wifi_radio", "on")

        self.assertTrue(off["success"])
        self.assertEqual(off["radio"], "off")
        self.assertTrue(on["success"])
        self.assertEqual(on["radio"], "on")
        self.assertEqual(cmds_of(run), [["nmcli", "radio", "wifi", "off"],
                                        ["nmcli", "radio", "wifi", "on"]])

    def test_radio_output_never_carries_the_secret(self):
        with mock.patch("backend.run_cmd", return_value=(1, "", "radio failed")), \
                mock.patch("backend.detect_backend", return_value="NetworkManager"), \
                mock.patch.dict(os.environ, {"NITI_SECRET_B64": SECRET_B64}):
            res = run_main("wifi_radio", "off")

        self.assertFalse(res["success"])
        self.assertNotIn(SECRET, json.dumps(res))

    def test_nm_radio_reports_the_nmcli_failure_text(self):
        with mock.patch("backend.run_cmd",
                        return_value=(10, "", "Error: Device 'wifi' not found")), \
                mock.patch("backend.detect_backend", return_value="NetworkManager"):
            res = run_main("wifi_radio", "on")

        self.assertFalse(res["success"])
        self.assertIn("not found", res["message"])

    def test_radio_arg_must_be_exactly_on_or_off(self):
        for arg in ("toggle", "ON", "1", "true", "off ", ""):
            with self.subTest(arg=arg):
                with mock.patch("backend.run_cmd") as run, \
                        mock.patch("backend.detect_backend",
                                   return_value="NetworkManager"):
                    res = run_main("wifi_radio", arg)

                self.assertFalse(res["success"])
                self.assertIn("on", res["error"])
                self.assertIn("off", res["error"])
                run.assert_not_called()

    def test_missing_radio_arg_is_rejected(self):
        with mock.patch("backend.run_cmd") as run, \
                mock.patch("backend.detect_backend", return_value="NetworkManager"):
            res = run_main("wifi_radio")

        self.assertFalse(res["success"])
        run.assert_not_called()

    def test_networkd_refuses_instead_of_guessing_rfkill(self):
        with mock.patch("backend.run_cmd") as run, \
                mock.patch("backend.detect_backend", return_value="systemd-networkd"):
            res = run_main("wifi_radio", "on")

        self.assertFalse(res["success"])
        self.assertEqual(res["error"],
                         "Переключение радио поддерживается только через NetworkManager")
        run.assert_not_called()


class NetdLinkActionTest(unittest.TestCase):
    def test_connect_reports_networkctl_failure(self):
        with mock.patch("backend.run_cmd",
                        return_value=(4, "", "Failed to bring up eth0")) as run:
            res = backend.netd_link_action("connect", "eth0")

        self.assertFalse(res["success"])
        self.assertIn("Failed to bring up eth0", res["message"])
        self.assertEqual(cmds_of(run)[1], ["networkctl", "up", "eth0"])

    def test_disconnect_reports_networkctl_failure(self):
        with mock.patch("backend.run_cmd",
                        return_value=(4, "", "Unit is not running")):
            res = backend.netd_link_action("disconnect", "eth0")

        self.assertFalse(res["success"])
        self.assertIn("Unit is not running", res["message"])

    def test_connect_success(self):
        with mock.patch("backend.run_cmd", return_value=(0, "", "")):
            res = backend.netd_link_action("connect", "eth0")

        self.assertTrue(res["success"])
        self.assertEqual(res["link"], "eth0")


class ServiceActionTest(unittest.TestCase):
    def test_service_action_runs_systemctl_and_reports_success(self):
        with mock.patch("backend.detect_backend", return_value="systemd-networkd"), \
                mock.patch("backend.run_cmd", return_value=(0, "", "")) as run:
            res = run_main("service_action", "restart")

        self.assertTrue(res["success"])
        self.assertEqual(res["action"], "restart")
        self.assertEqual(cmds_of(run),
                         [["systemctl", "restart", "systemd-networkd"]])

    def test_service_action_reports_failure(self):
        with mock.patch("backend.detect_backend", return_value="systemd-networkd"), \
                mock.patch("backend.run_cmd",
                           return_value=(1, "", "Unit systemd-networkd.service not found")):
            res = run_main("service_action", "start")

        self.assertFalse(res["success"])
        self.assertIn("not found", res["output"])

    def test_unknown_service_action_is_rejected(self):
        with mock.patch("backend.detect_backend", return_value="systemd-networkd"), \
                mock.patch("backend.run_cmd") as run:
            res = run_main("service_action", "explode")

        self.assertFalse(res["success"])
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
