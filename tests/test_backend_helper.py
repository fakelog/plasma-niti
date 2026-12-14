"""run_helper envelope parsing driven through public routes on a fake process boundary.

subprocess.run is a fixed answer table; backend.os.environ is replaced by a
fixture dict per case, so the real environment is never read or mutated.
"""
import base64
import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "package/contents/scripts"))
import backend

SENTINEL = "fixture-evil-detail"


class FakeRunner:
    def __init__(self, code=0, out="", err=""):
        self.code, self.out, self.err, self.calls = code, out, err, []

    def __call__(self, cmd, timeout=10, input=None, capture_output=None, text=None, env=None):
        self.calls.append({"cmd": list(cmd), "input": input, "env": env})
        return subprocess.CompletedProcess(cmd, self.code, self.out, self.err)


class FakeBoundary:
    def __init__(self, code=0, out="", err=""):
        self.runner = FakeRunner(code, out, err)

    def __enter__(self):
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patch.object(backend.subprocess, "run", self.runner))
        self.stack.enter_context(patch.object(backend.os, "access", return_value=True))
        self.stack.enter_context(patch.object(backend.os, "environ", {}))
        # run_helper never consults PATH for pkexec: poison the lookup anyway.
        self.stack.enter_context(patch.object(backend.shutil, "which", return_value=None))
        return self

    def __exit__(self, *exc):
        return self.stack.__exit__(*exc)


class RunHelperEnvelope(unittest.TestCase):
    def setUp(self):
        self.addCleanup(backend.reset_helper_state)
        backend.reset_helper_state()

    def test_cert_import_success_maps_input_and_reply(self):
        imported = [{"id": "sha256:ab", "kind": "personal"}]
        with FakeBoundary(out=json.dumps({"ok": True, "data": {"imported": imported}})) as b:
            result = backend.cert_import({"filename": "fixture.pem", "content_b64": "AAEC"})
        self.assertEqual(result, {"ok": True, "imported": imported})
        call, = b.runner.calls
        self.assertEqual(call["cmd"], ["/usr/bin/pkexec", "/usr/lib/niti/niti-helper", "cert"])
        body = json.loads(call["input"])
        self.assertEqual((body["action"], body["payload"]["filename"], body["payload"]["content_b64"]),
                         ("import", "fixture.pem", "AAEC"))
        self.assertNotIn("password", body["payload"])

    def test_save_and_import_forward_marker_only_in_helper_stdin(self):
        profile = {"id": "lab", "name": "Lab", "auth": "eap-tls", "gateway": "vpn.example.org",
                   "server_id": "vpn.example.org", "ca_id": "sha256:" + "ab" * 32,
                   "cert_id": "sha256:" + "cd" * 32, "eap_id": "lab@example.org"}
        certificate = {"filename": "fixture.p12", "content_b64": "AAEC", "kind": "auto"}
        cases = (
            ("vpn_save", profile, "vpn", "save", "eap_secret", {"id": "assigned"}),
            ("cert_import", certificate, "cert", "import", "password", {"imported": []}),
        )
        for command, payload, group, action, field, data in cases:
            with self.subTest(command=command), FakeBoundary(out=json.dumps({"ok": True, "data": data})) as b:
                backend.os.environ["NITI_SECRET_B64"] = base64.b64encode(SENTINEL.encode()).decode()
                output = io.StringIO()
                diagnostics = io.StringIO()
                with patch.object(sys, "argv", ["backend.py", command]), \
                        patch.object(sys, "stdin", io.StringIO(json.dumps(payload))), \
                        contextlib.redirect_stdout(output), contextlib.redirect_stderr(diagnostics):
                    backend.main()
                self.assertEqual(diagnostics.getvalue(), "")
                self.assertEqual(json.loads(output.getvalue()), {"ok": True, **data})
                call, = b.runner.calls
                self.assertEqual(call["cmd"], ["/usr/bin/pkexec", "/usr/lib/niti/niti-helper", group])
                self.assertEqual(call["env"], {})
                self.assertEqual(json.loads(call["input"]),
                                 {"action": action, "payload": {**payload, field: SENTINEL}})

    def test_valid_success_routes_map_input_and_reply(self):
        cases = (
            ("certs_list", "cert-read", "list", {"personal": [{"id": "sha256:ab"}], "ca": []},
             {"personal": [{"id": "sha256:ab"}], "ca": []}),
            ("vpn_status", "vpn-read", "status", {"service": {}, "profiles": [{"id": "corp"}], "sas": []},
             {"service": {}, "profiles": [{"id": "corp"}], "sas": []}),
            ("trust_list", "trust-read", "list", {"anchors": []}, {"anchors": []}),
        )
        for route, group, action, data, expect in cases:
            with FakeBoundary(out=json.dumps({"ok": True, "data": data})) as b:
                result = getattr(backend, route)()
            cmd, body = b.runner.calls[-1]["cmd"], json.loads(b.runner.calls[-1]["input"])
            self.assertEqual((result, cmd[2], body["action"]), (expect, group, action))

    def test_documented_error_keeps_code_detail_and_caches(self):
        with FakeBoundary(code=1, out=json.dumps({"ok": False, "error": "not_installed", "detail": "absent"})) as b:
            first, second = backend.certs_list(), backend.certs_list()
        self.assertEqual((first["error"], first["detail"], second["error"]),
                         ("not_installed", "absent", "not_installed"))
        self.assertEqual(len(b.runner.calls), 1)

    def test_auth_refusal_126_and_127(self):
        for code in (126, 127):
            with FakeBoundary(code=code) as b:
                result = backend.cert_import({"filename": "fixture.pem", "content_b64": "AAEC"})
            self.assertEqual((result["ok"], result["error"]), (False, "auth_required"))
            self.assertIsInstance(result["detail"], str)
            self.assertNotIn("AAEC", json.dumps(result))

    def test_failed_process_without_json_does_not_expose_stderr(self):
        with FakeBoundary(code=1, out="incomplete {", err=SENTINEL):
            result = backend.certs_list()
        self.assertEqual((result["ok"], result["error"]), (False, "failed"))
        self.assertNotIn(SENTINEL, json.dumps(result))

    def test_malformed_envelopes_are_generic_failed(self):
        shapes = ({"ok": True}, {"ok": True, "data": None}, {"ok": True, "data": "x"},
                  {"ok": True, "data": [{"id": "sha256:ab"}]}, {"ok": False, "error": ["not_found"]},
                  {"ok": False, "error": {"code": "not_found"}, "detail": SENTINEL},
                  {"ok": False, "error": "not_installed", "detail": []},
                  {"ok": False, "error": "not_installed"},
                  {"ok": False, "error": "unexpected", "detail": SENTINEL},
                  {"ok": False, "error": "denied", "detail": SENTINEL},
                  {"ok": True, "data": {}, "error": "failed", "detail": SENTINEL},
                  {"ok": False, "error": "not_installed", "detail": SENTINEL, "data": {}},
                  {"ok": 1, "error": "not_installed"}, {"ok": "yes", "data": {}}, {"error": "failed"})
        valid = {"ok": True, "data": {"anchors": []}}
        for shape in shapes:
            with self.subTest(shape=shape):
                backend.reset_helper_state()
                with FakeBoundary(out=json.dumps(shape)) as b:
                    result = backend.certs_list()
                    b.runner.out = json.dumps(valid)
                    second = backend.trust_list()
                self.assertEqual((result.get("ok"), result.get("error")), (False, "failed"))
                self.assertIsInstance(result["detail"], str)
                self.assertNotIn(SENTINEL, json.dumps(result))
                self.assertNotIn(json.dumps(shape), json.dumps(result))
                self.assertEqual(second, {"anchors": []})
                self.assertEqual(len(b.runner.calls), 2)

    def test_cert_id_fullmatch_routes_dispatch_and_reject_trailing_lf(self):
        mixed_hex = "sha256:" + "aB" * 32
        table = (
            ("cert_delete", "cert", "delete", mixed_hex, {"id": mixed_hex}),
            ("trust_add", "trust", "add", mixed_hex, {"id": mixed_hex, "added": True}),
            ("trust_remove", "trust", "remove", mixed_hex, {"id": mixed_hex, "removed": True}),
            ("vpn_delete", "vpn", "delete", "Corp.VPN_1", {"id": "Corp.VPN_1"}),
            ("vpn_connect", "vpn", "connect", "Corp.VPN_1", {"id": "Corp.VPN_1"}),
            ("vpn_disconnect", "vpn", "disconnect", "Corp.VPN_1", {"id": "Corp.VPN_1"}),
            ("vpn_diagnostics", "vpn", "diagnostics", "Corp.VPN_1", {"id": "Corp.VPN_1", "entries": []}),
        )
        for route, group, action, valid_id, data in table:
            with self.subTest(route=route):
                with FakeBoundary(out=json.dumps({"ok": True, "data": data})) as b:
                    result = getattr(backend, route)(valid_id)
                call, = b.runner.calls
                self.assertEqual(call["cmd"], ["/usr/bin/pkexec", "/usr/lib/niti/niti-helper", group])
                self.assertEqual(call["cmd"][0], "/usr/bin/pkexec")
                body = json.loads(call["input"])
                self.assertEqual((body["action"], body["payload"]["id"]), (action, valid_id))
                self.assertEqual(result, {"entries": []}) if route == "vpn_diagnostics" else self.assertTrue(result["ok"])
                self.assertNotIn("password", body.get("payload", {}))
            with self.subTest(route=route + "_lf"):
                with FakeBoundary() as b:
                    result = getattr(backend, route)(valid_id + "\n")
                self.assertEqual(result["error"], "invalid_arg")
                self.assertEqual(b.runner.calls, [])


class TrustRefusalsAndReceipts(unittest.TestCase):
    def setUp(self):
        self.addCleanup(backend.reset_helper_state)
        backend.reset_helper_state()

    def _cert_id(self):
        return "sha256:" + "ab" * 32

    def test_pkexec_path_is_fixed_and_ignores_poisoned_path_lookup(self):
        cert_id = self._cert_id()
        with FakeBoundary(out=json.dumps({"ok": True, "data": {"id": cert_id, "added": True}})) as b:
            with patch.object(backend.shutil, "which", return_value="/evil/pkexec"):
                result = backend.trust_add(cert_id)
        self.assertEqual(result, {"ok": True, "id": cert_id})
        call, = b.runner.calls
        self.assertEqual(call["cmd"], ["/usr/bin/pkexec", "/usr/lib/niti/niti-helper", "trust"])

    def test_auth_refusal_126_127_rejects_forged_successful_stdout(self):
        cert_id = self._cert_id()
        forged = json.dumps({"ok": True, "data": {"id": cert_id, "added": True}})
        for code in (126, 127):
            for route in ("trust_add", "trust_remove"):
                with self.subTest(code=code, route=route):
                    with FakeBoundary(code=code, out=forged) as b:
                        result = getattr(backend, route)(cert_id)
                    self.assertEqual((result["ok"], result["error"]), (False, "auth_required"))
                    self.assertIsInstance(result["detail"], str)
                    self.assertNotIn("ab" * 32, json.dumps(result))
                    self.assertEqual(len(b.runner.calls), 1)
                    self.assertEqual(b.runner.calls[0]["cmd"][0], "/usr/bin/pkexec")

    def test_nonzero_returncode_rejects_successful_envelope(self):
        cert_id = self._cert_id()
        forged = json.dumps({"ok": True, "data": {"id": cert_id, "added": True}})
        for code in (1, 2, 4):
            with self.subTest(code=code):
                with FakeBoundary(code=code, out=forged) as b:
                    result = backend.trust_add(cert_id)
                self.assertEqual((result["ok"], result["error"]), (False, "failed"))
                self.assertIsInstance(result["detail"], str)
                self.assertEqual(len(b.runner.calls), 1)
        # documented error envelopes keep their code on nonzero (unrelated routes)
        with FakeBoundary(code=1, out=json.dumps({"ok": False, "error": "not_found", "detail": "absent"})) as b:
            result = backend.certs_list()
        self.assertEqual((result["ok"], result["error"], result["detail"]), (False, "not_found", "absent"))
        self.assertEqual(len(b.runner.calls), 1)
        # the generic failure is not cached as not_installed: a retry still calls pkexec
        backend.reset_helper_state()
        with FakeBoundary(code=0, out=json.dumps({"ok": True, "data": {"anchors": []}})) as b:
            result = backend.trust_list()
        self.assertEqual(result, {"anchors": []})
        self.assertEqual(len(b.runner.calls), 1)

    def test_trust_add_receipt_wrong_or_missing(self):
        cert_id = self._cert_id()
        other_id = "sha256:" + "cd" * 32
        bad = (
            ({"id": cert_id}, "missing added"),
            ({"id": cert_id, "added": False}, "added false"),
            ({"id": cert_id, "added": "yes"}, "added not true"),
            ({"id": other_id, "added": True}, "wrong id"),
        )
        for data, case in bad:
            with self.subTest(case=case):
                with FakeBoundary(out=json.dumps({"ok": True, "data": data})) as b:
                    result = backend.trust_add(cert_id)
                self.assertEqual((result["ok"], result["error"]), (False, "failed"))
                self.assertIsInstance(result["detail"], str)
                self.assertEqual(len(b.runner.calls), 1)
        with FakeBoundary(out=json.dumps({"ok": True, "data": {"id": cert_id, "added": True}})) as b:
            result = backend.trust_add(cert_id)
        self.assertEqual(result, {"ok": True, "id": cert_id})
        self.assertEqual(len(b.runner.calls), 1)

    def test_trust_remove_receipt_wrong_or_missing(self):
        cert_id = self._cert_id()
        other_id = "sha256:" + "cd" * 32
        bad = (
            ({"id": cert_id}, "missing removed"),
            ({"id": cert_id, "removed": False}, "removed false"),
            ({"id": cert_id, "removed": 1}, "removed not true"),
            ({"id": other_id, "removed": True}, "wrong id"),
        )
        for data, case in bad:
            with self.subTest(case=case):
                with FakeBoundary(out=json.dumps({"ok": True, "data": data})) as b:
                    result = backend.trust_remove(cert_id)
                self.assertEqual((result["ok"], result["error"]), (False, "failed"))
                self.assertIsInstance(result["detail"], str)
                self.assertEqual(len(b.runner.calls), 1)
        with FakeBoundary(out=json.dumps({"ok": True, "data": {"id": cert_id, "removed": True}})) as b:
            result = backend.trust_remove(cert_id)
        self.assertEqual(result, {"ok": True, "id": cert_id})
        self.assertEqual(len(b.runner.calls), 1)

    def test_receipt_failure_keeps_unrelated_route_semantics(self):
        cert_id = self._cert_id()
        # vpn routes accept a plain {"id": ...} success envelope: unchanged.
        with FakeBoundary(out=json.dumps({"ok": True, "data": {"id": "Corp.VPN_1"}})) as b:
            result = backend.vpn_connect("Corp.VPN_1")
        self.assertTrue(result["ok"])
        # trust_add with a correct receipt is happy even with extra helper keys.
        with FakeBoundary(out=json.dumps({"ok": True, "data": {"id": cert_id, "added": True, "label": "niti"}})) as b:
            result = backend.trust_add(cert_id)
        self.assertEqual(result, {"ok": True, "id": cert_id})


if __name__ == "__main__":
    unittest.main()
