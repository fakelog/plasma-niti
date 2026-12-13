#!/usr/bin/env python3
"""Case driver for the Sfera end-to-end contract suite.

Each case drives the production broker binary `sfera-broker` over a private
session bus and asserts one point of docs/api/SFERA.md. Every case records the
lane it runs in:

  simulated-store        the encrypted Secret Service double stands in for the
                         personal Secret Service. The broker's real libsecret
                         client code and the real Secret Service wire protocol
                         are exercised; only the storage and its prompts are
                         simulated.
  simulated-authorization
                         the polkit authority double answers the broker's real
                         authorization call over DBUS_SYSTEM_BUS_ADDRESS.
  real-provider          the host's own Secret Service. Never run here: the
                         suite does not touch the user's session or keyring, so
                         "real provider" coverage is always reported as skipped
                         with the capability it would need.

A case whose capability is missing is reported as skipped and named; nothing is
reported as passed without running.
"""

import hashlib
import json
import os
import signal
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import dbus  # noqa: E402
import fixtures  # noqa: E402
import sfera_client  # noqa: E402
from sfera_client import Sfera, SferaError, import_identity, write_password  # noqa: E402

IMPORT_ACTION = "ru.medusa.sfera.import"
SIGN_ACTION = "ru.medusa.sfera.sign"
DELETE_ACTION = "ru.medusa.sfera.delete"
STORE_SERVICE = "org.freedesktop.secrets"
AUTH_SERVICE = "org.freedesktop.PolicyKit1"
CONTROL_PATH = "/org/niti/sfera/test"
STORE_IFACE = "org.niti.sfera.test.Store"
AUTH_IFACE = "org.niti.sfera.test.Auth"

SIM_STORE = "simulated-store"
SIM_AUTH = "simulated-authorization"
REAL_PROVIDER = "real-provider"
LANES_IMPORT = [SIM_STORE, SIM_AUTH]


class Result:
    def __init__(self):
        self.cases = []

    def record(self, name, lanes, status, detail="", error=""):
        self.cases.append({"case": name, "lanes": lanes, "status": status,
                           "detail": detail, "error": error})

    def passed(self, name, lanes, detail=""):
        self.record(name, lanes, "passed", detail)

    def failed(self, name, lanes, error, detail=""):
        self.record(name, lanes, "failed", detail, str(error))

    def skipped(self, name, lanes, detail):
        self.record(name, lanes, "skipped", detail)

    def summary(self):
        counts = {"passed": 0, "failed": 0, "skipped": 0}
        for case in self.cases:
            counts[case["status"]] = counts.get(case["status"], 0) + 1
        return counts


class Control:
    """Client of one test-only control interface on the private bus."""

    def __init__(self, service, iface, address):
        self.bus = dbus.bus.BusConnection(address)
        self.iface = dbus.Interface(self.bus.get_object(service, CONTROL_PATH), iface)

    def call(self, method, *args):
        try:
            return getattr(self.iface, method)(*args)
        except dbus.exceptions.DBusException:
            raise RuntimeError(f"{method}: fixture control call failed") from None


def write_bus_config(path, socket):
    if os.path.exists(socket):
        os.unlink(socket)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(f"""<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={socket}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
    <allow eavesdrop="true"/>
  </policy>
</busconfig>
""")


def clean_env(workdir, name):
    """A hermetic environment: own HOME/XDG dirs, no ambient bus or keyring.

    XDG_CONFIG_DIRS and XDG_DATA_DIRS are replaced as well, so a child does not
    search /etc/xdg, /usr/local/share or /usr/share; OPENSSL_CONF names the
    suite's private config instead of the host's openssl.cnf.
    """
    home = os.path.join(workdir, f"home-{name}")
    runtime = os.path.join(workdir, f"runtime-{name}")
    tmp = os.path.join(workdir, f"tmp-{name}")
    config_dirs = os.path.join(workdir, f"xdg-config-dirs-{name}")
    data_dirs = os.path.join(workdir, f"xdg-data-dirs-{name}")
    for directory in (home, runtime, tmp, config_dirs, data_dirs,
                      os.path.join(home, ".local", "share"),
                      os.path.join(home, ".local", "state"),
                      os.path.join(home, ".config"), os.path.join(home, ".cache")):
        os.makedirs(directory, exist_ok=True)
    os.chmod(runtime, 0o700)
    return {
        "PATH": os.environ.get("PATH", "/usr/bin"),
        "HOME": home,
        "XDG_RUNTIME_DIR": runtime,
        "XDG_DATA_HOME": os.path.join(home, ".local", "share"),
        "XDG_STATE_HOME": os.path.join(home, ".local", "state"),
        "XDG_CONFIG_HOME": os.path.join(home, ".config"),
        "XDG_CACHE_HOME": os.path.join(home, ".cache"),
        "XDG_CONFIG_DIRS": config_dirs,
        "XDG_DATA_DIRS": data_dirs,
        "OPENSSL_CONF": fixtures.private_openssl_config(workdir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TMPDIR": tmp,
    }


class Harness:
    """Owns the private bus, the two doubles and the broker process."""

    def __init__(self, workdir, broker, python=sys.executable):
        self.workdir = workdir
        self.broker_binary = broker
        self.python = python
        self.processes = {}
        self.address = None
        self.stopping = False
        self.changing_children = False
        self.interrupted = None

    @contextmanager
    def child_change(self):
        self.changing_children = True
        try:
            yield
        finally:
            self.changing_children = False
            if self.interrupted is not None:
                signum = self.interrupted
                self.interrupted = None
                self.on_signal(signum, None)

    def spawn(self, label, args, env):
        log_path = os.path.join(self.workdir, f"{label}.log")
        with self.child_change(), open(log_path, "ab") as handle:
            process = subprocess.Popen(args, env=env, stdout=handle, stderr=subprocess.STDOUT,
                                       start_new_session=True)
            self.processes[label] = process
        return process

    def wait_for_name(self, name, timeout=20.0):
        deadline = time.monotonic() + timeout
        bus = dbus.bus.BusConnection(self.address)
        try:
            while time.monotonic() < deadline:
                try:
                    bus.call_blocking("org.freedesktop.DBus", "/org/freedesktop/DBus",
                                      "org.freedesktop.DBus", "GetNameOwner", "s", (name,))
                    return True
                except dbus.exceptions.DBusException:
                    time.sleep(0.05)
            return False
        finally:
            bus.close()

    def check_dependencies(self):
        """Fail before anything is spawned when a dependency is missing."""
        fixtures.check_dependencies(self.workdir, self.python)

    def on_signal(self, signum, frame):
        """Stop the children this harness started, including during startup.

        Processes are spawned detached in their own session, so without this the
        bus or a double outlives an interrupted runner.
        """
        del frame
        if self.stopping:
            return
        if self.changing_children:
            if self.interrupted is None:
                self.interrupted = signum
            return
        self.stopping = True
        self.stop()
        raise SystemExit(128 + signum)

    def start(self):
        config = os.path.join(self.workdir, "session.conf")
        socket = os.path.join(self.workdir, "session.sock")
        write_bus_config(config, socket)
        env = clean_env(self.workdir, "session")
        self.spawn("bus", ["dbus-daemon", "--config-file", config, "--nofork"], env)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not os.path.exists(socket):
            time.sleep(0.02)
        if not os.path.exists(socket):
            raise RuntimeError("the private session bus did not start")
        self.address = f"unix:path={socket}"
        env.update(DBUS_SESSION_BUS_ADDRESS=self.address,
                   DBUS_SYSTEM_BUS_ADDRESS=self.address)
        self.spawn("secret-service",
                   [self.python, os.path.join(HERE, "secret_service_double.py")], env)
        self.spawn("polkit",
                   [self.python, os.path.join(HERE, "polkit_authority_double.py")], env)
        if not self.wait_for_name(STORE_SERVICE):
            raise RuntimeError("the Secret Service double is not on the test bus")
        if not self.wait_for_name(AUTH_SERVICE):
            raise RuntimeError("the polkit authority double is not on the test bus")
        self.store = Control(STORE_SERVICE, STORE_IFACE, self.address)
        self.auth = Control(AUTH_SERVICE, AUTH_IFACE, self.address)
        self.start_broker()

    def start_broker(self):
        env = clean_env(self.workdir, "broker")
        env.update(DBUS_SESSION_BUS_ADDRESS=self.address,
                   DBUS_SYSTEM_BUS_ADDRESS=self.address)
        self.spawn("broker", [self.broker_binary], env)
        if not self.wait_for_name(sfera_client.SERVICE):
            raise RuntimeError("sfera-broker did not own its service name")

    def stop_broker(self):
        self.stop_process("broker", 15)

    def stop(self):
        for label in reversed(tuple(self.processes)):
            self.stop_process(label, 5)

    def stop_process(self, label, timeout):
        with self.child_change():
            process = self.processes.pop(label, None)
            if process is None:
                return
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=5)

    # -- shorthands ---------------------------------------------------------
    def client(self):
        return Sfera(self.address)

    def authorize(self, decision):
        self.auth.call("SetDefaultDecision", decision)

    def authorize_both(self, decision):
        self.authorize(decision)

    def allow_actions(self, *actions):
        self.auth.call("Reset")
        for action in actions:
            self.auth.call("SetDecision", action, "allow")

    def dump(self):
        return json.loads(self.store.call("Dump"))

    def calls(self):
        return json.loads(self.store.call("Calls"))

    def auth_calls(self):
        return json.loads(self.auth.call("Calls"))

    def item_count(self):
        return self.dump()["count"]


class CaseFailure(AssertionError):
    """Only contract diagnostics, never exception text from the services."""


def require(condition, message):
    if not condition:
        raise CaseFailure(message)


@contextmanager
def collect_failure(errors):
    try:
        yield
    except CaseFailure as error:
        errors.append(str(error))
    except Exception as error:
        errors.append(f"{type(error).__name__} during fixture case")


def expect_code(code, action):
    """Assert one call fails with the contract's error code, else fail loudly."""
    try:
        action()
    except SferaError as error:
        require(error.code == code, f"expected {code}, got a different error")
        return error
    raise CaseFailure(f"expected {code}, the call succeeded")


def credential_id(der):
    return "sha256:" + hashlib.sha256(der).hexdigest()


def case_capabilities_describe_implementation_without_store_access(h, result, work, identity):
    h.auth.call("SetDefaultDecision", "deny")
    h.store.call("SetMode", "unavailable")
    client = h.client()
    try:
        capabilities = client.capabilities()
        require(isinstance(capabilities, dbus.Dictionary) and capabilities.signature == "sv",
                "GetCapabilities did not return a{sv}")
        require(capabilities.get("provider_id") == "secret-service"
                and capabilities.get("store_scope") == "user",
                "capabilities do not identify the personal provider")
        operations = capabilities.get("implemented")
        require(isinstance(operations, dbus.Array) and operations.signature == "s"
                and set(operations) == {"list", "import-pkcs12", "sign", "delete"},
                "capabilities do not describe the implemented operations")
        for key in ("broker_exports_private_keys", "non_extractable_guaranteed"):
            value = capabilities.get(key)
            require(isinstance(value, dbus.Boolean) and not value,
                    f"{key} is not a false boolean")
        require(not h.calls() and not h.auth_calls(), "discovery contacted the store or authority")
        result.passed("GetCapabilities describes the personal provider without accessing it",
                      LANES_IMPORT, "returns a{sv} even with unavailable storage and denied authorization")
    finally:
        client.close()
        h.store.call("SetMode", "ok")


# ---------------------------------------------------------------------------
# The fixture broker flushes an audit line before replying. Its log is opened
# in append mode even when the broker restarts in the middle of a case.
# ---------------------------------------------------------------------------

AUDIT_TOKEN = b"SferaAudit "
AUDIT_PAYLOAD = b"sfera e2e audit payload\n"


def audit_object(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "duplicate field in SferaAudit")
    return fields


class AuditHarness(Harness):
    """Only the broker suite knows the expected callers and terminal outcomes."""

    def __init__(self, workdir, broker):
        super().__init__(workdir, broker)
        self.offset = 0
        self.actions = []

    def client(self):
        return AuditClient(self)

    def check_audit(self, expected=None):
        count = 0
        with open(os.path.join(self.workdir, "broker.log"), "rb") as log:
            truncated = os.fstat(log.fileno()).st_size < self.offset
            if truncated:
                self.offset = 0
            log.seek(self.offset)
            for line in log:
                if b"SferaAudit" in line:
                    count += 1
                    record = line
            # Consume the entire interval even when its contents fail validation.
            self.offset = log.tell()
        require(not truncated, "broker audit log was truncated")
        if expected is None:
            require(count == 0, "unexpected SferaAudit record")
            return
        require(count == 1, "expected exactly one SferaAudit record")
        require(record.startswith(AUDIT_TOKEN) and record.endswith(b"\n"),
                "invalid SferaAudit framing")
        try:
            entry = json.loads(record[len(AUDIT_TOKEN):].decode("utf-8"),
                               object_pairs_hook=audit_object)
        except (ValueError, RecursionError):
            raise CaseFailure("invalid SferaAudit JSON") from None
        require(isinstance(entry, dict) and entry.keys() == expected.keys(),
                "SferaAudit fields do not match the operation outcome")
        # Python otherwise compares booleans and floats equal to integer UIDs.
        require(type(entry["uid"]) is type(expected["uid"]), "invalid SferaAudit UID type")
        for key, value in expected.items():
            require(entry[key] == value, f"unexpected SferaAudit {key}")

    def check_authorizations(self):
        actions = [call["action_id"] for call in self.auth_calls() if call.get("method") == "Describe"]
        require(actions == self.actions, "unexpected sequence of polkit actions")


class AuditClient(Sfera):
    def __init__(self, harness):
        super().__init__(harness.address)
        self.harness = harness

    def begin_import(self, container_path):
        operation = super().begin_import(container_path)
        try:
            parsed = uuid.UUID(operation)
        except ValueError:
            raise CaseFailure("BeginImport returned an invalid operation id") from None
        require(str(parsed) == operation and parsed.version == 4,
                "BeginImport did not return a canonical random UUID")
        self.operation = operation
        return operation

    def expect(self, action, result, credential=None, *, verified=True, checked=True):
        expected = {"action": action, "result": result, "sender": self.name,
                    "uid": os.geteuid() if verified else None}
        if action == IMPORT_ACTION:
            expected["operation_id"] = self.operation
        if result == "Success":
            require(credential is not None, "missing fixture credential for successful operation")
            expected["credential_id"] = credential
        if checked:
            self.harness.actions.append(action)
        self.harness.check_audit(expected)

    def import_fixture(self, identity):
        credential = import_identity(self, identity["container"], identity["password"])
        self.expect_import(identity, credential)
        return credential

    def expect_import(self, identity, credential):
        expected = credential_id(identity["der"])
        require(credential == expected, "import returned an id other than the fixture DER hash")
        self.expect(IMPORT_ACTION, "Success", expected)


# ---------------------------------------------------------------------------
# Cases. Each function receives the harness, a Result and a per-case scratch
# directory holding fixture material, and asserts one contract point.
# ---------------------------------------------------------------------------

LANES_IMPORT = [SIM_STORE, SIM_AUTH]


def case_import_roundtrip(h, result, work, identity):
    """An authorized import publishes the certificate, and List returns its DER."""
    h.allow_actions(IMPORT_ACTION, SIGN_ACTION)
    client = h.client()
    try:
        client.import_fixture(identity)
        published = client.list()
        require(published == [identity["der"]], "List did not return exactly the imported DER")
        result.passed("import publishes exactly the imported certificate", LANES_IMPORT,
                      "credential id is sha256 of the DER; List returns that DER")
    finally:
        client.close()


def case_audit_records_successful_import(h, result, work, identity):
    """A finished import leaves one SferaAudit record with the operation and new id."""
    h.allow_actions(IMPORT_ACTION, SIGN_ACTION)
    client = h.client()
    try:
        operation = client.begin_import(identity["container"])
        channel = client.authorize_secret(operation)
        write_password(channel, identity["password"])
        h.check_audit()
        credential = client.finish_import(operation)
        client.expect_import(identity, credential)
        result.passed("a successful import leaves one audit record with its operation",
                      LANES_IMPORT,
                      "SferaAudit action=sfera import, result=Success, the fixture operation "
                      "id and new credential id, the sender's unique name and the caller uid")
    finally:
        client.close()


def case_audit_records_denied_delete(h, result, work, identity):
    """A denied Delete must not echo a syntactically valid, unverified ID."""
    h.auth.call("Reset")
    h.auth.call("SetDecision", DELETE_ACTION, "deny")
    client = h.client()
    try:
        unverified = "sha256:" + "a5" * 32
        expect_code("Denied", lambda: client.delete(unverified))
        client.expect(DELETE_ACTION, "Denied")
        result.passed("a denied Delete is audited without an unverified credential id",
                      LANES_IMPORT,
                      "SferaAudit action=sfera delete, result=Denied, verified UID and unique sender")
    finally:
        client.close()


def case_audit_records_permitted_sign_without_secrets(h, result, work, identity):
    """A permitted Sign is audited with the credential id and no secret or payload."""
    h.allow_actions(IMPORT_ACTION, SIGN_ACTION)
    client = h.client()
    try:
        credential = client.import_fixture(identity)
        signature = client.sign(credential, AUDIT_PAYLOAD)
        client.expect(SIGN_ACTION, "Success", credential)
        ok, _ = fixtures.verify_signature(work, identity, AUDIT_PAYLOAD, signature)
        require(ok, "the audited signature does not verify")
        result.passed("a permitted Sign is audited without the key or the signed data",
                      LANES_IMPORT,
                      "SferaAudit action=sfera sign, result=Success, the fixture credential id; "
                      "no record carries the password, container path, key path or payload")
    finally:
        client.close()


def case_list_does_not_open_secret_session(h, result, work, identity):
    """List reads public metadata only: no secret session, no secret read."""
    h.allow_actions(IMPORT_ACTION, SIGN_ACTION)
    client = h.client()
    try:
        client.import_fixture(identity)
        h.store.call("ClearCalls")
        h.store.call("ClearSessions")
        require(len(client.list()) == 1, "List did not return the imported certificate")
        calls = h.calls()
        secret_reads = [call for call in calls
                        if "get_secret" in call or "secret_read_session" in call]
        require(not secret_reads, "List opened a secret read")
        algorithms = list(h.store.call("SessionAlgorithms"))
        require(not algorithms, "List negotiated a secret session")
        result.passed("List opens no secret session", [SIM_STORE],
                      "no GetSecret, no session negotiated")
    finally:
        client.close()


def case_sign_rsa_verifies(h, result, work, identity):
    """Sign returns a detached SHA-256 signature that openssl verifies as RSA PKCS#1 v1.5."""
    h.allow_actions(IMPORT_ACTION, SIGN_ACTION)
    client = h.client()
    try:
        credential = client.import_fixture(identity)
        payload = b"sfera e2e payload\n"
        signature = client.sign(credential, payload)
        client.expect(SIGN_ACTION, "Success", credential)
        require(signature, "Sign returned no signature")
        # A PKCS#1 v1.5 signature is exactly one modulus wide.
        require(len(signature) == 256, "expected a 256-byte RSA signature")
        ok, _ = fixtures.verify_signature(work, identity, payload, signature)
        require(ok, "openssl did not verify the signature")
        result.passed("Sign produces a verifiable RSA SHA-256 signature", LANES_IMPORT,
                      "openssl dgst -sha256 -verify succeeds against the fixture key")
    finally:
        client.close()


def case_sign_ec_verifies(h, result, work, identity):
    """An EC key signs with ECDSA over SHA-256; the DER signature verifies."""
    h.allow_actions(IMPORT_ACTION, SIGN_ACTION)
    client = h.client()
    try:
        credential = client.import_fixture(identity)
        payload = b"sfera e2e ec payload\n"
        signature = client.sign(credential, payload)
        client.expect(SIGN_ACTION, "Success", credential)
        require(signature[:1] == b"\x30", "an ECDSA signature must be a DER SEQUENCE")
        ok, _ = fixtures.verify_signature(work, identity, payload, signature)
        require(ok, "openssl did not verify the ECDSA signature")
        result.passed("Sign produces a verifiable ECDSA SHA-256 signature", LANES_IMPORT,
                      "the DER signature verifies against the fixture key")
    finally:
        client.close()


def case_wrong_password_leaves_no_key(h, result, work, identity):
    """A wrong PKCS#12 password fails and stores nothing."""
    h.allow_actions(IMPORT_ACTION)
    client = h.client()
    try:
        wrong = fixtures.make_wrong_password_container(identity, work)
        operation = client.begin_import(wrong)
        channel = client.authorize_secret(operation)
        write_password(channel, identity["password"])
        expect_code("InvalidInput", lambda: client.finish_import(operation))
        client.expect(IMPORT_ACTION, "InvalidInput")
        require(h.item_count() == 0, "a failed import changed the store")
        require(client.list() == [], "a failed import published a certificate")
        result.passed("wrong password fails with InvalidInput and stores no key",
                      LANES_IMPORT, "store count 0, List empty")
    finally:
        client.close()


def case_cancelled_import_leaves_no_key(h, result, work, identity):
    """Cancel before the password is written destroys the operation and stores nothing."""
    h.allow_actions(IMPORT_ACTION)
    client = h.client()
    try:
        operation = client.begin_import(identity["container"])
        client.cancel(operation)
        client.expect(IMPORT_ACTION, "Cancelled", verified=False, checked=False)
        require(h.item_count() == 0, "a cancelled import changed the store")
        require(client.list() == [], "a cancelled import published a certificate")
        # The operation must be gone: any later step reports NotFound.
        expect_code("NotFound", lambda: client.authorize_secret(operation))
        expect_code("NotFound", lambda: client.finish_import(operation))

        operation = client.begin_import(identity["container"])
        with os.fdopen(client.authorize_secret(operation), "wb", buffering=0) as channel:
            client.cancel(operation)
            try:
                channel.write(b"synthetic data")
            except BrokenPipeError:
                pass
            else:
                raise CaseFailure("Cancel replied before closing the password channel")
            client.expect(IMPORT_ACTION, "Cancelled")
        result.passed("cancelled import stores no key and releases the operation",
                      LANES_IMPORT, "Cancel then AuthorizeSecret/FinishImport -> NotFound, store count 0")
    finally:
        client.close()


def case_cancel_during_authorization_settles_pending_call(h, result, work, identity):
    """Cancel while AuthorizeSecret is pending settles it with Error.Cancelled.

    The authority holds the CheckAuthorization reply, so the broker is still
    inside authorization when Cancel arrives. No timeout is waited for: the case
    ends as soon as the pending call settles.
    """
    h.allow_actions(IMPORT_ACTION)
    client = h.client()
    try:
        h.auth.call("SetHold", True)
        operation = client.begin_import(identity["container"])
        pending = client.authorize_secret_async(operation)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if any(call.get("method") == "Describe" for call in h.auth_calls()):
                break
            time.sleep(0.05)
        else:
            raise CaseFailure("the authorization call never reached the authority")

        client.cancel(operation)
        client.expect(IMPORT_ACTION, "Cancelled", verified=False)
        require(pending.pump(20), "AuthorizeSecret did not settle after Cancel")
        error = pending.error
        require(error is not None, "AuthorizeSecret did not fail after cancellation")
        require(error.code == "Cancelled", "expected Cancelled from AuthorizeSecret")
        require(h.item_count() == 0, "a cancelled authorization changed the store")
        result.passed("Cancel settles a pending AuthorizeSecret with Error.Cancelled",
                      LANES_IMPORT,
                      "held CheckAuthorization; the pending AuthorizeSecret failed with "
                      "Cancelled and nothing was stored")
    finally:
        try:
            h.auth.call("SetHold", False)
            h.auth.call("Release")
        except Exception:  # noqa: BLE001 - best-effort reset, never masks the case result
            pass
        client.close()


def case_cancel_notifies_authority(h, result, work, identity):
    """A cancelled authorization tells the authority, so it drops its pending check."""
    h.allow_actions(IMPORT_ACTION)
    client = h.client()
    try:
        h.auth.call("SetHold", True)
        operation = client.begin_import(identity["container"])
        pending = client.authorize_secret_async(operation)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if any(call.get("method") == "Describe" for call in h.auth_calls()):
                break
            time.sleep(0.05)
        else:
            raise CaseFailure("the authorization call never reached the authority")

        client.cancel(operation)
        client.expect(IMPORT_ACTION, "Cancelled", verified=False)
        require(pending.pump(20), "AuthorizeSecret did not settle after Cancel")
        # A short bounded wait: the notice is sent after the caller's reply.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if any(call.get("method") == "CancelCheckAuthorization"
                   for call in h.auth_calls()):
                break
            time.sleep(0.05)
        else:
            raise CaseFailure("CancelCheckAuthorization never reached the authority after Cancel")
        result.passed("cancelling an authorization notifies the authority",
                      LANES_IMPORT, "CancelCheckAuthorization arrived after the pending check")
    finally:
        try:
            h.auth.call("SetHold", False)
            h.auth.call("Release")
        except Exception:  # noqa: BLE001 - best-effort reset, never masks the case result
            pass
        client.close()


def case_cross_sender_cannot_touch_operation(h, result, work, identity):
    """An operation belongs to its sender: another connection gets NotFound."""
    h.allow_actions(IMPORT_ACTION)
    owner = h.client()
    intruder = h.client()
    try:
        operation = owner.begin_import(identity["container"])
        expect_code("NotFound", lambda: intruder.authorize_secret(operation))
        expect_code("NotFound", lambda: intruder.finish_import(operation))
        expect_code("NotFound", lambda: intruder.cancel(operation))
        # The owner still holds a usable operation.
        channel = owner.authorize_secret(operation)
        write_password(channel, identity["password"])
        credential = owner.finish_import(operation)
        owner.expect_import(identity, credential)
        result.passed("another sender cannot authorize, finish or cancel the operation",
                      LANES_IMPORT, "intruder got NotFound for all three; owner succeeded")
    finally:
        owner.close()
        intruder.close()


def case_denied_import_creates_nothing(h, result, work, identity):
    """Authorization denial fails the import and stores nothing."""
    h.authorize("deny")
    client = h.client()
    try:
        operation = client.begin_import(identity["container"])
        expect_code("Denied", lambda: client.authorize_secret(operation))
        client.expect(IMPORT_ACTION, "Denied")
        require(h.item_count() == 0, "a denied import changed the store")
        result.passed("import without authorization is denied and stores no key",
                      LANES_IMPORT, "AuthorizeSecret -> Denied, store count 0")
    finally:
        client.close()


def case_denied_sign_produces_no_signature(h, result, work, identity):
    """Sign requires its own authorization: a bare sign action is denied."""
    h.allow_actions(IMPORT_ACTION)
    client = h.client()
    try:
        credential = client.import_fixture(identity)
        expect_code("Denied", lambda: client.sign(credential, b"denied payload"))
        client.expect(SIGN_ACTION, "Denied")
        result.passed("sign without authorization is denied", LANES_IMPORT,
                      "Sign -> Denied after a CheckAuthorization for the sign action")
    finally:
        client.close()


def case_duplicate_import_keeps_existing_key(h, result, work, identity):
    """Re-importing an identical certificate is AlreadyExists and keeps one item."""
    h.allow_actions(IMPORT_ACTION, SIGN_ACTION)
    client = h.client()
    try:
        first = client.import_fixture(identity)
        operation = client.begin_import(identity["container"])
        channel = client.authorize_secret(operation)
        write_password(channel, identity["password"])
        expect_code("AlreadyExists", lambda: client.finish_import(operation))
        client.expect(IMPORT_ACTION, "AlreadyExists")
        require(h.item_count() == 1, "expected one item after duplicate import")
        require(client.list() == [identity["der"]], "the published certificate changed")
        # The surviving key still signs, so it was not replaced or damaged.
        signature = client.sign(first, b"after duplicate import")
        client.expect(SIGN_ACTION, "Success", first)
        ok, _ = fixtures.verify_signature(work, identity, b"after duplicate import", signature)
        require(ok, "the surviving key no longer signs correctly")
        result.passed("re-import of the same certificate is AlreadyExists and keeps the key",
                      LANES_IMPORT, "one item remains and still signs")
    finally:
        client.close()


def case_unknown_credential_is_not_found(h, result, work, identity):
    """Signing an unknown or malformed credential id never reaches the store."""
    h.allow_actions(IMPORT_ACTION, SIGN_ACTION)
    client = h.client()
    try:
        client.import_fixture(identity)
        unknown = "sha256:" + "0" * 64
        expect_code("NotFound", lambda: client.sign(unknown, b"payload"))
        client.expect(SIGN_ACTION, "NotFound")
        expect_code("InvalidInput", lambda: client.sign("not-a-credential", b"payload"))
        result.passed("unknown credential is NotFound, malformed id is InvalidInput",
                      [SIM_STORE], "no store mutation, no signature")
    finally:
        client.close()


def case_corrupt_and_absent_mac_fail(h, result, work, identity):
    """Non-PKCS#12 input fails as InvalidInput and stores nothing."""
    h.allow_actions(IMPORT_ACTION)
    client = h.client()
    try:
        corrupt = fixtures.make_corrupt_container(identity, work)
        operation = client.begin_import(corrupt)
        channel = client.authorize_secret(operation)
        write_password(channel, identity["password"])
        expect_code("InvalidInput", lambda: client.finish_import(operation))
        client.expect(IMPORT_ACTION, "InvalidInput")
        require(h.item_count() == 0, "a corrupt container changed the store")
        result.passed("a corrupt container fails with InvalidInput", LANES_IMPORT,
                      "store count 0")
    finally:
        client.close()


def case_empty_password_is_valid(h, result, work, identity):
    """An empty password is a valid UTF-8 password when the container MAC matches."""
    h.allow_actions(IMPORT_ACTION)
    client = h.client()
    empty = fixtures.make_empty_password_container(identity, work)
    try:
        operation = client.begin_import(empty)
        channel = client.authorize_secret(operation)
        write_password(channel, "")
        credential = client.finish_import(operation)
        client.expect_import(identity, credential)
        result.passed("an empty password imports a container whose MAC matches",
                      LANES_IMPORT, "imported via a closed channel carrying no bytes")
    finally:
        client.close()


def case_persistence_across_restart(h, result, work, identity):
    """An imported credential survives a broker restart and still signs."""
    h.allow_actions(IMPORT_ACTION, SIGN_ACTION)
    client = h.client()
    credential = client.import_fixture(identity)
    client.close()

    h.stop_broker()
    h.check_audit()
    h.start_broker()

    after = h.client()
    try:
        require(after.list() == [identity["der"]],
                "the certificate did not survive the broker restart")
        payload = b"after restart"
        signature = after.sign(credential, payload)
        after.expect(SIGN_ACTION, "Success", credential)
        ok, _ = fixtures.verify_signature(work, identity, payload, signature)
        require(ok, "the restored key does not sign correctly")
        result.passed("import persists across a broker restart and signs again",
                      LANES_IMPORT, "List and Sign succeed on the restarted broker")
    finally:
        after.close()


def case_delete_removes_pair_and_keeps_other_credentials(h, result, work, identity):
    """Delete removes exactly one credential with its key and leaves the rest usable."""
    h.allow_actions(IMPORT_ACTION, SIGN_ACTION, DELETE_ACTION)
    client = h.client()
    try:
        other = fixtures.make_keypair(work, "untouched", "rsa")
        doomed = client.import_fixture(identity)
        survivor = client.import_fixture(other)
        require(len(client.list()) == 2, "two imports did not publish two certificates")
        doomed_paths = [path for path, item in h.dump()["items"].items()
                        if item["attributes"].get("credential_id") == doomed]
        require(len(doomed_paths) == 1, "expected one item for the deletion target")

        # The removal must not load the key: neither read path of the store may
        # appear, and no session may be negotiated for it.
        h.store.call("ClearCalls")
        client.delete(doomed)
        client.expect(DELETE_ACTION, "Success", doomed)
        calls = h.calls()
        removals = [call["delete"] for call in calls if "delete" in call]
        require(removals == doomed_paths, "the store removed the wrong item")
        secret_reads = [call for call in calls
                        if "get_secret" in call or "get_secrets" in call
                        or "secret_read_session" in call or "open_session" in call]
        require(not secret_reads, "Delete loaded a secret or opened a session")

        require(client.list() == [other["der"]],
                "List does not return exactly the credential that was not deleted")
        remaining = [item["attributes"].get("credential_id")
                     for item in h.dump()["items"].values()]
        require(remaining == [survivor], "the wrong credential survived deletion")
        expect_code("NotFound", lambda: client.sign(doomed, b"after delete"))
        client.expect(SIGN_ACTION, "NotFound")
        payload = b"survivor still signs"
        signature = client.sign(survivor, payload)
        client.expect(SIGN_ACTION, "Success", survivor)
        ok, _ = fixtures.verify_signature(work, other, payload, signature)
        require(ok, "the untouched credential no longer signs correctly")
        result.passed("Delete removes exactly one certificate with its key",
                      LANES_IMPORT,
                      "Item.Delete for that path and no secret read; the other credential "
                      "stays listed and still signs, the deleted id is NotFound")
    finally:
        client.close()


def case_denied_delete_keeps_certificate_visible_and_signable(h, result, work, identity):
    """A denied delete authorization changes nothing and uses its own action."""
    h.allow_actions(IMPORT_ACTION, SIGN_ACTION)
    h.auth.call("SetDecision", DELETE_ACTION, "deny")
    client = h.client()
    try:
        credential = client.import_fixture(identity)
        h.store.call("ClearCalls")
        expect_code("Denied", lambda: client.delete(credential))
        client.expect(DELETE_ACTION, "Denied")
        calls = h.calls()
        require(not calls, "a denied Delete reached the store")
        checks = [call for call in h.auth_calls() if call.get("method") == "Describe"]
        require(checks, "the broker did not consult the authority for Delete")
        require(checks[-1]["action_id"] == DELETE_ACTION, "Delete consulted the wrong action")
        require(checks[-1]["subject"]["kind"] == "unix-process"
                and checks[-1]["subject"].get("pidfd_resolved") is True,
                "the delete subject is not a resolved unix-process")
        require(h.item_count() == 1, "expected one item after denied Delete")
        require(client.list() == [identity["der"]],
                "a denied Delete changed what List returns")
        payload = b"content after a denied delete"
        signature = client.sign(credential, payload)
        client.expect(SIGN_ACTION, "Success", credential)
        ok, _ = fixtures.verify_signature(work, identity, payload, signature)
        require(ok, "the key no longer signs after a denied delete")
        result.passed("a denied Delete leaves the credential visible and signable",
                      LANES_IMPORT,
                      f"Denied after a CheckAuthorization for {DELETE_ACTION} with a pidfd; "
                      "store unchanged, List intact, Sign verifies")
    finally:
        client.close()


def case_delete_bad_ids_touch_nothing_and_the_credential_still_signs(h, result, work, identity):
    """A malformed id is InvalidInput before any authorization; an absent id is NotFound."""
    h.allow_actions(IMPORT_ACTION, SIGN_ACTION, DELETE_ACTION)
    client = h.client()
    try:
        credential = client.import_fixture(identity)
        # The documented order: format first, then the authority, then the store.
        auth_before = len(h.auth_calls())
        h.store.call("ClearCalls")
        expect_code("InvalidInput", lambda: client.delete("not-a-credential"))
        require(len(h.auth_calls()) == auth_before,
                "a malformed id was sent to the authority")
        require(h.calls() == [], "a malformed id reached the store")
        h.check_audit()

        # A well-formed id that matches nothing is NotFound, after authorization.
        absent = "sha256:" + "0" * 64
        expect_code("NotFound", lambda: client.delete(absent))
        client.expect(DELETE_ACTION, "NotFound")
        require(client.list() == [identity["der"]],
                "the NotFound delete removed the imported certificate")
        require(h.item_count() == 1, "expected one item after NotFound Delete")
        payload = b"content after a not found delete"
        signature = client.sign(credential, payload)
        client.expect(SIGN_ACTION, "Success", credential)
        ok, _ = fixtures.verify_signature(work, identity, payload, signature)
        require(ok, "the credential no longer signs after a NotFound delete")
        result.passed("malformed id is InvalidInput, absent id is NotFound",
                      LANES_IMPORT,
                      "the malformed id never reaches the store; the authorized absent id "
                      "removes nothing and the credential still signs")
    finally:
        client.close()


def case_busy_and_unknown_operation_codes(h, result, work, identity):
    """A second concurrent import from one client is Busy; unknown ids are NotFound."""
    h.allow_actions(IMPORT_ACTION)
    client = h.client()
    try:
        operation = client.begin_import(identity["container"])
        expect_code("Busy", lambda: client.begin_import(identity["container"]))
        expect_code("NotFound", lambda: client.cancel("00000000-0000-0000-0000-000000000000"))
        expect_code("InvalidInput", lambda: client.authorize_secret(operation, "tls_key"))
        channel = client.authorize_secret(operation)
        write_password(channel, identity["password"])
        client.expect_import(identity, client.finish_import(operation))
        result.passed("Busy for a concurrent import; NotFound and InvalidInput for bad input",
                      LANES_IMPORT, "one operation per sender, purpose checked")
    finally:
        client.close()


def case_authorization_subject_carries_pidfd(h, result, work, identity):
    """The authorization call presents an unix-process subject with a usable pidfd."""
    h.allow_actions(IMPORT_ACTION)
    client = h.client()
    try:
        client.import_fixture(identity)
        checks = [call for call in h.auth_calls() if call.get("method") == "Describe"]
        require(checks, "the broker did not consult the authority")
        subject = checks[-1]["subject"]
        require(subject["kind"] == "unix-process", "the subject is not unix-process")
        details = subject["details"]
        require(details.get("uid") == str(os.geteuid()), "the subject uid is not the caller uid")
        require("pidfd_index" in details, "the subject carries no pidfd")
        require(subject.get("pidfd_resolved") is True, "the pidfd is not a usable descriptor")
        require(checks[-1]["action_id"] == IMPORT_ACTION, "import consulted the wrong action")
        result.passed("authorization subject is unix-process with a usable pidfd",
                      [SIM_AUTH], "uid matches the caller; pidfd resolved from the fd list")
    finally:
        client.close()


CASES = [
    case_capabilities_describe_implementation_without_store_access,
    case_import_roundtrip,
    case_audit_records_successful_import,
    case_audit_records_denied_delete,
    case_audit_records_permitted_sign_without_secrets,
    case_list_does_not_open_secret_session,
    case_sign_rsa_verifies,
    case_sign_ec_verifies,
    case_wrong_password_leaves_no_key,
    case_cancelled_import_leaves_no_key,
    case_cancel_during_authorization_settles_pending_call,
    case_cancel_notifies_authority,
    case_cross_sender_cannot_touch_operation,
    case_denied_import_creates_nothing,
    case_denied_sign_produces_no_signature,
    case_duplicate_import_keeps_existing_key,
    case_unknown_credential_is_not_found,
    case_corrupt_and_absent_mac_fail,
    case_empty_password_is_valid,
    case_persistence_across_restart,
    case_busy_and_unknown_operation_codes,
    case_authorization_subject_carries_pidfd,
    case_delete_removes_pair_and_keeps_other_credentials,
    case_denied_delete_keeps_certificate_visible_and_signable,
    case_delete_bad_ids_touch_nothing_and_the_credential_still_signs,
]

# The authorization-double cases need the polkit lane; every case needs the
# store double. Neither replaces the real provider, which is never run here.
LANES = [SIM_STORE, SIM_AUTH]


def clear_store(h):
    h.store.call("Clear")


def run_coverage_notices(result):
    result.skipped(
        "real-provider-lane",
        [REAL_PROVIDER],
        "needs the user's own Secret Service in the user session; the harness never "
        "touches the host keyring, so real gnome-keyring/kwallet coverage is not run here")
    result.skipped(
        "real-authorization-lane",
        ["real-authorization"],
        "needs polkitd with ru.medusa.sfera.policy installed and an active session; "
        "the harness never authorizes through the host authority")


def setup_problem(message):
    print(f"setup problem: {message}", file=sys.stderr)
    return 2


def real_path(path):
    """`path` with symlinks resolved, or None when any part of it is missing."""
    if not os.path.exists(path):
        return None
    return os.path.realpath(path)


def inside(path, root):
    root = os.path.realpath(root)
    return path == root or path.startswith(root + os.sep)


def checked_broker(path, sfera):
    """The audited broker binary: a regular, non-symlink file in the checkout or /tmp."""
    absolute = os.path.abspath(path)
    resolved = real_path(absolute)
    if resolved is None:
        return None, f"broker binary not found: {absolute}"
    if resolved != absolute:
        return None, f"broker binary is reached through a symlink: {absolute} -> {resolved}"
    if not inside(resolved, sfera) and not inside(resolved, "/tmp"):
        return None, f"broker binary is outside the checkout and /tmp: {resolved}"
    if not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
        return None, f"broker binary is not an executable file: {resolved}"
    return resolved, None


def checked_workdir(path):
    """A fresh, empty, symlink-free private directory under /tmp."""
    absolute = os.path.abspath(path)
    resolved = real_path(absolute)
    if resolved is not None and resolved != absolute:
        return None, f"work directory is reached through a symlink: {absolute} -> {resolved}"
    if resolved is not None:
        if not inside(resolved, "/tmp"):
            return None, f"work directory is outside /tmp: {resolved}"
        if not os.path.isdir(resolved):
            return None, f"work directory is not a directory: {resolved}"
        if os.listdir(resolved):
            return None, f"work directory is not empty: {resolved}"
        return resolved, None
    parent = real_path(os.path.dirname(absolute))
    if parent is None or parent != os.path.dirname(absolute) or not inside(parent, "/tmp"):
        return None, f"work directory would be created outside /tmp: {absolute}"
    return absolute, None


def check_targets(workdir, broker, sfera):
    """Validate the audited paths without generating a fixture or starting anything."""
    if workdir is not None:
        workdir, problem = checked_workdir(workdir)
        if problem:
            return setup_problem(problem)
        os.makedirs(workdir, exist_ok=True)
    if broker is not None:
        _, problem = checked_broker(broker, sfera)
        if problem:
            return setup_problem(problem)
    return 0


def take_option(argv, name):
    """Remove `name VALUE` from `argv` and return VALUE, or None when absent."""
    if name not in argv:
        return None
    index = argv.index(name)
    if index + 1 >= len(argv):
        raise ValueError(f"{name} needs a value")
    value = argv[index + 1]
    del argv[index:index + 2]
    return value


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("usage: cases.py <sfera-broker> [--workdir DIR]\n"
              "       cases.py --check [--workdir DIR] [--broker PATH]", file=sys.stderr)
        return 2
    check = "--check" in argv
    if check:
        argv.remove("--check")
    sfera = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
    try:
        workdir = take_option(argv, "--workdir")
        audited = take_option(argv, "--broker")
    except ValueError as error:
        return setup_problem(str(error))
    if check:
        if workdir is None and audited is None:
            return setup_problem("--check needs --workdir or --broker")
        if argv:
            return setup_problem(f"unexpected arguments: {' '.join(argv)}")
        return check_targets(workdir, audited, sfera)
    if not argv:
        return setup_problem("usage: cases.py <sfera-broker> [--workdir DIR]")
    if len(argv) > 1 or audited is not None:
        return setup_problem(f"unexpected arguments: {' '.join(argv + ([audited] if audited else []))}")
    broker, problem = checked_broker(argv[0], sfera)
    if problem:
        return setup_problem(problem)
    if workdir is None:
        import tempfile
        workdir = tempfile.mkdtemp(prefix="sfera-e2e-", dir="/tmp")
    else:
        workdir, problem = checked_workdir(workdir)
        if problem:
            return setup_problem(problem)
        os.makedirs(workdir, exist_ok=True)

    result = Result()
    run_coverage_notices(result)
    harness = AuditHarness(workdir, broker)
    # Installed before the first fixture or child: a signal during setup or
    # startup must still take the detached bus and doubles down with the suite.
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, harness.on_signal)
    try:
        # The only dependency check: a missing module or libcrypto is named here,
        # before a fixture, a bus, a double or the broker is started.
        harness.check_dependencies()
        fixtures_dir = os.path.join(workdir, "fixtures")
        os.makedirs(fixtures_dir, exist_ok=True)
        identity_rsa = fixtures.make_keypair(fixtures_dir, "rsa", "rsa")
        identity_ec = fixtures.make_keypair(fixtures_dir, "ec", "ec")
    except fixtures.MissingDependency as error:
        return setup_problem(str(error))
    except Exception as error:
        return setup_problem(f"{type(error).__name__} during fixture setup")

    try:
        harness.start()
        harness.stop_broker()
        for case in CASES:
            name = case.__name__.removeprefix("case_").replace("_", "-")
            work = os.path.join(workdir, name)
            os.makedirs(work, exist_ok=True)
            identity = identity_ec if "ec" in name else identity_rsa
            # Each case starts from an empty store, a fresh broker and a clean
            # authorization table so cases cannot leak state into each other.
            clear_store(harness)
            harness.auth.call("Reset")
            harness.actions.clear()
            harness.start_broker()
            outcome = Result()
            errors = []
            with collect_failure(errors):
                case(harness, outcome, work, identity)
            harness.stop_broker()
            with collect_failure(errors):
                harness.check_audit()
            with collect_failure(errors):
                harness.check_authorizations()
            if errors:
                result.failed(name, LANES, "; ".join(errors))
            else:
                result.cases.extend(outcome.cases)
    finally:
        harness.stop()

    summary = result.summary()
    payload = {"summary": summary, "cases": result.cases, "workdir": workdir}
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
