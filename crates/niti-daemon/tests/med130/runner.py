"""Start non-activating private buses before the component process initializes GLib."""

from contextlib import ExitStack
import errno
import os
from pathlib import Path
import secrets
import selectors
import subprocess
import sys
import time
import xml.etree.ElementTree as ET


root = Path.cwd()
tests = Path(__file__).parent
marker = secrets.token_hex(16).encode()


def clean(data):
    if marker in data:
        raise AssertionError("synthetic marker escaped")
    return data


def inspect_tree():
    for folder, _, files in os.walk(root):
        for name in files:
            clean(os.fsencode(name))
            item = Path(folder, name)
            if item.is_symlink():
                clean(os.fsencode(item.readlink()))
            elif item.is_file():
                clean(item.read_bytes())


STARTUP_TIMEOUT = 30
TEARDOWN_TIMEOUT = 30


class _Child:
    """Single owner of one child: nonblocking selector drains both pipes.

    Startup succeeds only on a full newline-terminated stdout line while the
    child is alive; partial EOF or early exit fails. Teardown has its own
    independent absolute deadline, reserves time for the forced kill and its
    wait, reaches EOF on both pipes within that budget, and marks the child
    reaped only after reaping is confirmed. Reader errors and raw child output
    never escape: failures are redacted.
    """

    def __init__(self, child):
        self.child = child
        self.out = bytearray()
        self.err = bytearray()
        self.eof = set()
        self.first_line_raw = None
        self.reaped = False
        self.forced = False
        self.selector = None
        try:
            self.selector = selectors.DefaultSelector()
            for stream in (child.stdout, child.stderr):
                os.set_blocking(stream.fileno(), False)
                self.selector.register(stream, selectors.EVENT_READ)
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.selector is not None:
            try:
                self.selector.close()
            except BaseException:
                pass
            self.selector = None
        for stream in (self.child.stdout, self.child.stderr):
            if stream is not None:
                try:
                    stream.close()
                except BaseException:
                    pass

    def _read(self, stream):
        try:
            chunk = os.read(stream.fileno(), 65536)
        except BlockingIOError:
            return
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                return
            raise AssertionError("fixture reader error") from None
        if chunk:
            (self.out if stream is self.child.stdout else self.err).extend(chunk)
            return
        self.eof.add(stream)
        try:
            self.selector.unregister(stream)
        except (KeyError, ValueError):
            pass
        stream.close()

    def _find_line(self):
        if self.first_line_raw is not None:
            return self.first_line_raw
        end = self.out.find(b"\n")
        if end < 0:
            return None
        self.first_line_raw = bytes(self.out[:end + 1])
        return self.first_line_raw

    def _scan(self, teardown=False):
        clean(bytes(self.out))
        clean(bytes(self.err))
        if teardown and self.err and self.child.args[0] == "python3":
            raise AssertionError("fixture error")

    def _wait_exit(self, deadline):
        if self.child.poll() is not None:
            return True
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        try:
            self.child.wait(left)
        except subprocess.TimeoutExpired:
            return self.child.poll() is not None
        return True

    def _drain_pipes(self, deadline, final=False):
        while self.selector is not None and self.selector.get_map():
            if self.child.stdout in self.eof and self.child.stderr in self.eof:
                return
            left = deadline - time.monotonic()
            if left <= 0:
                if final:
                    raise AssertionError("fixture teardown drain incomplete")
                return
            events = self.selector.select(timeout=min(left, 0.05))
            for key, _ in events:
                self._read(key.fileobj)

    def teardown(self, deadline):
        if self.reaped:
            self.close()
            return
        try:
            start = time.monotonic()
            total = max(deadline - start, 0.0)
            grace = start + total / 3
            kill = start + total * 2 / 3
            if self.child.poll() is None:
                self.child.terminate()
            self._wait_exit(grace)
            self._drain_pipes(kill)
            if self.child.poll() is None:
                self.child.kill()
                self.forced = True
            self._wait_exit(deadline)
            if self.child.poll() is None:
                raise AssertionError("fixture child not reaped")
            self.reaped = True
            self._drain_pipes(deadline, final=True)
            if self.forced:
                raise AssertionError("fixture forced kill")
        finally:
            try:
                self._scan(teardown=True)
            finally:
                self.close()

    def _fail(self, message):
        try:
            self.teardown(time.monotonic() + TEARDOWN_TIMEOUT)
        except AssertionError as exc:
            message = str(exc)
        self._scan()
        raise AssertionError(message)

    def line(self):
        deadline = time.monotonic() + STARTUP_TIMEOUT
        while True:
            ready = self._find_line()
            if ready is not None:
                if self.child.poll() is not None:
                    self._fail("fixture startup failed")
                self._scan()
                return ready
            if self.child.stdout in self.eof or self.child.poll() is not None:
                self._fail("fixture startup failed")
            left = deadline - time.monotonic()
            if left <= 0:
                self._fail("fixture startup stalled")
            try:
                events = self.selector.select(timeout=min(left, 0.05))
                for key, _ in events:
                    self._read(key.fileobj)
            except AssertionError as exc:
                self._fail(str(exc))

    def drain(self):
        try:
            self.teardown(time.monotonic() + TEARDOWN_TIMEOUT)
        finally:
            try:
                self._scan(teardown=True)
            finally:
                self.close()


def start(stack, command, expected, data=b"", **options):
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, **options)
    try:
        owner = _Child(child)
    except BaseException as exc:
        try:
            if child.poll() is None:
                child.kill()
            child.wait(5)
        except BaseException:
            raise AssertionError("fixture construction cleanup failed") from None
        raise

    def fallback():
        owner.teardown(time.monotonic() + TEARDOWN_TIMEOUT)

    stack.callback(fallback)
    try:
        if data:
            child.stdin.write(data)
        child.stdin.close()
    finally:
        child.stdin = None
    if expected is None:
        return owner
    try:
        line = owner.line()
    except BaseException:
        fallback()
        raise
    assert line.startswith(expected), "fixture startup failed"


def run_components():
    try:
        result = subprocess.run([sys.argv[1], "--exact", sys.argv[2], "--nocapture"],
                                input=marker, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired as exc:
        sys.stderr.buffer.write(clean(exc.stderr or b""))
        raise
    inspect_tree()
    clean(result.stdout)
    clean(result.stderr)
    if result.returncode or b"wifi-check-complete" not in result.stdout:
        sys.stderr.buffer.write(result.stdout + result.stderr)
        sys.exit("isolated Wi-Fi case failed")
    assert b"fixture detail" not in result.stderr, "provider detail leaked to audit"
    if sys.argv[2] in ("storage_failure_consumes_stage_without_rollback_or_restore",
                       "late_storage_reply_cannot_report_success_or_release_writer_early",
                       "broker_name_release_after_connected_refuses_persistence"):
        assert b"org.niti.error.ServiceUnavailable" in result.stderr, "persistence failure unreported"
    if sys.argv[2] in ("deadline_before_irreversible_storage_forbids_late_write",
                       "broker_name_release_after_connected_refuses_persistence"):
        import dbus
        import json
        conn = dbus.bus.BusConnection(os.environ["DBUS_SYSTEM_BUS_ADDRESS"])
        fixture = conn.get_object("org.niti.test.Wifi", "/fixture", introspect=False)
        trace = json.loads(fixture.Snapshot(dbus_interface="org.niti.test.Wifi"))
        assert "write" not in trace["entries"], "late write after blocking worker drained"
    if sys.argv[2] == "broker_name_kept_after_connected_permits_persistence_through_save_gate":
        assert b"broker binding invalidated" not in result.stderr, "persistence refused with the broker binding valid"


def _safe_path_address(path):
    """Reject paths whose bytes are unsafe in a unix:path= address or XML.

    A TMPDIR containing '&', ',', ';', ':', '<', '>', quotes or spaces would
    break the D-Bus address grammar or the config XML: refuse explicitly
    before any daemon is spawned rather than escaping, so coverage stays on
    the real isolated directory and no silent fallback is introduced.
    """
    unsafe = set(b"&,:;<>'\" \t")
    raw = os.fsencode(path)
    if raw.translate(None, bytes(unsafe)) != raw:
        raise AssertionError("unsupported TMPDIR characters")
    return "unix:path=" + str(path)


def start_fixture(stack, *options, user_policy=False):
    os.environ["PATH"] = os.defpath
    path_keys = ("HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
                 "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "TMPDIR", "NITI_STATE_DIR")
    for key in path_keys:
        os.environ[key] = str(root)
    for kind in ("system", "session"):
        address = _safe_path_address(root / kind)
        os.environ[f"DBUS_{kind.upper()}_BUS_ADDRESS"] = address
        config = root / (kind + ".conf")
        config.write_text(
            f'<busconfig><type>{kind}</type><listen>{address}</listen><auth>EXTERNAL</auth>'
            '<policy context="default"><allow user="*"/><allow own="*"/>'
            '<allow send_destination="*"/><allow receive_sender="*"/>'
            '<allow eavesdrop="true"/></policy></busconfig>'
        )
        if kind == "system" and user_policy:
            bus = ET.parse(config)
            policy = ET.parse(tests.parents[3] / "dbus/org.niti.UserSecret1.conf")
            for rule in policy.getroot():
                if rule.get("user") == "niti":
                    rule.set("user", str(os.getuid()))
                bus.getroot().append(rule)
            bus.write(config, encoding="utf-8")
        start(stack, ["dbus-daemon", "--nofork", "--print-address", f"--config-file={config}"],
              address.encode())
    os.environ["NITI_STATE_DIR"] = str(root)
    start(stack, ["python3", "-B", tests / "fixture.py",
                  tests.parents[3] / "crates/niti-secrets/tests/common", *options], b"ready", marker)


def run(stack):
    start_fixture(stack, user_policy=True)
    os.environ["NITI_PRIVATE_WIFI_CASE"] = sys.argv[2]
    run_components()
    if sys.argv[2] == "restart_cannot_fabricate_disconnected_while_cleanup_is_pending":
        os.environ["NITI_PRIVATE_WIFI_RESTART"] = "1"
        run_components()
    elif sys.argv[2] == "completed_connect_spontaneous_loss_reconciles_after_restart":
        import dbus
        conn = dbus.bus.BusConnection(os.environ["DBUS_SYSTEM_BUS_ADDRESS"])
        fixture = conn.get_object("org.niti.test.Wifi", "/fixture", introspect=False)
        fixture.Change("settled", dbus_interface="org.niti.test.Wifi")
        os.environ["NITI_PRIVATE_WIFI_RESTART"] = "1"
        run_components()


if __name__ == "__main__":
    with ExitStack() as stack:
        run(stack)
