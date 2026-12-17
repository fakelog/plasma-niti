"""Start non-activating private buses before the component process initializes GLib."""

from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import subprocess
import sys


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


def stop(child):
    child.terminate()
    out, err = child.communicate()
    clean(out)
    clean(err)
    if err and child.args[0] == "python3":
        sys.stderr.buffer.write(err)
        raise AssertionError("fixture error")


def start(stack, command, expected, data=b""):
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
    stack.callback(stop, child)
    child.stdin.write(data)
    child.stdin.close()
    child.stdin = None
    assert clean(child.stdout.readline()).startswith(expected), "fixture startup failed"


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


with ExitStack() as stack:
    os.environ["PATH"] = os.defpath
    path_keys = ("HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
                 "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "TMPDIR", "NITI_STATE_DIR")
    for key in path_keys:
        os.environ[key] = str(root)
    for kind in ("system", "session"):
        address = "unix:path=" + str(root / kind)
        os.environ[f"DBUS_{kind.upper()}_BUS_ADDRESS"] = address
        config = root / (kind + ".conf")
        config.write_text(
            f'<busconfig><type>{kind}</type><listen>{address}</listen><auth>EXTERNAL</auth>'
            '<policy context="default"><allow user="*"/><allow own="*"/>'
            '<allow send_destination="*"/><allow receive_sender="*"/>'
            '<allow eavesdrop="true"/></policy></busconfig>'
        )
        start(stack, ["dbus-daemon", "--nofork", "--print-address", f"--config-file={config}"],
              address.encode())
    os.environ["NITI_STATE_DIR"] = str(root)
    start(stack, ["python3", "-B", tests / "fixture.py",
                  tests.parents[3] / "sfera/tests/e2e/harness"], b"ready", marker)
    os.environ["NITI_PRIVATE_WIFI_CASE"] = sys.argv[2]
    run_components()
    if sys.argv[2] == "restart_cannot_fabricate_disconnected_while_cleanup_is_pending":
        os.environ["NITI_PRIVATE_WIFI_RESTART"] = "1"
        run_components()
