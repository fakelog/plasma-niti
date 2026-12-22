"""Private KVM lane: build both debug binaries with secret-service before running."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


DAEMON = "org.niti.v1"
BROKER = "org.niti.UserSecret1.u2"
ROOT = "/org/niti/v1"
CONTROL = "org.niti.test.Wifi"


def client(daemon_pid, broker_pid):
    import dbus

    marker = sys.stdin.buffer.read()
    assert marker and os.getuid() == 2
    connection = dbus.bus.BusConnection(os.environ["DBUS_SYSTEM_BUS_ADDRESS"])
    fixture = dbus.Interface(connection.get_object(CONTROL, "/fixture", introspect=False), CONTROL)
    driver = dbus.Interface(connection.get_object("org.freedesktop.DBus", "/org/freedesktop/DBus",
                                                   introspect=False), "org.freedesktop.DBus")

    def wait(label):
        fixture.Wait(label, dbus.UInt32(1))

    wait(DAEMON)
    wait(BROKER)
    api = connection.get_object(DAEMON, ROOT, introspect=False)
    # The daemon claims its name before registering the Wi-Fi interface.
    while True:
        try:
            if "org.niti.v1.Wifi" in api.Introspect(dbus_interface="org.freedesktop.DBus.Introspectable"):
                break
        except dbus.DBusException as exc:
            if exc.get_dbus_name() != "org.freedesktop.DBus.Error.UnknownObject":
                raise
    for name, pid, uid in [(DAEMON, daemon_pid, 1), (BROKER, broker_pid, 2),
                           ("org.freedesktop.NetworkManager", None, 0)]:
        assert driver.GetConnectionUnixUser(name) == uid
        if pid is not None:
            assert driver.GetConnectionUnixProcessID(name) == pid
    fixture.Observe(driver.GetNameOwner(DAEMON), driver.GetNameOwner(BROKER),
                    connection.get_unique_name())

    def snapshot():
        raw = fixture.Snapshot()
        assert marker not in raw.encode()
        result = json.loads(raw)
        assert not result["violations"], result["violations"]
        return result

    def state():
        return api.GetConnectionState("wlan0", dbus_interface=DAEMON + ".Connection")

    fixture.Mode("hold-confirm")
    reply = api.ConnectWifi("Lab", "wlan0", "connect", dbus_interface=DAEMON + ".Wifi")
    assert reply == {"operation_id": "connect"}
    wait("PreparingCredentials")
    fd, token, ttl = api.AuthorizeSecret("connect", "wifi_psk", dbus_interface=DAEMON + ".Secret")
    with os.fdopen(fd.take(), "wb", buffering=0) as writer:
        assert token == "connect" and ttl > 0
        assert writer.write(marker) == len(marker)
        wait("AwaitInput")
        assert state() == "PreparingCredentials"
        assert not {"Run", "activate", "Save"}.intersection(snapshot()["entries"])
    wait("confirm-pending")
    assert state() == "ApplyingNetworkPolicy"
    assert not {"Connected", "Save", "write"}.intersection(snapshot()["entries"])
    fixture.Release("confirm-pending")
    wait("Save:ok")
    assert state() == "Connected"
    result = snapshot()
    entries = result["entries"]
    stages = ["Prepare", "AwaitInput", "AwaitInput:ok", "Run", "activate", "supplied",
              "Run:ok", "confirm-pending", "Connected",
              "save-state:Connected", "Save", "write", "persisted", "Save:ok"]
    observed = [entry for entry in entries if entry in stages]
    assert observed == stages, observed
    assert entries.index("Run:ok") < entries.index("daemon-active") < entries.index("confirm-pending")
    assert [event["state"] for event in result["events"]] == [
        "Validating", "PreparingCredentials", "StartingProvider", "Connecting",
        "ApplyingNetworkPolicy", "Connected"]


def exercise():
    import runner

    with ExitStack() as stack:
        runner.start_fixture(stack, "--processes")
        services = []
        for binary, uid in [("niti-daemon", 1), ("niti-user-session", 2)]:
            home = runner.root / binary
            home.mkdir(mode=0o700)
            os.chown(home, uid, uid)
            env = os.environ.copy()
            for key in ("HOME", "TMPDIR", "XDG_RUNTIME_DIR", "XDG_CACHE_HOME",
                        "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME"):
                env[key] = str(home)
            service = runner.start(stack, ["/tmp/" + binary], None, user=uid, group=uid,
                                   extra_groups=(), env=env)
            services.append(service)
        result = subprocess.run([sys.executable, "-B", "/tmp/client.py", "--client",
                                 *(str(service.child.pid) for service in services)],
                                user=2, group=2, extra_groups=(), input=runner.marker,
                                capture_output=True, timeout=runner.STARTUP_TIMEOUT)
        runner.clean(result.stdout)
        runner.clean(result.stderr)
        if result.returncode:
            sys.stderr.buffer.write(result.stderr)
            raise AssertionError("private D-Bus client failed")
        for service in services:
            assert service.child.poll() is None
            proc = Path("/proc", str(service.child.pid))
            for name in ("cmdline", "environ"):
                runner.clean((proc / name).read_bytes())
        for name in ("state.sqlite3", "state.sqlite3-wal"):
            assert (runner.root / name).stat().st_size > 0
        runner.inspect_tree()
    audit = [json.loads(line) for line in services[0].err.splitlines() if line.startswith(b"{")]
    assert [(record["uid"], record["action"], record["result"]) for record in audit
            if record["action"] in (DAEMON + ".connection.connect", DAEMON + ".secret.authorize")] == [
        (2, DAEMON + ".connection.connect", "Accepted"), (2, DAEMON + ".secret.authorize", "Success")]


class ProductionWifi(unittest.TestCase):
    def test_daemon_and_session_handoff(self):
        self.assertNotEqual(os.getuid(), 0)
        binaries = Path(os.environ["CARGO_TARGET_DIR"]).resolve() / "debug"
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as root:
            Path(root, "passwd").write_text(
                "root:x:0:0::/tmp:/bin/false\nniti:x:1:1::/tmp:/bin/false\n"
                "session:x:2:2::/tmp:/bin/false\n")
            Path(root, "group").write_text("root:x:0:\nniti:x:1:\nsession:x:2:\n")
            client = Path(__file__).resolve()
            tests = client.parent
            for script in (tests / "runner.py", tests / "fixture.py",
                           tests.parents[3] / "crates/niti-secrets/tests/common/secret_service_double.py"):
                dest = Path(root, script.relative_to(tests.parents[3]))
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(script, dest)
            for name in ("niti-daemon", "niti-user-session", "client.py"):
                Path(root, name).touch()
            subprocess.run([
                "unshare", "--user", "--map-auto", "--map-root-user", "--mount",
                "--propagation", "private", "--fork", "sh", "-ec", """
                mount --bind "$1/niti-daemon" niti-daemon
                mount --bind "$1/niti-user-session" niti-user-session
                mount --bind "$2" client.py
                mount --rbind "$PWD" /tmp
                cd /tmp
                chmod 755 .
                mount --bind passwd /etc/passwd
                mount --bind group /etc/group
                export PYTHONPATH=/tmp/crates/niti-daemon/tests/med130
                exec python3 -B /tmp/client.py --isolated
                """, "wifi-private", binaries, client],
                cwd=root, env={"PATH": os.defpath}, check=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--isolated"]:
        with tempfile.TemporaryDirectory(dir="/tmp") as case:
            os.chown(case, 1, 1)
            os.chmod(case, 0o755)
            os.chdir(case)
            exercise()
    elif sys.argv[1:2] == ["--client"]:
        client(*map(int, sys.argv[2:]))
    else:
        unittest.main()
