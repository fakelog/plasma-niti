import select
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "e2e" / "harness"))
from fixtures import make_keypair, private_environment


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


def run(test, mode=None, client=None):
    with tempfile.TemporaryDirectory(prefix="sfera-machine-bus.", dir="/tmp") as directory:
        root = Path(directory)
        address = f"unix:path={root / 'bus'}"
        config = root / "bus.conf"
        config.write_text(
            f"""<busconfig>
  <type>session</type>
  <listen>{address}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="ru.medusa.sfera.MachineCertificates1"/>
    <allow own="org.freedesktop.PolicyKit1"/>
    <allow own="org.niti.v1"/>
  </policy>
</busconfig>
""",
            encoding="utf-8",
        )
        runtime = root / "runtime"
        runtime.mkdir(mode=0o700)
        env = private_environment(directory)
        env.update(
            XDG_RUNTIME_DIR=str(runtime),
            QT_QPA_PLATFORM="offscreen",
        )
        if mode == "--trust":
            env.update(
                SFERA_TRUST_TEST_DIR=directory,
                DBUS_SYSTEM_BUS_ADDRESS=address,
                DBUS_SESSION_BUS_ADDRESS=address,
            )
        else:
            env.update(
                SFERA_MACHINE_TEST_DIR=directory,
                DBUS_SYSTEM_BUS_ADDRESS=address,
                DBUS_SESSION_BUS_ADDRESS=f"unix:path={root / 'no-session-bus'}",
            )
        with subprocess.Popen(
            ["dbus-daemon", f"--config-file={config}", "--nofork", "--print-address=1"],
            env=env,
            stdout=subprocess.PIPE,
            text=True,
        ) as bus:
            try:
                if not select.select([bus.stdout], [], [], 15)[0]:
                    raise RuntimeError("private test bus did not report readiness")
                reported = bus.stdout.readline().rstrip("\n")
                if reported.partition(",guid=")[0] != address:
                    raise RuntimeError("private test bus reported an unexpected address")
                if mode is None:
                    make_keypair(directory, "machine-service", "rsa")
                command = [test, "--joint", client] if client else [test]
                return subprocess.run(command, cwd=root, env=env, check=False).returncode
            finally:
                bus.terminate()
                bus.wait()


if __name__ == "__main__":
    mode = None
    arguments = sys.argv[1:]
    client = None
    if len(arguments) == 3 and arguments[0] == "--joint":
        client = str(Path(arguments.pop()).resolve(strict=True))
    if arguments and arguments[0] in ("--trust", "--client", "--joint"):
        mode = arguments[0]
        arguments = arguments[1:]
    if len(arguments) != 1 or arguments[0].startswith("-") or (mode == "--joint" and not client):
        raise SystemExit("usage: run-machine-service-test.py [--trust|--client] TEST or --joint TEST CLIENT")
    signal.signal(signal.SIGHUP, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    raise SystemExit(run(str(Path(arguments[0]).resolve(strict=True)), mode=mode, client=client))
