#!/bin/sh
# Sfera end-to-end contract suite.
#
# Builds the production broker, then drives it over a private session bus with
# an encrypted Secret Service double and a polkit authority double. Nothing is
# installed, no host bus, session or keyring is touched, and every artifact
# lives in a temporary directory.
#
#   ./run-e2e.sh                 build into sfera/build, run, print the report
#   ./run-e2e.sh --no-build      reuse an already built broker
#   BROKER=/path/to/sfera-broker ./run-e2e.sh --no-build
#
# Exit status: 0 all cases passed, 1 a case failed, 2 setup problem.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sfera=$(CDPATH= cd -- "$here/../.." && pwd)
build=${SFERA_BUILD_DIR:-$sfera/build}
broker=${BROKER:-$build/sfera-broker}
build_it=1

for argument in "$@"; do
    case $argument in
        --no-build) build_it=0 ;;
        -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown argument: $argument" >&2; exit 2 ;;
    esac
done

missing=
if [ "$build_it" = 1 ]; then
    set -- python3 openssl dbus-daemon g++ make pkg-config
else
    set -- python3 openssl dbus-daemon
fi
for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
done
[ -n "$missing" ] && { echo "missing tools:$missing" >&2; exit 2; }

python3 - "$here" <<'PY' || exit 2
import sys, importlib
sys.path.insert(0, sys.argv[1] + "/harness")
need = [
    ("dbus", "dbus-python"), ("gi", "python-gobject"),
    ("gi.repository.Gio", "python-gobject"), ("gi.repository.GLib", "python-gobject"),
]
bad = []
for module, package in need:
    try:
        importlib.import_module(module)
    except ImportError:
        bad.append(package)
if bad:
    print("missing Python modules: " + ", ".join(sorted(set(bad))), file=sys.stderr)
    raise SystemExit(2)
PY

if [ "$build_it" = 1 ]; then
    echo "building the broker" >&2
    make -C "$sfera" OUT="$build" "$build/sfera-broker" >&2
fi

[ -x "$broker" ] || { echo "broker binary not executable: $broker" >&2; exit 2; }

if [ -n "${SFERA_E2E_WORKDIR:-}" ]; then
    workdir=$SFERA_E2E_WORKDIR
else
    workdir=$(mktemp -d /tmp/sfera-e2e.XXXXXX)
    trap 'rm -rf -- "$workdir"' EXIT
fi
echo "work directory: $workdir" >&2

python3 -B "$here/harness/cases.py" "$broker" --workdir "$workdir"
