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

# Every Python process of this runner gets its HOME, XDG user and system paths
# and TMPDIR inside a private directory under /tmp; the driver's single
# dependency check then reports a missing module or libcrypto precisely.
control=$(mktemp -d /tmp/sfera-e2e-runner.XXXXXX) || exit 2
workdir=
remove_workdir=
cleanup() {
    if [ -n "$remove_workdir" ]; then rm -rf -- "$remove_workdir"; fi
    rm -rf -- "$control"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$control/home/.config" "$control/home/.local/share" "$control/home/.local/state" \
         "$control/home/.cache" "$control/tmp" "$control/xdg-config-dirs" "$control/xdg-data-dirs"
controlled_env() {
    env -i \
        PATH="${PATH:-/usr/bin}" \
        HOME="$control/home" \
        TMPDIR="$control/tmp" \
        XDG_CONFIG_HOME="$control/home/.config" \
        XDG_DATA_HOME="$control/home/.local/share" \
        XDG_STATE_HOME="$control/home/.local/state" \
        XDG_CACHE_HOME="$control/home/.cache" \
        XDG_CONFIG_DIRS="$control/xdg-config-dirs" \
        XDG_DATA_DIRS="$control/xdg-data-dirs" \
        OPENSSL_CONF="$control/openssl.cnf" \
        LANG=C.UTF-8 \
        LC_ALL=C.UTF-8 \
        "$@"
}
printf '# Private OpenSSL configuration of the Sfera e2e runner.\n' >"$control/openssl.cnf"

check() {
    controlled_env python3 -B "$here/harness/cases.py" --check "$@" || exit 2
}

# A fresh, empty, symlink-free work directory; a caller-supplied one is never
# reused, so an earlier run's files or config cannot leak into this one. Only a
# directory this runner created is removed again.
remove_workdir=
if [ -n "${SFERA_E2E_WORKDIR:-}" ]; then
    workdir=$SFERA_E2E_WORKDIR
else
    workdir=$(mktemp -d /tmp/sfera-e2e.XXXXXX)
    remove_workdir=$workdir
fi
check --workdir "$workdir"

if [ "$build_it" = 1 ]; then
    echo "building the broker" >&2
    make -C "$sfera" OUT="$build" "$build/sfera-broker" >&2
fi

check --broker "$broker"
echo "work directory: $workdir" >&2

controlled_env python3 -B "$here/harness/cases.py" "$broker" --workdir "$workdir"
