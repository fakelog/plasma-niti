#!/usr/bin/env bash
set -euo pipefail

case "$(systemd-detect-virt --vm)" in
    qemu|kvm) ;;
    *) echo 'An isolated QEMU/KVM guest is required' >&2; exit 1 ;;
esac
if (( EUID == 0 )) || [[ ! -f crates/niti-system-agent/src/ownership.rs ]]; then
    echo 'Run as an unprivileged guest user from the workspace root' >&2
    exit 1
fi
for interface in /sys/class/net/*; do
    if [[ $interface != /sys/class/net/lo ]]; then
        echo 'Boot the guest without network devices' >&2
        exit 1
    fi
done

umask 077
work=$(mktemp -d /tmp/niti-ownership.XXXXXXXX)
printf 'Guest work directory: %s\n' "$work"
export TMPDIR="$work" TMP="$work" TEMP="$work" CARGO_TARGET_DIR=/tmp/cargo-target
export CARGO_NET_OFFLINE=true
export XDG_RUNTIME_DIR="$work" XDG_STATE_HOME="$work/state" XDG_CONFIG_HOME="$work/config"
export DBUS_SYSTEM_BUS_ADDRESS="unix:path=$work/no-system-bus"
export DBUS_SESSION_BUS_ADDRESS="unix:path=$work/no-session-bus"

cargo test --offline --locked -p niti-core --lib network_ownership
cargo test --offline --locked -p niti-core --lib client::tests
cargo test --offline --locked -p niti-system-agent --lib service::tests
cargo test --offline --locked -p niti-system-agent --lib ownership::
cargo test --offline --locked -p niti-system-agent --lib ethernet::tests
cargo test --offline --locked -p niti-daemon --test network_ownership
cargo test --offline --locked -p niti-daemon --lib network::startup_reconciles
cargo test --offline --locked -p niti-daemon --test managed_trust_bus
cargo test --offline --locked -p niti-daemon --bin niti-network
cargo test --offline --locked -p niti-daemon --test network_cli
python3 -B -m unittest discover -s tests -p test_polkit.py
cargo check --offline --locked -p niti-system-agent -p niti-daemon --all-targets
