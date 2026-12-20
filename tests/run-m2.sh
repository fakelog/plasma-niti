#!/usr/bin/env bash
# Offscreen tests only. Never let a fixture inherit an ambient service bus.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d /tmp/niti-m2-test-XXXXXXXX)
if [[ ${M2_KEEP_WORK:-0} == 1 ]]; then
    printf 'M2 work: %s\n' "$work"
else
    trap 'rm -rf -- "$work"' EXIT
fi
export TMPDIR="$work" TMP="$work" TEMP="$work" HOME="$work"
export XDG_DATA_HOME="$work/data" XDG_CONFIG_HOME="$work/config" XDG_CACHE_HOME="$work/cache"
export XDG_STATE_HOME="$work/state" XDG_DATA_DIRS="$work/data" XDG_CONFIG_DIRS="$work/config"
export DBUS_SYSTEM_BUS_ADDRESS="unix:path=$work/absent" DBUS_SESSION_BUS_ADDRESS="unix:path=$work/absent"
export QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software QML_DISABLE_DISK_CACHE=1 PYTHONDONTWRITEBYTECODE=1
export PYTHONNOUSERSITE=1 M2_TEST_DIR="$work"
unset DISPLAY WAYLAND_DISPLAY SESSION_MANAGER
unset PYTHONPATH PYTHONHOME QT_PLUGIN_PATH QML_IMPORT_PATH QML2_IMPORT_PATH
unset QT_QPA_PLATFORMTHEME XDG_CURRENT_DESKTOP KDE_FULL_SESSION KDEHOME LD_PRELOAD LD_LIBRARY_PATH
# Qt may bridge to the session accessibility bus through these; keep it offline.
unset AT_SPI_BUS_ADDRESS DBUS_STARTER_ADDRESS DBUS_STARTER_BUS_TYPE
export QT_ACCESSIBILITY=0 QT_LINUX_ACCESSIBILITY_ALWAYS_ON=0
mkdir -p "$work/runtime" "$work/data" "$work/config" "$work/cache" "$work/state"
chmod 700 "$work/runtime"
export XDG_RUNTIME_DIR="$work/runtime"
python3 -B -m unittest discover -s tests
qt="${QT_BIN:-/usr/lib/qt6}"
"$qt/moc" kcm/nitidbus.h -o "$work/moc_nitidbus.cpp"
"$qt/moc" package/plugin/niticlient.h -o "$work/moc_niticlient.cpp"
"$qt/moc" tests/m2_client.cpp -o "$work/m2_client.moc"
g++ -fPIC -std=c++17 -Wall -I"$work" -Ikcm -Ipackage/plugin tests/m2_client.cpp \
    kcm/nitidbus.cpp package/plugin/niticlient.cpp "$work"/moc_*.cpp \
    $(pkg-config --cflags --libs Qt6Core Qt6DBus Qt6Test) -o "$work/client-test"
"$work/client-test" profileActions injectedContract staleRecreatedProfileState staleDiagnostics wifiAssociationErrors \
    networkAdapterRouting pythonAdapterRouting unknownAdapterCommandHasNoFallback
if [[ ${1:-} == --private-bus ]]; then
    for test_case in absentServiceRecovery subscriptions vpnDiagnostics capabilitiesChanged vpnObservation; do
        bus_dir=$(mktemp -d "$work/bus.XXXXXXXX")
        # No service directories: fixtures cannot activate real services.
        cat > "$bus_dir/private.conf" <<EOF
<busconfig>
 <type>session</type><listen>unix:path=$bus_dir/bus</listen>
 <auth>EXTERNAL</auth>
 <policy context="default"><allow user="*"/><allow own="*"/><allow send_destination="*"/><allow receive_sender="*"/></policy>
</busconfig>
EOF
        M2_TEST_DIR="$bus_dir" dbus-run-session --config-file="$bus_dir/private.conf" -- \
            "$work/client-test" "$test_case"
    done
fi
bash kcm/tests/qml/run-qml-tests.sh
"$qt/bin/qmltestrunner" -input package/plugin/tests
QMLTYPES=0 BUILD_DIR="$work/plugin" CXXFLAGS=-O0 LDFLAGS=-Wl,-z,defs bash package/plugin/build-plugin.sh
"$qt/bin/qmltestrunner" -import "$work/plugin/qml" -input tests/tst_pages.qml
"$qt/bin/qmltestrunner" -import "$work/plugin/qml" -input tests/tst_observation.qml
