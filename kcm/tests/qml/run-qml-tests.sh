#!/usr/bin/env bash
# Offline QML checks: a fake `link` property, no D-Bus, no window, no network.
# The component under test is loaded by path from kcm/ui, so nothing has to be
# installed as a QML module.
set -e

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KCM_DIR="$(cd "${TEST_DIR}/../.." && pwd)"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/niti-kcm-qml.XXXXXX")"
if [[ ${M2_KEEP_WORK:-0} != 1 ]]; then
    trap 'rm -rf "${BUILD_DIR}"' EXIT
fi

# The runner cannot pass a property into the TestCase, so the generated case
# sets the path of the component it drives.
sed "s|@COMPONENT_PATH@|${KCM_DIR}/ui/LinkToggle.qml|" \
    "${TEST_DIR}/tst_linktoggle/tst_linktoggle.qml" > "${BUILD_DIR}/tst_linktoggle.qml"

echo "==> Plasma Niti: running KCM QML component tests..."
QT_QPA_PLATFORM=offscreen /usr/lib/qt6/bin/qmltestrunner -input "${BUILD_DIR}" "$@"
