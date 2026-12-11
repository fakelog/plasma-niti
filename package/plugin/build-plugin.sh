#!/usr/bin/env bash
# Builds the org.niti.qml QML module (Qt6DBus client for org.niti.v1) into
# build/qml/org/niti/qml, which packaging installs to /usr/lib/qt6/qml.
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

QT_BIN="${QT_BIN:-/usr/lib/qt6}"
BUILD_DIR="${BUILD_DIR:-${SCRIPT_DIR}/build}"
MODULE_DIR="${BUILD_DIR}/qml/org/niti/qml"
INCLUDES=(-I. -I../../kcm -I/usr/include/qt6 -I/usr/include/qt6/QtCore -I/usr/include/qt6/QtDBus
          -I/usr/include/qt6/QtQml -I/usr/include/qt6/QtQmlIntegration)

echo "==> Plasma Niti: building the org.niti.qml plugin..."
mkdir -p "${BUILD_DIR}/moc" "${MODULE_DIR}"

"${QT_BIN}/moc" "${INCLUDES[@]}" niticlient.h -o "${BUILD_DIR}/moc/moc_niticlient.cpp"
"${QT_BIN}/moc" "${INCLUDES[@]}" ../../kcm/nitidbus.h -o "${BUILD_DIR}/moc/moc_nitidbus.cpp"
"${QT_BIN}/moc" "${INCLUDES[@]}" plugin.cpp -o "${BUILD_DIR}/moc/moc_plugin.cpp"

g++ -fPIC -shared ${CXXFLAGS:--O2} -fvisibility=hidden -fvisibility-inlines-hidden \
    "${INCLUDES[@]}" -I"${BUILD_DIR}/moc" \
    niticlient.cpp plugin.cpp ../../kcm/nitidbus.cpp "${BUILD_DIR}/moc/moc_niticlient.cpp" "${BUILD_DIR}/moc/moc_nitidbus.cpp" \
    -o "${MODULE_DIR}/libnitiqmlplugin.so" \
    ${LDFLAGS} \
    -lQt6Core -lQt6DBus -lQt6Qml

cat > "${MODULE_DIR}/qmldir" <<'EOF'
module org.niti.qml
plugin nitiqmlplugin
classname NitiPlugin
depends QtQml
EOF

# qmltypes let qmllint and tooling resolve NitiClient without loading the module.
# qmlplugindump emits `exportMetaObjectRevisions: [0]` for a type registered at
# 1.0, which qmllint rejects as a revision/version mismatch; without
# qmltyperegistrar in qt6-declarative the line is dropped from the dump.
# A previous run's dump is removed first: a failed run must not leave a stale
# qmltypes behind, and qmldir is rewritten from scratch above.
rm -f "${MODULE_DIR}/plugins.qmltypes"
# QMLTYPES=0 skips the dump where loading the module is not allowed (tests).
if [[ ${QMLTYPES:-1} != 0 ]] && "${QT_BIN}/bin/qmlplugindump" -nonrelocatable org.niti.qml 1.0 "${BUILD_DIR}/qml" \
        > "${MODULE_DIR}/plugins.qmltypes.tmp" 2>/dev/null \
    && [ -s "${MODULE_DIR}/plugins.qmltypes.tmp" ]; then
    sed -i '/exportMetaObjectRevisions: \[0\]/d' "${MODULE_DIR}/plugins.qmltypes.tmp"
    mv "${MODULE_DIR}/plugins.qmltypes.tmp" "${MODULE_DIR}/plugins.qmltypes"
    printf 'typeinfo plugins.qmltypes\n' >> "${MODULE_DIR}/qmldir"
else
    rm -f "${MODULE_DIR}/plugins.qmltypes" "${MODULE_DIR}/plugins.qmltypes.tmp"
    echo "    (qmlplugindump unavailable: plugins.qmltypes not generated)"
fi

echo "==> org.niti.qml built in ${MODULE_DIR}"
