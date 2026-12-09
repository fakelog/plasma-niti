#!/usr/bin/env bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

echo "==> Plasma Niti: building KCM Certificates plugin..."

/usr/lib/qt6/moc -I/usr/include/KF6/KCMUtilsQuick -I/usr/include/KF6/KCMUtilsCore -I/usr/include/KF6/KCoreAddons -I/usr/include/qt6 -I/usr/include/qt6/QtCore kcm_certificates.h -o moc_kcm_certificates_h.cpp
/usr/lib/qt6/moc -I/usr/include/KF6/KCoreAddons -I/usr/include/qt6 -I/usr/include/qt6/QtCore kcm_certificates.cpp -o moc_kcm_certificates_cpp.cpp

/usr/lib/qt6/rcc -name kcm_certificates kcm_certificates.qrc -o qrc_kcm_certificates.cpp

g++ -fPIC -shared ${CXXFLAGS:--O2} \
    -I. \
    -I/usr/include/qt6 \
    -I/usr/include/qt6/QtCore \
    -I/usr/include/qt6/QtGui \
    -I/usr/include/qt6/QtQml \
    -I/usr/include/qt6/QtQmlIntegration \
    -I/usr/include/qt6/QtQuick \
    -I/usr/include/KF6/KCMUtilsQuick \
    -I/usr/include/KF6/KCMUtilsCore \
    -I/usr/include/KF6/KCMUtils \
    -I/usr/include/KF6/KCoreAddons \
    -I/usr/include/KF6/KI18n \
    kcm_certificates.cpp qrc_kcm_certificates.cpp -o kcm_certificates.so \
    ${LDFLAGS} \
    -lQt6Core -lQt6Qml -lQt6Quick -lKF6KCMUtilsQuick -lKF6KCMUtilsCore -lKF6CoreAddons -lKF6I18n

echo "==> Generating kcm_certificates.desktop..."
/usr/lib/kf6/kcmdesktopfilegenerator kcm_certificates.json kcm_certificates.desktop

echo "==> KCM build completed successfully."
