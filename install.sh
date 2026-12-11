#!/usr/bin/env bash
set -e

PLUGIN_ID="org.kde.plasma.networkmanagement"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKAGE_DIR="${SCRIPT_DIR}/package"
TARGET_DIR="${HOME}/.local/share/plasma/plasmoids/${PLUGIN_ID}"
PLASMA_CONFIG="${HOME}/.config/plasma-org.kde.plasma.desktop-appletsrc"

# An applet-only overlay cannot supply the Qt module used by both clients.
# Stop before replacing a working applet if the package is missing.
QML_MODULE_DIR=/usr/lib/qt6/qml/org/niti/qml
if [[ ! -r "$QML_MODULE_DIR/qmldir" || ! -r "$QML_MODULE_DIR/libnitiqmlplugin.so" ]]; then
    echo "The local overlay requires the packaged org.niti.qml module." >&2
    exit 1
fi

echo "==> Plasma Niti: building translations..."
"${SCRIPT_DIR}/build-translations.sh"

echo "==> Building System Settings KCM..."
"${SCRIPT_DIR}/kcm/build-kcm.sh"

echo "==> Preparing ${PLUGIN_ID}..."
chmod +x "${PACKAGE_DIR}/contents/scripts/backend.py"

mkdir -p "${HOME}/.local/share/plasma/plasmoids"
mkdir -p "${HOME}/.local/share/applications"

# Re-install clean package
if [ -d "${TARGET_DIR}" ]; then
    rm -rf "${TARGET_DIR}"
fi

mkdir -p "${TARGET_DIR}"
cp -r "${PACKAGE_DIR}/contents" "${PACKAGE_DIR}/metadata.json" "${TARGET_DIR}/"
cp "${SCRIPT_DIR}/kcm/kcm_networkmanagement.desktop" "${HOME}/.local/share/applications/"

# If passwordless sudo is available, install KCM plugin system-wide immediately
if sudo -n true 2>/dev/null; then
    sudo install -Dm755 "${SCRIPT_DIR}/kcm/kcm_networkmanagement.so" /usr/lib/qt6/plugins/plasma/kcms/systemsettings/kcm_networkmanagement.so
    sudo install -Dm644 "${SCRIPT_DIR}/kcm/kcm_networkmanagement.desktop" /usr/share/applications/kcm_networkmanagement.desktop
    echo "==> System Settings KCM plugin installed system-wide!"
fi

# Ensure it's in System Tray shownItems
if [ -f "${PLASMA_CONFIG}" ]; then
    python3 - "${PACKAGE_DIR}/contents/scripts" "${PLASMA_CONFIG}" "${PLUGIN_ID}" << 'EOF'
from pathlib import Path
import sys

sys.path.insert(0, sys.argv[1])
try:
    from niti.tray import configure_tray

    config = Path(sys.argv[2])
    content = config.read_text(encoding="utf-8")
    updated = configure_tray(content, sys.argv[3])
    if updated != content:
        config.write_text(updated, encoding="utf-8")
except Exception as error:
    print("Warning updating tray config:", error)
EOF
fi

echo "==> Plasma Niti installation complete!"
echo "==> Native drop-in applet '${PLUGIN_ID}' is installed."
echo "==> The applet uses the packaged org.niti.qml module."
echo "==> For System Settings integration, install the Arch package:"
echo "    sudo pacman -U plasma-niti-*.pkg.tar.zst"
echo "==> Run 'plasmashell --replace &' to apply tray changes immediately."
