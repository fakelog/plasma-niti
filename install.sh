#!/usr/bin/env bash
set -e

if (( EUID == 0 )); then
    echo "The user overlay cannot be installed as root." >&2
    exit 1
fi
umask 077
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# An applet-only overlay cannot supply the Qt module or network adapter used
# by both clients. Stop before replacing a working applet if the package is missing.
QML_MODULE_DIR=/usr/lib/qt6/qml/org/niti/qml
if [[ ! -r "$QML_MODULE_DIR/qmldir" || ! -r "$QML_MODULE_DIR/libnitiqmlplugin.so" ]]; then
    echo "The local overlay requires the packaged org.niti.qml module." >&2
    exit 1
fi
NETWORK_ADAPTER=/usr/lib/niti/niti-network
if [[ ! -f "$NETWORK_ADAPTER" || ! -x "$NETWORK_ADAPTER" ]]; then
    echo "The local overlay requires the packaged niti-network adapter." >&2
    exit 1
fi

echo "==> Plasma Niti: building translations..."
"${SCRIPT_DIR}/build-translations.sh"

python3 -B "${SCRIPT_DIR}/overlay.py" install

echo "==> Plasma Niti user overlay installed."
echo "==> The applet uses the packaged org.niti.qml module."
echo "==> For System Settings integration, install the Arch package:"
echo "    sudo pacman -U plasma-niti-*.pkg.tar.zst"
echo "==> Run 'plasmashell --replace &' to apply tray changes immediately."
