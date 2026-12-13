#!/usr/bin/env bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKAGE_DIR="${SCRIPT_DIR}/package"
PO_DIR="${SCRIPT_DIR}/po"

if command -v msgfmt >/dev/null 2>&1; then
    for path in package package/contents package/contents/locale package/contents/locale/tr \
        package/contents/locale/tr/LC_MESSAGES \
        package/contents/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.{networkmanagement,networkd}.mo; do
        if [[ -L "${SCRIPT_DIR}/${path}" ]]; then
            echo "Refusing symbolic link in translation output." >&2
            exit 1
        fi
    done
    mkdir -p "${PACKAGE_DIR}/contents/locale/tr/LC_MESSAGES"
    msgfmt "${PO_DIR}/tr.po" -o "${PACKAGE_DIR}/contents/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.networkmanagement.mo"
    
    # Also keep alias for networkd ID
    cp "${PACKAGE_DIR}/contents/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.networkmanagement.mo" "${PACKAGE_DIR}/contents/locale/tr/LC_MESSAGES/plasma_applet_org.kde.plasma.networkd.mo"
    
    echo "==> Plasma Niti: Turkish translations compiled successfully."
fi
