#!/usr/bin/env bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python3 -B "${SCRIPT_DIR}/overlay.py" remove
echo "==> Plasma Niti user overlay removed. Run 'plasmashell --replace &' to reload."
