#!/usr/bin/env bash
set -euo pipefail

revision=${GITHUB_SHA:?missing CI revision}
makepkg --printsrcinfo | diff -u .SRCINFO -
url=$(sed -n 's/^[[:space:]]*url = //p' .SRCINFO)
sources=$(sed -En 's/^[[:space:]]*source(_[[:alnum:]_]+)? = //p' .SRCINFO)
if [[ $sources != "git+${url}.git#commit=${revision}" ]]; then
    echo "Release sources do not match the CI revision" >&2
    exit 1
fi

makepkg