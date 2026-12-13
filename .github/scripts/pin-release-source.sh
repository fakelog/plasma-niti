#!/usr/bin/env bash
set -euo pipefail

version=${1:?missing release version}
revision=${GITHUB_SHA:?missing CI revision}
if [[ $(git rev-parse --verify HEAD) != "$revision" ]]; then
    echo "Release checkout does not match GITHUB_SHA" >&2
    exit 1
fi

tag="refs/tags/v${version}"
git check-ref-format "$tag"
if git show-ref --verify --quiet "$tag" && [[ $(git rev-parse --verify "$tag^{commit}") != "$revision" ]]; then
    echo "$tag already points to another revision" >&2
    exit 1
fi

sed -i "s/^_commit=.*/_commit=$revision/" PKGBUILD
sed -i "s/#commit=[0-9a-f]*$/#commit=$revision/" .SRCINFO
source ./PKGBUILD
expected="git+${url}.git#commit=${revision}"
if [[ ${source[*]} != "$expected" || $(sed -n 's/^[[:space:]]*source = //p' .SRCINFO) != "$expected" ]]; then
    echo "Package source does not match GITHUB_SHA" >&2
    exit 1
fi
