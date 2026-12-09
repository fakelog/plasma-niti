#!/usr/bin/env bash

# SPDX-License-Identifier: GPL-3.0-or-later
#
# Sync this fork with the upstream plasma-nm-networkd repository.
#
# The local repository and upstream use different object formats (sha256 vs
# sha1), so Git cannot fetch between them. Upstream is mirrored into a
# separate clone under .upstream/ and its commits are carried over as
# git format-patch output applied with git am --3way.
#
# This script never commits by hand and never pushes.

set -euo pipefail

UPSTREAM_REPO="${UPSTREAM_REPO:-https://github.com/lumexren/plasma-nm-networkd.git}"
UPSTREAM_BASE_REF="${UPSTREAM_BASE_REF:-v6.8.3}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="${REPO_ROOT}/.upstream"
MIRROR_DIR="${STATE_DIR}/mirror"
PATCH_DIR="${STATE_DIR}/patches"
SYNCED_FILE="${STATE_DIR}/SYNCED_UPSTREAM"

TARGET_REF=""
DRY_RUN=0
SET_REF=""

usage() {
    cat <<'EOF'
Usage: scripts/upstream-sync.sh [options]

Mirror upstream, convert the commits since the last sync into patches and
apply them here with `git am --3way`.

Options:
  --target REF     Upstream ref to sync to (default: the mirror's origin/HEAD branch)
  --set REF        Record REF as the last processed upstream commit and exit
  --dry-run        Fetch and regenerate .upstream/patches without applying them
  -h, --help       Show this help

Environment:
  UPSTREAM_REPO      Upstream clone URL (default: lumexren/plasma-nm-networkd)
  UPSTREAM_BASE_REF  Ref recorded on the first sync (default: v6.8.3)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)
            TARGET_REF="${2:?--target requires a value}"
            shift 2
            ;;
        --set)
            SET_REF="${2:?--set requires a value}"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

mkdir -p "${STATE_DIR}"

if [[ ! -d "${MIRROR_DIR}/.git" ]]; then
    echo "==> Cloning upstream mirror into ${MIRROR_DIR}..."
    git clone --tags "${UPSTREAM_REPO}" "${MIRROR_DIR}"
fi

echo "==> Fetching upstream from ${UPSTREAM_REPO}..."
git -C "${MIRROR_DIR}" fetch --tags --prune origin
git -C "${MIRROR_DIR}" remote set-url origin "${UPSTREAM_REPO}"

if [[ -n "${SET_REF}" ]]; then
    resolved="$(git -C "${MIRROR_DIR}" rev-parse --verify "${SET_REF}^{commit}")"
    printf '%s\n' "${resolved}" > "${SYNCED_FILE}"
    echo "==> Recorded ${SET_REF} (${resolved}) in ${SYNCED_FILE#"${REPO_ROOT}/"}."
    exit 0
fi

if [[ -z "${TARGET_REF}" ]]; then
    TARGET_REF="$(git -C "${MIRROR_DIR}" symbolic-ref --short refs/remotes/origin/HEAD 2>/dev/null || echo refs/remotes/origin/master)"
fi

# Prefer the freshly fetched remote-tracking ref over a stale local branch.
if git -C "${MIRROR_DIR}" rev-parse --verify --quiet "refs/remotes/origin/${TARGET_REF#origin/}^{commit}" >/dev/null; then
    target_sha="$(git -C "${MIRROR_DIR}" rev-parse "refs/remotes/origin/${TARGET_REF#origin/}^{commit}")"
else
    target_sha="$(git -C "${MIRROR_DIR}" rev-parse --verify "${TARGET_REF}^{commit}")"
fi

if [[ -s "${SYNCED_FILE}" ]]; then
    base_sha="$(tr -d '[:space:]' < "${SYNCED_FILE}")"
else
    base_sha="$(git -C "${MIRROR_DIR}" rev-parse --verify "${UPSTREAM_BASE_REF}^{commit}")"
    printf '%s\n' "${base_sha}" > "${SYNCED_FILE}"
    echo "==> Seeded ${SYNCED_FILE#"${REPO_ROOT}/"} with ${UPSTREAM_BASE_REF} (${base_sha})."
fi

if ! git -C "${MIRROR_DIR}" cat-file -e "${base_sha}^{commit}" 2>/dev/null; then
    echo "Error: recorded upstream commit ${base_sha} is not in the mirror." >&2
    echo "       Run '$0 --set <ref>' once the mirror contains it." >&2
    exit 1
fi

if [[ "${base_sha}" == "${target_sha}" ]]; then
    echo "==> Already synced: upstream ${TARGET_REF} is ${base_sha}."
    exit 0
fi

merge_base="$(git -C "${MIRROR_DIR}" merge-base "${base_sha}" "${target_sha}" || true)"
if [[ -z "${merge_base}" ]]; then
    echo "Error: no common ancestor between ${base_sha} and ${target_sha}." >&2
    exit 1
fi

range="${merge_base}..${target_sha}"
commit_count="$(git -C "${MIRROR_DIR}" rev-list --count --no-merges "${range}")"

echo "==> Upstream range: ${range} (${commit_count} non-merge commits)"

rm -rf "${PATCH_DIR}"
mkdir -p "${PATCH_DIR}"

if [[ "${commit_count}" -gt 0 ]]; then
    git -C "${MIRROR_DIR}" format-patch --no-merges --no-signature --output-directory "${PATCH_DIR}" "${range}" >/dev/null
fi

patch_count="$(find "${PATCH_DIR}" -maxdepth 1 -name '*.patch' | wc -l | tr -d ' ')"
echo "==> Generated ${patch_count} patch(es) in ${PATCH_DIR#"${REPO_ROOT}/"}"

if [[ "${patch_count}" -eq 0 ]]; then
    printf '%s\n' "${target_sha}" > "${SYNCED_FILE}"
    echo "==> Nothing to apply. Recorded ${target_sha} as synced."
    exit 0
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "==> Dry run: patches were not applied and ${SYNCED_FILE#"${REPO_ROOT}/"} is unchanged."
    exit 0
fi

if ! git -C "${REPO_ROOT}" diff --quiet || ! git -C "${REPO_ROOT}" diff --cached --quiet; then
    echo "Error: the working tree has uncommitted changes; commit or stash them first." >&2
    exit 1
fi

if [[ -d "$(git -C "${REPO_ROOT}" rev-parse --git-path rebase-apply)" ]] ||
    [[ -d "$(git -C "${REPO_ROOT}" rev-parse --git-path rebase-merge)" ]]; then
    echo "Error: a 'git am' or rebase is already in progress." >&2
    exit 1
fi

echo "==> Applying patches with 'git am --3way'..."
if ! git -C "${REPO_ROOT}" am --3way "${PATCH_DIR}"/*.patch; then
    echo "" >&2
    echo "Error: applying upstream patches failed; the 'git am' state is intact." >&2
    echo "       Upstream blobs are SHA-1, so '--3way' cannot build conflict markers" >&2
    echo "       here; apply the failing patch by hand and finish the am:" >&2
    echo "         patch -p1 < ${PATCH_DIR#"${REPO_ROOT}/"}/0001-*.patch" >&2
    echo "         git add -A && git am --continue" >&2
    echo "       or discard this sync with:" >&2
    echo "         git am --abort" >&2
    echo "       ${SYNCED_FILE#"${REPO_ROOT}/"} was not updated." >&2
    exit 1
fi

printf '%s\n' "${target_sha}" > "${SYNCED_FILE}"

echo ""
echo "==> Upstream sync report"
echo "    Upstream:   ${UPSTREAM_REPO}"
echo "    Target:     ${TARGET_REF} (${target_sha})"
echo "    Previous:   ${merge_base}"
echo "    Commits:    ${commit_count} applied"
echo "    Patches:    ${PATCH_DIR#"${REPO_ROOT}/"}/"
echo "    Recorded:   ${SYNCED_FILE#"${REPO_ROOT}/"}"
echo "    No push was performed; review the new commits and push yourself."
