#!/usr/bin/env bash
set -euo pipefail
shopt -s inherit_errexit

die() {
    printf '%s\n' "$1" >&2
    exit 1
}

mode=apply
target=HEAD
while (($#)); do
    case "$1" in
        --target) target=${2:?missing upstream ref}; shift 2 ;;
        --dry-run) mode=preview; shift ;;
        -h|--help)
            echo 'Usage: bash scripts/upstream-sync.sh [--dry-run] [--target REF]'
            exit 0 ;;
        *) die 'Expected --dry-run or --target REF' ;;
    esac
done

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
[[ $(git rev-parse --show-toplevel) == "$PWD" ]] || die 'Run from a fork checkout'
[[ $(git rev-parse --show-object-format) == sha256 ]] || die 'Expected a SHA-256 fork'
if [[ $mode == apply ]]; then
    branch=$(git symbolic-ref -q HEAD) || die 'Switch to a fork branch before syncing'
fi
source_repo=${UPSTREAM_REPO:-https://github.com/lumexren/plasma-nm-networkd.git}
state=.upstream
mirror=$state/mirror
marker=$state/SYNCED_UPSTREAM
for path in "$state" "$mirror" "$state/patches" "$marker"; do
    [[ ! -L $path ]] || die "Refusing symlink: $path"
done
mkdir -p "$state/patches"
exec 9<"$state"
flock -n 9 || die 'An upstream sync is already running'

check_fork() {
    local status op
    [[ $(git symbolic-ref -q HEAD) == "$branch" && $(git rev-parse HEAD) == "$head" ]] ||
        die 'Fork branch or HEAD changed during sync'
    status=$(git status --porcelain --untracked-files=normal)
    [[ -z $status ]] || die 'Commit local changes before syncing'
    for op in MERGE_HEAD CHERRY_PICK_HEAD REVERT_HEAD rebase-apply rebase-merge sequencer; do
        [[ ! -e $(git rev-parse --git-path "$op") ]] || die 'Finish the pending Git operation first'
    done
}

head=$(git rev-parse --verify HEAD)
if [[ $mode == apply ]]; then
    check_fork
fi
if [[ -e $marker ]]; then
    checkpoint=$(<"$marker")
    [[ $checkpoint =~ ^([0-9a-f]{40})\ ([0-9a-f]{64})$ ]] || die 'Invalid or unbound checkpoint; verify the upstream base and fork commit'
    base=${BASH_REMATCH[1]}
    git merge-base --is-ancestor "${BASH_REMATCH[2]}" "$head" || die 'Fork HEAD does not descend from the checkpoint'
fi
if [[ ! -e $mirror ]]; then
    git clone --no-checkout --no-local -- "$source_repo" "$mirror"
fi
[[ -d $mirror/.git && ! -L $mirror/.git ]] || die 'Invalid upstream mirror'
upstream() { git -C "$mirror" "$@"; }
[[ $(upstream remote get-url origin) == "$source_repo" ]] || die 'Mirror origin differs from UPSTREAM_REPO'
[[ $(upstream rev-parse --show-object-format) == sha1 ]] || die 'Expected a SHA-1 upstream'
[[ $target != -* && $target != +* ]] && git check-ref-format --allow-onelevel "$target" || die 'Expected a ref, not a refspec'
upstream fetch --tags origin "$target"
tip=$(upstream rev-parse --verify 'FETCH_HEAD^{commit}')
if [[ ! -e $marker ]]; then
    base=$(upstream rev-parse --verify --end-of-options "${UPSTREAM_BASE_REF:-v6.8.3}^{commit}")
fi
upstream merge-base --is-ancestor "$base" "$tip" || die 'Upstream target does not descend from the checkpoint'

save_checkpoint() {
    local next
    next=$(mktemp "$state/SYNCED_UPSTREAM.XXXXXXXX")
    printf '%s %s\n' "$tip" "$head" > "$next"
    mv -T -- "$next" "$marker"
}

if [[ $base == "$tip" ]]; then
    if [[ $mode == apply && ! -e $marker ]]; then
        save_checkpoint
    fi
    echo "Already synced: $tip"
    exit 0
fi
upstream diff --quiet "$base" "$tip" -- .upstream || die 'Upstream modifies the local mirror directory'

# Rehash raw blobs, not a checkout: filters and export-ignore must not change the merge base.
import_tree() {
    local entry mode type oid name native
    upstream ls-tree -z "$1" |
    while IFS= read -r -d '' entry; do
        read -r mode type oid <<< "${entry%%$'\t'*}"
        name=${entry#*$'\t'}
        case "$type" in
            blob) native=$(upstream cat-file blob "$oid" | git hash-object -w --stdin) ;;
            tree) native=$(import_tree "$oid") ;;
            *) die 'Cannot translate submodule commits between object formats' ;;
        esac
        printf '%s %s %s\t%s\0' "$mode" "$type" "$native" "$name"
    done | git mktree -z
}

before=$(import_tree "$base")
after=$(import_tree "$tip")
patch=$(mktemp "$state/patches/$base-$tip.XXXXXXXX")
git diff --no-ext-diff --no-textconv --binary --no-renames --src-prefix=a/ --dst-prefix=b/ "$before" "$after" > "$patch"
echo "Upstream patch: $patch"
merged=$(git merge-tree --write-tree --no-messages --merge-base="$before" "$head" "$after") ||
    die 'Conflict or merge failure: fork and checkpoint unchanged; review the patch above'
git diff --quiet "$head" "$merged" -- .upstream || die 'Merge modifies the local mirror directory'
git read-tree -n -m -u "$head" "$merged"
if [[ $mode == preview ]]; then
    exit 0
fi
check_fork
if [[ $(git rev-parse "$head^{tree}") != "$merged" ]]; then
    git read-tree -m -u "$head" "$merged"
    [[ $(git write-tree) == "$merged" ]] || die 'Index differs from the merge result'
    git commit -m "Sync upstream $base..$tip"
    head=$(git rev-parse HEAD)
    [[ $(git rev-parse "$head^{tree}") == "$merged" ]] || die 'Commit differs from the merge result'
fi
save_checkpoint
