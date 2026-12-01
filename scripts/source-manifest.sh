#!/usr/bin/env bash
# Write SOURCE-MANIFEST.txt for a git ref to stdout.
#
# Usage: scripts/source-manifest.sh [REF]      (default: HEAD)
#
# The manifest is computed from the git object database of REF, never from
# the working tree: file lists come from `git ls-tree -r`, contents from
# `git cat-file blob`. Uncommitted changes, ignored files and local
# checkout settings therefore cannot influence it.
#
# Format: a header block of lines starting with "# ", then one line per
# tracked file, sorted by path in the C locale:
#
#   <sha256-hex>  <path>
#
# That is the format `sha256sum -c` / `shasum -a 256 -c` read. The header
# is not understood by them, so verify with:
#
#   grep -v '^#' SOURCE-MANIFEST.txt | shasum -a 256 -c
#
# Symlinks (mode 120000) are hashed as git stores them: the blob is the
# link target string. Submodules (mode 160000) have no content to hash;
# they are listed in the header as "# submodule <commit> <path>".
#
# Output is byte-identical on macOS (BSD tools) and Linux (GNU tools).

set -euo pipefail
export LC_ALL=C

REF="${1:-HEAD}"

# Prefer shasum: macOS ships a BSD sha256sum with different options.
if command -v shasum >/dev/null 2>&1; then
    hash_stdin() { shasum -a 256 | cut -d ' ' -f 1; }
elif command -v sha256sum >/dev/null 2>&1; then
    hash_stdin() { sha256sum | cut -d ' ' -f 1; }
else
    echo "error: neither sha256sum nor shasum found in PATH" >&2
    exit 1
fi

if ! COMMIT="$(git rev-parse --verify --quiet "${REF}^{commit}")"; then
    echo "error: cannot resolve '$REF' to a commit" >&2
    exit 1
fi
TREE="$(git rev-parse --verify "${COMMIT}^{tree}")"
COMMIT_DATE="$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ "$COMMIT")"

TAG="none"
TAG_NAME="${REF#refs/tags/}"
if git rev-parse --verify --quiet "refs/tags/${TAG_NAME}" >/dev/null; then
    TAG="$TAG_NAME"
fi

FILES_TMP="$(mktemp)"
SUBS_TMP="$(mktemp)"
trap 'rm -f "$FILES_TMP" "$SUBS_TMP"' EXIT

# `-z` keeps paths byte-exact (spaces, non-ASCII). Each record is
# "<mode> <type> <sha>\t<path>" terminated by NUL.
while IFS= read -r -d '' rec; do
    meta="${rec%%$'\t'*}"
    path="${rec#*$'\t'}"
    case "$path" in
        *$'\n'* | *$'\r'* | *$'\t'* | *\\*)
            echo "error: path with newline, CR, tab or backslash is not supported: $path" >&2
            exit 1
            ;;
    esac
    rest="${meta#* }"
    type="${rest%% *}"
    obj="${rest#* }"
    if [ "$type" = "commit" ]; then
        printf '%s %s\n' "$obj" "$path" >>"$SUBS_TMP"
    else
        # Record is "<path>\t<hash>" so sorting records sorts by path.
        h="$(git cat-file blob "$obj" | hash_stdin)"
        printf '%s\t%s\n' "$path" "$h" >>"$FILES_TMP"
    fi
done < <(git ls-tree -r -z "$COMMIT")

COUNT="$(wc -l <"$FILES_TMP" | tr -d ' ')"

echo "# pizzini source manifest"
echo "# tag: $TAG"
echo "# commit: $COMMIT"
echo "# tree: $TREE"
echo "# commit-date-utc: $COMMIT_DATE"
echo "# files: $COUNT"
LC_ALL=C sort "$SUBS_TMP" | while IFS= read -r line; do
    echo "# submodule $line"
done
echo "# verify: grep -v '^#' SOURCE-MANIFEST.txt | shasum -a 256 -c"
LC_ALL=C sort "$FILES_TMP" | while IFS=$'\t' read -r path h; do
    printf '%s  %s\n' "$h" "$path"
done
