#!/usr/bin/env bash
# Self-test for scripts/source-manifest.sh.
#
# 1. The manifest for HEAD is deterministic (two runs, identical bytes).
# 2. A clean checkout of HEAD (git worktree in $TMPDIR) verifies against
#    it with shasum/sha256sum -c, every line.
# 3. Tampering with one file in that checkout makes verification fail.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# macOS ships a BSD sha256sum without -c; prefer shasum.
if command -v shasum >/dev/null 2>&1; then
    check() { shasum -a 256 -c >/dev/null; }
else
    check() { sha256sum -c >/dev/null; }
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/source-manifest-test.XXXXXX")"
WT="$WORK/wt"
cleanup() {
    git worktree remove --force "$WT" >/dev/null 2>&1 || true
    git worktree prune >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

scripts/source-manifest.sh HEAD >"$WORK/m1.txt"
scripts/source-manifest.sh HEAD >"$WORK/m2.txt"
cmp "$WORK/m1.txt" "$WORK/m2.txt" || { echo "FAIL: manifest not deterministic" >&2; exit 1; }

LINES="$(grep -vc '^#' "$WORK/m1.txt")"
HEADER_COUNT="$(sed -n 's/^# files: //p' "$WORK/m1.txt")"
if [ "$LINES" != "$HEADER_COUNT" ] || [ "$LINES" -eq 0 ]; then
    echo "FAIL: header says $HEADER_COUNT files, manifest has $LINES lines" >&2
    exit 1
fi

# Sorted in the C locale?
grep -v '^#' "$WORK/m1.txt" | cut -c 67- >"$WORK/paths.txt"
LC_ALL=C sort -c "$WORK/paths.txt" || { echo "FAIL: paths not sorted" >&2; exit 1; }

git worktree add --detach "$WT" HEAD >/dev/null 2>&1
(cd "$WT" && grep -v '^#' "$WORK/m1.txt" | check) \
    || { echo "FAIL: clean checkout does not verify" >&2; exit 1; }

# Negative control: a modified file must be detected.
FIRST="$(head -n 1 "$WORK/paths.txt")"
printf 'tamper\n' >>"$WT/$FIRST"
if (cd "$WT" && grep -v '^#' "$WORK/m1.txt" | check) >/dev/null 2>&1; then
    echo "FAIL: tampered file was not detected" >&2
    exit 1
fi

echo "ok: $LINES files, deterministic, checkout verifies, tampering detected"
