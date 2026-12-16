#!/usr/bin/env bash
# Gate in front of every roll-out and every app release.
#
# Usage:
#   scripts/release-gate.sh relay <binary> [--name pizzini-relay]
#   scripts/release-gate.sh app
#
# The repository on the operator's Mac is synchronised automatically, so
# whoever can push to main can change the keys, the log and every script in it
# together. The gate therefore trusts nothing that lives only in the working
# tree. It needs two things from outside the repository, both found through
# the anchor file (PIZZINI_ANCHOR, default ~/.pizzini-operator/anchor.env):
# the fingerprints of the operator public keys plus the pinned head of the log,
# and ALLOWED_SIGNERS, the list of ssh keys that may sign a release tag.
#
# Checks, in this order; the first violation ends the run with its own text:
#   1. The anchor and the allowed-signers file are read. Both must lie outside
#      the repository (after resolving links), belong to the current user and
#      not be writable by group or others, and neither may sit in a directory
#      that is.
#   2. Exactly one tag of the form v<digit>* or release-* points at HEAD, it is
#      an annotated tag whose name is the one in its header, and
#      `git verify-tag` accepts its ssh signature against ALLOWED_SIGNERS.
#   3. The working tree is clean (untracked files count, ignored ones do not).
#   4. scripts/verify-transparency-log.sh --anchor: the four key files carry the
#      pinned fingerprints, the log is valid and its pinned line is unchanged.
#   5. Mode relay: the SHA-256 of the binary is an active build of --name in the
#      log. A revoked hash ends with exit 4, an unknown one with exit 5.
#   6. Mode app: scripts/check-operator-pins.sh, so the constants compiled into
#      the apps are the keys that the anchor pins.
# The gate runs from the working tree, so it cannot vouch for itself: before
# starting a script from a checkout, run `git verify-tag` on the tag by hand.
#
# Exit: 0 every check passed, 1 a check failed, 2 a tool is missing or the call
# is malformed, 4 the hash is revoked, 5 the hash is not in the log.

set -euo pipefail
export LC_ALL=C
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"

usage() {
    echo "usage: ${0##*/} relay <binary> [--name pizzini-relay|pizzini-review-contact|pizzini-review-probe]" >&2
    echo "       ${0##*/} app" >&2
    exit 2
}
refuse() {
    echo "refusing: $*" >&2
    exit 1
}

[[ $# -ge 1 ]] || usage
MODE="$1"
shift
BIN=""
NAME="pizzini-relay"
case "$MODE" in
    relay)
        [[ $# -ge 1 ]] || usage
        BIN="$1"
        shift
        if [[ $# -gt 0 ]]; then
            [[ $# -eq 2 && "$1" == "--name" ]] || usage
            NAME="$2"
        fi
        case "$NAME" in
            pizzini-relay|pizzini-review-contact|pizzini-review-probe) ;;
            *) usage ;;
        esac
        [[ -f "$BIN" && -r "$BIN" ]] || { echo "error: cannot read $BIN" >&2; exit 2; }
        ;;
    app)
        [[ $# -eq 0 ]] || usage
        ;;
    *) usage ;;
esac

for tool in git ssh-keygen realpath openssl stat; do
    command -v "$tool" >/dev/null 2>&1 || { echo "error: $tool not found" >&2; exit 2; }
done
if command -v shasum >/dev/null 2>&1; then
    sha256_of() { shasum -a 256 "$1" | cut -d' ' -f1; }
elif command -v sha256sum >/dev/null 2>&1; then
    sha256_of() { sha256sum "$1" | cut -d' ' -f1; }
else
    echo "error: neither shasum nor sha256sum found" >&2
    exit 2
fi
# The verifier needs OpenSSL 3.5 (SLH-DSA); fall back to Homebrew's if the
# default one is older.
if ! openssl list -signature-algorithms 2>/dev/null | grep -q 'SLH-DSA-SHA2-128s'; then
    brew_ssl="$(brew --prefix openssl@3 2>/dev/null || true)"
    if [[ -n "$brew_ssl" && -x "$brew_ssl/bin/openssl" ]]; then
        PATH="$brew_ssl/bin:$PATH"
    fi
fi

# --- 1. anchor and allowed signers ------------------------------------------------
ANCHOR="${PIZZINI_ANCHOR:-$HOME/.pizzini-operator/anchor.env}"

mode_and_owner() { # prints "<uid> <octal mode>"
    if [[ "$(uname)" == "Darwin" ]]; then
        stat -f '%u %Lp' "$1"
    else
        stat -c '%u %a' "$1"
    fi
}
# trusted_file <label> <path>: sets TRUSTED to the resolved path or refuses.
TRUSTED=""
trusted_file() {
    local label="$1" path="$2" real dir uid mode
    [[ -f "$path" && -r "$path" ]] || refuse "the $label $path is missing or unreadable"
    real="$(realpath "$path")"
    case "$real" in
        "$ROOT"/*) refuse "the $label lies inside the repository ($real); it must come from outside" ;;
    esac
    dir="$(dirname "$real")"
    read -r uid mode <<< "$(mode_and_owner "$real")"
    [[ "$uid" == "$(id -u)" ]] || refuse "the $label $real does not belong to the current user"
    (( (8#$mode & 8#022) == 0 )) || refuse "the $label $real is writable by group or others (mode $mode)"
    read -r uid mode <<< "$(mode_and_owner "$dir")"
    (( (8#$mode & 8#022) == 0 )) || refuse "the directory of the $label ($dir) is writable by group or others (mode $mode)"
    TRUSTED="$real"
}

trusted_file "anchor file" "$ANCHOR"
ANCHOR="$TRUSTED"
SIGNERS_PATH=""
HEAD_SEQ=""
# The file is only read, never sourced.
while IFS= read -r aline || [[ -n "$aline" ]]; do
    case "$aline" in
        ALLOWED_SIGNERS=*) SIGNERS_PATH="${aline#*=}" ;;
        LOG_HEAD_SEQ=*) HEAD_SEQ="${aline#*=}" ;;
    esac
done < "$ANCHOR"
[[ -n "$SIGNERS_PATH" && "$SIGNERS_PATH" == /* ]] \
    || refuse "the anchor has no absolute ALLOWED_SIGNERS path"
trusted_file "allowed-signers file" "$SIGNERS_PATH"
SIGNERS="$TRUSTED"

# --- 2. signed tag on HEAD --------------------------------------------------------
G() { git -C "$ROOT" "$@"; }

HEAD_COMMIT="$(G rev-parse --verify 'HEAD^{commit}' 2>/dev/null)" || refuse "this is not a git checkout with a commit"
TAGS="$(G tag --points-at HEAD | grep -E '^(v[0-9].*|release-.+)$' || true)"
[[ -n "$TAGS" ]] || refuse "no release tag (v<digit>* or release-*) points at HEAD $HEAD_COMMIT"
[[ "$(printf '%s\n' "$TAGS" | wc -l | tr -d ' ')" == "1" ]] \
    || refuse "more than one release tag points at HEAD: $(printf '%s' "$TAGS" | tr '\n' ' ')"
TAG="$TAGS"
[[ "$(G cat-file -t "refs/tags/$TAG")" == "tag" ]] \
    || refuse "tag $TAG is a lightweight tag; a signed, annotated tag is required"
HEADER_NAME="$(G cat-file tag "refs/tags/$TAG" | sed -n 's/^tag //p' | head -n 1)"
[[ "$HEADER_NAME" == "$TAG" ]] \
    || refuse "tag $TAG carries the signed name '$HEADER_NAME'; a renamed tag is not accepted"
[[ "$(G rev-parse "refs/tags/$TAG^{commit}")" == "$HEAD_COMMIT" ]] \
    || refuse "tag $TAG does not point at HEAD"
if ! VERIFY_OUT="$(G -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen \
        -c gpg.ssh.allowedSignersFile="$SIGNERS" verify-tag "$TAG" 2>&1)"; then
    refuse "tag $TAG has no valid signature from an allowed signer: $(printf '%s' "$VERIFY_OUT" | tr '\n' ' ')"
fi

# --- 3. clean tree ----------------------------------------------------------------
DIRTY="$(G status --porcelain)"
[[ -z "$DIRTY" ]] || refuse "the working tree is not clean ($(printf '%s\n' "$DIRTY" | wc -l | tr -d ' ') change(s), first: $(printf '%s' "$DIRTY" | head -n 1))"

# --- 4. keys and log against the anchor -------------------------------------------
VERIFIER="$ROOT/scripts/verify-transparency-log.sh"
rc=0
ERR="$("$VERIFIER" --anchor "$ANCHOR" 2>&1 >/dev/null)" || rc=$?
case "$rc" in
    0) ;;
    2) echo "error: the transparency log verifier cannot run: $ERR" >&2; exit 2 ;;
    3) refuse "the keys or the log differ from the anchor (fingerprint or pinned head): $(printf '%s' "$ERR" | tr '\n' ' ')" ;;
    *) refuse "the transparency log does not verify: $(printf '%s' "$ERR" | tr '\n' ' ')" ;;
esac

# --- 5. relay: the binary --------------------------------------------------------
if [[ "$MODE" == "relay" ]]; then
    SHA="$(sha256_of "$BIN")"
    rc=0
    ERR="$("$VERIFIER" --anchor "$ANCHOR" --check-hash "$SHA" --name "$NAME" 2>&1)" || rc=$?
    case "$rc" in
        0) ;;
        4) echo "refusing: $SHA is revoked in the transparency log" >&2; exit 4 ;;
        5) echo "refusing: $SHA is not an active $NAME build in the transparency log" >&2; exit 5 ;;
        2) echo "error: the transparency log verifier cannot run: $ERR" >&2; exit 2 ;;
        *) refuse "the transparency log does not verify: $(printf '%s' "$ERR" | tr '\n' ' ')" ;;
    esac
    echo "gate passed: tag $TAG ($HEAD_COMMIT), $NAME $SHA is an active build in the signed transparency log (anchored head line ${HEAD_SEQ:-?})"
    exit 0
fi

# --- 6. app: the pins compiled into the apps -------------------------------------
rc=0
ERR="$(PIZZINI_ANCHOR="$ANCHOR" "$ROOT/scripts/check-operator-pins.sh" 2>&1 >/dev/null)" || rc=$?
case "$rc" in
    0) ;;
    2) echo "error: the pin check cannot run: $ERR" >&2; exit 2 ;;
    *) refuse "the operator keys compiled into the apps do not match the key files and the anchor: $(printf '%s' "$ERR" | tr '\n' ' ')" ;;
esac
echo "gate passed: tag $TAG ($HEAD_COMMIT), operator keys, log and app pins agree with the anchor (anchored head line ${HEAD_SEQ:-?})"
