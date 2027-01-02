#!/usr/bin/env bash
# Append one signed line to the transparency log.
#
# The operator no longer pipes a JSON entry into this script. The script takes
# the files themselves, computes every value it signs on its own and refuses
# whatever it cannot confirm, so a mistyped hash, a build of a foreign commit
# or a doctored clipboard line cannot turn into a valid double signature.
#
# Usage:
#   scripts/sign-transparency-entry.sh build  --binary FILE --rebuilt FILE
#       --name <pizzini-relay|pizzini-review-contact|pizzini-review-probe>
#       --git-sha SHA [--signer primary|recovery] [common options]
#   scripts/sign-transparency-entry.sh revoke (--hash HEX)... | --all-before-seq N
#       --reason TEXT [--signer primary|recovery] [common options]
#   scripts/sign-transparency-entry.sh retire --last-good-seq N --reason TEXT
#       [common options]                               (always the recovery key)
#
# Common options (environment variable in brackets):
#   --ed-key FILE    private Ed25519 key of the signer          [PIZZINI_ED_KEY]
#   --slh-key FILE   private SLH-DSA-SHA2-128s key of the signer [PIZZINI_SLH_KEY]
#   --anchor FILE    anchor outside the repository (see verify-transparency-log.sh)
#                    [PIZZINI_ANCHOR, default ~/.pizzini-operator/anchor.env]
#   --log FILE       log to extend (default: transparency-log.ndjson in the repository)
#   --repo DIR       git checkout the build comes from (default: this repository)
#   --ed-pub, --slh-pub, --rec-ed-pub, --rec-slh-pub FILE
#                    public keys handed to the verifier (default: the PEM files
#                    in the repository root; the recovery pair only if present)
#
# Passphrase: when PIZZINI_KEY_PASS_CMD is set, it is run once per key with
# PIZZINI_KEY_FILE naming the key, and what it prints on stdout is the
# passphrase. OpenSSL receives it through a file descriptor, never through the
# command line or the environment. Without the variable, OpenSSL asks on the
# terminal.
#
# What `build` checks, in this order, and any failure aborts without writing:
#   1  the tools exist (jq, git, openssl with SLH-DSA)
#   2  the current log verifies completely against the anchor
#   3  SHA-256 and size of --binary are computed here; --rebuilt (a second
#      build made by the operator) must have the same hash
#   4  the commit exists, and is an ancestor of origin/main (fetched now) and
#      of HEAD
#   5  the hash of the pins is taken from scripts/relay-build-pins.env AS
#      COMMITTED in that commit, not from the working tree
#   6  the hash is neither an active build nor revoked
#   7  the line is built (keys sorted, seq and prev from the log head, signed_at
#      now and not before the head) and signed with both keys
#   8  the log with the new line verifies as a whole; only then is it replaced
#      (side file, then mv) and the anchor head advanced
#   9  seq and line hash are printed
#
# The entry shapes are those of verify-transparency-log.sh, which holds the
# grammar and the rules; this script never decides validity on its own, it only
# refuses early with a readable message. Needs OpenSSL 3.5 or later.

set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERIFY="$ROOT/scripts/verify-transparency-log.sh"
SLH_CONTEXT="pizzini-transparency-log-v1"
MAX_LINES=360
MAX_LOG_BYTES=5242880
MAX_REVOKES=32

die() {
    echo "error: $*" >&2
    exit 1
}
usage() {
    cat >&2 <<'EOF'
usage:
  sign-transparency-entry.sh build  --binary FILE --rebuilt FILE --name NAME --git-sha SHA [--signer primary|recovery]
  sign-transparency-entry.sh revoke (--hash HEX)... | --all-before-seq N  --reason TEXT [--signer primary|recovery]
  sign-transparency-entry.sh retire --last-good-seq N --reason TEXT
common: --ed-key FILE --slh-key FILE --anchor FILE --log FILE --repo DIR
EOF
    exit 2
}

MODE="${1:-}"
case "$MODE" in
    build | revoke | retire) shift ;;
    *)
        # The old form took a finished JSON line on stdin and two key files.
        echo "error: the interface changed: this script no longer signs a JSON line from stdin." >&2
        echo "       Give it the binary and the commit (build), or the hashes to withdraw (revoke, retire)." >&2
        usage
        ;;
esac

BINARY=""
REBUILT=""
NAME=""
GIT_SHA=""
SIGNER=""
REASON=""
LAST_GOOD=""
ALL_BEFORE=""
HASHES=()
LOG=""
REPO="$ROOT"
ANCHOR="${PIZZINI_ANCHOR:-$HOME/.pizzini-operator/anchor.env}"
ED_KEY="${PIZZINI_ED_KEY:-}"
SLH_KEY="${PIZZINI_SLH_KEY:-}"
ED_PUB="$ROOT/operator-key.pub.pem"
SLH_PUB="$ROOT/operator-key-slh-dsa.pub.pem"
REC_ED_PUB=""
REC_SLH_PUB=""
if [[ -f "$ROOT/operator-key-recovery.pub.pem" && -f "$ROOT/operator-key-recovery-slh-dsa.pub.pem" ]]; then
    REC_ED_PUB="$ROOT/operator-key-recovery.pub.pem"
    REC_SLH_PUB="$ROOT/operator-key-recovery-slh-dsa.pub.pem"
fi

while [[ $# -gt 0 ]]; do
    [[ $# -ge 2 ]] || usage
    case "$1" in
        --binary) BINARY="$2" ;;
        --rebuilt) REBUILT="$2" ;;
        --name) NAME="$2" ;;
        --git-sha) GIT_SHA="$2" ;;
        --signer) SIGNER="$2" ;;
        --reason) REASON="$2" ;;
        --last-good-seq) LAST_GOOD="$2" ;;
        --all-before-seq) ALL_BEFORE="$2" ;;
        --hash) HASHES+=("$2") ;;
        --log) LOG="$2" ;;
        --repo) REPO="$2" ;;
        --anchor) ANCHOR="$2" ;;
        --ed-key) ED_KEY="$2" ;;
        --slh-key) SLH_KEY="$2" ;;
        --ed-pub) ED_PUB="$2" ;;
        --slh-pub) SLH_PUB="$2" ;;
        --rec-ed-pub) REC_ED_PUB="$2" ;;
        --rec-slh-pub) REC_SLH_PUB="$2" ;;
        *) usage ;;
    esac
    shift 2
done
LOG="${LOG:-$ROOT/transparency-log.ndjson}"

# Options that belong to another mode are a mistake, not something to ignore.
foreign() { die "option $1 does not belong to '$MODE'"; }
case "$MODE" in
    build)
        [[ -z "$REASON$LAST_GOOD$ALL_BEFORE" && ${#HASHES[@]} -eq 0 ]] || foreign "--reason/--last-good-seq/--hash/--all-before-seq"
        [[ -n "$BINARY" && -n "$REBUILT" && -n "$NAME" && -n "$GIT_SHA" ]] || usage
        SIGNER="${SIGNER:-primary}"
        ;;
    revoke)
        [[ -z "$BINARY$REBUILT$NAME$GIT_SHA$LAST_GOOD" ]] || foreign "--binary/--rebuilt/--name/--git-sha/--last-good-seq"
        [[ -n "$REASON" ]] || usage
        if [[ ${#HASHES[@]} -gt 0 && -n "$ALL_BEFORE" ]] || [[ ${#HASHES[@]} -eq 0 && -z "$ALL_BEFORE" ]]; then
            usage
        fi
        SIGNER="${SIGNER:-primary}"
        ;;
    retire)
        [[ -z "$BINARY$REBUILT$NAME$GIT_SHA$ALL_BEFORE" && ${#HASHES[@]} -eq 0 ]] || foreign "--binary/--rebuilt/--name/--git-sha/--hash/--all-before-seq"
        [[ -n "$REASON" && -n "$LAST_GOOD" ]] || usage
        [[ -z "$SIGNER" || "$SIGNER" == "recovery" ]] || die "retire is always signed by the recovery key"
        SIGNER="recovery"
        ;;
esac
case "$SIGNER" in primary | recovery) ;; *) die "--signer must be primary or recovery" ;; esac

# 1. Tools and inputs.
for tool in jq git openssl awk cmp grep sort mktemp tr cut; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool not found"
done
if ! openssl list -signature-algorithms 2>/dev/null | grep -q 'SLH-DSA-SHA2-128s'; then
    die "this openssl ($(openssl version)) has no SLH-DSA; need OpenSSL 3.5 or later"
fi
[[ -x "$VERIFY" ]] || die "the verifier $VERIFY is missing"
for f in "$LOG" "$ED_PUB" "$SLH_PUB"; do
    [[ -f "$f" && -r "$f" ]] || die "cannot read $f"
done
if [[ -n "$REC_ED_PUB$REC_SLH_PUB" ]]; then
    [[ -f "$REC_ED_PUB" && -f "$REC_SLH_PUB" ]] || die "the recovery public keys must be given as a pair"
fi
[[ -n "$ED_KEY" && -n "$SLH_KEY" ]] || die "the private keys are missing (--ed-key and --slh-key, or PIZZINI_ED_KEY and PIZZINI_SLH_KEY)"
for f in "$ED_KEY" "$SLH_KEY"; do
    [[ -f "$f" && -r "$f" ]] || die "private key not readable at $f"
    if ! grep -q 'BEGIN ENCRYPTED PRIVATE KEY' "$f"; then
        echo "warning: $f is not encrypted; keep operator keys passphrase protected" >&2
    fi
done
[[ -f "$ANCHOR" && -r "$ANCHOR" ]] \
    || die "the anchor file $ANCHOR is missing; signing without a pinned log head is not allowed"

WORK="$(mktemp -d)"
NEW_LOG_TMP=""
cleanup() {
    rm -rf "$WORK"
    if [[ -n "$NEW_LOG_TMP" ]]; then
        rm -f "$NEW_LOG_TMP"
    fi
}
trap cleanup EXIT

# The log is read once into a private copy; everything below works on the copy
# and the file is compared with it again right before it is replaced.
cp "$LOG" "$WORK/log.in"

# verify_log <file> [verifier options...]: the shared verifier with the anchor
# and the public keys; its message and exit code pass through.
verify_log() {
    local file="$1"
    shift
    local args=()
    if [[ $# -gt 0 ]]; then
        args=("$@")
    fi
    args+=(--anchor "$ANCHOR" "$file" "$ED_PUB" "$SLH_PUB")
    if [[ -n "$REC_ED_PUB" ]]; then
        args+=("$REC_ED_PUB" "$REC_SLH_PUB")
    fi
    "$VERIFY" "${args[@]}"
}

sha256_file() {
    openssl dgst -sha256 "$1" | awk '{print $NF}'
}
sha256_text() {
    printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}'
}

# 2. The existing log, complete, against the anchor.
if ! verify_log "$WORK/log.in" --print-state > "$WORK/state" 2> "$WORK/state.err"; then
    cat "$WORK/state.err" >&2
    die "the existing log does not verify against the anchor; nothing was signed"
fi
HEAD_SEQ="$(awk '$1 == "head_seq" { print $2 }' "$WORK/state")"
HEAD_HASH="$(awk '$1 == "head_line_sha256" { print $2 }' "$WORK/state")"
HEAD_TIME="$(awk '$1 == "head_signed_at" { print $2 }' "$WORK/state")"
RETIRED_AFTER="$(awk '$1 == "retired_after" { print $2 }' "$WORK/state")"
[[ "$HEAD_SEQ" =~ ^[0-9]+$ && "$HEAD_HASH" =~ ^[0-9a-f]{64}$ && -n "$HEAD_TIME" ]] \
    || die "the verifier gave no usable log state"
NEW_SEQ=$((HEAD_SEQ + 1))
[[ $NEW_SEQ -le $MAX_LINES ]] || die "the log is full ($MAX_LINES lines); the limit needs an app update"

# Active builds and revoked hashes of the verified state (sorted, one per line).
ACTIVE_HASHES="$(awk '$1 == "active" { print $2 }' "$WORK/state")"
REVOKED_HASHES="$(awk '$1 == "revoked" { print $2 }' "$WORK/state")"
in_list() { [[ $'\n'"$2"$'\n' == *$'\n'"$1"$'\n'* ]]; }

# Rules that decide whether the chosen signer counts at all.
if [[ "$SIGNER" == "primary" && "$RETIRED_AFTER" != "none" ]]; then
    die "the primary key has been retired (after seq $RETIRED_AFTER); sign with --signer recovery"
fi
if [[ "$MODE" == "build" && "$SIGNER" == "recovery" && "$RETIRED_AFTER" == "none" ]]; then
    die "the recovery key may only sign builds after a retire line"
fi
if [[ "$MODE" == "retire" && "$RETIRED_AFTER" != "none" ]]; then
    die "the primary key has already been retired"
fi

REASON_RE='^[A-Za-z0-9 .,:;_/()+=-]{1,120}$'
if [[ -n "$REASON" && ! "$REASON" =~ $REASON_RE ]]; then
    die "--reason must be 1 to 120 characters of letters, digits, space and . , : ; _ / ( ) + = -"
fi

case "$MODE" in
    build)
        [[ "$GIT_SHA" =~ ^[0-9a-f]{40}$ ]] || die "--git-sha must be 40 lower-case hex digits"
        case "$NAME" in
            pizzini-relay | pizzini-review-contact | pizzini-review-probe) ;;
            *) die "--name must be pizzini-relay, pizzini-review-contact or pizzini-review-probe" ;;
        esac
        for f in "$BINARY" "$REBUILT"; do
            [[ -f "$f" && -r "$f" ]] || die "cannot read $f"
        done

        # 3. Hash and size are computed here, never taken from a typed value.
        BIN_SHA="$(sha256_file "$BINARY")"
        BIN_SIZE="$(wc -c < "$BINARY" | tr -d ' ')"
        [[ "$BIN_SIZE" =~ ^[1-9][0-9]{0,9}$ ]] || die "the binary is empty or too large"
        REBUILT_SHA="$(sha256_file "$REBUILT")"
        if [[ "$REBUILT_SHA" != "$BIN_SHA" ]]; then
            die "builds differ: $BINARY is $BIN_SHA, $REBUILT is $REBUILT_SHA; do not sign"
        fi

        # 4. Provenance: a commit that main contains and the checkout stands on.
        git -C "$REPO" cat-file -e "$GIT_SHA^{commit}" 2>/dev/null \
            || die "commit $GIT_SHA does not exist in $REPO"
        git -C "$REPO" fetch --quiet origin main \
            || die "could not fetch origin main; a stale origin/main is not accepted"
        git -C "$REPO" rev-parse --verify --quiet refs/remotes/origin/main >/dev/null \
            || die "origin/main is not known in $REPO"
        git -C "$REPO" merge-base --is-ancestor "$GIT_SHA" refs/remotes/origin/main \
            || die "commit $GIT_SHA is not an ancestor of origin/main"
        git -C "$REPO" merge-base --is-ancestor "$GIT_SHA" HEAD \
            || die "commit $GIT_SHA is not an ancestor of HEAD; check out the release first"

        # 5. The pins of that commit, not those of the working tree.
        if ! git -C "$REPO" show "$GIT_SHA:scripts/relay-build-pins.env" > "$WORK/pins" 2>/dev/null \
            || [[ ! -s "$WORK/pins" ]]; then
            die "commit $GIT_SHA has no scripts/relay-build-pins.env"
        fi
        PINS_SHA="$(sha256_file "$WORK/pins")"

        # 6. A hash is entered once, and never after it was withdrawn.
        if in_list "$BIN_SHA" "$REVOKED_HASHES"; then
            die "$BIN_SHA is revoked in the log"
        fi
        if in_list "$BIN_SHA" "$ACTIVE_HASHES"; then
            die "$BIN_SHA is already in the log"
        fi
        ENTRY="$(jq -cnS \
            --arg binary "$NAME" --arg sha "$BIN_SHA" --argjson size "$BIN_SIZE" \
            --arg git "$GIT_SHA" --arg pins "$PINS_SHA" --arg prev "$HEAD_HASH" \
            --argjson seq "$NEW_SEQ" --arg signer "$SIGNER" \
            '{binary: $binary, binary_sha256: $sha, binary_size: $size, git_sha: $git,
              kind: "build", pins_sha256: $pins, prev: $prev, seq: $seq, signer: $signer}')"
        ;;
    revoke)
        LIST=""
        if [[ -n "$ALL_BEFORE" ]]; then
            [[ "$ALL_BEFORE" =~ ^[1-9][0-9]{0,3}$ && $ALL_BEFORE -le $NEW_SEQ ]] \
                || die "--all-before-seq must be a line number from 1 to $NEW_SEQ"
            # A hash counts with the first line that carries it: a hash that was
            # also entered later is still withdrawn, the safer reading.
            for h in $ACTIVE_HASHES; do
                at="$(grep -n -F "\"binary_sha256\":\"$h\"" "$WORK/log.in" | head -n 1 | cut -d: -f1)"
                [[ -n "$at" ]] || die "internal: no line carries active hash $h"
                if [[ $at -lt $ALL_BEFORE ]]; then
                    LIST="$LIST$h"$'\n'
                fi
            done
            [[ -n "$LIST" ]] || die "no active build before line $ALL_BEFORE to revoke"
        else
            for h in "${HASHES[@]}"; do
                [[ "$h" =~ ^[0-9a-f]{64}$ ]] || die "--hash needs 64 lower-case hex digits: $h"
                if in_list "$h" "$REVOKED_HASHES"; then
                    die "$h is already revoked"
                fi
                LIST="$LIST$h"$'\n'
            done
        fi
        LIST="$(printf '%s' "$LIST" | sort -u)"
        COUNT="$(printf '%s\n' "$LIST" | grep -c .)"
        [[ $COUNT -le $MAX_REVOKES ]] \
            || die "$COUNT hashes in one line; at most $MAX_REVOKES, revoke in pieces"
        printf '%s\n' "$LIST" > "$WORK/revokes"
        ENTRY="$(jq -cS -R -s \
            --arg prev "$HEAD_HASH" --arg reason "$REASON" --argjson seq "$NEW_SEQ" --arg signer "$SIGNER" \
            '[split("\n")[] | select(length > 0)] as $h
             | {kind: "revoke", prev: $prev, reason: $reason, revokes: $h, seq: $seq, signer: $signer}' \
            "$WORK/revokes")"
        ;;
    retire)
        [[ "$LAST_GOOD" =~ ^[1-9][0-9]{0,3}$ && $LAST_GOOD -ge 10 && $LAST_GOOD -lt $NEW_SEQ ]] \
            || die "--last-good-seq must be a line number from 10 to $HEAD_SEQ"
        ENTRY="$(jq -cnS \
            --argjson lg "$LAST_GOOD" --arg prev "$HEAD_HASH" --arg reason "$REASON" --argjson seq "$NEW_SEQ" \
            '{kind: "retire", last_good_seq: $lg, prev: $prev, reason: $reason, seq: $seq, signer: "recovery"}')"
        ;;
esac
[[ -n "$ENTRY" ]] || die "internal: the entry could not be built"

# 7. Time, signing text and both signatures.
SIGNED_AT="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
if [[ "$SIGNED_AT" < "$HEAD_TIME" ]]; then
    die "the clock ($SIGNED_AT) is before the last line of the log ($HEAD_TIME); fix the clock first"
fi
printf '%s\n%s' "$ENTRY" "$SIGNED_AT" > "$WORK/msg"

# sign_with <key> <signature file> [openssl options...]
sign_with() {
    local key="$1" out="$2" pass
    shift 2
    if [[ -n "${PIZZINI_KEY_PASS_CMD:-}" ]]; then
        pass="$(PIZZINI_KEY_FILE="$key" sh -c "$PIZZINI_KEY_PASS_CMD")" \
            || die "the passphrase command failed"
        [[ -n "$pass" ]] || die "the passphrase command printed nothing"
        # The passphrase travels over descriptor 3 from a builtin printf: it is
        # in no argument list and in no environment of a child process.
        openssl pkeyutl -sign -inkey "$key" -rawin -in "$WORK/msg" -out "$out" \
            -passin fd:3 "$@" 3< <(printf '%s\n' "$pass") 2> "$WORK/openssl.err" \
            || { cat "$WORK/openssl.err" >&2; die "signing with $key failed (wrong passphrase?)"; }
        pass=""
    else
        openssl pkeyutl -sign -inkey "$key" -rawin -in "$WORK/msg" -out "$out" "$@" \
            || die "signing with $key failed"
    fi
}
sign_with "$ED_KEY" "$WORK/ed.sig"
sign_with "$SLH_KEY" "$WORK/slh.sig" -pkeyopt "context-string:$SLH_CONTEXT"
SIG_ED="$(openssl base64 -A -in "$WORK/ed.sig")"
SIG_SLH="$(openssl base64 -A -in "$WORK/slh.sig")"
[[ -n "$SIG_ED" && -n "$SIG_SLH" ]] || die "signing produced no signature"
LINE="$(printf '{"entry":%s,"signed_at":"%s","sig_b64":"%s","sig_slh_dsa_b64":"%s"}' \
    "$ENTRY" "$SIGNED_AT" "$SIG_ED" "$SIG_SLH")"
LINE_HASH="$(sha256_text "$LINE")"

# 8. The extended log must verify as a whole before it replaces the old one.
cp "$WORK/log.in" "$WORK/log.out"
if [[ "$(tail -c 1 "$WORK/log.out" | od -An -tx1 | tr -d ' \n')" != "0a" ]]; then
    printf '\n' >> "$WORK/log.out"
fi
printf '%s\n' "$LINE" >> "$WORK/log.out"
if ! verify_log "$WORK/log.out" > /dev/null 2> "$WORK/out.err"; then
    cat "$WORK/out.err" >&2
    die "the log with the new line does not verify (is this the key of the pinned $SIGNER pair?); the log was not changed"
fi
cmp -s "$LOG" "$WORK/log.in" || die "the log changed while signing; run again"
NEW_LOG_TMP="$LOG.new.$$"
cp -p "$LOG" "$NEW_LOG_TMP"
cat "$WORK/log.out" > "$NEW_LOG_TMP"
mv -f "$NEW_LOG_TMP" "$LOG"
NEW_LOG_TMP=""

# The anchor follows the log. If this step fails the log is still valid
# against the old anchor (its head line is still there), so nothing is lost.
ANCHOR_TMP="$ANCHOR.new.$$"
(umask 077; : > "$ANCHOR_TMP")
{
    grep -v -e '^LOG_HEAD_SEQ=' -e '^LOG_HEAD_LINE_SHA256=' "$ANCHOR" || true
    echo "LOG_HEAD_SEQ=$NEW_SEQ"
    echo "LOG_HEAD_LINE_SHA256=$LINE_HASH"
} > "$ANCHOR_TMP"
chmod 600 "$ANCHOR_TMP"
mv -f "$ANCHOR_TMP" "$ANCHOR"
verify_log "$LOG" > /dev/null \
    || die "the log was extended but does not verify against the advanced anchor; check $LOG and $ANCHOR"

LINES_NOW=$NEW_SEQ
BYTES_NOW="$(wc -c < "$LOG" | tr -d ' ')"
if [[ $((LINES_NOW * 5)) -ge $((MAX_LINES * 4)) || $((BYTES_NOW * 5)) -ge $((MAX_LOG_BYTES * 4)) ]]; then
    echo "warning: the log reaches 80 percent of its limits ($LINES_NOW of $MAX_LINES lines, $BYTES_NOW of $MAX_LOG_BYTES bytes); the apps hold the limits, raising them needs an app update" >&2
fi

# 9. Result.
echo "signed $MODE line: seq $NEW_SEQ"
echo "line_sha256 $LINE_HASH"
case "$MODE" in
    build)
        echo "binary $NAME $BIN_SHA ($BIN_SIZE bytes) from commit $GIT_SHA"
        echo "next: commit $(basename "$LOG"), then tag the release commit and push"
        ;;
    *) echo "next: commit $(basename "$LOG") and push" ;;
esac
