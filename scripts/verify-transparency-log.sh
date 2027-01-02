#!/usr/bin/env bash
# Verify the transparency log: strict line grammar first, then both signatures.
#
# Usage:
#   scripts/verify-transparency-log.sh [--anchor FILE] [--print-active]
#       [--print-state] [--check-hash HEX [--name NAME]]
#       [log [ed25519-pub.pem slh-dsa-pub.pem
#             [recovery-ed25519-pub.pem recovery-slh-dsa-pub.pem]]]
#
# Defaults: transparency-log.ndjson, operator-key.pub.pem and
# operator-key-slh-dsa.pub.pem in the repository root; the recovery pair
# (operator-key-recovery.pub.pem, operator-key-recovery-slh-dsa.pub.pem) is
# used when those files exist. A line that names the recovery signer while no
# recovery pair is available fails with bad_signature.
#
# The log is hostile input until both signatures check out, so nothing is
# parsed as JSON. Every line is matched byte for byte against a fixed grammar
# (key order, no whitespace, lower-case hex, binary_size as at most ten
# digits), and the signed text is the entry substring of the line itself, never
# a re-serialisation. Base64 fields are counted by length and checked by
# character class separately because the macOS ERE allows at most 255
# repetitions.
#
# Checks per line, in this order (the first failure ends the run):
#   shape      the grammar (lines 1 to 10 are the legacy form, later lines are
#              build, revoke or retire), at most 16384 bytes
#   time       signed_at is a valid time and does not go backwards
#   seq, prev  from line 11 on: seq equals the line number and prev equals the
#              SHA-256 of the previous line (without its LF)
#   signature  Ed25519 and SLH-DSA-SHA2-128s (FIPS 205, context
#              "pizzini-transparency-log-v1") over `<entry> LF <signed_at>`
#              with the key pair named by the signer field
# Whole-file limits come first: more than 5 MiB is too_large, no line is
# empty, more than 360 lines is too_many_lines.
#
# Rules of the line kinds (checked after seq and prev, before the signature):
#   build      signer primary is valid until the recovery key has retired the
#              primary key, later primary lines are signed but ignored; signer
#              recovery is only valid after a retire line (otherwise bad_rule);
#              a second effective build with the same binary_sha256 is bad_rule
#   revoke     like build, but signer recovery is valid at any time; a revoked
#              hash stays revoked for ever, also when a build for it follows
#   retire     signer recovery only, once; last_good_seq must be at least 10 and
#              below the line's own seq, else bad_rule. It cancels every
#              primary line after last_good_seq (builds and revocations alike),
#              recovery lines keep their effect.
# A log with any violation is invalid as a whole (no partial state), so that
# dropping a revocation line can never turn an old build green again.
#
# Options:
#   --anchor FILE   FILE (outside the repository) holds the pins: the SHA-256
#                   of the DER form of each public key (ED_PUB_DER_SHA256,
#                   SLH_PUB_DER_SHA256, and REC_ED_PUB_DER_SHA256,
#                   REC_SLH_PUB_DER_SHA256 when a recovery pair exists) plus
#                   LOG_HEAD_SEQ and LOG_HEAD_LINE_SHA256. The key files in use
#                   must match the pins (a recovery file without a pin is a
#                   violation too) and that line of the log must have that
#                   hash. The file is only read, never sourced. Violation: exit 3.
#   --print-active  print the SHA-256 of every active build (not revoked), one
#                   per line, sorted; with --name only that binary kind
#   --print-state   print head_seq, head_line_sha256, head_signed_at,
#                   retired_after, then "active <hash> <binary>" and
#                   "revoked <hash>" lines (sorted)
#   --check-hash H  verdict for the 64 hex digits H: exit 0 when it is an
#                   active build of --name (default pizzini-relay), exit 4
#                   "refusing" when it is revoked (any binary kind), exit 5
#                   "refusing" when it is not in the log
# The print and check options replace the per-entry output.
#
# Exit 0 when the log is valid, 1 with `FAILED: <code> line <n>` on stderr when
# it is not (line 0 for whole-file errors), 2 when a tool or file is missing or
# the call is malformed, 3 anchor violated, 4 hash revoked, 5 hash unknown.
# Needs OpenSSL 3.5 or later and runs under bash 3.2 (macOS) and GNU bash.

set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ANCHOR=""
PRINT_ACTIVE=0
PRINT_STATE=0
CHECK_HASH=""
CHECK_NAME="pizzini-relay"
NAME_GIVEN=0
POS=()
usage() {
    echo "usage: ${0##*/} [--anchor FILE] [--print-active] [--print-state] [--check-hash HEX [--name NAME]] [log [ed.pem slh.pem [rec-ed.pem rec-slh.pem]]]" >&2
    exit 2
}
while [[ $# -gt 0 ]]; do
    case "$1" in
        --anchor) [[ $# -ge 2 ]] || usage; ANCHOR="$2"; shift 2 ;;
        --check-hash) [[ $# -ge 2 ]] || usage; CHECK_HASH="$2"; shift 2 ;;
        --name) [[ $# -ge 2 ]] || usage; CHECK_NAME="$2"; NAME_GIVEN=1; shift 2 ;;
        --print-active) PRINT_ACTIVE=1; shift ;;
        --print-state) PRINT_STATE=1; shift ;;
        --*) usage ;;
        *) POS+=("$1"); shift ;;
    esac
done
[[ ${#POS[@]} -le 5 ]] || usage
if [[ -n "$CHECK_HASH" && ! "$CHECK_HASH" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: --check-hash needs 64 lower-case hex digits" >&2
    exit 2
fi
case "$CHECK_NAME" in
    pizzini-relay|pizzini-review-contact|pizzini-review-probe) ;;
    *) echo "error: unknown binary name $CHECK_NAME" >&2; exit 2 ;;
esac
if [[ $NAME_GIVEN -eq 1 && -z "$CHECK_HASH" && $PRINT_ACTIVE -eq 0 ]]; then
    usage
fi
QUIET=0
if [[ -n "$CHECK_HASH" || $PRINT_ACTIVE -eq 1 || $PRINT_STATE -eq 1 ]]; then
    QUIET=1
fi
LOG="${POS[0]:-$ROOT/transparency-log.ndjson}"
ED_PUB="${POS[1]:-$ROOT/operator-key.pub.pem}"
SLH_PUB="${POS[2]:-$ROOT/operator-key-slh-dsa.pub.pem}"
REC_ED_PUB="${POS[3]:-}"
REC_SLH_PUB="${POS[4]:-}"
if [[ -z "$REC_ED_PUB" && -f "$ROOT/operator-key-recovery.pub.pem" ]]; then
    REC_ED_PUB="$ROOT/operator-key-recovery.pub.pem"
fi
if [[ -z "$REC_SLH_PUB" && -f "$ROOT/operator-key-recovery-slh-dsa.pub.pem" ]]; then
    REC_SLH_PUB="$ROOT/operator-key-recovery-slh-dsa.pub.pem"
fi

SLH_CONTEXT="pizzini-transparency-log-v1"
LEGACY_LINES=10
MAX_LINE_BYTES=16384
MAX_LINES=360
MAX_LOG_BYTES=5242880
MAX_REVOKES=32

if ! command -v openssl >/dev/null 2>&1; then
    echo "error: openssl not found" >&2
    exit 2
fi
if ! openssl list -signature-algorithms 2>/dev/null | grep -q 'SLH-DSA-SHA2-128s'; then
    echo "error: this openssl ($(openssl version)) has no SLH-DSA; need OpenSSL 3.5 or later" >&2
    exit 2
fi
for f in "$LOG" "$ED_PUB" "$SLH_PUB"; do
    if [[ ! -f "$f" || ! -r "$f" ]]; then
        echo "error: cannot read $f" >&2
        exit 2
    fi
done

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() {
    echo "FAILED: $1 line $2" >&2
    exit 1
}

# Grammar pieces (ERE). H64/H40 are lower-case hex, N is a decimal number
# without leading zero and at most ten digits, SEQ at most four digits.
H64='[0-9a-f]{64}'
H40='[0-9a-f]{40}'
N='[1-9][0-9]{0,9}'
SEQ='[1-9][0-9]{0,3}'
REASON='[A-Za-z0-9 .,:;_/()+=-]{1,120}'
RE_TIME='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
RE_LEGACY='^\{"binary_sha256":"('$H64')","binary_size":'$N',"git_sha":"'$H40'"\}$'
RE_BUILD='^\{"binary":"(pizzini-relay|pizzini-review-contact|pizzini-review-probe)","binary_sha256":"('$H64')","binary_size":'$N',"git_sha":"'$H40'","kind":"build","pins_sha256":"'$H64'","prev":"('$H64')","seq":('$SEQ'),"signer":"(primary|recovery)"\}$'
RE_REVOKE_HEAD='^\{"kind":"revoke","prev":"('$H64')","reason":"'$REASON'",$'
RE_REVOKE_TAIL='^"\],"seq":('$SEQ'),"signer":"(primary|recovery)"\}$'
RE_RETIRE='^\{"kind":"retire","last_good_seq":('$SEQ'),"prev":"('$H64')","reason":"'$REASON'","seq":('$SEQ'),"signer":"recovery"\}$'
RE_B86='^[A-Za-z0-9+/]{86}$'
RE_B64CLASS='^[A-Za-z0-9+/]+$'

# Sets KIND, ENTRY, STAMP, SIGNER, LSEQ, PREV, B_ED, B_SLH and, by kind, BIN
# and HASH (legacy, build), LGS (retire), REVS (revoke, space separated).
# Returns 1 when the line does not match the grammar.
parse_line() {
    local line="$1" idx="$2" rest rev_head rev_rest list tail item last prevh count
    KIND=""
    LSEQ=""
    PREV=""
    BIN=""
    HASH=""
    LGS=""
    REVS=""
    SIGNER="primary"
    if [[ ${#line} -gt $MAX_LINE_BYTES || -z "$line" ]]; then
        return 1
    fi
    # Printable ASCII only: no CR, no control bytes, nothing above 0x7e.
    if [[ "$line" =~ [^\ -~] ]]; then
        return 1
    fi
    [[ "$line" == '{"entry":'* ]] || return 1
    rest="${line#'{"entry":'}"
    [[ "$rest" == *',"signed_at":"'* ]] || return 1
    ENTRY="${rest%%',"signed_at":"'*}"
    rest="${rest#*',"signed_at":"'}"
    [[ "$rest" == *'","sig_b64":"'* ]] || return 1
    STAMP="${rest%%'","sig_b64":"'*}"
    rest="${rest#*'","sig_b64":"'}"
    [[ "$rest" == *'==","sig_slh_dsa_b64":"'* ]] || return 1
    B_ED="${rest%%'==","sig_slh_dsa_b64":"'*}"
    rest="${rest#*'==","sig_slh_dsa_b64":"'}"
    [[ "$rest" == *'="}' ]] || return 1
    B_SLH="${rest%'="}'}"
    # The pieces must rebuild the line exactly, so nothing is skipped.
    [[ "$line" == '{"entry":'"$ENTRY"',"signed_at":"'"$STAMP"'","sig_b64":"'"$B_ED"'==","sig_slh_dsa_b64":"'"$B_SLH"'="}' ]] || return 1
    [[ "$STAMP" =~ $RE_TIME ]] || return 1
    [[ "$B_ED" =~ $RE_B86 ]] || return 1
    [[ ${#B_SLH} -eq 10475 && "$B_SLH" =~ $RE_B64CLASS ]] || return 1

    if [[ "$ENTRY" == '{"binary_sha256":"'* ]]; then
        [[ $idx -le $LEGACY_LINES ]] || return 1
        [[ "$ENTRY" =~ $RE_LEGACY ]] || return 1
        KIND="legacy"
        BIN="pizzini-relay"
        HASH="${BASH_REMATCH[1]}"
        return 0
    fi
    [[ $idx -gt $LEGACY_LINES ]] || return 1
    if [[ "$ENTRY" == '{"binary":"'* ]]; then
        [[ "$ENTRY" =~ $RE_BUILD ]] || return 1
        KIND="build"
        BIN="${BASH_REMATCH[1]}"
        HASH="${BASH_REMATCH[2]}"
        PREV="${BASH_REMATCH[3]}"
        LSEQ="${BASH_REMATCH[4]}"
        SIGNER="${BASH_REMATCH[5]}"
        return 0
    fi
    if [[ "$ENTRY" == '{"kind":"retire"'* ]]; then
        [[ "$ENTRY" =~ $RE_RETIRE ]] || return 1
        KIND="retire"
        LGS="${BASH_REMATCH[1]}"
        PREV="${BASH_REMATCH[2]}"
        LSEQ="${BASH_REMATCH[3]}"
        SIGNER="recovery"
        return 0
    fi
    if [[ "$ENTRY" == '{"kind":"revoke"'* ]]; then
        [[ "$ENTRY" == *',"revokes":["'* ]] || return 1
        rev_head="${ENTRY%%'"revokes":["'*}"
        [[ "$rev_head" =~ $RE_REVOKE_HEAD ]] || return 1
        PREV="${BASH_REMATCH[1]}"
        rev_rest="${ENTRY#*'"revokes":["'}"
        [[ "$rev_rest" == *'"],"seq":'* ]] || return 1
        list="${rev_rest%%'"],"seq":'*}"
        tail='"],"seq":'"${rev_rest#*'"],"seq":'}"
        [[ "$tail" =~ $RE_REVOKE_TAIL ]] || return 1
        LSEQ="${BASH_REMATCH[1]}"
        SIGNER="${BASH_REMATCH[2]}"
        # Hashes strictly ascending (so no duplicates), one to MAX_REVOKES.
        count=0
        prevh=""
        while :; do
            if [[ "$list" == *'","'* ]]; then
                item="${list%%'","'*}"
                list="${list#*'","'}"
                last=0
            else
                item="$list"
                last=1
            fi
            [[ "$item" =~ ^$H64$ ]] || return 1
            if [[ -n "$prevh" && ! "$item" > "$prevh" ]]; then
                return 1
            fi
            prevh="$item"
            REVS="$REVS $item"
            count=$((count + 1))
            [[ $count -le $MAX_REVOKES ]] || return 1
            [[ $last -eq 0 ]] || break
        done
        KIND="revoke"
        return 0
    fi
    return 1
}

# Calendar ranges of signed_at; the shape was checked already.
time_valid() {
    local s="$1"
    local mo=$((10#${s:5:2})) d=$((10#${s:8:2})) h=$((10#${s:11:2}))
    local mi=$((10#${s:14:2})) se=$((10#${s:17:2}))
    [[ $mo -ge 1 && $mo -le 12 && $d -ge 1 && $d -le 31 && $h -le 23 && $mi -le 59 && $se -le 59 ]]
}

sha256_hex() {
    printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}'
}

# Per-line state for the rules: kind, signer, binary, hash and revoked hashes
# of every line, whether the line has an effect (EFF, 1 or 0) and the line
# number of the first retire (RETIRED_AFTER is its last_good_seq).
L_KIND=()
L_SIGNER=()
L_BIN=()
L_HASH=()
L_REVS=()
L_EFF=()
RETIRED=0
RETIRED_AFTER=""

# Rules of the line kinds for line $1 (shape, seq and prev are fine already).
# Returns 1 for bad_rule. Records the line in the state arrays.
apply_rules() {
    local i="$1" j eff=1
    L_KIND[i]="$KIND"
    L_SIGNER[i]="$SIGNER"
    L_BIN[i]="$BIN"
    L_HASH[i]="$HASH"
    L_REVS[i]="$REVS"
    case "$KIND" in
        legacy) ;;
        build | revoke)
            if [[ "$SIGNER" == "recovery" ]]; then
                # The recovery key may only build once it has retired the
                # primary key; it may revoke at any time.
                if [[ "$KIND" == "build" && $RETIRED -eq 0 ]]; then
                    return 1
                fi
            elif [[ $RETIRED -eq 1 ]]; then
                eff=0
            fi
            ;;
        retire)
            [[ $RETIRED -eq 0 ]] || return 1
            [[ $((10#$LGS)) -ge $LEGACY_LINES && $((10#$LGS)) -lt $i ]] || return 1
            RETIRED=1
            RETIRED_AFTER="$((10#$LGS))"
            # Primary lines after last_good_seq lose their effect.
            j=$((RETIRED_AFTER + 1))
            while [[ $j -lt $i ]]; do
                if [[ "${L_SIGNER[$j]}" == "primary" ]]; then
                    L_EFF[j]=0
                fi
                j=$((j + 1))
            done
            eff=0
            ;;
    esac
    if [[ $eff -eq 1 && ( "$KIND" == "legacy" || "$KIND" == "build" ) ]]; then
        j=1
        while [[ $j -lt $i ]]; do
            if [[ "${L_EFF[$j]}" == "1" && -n "${L_HASH[$j]}" && "${L_HASH[$j]}" == "$HASH" ]]; then
                return 1
            fi
            j=$((j + 1))
        done
    fi
    L_EFF[i]=$eff
    return 0
}

# Both signatures must verify with the pair the signer field names.
signatures_ok() {
    local ed_key="$ED_PUB" slh_key="$SLH_PUB"
    if [[ "$SIGNER" == "recovery" ]]; then
        [[ -n "$REC_ED_PUB" && -n "$REC_SLH_PUB" && -f "$REC_ED_PUB" && -f "$REC_SLH_PUB" ]] || return 1
        ed_key="$REC_ED_PUB"
        slh_key="$REC_SLH_PUB"
    fi
    printf '%s\n%s' "$ENTRY" "$STAMP" > "$TMP/msg"
    printf '%s==' "$B_ED" | openssl base64 -d -A > "$TMP/ed.sig" 2>/dev/null || return 1
    printf '%s=' "$B_SLH" | openssl base64 -d -A > "$TMP/slh.sig" 2>/dev/null || return 1
    openssl pkeyutl -verify -pubin -inkey "$ed_key" -rawin -in "$TMP/msg" \
        -sigfile "$TMP/ed.sig" >/dev/null 2>&1 || return 1
    openssl pkeyutl -verify -pubin -inkey "$slh_key" -rawin -in "$TMP/msg" \
        -sigfile "$TMP/slh.sig" -pkeyopt "context-string:$SLH_CONTEXT" >/dev/null 2>&1 || return 1
    return 0
}

# The anchor pins the keys and the head of the log from outside the repository.
# It is read as plain KEY=VALUE lines and never sourced.
anchor_fail() {
    echo "ANCHOR VIOLATED: $1" >&2
    exit 3
}
der_fingerprint() {
    openssl pkey -pubin -in "$1" -outform DER 2>/dev/null | openssl dgst -sha256 | awk '{print $NF}'
}
# check_pin <label> <key file or empty> <pinned fingerprint or empty> <required 0|1>
check_pin() {
    local label="$1" file="$2" pin="$3" required="$4" fp
    if [[ -n "$pin" ]]; then
        [[ -n "$file" && -f "$file" ]] || anchor_fail "$label: the pinned key file is missing"
        fp="$(der_fingerprint "$file")" || anchor_fail "$label: the key file cannot be read"
        [[ "$fp" == "$pin" ]] || anchor_fail "$label: key differs from the pinned fingerprint"
    else
        [[ $required -eq 0 ]] || anchor_fail "$label: the anchor has no pin for it"
        if [[ -n "$file" && -f "$file" ]]; then
            anchor_fail "$label: a key file is present but the anchor does not pin it"
        fi
    fi
}
ANCHOR_HEAD_SEQ=""
ANCHOR_HEAD_HASH=""
if [[ -n "$ANCHOR" ]]; then
    [[ -f "$ANCHOR" && -r "$ANCHOR" ]] || anchor_fail "cannot read the anchor file $ANCHOR"
    anchor_dir="$(cd "$(dirname "$ANCHOR")" && pwd -P)"
    root_phys="$(cd "$ROOT" && pwd -P)"
    if [[ "$anchor_dir" == "$root_phys" || "$anchor_dir" == "$root_phys"/* ]]; then
        anchor_fail "the anchor lies inside the repository"
    fi
    A_ED="" A_SLH="" A_REC_ED="" A_REC_SLH=""
    while IFS= read -r aline || [[ -n "$aline" ]]; do
        case "$aline" in
            ED_PUB_DER_SHA256=*) A_ED="${aline#*=}" ;;
            SLH_PUB_DER_SHA256=*) A_SLH="${aline#*=}" ;;
            REC_ED_PUB_DER_SHA256=*) A_REC_ED="${aline#*=}" ;;
            REC_SLH_PUB_DER_SHA256=*) A_REC_SLH="${aline#*=}" ;;
            LOG_HEAD_SEQ=*) ANCHOR_HEAD_SEQ="${aline#*=}" ;;
            LOG_HEAD_LINE_SHA256=*) ANCHOR_HEAD_HASH="${aline#*=}" ;;
        esac
    done < "$ANCHOR"
    for v in "$A_ED" "$A_SLH" "$A_REC_ED" "$A_REC_SLH" "$ANCHOR_HEAD_HASH"; do
        [[ -z "$v" || "$v" =~ ^[0-9a-f]{64}$ ]] || anchor_fail "malformed value in the anchor file"
    done
    [[ "$ANCHOR_HEAD_SEQ" =~ ^[1-9][0-9]{0,3}$ && -n "$ANCHOR_HEAD_HASH" ]] \
        || anchor_fail "the anchor has no log head (LOG_HEAD_SEQ, LOG_HEAD_LINE_SHA256)"
    check_pin "primary Ed25519 key" "$ED_PUB" "$A_ED" 1
    check_pin "primary SLH-DSA key" "$SLH_PUB" "$A_SLH" 1
    check_pin "recovery Ed25519 key" "$REC_ED_PUB" "$A_REC_ED" 0
    check_pin "recovery SLH-DSA key" "$REC_SLH_PUB" "$A_REC_SLH" 0
fi

# Whole-file limits, before any line is looked at.
size="$(wc -c < "$LOG" | tr -d ' ')"
if [[ $size -eq 0 ]]; then
    fail empty 0
fi
if [[ $size -gt $MAX_LOG_BYTES ]]; then
    fail too_large 0
fi
total="$(wc -l < "$LOG" | tr -d ' ')"
if [[ "$(tail -c 1 "$LOG" | od -An -tx1 | tr -d ' \n')" != "0a" ]]; then
    total=$((total + 1))
fi
if [[ $total -gt $MAX_LINES ]]; then
    fail too_many_lines 0
fi

n=0
RAW_HASH=()
prev_stamp=""
prev_hash=""
# NUL bytes would vanish in the shell; mapping them to a control byte makes the
# shape check reject the right line.
while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    parse_line "$line" "$n" || fail bad_shape "$n"
    time_valid "$STAMP" || fail bad_time "$n"
    if [[ -n "$prev_stamp" && "$STAMP" < "$prev_stamp" ]]; then
        fail bad_time "$n"
    fi
    if [[ $n -gt $LEGACY_LINES ]]; then
        [[ "$LSEQ" == "$n" ]] || fail bad_seq "$n"
        [[ "$PREV" == "$prev_hash" ]] || fail bad_prev "$n"
    fi
    apply_rules "$n" || fail bad_rule "$n"
    signatures_ok || fail bad_signature "$n"
    if [[ $QUIET -eq 0 ]]; then
        echo "entry $n  $KIND  signed_at $STAMP  signer $SIGNER  ed25519 ok  slh-dsa ok"
    fi
    prev_stamp="$STAMP"
    prev_hash="$(sha256_hex "$line")"
    RAW_HASH[n]="$prev_hash"
# A verdict in the middle of the log ends this script while tr still writes; its "Broken pipe" is not a finding, so it stays
# silent. A read that really broke off shows in the line count.
done < <(tr '\0' '\001' < "$LOG" 2>/dev/null)
if [[ $n -ne $total ]]; then
    echo "error: read $n of $total lines of $LOG" >&2
    exit 2
fi

# The pinned head: the line the operator last signed must still be there.
if [[ -n "$ANCHOR" ]]; then
    [[ $ANCHOR_HEAD_SEQ -le $n && "${RAW_HASH[$ANCHOR_HEAD_SEQ]:-}" == "$ANCHOR_HEAD_HASH" ]] \
        || anchor_fail "line $ANCHOR_HEAD_SEQ of the log is not the pinned head (log cut back or rewritten)"
fi

# Final state: builds and revocations of the lines that kept their effect.
REVOKED="$(
    j=1
    while [[ $j -le $n ]]; do
        if [[ "${L_EFF[$j]}" == "1" && "${L_KIND[$j]}" == "revoke" ]]; then
            for h in ${L_REVS[$j]}; do echo "$h"; done
        fi
        j=$((j + 1))
    done | sort -u
)"
# Membership by string match, not by a pipe: with pipefail an early grep exit
# could turn a hit into a failure.
is_revoked() { [[ $'\n'"$REVOKED"$'\n' == *$'\n'"$1"$'\n'* ]]; }
# active_builds [binary]: "<hash> <binary>" lines of builds that are not revoked.
active_builds() {
    local j=1
    while [[ $j -le $n ]]; do
        if [[ "${L_EFF[$j]}" == "1" && ( "${L_KIND[$j]}" == "build" || "${L_KIND[$j]}" == "legacy" ) ]] \
            && ! is_revoked "${L_HASH[$j]}" && [[ -z "${1:-}" || "${L_BIN[$j]}" == "$1" ]]; then
            echo "${L_HASH[$j]} ${L_BIN[$j]}"
        fi
        j=$((j + 1))
    done | sort
}

if [[ -n "$CHECK_HASH" ]]; then
    if is_revoked "$CHECK_HASH"; then
        echo "refusing: $CHECK_HASH is revoked in the transparency log" >&2
        exit 4
    fi
    ACTIVE_OF_NAME="$(active_builds "$CHECK_NAME" | cut -d' ' -f1)"
    if [[ $'\n'"$ACTIVE_OF_NAME"$'\n' == *$'\n'"$CHECK_HASH"$'\n'* ]]; then
        echo "ok: $CHECK_HASH is a verified $CHECK_NAME build"
        exit 0
    fi
    echo "refusing: $CHECK_HASH is not a $CHECK_NAME build in the transparency log" >&2
    exit 5
fi
if [[ $PRINT_ACTIVE -eq 1 ]]; then
    ONLY=""
    if [[ $NAME_GIVEN -eq 1 ]]; then ONLY="$CHECK_NAME"; fi
    active_builds "$ONLY" | cut -d' ' -f1
    exit 0
fi
if [[ $PRINT_STATE -eq 1 ]]; then
    echo "head_seq $n"
    echo "head_line_sha256 ${RAW_HASH[$n]}"
    echo "head_signed_at $STAMP"
    echo "retired_after ${RETIRED_AFTER:-none}"
    active_builds | sed 's/^/active /'
    if [[ -n "$REVOKED" ]]; then printf '%s\n' "$REVOKED" | sed 's/^/revoked /'; fi
    exit 0
fi

echo "OK: all $n entries are well formed and carry a valid Ed25519 and a valid SLH-DSA signature (head_seq $n)"
