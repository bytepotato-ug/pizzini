#!/usr/bin/env bash
# Self-test of scripts/verify-transparency-log.sh against the shared vector
# file scripts/testvectors/transparency-log-v2.json (throwaway keys, one log
# per case) and against the real log. Every case must give the same code and
# line number as the other implementations, and for valid logs the same state
# (active builds, revoked hashes, retirement, head) and the same verdict per
# reported hash. The anchor options and the usage errors are tested here too.
#
# Usage: scripts/verify-transparency-log.test.sh
# Needs OpenSSL 3.5 or later and jq. Run it with bash 3.2 or GNU bash.

set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHECK="$ROOT/scripts/verify-transparency-log.sh"
VECTORS="$ROOT/scripts/testvectors/transparency-log-v2.json"

for tool in jq openssl; do
    command -v "$tool" >/dev/null 2>&1 || { echo "error: $tool not found" >&2; exit 2; }
done

W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT

pass=0
failed=0

note_fail() {
    echo "FAIL: $1" >&2
    failed=$((failed + 1))
}

# Public keys of the vector file as PEM: SPKI prefix of the algorithm plus the
# 32 raw bytes.
ED_PREFIX_HEX="302a300506032b6570032100"
SLH_PREFIX_HEX="3030300b0609608648016503040314032100"
make_pem() {
    local prefix="$1" raw_b64="$2" out="$3"
    { printf '%s' "$prefix" | xxd -r -p; printf '%s' "$raw_b64" | openssl base64 -d -A; } \
        | openssl pkey -pubin -inform DER -outform PEM > "$out"
}
make_pem "$ED_PREFIX_HEX" "$(jq -r '.keys.primary_ed' "$VECTORS")" "$W/p_ed.pem"
make_pem "$SLH_PREFIX_HEX" "$(jq -r '.keys.primary_slh' "$VECTORS")" "$W/p_slh.pem"
make_pem "$ED_PREFIX_HEX" "$(jq -r '.keys.recovery_ed' "$VECTORS")" "$W/r_ed.pem"
make_pem "$SLH_PREFIX_HEX" "$(jq -r '.keys.recovery_slh' "$VECTORS")" "$W/r_slh.pem"

# run_check <file> [pem args...]: sets RC and ERR (stderr).
run_check() {
    local f="$1"
    shift
    set +e
    "$CHECK" "$f" "$@" > "$W/out.txt" 2> "$W/err.txt"
    RC=$?
    set -e
    ERR="$(cat "$W/err.txt")"
}
KEYS=("$W/p_ed.pem" "$W/p_slh.pem" "$W/r_ed.pem" "$W/r_slh.pem")

jq -r '.cases | to_entries[] | [.key, .value.name, (.value.expect.error // "-"), (.value.expect.line // "-")] | @tsv' "$VECTORS" > "$W/cases.tsv"
while IFS=$'\t' read -r idx name want_err want_line; do
    # "-" stands for an absent field (read would merge empty tab fields).
    jq -j --argjson c "$idx" '. as $d | $d.cases[$c].log[] | ($d.lines[.] + "\n")' "$VECTORS" > "$W/case.ndjson"
    cp "$W/case.ndjson" "$W/case-$name.ndjson"
    if [[ "$want_err" != "-" ]]; then
        run_check "$W/case.ndjson" "${KEYS[@]}"
        if [[ $RC -eq 1 && "$ERR" == "FAILED: $want_err line $want_line" ]]; then
            pass=$((pass + 1))
        else
            note_fail "$name: want FAILED: $want_err line $want_line, got exit $RC '$ERR'"
        fi
    else
        # State of a valid log: head, retirement, active builds, revoked hashes.
        run_check "$W/case.ndjson" --print-state "${KEYS[@]}"
        jq -r --argjson c "$idx" '.cases[$c].expect.ok
            | ("head_seq \(.head_seq)", "head_line_sha256 \(.head_line_sha256)",
               "head_signed_at \(.head_signed_at)", "retired_after \(.retired_after // "none")",
               (.active[] | "active \(.)"), (.revoked[] | "revoked \(.)"))' "$VECTORS" > "$W/want.txt"
        jq -r --argjson c "$idx" '.cases[$c].expect.ok.active_relay[]' "$VECTORS" > "$W/want-relay.txt"
        awk '$1 == "active" { print "active " $2; next } { print }' "$W/out.txt" > "$W/got.txt"
        awk '$1 == "active" && $3 == "pizzini-relay" { print $2 }' "$W/out.txt" > "$W/got-relay.txt"
        if [[ $RC -eq 0 ]] && cmp -s "$W/want.txt" "$W/got.txt" && cmp -s "$W/want-relay.txt" "$W/got-relay.txt"; then
            pass=$((pass + 1))
        else
            note_fail "$name: state differs (exit $RC '$ERR')$(diff "$W/want.txt" "$W/got.txt" | head -n 6)"
        fi
    fi
done < "$W/cases.tsv"

# --print-active: all kinds, or one kind with --name.
run_check "$W/case-ok_review_contact_build.ndjson" --print-active "${KEYS[@]}"
if [[ $RC -eq 0 && "$(wc -l < "$W/out.txt" | tr -d ' ')" == "11" ]]; then pass=$((pass + 1)); else note_fail "--print-active: exit $RC"; fi
run_check "$W/case-ok_review_contact_build.ndjson" --print-active --name pizzini-review-contact "${KEYS[@]}"
if [[ $RC -eq 0 && "$(cat "$W/out.txt")" == "$(jq -r '.gate_verdicts[] | select(.binary == "pizzini-review-contact" and .expect == "verified") | .hash' "$VECTORS")" ]]; then
    pass=$((pass + 1))
else
    note_fail "--print-active --name: exit $RC"
fi

# Verdicts: --check-hash maps verified, revoked, unknown and a failing log to
# exit 0, 4, 5 and 1.
verdict_rc() {
    case "$1" in
        verified) echo 0 ;;
        unverifiable) echo 1 ;;
        revoked) echo 4 ;;
        mismatch) echo 5 ;;
        *) echo "-" ;;
    esac
}
check_verdict() { # label case hash binary verdict
    local want
    want="$(verdict_rc "$5")"
    if [[ "$want" == "-" ]]; then return 0; fi
    run_check "$W/case-$2.ndjson" --check-hash "$3" --name "$4" "${KEYS[@]}"
    if [[ $RC -eq "$want" ]]; then
        if [[ $RC -eq 4 || $RC -eq 5 ]] && [[ "$ERR" != refusing:* ]]; then
            note_fail "$1: exit $RC without the refusing message: '$ERR'"
        else
            pass=$((pass + 1))
        fi
    else
        note_fail "$1: want exit $want ($5), got $RC '$ERR'"
    fi
}
jq -r '.verdicts[] | select(.case != null) | [.case, .hash, .expect] | @tsv' "$VECTORS" > "$W/verdicts.tsv"
while IFS=$'\t' read -r vcase vhash vexpect; do
    check_verdict "verdict $vcase $vexpect" "$vcase" "$vhash" pizzini-relay "$vexpect"
done < "$W/verdicts.tsv"
jq -r '.gate_verdicts[] | [.case, .hash, .binary, .expect] | @tsv' "$VECTORS" > "$W/gate.tsv"
while IFS=$'\t' read -r vcase vhash vbin vexpect; do
    check_verdict "gate $vcase $vbin $vexpect" "$vcase" "$vhash" "$vbin" "$vexpect"
done < "$W/gate.tsv"

# Anchor: pins of the four keys and the head, in a file outside the repository.
fingerprint() { openssl pkey -pubin -in "$1" -outform DER | openssl dgst -sha256 | awk '{print $NF}'; }
head_hash() { sed -n "${2}p" "$1" | tr -d '\n' | openssl dgst -sha256 | awk '{print $NF}'; }
write_anchor() { # file head_seq head_hash [with-recovery]
    {
        echo "# test anchor"
        echo "ED_PUB_DER_SHA256=$(fingerprint "$W/p_ed.pem")"
        echo "SLH_PUB_DER_SHA256=$(fingerprint "$W/p_slh.pem")"
        if [[ "${4:-0}" == "1" ]]; then
            echo "REC_ED_PUB_DER_SHA256=$(fingerprint "$W/r_ed.pem")"
            echo "REC_SLH_PUB_DER_SHA256=$(fingerprint "$W/r_slh.pem")"
        fi
        echo "ALLOWED_SIGNERS=/nonexistent/allowed_signers"
        echo "LOG_HEAD_SEQ=$2"
        echo "LOG_HEAD_LINE_SHA256=$3"
    } > "$1"
}
expect_rc() { # label want-rc [stderr-prefix]
    if [[ $RC -eq $2 && ( -z "${3:-}" || "$ERR" == "$3"* ) ]]; then
        pass=$((pass + 1))
    else
        note_fail "$1: want exit $2, got $RC '$ERR'"
    fi
}
CUT="$W/case-ok_retire_cut.ndjson"
write_anchor "$W/anchor.env" 10 "$(head_hash "$CUT" 10)" 1
run_check "$CUT" --anchor "$W/anchor.env" "${KEYS[@]}"
expect_rc "anchor ok with recovery pins" 0
run_check "$W/case-ok_base10.ndjson" --anchor "$W/anchor.env" "$W/p_ed.pem" "$W/p_slh.pem"
expect_rc "anchor with recovery pins, files absent" 3 "ANCHOR VIOLATED"
write_anchor "$W/anchor.env" 10 "$(head_hash "$CUT" 10)" 0
run_check "$CUT" --anchor "$W/anchor.env" "${KEYS[@]}"
expect_rc "recovery files present but not pinned" 3 "ANCHOR VIOLATED"
run_check "$CUT" --anchor "$W/anchor.env" "$W/p_ed.pem" "$W/p_slh.pem"
expect_rc "anchor without recovery files, log needs them" 1 "FAILED: bad_signature line 13"
write_anchor "$W/anchor.env" 15 "$(head_hash "$CUT" 15)" 1
run_check "$CUT" --anchor "$W/anchor.env" --check-hash "$(jq -r '.gate_verdicts[0].hash' "$VECTORS")" "${KEYS[@]}"
expect_rc "anchor with check-hash (unknown hash, valid anchor)" 5 "refusing"
# A key swapped in the repository.
cp "$W/r_ed.pem" "$W/swapped.pem"
run_check "$CUT" --anchor "$W/anchor.env" "$W/swapped.pem" "$W/p_slh.pem" "$W/r_ed.pem" "$W/r_slh.pem"
expect_rc "primary key differs from the pin" 3 "ANCHOR VIOLATED"
# The log cut back behind the pinned head (a revocation line dropped).
write_anchor "$W/anchor.env" 12 "$(head_hash "$W/case-ok_revoke.ndjson" 12)"
run_check "$W/case-ok_build11.ndjson" --anchor "$W/anchor.env" "${KEYS[@]}"
expect_rc "log cut back behind the pinned head" 3 "ANCHOR VIOLATED"
run_check "$W/case-ok_revoke.ndjson" --anchor "$W/anchor.env" "$W/p_ed.pem" "$W/p_slh.pem"
expect_rc "log at the pinned head" 0
# The pinned line was replaced by another one.
write_anchor "$W/anchor.env" 11 "$(head_hash "$W/case-ok_revoke.ndjson" 12)"
run_check "$W/case-ok_revoke.ndjson" --anchor "$W/anchor.env" "${KEYS[@]}"
expect_rc "line at the pinned seq has another hash" 3 "ANCHOR VIOLATED"
# Missing, incomplete and malformed anchors.
run_check "$W/case-ok_base10.ndjson" --anchor "$W/no-such-anchor.env" "${KEYS[@]}"
expect_rc "anchor file missing" 3 "ANCHOR VIOLATED"
grep -v '^ED_PUB_DER' "$W/anchor.env" > "$W/anchor-incomplete.env"
run_check "$W/case-ok_base10.ndjson" --anchor "$W/anchor-incomplete.env" "${KEYS[@]}"
expect_rc "anchor without primary pin" 3 "ANCHOR VIOLATED"
sed 's/^LOG_HEAD_SEQ=.*/LOG_HEAD_SEQ=nine/' "$W/anchor.env" > "$W/anchor-bad.env"
run_check "$W/case-ok_base10.ndjson" --anchor "$W/anchor-bad.env" "${KEYS[@]}"
expect_rc "anchor with a malformed head" 3 "ANCHOR VIOLATED"
# An anchor inside the repository proves nothing: a copy of the script in a
# fake repository root must refuse an anchor that lies below it.
mkdir -p "$W/fakerepo/scripts"
cp "$CHECK" "$W/fakerepo/scripts/verify-transparency-log.sh"
write_anchor "$W/fakerepo/anchor.env" 10 "$(head_hash "$W/case-ok_base10.ndjson" 10)"
set +e
"$W/fakerepo/scripts/verify-transparency-log.sh" --anchor "$W/fakerepo/anchor.env" "$W/case-ok_base10.ndjson" "${KEYS[@]}" > /dev/null 2> "$W/err.txt"
RC=$?
set -e
ERR="$(cat "$W/err.txt")"
expect_rc "anchor inside the repository" 3 "ANCHOR VIOLATED"

# Usage errors are exit 2, never a verdict.
run_check "$W/case-ok_base10.ndjson" --check-hash nothex "${KEYS[@]}"
expect_rc "bad hash argument" 2
run_check "$W/case-ok_base10.ndjson" --no-such-option "${KEYS[@]}"
expect_rc "unknown option" 2
run_check "$W/case-ok_base10.ndjson" --check-hash "$(printf '%064d' 0)" --name pizzini-bogus "${KEYS[@]}"
expect_rc "unknown binary name" 2

# The real log with the real pins, called the way ci.yml and web/build.mjs do.
set +e
"$CHECK" > "$W/real.txt" 2> "$W/real.err"
RC=$?
set -e
if [[ $RC -eq 0 ]] && grep -q 'OK: all 10 entries .*(head_seq 10)$' "$W/real.txt"; then
    pass=$((pass + 1))
else
    note_fail "real log: exit $RC '$(cat "$W/real.err")'"
fi

# Extra cases built from ok_base10.
jq -j '. as $d | ($d.cases[] | select(.name == "ok_base10") | .log[]) | ($d.lines[.] + "\n")' "$VECTORS" > "$W/base10.ndjson"

# No final LF is accepted (a lone empty tail is dropped).
printf '%s' "$(cat "$W/base10.ndjson")" > "$W/nolf.ndjson"
run_check "$W/nolf.ndjson" "${KEYS[@]}"
if [[ $RC -eq 0 ]]; then pass=$((pass + 1)); else note_fail "no final LF: exit $RC '$ERR'"; fi

# A second empty line at the end is a blank line, not a tail.
{ cat "$W/base10.ndjson"; printf '\n'; } > "$W/blank-tail.ndjson"
run_check "$W/blank-tail.ndjson" "${KEYS[@]}"
if [[ $RC -eq 1 && "$ERR" == "FAILED: bad_shape line 11" ]]; then pass=$((pass + 1)); else note_fail "blank tail: exit $RC '$ERR'"; fi

# A NUL byte inside a line is rejected on that line.
{ head -n 2 "$W/base10.ndjson"; printf 'x\0y\n'; tail -n +4 "$W/base10.ndjson"; } > "$W/nul.ndjson"
run_check "$W/nul.ndjson" "${KEYS[@]}"
if [[ $RC -eq 1 && "$ERR" == "FAILED: bad_shape line 3" ]]; then pass=$((pass + 1)); else note_fail "NUL byte: exit $RC '$ERR'"; fi

# The recovery pair is optional while no line names the recovery signer.
run_check "$W/base10.ndjson" "$W/p_ed.pem" "$W/p_slh.pem"
if [[ $RC -eq 0 ]]; then pass=$((pass + 1)); else note_fail "base10 without recovery pair: exit $RC '$ERR'"; fi

# A missing file is a tool error (exit 2), not a log error.
run_check "$W/does-not-exist.ndjson" "${KEYS[@]}"
if [[ $RC -eq 2 ]]; then pass=$((pass + 1)); else note_fail "missing log: exit $RC '$ERR'"; fi

echo "verify-transparency-log.test.sh: $pass passed, $failed failed"
[[ $failed -eq 0 ]]
