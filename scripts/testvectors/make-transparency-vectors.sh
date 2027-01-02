#!/usr/bin/env bash
# Generate the shared test vectors for the transparency log v2 line grammar.
#
# Usage:
#   scripts/testvectors/make-transparency-vectors.sh [output.json]
#
# Default output: scripts/testvectors/transparency-log-v2.json next to this
# script. The Rust, Swift and shell verifiers all read that one file and must
# return the same error code and the same line number for every case.
#
# The script creates four throwaway key pairs (Ed25519 and SLH-DSA-SHA2-128s,
# each as "primary" and "recovery"), signs the valid lines with them under the
# rule of the log (signing input: entry text, LF, signed_at; SLH-DSA context
# string "pizzini-transparency-log-v1"), writes the raw public keys, the lines
# and the cases into the JSON file and deletes the private keys when it exits.
# It commits nothing and never touches the real operator keys.
#
# File layout:
#   keys   raw public keys (32 bytes each, Base64)
#   lines  line id -> line text without the trailing LF
#   cases  name, log (line ids in file order; one id may repeat) and expect
#
# The log file of a case is every listed line followed by one LF. An "ok"
# expectation lists the sorted hashes of the active builds, the revoked
# hashes, the head sequence number, the raw hash of the last line and its
# signed_at, plus the retirement point (null when none). An "error"
# expectation carries the code and the 1-based line number (0 for errors about
# the whole file). The "verdicts" list gives, per case and hash a relay
# reports, the verdict an app must reach (verified, revoked, mismatch,
# unverifiable, notEvaluated); "gate_verdicts" does the same per binary kind
# for the deploy gate.
#
# Lines that fail only because of their grammar carry the signatures of a
# valid line: the grammar check comes first and must reject them before any
# signature is looked at.
#
# Self checks before the file is accepted: every line meant to be validly
# signed verifies with openssl against the raw keys read back from the output,
# every line meant to carry a bad signature fails exactly where intended, the
# chain verifies with scripts/verify-transparency-log.sh (which matches every
# line against the fixed grammar), the canonical entries of the design reproduce the
# stated SHA-256 values of their signing text, and the real log and the pinned
# operator keys match the known values. Needs OpenSSL 3.5 or later and jq.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="${1:-$HERE/transparency-log-v2.json}"
CTX="pizzini-transparency-log-v1"

MAX_LINE_BYTES=16384
MAX_LINES=360
MAX_LOG_BYTES=5242880

REAL_LINE10_HASH="099729e5fecb141cbffd47d051c0d249d8067bdfe1369452fcd04f99379a08ac"
# The prev value of the first canonical example entry of the design (it was the hash of
# line 9 of the real log when the example was written). It only feeds the signing text hash
# below, so it stays as it is and does not follow the number of legacy lines.
EXAMPLE_PREV_HASH="90425818399b82c28155ad15979235019da0cf9c78e980696f08ab978a241ddf"
REAL_ED_PIN="QlHwZ2S6RoU2B4J7ucPYAZueCIbiJaFZsyVawnhylpg="
REAL_SLH_PIN="NH/CXOKZsf1k2y7IAeyKmk5u/Q67J+UefjwqIqLzj1k="

fail() { echo "error: $*" >&2; exit 1; }

command -v jq >/dev/null || fail "jq is required"
if ! openssl list -signature-algorithms 2>/dev/null | grep -q 'SLH-DSA-SHA2-128s'; then
    fail "this openssl ($(openssl version)) has no SLH-DSA; need OpenSSL 3.5 or later"
fi

umask 077
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
mkdir "$W/lines" "$W/hash" "$W/at" "$W/bin"
: > "$W/cases.ndjson"
: > "$W/verdicts.ndjson"
: > "$W/gate.ndjson"

sha256hex() {
    if command -v sha256sum >/dev/null; then
        sha256sum | cut -d' ' -f1
    else
        shasum -a 256 | cut -d' ' -f1
    fi
}
b64() { openssl base64 -A -in "$1"; }
repeat_char() { head -c "$2" /dev/zero | tr '\0' "$1"; }

# --- keys -------------------------------------------------------------------

for who in primary recovery; do
    openssl genpkey -algorithm ED25519 -out "$W/${who}_ed.pem" 2>/dev/null
    openssl genpkey -algorithm SLH-DSA-SHA2-128s -out "$W/${who}_slh.pem" 2>/dev/null
    for alg in ed slh; do
        openssl pkey -in "$W/${who}_${alg}.pem" -pubout -outform DER -out "$W/${who}_${alg}.der"
        size="$(wc -c < "$W/${who}_${alg}.der" | tr -d ' ')"
        # Both public keys are 32 raw bytes at the end of the SPKI structure.
        tail -c 32 "$W/${who}_${alg}.der" > "$W/${who}_${alg}.raw"
        head -c $((size - 32)) "$W/${who}_${alg}.der" > "$W/${alg}.spki-prefix"
    done
done

# --- real operator keys: check the raw-key extraction against the pins -------

if [[ -f "$ROOT/operator-key.pub.pem" && -f "$ROOT/operator-key-slh-dsa.pub.pem" ]]; then
    for pair in "ed:operator-key.pub.pem:$REAL_ED_PIN" "slh:operator-key-slh-dsa.pub.pem:$REAL_SLH_PIN"; do
        IFS=: read -r alg file pin <<<"$pair"
        openssl pkey -pubin -in "$ROOT/$file" -outform DER | tail -c 32 > "$W/real.raw"
        [[ "$(b64 "$W/real.raw")" == "$pin" ]] || fail "raw key of $file does not match its pin"
    done
else
    echo "note: operator public keys not found, pin check skipped" >&2
fi

# --- building blocks ----------------------------------------------------------

legacy_entry() { printf '{"binary_sha256":"%s","binary_size":%s,"git_sha":"%s"}' "$1" "$2" "$3"; }
build_entry() { # binary sha size git pins prev seq signer
    printf '{"binary":"%s","binary_sha256":"%s","binary_size":%s,"git_sha":"%s","kind":"build","pins_sha256":"%s","prev":"%s","seq":%s,"signer":"%s"}' "$@"
}
revoke_entry() { # prev reason revokes-json-list seq signer
    printf '{"kind":"revoke","prev":"%s","reason":"%s","revokes":[%s],"seq":%s,"signer":"%s"}' "$@"
}
retire_entry() { # last_good prev reason seq
    printf '{"kind":"retire","last_good_seq":%s,"prev":"%s","reason":"%s","seq":%s,"signer":"recovery"}' "$@"
}
quoted_list() { local out="" h; for h in "$@"; do out="${out:+$out,}\"$h\""; done; printf '%s' "$out"; }

# sign_line <primary|recovery> <entry> <signed_at> -> line text
sign_line() {
    local who="$1" entry="$2" at="$3" ed slh
    printf '%s\n%s' "$entry" "$at" > "$W/msg"
    openssl pkeyutl -sign -rawin -inkey "$W/${who}_ed.pem" -in "$W/msg" -out "$W/ed.sig"
    openssl pkeyutl -sign -rawin -inkey "$W/${who}_slh.pem" -in "$W/msg" -out "$W/slh.sig" \
        -pkeyopt "context-string:$CTX"
    ed="$(b64 "$W/ed.sig")"
    slh="$(b64 "$W/slh.sig")"
    [[ ${#ed} -eq 88 && "${ed: -2}" == "==" ]] || fail "unexpected Ed25519 signature length ${#ed}"
    [[ ${#slh} -eq 10476 && "${slh: -1}" == "=" ]] || fail "unexpected SLH-DSA signature length ${#slh}"
    printf '{"entry":%s,"signed_at":"%s","sig_b64":"%s","sig_slh_dsa_b64":"%s"}' "$entry" "$at" "$ed" "$slh"
}

# put <id> <line> [hash] [signed_at] [binary]: store a line and, for lines
# that take part in a state, the binary hash, signed_at and binary kind (default
# pizzini-relay) for the expectations.
put() {
    printf '%s' "$2" > "$W/lines/$1"
    [[ -n "${3:-}" ]] && printf '%s' "$3" > "$W/hash/$1"
    [[ -n "${4:-}" ]] && printf '%s' "$4" > "$W/at/$1"
    [[ -n "${5:-}" ]] && printf '%s' "$5" > "$W/bin/$1"
    return 0
}
line_of() { cat "$W/lines/$1"; }
raw_hash() { printf '%s' "$(line_of "$1")" | sha256hex; }
ed_part() { local s="${1#*\"sig_b64\":\"}"; printf '%s' "${s%%\"*}"; }
slh_part() { local s="${1#*\"sig_slh_dsa_b64\":\"}"; printf '%s' "${s%%\"*}"; }
replace_once() { # text from to
    [[ "$1" == *"$2"* ]] || fail "pattern not found for mutation: $2"
    # Prefix and suffix cuts instead of ${1/pat/rep}: the quoting of the
    # replacement part differs between bash 3.2 and newer versions.
    printf '%s%s%s' "${1%%"$2"*}" "$3" "${1#*"$2"}"
}

add_case() { # name expect-json id...
    local name="$1" expect="$2"
    shift 2
    local ids
    ids="[]"
    if [[ $# -gt 0 ]]; then ids="$(printf '%s\n' "$@" | jq -R . | jq -sc .)"; fi
    jq -nc --arg name "$name" --argjson log "$ids" --argjson expect "$expect" \
        '{name:$name,log:$log,expect:$expect}' >> "$W/cases.ndjson"
}
err_expect() { jq -nc --arg c "$1" --argjson l "$2" '{error:$c,line:$l}'; }
# ok_expect <last-id> <head_seq> <retired_after|null> "<active ids>" "<revoked hashes>"
# Written by hand per case, so the shell, Rust and Swift evaluators are checked
# against an expectation that none of them computed. "active" lists the hashes
# of all active builds (built and not revoked), "active_relay" those of the
# binary kind pizzini-relay (legacy lines count as pizzini-relay), the kind the
# apps look at.
ok_expect() {
    local last="$1" n="$2" retired="$3" id hashes="" relay=""
    for id in $4; do
        hashes="$hashes$(cat "$W/hash/$id")"$'\n'
        if [[ ! -f "$W/bin/$id" || "$(cat "$W/bin/$id")" == "pizzini-relay" ]]; then
            relay="$relay$(cat "$W/hash/$id")"$'\n'
        fi
    done
    jq -nc --argjson seq "$n" --argjson retired "$retired" \
        --arg head "$(raw_hash "$last")" --arg at "$(cat "$W/at/$last")" \
        --arg act "$hashes" --arg rel "$relay" --arg rev "${5:-}" '
        def lst: split("\n") | map(select(length>0)) | sort;
        {ok:{head_seq:$seq,active:($act|lst),active_relay:($rel|lst),
             revoked:($rev|gsub(" ";"\n")|lst),retired_after:$retired,
             head_line_sha256:$head,head_signed_at:$at}}'
}
add_verdict() { # case-or-"" hash verdict (relay builds, as the apps see them)
    jq -nc --arg c "$1" --arg h "$2" --arg v "$3" \
        '{case:(if $c == "" then null else $c end),hash:(if $h == "" then null else $h end),expect:$v}' >> "$W/verdicts.ndjson"
}
add_gate_verdict() { # case hash binary verdict (shell gate, any binary kind)
    jq -nc --arg c "$1" --arg h "$2" --arg b "$3" --arg v "$4" \
        '{case:$c,hash:$h,binary:$b,expect:$v}' >> "$W/gate.ndjson"
}

# --- canonical entries of the design reproduce their stated hashes -----------

check_festwert() { # name entry signed_at expected-sha256
    local got
    got="$(printf '%s\n%s' "$2" "$3" | sha256hex)"
    [[ "$got" == "$4" ]] || fail "canonical $1 entry: signing text hash $got, expected $4"
}
H1="$(repeat_char 1 64)"; H2="$(repeat_char 2 40)"; H3="$(repeat_char 3 64)"; H4="$(repeat_char 4 64)"
check_festwert build "$(build_entry pizzini-relay "$H1" 4700000 "$H2" "$H3" "$EXAMPLE_PREV_HASH" 10 primary)" \
    2026-12-16T12:00:00Z 41882af5132cc6800590295b8aef4a8397bc280a6247ade64cd66a96b9c10547
check_festwert revoke "$(revoke_entry "$H1" "superseded by seq 10" "$(quoted_list "$H4")" 11 primary)" \
    2026-12-16T12:05:00Z e9a231e35eaffde0659ea7e89fe3716a80b44c1daf19c2d0ea4b7aca4b0985f6
check_festwert retire "$(retire_entry 10 "$H1" "primary key lost" 12)" \
    2026-12-16T12:10:00Z 83038c06fb2f18d6294a0f1d1ecbc17169e4de1e20c5aa2516c70caad4280560

if [[ -f "$ROOT/transparency-log.ndjson" ]]; then
    real10="$(sed -n 10p "$ROOT/transparency-log.ndjson" | tr -d '\n' | sha256hex)"
    [[ "$real10" == "$REAL_LINE10_HASH" ]] || fail "line 10 of the real log hashes to $real10"
else
    echo "note: transparency-log.ndjson not found, real log check skipped" >&2
fi

# --- valid lines ----------------------------------------------------------------

BASE10=(l01 l02 l03 l04 l05 l06 l07 l08 l09 l10)
SIGNED_OK=()   # ids that must verify with both signatures
for i in 1 2 3 4 5 6 7 8 9 10; do
    id="$(printf 'l%02d' "$i")"
    hash="$(printf 'legacy-%s' "$i" | sha256hex)"
    at="$(printf '2026-05-%02dT10:00:00Z' "$i")"
    put "$id" "$(sign_line primary "$(legacy_entry "$hash" "$((3500000 + i))" "$(printf 'git-%s' "$i" | sha256hex | cut -c1-40)")" "$at")" "$hash" "$at"
    SIGNED_OK+=("$id")
done
# A legacy-shaped line with a valid signature, for use after line 10.
at="2026-05-11T10:00:00Z"
hash="$(printf 'legacy-extra' | sha256hex)"
put lx "$(sign_line primary "$(legacy_entry "$hash" 3500011 "$(printf 'git-extra' | sha256hex | cut -c1-40)")" "$at")" "$hash" "$at"
SIGNED_OK+=(lx)

H5="$(repeat_char 5 64)"; H6="$(repeat_char 6 64)"
T11="2026-12-16T12:00:00Z"
B11_ENTRY() { build_entry pizzini-relay "$H1" 4700000 "$H2" "$H3" "$(raw_hash l10)" 11 primary; }
put b11 "$(sign_line primary "$(B11_ENTRY)" "$T11")" "$H1" "$T11"
SIGNED_OK+=(b11)
put b12 "$(sign_line primary "$(build_entry pizzini-relay "$H5" 4700001 "$H2" "$H3" "$(raw_hash b11)" 12 primary)" 2026-12-16T12:05:00Z)" "$H5" 2026-12-16T12:05:00Z
put b13 "$(sign_line primary "$(build_entry pizzini-relay "$H6" 4700002 "$H2" "$H3" "$(raw_hash b12)" 13 primary)" 2026-12-16T12:10:00Z)" "$H6" 2026-12-16T12:10:00Z
SIGNED_OK+=(b12 b13)
R12_HASH="$(cat "$W/hash/l02")"
R12_ENTRY="$(revoke_entry "$(raw_hash b11)" "superseded by seq 11" "$(quoted_list "$R12_HASH")" 12 primary)"
put r12 "$(sign_line primary "$R12_ENTRY" 2026-12-16T12:05:00Z)" "" 2026-12-16T12:05:00Z
SIGNED_OK+=(r12)

# --- lines of the rule cases (chain: seq and prev follow the previous id) -----

at_n() { printf '2026-12-16T12:%02d:00Z' $((($1 - 11) * 5)); }
# chain_build <id> <signer> <prev-id> <seq> <hash> [binary]
chain_build() {
    local bin="${6:-pizzini-relay}"
    put "$1" "$(sign_line "$2" "$(build_entry "$bin" "$5" 4700000 "$H2" "$H3" "$(raw_hash "$3")" "$4" "$2")" "$(at_n "$4")")" "$5" "$(at_n "$4")" "$bin"
}
# chain_revoke <id> <signer> <prev-id> <seq> <hash>...
chain_revoke() {
    local id="$1" who="$2" prev="$3" seq="$4"
    shift 4
    put "$id" "$(sign_line "$who" "$(revoke_entry "$(raw_hash "$prev")" "revoked by test" "$(quoted_list "$@")" "$seq" "$who")" "$(at_n "$seq")")" "" "$(at_n "$seq")"
}
# chain_retire <id> <prev-id> <seq> <last_good_seq>
chain_retire() {
    put "$1" "$(sign_line recovery "$(retire_entry "$4" "$(raw_hash "$2")" "primary key lost" "$3")" "$(at_n "$3")")" "" "$(at_n "$3")"
}
L01_HASH="$(cat "$W/hash/l01")"
L02_HASH="$(cat "$W/hash/l02")"
L03_HASH="$(cat "$W/hash/l03")"
H7="$(repeat_char 7 64)"; H8="$(repeat_char 8 64)"; H9="$(repeat_char 9 64)"

chain_revoke ru11 primary l10 11 "$H7"
chain_build bu12 primary ru11 12 "$H7"
chain_revoke rr11 recovery l10 11 "$L03_HASH"
chain_build rc11 primary l10 11 "$H8" pizzini-review-contact

# Retirement: primary lines after last_good_seq 10 are cut, recovery lines stay.
chain_build c11 primary l10 11 "$H1"
chain_revoke c12 primary c11 12 "$L01_HASH"
chain_retire c13 c12 13 10
chain_build c14 recovery c13 14 "$H1"
chain_build c15 primary c14 15 "$H6"
chain_revoke k12 recovery c11 12 "$L01_HASH"
chain_retire k13 k12 13 10
chain_build k14 recovery k13 14 "$H1"
chain_build k15 primary k14 15 "$H6"

chain_build sr11 recovery l10 11 "$H1"
put rp11 "$(sign_line primary "$(replace_once "$(retire_entry 10 "$(raw_hash l10)" "primary key lost" 11)" '"signer":"recovery"' '"signer":"primary"')" "$(at_n 11)")"
chain_retire t11 l10 11 10
chain_retire t12 t11 12 10
chain_retire tl11 l10 11 9
chain_retire th11 l10 11 11
chain_build d12 primary b11 12 "$H1"
chain_build dl11 primary l10 11 "$L01_HASH"
chain_build pb12 primary t11 12 "$H6"
put pb12_bad "$(replace_once "$(line_of pb12)" '"binary_size":4700000' '"binary_size":4700001')"
SIGNED_OK+=(ru11 bu12 c11 c12 c15 k15 d12 dl11 pb12 rc11)

# --- correctly signed lines with exactly one defect of time, order or chain ----

put b11_time_regress "$(sign_line primary "$(B11_ENTRY)" 2026-05-09T09:00:00Z)"
put b11_time_format "$(sign_line primary "$(B11_ENTRY)" 2026-13-01T00:00:00Z)"
put b11_seq_gap "$(sign_line primary "$(build_entry pizzini-relay "$H1" 4700000 "$H2" "$H3" "$(raw_hash l10)" 12 primary)" "$T11")"
WRONG_PREV="$(raw_hash l10)"
WRONG_PREV="$(printf '%s' "$WRONG_PREV" | tr '0-9a-f' '1-9a-f0')"
put b11_prev_wrong "$(sign_line primary "$(build_entry pizzini-relay "$H1" 4700000 "$H2" "$H3" "$WRONG_PREV" 11 primary)" "$T11")"
SIGNED_OK+=(b11_time_regress b11_time_format b11_seq_gap b11_prev_wrong)

# --- lines that carry a deliberately bad signature ------------------------------

B11="$(line_of b11)"
put b11_sig_flipped "$(replace_once "$B11" '"binary_size":4700000' '"binary_size":4700001')"
put b11_sig_ed_only "$(replace_once "$B11" "$(slh_part "$B11")" "$(slh_part "$(line_of l10)")")"
put b11_sig_slh_only "$(replace_once "$B11" "$(ed_part "$B11")" "$(ed_part "$(line_of l10)")")"

# --- lines that fail on their grammar (they keep a signature of b11) -----------

for pair in "1e30:1e30" "1e400:1e400" "float:3.5" "negative:-1" "zero:0" "leading_zero:007" \
    "eleven_digits:12345678901" "true:true" "huge_int:99999999999999999999"; do
    put "b11_size_${pair%%:*}" "$(replace_once "$B11" '"binary_size":4700000' "\"binary_size\":${pair#*:}")"
done
swapped="$(build_entry pizzini-relay "$H1" 4700000 "$H2" "$H3" "$(raw_hash l10)" 11 primary)"
swapped="$(replace_once "$swapped" "\"git_sha\":\"$H2\"," '')"
swapped="$(replace_once "$swapped" '"binary":"pizzini-relay",' "\"binary\":\"pizzini-relay\",\"git_sha\":\"$H2\",")"
put b11_key_order "$(replace_once "$B11" "$(B11_ENTRY)" "$swapped")"
put b11_whitespace "$(replace_once "$B11" '"seq":11' '"seq": 11')"
put b11_extra_key "$(replace_once "$B11" ',"signer":"primary"}' ',"signer":"primary","x":1}')"
PREV10="$(raw_hash l10)"
put b11_upper_hex "$(replace_once "$B11" "\"prev\":\"$PREV10\"" "\"prev\":\"$(printf '%s' "$PREV10" | tr 'a-f' 'A-F')\"")"
put b11_too_long "$B11$(repeat_char x $((MAX_LINE_BYTES + 1 - ${#B11})))"
put blank ""
put l05_crlf "$(line_of l05)"$'\r'

R12="$(line_of r12)"
reason_mut() { replace_once "$R12" '"reason":"superseded by seq 11"' "\"reason\":\"$1\""; }
put r12_nonascii "$(reason_mut "caf$(printf '\xc3\xa9')")"
put r12_reason_quote "$(reason_mut 'say \"hi\"')"
HA="$(printf 'rev-a' | sha256hex)"; HB="$(printf 'rev-b' | sha256hex)"
if [[ "$HA" > "$HB" ]]; then HA="$(printf 'rev-b' | sha256hex)"; HB="$(printf 'rev-a' | sha256hex)"; fi
list_mut() { replace_once "$R12" "\"revokes\":[\"$R12_HASH\"]" "\"revokes\":[$1]"; }
put r12_revokes_unsorted "$(list_mut "\"$HB\",\"$HA\"")"
put r12_revokes_duplicate "$(list_mut "\"$HA\",\"$HA\"")"
put r12_revokes_empty "$(list_mut "")"
sorted_hashes() { local i; for i in $(seq 1 "$1"); do printf 'rev-%s' "$i" | sha256hex; done | LC_ALL=C sort; }
# shellcheck disable=SC2046 # the hashes contain no whitespace
put r12_revokes_33 "$(list_mut "$(quoted_list $(sorted_hashes 33))")"

# --- fillers for the file size and line count limits ---------------------------

base_bytes=0
for id in "${BASE10[@]}"; do base_bytes=$((base_bytes + $(wc -c < "$W/lines/$id") + 1)); done
rest=$((MAX_LOG_BYTES + 1 - base_bytes))
full_count=$(((rest - 2) / (MAX_LINE_BYTES)))
last_len=$((rest - 1 - MAX_LINE_BYTES * full_count))
put pad_full "$(repeat_char x $((MAX_LINE_BYTES - 1)))"
put pad_last "$(repeat_char x "$last_len")"

# --- cases -------------------------------------------------------------------------

ALL10="l01 l02 l03 l04 l05 l06 l07 l08 l09 l10"
add_case ok_base10 "$(ok_expect l10 10 null "$ALL10" "")" "${BASE10[@]}"
add_case ok_build11 "$(ok_expect b11 11 null "$ALL10 b11" "")" "${BASE10[@]}" b11
add_case ok_revoke "$(ok_expect r12 12 null "l01 l03 l04 l05 l06 l07 l08 l09 l10 b11" "$L02_HASH")" "${BASE10[@]}" b11 r12
add_case ok_revoke_unknown_then_build "$(ok_expect bu12 12 null "$ALL10" "$H7")" "${BASE10[@]}" ru11 bu12
add_case ok_recovery_revoke_no_retire "$(ok_expect rr11 11 null "l01 l02 l04 l05 l06 l07 l08 l09 l10" "$L03_HASH")" "${BASE10[@]}" rr11
add_case ok_review_contact_build "$(ok_expect rc11 11 null "$ALL10 rc11" "")" "${BASE10[@]}" rc11
add_case ok_retire_cut "$(ok_expect c15 15 10 "$ALL10 c14" "")" "${BASE10[@]}" c11 c12 c13 c14 c15
add_case ok_retire_keeps_recovery_lines "$(ok_expect k15 15 10 "l02 l03 l04 l05 l06 l07 l08 l09 l10 k14" "$L01_HASH")" "${BASE10[@]}" c11 k12 k13 k14 k15

add_case err_empty "$(err_expect empty 0)"
fillers=()
for _ in $(seq 1 "$full_count"); do fillers+=(pad_full); done
add_case err_too_large "$(err_expect too_large 0)" "${BASE10[@]}" "${fillers[@]}" pad_last
many=()
for _ in $(seq 1 $((MAX_LINES + 1 - 10))); do many+=(l10); done
add_case err_too_many_lines "$(err_expect too_many_lines 0)" "${BASE10[@]}" "${many[@]}"
add_case err_line_too_long "$(err_expect bad_shape 11)" "${BASE10[@]}" b11_too_long

for name in 1e30 1e400 float negative zero leading_zero eleven_digits true huge_int; do
    add_case "shape_binary_size_$name" "$(err_expect bad_shape 11)" "${BASE10[@]}" "b11_size_$name"
done
add_case shape_key_order "$(err_expect bad_shape 11)" "${BASE10[@]}" b11_key_order
add_case shape_whitespace "$(err_expect bad_shape 11)" "${BASE10[@]}" b11_whitespace
add_case shape_extra_key "$(err_expect bad_shape 11)" "${BASE10[@]}" b11_extra_key
add_case shape_upper_hex "$(err_expect bad_shape 11)" "${BASE10[@]}" b11_upper_hex
add_case shape_nonascii "$(err_expect bad_shape 12)" "${BASE10[@]}" b11 r12_nonascii
add_case shape_reason_quote "$(err_expect bad_shape 12)" "${BASE10[@]}" b11 r12_reason_quote
for name in unsorted duplicate empty 33; do
    add_case "shape_revokes_$name" "$(err_expect bad_shape 12)" "${BASE10[@]}" b11 "r12_revokes_$name"
done
add_case shape_legacy_after_10 "$(err_expect bad_shape 11)" "${BASE10[@]}" lx
add_case shape_v2_in_first10 "$(err_expect bad_shape 5)" l01 l02 l03 l04 b11
add_case shape_blank_line "$(err_expect bad_shape 5)" l01 l02 l03 l04 blank l05 l06 l07 l08 l09 l10
add_case shape_crlf "$(err_expect bad_shape 5)" l01 l02 l03 l04 l05_crlf l06 l07 l08 l09 l10

add_case err_time_regress "$(err_expect bad_time 11)" "${BASE10[@]}" b11_time_regress
add_case err_time_format "$(err_expect bad_time 11)" "${BASE10[@]}" b11_time_format
add_case err_seq_gap "$(err_expect bad_seq 11)" "${BASE10[@]}" b11_seq_gap
add_case err_prev_wrong "$(err_expect bad_prev 11)" "${BASE10[@]}" b11_prev_wrong
add_case err_prev_line_removed "$(err_expect bad_seq 12)" "${BASE10[@]}" b11 b13
add_case err_signature_flipped "$(err_expect bad_signature 11)" "${BASE10[@]}" b11_sig_flipped
add_case err_signer_recovery_build_before_retire "$(err_expect bad_rule 11)" "${BASE10[@]}" sr11
add_case err_retire_primary "$(err_expect bad_shape 11)" "${BASE10[@]}" rp11
add_case err_retire_twice "$(err_expect bad_rule 12)" "${BASE10[@]}" t11 t12
add_case err_retire_last_good_low "$(err_expect bad_rule 11)" "${BASE10[@]}" tl11
add_case err_retire_last_good_high "$(err_expect bad_rule 11)" "${BASE10[@]}" th11
add_case err_duplicate_build "$(err_expect bad_rule 12)" "${BASE10[@]}" b11 d12
add_case err_duplicate_build_legacy "$(err_expect bad_rule 11)" "${BASE10[@]}" dl11
add_case err_primary_signature_after_retire_bad "$(err_expect bad_signature 12)" "${BASE10[@]}" t11 pb12_bad
add_case err_signature_ed_only "$(err_expect bad_signature 11)" "${BASE10[@]}" b11_sig_ed_only
add_case err_signature_slh_only "$(err_expect bad_signature 11)" "${BASE10[@]}" b11_sig_slh_only

# --- verdict vectors (design 10.4): hash a relay reports -> verdict ------------

L10_HASH="$(cat "$W/hash/l10")"
B11_HASH="$(cat "$W/hash/b11")"
add_verdict ok_base10 "$L10_HASH" verified
add_verdict ok_base10 "$L01_HASH" verified
add_verdict ok_base10 "$H9" mismatch
add_verdict ok_build11 "$B11_HASH" verified
add_verdict ok_revoke "$L02_HASH" revoked
add_verdict ok_revoke "$B11_HASH" verified
add_verdict ok_revoke_unknown_then_build "$H7" revoked
add_verdict ok_recovery_revoke_no_retire "$L03_HASH" revoked
add_verdict ok_review_contact_build "$H8" mismatch
add_verdict ok_retire_cut "$L01_HASH" verified
add_verdict ok_retire_cut "$H1" verified
add_verdict ok_retire_cut "$H6" mismatch
add_verdict ok_retire_keeps_recovery_lines "$L01_HASH" revoked
add_verdict err_signature_flipped "$L01_HASH" unverifiable
add_verdict err_retire_twice "$L01_HASH" unverifiable
add_verdict "" "" notEvaluated
# The shell gate also asks per binary kind (deploy scripts).
add_gate_verdict ok_review_contact_build "$H8" pizzini-review-contact verified
add_gate_verdict ok_review_contact_build "$H8" pizzini-relay mismatch
add_gate_verdict ok_review_contact_build "$H8" pizzini-review-probe mismatch
add_gate_verdict ok_base10 "$L10_HASH" pizzini-review-contact mismatch
add_gate_verdict ok_revoke "$L02_HASH" pizzini-review-contact revoked

# --- assemble the output -----------------------------------------------------------

for f in "$W"/lines/*; do
    jq -n --arg id "${f##*/}" --rawfile v "$f" '{($id):$v}'
done | jq -s 'add' > "$W/lines.json"

jq -n \
    --arg ped "$(b64 "$W/primary_ed.raw")" --arg pslh "$(b64 "$W/primary_slh.raw")" \
    --arg red "$(b64 "$W/recovery_ed.raw")" --arg rslh "$(b64 "$W/recovery_slh.raw")" \
    --slurpfile lines "$W/lines.json" --slurpfile cases "$W/cases.ndjson" \
    --slurpfile verdicts "$W/verdicts.ndjson" --slurpfile gate "$W/gate.ndjson" '
    {format: "log file = every listed line followed by one LF; ok.active holds the sorted binary_sha256 of the active builds (built and not revoked, any binary kind), ok.active_relay those of kind pizzini-relay, ok.revoked the sorted revoked hashes (also never-built ones), ok.retired_after the last_good_seq or null; verdicts: the verdict an app gives for the hash a relay reports, evaluated on the named case (case null: the relay gave no answer); gate_verdicts: the same per binary kind for the deploy gate; error.line is 1-based, 0 for whole-file errors; throwaway keys, generated by scripts/testvectors/make-transparency-vectors.sh",
     keys: {primary_ed:$ped, primary_slh:$pslh, recovery_ed:$red, recovery_slh:$rslh},
     lines: $lines[0],
     cases: $cases,
     verdicts: $verdicts,
     gate_verdicts: $gate}' > "$W/out.json"

# --- self checks on the assembled file ---------------------------------------------

rebuild_pub() { # alg raw-b64 -> DER file path
    { cat "$W/$1.spki-prefix"; printf '%s' "$2" | openssl base64 -d -A; } > "$W/rebuilt.$1.$3.der"
    printf '%s' "$W/rebuilt.$1.$3.der"
}
ED_PUB="$(rebuild_pub ed "$(jq -r .keys.primary_ed "$W/out.json")" p)"
SLH_PUB="$(rebuild_pub slh "$(jq -r .keys.primary_slh "$W/out.json")" p)"

verify_parts() { # id -> prints "<ed> <slh>" as ok/FAIL
    local line rest entry after at ed slh res_ed res_slh
    line="$(jq -j --arg id "$1" '.lines[$id]' "$W/out.json")"
    rest="${line#'{"entry":'}"
    entry="${rest%%,\"signed_at\":\"*}"
    after="${rest#*,\"signed_at\":\"}"
    at="${after%%\"*}"
    printf '%s\n%s' "$entry" "$at" > "$W/vmsg"
    ed="$(ed_part "$line")"; slh="$(slh_part "$line")"
    printf '%s' "$ed" | openssl base64 -d -A > "$W/v.ed"
    printf '%s' "$slh" | openssl base64 -d -A > "$W/v.slh"
    res_ed=FAIL; res_slh=FAIL
    openssl pkeyutl -verify -pubin -keyform DER -inkey "$ED_PUB" -rawin -in "$W/vmsg" -sigfile "$W/v.ed" >/dev/null 2>&1 && res_ed=ok
    openssl pkeyutl -verify -pubin -keyform DER -inkey "$SLH_PUB" -rawin -in "$W/vmsg" -sigfile "$W/v.slh" \
        -pkeyopt "context-string:$CTX" >/dev/null 2>&1 && res_slh=ok
    printf '%s %s' "$res_ed" "$res_slh"
}
expect_parts() { # id expected
    local got
    got="$(verify_parts "$1")"
    [[ "$got" == "$2" ]] || fail "signature self check for line $1: got '$got', expected '$2'"
}
for id in "${SIGNED_OK[@]}"; do expect_parts "$id" "ok ok"; done
expect_parts b11_sig_flipped "FAIL FAIL"
expect_parts b11_sig_ed_only "ok FAIL"
expect_parts b11_sig_slh_only "FAIL ok"
# The grammar-failure lines keep the signature of b11, whose entry they changed.
expect_parts b11_size_1e30 "FAIL FAIL"

# The chain (legacy, build) verifies with the repository's own verifier, which
# matches every line against the fixed grammar: proves the lines are canonical.
if [[ -x "$ROOT/scripts/verify-transparency-log.sh" ]]; then
    for id in "${BASE10[@]}" b11 b12 b13; do jq -j --arg id "$id" '.lines[$id], "\n"' "$W/out.json"; done > "$W/chain.ndjson"
    openssl pkey -pubin -in "$ED_PUB" -inform DER -outform PEM -out "$W/primary_ed.pub.pem"
    openssl pkey -pubin -in "$SLH_PUB" -inform DER -outform PEM -out "$W/primary_slh.pub.pem"
    "$ROOT/scripts/verify-transparency-log.sh" "$W/chain.ndjson" "$W/primary_ed.pub.pem" "$W/primary_slh.pub.pem" >/dev/null \
        || fail "scripts/verify-transparency-log.sh rejects the generated chain"
fi

# Every case that lists lines must respect the limits it does not test.
jq -e --argjson ml "$MAX_LINE_BYTES" '
    .lines as $L | [.cases[] | select(.name != "err_line_too_long" and .name != "err_too_large"
        and .name != "shape_blank_line" and .name != "shape_crlf")
        | .log[] | $L[.] | length] | all(. <= $ml)' "$W/out.json" >/dev/null \
    || fail "a case line exceeds the line limit it does not test"

mv "$W/out.json" "$OUT"
echo "wrote $OUT ($(jq '.cases | length' "$OUT") cases, $(jq '.lines | length' "$OUT") lines, $(wc -c < "$OUT" | tr -d ' ') bytes)"
