#!/usr/bin/env bash
# Self-test of scripts/sign-transparency-entry.sh.
#
# Everything happens in a temporary directory: throwaway Ed25519 and
# SLH-DSA-SHA2-128s keys (both pairs, encrypted, so the passphrase path is
# exercised), a throwaway ten-line log signed with them, a throwaway anchor and
# a throwaway git repository with a local bare "origin". The real operator
# keys, log and anchor are never touched. The result of every successful run is
# checked by the shared verifier, not by this script.
#
# Cases: the happy path (line 11 chains onto line 10, pins come from the commit
# and not from the working tree, the passphrase never appears in an argument
# list, the anchor moves), and one refusal each for: a rebuild with another
# hash, a commit that is not on main, a commit that is not an ancestor of HEAD,
# an unknown commit, a commit without the pins file, a hash already in the log,
# a revoked hash, a damaged log, a wrong or missing anchor, a clock before the
# head, a wrong passphrase, the old stdin interface and malformed options. The
# revoke and retire kinds and the recovery key are covered as well. Every
# refusal must leave the log byte for byte as it was.
#
# Usage: scripts/sign-transparency-entry.test.sh
# Needs OpenSSL 3.5 or later, jq and git. Runs under bash 3.2 and GNU bash.

set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SIGN="$ROOT/scripts/sign-transparency-entry.sh"
VERIFY="$ROOT/scripts/verify-transparency-log.sh"

for tool in jq git openssl; do
    command -v "$tool" >/dev/null 2>&1 || { echo "error: $tool not found" >&2; exit 2; }
done
REAL_OPENSSL="$(command -v openssl)"

W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
export HOME="$W/home"
mkdir -p "$HOME"
# Nothing of the real configuration may leak in (signing, hooks, aliases).
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

PASS="throwaway-passphrase-$$"
pass=0
failed=0
ok() { pass=$((pass + 1)); }
note_fail() { echo "FAIL: $1" >&2; failed=$((failed + 1)); }

# --- throwaway keys ------------------------------------------------------------
mkdir "$W/keys"
for who in p r; do
    openssl genpkey -algorithm ED25519 -aes256 -pass "pass:$PASS" -out "$W/keys/${who}_ed.pem" 2>/dev/null
    openssl genpkey -algorithm SLH-DSA-SHA2-128s -aes256 -pass "pass:$PASS" -out "$W/keys/${who}_slh.pem" 2>/dev/null
    for alg in ed slh; do
        openssl pkey -in "$W/keys/${who}_$alg.pem" -passin "pass:$PASS" -pubout -out "$W/keys/${who}_$alg.pub.pem"
    done
done
PUBS=(--ed-pub "$W/keys/p_ed.pub.pem" --slh-pub "$W/keys/p_slh.pub.pem"
      --rec-ed-pub "$W/keys/r_ed.pub.pem" --rec-slh-pub "$W/keys/r_slh.pub.pem")
VPUBS=("$W/keys/p_ed.pub.pem" "$W/keys/p_slh.pub.pem" "$W/keys/r_ed.pub.pem" "$W/keys/r_slh.pub.pem")
export PIZZINI_KEY_PASS_CMD="printf '%s' '$PASS'"
fp() { openssl pkey -pubin -in "$1" -outform DER | openssl dgst -sha256 | awk '{print $NF}'; }
text_sha() { printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}'; }

# forge <p|r> <entry> <signed_at>: a signed line, made by the test itself.
forge() {
    local who="$1" entry="$2" at="$3"
    printf '%s\n%s' "$entry" "$at" > "$W/forge.msg"
    openssl pkeyutl -sign -rawin -inkey "$W/keys/${who}_ed.pem" -passin "pass:$PASS" -in "$W/forge.msg" -out "$W/forge.ed"
    openssl pkeyutl -sign -rawin -inkey "$W/keys/${who}_slh.pem" -passin "pass:$PASS" -in "$W/forge.msg" -out "$W/forge.slh" \
        -pkeyopt context-string:pizzini-transparency-log-v1
    printf '{"entry":%s,"signed_at":"%s","sig_b64":"%s","sig_slh_dsa_b64":"%s"}' \
        "$entry" "$at" "$(openssl base64 -A -in "$W/forge.ed")" "$(openssl base64 -A -in "$W/forge.slh")"
}

# make_base <name> <signed_at of line 10>: ten legacy lines and a matching anchor.
make_base() {
    local name="$1" last="$2" i h at line
    : > "$W/$name.log"
    for i in 1 2 3 4 5 6 7 8 9 10; do
        h="$(text_sha "legacy-$i")"
        at="$(printf '2026-05-%02dT09:00:00Z' "$i")"
        if [[ $i -eq 10 ]]; then at="$last"; fi
        line="$(forge p "{\"binary_sha256\":\"$h\",\"binary_size\":$((1000 + i)),\"git_sha\":\"$(text_sha "g$i" | cut -c1-40)\"}" "$at")"
        printf '%s\n' "$line" >> "$W/$name.log"
    done
    {
        echo "ED_PUB_DER_SHA256=$(fp "$W/keys/p_ed.pub.pem")"
        echo "SLH_PUB_DER_SHA256=$(fp "$W/keys/p_slh.pub.pem")"
        echo "REC_ED_PUB_DER_SHA256=$(fp "$W/keys/r_ed.pub.pem")"
        echo "REC_SLH_PUB_DER_SHA256=$(fp "$W/keys/r_slh.pub.pem")"
        echo "ALLOWED_SIGNERS=/nonexistent/allowed_signers"
        echo "LOG_HEAD_SEQ=10"
        echo "LOG_HEAD_LINE_SHA256=$(text_sha "$(tail -n 1 "$W/$name.log")")"
    } > "$W/$name.anchor"
}
make_base base 2026-05-10T09:00:00Z
make_base future 2099-01-01T00:00:00Z
"$VERIFY" --anchor "$W/base.anchor" "$W/base.log" "${VPUBS[@]}" >/dev/null \
    || { echo "error: the test's own base log does not verify" >&2; exit 2; }

# --- throwaway repository with a local origin ------------------------------------
G() { git -C "$W/repo" "$@"; }
git init -q --bare "$W/origin.git"
git init -q -b main "$W/repo"
G config user.email test@example.invalid
G config user.name test
G config commit.gpgsign false
G remote add origin "$W/origin.git"
echo r > "$W/repo/readme"
G add readme
G commit -q -m "no pins yet"
C0="$(G rev-parse HEAD)"
mkdir "$W/repo/scripts"
printf "RELAY_BASE_IMAGE='committed-pins'\n" > "$W/repo/scripts/relay-build-pins.env"
G add scripts
G commit -q -m "pins"
C1="$(G rev-parse HEAD)"
echo two >> "$W/repo/readme"
G commit -q -am "second"
C2="$(G rev-parse HEAD)"
G push -q origin main
G checkout -q -b side "$C1"
echo side > "$W/repo/side"
G add side
G commit -q -m "side"
CSIDE="$(G rev-parse HEAD)"
G checkout -q main
echo local >> "$W/repo/readme"
G commit -q -am "local only"
CLOCAL="$(G rev-parse HEAD)"
G reset -q --hard "$C2"
# The working tree differs from the committed pins on purpose.
printf "RELAY_BASE_IMAGE='working-tree-pins'\n" > "$W/repo/scripts/relay-build-pins.env"
PINS_COMMITTED="$(G show "$C2:scripts/relay-build-pins.env" | openssl dgst -sha256 | awk '{print $NF}')"
PINS_WORKTREE="$(openssl dgst -sha256 "$W/repo/scripts/relay-build-pins.env" | awk '{print $NF}')"
[[ "$PINS_COMMITTED" != "$PINS_WORKTREE" ]] || { echo "error: test setup" >&2; exit 2; }

printf 'relay-binary-one\n' > "$W/bin1"
cp "$W/bin1" "$W/bin1.rebuilt"
printf 'relay-binary-one but different\n' > "$W/bin1.other"
printf 'relay-binary-two\n' > "$W/bin2"
: > "$W/bin.empty"
BIN1_SHA="$(openssl dgst -sha256 "$W/bin1" | awk '{print $NF}')"
BIN2_SHA="$(openssl dgst -sha256 "$W/bin2" | awk '{print $NF}')"

# --- helpers of the cases ----------------------------------------------------------
# fresh <base>: a clean log and anchor to work on (LOG, ANCHOR).
LOG="$W/work.log"
ANCHOR="$W/work.anchor"
fresh() {
    cp "$W/$1.log" "$LOG"
    cp "$W/$1.anchor" "$ANCHOR"
    cp "$LOG" "$W/before.log"
    cp "$ANCHOR" "$W/before.anchor"
}
# sign <args...>: sets RC, OUT and ERR. Keys, log, anchor, repo are the fixture's.
sign() {
    set +e
    "$SIGN" "$@" --log "$LOG" --anchor "$ANCHOR" --repo "$W/repo" \
        --ed-key "$W/keys/${SK:-p}_ed.pem" --slh-key "$W/keys/${SK:-p}_slh.pem" "${PUBS[@]}" \
        > "$W/out.txt" 2> "$W/err.txt"
    RC=$?
    set -e
    OUT="$(cat "$W/out.txt")"
    ERR="$(cat "$W/err.txt")"
}
build() { # <binary> <rebuilt> <sha> [extra args]
    local b="$1" r="$2" s="$3"
    shift 3
    sign build --binary "$b" --rebuilt "$r" --name pizzini-relay --git-sha "$s" "$@"
}
verify_ok() { "$VERIFY" --anchor "$ANCHOR" "$LOG" "${VPUBS[@]}" >/dev/null 2>&1; }
# refused <name> <pattern>: non-zero exit, message matches, log and anchor unchanged.
refused() {
    local name="$1" pattern="$2"
    if [[ $RC -eq 0 ]]; then
        note_fail "$name: expected a refusal, got success"
    elif ! grep -q -- "$pattern" <<< "$ERR"; then
        note_fail "$name: message lacks '$pattern': $ERR"
    elif ! cmp -s "$LOG" "$W/before.log" || ! cmp -s "$ANCHOR" "$W/before.anchor"; then
        note_fail "$name: the log or the anchor changed on a refusal"
    elif ls "$LOG".new.* >/dev/null 2>&1; then
        note_fail "$name: a side file was left behind"
    else
        ok
    fi
}
expect() { # <name> <condition result>
    if [[ "$2" == "yes" ]]; then ok; else note_fail "$1"; fi
}

# --- (a) success: line 11 ----------------------------------------------------------
mkdir "$W/wrap"
cat > "$W/wrap/openssl" <<EOF
#!/bin/sh
printf '%s\\n' "\$*" >> '$W/argv.log'
exec '$REAL_OPENSSL' "\$@"
EOF
chmod +x "$W/wrap/openssl"
fresh base
: > "$W/argv.log"
PATH="$W/wrap:$PATH" build "$W/bin1" "$W/bin1.rebuilt" "$C2"
if [[ $RC -ne 0 ]]; then
    note_fail "a: signing failed: $ERR"
else
    ok
    LAST="$(tail -n 1 "$LOG")"
    expect "a: eleven lines" "$([[ "$(wc -l < "$LOG" | tr -d ' ')" == 11 ]] && echo yes)"
    expect "a: lines 1 to 10 untouched" "$([[ "$(head -n 10 "$LOG")" == "$(cat "$W/before.log")" ]] && echo yes)"
    expect "a: seq 11, prev is the hash of line 10, signer primary" "$(jq -r --arg prev "$(text_sha "$(tail -n 1 "$W/before.log")")" \
        '.entry | if .seq == 11 and .prev == $prev and .signer == "primary" and .kind == "build" and .binary == "pizzini-relay" then "yes" else "no" end' <<< "$LAST")"
    expect "a: hash, size and commit are computed" "$(jq -r --arg h "$BIN1_SHA" --arg g "$C2" --argjson n "$(wc -c < "$W/bin1" | tr -d ' ')" \
        '.entry | if .binary_sha256 == $h and .git_sha == $g and .binary_size == $n then "yes" else "no" end' <<< "$LAST")"
    expect "a: pins come from the commit, not the working tree" "$(jq -r --arg p "$PINS_COMMITTED" \
        '.entry.pins_sha256 | if . == $p then "yes" else "no" end' <<< "$LAST")"
    expect "a: the shared verifier accepts the log" "$(verify_ok && echo yes)"
    expect "a: the anchor head moved to line 11" "$(grep -q '^LOG_HEAD_SEQ=11$' "$ANCHOR" && grep -q "^LOG_HEAD_LINE_SHA256=$(text_sha "$LAST")$" "$ANCHOR" && echo yes)"
    expect "a: the other anchor lines stayed" "$(grep -q "^ED_PUB_DER_SHA256=$(fp "$W/keys/p_ed.pub.pem")$" "$ANCHOR" && grep -q '^ALLOWED_SIGNERS=' "$ANCHOR" && echo yes)"
    expect "a: the passphrase went over a descriptor, not argv" "$(grep -q -- 'fd:' "$W/argv.log" && ! grep -q -- "$PASS" "$W/argv.log" && echo yes)"
    expect "a: seq is reported" "$(grep -q '^signed build line: seq 11$' <<< "$OUT" && echo yes)"
fi
cp "$LOG" "$W/after_a.log"
cp "$ANCHOR" "$W/after_a.anchor"

# --- (d) the same hash again ---------------------------------------------------------
cp "$LOG" "$W/before.log"; cp "$ANCHOR" "$W/before.anchor"
build "$W/bin1" "$W/bin1.rebuilt" "$C2"
refused "d: hash already in the log" "already in the log"

# --- the chain goes on: a second build, signed at once --------------------------------
build "$W/bin2" "$W/bin2" "$C1"
if [[ $RC -eq 0 ]] && verify_ok && [[ "$(tail -n 1 "$LOG" | jq -r '.entry.seq')" == 12 ]]; then ok; else note_fail "chain: second build: $ERR"; fi

# --- (b) rebuilt with another hash, and the other input mistakes -----------------------
fresh base
build "$W/bin1" "$W/bin1.other" "$C2"
refused "b: --rebuilt differs" "builds differ"
build "$W/bin.empty" "$W/bin.empty" "$C2"
refused "empty binary" "empty or too large"
build "$W/bin1" "$W/nonexistent" "$C2"
refused "missing rebuilt file" "cannot read"
build "$W/bin1" "$W/bin1.rebuilt" "abc"
refused "short git sha" "40 lower-case hex"
sign build --binary "$W/bin1" --rebuilt "$W/bin1.rebuilt" --name some-other-binary --git-sha "$C2"
refused "unknown binary name" "must be pizzini-relay"

# --- (c) provenance --------------------------------------------------------------------
build "$W/bin1" "$W/bin1.rebuilt" "$CSIDE"
refused "c: commit on a side branch" "not an ancestor of origin/main"
build "$W/bin1" "$W/bin1.rebuilt" "$CLOCAL"
refused "c: commit that was never pushed" "not an ancestor of origin/main"
build "$W/bin1" "$W/bin1.rebuilt" "0000000000000000000000000000000000000001"
refused "c: unknown commit" "does not exist"
build "$W/bin1" "$W/bin1.rebuilt" "$C0"
refused "c: commit without the pins file" "no scripts/relay-build-pins.env"
G checkout -q "$C1"
build "$W/bin1" "$W/bin1.rebuilt" "$C2"
refused "c: HEAD is older than the commit" "not an ancestor of HEAD"
G checkout -q main

# --- (e) revoked hash, revoke kinds --------------------------------------------------------
revoke_ok=no
sign revoke --hash "$BIN2_SHA" --reason "test: withdrawn"
if [[ $RC -eq 0 ]] && verify_ok; then revoke_ok=yes; fi
expect "e: revoke line is signed and verifies" "$revoke_ok"
expect "e: the verifier refuses the revoked hash" "$("$VERIFY" --anchor "$ANCHOR" --check-hash "$BIN2_SHA" "$LOG" "${VPUBS[@]}" >/dev/null 2>&1 || [[ $? -eq 4 ]] && echo yes)"
cp "$LOG" "$W/before.log"; cp "$ANCHOR" "$W/before.anchor"
build "$W/bin2" "$W/bin2" "$C2"
refused "e: signing a revoked hash" "revoked"
sign revoke --hash "$BIN2_SHA" --reason "again"
refused "e: revoking twice" "already revoked"
sign revoke --hash "$BIN1_SHA" --reason 'bad "quote"'
refused "e: reason with a quote" "--reason must be"
sign revoke --hash "ABC" --reason "x"
refused "e: bad hash" "64 lower-case hex"
sign revoke --all-before-seq 99 --reason "x"
refused "e: --all-before-seq out of range" "line number"
sign revoke --hash "$BIN1_SHA" --all-before-seq 5 --reason "x" 2>/dev/null || true
refused "e: --hash and --all-before-seq together" "usage"

fresh base
build "$W/bin1" "$W/bin1.rebuilt" "$C2"
build "$W/bin2" "$W/bin2" "$C1"
sign revoke --all-before-seq 12 --reason "test: all before 12"
if [[ $RC -eq 0 ]] && verify_ok \
    && "$VERIFY" --anchor "$ANCHOR" --print-state "$LOG" "${VPUBS[@]}" > "$W/state.txt" 2>/dev/null \
    && [[ "$(grep -c '^revoked ' "$W/state.txt")" == 11 ]] && grep -q "^active $BIN2_SHA " "$W/state.txt"; then
    ok
else
    note_fail "e: --all-before-seq 12 should revoke the ten legacy builds and line 11: $ERR"
fi

# --- (f) damaged log, (g) wrong anchor -------------------------------------------------------
fresh base
sed '3s/a/b/;3s/e/f/' "$W/base.log" > "$LOG"
cp "$LOG" "$W/before.log"
build "$W/bin1" "$W/bin1.rebuilt" "$C2"
refused "f: damaged log" "does not verify"
fresh base
head -n 8 "$W/base.log" > "$LOG"
cp "$LOG" "$W/before.log"
build "$W/bin1" "$W/bin1.rebuilt" "$C2"
refused "f: log cut back behind the anchor head" "ANCHOR VIOLATED"
fresh base
sed 's/^ED_PUB_DER_SHA256=.*/ED_PUB_DER_SHA256=0000000000000000000000000000000000000000000000000000000000000000/' "$W/base.anchor" > "$ANCHOR"
cp "$ANCHOR" "$W/before.anchor"
build "$W/bin1" "$W/bin1.rebuilt" "$C2"
refused "g: anchor pins another key" "ANCHOR VIOLATED"
fresh base
sed 's/^LOG_HEAD_LINE_SHA256=.*/LOG_HEAD_LINE_SHA256=1111111111111111111111111111111111111111111111111111111111111111/' "$W/base.anchor" > "$ANCHOR"
cp "$ANCHOR" "$W/before.anchor"
build "$W/bin1" "$W/bin1.rebuilt" "$C2"
refused "g: anchor head differs from the log" "ANCHOR VIOLATED"
fresh base
rm -f "$ANCHOR"
cp "$LOG" "$W/before.log"
: > "$W/before.anchor"
build "$W/bin1" "$W/bin1.rebuilt" "$C2"
if [[ $RC -ne 0 ]] && grep -q "anchor file" <<< "$ERR" && cmp -s "$LOG" "$W/before.log"; then ok; else note_fail "g: missing anchor must refuse: $ERR"; fi

# --- (h) the clock is before the head -----------------------------------------------------------
fresh future
build "$W/bin1" "$W/bin1.rebuilt" "$C2"
refused "h: signed_at would be before the last line" "before the last line"

# --- wrong passphrase, old interface ------------------------------------------------------------
fresh base
PIZZINI_KEY_PASS_CMD="printf '%s' wrong-passphrase" build "$W/bin1" "$W/bin1.rebuilt" "$C2"
refused "j: wrong passphrase" "failed"
PIZZINI_KEY_PASS_CMD="printf ''" build "$W/bin1" "$W/bin1.rebuilt" "$C2"
refused "j: empty passphrase" "printed nothing"
set +e
echo '{"git_sha":"x"}' | "$SIGN" "$W/keys/p_ed.pem" "$W/keys/p_slh.pem" > "$W/out.txt" 2> "$W/err.txt"
RC=$?
set -e
ERR="$(cat "$W/err.txt")"
if [[ $RC -eq 2 ]] && grep -q "interface changed" <<< "$ERR"; then ok; else note_fail "i: old stdin interface must stop with a hint (exit $RC): $ERR"; fi
set +e
"$SIGN" > "$W/out.txt" 2> "$W/err.txt"
RC=$?
set -e
if [[ $RC -eq 2 ]]; then ok; else note_fail "i: no arguments must be a usage error (exit $RC)"; fi
sign build --binary "$W/bin1" --rebuilt "$W/bin1.rebuilt" --name pizzini-relay --git-sha "$C2" --reason foo
refused "i: option of another mode" "does not belong"

# --- retire and the recovery key ---------------------------------------------------------------------
fresh base
SK=r build "$W/bin1" "$W/bin1.rebuilt" "$C2" --signer recovery
refused "r: recovery builds only after a retire" "after a retire line"
SK=r sign retire --last-good-seq 10 --reason "test: primary key lost"
STATE_R="$("$VERIFY" --anchor "$ANCHOR" --print-state "$LOG" "${VPUBS[@]}" 2>/dev/null || true)"
if [[ $RC -eq 0 ]] && verify_ok && grep -q '^retired_after 10$' <<< "$STATE_R"; then
    ok
else
    note_fail "r: retire line: $ERR"
fi
cp "$LOG" "$W/before.log"; cp "$ANCHOR" "$W/before.anchor"
build "$W/bin1" "$W/bin1.rebuilt" "$C2"
refused "r: the retired primary key is refused" "has been retired"
SK=r sign retire --last-good-seq 10 --reason "twice"
refused "r: retiring twice" "already been retired"
SK=r build "$W/bin1" "$W/bin1.rebuilt" "$C2" --signer recovery
if [[ $RC -eq 0 ]] && verify_ok && [[ "$(tail -n 1 "$LOG" | jq -r '.entry.signer')" == recovery ]]; then ok; else note_fail "r: recovery build after the retire line: $ERR"; fi
fresh base
SK=r sign retire --last-good-seq 11 --reason "x"
refused "r: last-good-seq beyond the head" "from 10 to"

echo "sign-transparency-entry.test.sh: $pass checks passed, $failed failed"
[[ $failed -eq 0 ]]
