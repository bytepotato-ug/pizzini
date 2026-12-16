#!/usr/bin/env bash
# Self-test for the roll-out record of update-single-host.sh. The script itself is never run: the part that
# executes on the host is cut out of its here-document and run against a scratch tree with the system
# commands replaced by shell functions, and the local lookup of the build's git_sha is cut out the same way.
# Needs no root, network, ssh or systemd.

# shellcheck disable=SC2016,SC2034,SC2329,SC1091
set -uo pipefail

DEPLOY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$DEPLOY/update-single-host.sh"
fails=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; fails=$((fails + 1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

T="$(mktemp -d)" || exit 2
trap 'rm -rf "$T"' EXIT
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

# The host part, with the absolute host paths pointed into the scratch tree.
sed -n "/<<'REMOTE'/,/^REMOTE\$/p" "$SCRIPT" | sed '1d;$d' |
    sed -e "s#/usr/local/bin/#$T/bin/#g" -e "s#/etc/pizzini-relay#$T/etc#g" \
        -e "s#/var/lib/pizzini-deploy#$T/ledger#g" -e "s#/root/bak-relay-update#$T/bak#g" > "$T/remote.sh"
[ -s "$T/remote.sh" ] || { bad "could not cut the host part out of update-single-host.sh"; exit 1; }

# The local lookup of the git_sha.
sed -n '/^log_git_sha() {/,/^}/p' "$SCRIPT" > "$T/lookup.sh"
[ -s "$T/lookup.sh" ] || { bad "could not cut log_git_sha out of update-single-host.sh"; exit 1; }

HASH_A="$(printf 'a%.0s' $(seq 1 64))"
GIT_A="$(printf '1%.0s' $(seq 1 40))"
GIT_B="$(printf '2%.0s' $(seq 1 40))"
HASH_B="$(printf 'b%.0s' $(seq 1 64))"
mkdir -p "$T/root"
{
    printf '{"entry":{"binary_sha256":"%s","binary_size":10,"git_sha":"%s"},"signed_at":"2026-01-01T00:00:00Z"}\n' "$HASH_A" "$GIT_A"
    printf '{"binary":"pizzini-relay","binary_sha256":"%s","binary_size":11,"git_sha":"%s","kind":"build"}\n' "$HASH_B" "$GIT_B"
} > "$T/root/transparency-log.ndjson"
lookup() { ( ROOT="$T/root"; SHA="$1"; . "$T/lookup.sh"; log_git_sha ); }
check "git_sha is read from a legacy log line" '[ "$(lookup "$HASH_A")" = "$GIT_A" ]'
check "git_sha is read from a build log line" '[ "$(lookup "$HASH_B")" = "$GIT_B" ]'
check "an unknown hash yields no git_sha" '[ -z "$(lookup "$(printf "c%.0s" $(seq 1 64))")" ]'
check "the script refuses a binary without a git_sha" "grep -q 'refusing: no git_sha' '$SCRIPT'"
check "GIT_SHA is passed to the host" "grep -q \"GIT_SHA=%q.*\\\"\\\$GIT_SHA\\\"\" '$SCRIPT'"

# run_host NEWBIN_CONTENT FAILING_INSTANCE: runs the host part, output in $T/out.
run_host() {
    rm -rf "${T:?}/bin" "${T:?}/etc" "${T:?}/ledger" "${T:?}/bak"
    mkdir -p "$T/bin" "$T/etc"
    printf 'old binary' > "$T/bin/pizzini-relay"
    printf 'APNS_ENDPOINT=auto\n' > "$T/etc/de.env"
    local new="$1" failing="$2" payload sha
    printf '%s' "$new" > "$T/new.bin"
    payload="$(gzip -9c "$T/new.bin" | base64 | tr -d '\n')"
    sha="$(shasum -a 256 "$T/new.bin" | cut -d' ' -f1)"
    (
        sha256sum() { shasum -a 256 "$@"; }
        install() { # root-only options dropped
            local a=() skip=0 x
            for x in "$@"; do
                if [ "$skip" = 1 ]; then skip=0; continue; fi
                case "$x" in -o|-g) skip=1 ;; *) a+=("$x") ;; esac
            done
            command install "${a[@]}"
        }
        chown() { :; }
        hostname() { echo testhost; }
        journalctl() { echo "build attestation: binary_sha256=test"; }
        sleep() { :; }
        curl() { return 0; }
        # The unit of the failing instance never becomes active.
        systemctl() { if [ "$1" = is-active ]; then [ "$3" != "pizzini-relay@$failing" ]; fi; }
        PAYLOAD="$payload"; SHA="$sha"; APNS=""; GIT_SHA="$GIT_A"
        export PAYLOAD SHA APNS GIT_SHA
        . "$T/remote.sh"
    ) > "$T/out" 2>&1
    echo $? > "$T/rc"
    NEWSHA="$sha"
    OLDSHA="$(printf 'old binary' | shasum -a 256 | cut -d' ' -f1)"
}

run_host "new binary" ""
check "successful run exits 0" '[ "$(cat "$T/rc")" = 0 ]'
check "ledger has one line per instance" '[ "$(wc -l < "$T/ledger/deploy-ledger.ndjson" | tr -d " ")" = 3 ]'
check "ledger lines are valid JSON with the required fields" \
    'while IFS= read -r l; do printf "%s" "$l" | python3 -I -c "import json,sys; d=json.load(sys.stdin); assert set(d)>={\"ts\",\"instance\",\"sha256_old\",\"sha256_new\",\"git_sha\"}; assert d[\"sha256_old\"]==sys.argv[1] and d[\"sha256_new\"]==sys.argv[2] and d[\"git_sha\"]==sys.argv[3]; assert d[\"ts\"].endswith(\"Z\")" "$OLDSHA" "$NEWSHA" "$GIT_A" || exit 1; done < "$T/ledger/deploy-ledger.ndjson"'
check "ledger names the instances de, no, us in order" \
    '[ "$(python3 -I -c "import json,sys; print(\",\".join(json.loads(l)[\"instance\"] for l in open(sys.argv[1])))" "$T/ledger/deploy-ledger.ndjson")" = "de,no,us" ]'
check "every ledger line is echoed with the LEDGER prefix" '[ "$(grep -c "^LEDGER {" "$T/out")" = 3 ]'
check "ledger file is mode 600" '[ "$(mode "$T/ledger/deploy-ledger.ndjson")" = 600 ]'
check "expected-binary-sha256 holds the sha256sum line" \
    '[ "$(cat "$T/etc/expected-binary-sha256")" = "$NEWSHA  $T/bin/pizzini-relay" ]'
check "expected-binary-sha256 is mode 644" '[ "$(mode "$T/etc/expected-binary-sha256")" = 644 ]'
check "no temporary file is left next to it" '[ "$(ls "$T/etc" | grep -c "expected-binary-sha256")" = 1 ]'

run_host "new binary" "no"
check "a failing instance aborts the run" '[ "$(cat "$T/rc")" != 0 ] && grep -q "ABORT: pizzini-relay@no" "$T/out"'
check "the failure is recorded in the ledger" 'grep -q "\"instance\":\"no\".*\"status\":\"failed\"" "$T/ledger/deploy-ledger.ndjson"'
check "no expected-binary-sha256 is written after a failure" '[ ! -e "$T/etc/expected-binary-sha256" ]'

# Order inside the host part: the expected file is written after the loop and before the watch check.
l_loop="$(grep -n 'ledger "\$i" started' "$T/remote.sh" | cut -d: -f1)"
l_exp="$(grep -n 'mv -f "\$EXPECTED.new' "$T/remote.sh" | cut -d: -f1)"
l_watch="$(grep -n 'systemctl start pizzini-relay-watch' "$T/remote.sh" | cut -d: -f1)"
check "expected file is written after the instances and before the watch check" '[ "$l_loop" -lt "$l_exp" ] && [ "$l_exp" -lt "$l_watch" ]'

if [ "$fails" -ne 0 ]; then echo "$fails check(s) failed" >&2; exit 1; fi
echo "all update-single-host checks passed"
