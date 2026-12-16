#!/usr/bin/env bash
# Roll a new relay binary out to the single relay host (affiliate-3).
#
#   scripts/deploy/update-single-host.sh <pizzini-relay binary> [ssh-host] [apns-endpoint]
#
# Defaults: host affiliate-3, APNs endpoint unchanged (pass "auto",
# "production" or "sandbox" to set it in all three env files).
#
# Refuses unless scripts/release-gate.sh passes: the checkout is a clean,
# signed release tag, the operator keys and the log head match the anchor
# outside the repository, and the binary's SHA-256 is an active build in the
# log with a valid Ed25519 AND SLH-DSA signature, so every relay the app talks
# to stays attestable. On the host: back up the old
# binary and env files to /root/bak-relay-update-<stamp>/, install, restart
# pizzini-relay@de, @no, @us one after another (each must come back active
# with its health port answering before the next one goes), then run the
# watch check that dials all three onion addresses over tor. One SSH
# session, so one Keyhatch approval. Rollback: copy the backed-up binary back
# to /usr/local/bin/pizzini-relay and restart the three units.
#
# Roll-out record: every instance gets one JSON line (UTC time, host, instance,
# old and new SHA-256, git_sha of the build, status) appended to
# /var/lib/pizzini-deploy/deploy-ledger.ndjson on the host and echoed with the
# prefix "LEDGER " so the operator can append it to the ledger kept in git
# (the journal that holds the build attestation rotates after 14 days). Once
# all three instances are up, /etc/pizzini-relay/expected-binary-sha256 is
# rewritten in sha256sum format; the watch check compares the running binary
# with it, so a swap behind this script's back shows up.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${1:?path to the pizzini-relay binary}"
HOST="${2:-affiliate-3}"
APNS="${3:-}"
case "$APNS" in ""|auto|production|sandbox) ;; *) echo "apns endpoint must be auto, production or sandbox" >&2; exit 2 ;; esac

# The gate needs a signed release tag on HEAD, a clean tree, keys and log that
# match the anchor kept outside the repository, and an active log entry for
# this exact binary. It exits 4 (revoked) or 5 (unknown) on a bad hash.
"$ROOT/scripts/release-gate.sh" relay "$BIN"
SHA="$(shasum -a 256 "$BIN" | cut -d' ' -f1)"

# git_sha of the build, read from the log line that carries this hash (the gate
# above has already shown that the line is an active, signed build).
log_git_sha() {
    sed -n 's/.*"binary_sha256":"'"$SHA"'".*"git_sha":"\([0-9a-f]\{40\}\)".*/\1/p' "$ROOT/transparency-log.ndjson" | sed -n 1p
}
GIT_SHA="$(log_git_sha)"
[[ "$GIT_SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "refusing: no git_sha for $SHA in transparency-log.ndjson" >&2; exit 1; }

PAYLOAD="$(gzip -9c "$BIN" | base64 | tr -d '\n')"
KEYHATCH=/Applications/Keyhatch.app/Contents/Helpers/keyhatch
SSH=(ssh "$HOST")
if [[ -x "$KEYHATCH" ]]; then
    SSH=("$KEYHATCH" with --reason "Pizzini: neues Relay-Programm auf $HOST ausrollen" --seconds 300 -- ssh "$HOST")
fi

{
printf 'PAYLOAD=%q\nSHA=%q\nAPNS=%q\nGIT_SHA=%q\n' "$PAYLOAD" "$SHA" "$APNS" "$GIT_SHA"
cat <<'REMOTE'
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
STAMP="$(date -u +%Y%m%d-%H%M%S)"
BAK="/root/bak-relay-update-$STAMP"
install -d -m 700 "$BAK"
cp -p /usr/local/bin/pizzini-relay "$BAK/"
cp -p /etc/pizzini-relay/*.env "$BAK/"
NEW="$(mktemp)"
printf '%s' "$PAYLOAD" | base64 -d | gunzip > "$NEW"
[ "$(sha256sum "$NEW" | cut -d' ' -f1)" = "$SHA" ] || { echo "ABORT: hash after transfer"; exit 1; }
OLD="$(sha256sum /usr/local/bin/pizzini-relay | cut -d' ' -f1)"
echo "old $OLD"
install -m 0755 -o root -g root "$NEW" /usr/local/bin/pizzini-relay
rm -f "$NEW"
if [ -n "$APNS" ]; then
    for i in de no us; do sed -i "s/^APNS_ENDPOINT=.*/APNS_ENDPOINT=$APNS/" "/etc/pizzini-relay/$i.env"; done
fi
LEDGER_DIR=/var/lib/pizzini-deploy
LEDGER="$LEDGER_DIR/deploy-ledger.ndjson"
install -d -m 700 -o root -g root "$LEDGER_DIR"
# ledger INSTANCE STATUS: append one line on the host and echo it for the operator.
ledger() {
    local line
    line="$(printf '{"ts":"%s","host":"%s","instance":"%s","sha256_old":"%s","sha256_new":"%s","git_sha":"%s","status":"%s"}' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(hostname)" "$1" "$OLD" "$SHA" "$GIT_SHA" "$2")"
    printf '%s\n' "$line" >> "$LEDGER"
    chmod 600 "$LEDGER"
    echo "LEDGER $line"
}
port() { case "$1" in de) echo 7711;; no) echo 7712;; us) echo 7713;; esac; }
for i in de no us; do
    systemctl restart "pizzini-relay@$i"
    ok=0
    for _ in $(seq 1 30); do
        if systemctl is-active --quiet "pizzini-relay@$i" && curl -s -o /dev/null "http://127.0.0.1:$(port "$i")/"; then ok=1; break; fi
        sleep 1
    done
    [ "$ok" = 1 ] || { ledger "$i" failed; echo "ABORT: pizzini-relay@$i did not come back; old binary in $BAK"; exit 1; }
    ledger "$i" started
    journalctl -u "pizzini-relay@$i" --since "-40s" --no-pager | grep -E "binary_sha256|apns:" | tail -2
done
# Written only after every instance runs the new binary, and before the watch
# check below reads it. Atomic: the watch never sees a half-written file.
EXPECTED=/etc/pizzini-relay/expected-binary-sha256
printf '%s  /usr/local/bin/pizzini-relay\n' "$SHA" > "$EXPECTED.new.$$"
chown root:root "$EXPECTED.new.$$"
chmod 0644 "$EXPECTED.new.$$"
mv -f "$EXPECTED.new.$$" "$EXPECTED"
systemctl start pizzini-relay-watch.service
journalctl -u pizzini-relay-watch.service --since "-2min" --no-pager | tail -1
echo "updated on $(hostname) at $STAMP, backup $BAK"
REMOTE
} | "${SSH[@]}" 'bash -s'
