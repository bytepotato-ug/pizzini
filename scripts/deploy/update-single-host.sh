#!/usr/bin/env bash
# Roll a new relay binary out to the single relay host (affiliate-3).
#
#   scripts/deploy/update-single-host.sh <pizzini-relay binary> [ssh-host] [apns-endpoint]
#
# Defaults: host affiliate-3, APNs endpoint unchanged (pass "auto",
# "production" or "sandbox" to set it in all three env files).
#
# Refuses unless the binary's SHA-256 is in transparency-log.ndjson with a
# valid Ed25519 AND SLH-DSA signature (scripts/verify-transparency-log.sh), so
# every relay the app talks to stays attestable. On the host: back up the old
# binary and env files to /root/bak-relay-update-<stamp>/, install, restart
# pizzini-relay@de, @no, @us one after another (each must come back active
# with its health port answering before the next one goes), then run the
# watch check that dials all three onion addresses over tor. One SSH
# session, so one Keyhatch approval. Rollback: copy the backed-up binary back
# to /usr/local/bin/pizzini-relay and restart the three units.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${1:?path to the pizzini-relay binary}"
HOST="${2:-affiliate-3}"
APNS="${3:-}"
case "$APNS" in ""|auto|production|sandbox) ;; *) echo "apns endpoint must be auto, production or sandbox" >&2; exit 2 ;; esac

SHA="$(shasum -a 256 "$BIN" | cut -d' ' -f1)"
if ! grep -q "\"binary_sha256\":\"$SHA\"" "$ROOT/transparency-log.ndjson"; then
    echo "refusing: $SHA is not in transparency-log.ndjson" >&2
    exit 1
fi
PATH="$(brew --prefix openssl@3 2>/dev/null)/bin:$PATH" "$ROOT/scripts/verify-transparency-log.sh" >/dev/null \
    || { echo "refusing: transparency log does not verify" >&2; exit 1; }
echo "binary $SHA is in the signed transparency log"

PAYLOAD="$(gzip -9c "$BIN" | base64 | tr -d '\n')"
KEYHATCH=/Applications/Keyhatch.app/Contents/Helpers/keyhatch
SSH=(ssh "$HOST")
if [[ -x "$KEYHATCH" ]]; then
    SSH=("$KEYHATCH" with --reason "Pizzini: neues Relay-Programm auf $HOST ausrollen" --seconds 300 -- ssh "$HOST")
fi

{
printf 'PAYLOAD=%q\nSHA=%q\nAPNS=%q\n' "$PAYLOAD" "$SHA" "$APNS"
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
echo "old $(sha256sum /usr/local/bin/pizzini-relay | cut -d' ' -f1)"
install -m 0755 -o root -g root "$NEW" /usr/local/bin/pizzini-relay
rm -f "$NEW"
if [ -n "$APNS" ]; then
    for i in de no us; do sed -i "s/^APNS_ENDPOINT=.*/APNS_ENDPOINT=$APNS/" "/etc/pizzini-relay/$i.env"; done
fi
port() { case "$1" in de) echo 7711;; no) echo 7712;; us) echo 7713;; esac; }
for i in de no us; do
    systemctl restart "pizzini-relay@$i"
    ok=0
    for _ in $(seq 1 30); do
        if systemctl is-active --quiet "pizzini-relay@$i" && curl -s -o /dev/null "http://127.0.0.1:$(port "$i")/"; then ok=1; break; fi
        sleep 1
    done
    [ "$ok" = 1 ] || { echo "ABORT: pizzini-relay@$i did not come back; old binary in $BAK"; exit 1; }
    journalctl -u "pizzini-relay@$i" --since "-40s" --no-pager | grep -E "binary_sha256|apns:" | tail -2
done
systemctl start pizzini-relay-watch.service
journalctl -u pizzini-relay-watch.service --since "-2min" --no-pager | tail -1
echo "updated on $(hostname) at $STAMP, backup $BAK"
REMOTE
} | "${SSH[@]}" 'bash -s'
