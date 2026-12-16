#!/usr/bin/env bash
# Roll the review contact (docs/REVIEW-CONTACT.md) out to the relay host, or update it.
#
#   scripts/deploy/deploy-review-contact.sh <pizzini-review-contact binary> <expected sha256> [ssh-host]
#
# Default host: affiliate-3. The expected hash is the one the `relay-build` workflow printed for BOTH of two runs of the
# same commit (binary = pizzini-review-contact); the script refuses a file that differs. One SSH session, so one Keyhatch
# approval. Refuses unless scripts/release-gate.sh passes for this binary (signed release tag on a clean HEAD, anchor
# outside the repository, active pizzini-review-contact entry in the transparency log). On the host:
#   * first run: creates the user `pizzini-rc`, installs binary, unit, watch script and timer, starts the service;
#   * later runs: backs up binary and unit to /root/bak-review-contact-<stamp>/, replaces the binary, restarts;
#   * waits until the service reports a relay link up, then prints the card (public) and the state of the watch.
# The state directory /var/lib/pizzini-review-contact is never touched: it IS the identity (the card in the store notes).
# Rollback: copy the backed-up binary back to /usr/local/bin/pizzini-review-contact and `systemctl restart`.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${1:?path to the pizzini-review-contact binary}"
EXPECT="${2:?expected sha256 of the binary}"
HOST="${3:-affiliate-3}"
case "$HOST" in *[!A-Za-z0-9.-]*) echo "bad host name" >&2; exit 2 ;; esac
[[ "$EXPECT" =~ ^[0-9a-f]{64}$ ]] || { echo "the expected hash must be 64 lowercase hex digits" >&2; exit 2; }

SHA="$(shasum -a 256 "$BIN" | cut -d' ' -f1)"
[ "$SHA" = "$EXPECT" ] || { echo "refusing: $SHA is not the expected $EXPECT" >&2; exit 1; }
echo "binary $SHA matches the reproducible build"
# The same gate as for the relay (signed release tag, anchor, log entry for
# this binary kind); the expected hash above stays as a second, independent check.
"$ROOT/scripts/release-gate.sh" relay "$BIN" --name pizzini-review-contact

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
cp "$BIN" "$STAGE/pizzini-review-contact"
cp "$ROOT/scripts/deploy/pizzini-review-contact.service" "$ROOT/scripts/deploy/pizzini-review-contact-watch.sh" \
   "$ROOT/scripts/deploy/pizzini-review-contact-watch.service" "$ROOT/scripts/deploy/pizzini-review-contact-watch.timer" "$STAGE/"
cp "$ROOT/scripts/deploy/host-lib.sh" "$STAGE/"
PAYLOAD="$(tar -C "$STAGE" -czf - . | base64 | tr -d '\n')"

KEYHATCH=/Applications/Keyhatch.app/Contents/Helpers/keyhatch
SSH=(ssh "$HOST")
if [[ -x "$KEYHATCH" ]]; then
    SSH=("$KEYHATCH" with --reason "Pizzini: Pruefkontakt auf $HOST ausrollen" --seconds 300 -- ssh "$HOST")
fi

{
printf 'PAYLOAD=%q\nSHA=%q\n' "$PAYLOAD" "$SHA"
cat <<'REMOTE'
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
STAMP="$(date -u +%Y%m%d-%H%M%S)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
printf '%s' "$PAYLOAD" | base64 -d | tar -xzf - -C "$T"
[ "$(sha256sum "$T/pizzini-review-contact" | cut -d' ' -f1)" = "$SHA" ] || { echo "ABORT: hash after transfer"; exit 1; }
# The host must have what the unit needs.
systemctl is-active --quiet tor@default.service || systemctl is-active --quiet tor.service || { echo "ABORT: tor is not running"; exit 1; }
ss -ltn | grep -q '127.0.0.1:9050' || { echo "ABORT: no tor SOCKS port on 127.0.0.1:9050"; exit 1; }

FIRST=0
if ! id pizzini-rc >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/pizzini-review-contact --no-create-home --shell /usr/sbin/nologin pizzini-rc
    FIRST=1
fi
if [ "$FIRST" = 0 ] && [ -f /usr/local/bin/pizzini-review-contact ]; then
    BAK="/root/bak-review-contact-$STAMP"
    install -d -m 700 "$BAK"
    cp -p /usr/local/bin/pizzini-review-contact "$BAK/"
    cp -p /etc/systemd/system/pizzini-review-contact.service "$BAK/" 2>/dev/null || true
    echo "old $(sha256sum /usr/local/bin/pizzini-review-contact | cut -d' ' -f1), backup $BAK"
fi
install -m 0755 -o root -g root "$T/pizzini-review-contact" /usr/local/bin/pizzini-review-contact
install -m 0644 -o root -g root "$T/pizzini-review-contact.service" /etc/systemd/system/pizzini-review-contact.service
install -d -m 0755 /usr/local/lib/pizzini
install -m 0644 -o root -g root "$T/host-lib.sh" /usr/local/lib/pizzini/host-lib.sh
install -m 0755 -o root -g root "$T/pizzini-review-contact-watch.sh" /usr/local/sbin/pizzini-review-contact-watch
install -m 0644 -o root -g root "$T/pizzini-review-contact-watch.service" /etc/systemd/system/pizzini-review-contact-watch.service
install -m 0644 -o root -g root "$T/pizzini-review-contact-watch.timer" /etc/systemd/system/pizzini-review-contact-watch.timer
systemctl daemon-reload
systemctl enable pizzini-review-contact.service pizzini-review-contact-watch.timer >/dev/null 2>&1
systemctl restart pizzini-review-contact.service

# Tor needs a while to reach the onion addresses: wait for the first link.
ok=0
for _ in $(seq 1 90); do
    if systemctl is-active --quiet pizzini-review-contact.service && grep -q 'links=[1-9]' /run/pizzini-review-contact/status 2>/dev/null; then ok=1; break; fi
    sleep 2
done
[ "$ok" = 1 ] || { echo "ABORT: no relay link after 3 minutes"; journalctl -u pizzini-review-contact.service --since "-4min" --no-pager | tail -15; exit 1; }
cat /run/pizzini-review-contact/status
echo "card: $(cat /var/lib/pizzini-review-contact/card.txt)"
systemctl start pizzini-review-contact-watch.timer
systemctl start pizzini-review-contact-watch.service || true
journalctl -u pizzini-review-contact-watch.service --since "-1min" --no-pager | tail -1
ls -ld /var/lib/pizzini-review-contact; ls -l /var/lib/pizzini-review-contact
[ -f /etc/pizzini-review-contact.kuma ] || echo "NOTE: no /etc/pizzini-review-contact.kuma yet: run kuma-anlegen.sh <host> review-contact on monitoring-1 and copy the URL"
echo "deployed on $(hostname) at $STAMP"
REMOTE
} | "${SSH[@]}" 'bash -s'
