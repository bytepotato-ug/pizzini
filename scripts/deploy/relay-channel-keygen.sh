#!/usr/bin/env bash
# Make (or list) the post-quantum channel keys of one relay instance, ON the relay host (docs/PROTOCOL.md 7.14.1, 7.14.8).
#
#   relay-channel-keygen.sh <instance>              make a key for pizzini-relay@<instance> (de, no, us), environment fallback
#   relay-channel-keygen.sh --credstore <instance>  the same, installed as a systemd credential (relay releases after 6e10234 only)
#   relay-channel-keygen.sh --list <instance>       print the PUBLIC half of every key installed for the instance
#
# The private key is made by the relay binary itself (`pizzini-relay channel-keygen`) and never leaves the host or enters a repository.
# Only the PUBLIC output (the "pinned key" hex and the fingerprint) is copied out: into the app (RelayRegistry.swift
# `RelayChannelKeys.bundledHex`, client-core `BUNDLED_PQ_KEYS`) and into the transparency log entry of the relay build.
#
# Default (what runs on the hosts since 2026-12-03, works with every relay build and every systemd): the key goes to
# /etc/pizzini-relay/<instance>-channel/pizzini-channel-<key id>.key, mode 0400, owned by pizzini-relay (the loader refuses any
# group or world bit in a directory named by PIZZINI_RELAY_CHANNEL_KEYS), and the line
#   PIZZINI_RELAY_CHANNEL_KEYS=/etc/pizzini-relay/<instance>-channel
# is added to /etc/pizzini-relay/<instance>.env when it is not there.
#
# --credstore: /etc/credstore/pizzini-channel-<instance>-<key id>.key, root:root, 0400, imported by the unit
# (`ImportCredential=pizzini-channel-%i-*`, systemd 254 or newer). systemd shows it to the service as 0440 in $CREDENTIALS_DIRECTORY,
# which relay 6e10234 refuses; only a later relay accepts it. Remove the PIZZINI_RELAY_CHANNEL_KEYS line when you migrate (it wins).
#
# Making a key does not change what the relay does until the service is restarted. Making a SECOND key is a rotation (7.14.7):
# the relay then serves both, and the old file is removed only after the apps that pin only the old key are out of use.
set -euo pipefail
umask 077

BIN="${PIZZINI_RELAY_BIN:-/usr/local/bin/pizzini-relay}"
CREDSTORE="${PIZZINI_CREDSTORE:-/etc/credstore}"
ETC="${PIZZINI_RELAY_ETC:-/etc/pizzini-relay}"
SERVICE_USER="${PIZZINI_RELAY_USER:-pizzini-relay}"

usage() { echo "usage: $0 [--list | --credstore] <instance>   (instance: de, no, us)" >&2; exit 2; }

mode="env"
case "${1:-}" in
    --list) mode="list"; shift ;;
    --credstore) mode="credstore"; shift ;;
esac
inst="${1:-}"
case "$inst" in de | no | us) ;; *) usage ;; esac
[ "$(id -u)" = 0 ] || { echo "run as root on the relay host" >&2; exit 1; }
[ -x "$BIN" ] || { echo "$BIN not found or not executable" >&2; exit 1; }
keydir="$ETC/$inst-channel"

if [ "$mode" = list ]; then
    found=0
    for f in "$keydir"/pizzini-channel-*.key "$CREDSTORE"/pizzini-channel-"$inst"-*.key; do
        [ -e "$f" ] || continue
        found=1
        echo "== $f"
        "$BIN" channel-pub "$f"
    done
    [ "$found" = 1 ] || echo "no channel key installed for $inst"
    exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

out="$("$BIN" channel-keygen "$tmp")"
src="$(find "$tmp" -maxdepth 1 -name 'pizzini-channel-*.key' | head -n 1)"
[ -n "$src" ] || { echo "channel-keygen made no key file" >&2; exit 1; }
id="$(basename "$src" .key)"
id="${id#pizzini-channel-}"

if [ "$mode" = credstore ]; then
    mkdir -p "$CREDSTORE"
    chmod 0700 "$CREDSTORE"
    dest="$CREDSTORE/pizzini-channel-$inst-$id.key"
    [ ! -e "$dest" ] || { echo "$dest already exists" >&2; exit 1; }
    install -m 0400 -o root -g root "$src" "$dest"
else
    mkdir -p "$keydir"
    chown "$SERVICE_USER:$SERVICE_USER" "$keydir"
    chmod 0700 "$keydir"
    dest="$keydir/pizzini-channel-$id.key"
    [ ! -e "$dest" ] || { echo "$dest already exists" >&2; exit 1; }
    install -m 0400 -o "$SERVICE_USER" -g "$SERVICE_USER" "$src" "$dest"
    envfile="$ETC/$inst.env"
    if ! grep -q '^PIZZINI_RELAY_CHANNEL_KEYS=' "$envfile" 2>/dev/null; then
        echo "PIZZINI_RELAY_CHANNEL_KEYS=$keydir" >> "$envfile"
        echo "added PIZZINI_RELAY_CHANNEL_KEYS to $envfile"
    fi
fi
echo "installed $dest"
echo "$out" | grep -v '^wrote '
echo
echo "Next, on this host: systemctl restart pizzini-relay@$inst   (the relay prints the key id and fingerprint at startup)"
echo "Then copy ONLY the 'pinned key' and 'fingerprint' lines out: app list, Rust fleet list, transparency log entry."
