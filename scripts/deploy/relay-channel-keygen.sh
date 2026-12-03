#!/usr/bin/env bash
# Make (or list) the post-quantum channel keys of one relay instance, ON the relay host (docs/PROTOCOL.md 7.14.1, 7.14.8).
#
#   relay-channel-keygen.sh <instance>            make a key for pizzini-relay@<instance> (de, no, us)
#   relay-channel-keygen.sh --list <instance>     print the PUBLIC half of every key installed for the instance
#
# The private key is made by the relay binary itself (`pizzini-relay channel-keygen`), written 0400, and installed as a systemd
# credential: /etc/credstore/pizzini-channel-<instance>-<key id>.key, root:root, 0400. The unit imports it
# (`ImportCredential=pizzini-channel-%i-*` in pizzini-relay@.service), the service sees it in $CREDENTIALS_DIRECTORY as a file only
# it can read, and the relay loads every `pizzini-channel-*.key` there. The key never leaves the host and is never in a repository.
# Only the PUBLIC output (the "pinned key" hex and the fingerprint) is copied out: into the app (RelayRegistry.swift
# `RelayChannelKeys.bundledHex`, client-core `BUNDLED_PQ_KEYS`) and into the transparency log entry of the relay build.
#
# Making a key does not change what the relay does until the service is restarted. Making a SECOND key is a rotation (7.14.7):
# the relay then serves both, and the old file is removed only after the apps that pin only the old key are out of use.
set -euo pipefail
umask 077

BIN="${PIZZINI_RELAY_BIN:-/usr/local/bin/pizzini-relay}"
CREDSTORE="${PIZZINI_CREDSTORE:-/etc/credstore}"

usage() { echo "usage: $0 [--list] <instance>   (instance: de, no, us)" >&2; exit 2; }

mode="make"
if [ "${1:-}" = "--list" ]; then mode="list"; shift; fi
inst="${1:-}"
case "$inst" in de | no | us) ;; *) usage ;; esac
[ "$(id -u)" = 0 ] || { echo "run as root on the relay host" >&2; exit 1; }
[ -x "$BIN" ] || { echo "$BIN not found or not executable" >&2; exit 1; }

if [ "$mode" = list ]; then
    found=0
    for f in "$CREDSTORE"/pizzini-channel-"$inst"-*.key; do
        [ -e "$f" ] || continue
        found=1
        echo "== $f"
        "$BIN" channel-pub "$f"
    done
    [ "$found" = 1 ] || echo "no channel key installed for $inst"
    exit 0
fi

mkdir -p "$CREDSTORE"
chmod 0700 "$CREDSTORE"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

out="$("$BIN" channel-keygen "$tmp")"
src="$(find "$tmp" -maxdepth 1 -name 'pizzini-channel-*.key' | head -n 1)"
[ -n "$src" ] || { echo "channel-keygen made no key file" >&2; exit 1; }
id="$(basename "$src" .key)"
id="${id#pizzini-channel-}"
dest="$CREDSTORE/pizzini-channel-$inst-$id.key"
[ ! -e "$dest" ] || { echo "$dest already exists" >&2; exit 1; }
install -m 0400 -o root -g root "$src" "$dest"
echo "installed $dest"
echo "$out" | grep -v '^wrote '
echo
echo "Next, on this host: systemctl restart pizzini-relay@$inst   (the relay prints the key id and fingerprint at startup)"
echo "Then copy ONLY the 'pinned key' and 'fingerprint' lines out: app list, Rust fleet list, transparency log entry."
