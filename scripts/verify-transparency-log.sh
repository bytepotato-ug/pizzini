#!/usr/bin/env bash
# Verify every entry of the transparency log with both operator keys.
#
# Usage:
#   scripts/verify-transparency-log.sh [log] [ed25519-pub.pem] [slh-dsa-pub.pem]
#
# Defaults: transparency-log.ndjson, operator-key.pub.pem and
# operator-key-slh-dsa.pub.pem in the repository root. For each line it
# rebuilds the signing input exactly as scripts/sign-transparency-entry.sh
# does (`jq -cS` of the entry, a newline, the signed_at string) and checks
#
#   sig_b64          Ed25519 against the Ed25519 public key
#   sig_slh_dsa_b64  SLH-DSA-SHA2-128s against the SLH-DSA public key,
#                    FIPS 205 context string "pizzini-transparency-log-v1"
#
# An entry passes only if both verify; a missing sig_slh_dsa_b64 fails.
# This is the same rule the app applies (TransparencyLog.verify). Exit 0
# when every entry passes, 1 otherwise. Needs jq and OpenSSL 3.5 or later.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOG="${1:-$ROOT/transparency-log.ndjson}"
ED_PUB="${2:-$ROOT/operator-key.pub.pem}"
SLH_PUB="${3:-$ROOT/operator-key-slh-dsa.pub.pem}"
SLH_CONTEXT="pizzini-transparency-log-v1"

if ! openssl list -signature-algorithms 2>/dev/null | grep -q 'SLH-DSA-SHA2-128s'; then
    echo "error: this openssl ($(openssl version)) has no SLH-DSA; need OpenSSL 3.5 or later" >&2
    exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

n=0
bad=0
while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "${line// /}" ]] && continue
    n=$((n + 1))
    entry="$(jq -cS '.entry' <<<"$line")"
    signed_at="$(jq -r '.signed_at' <<<"$line")"
    sha="$(jq -r '.entry.binary_sha256' <<<"$line")"
    printf '%s\n%s' "$entry" "$signed_at" > "$TMP/msg"
    jq -r '.sig_b64 // empty' <<<"$line" | base64 -d > "$TMP/ed.sig"
    jq -r '.sig_slh_dsa_b64 // empty' <<<"$line" | base64 -d > "$TMP/slh.sig"

    ed="FAIL"
    if [[ -s "$TMP/ed.sig" ]] && openssl pkeyutl -verify -pubin -inkey "$ED_PUB" -rawin \
        -in "$TMP/msg" -sigfile "$TMP/ed.sig" >/dev/null 2>&1; then
        ed="ok"
    fi
    slh="FAIL"
    if [[ ! -s "$TMP/slh.sig" ]]; then
        slh="MISSING"
    elif openssl pkeyutl -verify -pubin -inkey "$SLH_PUB" -rawin -in "$TMP/msg" \
        -sigfile "$TMP/slh.sig" -pkeyopt "context-string:$SLH_CONTEXT" >/dev/null 2>&1; then
        slh="ok"
    fi
    echo "entry $n  binary ${sha:0:16}  signed_at $signed_at  ed25519 $ed  slh-dsa $slh"
    if [[ "$ed" != "ok" || "$slh" != "ok" ]]; then
        bad=$((bad + 1))
    fi
done < "$LOG"

if [[ $n -eq 0 ]]; then
    echo "error: no entries in $LOG" >&2
    exit 1
fi
if [[ $bad -ne 0 ]]; then
    echo "FAILED: $bad of $n entries do not carry two valid signatures" >&2
    exit 1
fi
echo "OK: all $n entries carry a valid Ed25519 and a valid SLH-DSA signature"
