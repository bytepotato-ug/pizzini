#!/usr/bin/env bash
# Add the SLH-DSA signature to log entries that only carry Ed25519.
#
# Usage:
#   scripts/cosign-transparency-log.sh <operator-key-slh-dsa.pem> [log] > new-log
#
# For entries signed before the SLH-DSA key existed (2026-12-01). Each
# line is checked first: its Ed25519 signature must verify against
# operator-key.pub.pem, otherwise the script stops and signs nothing.
# Entries that already carry sig_slh_dsa_b64 pass through unchanged. The
# SLH-DSA signature covers the same bytes as the original Ed25519 one
# (canonical entry, newline, original signed_at), so co-signing changes
# no timestamp and no entry. Review the result with
# scripts/verify-transparency-log.sh before replacing the log.

set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "usage: $0 <operator-key-slh-dsa.pem> [log]" >&2
    exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PQ_KEY="$1"
LOG="${2:-$ROOT/transparency-log.ndjson}"
ED_PUB="$ROOT/operator-key.pub.pem"
SLH_CONTEXT="pizzini-transparency-log-v1"

if ! openssl list -signature-algorithms 2>/dev/null | grep -q 'SLH-DSA-SHA2-128s'; then
    echo "error: this openssl ($(openssl version)) has no SLH-DSA; need OpenSSL 3.5 or later" >&2
    exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

n=0
while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "${line// /}" ]] && continue
    n=$((n + 1))
    if [[ -n "$(jq -r '.sig_slh_dsa_b64 // empty' <<<"$line")" ]]; then
        jq -c '.' <<<"$line"
        continue
    fi
    entry="$(jq -cS '.entry' <<<"$line")"
    signed_at="$(jq -r '.signed_at' <<<"$line")"
    printf '%s\n%s' "$entry" "$signed_at" > "$TMP/msg"
    jq -r '.sig_b64' <<<"$line" | base64 -d > "$TMP/ed.sig"
    if ! openssl pkeyutl -verify -pubin -inkey "$ED_PUB" -rawin -in "$TMP/msg" \
        -sigfile "$TMP/ed.sig" >/dev/null 2>&1; then
        echo "error: entry $n has no valid Ed25519 signature; refusing to co-sign" >&2
        exit 1
    fi
    pq="$(openssl pkeyutl -sign -inkey "$PQ_KEY" -rawin -in "$TMP/msg" \
        -pkeyopt "context-string:$SLH_CONTEXT" | base64 | tr -d '\n')"
    jq -c --arg pq "$pq" '. + {sig_slh_dsa_b64: $pq}' <<<"$line"
done < "$LOG"
echo "co-signed log: $n entries" >&2
