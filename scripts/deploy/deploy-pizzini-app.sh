#!/usr/bin/env bash
# Deploy pizzini.app (security.txt plus a redirect) to web-1.
#
#   scripts/deploy/deploy-pizzini-app.sh [ssh-host]   (default: web-1)
#
# Copies web/pizzini.caddy to /etc/caddy/pizzini.caddy and
# web/.well-known/security.txt to /var/www/pizzini.app/.well-known/,
# adds the import to the Caddyfile if missing, validates, reloads, and
# checks the result on the server itself. One SSH session, so one
# Keyhatch approval. The previous files are kept as *.bak-<stamp>.
# Needs the origin certificate /etc/ssl/pizzini.app.pem on the server;
# the first run installs it with PIZZINI_APP_CERT=<path to the PEM>.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HOST="${1:-web-1}"
"$ROOT/scripts/check-security-txt.sh"

KEYHATCH=/Applications/Keyhatch.app/Contents/Helpers/keyhatch
SSH=(ssh "$HOST")
if [[ -x "$KEYHATCH" ]]; then
    SSH=("$KEYHATCH" with --reason "pizzini.app: security.txt und Caddy-Datei auf $HOST ausrollen" --seconds 120 -- ssh "$HOST")
fi

# The files travel inside the script (base64 tar), because ssh forwards
# only one stdin and that one carries the script.
PAYLOAD="$(tar -C "$ROOT/web" -cf - pizzini.caddy .well-known/security.txt | base64 | tr -d '\n')"
CERT_B64=""
if [[ -n "${PIZZINI_APP_CERT:-}" ]]; then
    # One-time setup: the Cloudflare origin certificate (public data).
    CERT_B64="$(base64 < "$PIZZINI_APP_CERT" | tr -d '\n')"
fi

{
printf 'PAYLOAD=%q\nCERT_B64=%q\n' "$PAYLOAD" "$CERT_B64"
cat <<'REMOTE'
set -euo pipefail
STAMP="$(date -u +%Y%m%d-%H%M%S)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
printf '%s' "$PAYLOAD" | base64 -d | tar -C "$WORK" -xf -
if [[ -n "$CERT_B64" ]]; then
    printf '%s' "$CERT_B64" | base64 -d > "$WORK/cert.pem"
    # The certificate must belong to the key that stays on this server.
    [[ "$(openssl x509 -in "$WORK/cert.pem" -noout -pubkey | openssl sha256)" == \
       "$(openssl pkey -in /etc/ssl/pizzini.app.key -pubout | openssl sha256)" ]] \
        || { echo "certificate does not match /etc/ssl/pizzini.app.key" >&2; exit 1; }
    if [[ -e /etc/ssl/pizzini.app.pem ]]; then cp -p /etc/ssl/pizzini.app.pem "/etc/ssl/pizzini.app.pem.bak-$STAMP"; fi
    install -m 644 "$WORK/cert.pem" /etc/ssl/pizzini.app.pem
fi
test -s /etc/ssl/pizzini.app.pem || { echo "missing /etc/ssl/pizzini.app.pem" >&2; exit 1; }
for f in /etc/caddy/pizzini.caddy /var/www/pizzini.app/.well-known/security.txt; do
    if [[ -e "$f" ]]; then cp -p "$f" "$f.bak-$STAMP"; fi
done
install -d -m 755 /var/www/pizzini.app/.well-known
install -m 644 "$WORK/.well-known/security.txt" /var/www/pizzini.app/.well-known/security.txt
install -m 644 "$WORK/pizzini.caddy" /etc/caddy/pizzini.caddy
if ! grep -qx 'import /etc/caddy/pizzini.caddy' /etc/caddy/Caddyfile; then
    cp -p /etc/caddy/Caddyfile "/etc/caddy/Caddyfile.bak-$STAMP"
    printf '\nimport /etc/caddy/pizzini.caddy\n' >> /etc/caddy/Caddyfile
fi
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 \
    || { caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile; exit 1; }
systemctl reload caddy
sleep 1
body="$(curl -sS --resolve pizzini.app:443:127.0.0.1 -k https://pizzini.app/.well-known/security.txt)"
cmp -s <(printf '%s\n' "$body") "$WORK/.well-known/security.txt" || { echo "served security.txt differs" >&2; exit 1; }
loc="$(curl -sS -o /dev/null -w '%{redirect_url}' --resolve pizzini.app:443:127.0.0.1 -k https://pizzini.app/)"
[[ "$loc" == "https://github.com/bytepotato-ug/pizzini" ]] || { echo "redirect wrong: $loc" >&2; exit 1; }
echo "deployed on $(hostname) at $STAMP: security.txt served, / redirects to GitHub"
REMOTE
} | "${SSH[@]}" 'bash -s'
