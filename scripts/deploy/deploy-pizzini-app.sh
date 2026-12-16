#!/usr/bin/env bash
# Deploy pizzini.app (static site with legal and support pages) to web-1.
#
#   scripts/deploy/deploy-pizzini-app.sh [ssh-host]   (default: web-1)
#
# Builds web/ into web/dist with the real contact values (KONTAKT_WERTE, see web/build.mjs; the repository is public,
# so the values live outside it), runs the house contact-protection check when the workspace copy is present, then
# ships dist/ and web/pizzini.caddy in ONE SSH session (one Keyhatch approval). On the server: backup of the web root,
# the Caddy file and the Caddyfile under /root/bak-pizzini-app/, swap of the web root, `caddy validate`, reload, and a
# check on the server itself (pages 200, legal pages 200 for a browser and 403 for automated clients). A failed check
# restores the Caddy file. Needs the origin certificate /etc/ssl/pizzini.app.pem; the first run installs it with
# PIZZINI_APP_CERT=<path to the PEM>. Cloudflare cache: HTML is revalidated and assets carry a content hash, so no purge
# is needed; after a deploy run the workflow "Purge Cloudflare cache" (web-purge.yml) if you want the edge emptied.
# Last step, from this Mac and over plain HTTPS (no second SSH session): every HTML page of the build is fetched from
# https://pizzini.app with a cache-busting query and compared byte for byte (sha256) with the built file. The server's own
# check cannot see what the public gets (edge cache, a page that was never swapped in); this one can. A difference fails
# the run.
#
# The file can be sourced (the tests do): only the functions are defined then.

set -euo pipefail

# Browser identity: the legal pages answer everything else with 403.
WEB_UA='Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15'

web_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# Address path of a built file, as web/pizzini.caddy serves it: index.html stands for its directory.
web_page_path() { # path relative to dist
    case "$1" in
        index.html) echo "/" ;;
        */index.html) echo "/${1%index.html}" ;;
        *) echo "/$1" ;;
    esac
}

# Fetch every HTML page of DIST from BASE (with ?pz=STAMP so no cache answers) and compare the body with the built
# file. Prints one line per page that differs, cannot be fetched or does not answer 200; returns 1 if there was any,
# also when DIST has no HTML page at all.
web_verify_live() { # dist base stamp
    local dist="$1" base="$2" stamp="$3" f rel path code want got n=0 bad=0 body
    body="$(mktemp -d)"
    while IFS= read -r f; do
        rel="${f#"$dist"/}"
        path="$(web_page_path "$rel")"
        n=$((n + 1))
        code="$(curl -sS --max-time 30 -A "$WEB_UA" -o "$body/page" -w '%{http_code}' "$base$path?pz=$stamp" 2>/dev/null)" || code="none"
        if [[ "$code" != "200" ]]; then
            echo "LIVE MISMATCH $path: answer $code instead of 200" >&2; bad=$((bad + 1)); continue
        fi
        want="$(web_sha256 "$f")"; got="$(web_sha256 "$body/page")"
        if [[ "$want" != "$got" ]]; then
            echo "LIVE MISMATCH $path: live sha256 $got, build $want" >&2; bad=$((bad + 1))
        fi
    done < <(find "$dist" -type f -name '*.html' | LC_ALL=C sort)
    rm -rf "$body"
    if (( n == 0 )); then echo "LIVE CHECK: no HTML page found in $dist" >&2; return 1; fi
    if (( bad > 0 )); then echo "LIVE CHECK: $bad of $n pages differ from the build" >&2; return 1; fi
    echo "live check: $n HTML pages on $base are byte-identical to the build"
}

if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return 0; fi

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HOST="${1:-web-1}"
"$ROOT/scripts/check-security-txt.sh"
# Strict build: a page that needs something the build cannot supply must stop the deploy, not ship half a site.
PIZZINI_WEB_STRICT=1 node "$ROOT/web/build.mjs"

# House check (it knows the values of the operator and finds them in any form). Present on the operator's Macs only.
PRUEFER="$HOME/Software/workspace/vorlagen/kontaktschutz/pruefe-dist.mjs"
WERTE="${KONTAKT_WERTE:-$HOME/Software/BytePotato/kontakt/kontakt-werte.json}"
if [[ -f "$PRUEFER" ]]; then
    node "$PRUEFER" "$ROOT/web/dist" "$WERTE" \
        --erlaubt '(^|/)(privacy|datenschutz|imprint|impressum)/index\.html$' \
        --pflicht '(^|/)(imprint|impressum)/index\.html$=name,strasse,ort,mail' \
        --pflicht '(^|/)(privacy|datenschutz)/index\.html$=strasse,ort,mail'
else
    echo "note: house contact check not found, relying on the check inside web/build.mjs" >&2
fi

KEYHATCH=/Applications/Keyhatch.app/Contents/Helpers/keyhatch
SSH=(ssh "$HOST")
if [[ -x "$KEYHATCH" ]]; then
    SSH=("$KEYHATCH" with --reason "${KEYHATCH_REASON:-pizzini.app: Website und Caddy-Datei auf $HOST ausrollen}" --seconds 180 -- ssh "$HOST")
fi

# The files travel inside the script (base64 tar), because ssh forwards only one stdin and that one carries the script.
PAYLOAD="$(tar -C "$ROOT/web/dist" -cf - . | base64 | tr -d '\n')"
CADDY_B64="$(base64 < "$ROOT/web/pizzini.caddy" | tr -d '\n')"
CERT_B64=""
if [[ -n "${PIZZINI_APP_CERT:-}" ]]; then
    # One-time setup: the Cloudflare origin certificate (public data).
    CERT_B64="$(base64 < "$PIZZINI_APP_CERT" | tr -d '\n')"
fi

{
printf 'PAYLOAD=%q\nCADDY_B64=%q\nCERT_B64=%q\n' "$PAYLOAD" "$CADDY_B64" "$CERT_B64"
cat <<'REMOTE'
set -euo pipefail
STAMP="$(date -u +%Y%m%d-%H%M%S)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
BAK="/root/bak-pizzini-app"
SITE=/var/www/pizzini.app
install -d -m 700 "$BAK"
mkdir "$WORK/dist"
printf '%s' "$PAYLOAD" | base64 -d | tar -C "$WORK/dist" -xf -
printf '%s' "$CADDY_B64" | base64 -d > "$WORK/pizzini.caddy"
test -s "$WORK/dist/index.html" -a -s "$WORK/dist/.well-known/security.txt" || { echo "payload incomplete" >&2; exit 1; }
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

# Backup: the web root as it is now, the Caddy file, the Caddyfile. Backups never live in the web root.
[[ -d "$SITE" ]] && tar -C "$SITE" -czf "$BAK/site-$STAMP.tgz" .
[[ -e /etc/caddy/pizzini.caddy ]] && cp -p /etc/caddy/pizzini.caddy "$BAK/pizzini.caddy-$STAMP"
cp -p /etc/caddy/Caddyfile "$BAK/Caddyfile-$STAMP"

restore() {
    echo "check failed, restoring the previous Caddy file and web root" >&2
    [[ -e "$BAK/pizzini.caddy-$STAMP" ]] && install -m 644 "$BAK/pizzini.caddy-$STAMP" /etc/caddy/pizzini.caddy
    cp -p "$BAK/Caddyfile-$STAMP" /etc/caddy/Caddyfile
    if [[ -f "$BAK/site-$STAMP.tgz" ]]; then rm -rf "$SITE.restore"; mkdir "$SITE.restore"; tar -C "$SITE.restore" -xzf "$BAK/site-$STAMP.tgz"; rm -rf "$SITE"; mv "$SITE.restore" "$SITE"; fi
    systemctl reload caddy || true
}

# Swap the web root: the new tree goes next to the old one, then the two names trade places.
rm -rf "$SITE.new"; mkdir -p "$SITE.new"
cp -a "$WORK/dist/." "$SITE.new/"
chmod -R a+rX "$SITE.new"
install -m 644 "$WORK/pizzini.caddy" /etc/caddy/pizzini.caddy
if ! grep -qx 'import /etc/caddy/pizzini.caddy' /etc/caddy/Caddyfile; then
    printf '\nimport /etc/caddy/pizzini.caddy\n' >> /etc/caddy/Caddyfile
fi
if ! caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1; then
    caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile || true
    restore; rm -rf "$SITE.new"; exit 1
fi
[[ -d "$SITE" ]] && mv "$SITE" "$SITE.prev"
mv "$SITE.new" "$SITE"
systemctl reload caddy
sleep 1

U_SAFARI='Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15'
code() { curl -sS -o /dev/null -w '%{http_code}' --resolve pizzini.app:443:127.0.0.1 -k -A "$1" "https://pizzini.app$2"; }
fail=0
chk() { # expected code, user agent, path
    local got; got="$(code "$2" "$3")"
    if [[ "$got" != "$1" ]]; then echo "FAIL $3 (UA ${2:0:12}...): expected $1, got $got" >&2; fail=1; fi
}
for p in / /de/ /business/ /de/unternehmen/ /security/ /de/sicherheit/ /journalists/ /de/journalisten/ /compare/ /de/vergleich/ /support/ /hilfe/ /terms/ /nutzungsbedingungen/ /privacy/ /datenschutz/ /imprint/ /impressum/ /robots.txt /sitemap.xml /llms.txt /.well-known/security.txt /og/en.png /og/de.png; do chk 200 "$U_SAFARI" "$p"; done
# The page's own script, stylesheet and fonts must be reachable (their names carry a content hash, read from the start page).
for a in $(curl -sS --resolve pizzini.app:443:127.0.0.1 -k -A "$U_SAFARI" https://pizzini.app/ | grep -oE '/a/[A-Za-z0-9._-]+\.(css|js|woff2)' | sort -u); do chk 200 "$U_SAFARI" "$a"; done
for p in /privacy/ /datenschutz/ /imprint/ /impressum/; do
    chk 403 "Googlebot/2.1 (+http://www.google.com/bot.html)" "$p"
    chk 403 "Mozilla/5.0 (compatible; GPTBot/1.1; +https://openai.com/gptbot)" "$p"
    chk 403 "curl/8.7.1" "$p"
    chk 403 "" "$p"
done
chk 404 "$U_SAFARI" /.git/config
chk 404 "$U_SAFARI" /nope
if [[ "$fail" -ne 0 ]]; then restore; rm -rf "$SITE.prev"; exit 1; fi
rm -rf "$SITE.prev"
echo "deployed on $(hostname) at $STAMP: 18 pages, legal pages 200 for a browser and 403 for automated clients; backup in $BAK"
REMOTE
} | "${SSH[@]}" 'bash -s'

if ! web_verify_live "$ROOT/web/dist" "https://pizzini.app" "$(date +%s)"; then
    echo "The server swapped the site in, but the public pages do not match the build." >&2
    echo "Edge cache: run the workflow .github/workflows/web-purge.yml (Purge Cloudflare cache) and repeat the check." >&2
    echo "Roll back: the previous web root, Caddy file and Caddyfile are in /root/bak-pizzini-app/ on $HOST (site-<stamp>.tgz, pizzini.caddy-<stamp>, Caddyfile-<stamp>)." >&2
    exit 1
fi
