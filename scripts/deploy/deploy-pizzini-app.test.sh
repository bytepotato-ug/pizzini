#!/usr/bin/env bash
# Self-test for the public-page comparison in scripts/deploy/deploy-pizzini-app.sh. Sources the script (only the
# functions are defined then), builds a throwaway "dist" and uses a curl stand-in that serves a throwaway "live"
# tree. Needs no network and never runs the deploy.

# shellcheck disable=SC2015,SC2016

set -uo pipefail

DEPLOY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$DEPLOY/deploy-pizzini-app.sh"
# shellcheck source=scripts/deploy/deploy-pizzini-app.sh disable=SC1091
source "$SCRIPT"
set +e

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

fails=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; fails=$((fails + 1)); }
expect_ok() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
expect_fail() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }

DIST="$WORK/dist"; LIVE="$WORK/live"; BIN="$WORK/bin"
mkdir -p "$DIST/de/sicherheit" "$DIST/privacy" "$DIST/a" "$LIVE/de/sicherheit" "$LIVE/privacy" "$BIN"
printf '<html>start</html>\n' > "$DIST/index.html"
printf '<html>sicher</html>\n' > "$DIST/de/sicherheit/index.html"
printf '<html>privacy</html>\n' > "$DIST/privacy/index.html"
printf '<html>404</html>\n' > "$DIST/404.html"
printf 'body{}' > "$DIST/a/site.css"
cp -R "$DIST/." "$LIVE/"

# curl stand-in: serves $LIVE for the address in the last argument, answers 403 to the legal pages for any agent but
# the browser identity, 200 otherwise, logs every address and agent, and fails like curl when $FAKE_CURL_FAIL is set.
cat > "$BIN/curl" <<'FAKE'
#!/usr/bin/env bash
out=""; ua=""; url=""
while (( $# > 0 )); do
    case "$1" in
        -o) out="$2"; shift ;;
        -A) ua="$2"; shift ;;
        -w|--max-time) shift ;;
        -*) ;;
        *) url="$1" ;;
    esac
    shift
done
echo "$ua|$url" >> "$FAKE_LOG"
[[ -n "${FAKE_CURL_FAIL:-}" ]] && { echo "curl: (7) failed to connect" >&2; exit 7; }
path="${url#https://pizzini.app}"; path="${path%%\?*}"
[[ "$url" == *"?pz="* ]] || { printf '404'; exit 0; }
case "$path" in
    */) file="$FAKE_LIVE${path}index.html" ;;
    *) file="$FAKE_LIVE$path" ;;
esac
if [[ "$path" == /privacy/ && "$ua" != Mozilla/5.0* ]]; then printf '403'; exit 0; fi
if [[ -f "$file" ]]; then cat "$file" > "$out"; printf '200'; else printf '404'; fi
FAKE
chmod +x "$BIN/curl"
export FAKE_LIVE="$LIVE" FAKE_LOG="$WORK/log"
: > "$FAKE_LOG"
run() { PATH="$BIN:$PATH" web_verify_live "$DIST" https://pizzini.app 1700000000; }

# address mapping, as web/pizzini.caddy serves the files
[[ "$(web_page_path index.html)" == "/" ]] && ok "path: start page is /" || bad "path: start page is /"
[[ "$(web_page_path de/sicherheit/index.html)" == "/de/sicherheit/" ]] && ok "path: index.html stands for its directory" || bad "path: index.html stands for its directory"
[[ "$(web_page_path 404.html)" == "/404.html" ]] && ok "path: other files keep their name" || bad "path: other files keep their name"

expect_ok "identical pages pass" run
[[ "$(wc -l < "$FAKE_LOG")" -eq 4 ]] && ok "only HTML pages are fetched (4 of 5 files)" || bad "only HTML pages are fetched (4 of 5 files)"
grep -qF 'https://pizzini.app/de/sicherheit/?pz=1700000000' "$FAKE_LOG" && ok "cache-busting query is sent" || bad "cache-busting query is sent"
[[ "$(grep -c "^$WEB_UA|" "$FAKE_LOG")" -eq 4 ]] && ok "every request carries the browser identity" || bad "every request carries the browser identity"
grep -qF '/privacy/?pz=' "$FAKE_LOG" && ok "legal pages are included" || bad "legal pages are included"

printf '<html>old text</html>\n' > "$LIVE/privacy/index.html"
expect_fail "a differing page fails" run
msg="$(run 2>&1 >/dev/null)"
[[ "$msg" == *"LIVE MISMATCH /privacy/"* && "$msg" != *"LIVE MISMATCH /de/"* ]] && ok "only the differing page is named" || bad "only the differing page is named"
cp "$DIST/privacy/index.html" "$LIVE/privacy/index.html"

printf '<html>start</html>' > "$LIVE/index.html"
expect_fail "a one-byte difference fails" run
cp "$DIST/index.html" "$LIVE/index.html"

rm "$LIVE/de/sicherheit/index.html"
expect_fail "a page that answers 404 fails" run
cp "$DIST/de/sicherheit/index.html" "$LIVE/de/sicherheit/index.html"

FAKE_CURL_FAIL=1 expect_fail "a failing fetch fails" run
msg="$(FAKE_CURL_FAIL=1 run 2>&1 >/dev/null)"
[[ "$msg" == *"answer none"* ]] && ok "a failing fetch is reported per page" || bad "a failing fetch is reported per page"

mkdir -p "$WORK/empty"
expect_fail "a dist without HTML pages fails" env PATH="$BIN:$PATH" bash -c 'source "$1"; web_verify_live "$2" https://pizzini.app 1' _ "$SCRIPT" "$WORK/empty"
expect_ok "identical pages pass again" run

# the script itself: strict build, check last, rollback pointers
grep -qE '^PIZZINI_WEB_STRICT=1 node "\$ROOT/web/build.mjs"$' "$SCRIPT" && ok "the build runs with PIZZINI_WEB_STRICT=1" || bad "the build runs with PIZZINI_WEB_STRICT=1"
! grep -E '^[^#]*node .*web/build\.mjs' "$SCRIPT" | grep -qv PIZZINI_WEB_STRICT && ok "no build call without the strict flag" || bad "no build call without the strict flag"
tail -n 8 "$SCRIPT" | grep -q 'web_verify_live' && ok "the public check runs after the roll-out" || bad "the public check runs after the roll-out"
tail -n 8 "$SCRIPT" | grep -q 'web-purge.yml' && tail -n 8 "$SCRIPT" | grep -q '/root/bak-pizzini-app/' && ok "failure points to the purge workflow and the backup directory" || bad "failure points to the purge workflow and the backup directory"
last="$(grep -n 'bash -s' "$SCRIPT" | tail -1 | cut -d: -f1)"; chk="$(grep -n 'if ! web_verify_live' "$SCRIPT" | cut -d: -f1)"
(( chk > last )) && ok "the check comes after the SSH session" || bad "the check comes after the SSH session"
after="$(sed -n "${chk},\$p" "$SCRIPT" | grep -v '^ *#' | grep -v 'echo ' || true)"
[[ "$after" != *ssh* ]] && ok "the check opens no second SSH session" || bad "the check opens no second SSH session"

if (( fails > 0 )); then echo "$fails check(s) failed" >&2; exit 1; fi
echo "all deploy-pizzini-app checks passed"
