#!/bin/bash
# Checks the review contact end to end as far as the host can see and pushes the result to Uptime Kuma: unit active, the
# status file the service writes every 20 seconds is fresh, at least one relay link is up, and the contact table has room
# (a flood of first contacts could lock a reviewer out, docs/REVIEW-CONTACT.md 4 point 5).
# The real answer path (a reviewer's pairing, a text, a file, a group) is checked by `pizzini-review-probe` after each deploy.
# Config: /etc/pizzini-review-contact.kuma with KUMA_PUSH_URL=https://.../api/push/<token>, loaded by the unit
# (EnvironmentFile=), never sourced here. Run it with `systemctl start pizzini-review-contact-watch.service`.
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
STATUS=/run/pizzini-review-contact/status
MAX_CONTACTS_WARN=270
# The push helper lives in host-lib.sh (the push address carries the Kuma token and must stay out of argv). Without
# the library nothing is pushed, so the monitor goes down instead of the token landing in the process list.
HOST_LIB="${PIZZINI_HOST_LIB:-/usr/local/lib/pizzini/host-lib.sh}"
# shellcheck source=scripts/deploy/host-lib.sh
[ -r "$HOST_LIB" ] && . "$HOST_LIB" 2>/dev/null
fehler=()
systemctl is-active --quiet pizzini-review-contact.service || fehler+=("unit")
systemctl is-active --quiet tor@default.service || systemctl is-active --quiet tor.service || fehler+=("tor down")
links=0; contacts=0; groups=0
if [ -r "$STATUS" ]; then
  line="$(cat "$STATUS" 2>/dev/null)"
  unix="$(printf '%s' "$line" | sed -n 's/.*unix=\([0-9]*\).*/\1/p')"
  up="$(printf '%s' "$line" | sed -n 's/.*links=\([0-9]*\)\/.*/\1/p')"
  contacts="$(printf '%s' "$line" | sed -n 's/.*contacts=\([0-9]*\).*/\1/p')"
  groups="$(printf '%s' "$line" | sed -n 's/.*groups=\([0-9]*\).*/\1/p')"
  now="$(date +%s)"
  case "$unix" in ''|*[!0-9]*) fehler+=("status unreadable") ;; *) [ $((now - unix)) -le 120 ] || fehler+=("status stale $((now - unix))s") ;; esac
  case "$up" in ''|*[!0-9]*) fehler+=("status unreadable") ;; *) links="$up"; [ "$up" -ge 1 ] || fehler+=("no relay link") ;; esac
  case "$contacts" in ''|*[!0-9]*) contacts=0 ;; *) [ "$contacts" -le "$MAX_CONTACTS_WARN" ] || fehler+=("contact table nearly full: $contacts") ;; esac
else
  fehler+=("no status file")
fi
# The second failing run in a row reports down (Kuma turns one down push into an alarm within 30 s, the next run is 5 min
# away). The counter lives in the unit's RuntimeDirectory (/run/pizzini-review-contact-watch), a reboot resets it.
zaehler=/run/pizzini-review-contact-watch/fehllaeufe
if [ "${#fehler[@]}" -eq 0 ]; then
  status=up; msg="ok links=$links contacts=$contacts groups=$groups"; rm -f "$zaehler"
else
  n="$(cat "$zaehler" 2>/dev/null || echo 0)"; case "$n" in ''|*[!0-9]*) n=0;; esac
  n=$((n + 1)); echo "$n" > "$zaehler"
  msg="$(IFS=,; echo "${fehler[*]}")"
  if [ "$n" -ge 2 ]; then status=down; else status=up; msg="WARNUNG Fehllauf $n: $msg"; fi
fi
echo "$(date -u +%FT%TZ) $status $msg"
[ -n "${KUMA_PUSH_URL:-}" ] && { command -v kuma_push >/dev/null 2>&1 && kuma_push "$KUMA_PUSH_URL" "$status" "$msg" || echo "push to Kuma not sent" >&2; } || true
[ "$status" = up ]
