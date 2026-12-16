#!/bin/bash
# Checks every Pizzini relay instance end to end and pushes the result to
# Uptime Kuma: unit active, health endpoint 200, and a TCP connect to the
# instance's own onion address through tor's local SOCKS port (proves the
# descriptor is published and a circuit to the service works).
# Config: /etc/pizzini-relay/watch.env with KUMA_PUSH_URL=https://.../api/push/<token>, loaded by the unit
# (EnvironmentFile=), never sourced here. Run it with `systemctl start pizzini-relay-watch.service`.
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
INSTANZEN="de:7711 no:7712 us:7713"
# Counters between runs (failure counter, last relay counter line per instance), in the unit's RuntimeDirectory.
zaehler=/run/pizzini-relay-watch/fehllaeufe
# The installed tor version rides along in every push, so a host that fell
# behind the Tor Project's security releases shows up in the monitor.
tor_version() {
  tor --version 2>/dev/null | sed -n '1s/^Tor version \([0-9][0-9.]*[0-9]\).*/\1/p'
}
# The counter rating lives in host-lib.sh, installed next to this script. A host
# without it still gets every other check: pressure rating is an early warning, never a reason to stop.
HOST_LIB="${PIZZINI_HOST_LIB:-/usr/local/lib/pizzini/host-lib.sh}"
pressure_ok=0
# shellcheck source=scripts/deploy/host-lib.sh
[ -r "$HOST_LIB" ] && . "$HOST_LIB" 2>/dev/null && command -v relay_pressure_eval >/dev/null 2>&1 && pressure_ok=1
fehler=()
druck=()
systemctl is-active --quiet tor@default.service || systemctl is-active --quiet tor.service || fehler+=("tor down")
for i in $INSTANZEN; do
  name="${i%%:*}"; health="${i##*:}"
  systemctl is-active --quiet "pizzini-relay@$name.service" || { fehler+=("$name unit"); continue; }
  [ "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$health/healthz")" = 200 ] || fehler+=("$name health")
  if [ "$pressure_ok" = 1 ]; then
    # Last counter line of the last 20 minutes (the relay prints one only when a counter changed, so a quiet relay
    # has none). A read or parse problem leaves the line empty, which never warns.
    stats="$(timeout 15 journalctl -u "pizzini-relay@$name.service" -o cat --since -20min --no-pager 2>/dev/null | grep '^stats:' | tail -n 1)" || stats=""
    while IFS=$'\t' read -r ptext pfields; do
      [ -n "$pfields" ] && druck+=("WARNUNG $ptext $name: $pfields")
    done < <(relay_pressure_eval "$(dirname "$zaehler")/stats-$name" "$stats" 2>/dev/null)
  fi
  onion="$(cat "/var/lib/tor/pizzini-$name/hostname" 2>/dev/null)"
  ok=0; rc=""
  for _ in 1 2; do
    # SOCKS5 CONNECT through tor; reply code 0 means tor reached the onion
    # service and the relay accepted the TCP stream. The relay speaks a
    # binary protocol, so nothing beyond the handshake is sent.
    rc="$(timeout 90 python3 -I -c '
import socket, sys
h = sys.argv[1].encode()
s = socket.create_connection(("127.0.0.1", 9050), timeout=80)
s.sendall(b"\x05\x01\x00"); assert s.recv(2) == b"\x05\x00"
s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + (7777).to_bytes(2, "big"))
r = s.recv(10); print(r[1] if len(r) > 1 else "short")
' "$onion" 2>/dev/null || echo err)"
    [ "$rc" = 0 ] && { ok=1; break; }
  done
  [ "$ok" = 1 ] || fehler+=("$name onion socks=$rc")
done
# Erst der zweite Fehllauf in Folge meldet down (Kuma macht aus einem einzelnen
# Down-Push nach ~30 s einen Alarm, der naechste Lauf kommt erst 5 min spaeter).
# Zaehler im RuntimeDirectory der Unit (/run/pizzini-relay-watch), ein Neustart setzt ihn zurueck. Rueckbau: .bak-20261202
if [ "${#fehler[@]}" -eq 0 ]; then
  status=up; msg="de no us ok tor $(tor_version)"; rm -f "$zaehler"
else
  n="$(cat "$zaehler" 2>/dev/null || echo 0)"; case "$n" in ''|*[!0-9]*) n=0;; esac
  n=$((n + 1)); echo "$n" > "$zaehler"
  msg="$(IFS=,; echo "${fehler[*]}")"
  if [ "$n" -ge 2 ]; then status=down; else status=up; msg="WARNUNG Fehllauf $n: $msg"; fi
fi
# Relay pressure never turns the push down: it is a warning on top of whatever the checks found.
if [ "${#druck[@]}" -gt 0 ]; then msg="$(IFS=';'; echo "${druck[*]}"); $msg"; fi
echo "$(date -u +%FT%TZ) $status $msg"
[ -n "${KUMA_PUSH_URL:-}" ] && { command -v kuma_push >/dev/null 2>&1 && kuma_push "$KUMA_PUSH_URL" "$status" "$msg" || echo "push to Kuma not sent" >&2; } || true
[ "$status" = up ]
