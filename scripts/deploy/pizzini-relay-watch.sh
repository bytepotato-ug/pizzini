#!/bin/bash
# Checks every Pizzini relay instance end to end and pushes the result to
# Uptime Kuma: unit active, health endpoint 200, and a TCP connect to the
# instance's own onion address through tor's local SOCKS port (proves the
# descriptor is published and a circuit to the service works).
# Config: /etc/pizzini-relay/watch.env with KUMA_PUSH_URL=https://.../api/push/<token>
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
INSTANZEN="de:7711 no:7712 us:7713"
fehler=()
systemctl is-active --quiet tor@default.service || systemctl is-active --quiet tor.service || fehler+=("tor down")
for i in $INSTANZEN; do
  name="${i%%:*}"; health="${i##*:}"
  systemctl is-active --quiet "pizzini-relay@$name.service" || { fehler+=("$name unit"); continue; }
  [ "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$health/healthz")" = 200 ] || fehler+=("$name health")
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
# Zaehler in /run, ein Neustart setzt ihn zurueck. Rueckbau: .bak-20261202
zaehler=/run/pizzini-relay-watch.fehllaeufe
if [ "${#fehler[@]}" -eq 0 ]; then
  status=up; msg="de no us ok"; rm -f "$zaehler"
else
  n="$(cat "$zaehler" 2>/dev/null || echo 0)"; case "$n" in ''|*[!0-9]*) n=0;; esac
  n=$((n + 1)); echo "$n" > "$zaehler"
  msg="$(IFS=,; echo "${fehler[*]}")"
  if [ "$n" -ge 2 ]; then status=down; else status=up; msg="WARNUNG Fehllauf $n: $msg"; fi
fi
echo "$(date -u +%FT%TZ) $status $msg"
if [ -r /etc/pizzini-relay/watch.env ]; then
  # shellcheck disable=SC1091
  . /etc/pizzini-relay/watch.env
  [ -n "${KUMA_PUSH_URL:-}" ] && curl -s -m 20 -o /dev/null -G "$KUMA_PUSH_URL" --data-urlencode "status=$status" --data-urlencode "msg=$msg" || true
fi
[ "$status" = up ]
