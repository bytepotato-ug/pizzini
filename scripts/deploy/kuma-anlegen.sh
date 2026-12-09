#!/bin/bash
# Run on monitoring-1 as root. Creates the Kuma group "Pizzini" and a push
# monitor "Pizzini Relays (<host>)" (interval 15 min, notification of the
# template) and stores the push URL as KUMA_PUSH_URL=... in
# /etc/pizzini-relay-<host>.kuma (root 600). Never prints the token.
#   scp scripts/deploy/kuma-anlegen.sh monitoring-1:/root/ && ssh monitoring-1 'bash /root/kuma-anlegen.sh affiliate-3; rm -f /root/kuma-anlegen.sh'
# With a second argument `review-contact` it creates "Pizzini Prüfkontakt (<host>)" (docs/REVIEW-CONTACT.md) in the same
# group instead, URL in /etc/pizzini-review-contact-<host>.kuma.
# Kuma is stopped for about 30 s under the monitoring-stack lock. Aborts if the
# monitor or the file exists already. Clones an existing group and push monitor.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
HOST="${1:?usage: kuma-anlegen.sh <host> [review-contact]}"
case "$HOST" in *[!A-Za-z0-9.-]*) echo "ABORT: bad host name"; exit 2 ;; esac
ART="${2:-relays}"
case "$ART" in
    relays) TITEL="Pizzini Relays ($HOST)"; DATEI="/etc/pizzini-relay-$HOST.kuma"
            BESCHR="pizzini-relay-watch on $HOST every 5 min: units, health endpoints and SOCKS connect to all three onion addresses (de, no, us)." ;;
    review-contact) TITEL="Pizzini Pruefkontakt ($HOST)"; DATEI="/etc/pizzini-review-contact-$HOST.kuma"
            BESCHR="pizzini-review-contact-watch on $HOST every 5 min: unit, fresh status file, at least one relay link, room in the contact table (docs/REVIEW-CONTACT.md)." ;;
    *) echo "ABORT: second argument must be review-contact"; exit 2 ;;
esac
C=monitoring-uptime-kuma-1; F="$DATEI"; VORLAGE_PUSH=180; VORLAGE_GRUPPE=151; INTERVALL=900
[ ! -e "$F" ] || { echo "ABORT: $F exists"; exit 1; }
DB="$(docker inspect "$C" -f '{{range .Mounts}}{{if eq .Destination "/app/data"}}{{.Source}}{{end}}{{end}}')/kuma.db"
[ -f "$DB" ] || { echo "ABORT: kuma.db not found"; exit 1; }
BASIS="$(grep -ho 'https://[A-Za-z0-9.-]*/api/push/' /etc/service-watch.env 2>/dev/null | head -n 1 || true)"
[ -n "$BASIS" ] || { echo "ABORT: Kuma push base not readable from /etc/service-watch.env"; exit 1; }
exec 9>/run/lock/monitoring-stack.lock
flock -w 120 9 || { echo "ABORT: monitoring stack locked"; exit 1; }
STEMPEL="$(date -u +%Y%m%d-%H%M%S)"; BAK="$DB.bak-pizzini-$STEMPEL"
python3 - "$DB" "$BAK" <<'PY'
import sqlite3, sys
a = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True); b = sqlite3.connect(sys.argv[2]); a.backup(b); b.close()
print("before: %d monitors, fk errors %d | backup %s" % (a.execute("select count(*) from monitor").fetchone()[0],
      a.execute("select count(*) from pragma_foreign_key_check").fetchone()[0], sys.argv[2]))
PY
t0=$(date +%s)
docker stop -t 30 "$C" >/dev/null
zurueck() { echo "ERROR, restoring $BAK"; cp "$BAK" "$DB"; rm -f "$DB-wal" "$DB-shm"; docker start "$C" >/dev/null; exit 1; }
python3 - "$DB" "$F" "$VORLAGE_PUSH" "$VORLAGE_GRUPPE" "$INTERVALL" "$BASIS" "$HOST" "$TITEL" "$BESCHR" <<'PY' || zurueck
import sqlite3, sys, secrets, string, os
db, f, vp, vg, intervall, basis, host, titel, beschr = sys.argv[1:]
c = sqlite3.connect(db); c.execute("pragma foreign_keys = on")
assert c.execute("select type from monitor where id=?", (int(vp),)).fetchone()[0] == "push"
assert c.execute("select type from monitor where id=?", (int(vg),)).fetchone()[0] == "group"
assert not c.execute("select 1 from monitor where name=?", (titel,)).fetchone(), "exists: " + titel
spalten = [r[1] for r in c.execute("pragma table_info(monitor)") if r[1] != "id"]
liste = ", ".join('"%s"' % s for s in spalten)
g = c.execute("select id from monitor where name='Pizzini' and type='group'").fetchone()
if g: gruppe = g[0]
else:
    gruppe = c.execute("insert into monitor (%s) select %s from monitor where id=?" % (liste, liste), (int(vg),)).lastrowid
    c.execute("update monitor set name='Pizzini', parent=NULL, active=1, created_date=datetime('now'), description='Pizzini messenger (relays as Tor onion services)' where id=?", (gruppe,))
    for (n,) in c.execute("select notification_id from monitor_notification where monitor_id=?", (int(vg),)).fetchall():
        c.execute("insert into monitor_notification (monitor_id, notification_id) values (?, ?)", (gruppe, n))
token = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32))
werte = ", ".join("?" if s == "push_token" else '"%s"' % s for s in spalten)
neu = c.execute("insert into monitor (%s) select %s from monitor where id=?" % (liste, werte), (token, int(vp))).lastrowid
c.execute("update monitor set name=?, parent=?, interval=?, retry_interval=300, maxretries=1, resend_interval=0, active=1, created_date=datetime('now'), description=? where id=?",
          (titel, gruppe, int(intervall), beschr, neu))
for (n,) in c.execute("select notification_id from monitor_notification where monitor_id=?", (int(vp),)).fetchall():
    c.execute("insert into monitor_notification (monitor_id, notification_id) values (?, ?)", (neu, n))
assert c.execute("select count(*) from pragma_foreign_key_check").fetchone()[0] == 0
c.commit()
with open(f, "w") as aus: aus.write("KUMA_PUSH_URL=%s%s\n" % (basis, token))
os.chmod(f, 0o600)
print("group %d Pizzini | monitor %d %s | interval %s s | notifications %s" % (gruppe, neu, titel, intervall,
      [r[0] for r in c.execute("select notification_id from monitor_notification where monitor_id=?", (neu,))]))
print("after: %d monitors, fk errors %d, integrity %s" % (c.execute("select count(*) from monitor").fetchone()[0],
      c.execute("select count(*) from pragma_foreign_key_check").fetchone()[0], c.execute("pragma integrity_check").fetchone()[0]))
PY
docker start "$C" >/dev/null
for _ in $(seq 1 60); do [ "$(docker inspect "$C" -f '{{.State.Health.Status}}' 2>/dev/null)" = healthy ] && break; sleep 2; done
echo "kuma back after $(( $(date +%s) - t0 )) s: $(docker ps --filter "name=^$C\$" --format '{{.Status}}') | $F $(stat -c '%a %U' "$F")"
