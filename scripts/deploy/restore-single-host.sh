#!/bin/bash
# Restores the three Pizzini relays from the backups of 2026-10-23 onto ONE
# host, each as its own instance (pizzini-relay@de/no/us) behind its original
# onion address, so the app needs no change.
#
# Run as root on the target. Expects in /root/pizzini-restore/:
#   pizzini-relay.tgz (de), pizzini-relay-no.tgz, pizzini-relay-us.tgz,
#   pizzini-relay (the program to install, see below)
#   pizzini-relay@.service, pizzini-relay-watch.sh, pizzini-relay-watch.service,
#   pizzini-relay-watch.timer, torrc-pizzini.conf, host-lib.sh
# and optionally /etc/pizzini-relay/watch.env (KUMA_PUSH_URL=...).
#
# The relay program comes from the operator, never from the backup archives:
# BIN_SHA (environment, mandatory, 64 hex digits) is the SHA-256 the operator
# took from the transparency log, and /root/pizzini-restore/pizzini-relay must
# hash to it. The operator stages the file beforehand with
# scripts/release-gate.sh relay. A build that was revoked since the backup
# therefore cannot be restored by accident.
#
# Keeps the host's firewall (ufw, inbound SSH only); tor needs outbound only.
# (nftables-pizzini.rules is for hosts set up with bootstrap.sh, not loaded here.)
# tor is installed from the Tor Project's package source, like on a bootstrapped host.
# Idempotent: refuses to overwrite existing onion or state directories.
# The relay's chain state is part of the backup: a restored older state makes
# the relay reject every chain that moved on since, and the senders see no
# error. Before a state directory is written, an existing one is copied to
# /root/pizzini-restore-backup-<UTC time>/<instance> (0700, never overwritten).
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
STAGE=/root/pizzini-restore
SAFETY_COPY="/root/pizzini-restore-backup-$(date -u +%Y%m%dT%H%M%SZ)"
# instance:archive:onion:relay-port:health-port
INSTANZEN=(
  "de:pizzini-relay.tgz:pizzini2rblrswjmq7axintrq55lhnqwudf7vawckrt3toqps26vxxyd.onion:7701:7711"
  "no:pizzini-relay-no.tgz:pizzini3gqotemflwi3i5sq73bqntk4thllpmfu6fmnbezlprsy5wmid.onion:7702:7712"
  "us:pizzini-relay-us.tgz:pizzini4cape4upnom4xbaugbyewdlcey5wnczcnxwuwibd3butsuyad.onion:7703:7713"
)
[ "$EUID" -eq 0 ] || { echo "run as root"; exit 1; }
for f in pizzini-relay pizzini-relay.tgz pizzini-relay-no.tgz pizzini-relay-us.tgz pizzini-relay@.service \
         pizzini-relay-watch.sh pizzini-relay-watch.service pizzini-relay-watch.timer \
         torrc-pizzini.conf host-lib.sh; do
  [ -f "$STAGE/$f" ] || { echo "missing $STAGE/$f"; exit 1; }
done
# shellcheck source=scripts/deploy/host-lib.sh
source "$STAGE/host-lib.sh"
restore_binary_check "${BIN_SHA:-}" "$STAGE/pizzini-relay" || { echo "ABORT: the staged relay program is not the one named in BIN_SHA"; exit 1; }
for i in "${INSTANZEN[@]}"; do
  IFS=: read -r name _ _ _ _ <<<"$i"
  [ ! -e "/var/lib/tor/pizzini-$name" ] && [ ! -e "/var/lib/pizzini-relay/$name" ] \
    || { echo "ABORT: /var/lib/tor/pizzini-$name or /var/lib/pizzini-relay/$name exists already"; exit 1; }
done

echo "[1] packages"
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
tor_install_from_torproject
systemctl stop tor.service tor@default.service 2>/dev/null || true

echo "[2] user and directories"
getent passwd pizzini-relay >/dev/null || useradd --system --no-create-home --home /var/lib/pizzini-relay --shell /usr/sbin/nologin pizzini-relay
install -d -m 0750 -o root -g pizzini-relay /etc/pizzini-relay
install -d -m 0755 -o root -g root /var/lib/pizzini-relay

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
TORCONF="$TMP/pizzini.conf"
{ echo "# Pizzini relays, one onion service per instance (restore-single-host.sh)"
  tor_render_global "$STAGE/torrc-pizzini.conf"
} > "$TORCONF"
APNS_SHA=""
for i in "${INSTANZEN[@]}"; do
  IFS=: read -r name archiv onion port health <<<"$i"
  echo "[3] instance $name"
  d="$TMP/$name"; mkdir -p "$d"
  tar -xzf "$STAGE/$archiv" -C "$d" etc/pizzini-relay var/lib/pizzini-relay var/lib/tor/pizzini
  [ "$(cat "$d/var/lib/tor/pizzini/hostname")" = "$onion" ] || { echo "ABORT: $archiv holds a different onion"; exit 1; }
  a="$(sha256sum "$d/etc/pizzini-relay/apns-auth.p8" | cut -d' ' -f1)"
  [ -z "$APNS_SHA" ] || [ "$APNS_SHA" = "$a" ] || { echo "ABORT: APNs keys differ between archives"; exit 1; }
  APNS_SHA="$a"
  # onion keys
  install -d -m 0700 -o debian-tor -g debian-tor "/var/lib/tor/pizzini-$name"
  for k in hs_ed25519_secret_key hs_ed25519_public_key hostname; do
    install -m 0600 -o debian-tor -g debian-tor "$d/var/lib/tor/pizzini/$k" "/var/lib/tor/pizzini-$name/$k"
  done
  { echo; tor_render_service "$STAGE/torrc-pizzini.conf" "/var/lib/tor/pizzini-$name" "$port"; } >> "$TORCONF"
  # relay state (encrypted queues, push tokens, replay and chain state)
  state_dir_backup "/var/lib/pizzini-relay/$name" "$SAFETY_COPY" "$name" || { echo "ABORT: safety copy of the state directory failed"; exit 1; }
  install -d -m 0700 -o pizzini-relay -g pizzini-relay "/var/lib/pizzini-relay/$name"
  for f in "$d"/var/lib/pizzini-relay/*; do
    install -m 0600 -o pizzini-relay -g pizzini-relay "$f" "/var/lib/pizzini-relay/$name/$(basename "$f")"
  done
  # env: APNs settings from the backup, paths and ports per instance
  { grep -E '^APNS_[A-Z_]+=' "$d/etc/pizzini-relay/env" | grep -v '^APNS_AUTH_KEY_PATH='
    echo "APNS_AUTH_KEY_PATH=/etc/pizzini-relay/apns-auth.p8"
    echo "PIZZINI_RELAY_STATE_DIR=/var/lib/pizzini-relay/$name"
    echo "PIZZINI_RELAY_BIND=127.0.0.1:$port"
    echo "PIZZINI_RELAY_HEALTH_BIND=127.0.0.1:$health"
  } > "$TMP/$name.env"
  install -m 0600 -o root -g root "$TMP/$name.env" "/etc/pizzini-relay/$name.env"
  [ "$name" = de ] && install -m 0640 -o root -g pizzini-relay "$d/etc/pizzini-relay/apns-auth.p8" /etc/pizzini-relay/apns-auth.p8
  [ "$name" = de ] && install -m 0755 -o root -g root "$STAGE/pizzini-relay" /usr/local/bin/pizzini-relay
done

echo "[4] tor"
# Appends the include line and the AppArmor allowance if they are missing and
# leaves other local additions alone.
tor_install_torrc_d "$TORCONF"
sudo -u debian-tor tor --verify-config -f /etc/tor/torrc >/dev/null
systemctl enable tor.service >/dev/null 2>&1
systemctl restart tor.service

echo "[5] relays"
install -m 0644 "$STAGE/pizzini-relay@.service" /etc/systemd/system/pizzini-relay@.service
install -m 0755 "$STAGE/pizzini-relay-watch.sh" /usr/local/sbin/pizzini-relay-watch
# The watch rates the relay's counter line with a function from host-lib.sh and looks for it here.
install -d -m 0755 /usr/local/lib/pizzini
install -m 0644 "$STAGE/host-lib.sh" /usr/local/lib/pizzini/host-lib.sh
install -m 0644 "$STAGE/pizzini-relay-watch.service" /etc/systemd/system/pizzini-relay-watch.service
install -m 0644 "$STAGE/pizzini-relay-watch.timer" /etc/systemd/system/pizzini-relay-watch.timer
systemctl daemon-reload
for n in de no us; do systemctl enable --now "pizzini-relay@$n.service" >/dev/null 2>&1; done
systemctl enable --now pizzini-relay-watch.timer >/dev/null 2>&1

echo "[6] check"
sleep 3
for i in "${INSTANZEN[@]}"; do
  IFS=: read -r name _ onion port health <<<"$i"
  printf '%s %s active=%s listen=%s health=%s hostname=%s\n' "$name" "$onion" \
    "$(systemctl is-active "pizzini-relay@$name")" \
    "$(ss -tln "sport = :$port" | grep -c "127.0.0.1:$port")" \
    "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$health/healthz")" \
    "$([ "$(cat "/var/lib/tor/pizzini-$name/hostname")" = "$onion" ] && echo ok || echo DIFFERENT)"
done
echo "chains per version: not available (the relay prints no such line)"
echo "note: the chain state is part of the backup; restoring an older one makes the relay reject chains that moved on since"
[ ! -d "$SAFETY_COPY" ] || echo "safety copy of replaced state: $SAFETY_COPY"
echo "tor: $(systemctl is-active tor@default 2>/dev/null || systemctl is-active tor)"
echo "public listeners (must be SSH only):"; ss -tlnH | awk '{print $4}' | grep -vE '^(127\.|\[::1\])' || true
