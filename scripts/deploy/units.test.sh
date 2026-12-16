#!/usr/bin/env bash
# Self-test for the systemd units and watch scripts in scripts/deploy. systemd-analyze is not available on every
# machine that runs CI, so this reads the unit text: it pins the resource limits and hardening switches that were set on
# purpose, and the coupling between a sandboxed watch unit and the path its script writes to (a read-only /run would
# make the failure counter fail silently and a missing RuntimeDirectoryPreserve would reset it after every run).
# Runs without root, network or systemd.

set -uo pipefail

DEPLOY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fails=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; fails=$((fails + 1)); }

# value FILE KEY: every value the key is set to, one per line.
values() { sed -n "s/^$2=//p" "$DEPLOY/$1"; }
# want FILE KEY VALUE: the key is set to exactly VALUE (last assignment wins, as in systemd).
want() {
    local got
    got="$(values "$1" "$2" | tail -n 1)"
    if [ "$got" = "$3" ]; then ok "$1: $2=$3"; else bad "$1: $2 is '${got}', expected '$3'"; fi
}
# bounded FILE KEY: set to a non-empty value other than infinity/0.
bounded() {
    local got
    got="$(values "$1" "$2" | tail -n 1)"
    case "$got" in ''|infinity|0) bad "$1: $2 is '${got}', not bounded" ;; *) ok "$1: $2=$got" ;; esac
}

for u in pizzini-relay@.service pizzini-relay.service; do
    bounded "$u" MemoryHigh
    bounded "$u" MemoryMax
    bounded "$u" TasksMax
    want "$u" LimitCORE 0
    want "$u" UMask 0077
    want "$u" ProtectProc invisible
    want "$u" ProcSubset pid
    want "$u" ProtectClock true
    want "$u" ProtectHostname true
    want "$u" RemoveIPC true
    want "$u" RestartSteps 5
    want "$u" RestartMaxDelaySec 60
    # The high mark must lie below the hard limit, or throttling never comes before the kill.
    hi="$(values "$u" MemoryHigh | tail -n 1 | tr -dc '0-9')"
    mx="$(values "$u" MemoryMax | tail -n 1 | tr -dc '0-9')"
    if [ -n "$hi" ] && [ -n "$mx" ] && [ "$hi" -lt "$mx" ]; then ok "$u: MemoryHigh below MemoryMax"; else bad "$u: MemoryHigh not below MemoryMax"; fi
    # The relay must keep running after a crash: no start limit that gives up for good.
    if grep -q '^StartLimitBurst=' "$DEPLOY/$u"; then bad "$u: StartLimitBurst would make the relay give up"; else ok "$u: no StartLimitBurst"; fi
done

u=pizzini-review-contact.service
want $u IPAddressDeny any
want $u IPAddressAllow localhost
want $u LimitCORE 0
bounded $u MemoryMax
bounded $u TasksMax

# watch UNIT SCRIPT RUNTIME_DIR ENVFILE
watch() {
    local u="$1" s="$2" rd="$3" env="$4"
    for k in NoNewPrivileges ProtectKernelTunables ProtectKernelModules ProtectControlGroups RestrictNamespaces \
             LockPersonality RestrictSUIDSGID PrivateTmp ProtectHome; do
        want "$u" "$k" yes
    done
    want "$u" ProtectSystem strict
    want "$u" CapabilityBoundingSet CAP_DAC_READ_SEARCH
    want "$u" RestrictAddressFamilies "AF_UNIX AF_INET AF_INET6"
    bounded "$u" MemoryMax
    bounded "$u" TasksMax
    bounded "$u" TimeoutStartSec
    want "$u" RuntimeDirectory "$rd"
    want "$u" RuntimeDirectoryPreserve yes
    want "$u" EnvironmentFile "-$env"
    # The script writes its counter below the unit's RuntimeDirectory and nowhere else under /run.
    if grep -q "^zaehler=/run/$rd/" "$DEPLOY/$s"; then ok "$s: counter in /run/$rd"; else bad "$s: counter not in /run/$rd"; fi
    # The Kuma URL comes from the unit's environment; the script must not source a file.
    if grep -Eq '^[[:space:]]*(\.|source)[[:space:]]+/' "$DEPLOY/$s"; then bad "$s: sources a file"; else ok "$s: sources no file"; fi
}
watch pizzini-relay-watch.service pizzini-relay-watch.sh pizzini-relay-watch /etc/pizzini-relay/watch.env
watch pizzini-review-contact-watch.service pizzini-review-contact-watch.sh pizzini-review-contact-watch /etc/pizzini-review-contact.kuma

# The unit's timeout must exceed the script's longest run, or systemd kills it before the counter and the push.
# Relay watch: instances x (tries x socket timeout + health check) + push. Review contact watch: no retry loop, so
# one push is the only long step (the script must not contain timeout, sleep or a loop).
rs="$DEPLOY/pizzini-relay-watch.sh"
inst="$(sed -n 's/^INSTANZEN="\(.*\)"$/\1/p' "$rs" | wc -w | tr -d ' ')"
tries="$(sed -n 's/^  for _ in \(.*\); do$/\1/p' "$rs" | wc -w | tr -d ' ')"
per="$(sed -n 's/.*timeout \([0-9][0-9]*\) python3.*/\1/p' "$rs" | head -n 1)"
if [ -n "$inst" ] && [ -n "$tries" ] && [ -n "$per" ] && [ "$inst" -gt 0 ] && [ "$tries" -gt 0 ]; then
    worst=$(( inst * (tries * per + 5) + 20 ))
    limit="$(values pizzini-relay-watch.service TimeoutStartSec | tail -n 1)"
    if [ "${limit:-0}" -gt "$worst" ] 2>/dev/null; then ok "relay watch: TimeoutStartSec=$limit > longest run ${worst}s"; else bad "relay watch: TimeoutStartSec=${limit:-unset} not above longest run ${worst}s"; fi
else
    bad "relay watch: could not derive the longest run from the script"
fi
if grep -Eq '(^|[^a-z_])(timeout|sleep)[[:space:]]|^[[:space:]]*(for|while)[[:space:]]' "$DEPLOY/pizzini-review-contact-watch.sh"; then
    bad "review contact watch: has a retry loop or wait, the timeout reasoning no longer holds"
else
    ok "review contact watch: no loop or wait, longest run is one push"
fi

# The installers must carry the watch units to the host, or the sandbox never takes effect.
for f in restore-single-host.sh deploy-review-contact.sh; do
    case "$f" in
        restore-single-host.sh) w=pizzini-relay-watch.service ;;
        *) w=pizzini-review-contact-watch.service ;;
    esac
    if grep -q "$w" "$DEPLOY/$f"; then ok "$f installs $w"; else bad "$f does not install $w"; fi
done

if [ "$fails" -gt 0 ]; then echo "$fails check(s) failed" >&2; exit 1; fi
echo "all unit checks passed"
