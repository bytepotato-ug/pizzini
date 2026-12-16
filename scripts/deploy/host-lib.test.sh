#!/usr/bin/env bash
# Self-test for scripts/deploy/host-lib.sh and the deploy files that use it.
# Runs without root, network, tor, nft or sshd: everything that writes goes
# to a scratch directory (HOST_ROOT), the package source and the key checks
# run against fixtures and a throwaway GnuPG key.

# ok/bad only print and count, so "A && ok || bad" cannot misfire.
# shellcheck disable=SC2015,SC2016,SC2030,SC2031

set -uo pipefail

DEPLOY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/deploy/host-lib.sh
source "$DEPLOY/host-lib.sh"

WORK="$(mktemp -d /tmp/host-lib-test.XXXXXX)"
cleanup() {
    GNUPGHOME="$WORK/gnupg" gpgconf --kill all >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

fails=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; fails=$((fails + 1)); }
check() { # check DESCRIPTION COMMAND...
    local d="$1"; shift
    if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi
}
check_not() {
    local d="$1"; shift
    if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi
}
has() { grep -qF -- "$2" "$1"; }
lacks() { ! grep -qF -- "$2" "$1"; }

# ---- suite detection: from the host, never fixed ----
printf 'ID=ubuntu\nVERSION_CODENAME=resolute\nUBUNTU_CODENAME=resolute\n' > "$WORK/os-ubuntu"
printf 'ID=debian\nVERSION_CODENAME=bookworm\n' > "$WORK/os-debian"
printf 'ID=ubuntu\nUBUNTU_CODENAME=noble\n' > "$WORK/os-mint"
printf 'ID=weird\n' > "$WORK/os-none"
[[ "$(TOR_OS_RELEASE="$WORK/os-ubuntu" tor_detect_suite)" == resolute ]] && ok "suite: ubuntu" || bad "suite: ubuntu"
[[ "$(TOR_OS_RELEASE="$WORK/os-debian" tor_detect_suite)" == bookworm ]] && ok "suite: debian" || bad "suite: debian"
[[ "$(TOR_OS_RELEASE="$WORK/os-mint" tor_detect_suite)" == noble ]] && ok "suite: UBUNTU_CODENAME fallback" || bad "suite: UBUNTU_CODENAME fallback"
if command -v lsb_release >/dev/null 2>&1; then
    ok "suite: no codename case skipped (lsb_release present)"
else
    check_not "suite: no codename is an error" env TOR_OS_RELEASE="$WORK/os-none" bash -c 'source "$1"; tor_detect_suite' _ "$DEPLOY/host-lib.sh"
fi

# ---- rendered package source files ----
expected_sources='Types: deb
URIs: https://deb.torproject.org/torproject.org/
Suites: resolute
Components: main
Architectures: amd64
Signed-By: /usr/share/keyrings/deb.torproject.org-keyring.gpg'
[[ "$(tor_render_sources resolute amd64)" == "$expected_sources" ]] && ok "tor.sources content" || bad "tor.sources content"
[[ "$(tor_render_sources noble arm64)" == *"Suites: noble"* && "$(tor_render_sources noble arm64)" == *"Architectures: arm64"* ]] \
    && ok "tor.sources follows suite and architecture" || bad "tor.sources follows suite and architecture"
tor_render_upgrades > "$WORK/upg"
has "$WORK/upg" 'Unattended-Upgrade::Origins-Pattern:: "site=deb.torproject.org";' && ok "unattended-upgrades origin appends to the list" || bad "unattended-upgrades origin appends to the list"
tor_render_pin > "$WORK/pin"
has "$WORK/pin" 'Pin: origin deb.torproject.org' && has "$WORK/pin" 'Package: tor ' && ok "apt pin binds tor to the Tor Project" || bad "apt pin binds tor to the Tor Project"

# ---- signing key: fingerprint is checked before anything is written ----
export GNUPGHOME="$WORK/gnupg"
mkdir -m 0700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-generate-key 'test one <one@example.invalid>' ed25519 sign never >/dev/null 2>&1
gpg --batch --quiet --passphrase '' --quick-generate-key 'test two <two@example.invalid>' ed25519 sign never >/dev/null 2>&1
fpr1="$(gpg --batch --with-colons --list-keys 'one@example.invalid' 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')"
fpr2="$(gpg --batch --with-colons --list-keys 'two@example.invalid' 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')"
gpg --batch --armor --export "$fpr1" > "$WORK/one.asc"
gpg --batch --armor --export "$fpr1" "$fpr2" > "$WORK/two.asc"
unset GNUPGHOME
export GNUPGHOME="$WORK/gnupg-verify"
mkdir -m 0700 "$GNUPGHOME"

check "key: matching fingerprint accepted" tor_key_fingerprint_ok "$WORK/one.asc" "$fpr1"
check_not "key: other fingerprint refused" tor_key_fingerprint_ok "$WORK/one.asc" "$fpr2"
check_not "key: the real Tor Project fingerprint is not satisfied by a foreign key" tor_key_fingerprint_ok "$WORK/one.asc"
check_not "key: a file with a second primary key is refused" tor_key_fingerprint_ok "$WORK/two.asc" "$fpr1"
printf 'not a key\n' > "$WORK/junk.asc"
check_not "key: garbage is refused" tor_key_fingerprint_ok "$WORK/junk.asc" "$fpr1"

R="$WORK/root-bad"
check_not "apt files: wrong key writes nothing" env HOST_ROOT="$R" bash -c 'source "$1"; tor_write_apt_files resolute amd64 "$2" "$3"' _ "$DEPLOY/host-lib.sh" "$WORK/one.asc" "$fpr2"
[[ ! -e "$R/etc/apt/sources.list.d/tor.sources" && ! -e "$R/usr/share/keyrings/deb.torproject.org-keyring.gpg" ]] \
    && ok "apt files: nothing on disk after a refused key" || bad "apt files: nothing on disk after a refused key"
R="$WORK/root-good"
if HOST_ROOT="$R" tor_write_apt_files resolute amd64 "$WORK/one.asc" "$fpr1"; then
    [[ -s "$R/usr/share/keyrings/deb.torproject.org-keyring.gpg" ]] && ok "apt files: keyring written" || bad "apt files: keyring written"
    has "$R/etc/apt/sources.list.d/tor.sources" 'Suites: resolute' && ok "apt files: tor.sources written" || bad "apt files: tor.sources written"
    [[ -f "$R/etc/apt/preferences.d/pizzini-tor" && -f "$R/etc/apt/apt.conf.d/52pizzini-tor-upgrades" ]] && ok "apt files: pin and upgrade policy written" || bad "apt files: pin and upgrade policy written"
else
    bad "apt files: write with a verified key"
fi

# ---- the installed tor must come from the Tor Project ----
good_policy='tor:
  Installed: 0.4.9.18-1~resolute+1
  Candidate: 0.4.9.18-1~resolute+1
  Version table:
 *** 0.4.9.18-1~resolute+1 600
        600 https://deb.torproject.org/torproject.org resolute/main amd64 Packages
        100 /var/lib/dpkg/status
     0.4.9.11-0ubuntu0.26.04.1 500
        500 http://archive.ubuntu.com/ubuntu resolute-updates/universe amd64 Packages'
bad_policy='tor:
  Installed: 0.4.9.11-0ubuntu0.26.04.1
  Candidate: 0.4.9.11-0ubuntu0.26.04.1
  Version table:
     0.4.9.18-1~resolute+1 600
        600 https://deb.torproject.org/torproject.org resolute/main amd64 Packages
 *** 0.4.9.11-0ubuntu0.26.04.1 500
        500 http://archive.ubuntu.com/ubuntu resolute-updates/universe amd64 Packages
        100 /var/lib/dpkg/status'
none_policy='tor:
  Installed: (none)
  Candidate: 0.4.9.18-1~resolute+1
  Version table:
     0.4.9.18-1~resolute+1 600
        600 https://deb.torproject.org/torproject.org resolute/main amd64 Packages'
printf '%s\n' "$good_policy" | tor_policy_has_torproject && ok "policy: installed tor from the Tor Project" || bad "policy: installed tor from the Tor Project"
printf '%s\n' "$bad_policy" | tor_policy_has_torproject && bad "policy: distribution tor with a newer one on offer is refused" || ok "policy: distribution tor with a newer one on offer is refused"
printf '%s\n' "$none_policy" | tor_policy_has_torproject && bad "policy: not installed is refused" || ok "policy: not installed is refused"

# ---- one torrc template for both setups ----
TPL="$DEPLOY/torrc-pizzini.conf"
tor_render_global "$TPL" > "$WORK/global"
has "$WORK/global" 'SafeLogging 1' && ok "torrc: SafeLogging set" || bad "torrc: SafeLogging set"
! grep -q '^HiddenService' "$WORK/global" && ok "torrc: no onion service in the host wide part" || bad "torrc: no onion service in the host wide part"
tor_render_service "$TPL" /var/lib/tor/pizzini-de 7701 > "$WORK/svc-de"
for line in 'HiddenServiceDir /var/lib/tor/pizzini-de/' 'HiddenServicePort 7777 127.0.0.1:7701' 'HiddenServiceVersion 3' \
            'HiddenServiceEnableIntroDoSDefense 1' 'HiddenServiceMaxStreams 16' 'HiddenServiceMaxStreamsCloseCircuit 1'; do
    grep -qxF -- "$line" "$WORK/svc-de" && ok "torrc service: $line" || bad "torrc service: $line"
done
lacks "$WORK/svc-de" '@' && ok "torrc service: no placeholder left" || bad "torrc service: no placeholder left"
{ tor_render_global "$TPL"; tor_render_service "$TPL" /var/lib/tor/pizzini 7777; } > "$WORK/all"
if grep -Eq '^[[:space:]]*(ControlPort|CookieAuthentication|HashedControlPassword|ORPort|ExitRelay|HiddenServicePoWDefensesEnabled)' "$WORK/all"; then
    bad "torrc: no control port, relay role or unverified PoW switch active"
else
    ok "torrc: no control port, relay role or unverified PoW switch active"
fi
has "$TPL" '#HiddenServicePoWDefensesEnabled 1' && ok "torrc: PoW switch documented as a comment" || bad "torrc: PoW switch documented as a comment"
check_not "torrc: bad directory refused" tor_render_service "$TPL" '/etc/passwd' 7777
check_not "torrc: bad port refused" tor_render_service "$TPL" /var/lib/tor/pizzini 'x|y'

# ---- installing the fragment is idempotent and keeps local additions ----
R="$WORK/root-torrc"
mkdir -p "$R/etc/tor" "$R/etc/apparmor.d/local"
printf 'SocksPort 9050\n' > "$R/etc/tor/torrc"
printf '# local addition of the operator\n/srv/local r,\n' > "$R/etc/apparmor.d/local/system_tor"
HOST_ROOT="$R" tor_install_torrc_d "$WORK/all"
HOST_ROOT="$R" tor_install_torrc_d "$WORK/all"
[[ "$(grep -c '^%include /etc/tor/torrc.d/pizzini.conf' "$R/etc/tor/torrc")" == 1 ]] && ok "torrc.d: include line exactly once after two runs" || bad "torrc.d: include line exactly once after two runs"
[[ "$(grep -c '^/etc/tor/torrc.d/\*.conf r,$' "$R/etc/apparmor.d/local/system_tor")" == 1 ]] && ok "apparmor: allowance exactly once after two runs" || bad "apparmor: allowance exactly once after two runs"
has "$R/etc/apparmor.d/local/system_tor" '/srv/local r,' && ok "apparmor: local addition survives" || bad "apparmor: local addition survives"
cmp -s "$WORK/all" "$R/etc/tor/torrc.d/pizzini.conf" && ok "torrc.d: fragment installed as rendered" || bad "torrc.d: fragment installed as rendered"

# ---- firewall template ----
NFT="$DEPLOY/nftables-pizzini.rules"
nft_render_rules "$NFT" '22, 24' > "$WORK/nft"
has "$WORK/nft" 'define ssh_ports = { 22, 24 }' && ok "nft: ports of the host written in" || bad "nft: ports of the host written in"
[[ "$(grep -c '^define ssh_ports' "$WORK/nft")" == 1 ]] && ok "nft: one ports line" || bad "nft: one ports line"
check_not "nft: bad port list refused" nft_render_rules "$NFT" '24; flush ruleset'
lacks "$NFT" 'dport 22' && ok "nft: no hardcoded port 22" || bad "nft: no hardcoded port 22"
has "$NFT" 'define ssh_ports = { 24 }' && ok "nft: fleet standard port as shipped value" || bad "nft: fleet standard port as shipped value"
has "$NFT" 'add @ssh_new_v4 { ip saddr limit rate' && has "$NFT" 'add @ssh_new_v6 { ip6 saddr limit rate' && ok "nft: SSH rate limit per source address" || bad "nft: SSH rate limit per source address"
if grep -E '^[[:space:]]*tcp dport \{ ?80, 443 ?\}' "$NFT" | grep -qv 'meta skuid'; then bad "nft: outbound web only for named accounts"; else ok "nft: outbound web only for named accounts"; fi
if grep -E '^[[:space:]]*tcp dport \{ ?9001, 9030 ?\}' "$NFT" | grep -qv 'meta skuid debian-tor'; then bad "nft: tor relay ports only for debian-tor"; else ok "nft: tor relay ports only for debian-tor"; fi
has "$NFT" '_apt' && ok "nft: apt's download account may reach the package sources" || bad "nft: apt's download account may reach the package sources"

# ---- the relay env file must stay on loopback ----
printf 'APNS_ENDPOINT=auto\n# PIZZINI_RELAY_BIND=0.0.0.0:7777\nPIZZINI_RELAY_BIND=127.0.0.1:7701\nPIZZINI_RELAY_HEALTH_BIND=127.0.0.1:7711\n' > "$WORK/env-good"
printf 'PIZZINI_RELAY_BIND=0.0.0.0:7777\n' > "$WORK/env-bad1"
printf 'PIZZINI_RELAY_BIND=127.0.0.1:7701\nPIZZINI_RELAY_HEALTH_BIND="0.0.0.0:7778"\n' > "$WORK/env-bad2"
printf 'PIZZINI_RELAY_BIND=127.0.0.1:7701.evil.example:80\n' > "$WORK/env-bad3"
printf '  PIZZINI_RELAY_BIND=0.0.0.0:7777\n' > "$WORK/env-bad4"
printf 'PIZZINI_RELAY_BIND=127.0.0.1:7701\n\tPIZZINI_RELAY_HEALTH_BIND=0.0.0.0:7778\n' > "$WORK/env-bad5"
printf 'export PIZZINI_RELAY_BIND=0.0.0.0:7777\n' > "$WORK/env-bad6"
printf 'PIZZINI_RELAY_BIND = 0.0.0.0:7777\n' > "$WORK/env-bad7"
printf '  PIZZINI_RELAY_BIND=127.0.0.1:7701  \n\tPIZZINI_RELAY_HEALTH_BIND=[::1]:7711\n' > "$WORK/env-good2"
check "env: loopback and an unset variable are fine" env_binds_loopback_only "$WORK/env-good"
check_not "env: public bind refused" env_binds_loopback_only "$WORK/env-bad1"
check_not "env: public health bind refused" env_binds_loopback_only "$WORK/env-bad2"
check_not "env: lookalike value refused" env_binds_loopback_only "$WORK/env-bad3"
check_not "env: indented public bind refused" env_binds_loopback_only "$WORK/env-bad4"
check_not "env: tab-indented public health bind refused" env_binds_loopback_only "$WORK/env-bad5"
check_not "env: export-prefixed public bind refused" env_binds_loopback_only "$WORK/env-bad6"
check_not "env: public bind with blanks around = refused" env_binds_loopback_only "$WORK/env-bad7"
check "env: indented loopback values are fine" env_binds_loopback_only "$WORK/env-good2"

# ---- the scripts really use all of the above ----
for f in bootstrap.sh restore-single-host.sh; do
    has "$DEPLOY/$f" 'tor_install_from_torproject' && ok "$f installs tor from the Tor Project" || bad "$f installs tor from the Tor Project"
    has "$DEPLOY/$f" 'host-lib.sh' && ok "$f stages and sources host-lib.sh" || bad "$f stages and sources host-lib.sh"
    has "$DEPLOY/$f" 'tor_install_torrc_d' && ok "$f installs the torrc through the shared function" || bad "$f installs the torrc through the shared function"
    if sed -e :a -e '/\\$/N; s/\\\n//; ta' "$DEPLOY/$f" | grep -Eq 'apt-get install.*[[:space:]]tor([[:space:]]|$)'; then bad "$f has no plain distribution tor install"; else ok "$f has no plain distribution tor install"; fi
    if grep -Eq '> */etc/apparmor.d/local/system_tor' "$DEPLOY/$f"; then bad "$f does not overwrite the local AppArmor file"; else ok "$f does not overwrite the local AppArmor file"; fi
    if grep -q 'HiddenServicePort' "$DEPLOY/$f"; then bad "$f carries no torrc lines of its own"; else ok "$f carries no torrc lines of its own"; fi
done
has "$DEPLOY/bootstrap.sh" 'env_binds_loopback_only' && ok "bootstrap.sh checks the staged env file" || bad "bootstrap.sh checks the staged env file"
has "$DEPLOY/bootstrap.sh" 'host_ssh_ports' && has "$DEPLOY/bootstrap.sh" 'nft -c -f "$NFT_TMP"' && ok "bootstrap.sh renders and validates the firewall before installing it" || bad "bootstrap.sh renders and validates the firewall before installing it"
has "$DEPLOY/bootstrap.sh" 'X11Forwarding no' && has "$DEPLOY/bootstrap.sh" 'AllowTcpForwarding no' && ok "bootstrap.sh switches off X11 and TCP forwarding" || bad "bootstrap.sh switches off X11 and TCP forwarding"
markers=0
for f in "$DEPLOY"/*.sh; do
    [[ "$f" == *host-lib.test.sh ]] && continue
    grep -Eqw 'TODO|FIXME|XXX|HACK|STUB' "$f" && markers=1
done
[[ "$markers" == 0 ]] && ok "no work-in-progress markers in the deploy scripts" || bad "no work-in-progress markers in the deploy scripts"

# ---- the watch reports the tor version ----
mkdir "$WORK/bin"
printf '#!/bin/sh\necho "Tor version 0.4.9.18."\necho "Tor is running on Linux."\n' > "$WORK/bin/tor"
chmod +x "$WORK/bin/tor"
fn="$(sed -n '/^tor_version() {/,/^}/p' "$DEPLOY/pizzini-relay-watch.sh")"
[[ -n "$fn" ]] || bad "watch: tor_version function present"
v="$(PATH="$WORK/bin:$PATH" bash -c "$fn"$'\n''tor_version')"
[[ "$v" == 0.4.9.18 ]] && ok "watch: tor_version reads the daemon's version" || bad "watch: tor_version reads the daemon's version (got '$v')"
has "$DEPLOY/pizzini-relay-watch.sh" 'ok tor $(tor_version)' && ok "watch: version is part of the push" || bad "watch: version is part of the push"

# ---- relay pressure counters ----
# Lines in the form the relay prints; every call is one watch run.
S="$WORK/pressure"; mkdir "$S"
pe() { relay_pressure_eval "$S/$1" "$2"; }   # pe INSTANCE LINE
L0='stats: conn_evicted_unbound=0 conn_refused=0 | info: route_replaced=0 idle_closed=0'
L1='stats: conn_evicted_unbound=3 conn_refused=0 | info: route_replaced=0 idle_closed=0'
L2='stats: conn_evicted_unbound=9 conn_refused=0 | info: route_replaced=0 idle_closed=0'

# no rise: the same line seen by several runs never warns
out="$(pe quiet "$L0"; pe quiet "$L0"; pe quiet "$L0")"
[[ -z "$out" ]] && ok "pressure: no rise, no warning" || bad "pressure: no rise, no warning (got '$out')"

# a single rise is not enough, a second rise in the next line is; the same line seen again keeps the state
pe once "$L0" >/dev/null
out="$(pe once "$L1")"
[[ -z "$out" ]] && ok "pressure: one rise does not warn" || bad "pressure: one rise does not warn (got '$out')"
out="$(pe once "$L1")"
[[ -z "$out" ]] && ok "pressure: the same line again does not warn" || bad "pressure: the same line again does not warn"
out="$(pe once "$L2")"
[[ "$out" == $'relay pressure\tconn_evicted_unbound' ]] && ok "pressure: rise in two lines in a row warns, names the field" || bad "pressure: rise in two lines in a row warns (got '$out')"
out="$(pe once "$L2")"
[[ "$out" == $'relay pressure\tconn_evicted_unbound' ]] && ok "pressure: the warning holds while the line stays current" || bad "pressure: the warning holds while the line stays current"

# a rise only in the info fields never warns, the absolute value never counts
pe info 'stats: conn_refused=5 | info: idle_closed=1' >/dev/null
out="$(pe info 'stats: conn_refused=5 | info: idle_closed=10'; pe info 'stats: conn_refused=5 | info: idle_closed=99')"
[[ -z "$out" ]] && ok "pressure: rise in an info field only never warns" || bad "pressure: rise in an info field only never warns (got '$out')"

# a smaller value (relay restart) resets the streak
pe reset "$L0" >/dev/null; pe reset "$L1" >/dev/null
out="$(pe reset 'stats: conn_evicted_unbound=1 conn_refused=0 | info: route_replaced=0')"
[[ -z "$out" ]] && ok "pressure: restart (smaller value) does not warn" || bad "pressure: restart does not warn (got '$out')"
out="$(pe reset 'stats: conn_evicted_unbound=2 conn_refused=0 | info: route_replaced=0')"
[[ -z "$out" ]] && ok "pressure: restart reset the streak, one rise after it does not warn" || bad "pressure: restart reset the streak (got '$out')"

# a missing line (nothing printed for 20 minutes) resets the streak
pe gap "$L0" >/dev/null; pe gap "$L1" >/dev/null
pe gap '' >/dev/null
out="$(pe gap "$L2")"
[[ -z "$out" ]] && ok "pressure: missing line resets the streak" || bad "pressure: missing line resets the streak (got '$out')"
out="$(pe nostate '')"
[[ -z "$out" && ! -e "$S/nostate" ]] && ok "pressure: missing line without state is harmless" || bad "pressure: missing line without state is harmless"

# a line without a rise in between resets as well
pe flat "$L0" >/dev/null; pe flat "$L1" >/dev/null
pe flat 'stats: conn_evicted_unbound=3 conn_refused=0 | info: route_replaced=7' >/dev/null
out="$(pe flat "$L2")"
[[ -z "$out" ]] && ok "pressure: a line without a rise resets the streak" || bad "pressure: a line without a rise resets the streak (got '$out')"

# unknown warning field names count, several fields share one message; nothing is wired to names
pe fields 'stats: conn_refused=0 push_evicted=0 pool_evicted=0 | info: x=0' >/dev/null
pe fields 'stats: conn_refused=1 push_evicted=0 pool_evicted=2 | info: x=0' >/dev/null
out="$(pe fields 'stats: conn_refused=1 push_evicted=0 pool_evicted=5 | info: x=0')"
[[ "$out" == $'relay pressure\tpool_evicted' ]] && ok "pressure: unknown warning field names are rated, only the rising ones named" || bad "pressure: unknown field names (got '$out')"

# garbage and an unreadable state never warn and never fail
for junk in 'stats:' 'stats: =5 | info:' 'stats: a=x b=-1 | info: c=1' 'not a counter line'; do
    out="$(pe junk "$junk"; echo "rc=$?")"
    [[ "$out" == rc=0 ]] && ok "pressure: malformed line is ignored ($junk)" || bad "pressure: malformed line is ignored ($junk) (got '$out')"
done
printf 'garbage\n' > "$S/badstate"
out="$(pe badstate "$L1"; echo "rc=$?")"
[[ "$out" == rc=0 ]] && ok "pressure: unreadable state is harmless" || bad "pressure: unreadable state is harmless (got '$out')"
out="$(relay_pressure_eval "$S/nodir/state" "$L1"; echo "rc=$?")"
[[ "$out" == rc=0 ]] && ok "pressure: unwritable state directory is harmless" || bad "pressure: unwritable state directory is harmless (got '$out')"

# the watch uses it: reads the journal, never rates the info part, loads the library without making it a requirement
has "$DEPLOY/pizzini-relay-watch.sh" "journalctl -u \"pizzini-relay@\$name.service\" -o cat --since -20min" && ok "watch: reads the last 20 minutes of the instance's journal" || bad "watch: reads the journal"
has "$DEPLOY/pizzini-relay-watch.sh" "relay_pressure_eval" && ok "watch: rates the counter line with the library function" || bad "watch: rates the counter line"
has "$DEPLOY/restore-single-host.sh" '/usr/local/lib/pizzini/host-lib.sh' && ok "restore-single-host.sh installs the library the watch loads" || bad "restore-single-host.sh installs the library the watch loads"
for k in MAX_UNBOUND IDLE_SECS BODY_SECS READ_BUDGET_BYTES; do
    grep -q "^# PIZZINI_RELAY_$k=" "$DEPLOY/env.example" && ok "env.example documents PIZZINI_RELAY_$k, commented out" || bad "env.example documents PIZZINI_RELAY_$k, commented out"
done
grep -q '^PIZZINI_RELAY_\(MAX_UNBOUND\|IDLE_SECS\|BODY_SECS\|READ_BUDGET_BYTES\)=' "$DEPLOY/env.example" && bad "env.example sets no new knob" || ok "env.example sets no new knob"
# an uncommented value would switch off the per-requester hashcash protection for good
grep -q "^# PIZZINI_RELAY_HASHCASH_ACCEPT_V1=" "$DEPLOY/env.example" && ok "env.example documents PIZZINI_RELAY_HASHCASH_ACCEPT_V1, commented out" || bad "env.example documents PIZZINI_RELAY_HASHCASH_ACCEPT_V1, commented out"
grep -q '^[[:space:]]*PIZZINI_RELAY_HASHCASH_ACCEPT_V1=' "$DEPLOY/env.example" && bad "env.example never sets PIZZINI_RELAY_HASHCASH_ACCEPT_V1" || ok "env.example never sets PIZZINI_RELAY_HASHCASH_ACCEPT_V1"
for u in pizzini-relay.service pizzini-relay@.service; do
    has "$DEPLOY/$u" 'LimitNOFILE=16384' && ok "$u keeps LimitNOFILE=16384" || bad "$u keeps LimitNOFILE=16384"
done

# ---- state directory safety copy ----
SB="$WORK/sb"; mkdir -p "$SB/src/sub"
printf 'chain-data' > "$SB/src/chains.bin"; printf 'x' > "$SB/src/sub/q"
out="$(state_dir_backup "$SB/src" "$SB/bk" de 2>&1; echo "rc=$?")"
[[ "$out" == *"rc=0" ]] && ok "backup: existing state is copied" || bad "backup: existing state is copied (got '$out')"
[[ "$(cat "$SB/bk/de/chains.bin" 2>/dev/null)" == chain-data && -f "$SB/bk/de/sub/q" ]] && ok "backup: copy holds the content" || bad "backup: copy holds the content"
[[ "$(stat -c %a "$SB/bk/de" 2>/dev/null || stat -f %Lp "$SB/bk/de")" == 700 && "$(stat -c %a "$SB/bk" 2>/dev/null || stat -f %Lp "$SB/bk")" == 700 ]] && ok "backup: directories are 0700" || bad "backup: directories are 0700"
printf 'changed' > "$SB/src/chains.bin"
check_not "backup: an existing copy is refused" state_dir_backup "$SB/src" "$SB/bk" de
[[ "$(cat "$SB/bk/de/chains.bin")" == chain-data ]] && ok "backup: an existing copy is never overwritten" || bad "backup: an existing copy is never overwritten"
out="$(state_dir_backup "$SB/missing" "$SB/bk2" us 2>&1; echo "rc=$?")"
[[ "$out" == rc=0 && ! -e "$SB/bk2" ]] && ok "backup: missing source is a no-op" || bad "backup: missing source is a no-op (got '$out')"
check_not "backup: missing argument fails" state_dir_backup "$SB/src" "" de
mkdir -p "$SB/ro"; chmod 0500 "$SB/ro"
if [[ "$(id -u)" != 0 ]]; then
    check_not "backup: a failing copy fails" state_dir_backup "$SB/src" "$SB/ro/root" de
    [[ ! -e "$SB/ro/root" ]] && ok "backup: failed copy leaves nothing behind" || bad "backup: failed copy leaves nothing behind"
fi
chmod 0700 "$SB/ro"
has "$DEPLOY/restore-single-host.sh" 'state_dir_backup "/var/lib/pizzini-relay/$name"' && ok "restore-single-host.sh copies the state before writing it" || bad "restore-single-host.sh copies the state before writing it"
awk '/state_dir_backup "\/var/{b=NR} /install -d -m 0700 -o pizzini-relay/{i=NR} END{exit !(b && i && b<i)}' "$DEPLOY/restore-single-host.sh" && ok "restore-single-host.sh: copy comes before the state directory is created" || bad "restore-single-host.sh: copy order"

# ---- Kuma push keeps the token out of argv ----
KB="$WORK/kb"; mkdir -p "$KB"
cat > "$KB/curl" <<'CURL'
#!/bin/bash
printf '%s\n' "$@" > "$KUMA_REC/argv"
cat > "$KUMA_REC/stdin"
CURL
chmod +x "$KB/curl"
export KUMA_REC="$KB"
TOKEN_URL='https://kuma.example.test/api/push/sEcReTtOkEn123'
( PATH="$KB:$PATH"; kuma_push "$TOKEN_URL" up "all ok" ) >/dev/null 2>&1
grep -q 'sEcReTtOkEn123' "$KB/argv" && bad "kuma: token is not in argv" || ok "kuma: token is not in argv"
grep -qx 'url = "https://kuma.example.test/api/push/sEcReTtOkEn123"' "$KB/stdin" && ok "kuma: address goes in on stdin" || bad "kuma: address goes in on stdin"
grep -qx -e '-K' "$KB/argv" && grep -qx -e '-G' "$KB/argv" && grep -qx 'status=up' "$KB/argv" && grep -qx 'msg=all ok' "$KB/argv" && ok "kuma: status and message stay arguments" || bad "kuma: status and message stay arguments"
for badurl in $'https://x.test/a"b' 'https://x.test/a\b' $'https://x.test/a\nurl = "http://evil.test"' $'https://x.test/a\rb' 'ftp://x.test/a' ''; do
    rm -f "$KB/argv" "$KB/stdin"
    ( PATH="$KB:$PATH"; kuma_push "$badurl" up m ) >/dev/null 2>&1 && bad "kuma: refuses unsafe address" || ok "kuma: refuses unsafe address"
    [[ ! -e "$KB/argv" ]] && ok "kuma: nothing sent for an unsafe address" || bad "kuma: nothing sent for an unsafe address"
done
errtxt="$( ( PATH="$KB:$PATH"; kuma_push 'https://x.test/tokenvalue"' up m ) 2>&1 )"
[[ "$errtxt" != *tokenvalue* ]] && ok "kuma: refusal does not repeat the address" || bad "kuma: refusal does not repeat the address"
for w in pizzini-relay-watch.sh pizzini-review-contact-watch.sh; do
    has "$DEPLOY/$w" 'kuma_push "$KUMA_PUSH_URL"' && ok "$w pushes through kuma_push" || bad "$w pushes through kuma_push"
    grep -v '^ *#' "$DEPLOY/$w" | grep -q 'curl.*KUMA_PUSH_URL' && bad "$w keeps the address out of curl argv" || ok "$w keeps the address out of curl argv"
done

# ---- restore-single-host.sh: the program comes from the operator, checked against BIN_SHA ----
R="$WORK/restore"; mkdir -p "$R"
printf 'relay program bytes' > "$R/pizzini-relay"
good_sha="$(sha256sum "$R/pizzini-relay" | cut -d' ' -f1)"
check "restore: matching BIN_SHA and staged file pass" restore_binary_check "$good_sha" "$R/pizzini-relay"
check "restore: upper-case BIN_SHA passes" restore_binary_check "$(printf %s "$good_sha" | tr a-f A-F)" "$R/pizzini-relay"
check_not "restore: BIN_SHA missing is refused" restore_binary_check "" "$R/pizzini-relay"
check_not "restore: BIN_SHA too short is refused" restore_binary_check "${good_sha:0:63}" "$R/pizzini-relay"
check_not "restore: BIN_SHA too long is refused" restore_binary_check "${good_sha}0" "$R/pizzini-relay"
check_not "restore: BIN_SHA with non-hex characters is refused" restore_binary_check "${good_sha:0:63}g" "$R/pizzini-relay"
check_not "restore: staged file missing is refused" restore_binary_check "$good_sha" "$R/none"
check_not "restore: staged file as symlink is refused" bash -c 'ln -s "$1" "$2" && source "$3" && restore_binary_check "$4" "$2"' _ "$R/pizzini-relay" "$R/link" "$DEPLOY/host-lib.sh" "$good_sha"
check_not "restore: a different hash is refused" restore_binary_check "$(printf '0%.0s' $(seq 1 64))" "$R/pizzini-relay"
errtxt="$(restore_binary_check "$(printf '0%.0s' $(seq 1 64))" "$R/pizzini-relay" 2>&1)"
[[ "$errtxt" != *"$good_sha"* ]] && ok "restore: refusal does not repeat the hash" || bad "restore: refusal does not repeat the hash"
lacks "$DEPLOY/restore-single-host.sh" 'BIN_SHA=' && ok "restore-single-host.sh has no fixed program hash" || bad "restore-single-host.sh has no fixed program hash"
has "$DEPLOY/restore-single-host.sh" 'restore_binary_check "${BIN_SHA:-}" "$STAGE/pizzini-relay"' && ok "restore-single-host.sh checks the staged program against BIN_SHA" || bad "restore-single-host.sh checks the staged program against BIN_SHA"
has "$DEPLOY/restore-single-host.sh" '"$STAGE/pizzini-relay" /usr/local/bin/pizzini-relay' && ok "restore-single-host.sh installs the staged program" || bad "restore-single-host.sh installs the staged program"
awk '/restore_binary_check "\${BIN_SHA/{c=NR} /tor_install_from_torproject$/{t=NR} END{exit !(c && t && c<t)}' "$DEPLOY/restore-single-host.sh" && ok "restore-single-host.sh: program checked before anything is installed" || bad "restore-single-host.sh: program check order"

# ---- the old operator deploy path is gone ----
[[ ! -e "$DEPLOY/redeploy-relay.sh" ]] && ok "redeploy-relay.sh is removed" || bad "redeploy-relay.sh is removed"
lacks "$DEPLOY/bootstrap.sh" '91-pizzini-relay-update' && ok "bootstrap.sh has no 91-pizzini-relay-update sudoers entry" || bad "bootstrap.sh has no 91-pizzini-relay-update sudoers entry"
lacks "$DEPLOY/bootstrap.sh" '/tmp/pizzini-relay-new' && ok "bootstrap.sh has no fixed staging path in /tmp" || bad "bootstrap.sh has no fixed staging path in /tmp"
lacks "$DEPLOY/bootstrap.sh" 'redeploy-relay' && ok "bootstrap.sh does not refer to redeploy-relay.sh" || bad "bootstrap.sh does not refer to redeploy-relay.sh"

# ---- the break-glass account gets a fixed command list, never a blanket rule ----
lacks "$DEPLOY/bootstrap.sh" 'NOPASSWD: ALL' && ok "bootstrap.sh has no NOPASSWD: ALL rule" || bad "bootstrap.sh has no NOPASSWD: ALL rule"
lacks "$DEPLOY/host-lib.sh" 'NOPASSWD: ALL' && ok "host-lib.sh has no NOPASSWD: ALL rule" || bad "host-lib.sh has no NOPASSWD: ALL rule"
SUDOERS_OUT="$WORK/90-pizzini-admin.rendered"
admin_sudoers_render > "$SUDOERS_OUT"
grep -v '^[[:space:]]*#' "$SUDOERS_OUT" > "$WORK/sudoers.rules"
check_not "sudoers file: no wildcard in any rule" grep -q '\*' "$WORK/sudoers.rules"
check_not "sudoers file: no ALL as command" grep -Eq 'NOPASSWD:[[:space:]]*ALL|^[^#]*[[:space:]]ALL[[:space:]]*$' "$WORK/sudoers.rules"
check_not "sudoers file: no pager, editor or shell" grep -Eq '/(less|more|tail|vi|vim|nano|sh|bash|env|install|apt-get)([[:space:]]|,|$)|systemctl (edit|link|run|enable|start)' "$WORK/sudoers.rules"
check_not "sudoers file: systemctl status always with --no-pager" bash -c 'grep -o "systemctl status [^,]*" "$1" | grep -v -- "--no-pager"' _ "$WORK/sudoers.rules"
check_not "sudoers file: journalctl always with --no-pager" bash -c 'grep -o "journalctl [^,]*" "$1" | grep -v -- "--no-pager"' _ "$WORK/sudoers.rules"
if command -v visudo >/dev/null 2>&1; then
    chmod 0440 "$SUDOERS_OUT"
    check "sudoers file: visudo accepts the rendered file" visudo -cf "$SUDOERS_OUT"
fi
# admin_sudoers_install: validated before activation, rejected file never becomes active.
mkdir -p "$WORK/sd"
printf 'KEEP\n' > "$WORK/sd/90-pizzini-admin"
mkdir -p "$WORK/fakebin"
printf '#!/bin/sh\nexit 1\n' > "$WORK/fakebin/visudo"; chmod 0755 "$WORK/fakebin/visudo"
check_not "sudoers install: a rejected file aborts" bash -c 'PATH="$1:$PATH"; source "$2"; admin_sudoers_install "$3"' _ "$WORK/fakebin" "$DEPLOY/host-lib.sh" "$WORK/sd/90-pizzini-admin"
[[ "$(cat "$WORK/sd/90-pizzini-admin")" == KEEP ]] && ok "sudoers install: the previous file stays when validation fails" || bad "sudoers install: the previous file stays when validation fails"
[[ "$(find "$WORK/sd" -type f | wc -l | tr -d ' ')" == 1 ]] && ok "sudoers install: no leftover temp file after a rejection" || bad "sudoers install: no leftover temp file after a rejection"
printf '#!/bin/sh\nexit 0\n' > "$WORK/fakebin/visudo"
check "sudoers install: an accepted file is activated" bash -c 'PATH="$1:$PATH"; source "$2"; admin_sudoers_install "$3"' _ "$WORK/fakebin" "$DEPLOY/host-lib.sh" "$WORK/sd/90-pizzini-admin"
has "$WORK/sd/90-pizzini-admin" 'Cmnd_Alias PIZZINI_RELAY' && ok "sudoers install: active file is the rendered one" || bad "sudoers install: active file is the rendered one"
[[ "$(stat -c '%a' "$WORK/sd/90-pizzini-admin" 2>/dev/null || stat -f '%Lp' "$WORK/sd/90-pizzini-admin")" == 440 ]] && ok "sudoers install: mode 0440" || bad "sudoers install: mode 0440"
awk '/^admin_sudoers_install\(\)/{f=1} f&&/visudo -cf/{v=NR} f&&/mv -f/{m=NR} END{exit !(v && m && v<m)}' "$DEPLOY/host-lib.sh" && ok "host-lib.sh: visudo runs before the file is moved into place" || bad "host-lib.sh: visudo runs before the file is moved into place"
has "$DEPLOY/bootstrap.sh" 'admin_sudoers_install /etc/sudoers.d/90-pizzini-admin || exit 1' && ok "bootstrap.sh installs the sudoers file through the validated path" || bad "bootstrap.sh installs the sudoers file through the validated path"
check_not "bootstrap.sh writes no sudoers file by hand" grep -Eq 'cat > /etc/sudoers' "$DEPLOY/bootstrap.sh"

# ---- deploy-pizzini-app.sh: public-page comparison and strict build (own test file) ----
if bash "$DEPLOY/deploy-pizzini-app.test.sh" >"$WORK/app-test.log" 2>&1; then ok "deploy-pizzini-app.test.sh passes"; else bad "deploy-pizzini-app.test.sh passes"; tail -n 5 "$WORK/app-test.log" >&2; fi

if (( fails > 0 )); then
    echo "$fails check(s) failed" >&2
    exit 1
fi
echo "all host-lib checks passed"
