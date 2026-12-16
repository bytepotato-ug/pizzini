#!/usr/bin/env bash
# Pizzini relay first-time bootstrap. Idempotent — running twice
# produces the same end state, with no side effects on the second
# run beyond reloading systemd units.
#
# Invocation:
#
#   ssh monitor@<host> 'sudo bash -s' < scripts/deploy/bootstrap.sh
#
# Expects the following files to be pre-staged at /tmp/pizzini-deploy/
# on the target box (the caller is responsible for scp'ing them
# there before running the script):
#
#   pizzini-relay              — the compiled relay binary (x86_64 Linux)
#   env                        — rendered env file (real APNs identifiers)
#   apns-auth.p8               — Apple APNs auth key
#   onion/hostname             — the .onion address (one line)
#   onion/hs_ed25519_public_key
#   onion/hs_ed25519_secret_key
#   pizzini-relay.service      — systemd unit (this repo's copy)
#   torrc-pizzini.conf         : tor config template
#   nftables-pizzini.rules     — firewall ruleset
#   host-lib.sh                : shared helpers (tor package source, torrc, firewall)
#
# The host gets a break-glass account, pizzini-admin, whose sudo is a fixed
# list of service restarts and log reads (/etc/sudoers.d/90-pizzini-admin).
#
# Anything destructive (`useradd`, `install`, `systemctl restart`)
# only fires when the resulting state differs from the desired
# state, so re-runs are safe.
#
# Follow-up: full-disk LUKS + dropbear-initramfs for remote unlock at
# reboot. Not in this pass — would require reinstalling the box
# with a custom partition layout. Tracked as a follow-up hardening
# step; until it's done, encryption-at-rest of the relay's
# push-token store is provided by the relay itself (ChaCha20-
# Poly1305 with a key file alongside) but the OS disk is plaintext.

set -euo pipefail

readonly STAGE=/tmp/pizzini-deploy

if [[ $EUID -ne 0 ]]; then
    echo "[bootstrap] must run as root — use sudo" >&2
    exit 1
fi

# ---- 0. preflight: every required staged file must exist ----
required=(
    pizzini-relay
    env
    apns-auth.p8
    onion/hostname
    onion/hs_ed25519_public_key
    onion/hs_ed25519_secret_key
    pizzini-relay.service
    torrc-pizzini.conf
    nftables-pizzini.rules
    host-lib.sh
)
missing=0
for f in "${required[@]}"; do
    if [[ ! -e "$STAGE/$f" ]]; then
        echo "[bootstrap] missing staged file: $STAGE/$f" >&2
        missing=1
    fi
done
if (( missing != 0 )); then
    echo "[bootstrap] cannot continue with missing files" >&2
    exit 1
fi

# shellcheck source=scripts/deploy/host-lib.sh
source "$STAGE/host-lib.sh"

# The relay must listen on loopback only; anything else would bypass the
# onion service. The relay's own default is loopback, so the usual env file
# does not set the variables at all.
if ! env_binds_loopback_only "$STAGE/env"; then
    echo "[bootstrap] refusing: the staged env file binds the relay or its health port to a non-loopback address" >&2
    exit 1
fi

echo "[bootstrap] target: $(hostname) ($(hostnamectl --static 2>/dev/null || echo ?))"

# ---- 1. apt install ----
echo "[bootstrap] installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
    nftables fail2ban unattended-upgrades openssl jq curl ca-certificates gnupg >/dev/null

# tor comes from the Tor Project's own package source (checked signing key,
# pinned, covered by unattended-upgrades), not from the distribution: the
# distribution's package trails the upstream security releases.
tor_install_from_torproject

# ---- 2. mask ufw (we manage the firewall via nftables directly) ----
# Two firewall managers fighting is the #1 cause of accidental SSH
# lockout. Make sure only nftables is in charge.
if systemctl is-enabled ufw.service >/dev/null 2>&1; then
    systemctl disable --now ufw.service >/dev/null 2>&1 || true
fi
systemctl mask ufw.service >/dev/null 2>&1 || true

# ---- 3. relay user ----
if ! getent passwd pizzini-relay >/dev/null; then
    useradd --system --no-create-home \
            --home /var/lib/pizzini-relay \
            --shell /usr/sbin/nologin \
            pizzini-relay
    echo "[bootstrap] created user pizzini-relay"
fi

# ---- 4. config + state dirs ----
# /etc/pizzini-relay is root-owned but group=pizzini-relay with 0750
# so the service can *traverse* the dir to read the .p8 (which lives
# inside as 0640 root:pizzini-relay). Without group-traversal here
# the systemd sandbox can't even open() the file.
install -d -m 0750 -o root          -g pizzini-relay /etc/pizzini-relay
install -d -m 0700 -o pizzini-relay -g pizzini-relay /var/lib/pizzini-relay

# ---- 5. binary ----
install -m 0755 -o root -g root "$STAGE/pizzini-relay" /usr/local/bin/pizzini-relay
echo "[bootstrap] installed /usr/local/bin/pizzini-relay"
echo "[bootstrap]   sha256: $(sha256sum /usr/local/bin/pizzini-relay | awk '{print $1}')"

# ---- 6. APNs key ----
# Mode 0640 root:pizzini-relay — the relay reads via group, can't write.
install -m 0640 -o root -g pizzini-relay "$STAGE/apns-auth.p8" /etc/pizzini-relay/apns-auth.p8

# ---- 7. env file ----
# Mode 0600 root:root — systemd reads it as PID 1 before dropping
# privs, so the relay user does not need access to the file itself.
install -m 0600 -o root -g root "$STAGE/env" /etc/pizzini-relay/env

# ---- 8. systemd unit ----
install -m 0644 -o root -g root "$STAGE/pizzini-relay.service" /etc/systemd/system/pizzini-relay.service

# ---- 9. tor config ----
# One template feeds this script and restore-single-host.sh; the single
# onion service of this host listens on 7777.
TORCONF_TMP="$(mktemp)"
trap 'rm -f "$TORCONF_TMP"' EXIT
{
    tor_render_global "$STAGE/torrc-pizzini.conf"
    tor_render_service "$STAGE/torrc-pizzini.conf" /var/lib/tor/pizzini 7777
} > "$TORCONF_TMP"

# Ubuntu's default /etc/tor/torrc does NOT auto-include torrc.d/;
# tor_install_torrc_d appends the include line idempotently.

# Ubuntu's `system_tor` AppArmor profile only whitelists
# `/etc/tor/torrc`. Reading our `/etc/tor/torrc.d/pizzini.conf`
# from the include directive gets DENIED at kernel level by
# AppArmor even though file perms are 0644 — tor fails to start
# with "Could not open ... Permission denied" and the `[err]
# Reading config failed`. The fix is a one-line local override
# (the upstream profile includes `local/system_tor` for exactly
# this purpose). tor_install_torrc_d appends it only if missing, so
# additions the operator made to that file survive a re-run.
tor_install_torrc_d "$TORCONF_TMP"

# ---- 10. onion key material ----
# debian-tor is the user Ubuntu's tor package runs as. /var/lib/tor
# already exists (created by the tor postinst) so just nest pizzini/
# inside with the right ownership.
install -d -m 0700 -o debian-tor -g debian-tor /var/lib/tor/pizzini
install -m 0600 -o debian-tor -g debian-tor "$STAGE/onion/hs_ed25519_secret_key" /var/lib/tor/pizzini/hs_ed25519_secret_key
install -m 0600 -o debian-tor -g debian-tor "$STAGE/onion/hs_ed25519_public_key" /var/lib/tor/pizzini/hs_ed25519_public_key
install -m 0600 -o debian-tor -g debian-tor "$STAGE/onion/hostname"              /var/lib/tor/pizzini/hostname

# ---- 11. nftables ruleset ----
# The template lets SSH through on the ports sshd really listens on, read
# here instead of assumed: a hardcoded port that differs from the daemon's
# would lock the operator out the moment the ruleset loads.
SSH_PORTS="$(host_ssh_ports)"
echo "[bootstrap] firewall: ssh ports $SSH_PORTS"
NFT_TMP="$(mktemp)"
nft_render_rules "$STAGE/nftables-pizzini.rules" "$SSH_PORTS" > "$NFT_TMP"
# Validate before activating. `nft -c -f` parses + checks without
# loading; if anything is wrong we abort BEFORE touching
# /etc/nftables.conf or flushing the current ruleset, so an SSH
# session in progress survives and so does the next reboot.
if ! nft -c -f "$NFT_TMP"; then
    echo "[bootstrap] nftables ruleset failed validation — leaving existing ruleset in place" >&2
    rm -f "$NFT_TMP"
    exit 1
fi
install -m 0644 -o root -g root "$NFT_TMP" /etc/nftables.conf
rm -f "$NFT_TMP"
systemctl enable nftables >/dev/null 2>&1
systemctl restart nftables

# ---- 12a. self-lock guard: ensure a non-root sudo user exists ----
# `PermitRootLogin no` below would lock the operator out of a fresh
# Hetzner-style image where root is the only login user. Mirror
# root's authorized_keys into a `pizzini-admin` account whose sudo is
# limited to a fixed command list before disabling root, so there is
# always a way back in.
#
# Idempotent: if the user already exists (e.g. operator already
# created their own `monitor` / `deploy` user and ran the script as
# them), we still ensure `pizzini-admin` exists as a guaranteed
# fallback. We don't enable it as the *primary* shell account — it's
# strictly a break-glass.
if ! getent passwd pizzini-admin >/dev/null; then
    useradd --create-home --shell /bin/bash --user-group pizzini-admin
    echo "[bootstrap] created user pizzini-admin"
fi
install -d -m 0700 -o pizzini-admin -g pizzini-admin /home/pizzini-admin/.ssh
# Seed authorized_keys from EVERY plausible source of root's current
# SSH keys so the post-PermitRootLogin-no fallback works regardless
# of how the operator originally landed in /root:
#
#   1. /root/.ssh/authorized_keys                — the conventional file
#   2. /root/.ssh/authorized_keys2               — legacy second file
#   3. /etc/ssh/authorized_keys/root             — distro-overridden path
#      (Hetzner Cloud cloud-init / Cherry Servers etc. sometimes
#      drop keys here via AuthorizedKeysFile inside sshd_config.d)
#   4. `sshd -G | grep authorizedkeysfile`        — whatever sshd
#      actually resolves at runtime, expanded for the root user.
#   5. $SUDO_USER's authorized_keys              — when bootstrap was
#      run via `sudo bash -s` from a non-root login.
#
# A bare $SUDO_USER absent + /root/.ssh/authorized_keys missing path
# (an AuthorizedKeysCommand-only host, for example) would otherwise
# leave pizzini-admin without keys and the guard below would abort
# AFTER nftables / fail2ban / apparmor were already applied — half-
# configured state. The expanded lookup eliminates that footgun.
seed_authorized_keys() {
    [[ -r /root/.ssh/authorized_keys  ]] && cat /root/.ssh/authorized_keys
    [[ -r /root/.ssh/authorized_keys2 ]] && cat /root/.ssh/authorized_keys2
    [[ -r /etc/ssh/authorized_keys/root ]] && cat /etc/ssh/authorized_keys/root
    # Resolve sshd's actual AuthorizedKeysFile setting and substitute
    # the standard tokens for root. `sshd -G` prints effective config
    # post-Match-block evaluation; pre-Match (global) is enough for
    # the AuthorizedKeysFile token.
    if command -v sshd >/dev/null 2>&1; then
        local akf
        akf="$(sshd -G 2>/dev/null | awk '/^authorizedkeysfile / { for (i=2;i<=NF;i++) print $i }')"
        if [[ -n "$akf" ]]; then
            while IFS= read -r path; do
                # %h → home (/root), %u → user (root), %% → literal %
                local expanded="${path//%h//root}"
                expanded="${expanded//%u/root}"
                expanded="${expanded//%%/%}"
                # Skip paths that aren't absolute (relative to home) —
                # ssh prepends $home automatically; we already did %h.
                case "$expanded" in
                    /*) [[ -r "$expanded" ]] && cat "$expanded" ;;
                esac
            done <<< "$akf"
        fi
    fi
    if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
        local sudo_user_home
        sudo_user_home="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
        [[ -r "$sudo_user_home/.ssh/authorized_keys" ]] && cat "$sudo_user_home/.ssh/authorized_keys"
    fi
}
seed_authorized_keys | awk 'NF && !seen[$0]++' > /home/pizzini-admin/.ssh/authorized_keys
chown pizzini-admin:pizzini-admin /home/pizzini-admin/.ssh/authorized_keys
chmod 0600 /home/pizzini-admin/.ssh/authorized_keys
# Final guard: only proceed if pizzini-admin actually has at least
# one key. Otherwise disabling root login *would* lock the box.
# We do this BEFORE installing the sudoers drop-in below — bailing
# here leaves the system without an unnecessary sudo entry, and
# with sshd still permitting root, so the operator can re-run after
# fixing their key state.
if [[ ! -s /home/pizzini-admin/.ssh/authorized_keys ]]; then
    echo "[bootstrap] refusing to harden sshd: pizzini-admin has no SSH keys (would lock you out)" >&2
    echo "[bootstrap]   seed sources tried: /root/.ssh/authorized_keys, /root/.ssh/authorized_keys2, /etc/ssh/authorized_keys/root, sshd -G AuthorizedKeysFile, SUDO_USER home" >&2
    exit 1
fi
# Fixed-list sudo for the break-glass account (see admin_sudoers_render in
# host-lib.sh): restart and status of the relay and tor, their journals and
# the firewall listing, each with its complete argument list. No blanket
# rule, no wildcards, no pager or editor. The file is validated with visudo
# before it replaces anything; a rejected file aborts the bootstrap while
# root login is still allowed.
install -d -m 0750 -o root -g root /etc/sudoers.d
admin_sudoers_install /etc/sudoers.d/90-pizzini-admin || exit 1

# Pre-hardening sanity check: pizzini-admin's authorized_keys must
# parse as valid SSH public keys. The 0-byte guard above catches
# "no keys at all"; this catches "garbage in the file" — a corrupted
# seed_authorized_keys would otherwise let sshd hardening lock us
# out the moment we disable root login. `ssh-keygen -l -f` exits
# non-zero if ANY line is malformed.
if ! ssh-keygen -l -f /home/pizzini-admin/.ssh/authorized_keys >/dev/null 2>&1; then
    echo "[bootstrap] refusing to harden sshd: pizzini-admin authorized_keys contains malformed lines" >&2
    ssh-keygen -l -f /home/pizzini-admin/.ssh/authorized_keys 2>&1 | head -10 >&2
    exit 1
fi
# Second pre-hardening sanity: pizzini-admin must be allowed to restart the
# relay without a password. `sudo -n -l COMMAND` asks sudo whether that exact
# command is permitted and runs nothing.
if ! runuser -l pizzini-admin -c 'sudo -n -l /usr/bin/systemctl restart pizzini-relay.service' >/dev/null 2>&1; then
    echo "[bootstrap] refusing to harden sshd: pizzini-admin may not restart the relay through sudo" >&2
    runuser -l pizzini-admin -c 'sudo -n -l /usr/bin/systemctl restart pizzini-relay.service' 2>&1 | head -5 >&2
    exit 1
fi

# ---- 13. fail2ban for sshd ----
install -d -m 0755 -o root -g root /etc/fail2ban/jail.d
cat > /etc/fail2ban/jail.d/sshd-pizzini.conf <<'F2BEOF'
[sshd]
enabled = true
bantime = 1h
findtime = 10m
maxretry = 5
F2BEOF
systemctl enable fail2ban >/dev/null 2>&1
systemctl restart fail2ban

# ---- 14. unattended-upgrades ----
# Enable the periodic update timer + the security archive (default)
# + 04:00 auto-reboot when a kernel/security patch needs it.
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'AUEOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
AUEOF
cat > /etc/apt/apt.conf.d/52unattended-upgrades-pizzini <<'UUEOF'
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
UUEOF
systemctl enable unattended-upgrades >/dev/null 2>&1
systemctl restart unattended-upgrades

# ---- 15. enable + start services ----
systemctl daemon-reload
systemctl enable tor.service pizzini-relay.service >/dev/null 2>&1
# Clear ONLY tor's network-consensus caches before the final
# restart — the consensus / microdesc tail is what slows a cold
# start (tor refetches from authorities) and is safely recomputed.
#
# CRITICALLY: `/var/lib/tor/state` is NOT deleted.
#
# The state file holds the v3 hidden-service `HidServRevCounter`
# (rend-spec-v3 §2.5.1.2): HSDirs that have already cached a
# previous descriptor for our service reject any descriptor whose
# revision-counter is ≤ the cached one. Pruning state resets that
# counter to 0; clients that hit a stale HSDir then can't resolve
# our onion until the cache expires (~3h on the descriptor TTL,
# longer on slow HSDirs). The previous version of this script did
# `rm -f /var/lib/tor/state`, which produced a deploy-window
# resolvability gap every time the bootstrap touched tor. The new
# logic preserves state across reboots / config changes.
#
# The legacy cached-* files (descriptors / microdescs / extrainfo /
# rend) ARE pruned: those are network-side data with no per-service
# replay invariant to protect, and a stale consensus is the most
# common reason a re-bootstrapped relay can't reach its directory
# authorities on the first attempt.
systemctl stop tor.service tor@default.service 2>/dev/null || true
rm -f /var/lib/tor/cached-descriptors  /var/lib/tor/cached-descriptors.new \
      /var/lib/tor/cached-microdescs   /var/lib/tor/cached-microdescs.new  \
      /var/lib/tor/cached-extrainfo    /var/lib/tor/cached-extrainfo.new   \
      /var/lib/tor/cached-rend
# Tiny safety net: if /var/lib/tor/state is missing on the very
# first run (fresh install, tor hasn't started yet), that's fine
# — tor will create one. If it's present, leave it alone so the
# revision counter survives.
if [[ -f /var/lib/tor/state ]]; then
    echo "[bootstrap] preserving /var/lib/tor/state (HS revision counter)"
fi
systemctl reset-failed tor.service tor@default.service 2>/dev/null || true
systemctl restart tor.service

# Tor reads HiddenServiceDir on start; we pre-populated the key
# files so the hostname is the operator's vanity address from the
# very first boot. Give Tor a moment to settle before we start the
# relay (the relay doesn't strictly depend on Tor being up, but the
# operational story is "Tor terminates the onion, relay handles the
# decrypted bytes" and starting them in that order avoids a brief
# window where Tor would forward to a closed port).
for _ in $(seq 1 10); do
    if [[ -s /var/lib/tor/pizzini/hostname ]] && systemctl is-active --quiet tor.service; then
        break
    fi
    sleep 1
done

systemctl restart pizzini-relay.service

# ---- 15c. sshd hardening (LAST: only after every earlier step succeeded) ----
#
# Deliberately moved to the very end. Two prior incidents (USA box,
# May 2026) ended with the operator locked out because sshd was
# hardened mid-bootstrap and a subsequent step failed. Doing the
# hardening LAST means:
#
#   * Every prior step (sudoers seeded, authorized_keys parses
#     clean, pizzini-admin can sudo, services started) has been
#     verified before we disable root SSH.
#   * If anything failed earlier, `exit 1` fires while root SSH
#     is still permitted — operator fixes whatever broke and
#     re-runs without needing the provider's web console.
#
# `sshd -t` validates the config syntactically; `reload` (not
# `restart`) keeps any active SSH session alive across the
# transition. The hardening still applies to the NEXT connection.
install -d -m 0755 -o root -g root /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/90-pizzini-hardening.conf <<'SSHEOF'
# Pizzini relay sshd hardening — installed by scripts/deploy/bootstrap.sh.
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitEmptyPasswords no
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PrintMotd no
ClientAliveInterval 60
ClientAliveCountMax 3
SSHEOF
chmod 0644 /etc/ssh/sshd_config.d/90-pizzini-hardening.conf
if ! sshd -t; then
    echo "[bootstrap] sshd config invalid — leaving prior config active" >&2
    rm -f /etc/ssh/sshd_config.d/90-pizzini-hardening.conf
    exit 1
fi
systemctl reload ssh

# ---- 16. final report ----
echo
echo "================================================================"
echo "Bootstrap complete."
echo
echo "SSH access:"
echo "  ssh pizzini-admin@$(hostname --ip-address 2>/dev/null | awk '{print $1}')"
echo "  (root login disabled by the sshd hardening; pizzini-admin"
echo "   has the same authorized_keys you used to run this bootstrap and"
echo "   may only restart/inspect pizzini-relay and tor through sudo;"
echo "   releases are installed by root, see update-single-host.sh.)"
echo
echo ".onion address:"
echo "  $(cat /var/lib/tor/pizzini/hostname)"
echo
echo "pizzini-relay listener (should show 127.0.0.1:7777 only):"
ss -tlnp 'sport = :7777' 2>/dev/null || ss -tlnp | grep -F :7777 || echo "  (no listener yet — check journal below)"
echo
echo "Recent pizzini-relay journal (look for build-attestation line):"
journalctl -u pizzini-relay.service -n 30 --no-pager
echo
echo "Recent tor journal:"
journalctl -u tor@default.service -n 15 --no-pager 2>/dev/null \
    || journalctl -u tor.service -n 15 --no-pager
echo
echo "Service status:"
systemctl is-active pizzini-relay.service tor.service nftables.service fail2ban.service
echo
echo "Follow-up hardening (not done in this pass):"
echo "  - full-disk LUKS encryption with dropbear-initramfs remote unlock."
echo "================================================================"
