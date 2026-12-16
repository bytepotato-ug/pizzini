#!/bin/bash
# Shared host setup helpers for the relay hosts: the Tor Project package
# source, the Tor configuration rendered from one template, and the
# firewall's SSH ports. Sourced by bootstrap.sh and restore-single-host.sh
# (staged next to them), never run on its own. Every function that writes
# honours HOST_ROOT as a path prefix so the tests can run it in a scratch
# directory without touching the machine.
#
# Why the Tor Project's own package source: the distribution's tor package
# trails the upstream security releases, and the relay's onion services are
# reachable by anyone who knows the (public) addresses. The source is bound
# to the signing key's fingerprint, which is checked before the key is
# stored, and an apt pin keeps the package on that source for good.

# Primary key fingerprint of the Tor Project's package signing key
# (published at https://support.torproject.org/apt/tor-deb-repo/).
readonly TOR_KEY_FPR_DEFAULT=A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89
readonly TOR_REPO_URL=https://deb.torproject.org/torproject.org
readonly TOR_KEYRING=/usr/share/keyrings/deb.torproject.org-keyring.gpg
# The marker line in torrc-pizzini.conf that splits the options valid once
# per host (above) from the block repeated for every onion service (below).
readonly TOR_TEMPLATE_MARK='# ---- per onion service'

host_fail() {
    echo "[host-lib] $*" >&2
    return 1
}

# ---- Tor package source ----

# Prints the release codename of this host (resolute, noble, bookworm, ...).
# Never hardcoded: the same script has to work after a distribution upgrade.
tor_detect_suite() {
    local f="${TOR_OS_RELEASE:-/etc/os-release}" suite=""
    if [[ -r "$f" ]]; then
        # shellcheck disable=SC1090
        suite="$( . "$f" 2>/dev/null; printf '%s' "${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}" )"
    fi
    if [[ -z "$suite" ]] && command -v lsb_release >/dev/null 2>&1; then
        suite="$(lsb_release -sc 2>/dev/null || true)"
    fi
    [[ "$suite" =~ ^[a-z][a-z0-9-]*$ ]] || host_fail "cannot determine the release codename of this host" || return 1
    printf '%s\n' "$suite"
}

# The Tor Project builds for a fixed list of releases. An unlisted suite
# would leave apt with a source that fails every update, so stop early.
tor_check_suite_published() {
    local suite="$1"
    curl -fsS --proto '=https' --tlsv1.2 -o /dev/null "$TOR_REPO_URL/dists/$suite/InRelease" \
        || host_fail "the Tor Project does not publish packages for '$suite' (or the source is unreachable)" || return 1
}

# Succeeds only if the file holds exactly one primary key and its
# fingerprint is the expected one. Subkeys and extra keys are refused: the
# keyring is a trust anchor for the whole package source.
tor_key_fingerprint_ok() {
    local keyfile="$1" expected="${2:-$TOR_KEY_FPR_DEFAULT}" out
    out="$(gpg --batch --no-tty --with-colons --show-keys "$keyfile" 2>/dev/null)" || return 1
    [[ "$(printf '%s\n' "$out" | grep -c '^pub:')" == 1 ]] || return 1
    [[ "$(printf '%s\n' "$out" | awk -F: '$1=="fpr"{print $10; exit}')" == "$expected" ]]
}

tor_render_sources() {
    printf 'Types: deb\nURIs: %s/\nSuites: %s\nComponents: main\nArchitectures: %s\nSigned-By: %s\n' \
        "$TOR_REPO_URL" "$1" "$2" "$TOR_KEYRING"
}

# Keeps tor on the Tor Project's source even if the distribution later ships
# a package with a higher version number.
tor_render_pin() {
    printf 'Package: tor tor-geoipdb deb.torproject.org-keyring\nPin: origin deb.torproject.org\nPin-Priority: 600\n'
}

# unattended-upgrades only takes packages from the origins it is told about.
# The "::" appends to the list kept in 50unattended-upgrades.
tor_render_upgrades() {
    printf '// Take Tor security releases from the Tor Project source automatically.\n'
    printf 'Unattended-Upgrade::Origins-Pattern:: "site=deb.torproject.org";\n'
}

# tor_write_apt_files SUITE ARCH ARMORED_KEYFILE [FINGERPRINT]
# Verifies the key first and writes nothing if it does not match.
tor_write_apt_files() {
    local suite="$1" arch="$2" keyfile="$3" fpr="${4:-$TOR_KEY_FPR_DEFAULT}" root="${HOST_ROOT:-}"
    tor_key_fingerprint_ok "$keyfile" "$fpr" || host_fail "signing key fingerprint is not $fpr, refusing to trust it" || return 1
    install -d -m 0755 "$root/usr/share/keyrings" "$root/etc/apt/sources.list.d" \
        "$root/etc/apt/preferences.d" "$root/etc/apt/apt.conf.d" || return 1
    gpg --batch --yes --no-tty --dearmor -o "$root$TOR_KEYRING" "$keyfile" || return 1
    chmod 0644 "$root$TOR_KEYRING"
    tor_render_sources "$suite" "$arch" > "$root/etc/apt/sources.list.d/tor.sources"
    tor_render_pin > "$root/etc/apt/preferences.d/pizzini-tor"
    tor_render_upgrades > "$root/etc/apt/apt.conf.d/52pizzini-tor-upgrades"
    chmod 0644 "$root/etc/apt/sources.list.d/tor.sources" "$root/etc/apt/preferences.d/pizzini-tor" \
        "$root/etc/apt/apt.conf.d/52pizzini-tor-upgrades"
}

# Reads `apt-cache policy tor` on stdin. Succeeds if the installed version
# (the line marked ***) is offered by deb.torproject.org.
tor_policy_has_torproject() {
    awk '
        /^ \*\*\* /          { inst = 1; seen = 1; next }
        /^     [^ ]/         { inst = 0; next }
        inst && /deb\.torproject\.org/ { ok = 1 }
        END { exit !(seen && ok) }
    '
}

tor_assert_from_torproject() {
    apt-cache policy tor | tor_policy_has_torproject \
        || host_fail "the installed tor package does not come from deb.torproject.org" || return 1
}

# Downloads the signing key and writes the source files (network, root).
_tor_fetch_and_write_apt_files() {
    local suite="$1" arch="$2" tmp
    tmp="$(mktemp -d)" || return 1
    if curl -fsS --proto '=https' --tlsv1.2 -o "$tmp/tor.asc" "$TOR_REPO_URL/$TOR_KEY_FPR_DEFAULT.asc" \
        && tor_write_apt_files "$suite" "$arch" "$tmp/tor.asc"; then
        rm -rf "$tmp"
    else
        rm -rf "$tmp"
        return 1
    fi
}

# Needs network and root. Idempotent.
tor_install_from_torproject() {
    local suite arch
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends ca-certificates curl gnupg >/dev/null
    suite="$(tor_detect_suite)" || return 1
    arch="$(dpkg --print-architecture)"
    tor_check_suite_published "$suite" || return 1
    _tor_fetch_and_write_apt_files "$suite" "$arch" || return 1
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends tor deb.torproject.org-keyring >/dev/null
    tor_assert_from_torproject || return 1
    echo "[host-lib] tor $(dpkg-query -W -f='${Version}' tor) from deb.torproject.org ($suite, $arch)"
}

# ---- Tor configuration from one template ----

tor_render_global() {
    awk -v m="$TOR_TEMPLATE_MARK" 'index($0, m) == 1 { exit } { print }' "$1"
}

# tor_render_service TEMPLATE HS_DIR PORT
tor_render_service() {
    local tpl="$1" dir="$2" port="$3"
    [[ "$dir" =~ ^/var/lib/tor/[A-Za-z0-9._-]+$ ]] || host_fail "bad HiddenServiceDir: $dir" || return 1
    [[ "$port" =~ ^[0-9]{1,5}$ ]] || host_fail "bad port: $port" || return 1
    awk -v m="$TOR_TEMPLATE_MARK" 'f { print } index($0, m) == 1 { f = 1 }' "$tpl" \
        | sed -e "s|@HS_DIR@|$dir|g" -e "s|@HS_PORT@|$port|g"
}

# Installs a rendered torrc fragment, makes tor read it and lets the AppArmor
# profile open it. The AppArmor line is appended, not written over the file,
# so local additions of the operator survive.
tor_install_torrc_d() {
    local conf="$1" root="${HOST_ROOT:-}" aa line='/etc/tor/torrc.d/*.conf r,'
    install -d -m 0755 "$root/etc/tor/torrc.d" "$root/etc/apparmor.d/local" || return 1
    install -m 0644 "$conf" "$root/etc/tor/torrc.d/pizzini.conf" || return 1
    grep -qE '^[[:space:]]*%include[[:space:]]+/etc/tor/torrc\.d/pizzini\.conf' "$root/etc/tor/torrc" \
        || printf '\n# Pizzini relays (added by the deploy scripts)\n%%include /etc/tor/torrc.d/pizzini.conf\n' >> "$root/etc/tor/torrc"
    aa="$root/etc/apparmor.d/local/system_tor"
    grep -qxF "$line" "$aa" 2>/dev/null || printf '%s\n' "$line" >> "$aa"
    chmod 0644 "$aa"
    if [[ -z "$root" ]] && command -v apparmor_parser >/dev/null 2>&1 && [[ -f /etc/apparmor.d/system_tor ]]; then
        apparmor_parser -r /etc/apparmor.d/system_tor 2>/dev/null || true
    fi
}

# ---- Firewall ----

# Prints the ports sshd uses on this host as "22, 24". The firewall template
# must let exactly these through: a template with a port the daemon does not
# use locks the operator out.
host_ssh_ports() {
    local ports
    ports="$(sshd -T 2>/dev/null | awk '$1 == "port" { printf "%s%s", sep, $2; sep = ", " }')"
    [[ "$ports" =~ ^[0-9]+(,\ [0-9]+)*$ ]] || host_fail "cannot read the ssh port from sshd -T" || return 1
    printf '%s\n' "$ports"
}

# nft_render_rules TEMPLATE PORTS
nft_render_rules() {
    local tpl="$1" ports="$2"
    [[ "$ports" =~ ^[0-9]+(,\ [0-9]+)*$ ]] || host_fail "bad ssh port list: $ports" || return 1
    grep -q '^define ssh_ports = ' "$tpl" || host_fail "no ssh_ports line in $tpl" || return 1
    sed "s/^define ssh_ports = .*/define ssh_ports = { $ports }/" "$tpl"
}

# Refuses an env file that binds the relay or its health port to anything but
# loopback: such a value would bypass the onion service. systemd accepts
# indented assignments and the check must see everything systemd would, so
# leading blanks, an "export" prefix and blanks around "=" are all matched
# (stricter than systemd, which fails closed).
env_binds_loopback_only() {
    local f="$1" v bad=0
    while IFS= read -r v; do
        [[ "$v" =~ ^(127\.0\.0\.1|\[::1\]|localhost):[0-9]+$ ]] || bad=1
    done < <(sed -n -E 's/^[[:space:]]*(export[[:space:]]+)?PIZZINI_RELAY(_HEALTH)?_BIND[[:space:]]*=[[:space:]]*//p' "$f" | sed -E 's/[[:space:]]+$//' | tr -d '"'"'")
    [[ "$bad" == 0 ]]
}

# ---- Relay pressure counters ----

# Meaning of a warning field in the counter line the relay prints
# ("stats: a=N b=N | info: x=N"). Later relay changes append fields in front
# of the bar; a field without an entry here is reported as plain relay
# pressure, so adding a field needs no change to the watch itself. New texts
# are one more case line each.
relay_pressure_text() {
    case "$1" in
        *) printf 'relay pressure' ;;
    esac
}

# relay_pressure_eval STATEFILE LINE
#
# Rates one counter line of one relay instance; an empty LINE means the
# journal had none in the window. Every field in front of the bar is a
# warning field, whatever its name; fields after the bar are never rated (they
# may be non-zero in normal operation). The counters are cumulative since the
# relay started, so only a rise against the previous line counts, never the
# absolute value. STATEFILE holds the streak of consecutive lines that rose,
# the fields that rose, the previous line and its values. A line that equals
# the previous one is the same line seen again by the next watch run and
# changes nothing. A smaller value than before means the relay restarted and
# resets the streak, so does a line without any rise and a missing line.
#
# Prints one "TEXT<TAB>FIELDS" row per message text when the streak has
# reached two, nothing otherwise. Never fails and never aborts the caller:
# unreadable state or malformed input only mean "no warning".
relay_pressure_eval() {
    local state="$1" line="${2:0:2000}" part tok i j
    local -a toks cn cv pn pv
    local streak=0 rose="" prev_line="" have_state=0 reset=0 found p s0
    cn=(); cv=(); pn=(); pv=()

    if [[ -n "$line" ]]; then
        part="${line#stats:}"; part="${part%%|*}"
        IFS=' ' read -r -a toks <<<"$part"
        for tok in ${toks[@]+"${toks[@]}"}; do
            [[ "$tok" =~ ^([a-z][a-z0-9_]*)=([0-9]{1,15})$ ]] || continue
            found=0
            for ((i = 0; i < ${#cn[@]}; i++)); do [[ "${cn[$i]}" == "${BASH_REMATCH[1]}" ]] && found=1; done
            [[ "$found" == 1 ]] && continue
            cn+=("${BASH_REMATCH[1]}"); cv+=("$((10#${BASH_REMATCH[2]}))")
        done
        # Not a counter line: leave the state alone.
        (( ${#cn[@]} > 0 )) || return 0
    fi

    if [[ -r "$state" ]]; then
        { IFS= read -r s0; IFS= read -r rose; IFS= read -r prev_line
          while IFS='=' read -r tok p; do
              [[ "$tok" =~ ^[a-z][a-z0-9_]*$ && "$p" =~ ^[0-9]{1,15}$ ]] || continue
              pn+=("$tok"); pv+=("$((10#$p))")
          done
        } <"$state" 2>/dev/null
        if [[ "$s0" =~ ^[0-9]{1,4}$ ]]; then have_state=1; streak=$((10#$s0)); else rose=""; fi
    fi

    if [[ -z "$line" ]]; then
        # No line in the window: nothing rose in this run. Keep the baseline,
        # drop the streak.
        [[ "$have_state" == 1 ]] || return 0
        streak=0; rose=""
        line="$prev_line"; cn=(${pn[@]+"${pn[@]}"}); cv=(${pv[@]+"${pv[@]}"})
    elif [[ "$have_state" == 1 && "$line" != "$prev_line" ]]; then
        rose=""
        for ((i = 0; i < ${#cn[@]}; i++)); do
            for ((j = 0; j < ${#pn[@]}; j++)); do
                [[ "${pn[$j]}" == "${cn[$i]}" ]] || continue
                if (( cv[i] < pv[j] )); then reset=1
                elif (( cv[i] > pv[j] )); then rose="${rose:+$rose }${cn[$i]}"
                fi
            done
        done
        if [[ "$reset" == 1 || -z "$rose" ]]; then streak=0; rose=""; else (( streak < 1000 )) && streak=$((streak + 1)); fi
    elif [[ "$have_state" != 1 ]]; then
        # First sight of this instance: the counters have no known baseline.
        streak=0; rose=""
    fi

    {
        {
            printf '%s\n%s\n%s\n' "$streak" "$rose" "$line"
            for ((i = 0; i < ${#cn[@]}; i++)); do printf '%s=%s\n' "${cn[$i]}" "${cv[$i]}"; done
        } >"$state.new" && mv -f "$state.new" "$state"
        rm -f "$state.new"
    } 2>/dev/null

    if (( streak >= 2 )) && [[ -n "$rose" ]]; then
        local t f seen="" out
        for f in $rose; do
            t="$(relay_pressure_text "$f")"
            case "$seen" in *"|$t|"*) continue ;; esac
            seen="$seen|$t|"; out=""
            for tok in $rose; do [[ "$(relay_pressure_text "$tok")" == "$t" ]] && out="${out:+$out }$tok"; done
            printf '%s\t%s\n' "$t" "$out"
        done
    fi
    return 0
}

# ---- State directory safety copy ----

# state_dir_backup SRC BACKUP_ROOT NAME
#
# Copies the relay state directory SRC (chain state included: it is part of
# the backup, losing or rolling it back makes the relay reject every chain
# that moved on since) to BACKUP_ROOT/NAME before anything overwrites it.
# Nothing to do when SRC does not exist. BACKUP_ROOT is created 0700, the copy
# is 0700 and keeps the source's modes and owners (cp -a). An existing target is
# never overwritten and a failed copy is a failure, so the caller stops
# before it touches SRC.
state_dir_backup() {
    local src="$1" root="$2" name="$3" dest
    [[ -n "$src" && -n "$root" && -n "$name" ]] || { host_fail "state_dir_backup: missing argument"; return 1; }
    [[ -e "$src" ]] || return 0
    dest="$root/$name"
    [[ ! -e "$dest" && ! -L "$dest" ]] || { host_fail "backup target $dest exists already"; return 1; }
    install -d -m 0700 "$root" || { host_fail "cannot create $root"; return 1; }
    cp -a "$src" "$dest" || { host_fail "copy of $src to $dest failed"; return 1; }
    chmod 0700 "$dest" || { host_fail "cannot restrict $dest"; return 1; }
    echo "[backup] $src -> $dest"
}

# restore_binary_check HEX FILE
#
# Gate for the restore: the relay program to install is the file the operator
# staged (FILE) and it must hash to HEX, the SHA-256 the operator took from the
# transparency log. HEX is mandatory and must be 64 hex digits; a missing or
# unreadable FILE, a non-regular file or a different hash is a failure. The
# restore never installs a program from the backup archive, so a stale or
# revoked build cannot come back through it. The error text repeats no hash.
restore_binary_check() {
    local want="${1:-}" file="${2:-}" have
    [[ "$want" =~ ^[0-9a-fA-F]{64}$ ]] || { host_fail "BIN_SHA must be the 64 hex digits of the SHA-256 of the checked relay program"; return 1; }
    [[ -f "$file" && ! -L "$file" && -r "$file" ]] || { host_fail "relay program $file is missing, not a regular file or unreadable"; return 1; }
    have="$(sha256sum "$file" | cut -d' ' -f1)" || { host_fail "cannot hash $file"; return 1; }
    [[ "$(printf %s "$have" | tr A-F a-f)" == "$(printf %s "$want" | tr A-F a-f)" ]] || { host_fail "the hash of $file differs from BIN_SHA"; return 1; }
}

# Push one result to an Uptime Kuma push monitor. The push address carries the
# monitor's token, so it must never appear in argv, where every local user can
# read it in the process list: curl gets it as a "url" line of a configuration
# read from stdin (-K -). The status and the message hold no token and stay
# ordinary arguments. An address that could break out of the quoted
# configuration value (quote, backslash, line break or any other control
# character) or is not http(s) is refused and nothing is sent; the error text
# never repeats the address. curl is looked up in PATH.
kuma_push() {
    local url="$1" status="$2" msg="$3"
    case "$url" in
        http://?* | https://?*) ;;
        *) host_fail "kuma_push: the push address is not an http(s) URL"; return 1 ;;
    esac
    if [[ "$url" == *[[:cntrl:]\\\"]* ]]; then
        host_fail "kuma_push: the push address holds a quote, backslash or control character, not sending"
        return 1
    fi
    curl -s -m 20 -o /dev/null -K - -G \
        --data-urlencode "status=$status" --data-urlencode "msg=$msg" <<<"url = \"$url\""
}

# The sudoers drop-in for the break-glass account: a fixed list of
# commands, each with its complete argument list, and nothing else. Every
# entry is matched by sudo as an exact string, so no entry may contain a
# wildcard, and none may start a pager, an editor or a command that
# runs other programs (`systemctl status` without --no-pager would open
# less, `systemctl edit` an editor). Releases are installed by root over
# SSH (update-single-host.sh), not through this account.
admin_sudoers_render() {
    cat <<'SUDOERS'
# Pizzini relay break-glass account, installed by scripts/deploy/bootstrap.sh.
#
# pizzini-admin logs in by SSH key only (root login is off), so it is the way
# back into the host. It may restart and inspect the two services the relay
# depends on and read the firewall rules, with exactly these argument lists.
# Every entry is an exact match: no wildcards, no pager, no editor, and no
# way to run a command of its own choosing as root.
Cmnd_Alias PIZZINI_RELAY = \
    /usr/bin/systemctl restart pizzini-relay.service, \
    /usr/bin/systemctl status --no-pager pizzini-relay.service, \
    /usr/bin/systemctl restart tor.service, \
    /usr/bin/systemctl status --no-pager tor.service, \
    /usr/bin/journalctl -u pizzini-relay.service -n 200 --no-pager, \
    /usr/bin/journalctl -u tor.service -n 200 --no-pager, \
    /usr/sbin/nft list ruleset
pizzini-admin ALL=(root) NOPASSWD: PIZZINI_RELAY
SUDOERS
}

# admin_sudoers_install TARGET: write the rendered file next to TARGET
# under a name sudo ignores (it skips names with a dot), check it with
# visudo, and only then move it into place. A rejected file never becomes
# active and the previous one stays as it was.
admin_sudoers_install() {
    local target="$1" tmp
    tmp="$target.new.$$"
    admin_sudoers_render > "$tmp" || { rm -f "$tmp"; return 1; }
    chmod 0440 "$tmp"
    if ! visudo -cf "$tmp" >/dev/null 2>&1; then
        rm -f "$tmp"
        host_fail "sudoers drop-in failed validation, not activated"
        return 1
    fi
    mv -f "$tmp" "$target"
}
