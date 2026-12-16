# Tor on the relay hosts

The relays' onion addresses are public, so the tor daemon is reachable by anyone. It therefore has to follow the upstream security releases, which the distribution's package does not. This page is the operator's reference for how the scripts in this directory set it up.

## Package source

`bootstrap.sh` and `restore-single-host.sh` both call `tor_install_from_torproject` from `host-lib.sh`. It does this, in order:

1. Reads the release codename from `/etc/os-release` (never hardcoded) and the architecture from `dpkg`, and checks that the Tor Project publishes that suite.
2. Downloads the signing key from `https://deb.torproject.org/torproject.org/A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89.asc` and refuses it unless the file holds exactly one primary key with exactly that fingerprint. Only then is it converted into `/usr/share/keyrings/deb.torproject.org-keyring.gpg`.
3. Writes `/etc/apt/sources.list.d/tor.sources` (deb822, `Signed-By` the keyring above).
4. Writes `/etc/apt/preferences.d/pizzini-tor`, which pins `tor`, `tor-geoipdb` and `deb.torproject.org-keyring` to that source (priority 600) so a distribution package with a higher version number cannot take over.
5. Writes `/etc/apt/apt.conf.d/52pizzini-tor-upgrades` (`Unattended-Upgrade::Origins-Pattern:: "site=deb.torproject.org"`) so unattended-upgrades installs the Tor Project's releases.
6. Installs `tor` and `deb.torproject.org-keyring`, then fails unless `apt-cache policy tor` shows the installed version as offered by `deb.torproject.org`.

The installed version is printed at the end and, from then on, in every push of `pizzini-relay-watch.sh` to Uptime Kuma (`de no us ok tor <version>`).

Checks on a host:

    apt-cache policy tor                                  # *** line with deb.torproject.org below it
    tor --version
    apt-config dump | grep -i Origins-Pattern             # the Tor Project entry next to the distribution ones
    unattended-upgrade --dry-run -d 2>&1 | grep -i torproject

## Tor configuration

`torrc-pizzini.conf` is the only source. `host-lib.sh` renders it into `/etc/tor/torrc.d/pizzini.conf`: the part above the marker line once, the part below it once per onion service (`bootstrap.sh`: one service on port 7777, `restore-single-host.sh`: one per relay instance). Per onion service it sets:

- `HiddenServiceEnableIntroDoSDefense 1`: rate limit for introductions at the introduction points.
- `HiddenServiceMaxStreams 16` and `HiddenServiceMaxStreamsCloseCircuit 1`: a rendezvous circuit that carries more than 16 streams is closed.

Host wide: `SafeLogging 1`. Not set on purpose: `ControlPort`, `SocksPort` (the watch scripts and the review contact use the default `127.0.0.1:9050`), any relay or exit role.

The AppArmor allowance for `/etc/tor/torrc.d/*.conf` is appended to `/etc/apparmor.d/local/system_tor` only if missing, so local additions survive a re-run.

### Proof of work (off until verified)

`HiddenServicePoWDefensesEnabled 1` is in the template as a comment. The apps' Arti client can solve it, but the cost on phones is not measured. Before removing the `#` on a host:

1. `tor --verify-config` with the line in place must pass (it fails if the build lacks the module). Read the option names and defaults from `tor --list-torrc-options`.
2. Enable it for one instance, watch the relay counters and the monitor for 24 hours, and connect with a test client that uses the Arti solver.
3. With an artificially low queue rate and a load of about 200 connection attempts, confirm that the proposed effort rises and the test client still gets through.

Rollback: remove the line, `systemctl reload tor@default` (or `tor`).

## Firewall

Only hosts set up with `bootstrap.sh` load `nftables-pizzini.rules` (it masks ufw). A host rebuilt with `restore-single-host.sh` keeps its ufw. `bootstrap.sh` reads the SSH ports from `sshd -T` and writes them into the rules before loading, and validates the result with `nft -c` first. Outbound web traffic is allowed for `root`, `_apt`, `debian-tor` and `pizzini-relay` only, Tor's relay ports for `debian-tor` only, and new SSH connections are rate limited per source address.
