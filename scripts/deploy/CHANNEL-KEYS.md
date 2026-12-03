# Post-quantum channel keys of the relays

Specification: `docs/PROTOCOL.md` 7.14. This page is the operator's checklist.

## What the keys are

Every relay instance (`pizzini-relay@de`, `@no`, `@us`) gets its own static key pair for the channel inside the Tor stream: an
X25519 key and an ML-KEM-768 key. The private half lives on the relay host only. The public half (1,217 bytes, hex) is what the app
pins, and its fingerprint belongs in the transparency log entry of the relay build.

## First rollout (order matters)

1. **Deploy the new relay binary** (a signed transparency log entry first, then `scripts/deploy/update-single-host.sh`). It serves
   the plain protocol exactly as before until it has a key, so this step changes nothing for anyone.
2. **Choose where the relay finds its key.** Two ways exist; the first rollout (2026-12-03) ran on the second, which is what is live
   on affiliate-3 today:
   - **Environment fallback (live now).** In `/etc/pizzini-relay/<instance>.env` set
     `PIZZINI_RELAY_CHANNEL_KEYS=/etc/pizzini-relay/<instance>-channel`. The directory holds the key file
     `pizzini-channel-<key id>.key`, mode **0400**, owned by the service user (`pizzini-relay`); the relay refuses a file with any group
     or world bit in a directory named this way. It works on any systemd version.
   - **systemd credential (next release).** `pizzini-relay@.service` carries `ImportCredential=pizzini-channel-%i-*` (needs systemd 254 or
     newer, check `systemctl --version`). systemd hands the key to the service in `$CREDENTIALS_DIRECTORY` with mode **0440** (root
     and the service group; a private per service mount). From the release that follows relay 6e10234 the relay accepts exactly that
     in the credentials directory systemd gave it (group read yes, world bits and write bits never); the strict 0400 rule stays for a
     directory named with `PIZZINI_RELAY_CHANNEL_KEYS`. Relay 6e10234 itself refuses 0440 ("must not be readable by group or others"),
     which is why the hosts use the environment fallback. **Migrating:** deploy the new relay binary, make sure no
     `PIZZINI_RELAY_CHANNEL_KEYS` line is left in the env file (it wins over the credential), install the key as a credential with
     `relay-channel-keygen.sh --credstore <instance>` copying the existing key (or make a new key and rotate, see below), then
     `systemctl daemon-reload && systemctl restart pizzini-relay@<instance>` and check the startup lines for the same fingerprint.
3. **Make the keys ON the host**, one per instance, then restart that instance:

   ```bash
   ssh affiliate-3
   scripts/deploy/relay-channel-keygen.sh de      # also: no, us
   systemctl restart pizzini-relay@de
   journalctl -u pizzini-relay@de -n 20 | grep "post-quantum channel"   # key id and fingerprint
   ```

   The script (by default it installs for the environment fallback: `/etc/pizzini-relay/<instance>-channel/`, 0400, owned by
   `pizzini-relay`, and adds the env line when it is missing) prints the `pinned key` (public) and the `fingerprint`. Copy ONLY those
   two lines off the host. The private key never leaves the host. With `--credstore` the script installs the key as a systemd credential
   instead (`/etc/credstore/`, root, 0400, imported by the unit; only for a relay that has the 0440 rule above).
   `relay-channel-keygen.sh --list de` prints the public halves of both locations again.
4. **Put the public keys into a release:** `RelayChannelKeys.bundledHex` in `swift/Sources/PizziniCryptoCore/RelayRegistry.swift`
   and `BUNDLED_PQ_KEYS` in `client-core/src/fleet.rs`, host (onion) to key list, newest first. Both lists carry the same keys. The
   tests `bundledKeysAreValid` (Swift) and `bundled_keys_are_valid` (Rust) check that every blob validates. Put the fingerprints into
   the `entry` JSON of the next transparency log entry as `"channel_keys": {"de": ["<fingerprint>"], ...}` before signing it.
5. **Ship the app.** From then on the app opens every connection to those relays with the channel and never falls back to the plain
   protocol (7.14.6). Old apps keep working on the plain path.
6. **Later, when old apps may be cut off:** set `PIZZINI_RELAY_REQUIRE_CHANNEL=1` in `/etc/pizzini-relay/<instance>.env`. The relay
   refuses to start with it and without a key, by design.

Do not ship the app (step 5) before the relay has the key (step 3): an app that pins a key the relay does not hold fails closed.

## Rotation and loss of a key

See 7.14.7: make a second key, restart (the relay now serves both), ship an app listing `[new, old]`, later `[new]`, and remove the
old key file only when old apps are out of use. A key that may have leaked is rotated the same way with the last step done at once.
A lost key is a rotation: the state backups do not contain it.

## State the relay keeps for HELLO v5

`pq_pins.bin` (encrypted, with `pq_pins.key`) in the state directory: peer id to the fingerprint of its post-quantum identity and a
time. A peer that is pinned cannot use HELLO v3 or v4 or another identity for 7 days after its last v5 HELLO with the pinned identity. To release one early
(an account that lost its post-quantum key), stop the instance, delete `pq_pins.bin`, start it (this releases every peer).
