# Post-quantum channel keys of the relays

Specification: `docs/PROTOCOL.md` 7.14. This page is the operator's checklist.

## What the keys are

Every relay instance (`pizzini-relay@de`, `@no`, `@us`) gets its own static key pair for the channel inside the Tor stream: an
X25519 key and an ML-KEM-768 key. The private half lives on the relay host only. The public half (1,217 bytes, hex) is what the app
pins, and its fingerprint belongs in the transparency log entry of the relay build.

## First rollout (order matters)

1. **Deploy the new relay binary** (a signed transparency log entry first, then `scripts/deploy/update-single-host.sh`). It serves
   the plain protocol exactly as before until it has a key, so this step changes nothing for anyone.
2. **Install the new unit file** (`pizzini-relay@.service` carries `ImportCredential=pizzini-channel-%i-*`; needs systemd 254 or
   newer, check `systemctl --version` on the host first) and `systemctl daemon-reload`. Without `ImportCredential=` support, set
   `PIZZINI_RELAY_CHANNEL_KEYS=/etc/pizzini-relay/<instance>-channel` in the instance env file and put the key file (0400, owned by
   the service user) there instead.
3. **Make the keys ON the host**, one per instance, then restart that instance:

   ```bash
   ssh affiliate-3
   scripts/deploy/relay-channel-keygen.sh de      # also: no, us
   systemctl restart pizzini-relay@de
   journalctl -u pizzini-relay@de -n 20 | grep "post-quantum channel"   # key id and fingerprint
   ```

   The script prints the `pinned key` (public) and the `fingerprint`. Copy ONLY those two lines off the host. The private key stays in
   `/etc/credstore/` (root, 0400) and is imported into the service as a credential. `relay-channel-keygen.sh --list de` prints the
   public halves again.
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
