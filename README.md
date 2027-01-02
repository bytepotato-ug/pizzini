# Pizzini

A post-quantum, end-to-end encrypted iOS messenger. No phone numbers, no central directory, no accounts. Signal-grade privacy without Signal's compromises. (The relay still observes unavoidable transport metadata — the recipient address, message timing, and ciphertext size — but never the sender or any plaintext; see the metadata discussion below.)

[pizzini.app](https://pizzini.app)

## Design goals

Signal is the reference. Pizzini diverges where Signal made compromises we don't have to:

- **No phone number.** An account is identified by a stable public identity key (33 bytes, the peer ID, `docs/PROTOCOL.md` 3). It is the same for every contact, every relay and every linked device of the account, and it is shown in every contact card; it is neither a per-contact value nor a hash. What differs per contact are sessions and the pair key (`docs/PROTOCOL.md` 11.10). Pairing happens via QR code or a pasted contact card, out of band.
- **Tor-only transport.** No clearnet fallback. Sealed sender over onion routing.
- **Account-free relays, app-side fanout across a bundled fleet.** A relay forwards frames without user accounts, passwords or plaintext message bodies, but it is not stateless: it keeps bounded, encrypted queues of sealed messages for offline recipients and the routing and registration records listed below. The full list of what a relay keeps, how long and with what bound is the retention table in [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) (section 6). The current fleet is three Tor onion services that, since 2026-12-01, all run on one server in Germany (restored from the October backups with their original onion keys, `scripts/deploy/restore-single-host.sh`). Three onions protect against one relay process failing, not against that server or its operator; spreading them across jurisdictions and independent operators is roadmap (`docs/ROADMAP.md`). Six stores persist across restarts under ChaCha20-Poly1305 with 0600 permissions, each in its own file with its own key file: the offline-message queue (libsignal-sealed ciphertexts, sender-chosen TTL up to 7 days, per-device cap), the push-registration map (APNs device tokens and UnifiedPush endpoint URLs, 30-day TTL), the v2 delivery-token chain-validator cursors (90 days idle), the bundle-request rate counters (2 hours), the pinned device keys and device lists per peer ID (180 days unseen) and the pinned post-quantum identity fingerprints per peer ID (90 days unseen). Live route tables, verify-key caches, HELLO replay sets, the SEND duplicate set and the chain-seed rate map stay in memory only and are wiped on restart; hashcash proofs are checked without any stored state. Encryption at rest is defence-in-depth against operator mistakes, not against an attacker who has seized the machine.
- **Cryptographic erasure on duress.** Real wipe, not pretend mode. The database key material is erased cryptographically; the attachment files, which are outside the database on iOS and macOS, are deleted as files right after (`docs/SECURITY-MODEL.md` 7).
- **Everyday messaging, without giving anything away.** Voice messages (Opus, press and hold, at most five minutes, never stored outside the app), replies, emoji reactions, edits and delete for everyone (48 hours, sender only), in one-to-one chats and groups. All of them travel as ordinary sealed messages; the relay learns nothing more than for text (`docs/PROTOCOL.md` 11.7, 12.4). Builds older than Phase 2 show these as an unknown envelope and leave the message as it was.
- **Post-quantum message confidentiality.** A hybrid X25519 + NIST-standardized ML-KEM-1024 (FIPS 203) key agreement (PQXDH) and the SPQR/Triple Ratchet, via libsignal, protect message contents against a future quantum adversary. Authentication carries post-quantum parts too (an ML-DSA-65 identity pinned from the contact card, post-quantum device lists and group signatures, a post-quantum channel to the relays), each next to the classical signature and each with limits: trust on first use where nothing was pinned before, and protection only between builds that have them. What holds against which attacker, and what does not, is in [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).
- **Reproducible builds, signed transparency log.** Relay binaries are reproducible under a pinned Docker toolchain (`scripts/build-relay-release.sh`); each SHA-256 is signed by the operator's Ed25519 and SLH-DSA keys and committed to `transparency-log.ndjson`. On every reconnect iOS clients check the binary hash each relay *self-reports* against the log — this detects an unsigned/unannounced binary, but a compromised relay host can report a genuine signed hash while running modified code, so it is not tamper-proof attestation (which needs hardware support). The log is append-only with no revocation, so a match means a build was signed at some point, not that it is the current one. Multi-maintainer co-signing, build revocation, and hardware-rooted attestation are known gaps.

## Stack

| Layer | Choice |
|---|---|
| Crypto core | Rust, `libsignal` directly |
| iOS app | Swift + SwiftUI, native only |
| FFI | Rust to Swift via C ABI (cbindgen) |
| Storage | SQLCipher v4.6.1 (vendored amalgamation) for the database; attachment files on iOS and macOS are separate files under platform file protection, not in the database. Key derivation: 32-byte seed in Keychain, wrapped to a Secure-Enclave-resident P-256 key (ECIES) and, on iOS 26 / macOS 26 and later, hybrid to P-256 plus a Secure Enclave ML-KEM-1024 key → Argon2id (M=64 MiB, T=3, P=1) → raw SQLCipher key |
| Transport | Tor via Arti (arti-client 0.48.0, the Rust Tor client) running inside the app, pinned in `Cargo.lock`, see `docs/ARTI-BINARY-PROVENANCE.md`. The previous embedded C tor (iCepa Tor.framework v409.8.1) stays selectable for one release with `PIZZINI_C_TOR=1` |
| Relay | Rust, account-free forwarding with bounded encrypted queues. Three onion services on one host in Germany |
| License | AGPL-3.0-or-later |

## Cryptography: who is responsible for what

Pizzini invents no primitive. The messaging protocol (key agreement, ratchet, sealed sender, sender keys) is libsignal's. Everything else that is cryptographic is protocol code that Pizzini owns and that composes primitive crates, and an assurance review has to cover that code as well as libsignal. Versions are the pins in `Cargo.lock`; the formats are in `docs/PROTOCOL.md`.

| Area | Primitives and parameters | Primitives come from | Protocol code Pizzini owns |
|---|---|---|---|
| Sessions | PQXDH: X25519 plus ML-KEM-1024 (FIPS 203, `KeyType::MLKEM1024` via the `mlkem1024` feature, libcrux-ml-kem 0.0.10, 1568-byte keys and ciphertexts); Triple Ratchet = Double Ratchet plus SPQR (spqr 1.7.0); message encryption AES-256-CBC with HMAC-SHA-256; HKDF-SHA-256. ML-KEM-768 is not exposed by the pinned libsignal, so 1024 is the reachable FIPS 203 set (NIST Level 5). | libsignal-protocol v0.108.8 | Bundle layout and signatures (`BUNDLE_VERSION = 3`, `crypto-core/src/store.rs`), session replacement guard, per-contact pair key (HMAC-SHA-256 and HKDF-SHA-256 over two contributions, `crypto-core/src/pair.rs`), initiation tags, padding buckets |
| Sealed sender | Version 1 envelope: X25519, HKDF-SHA-256, AES-256-CTR with HMAC-SHA-256 | libsignal-protocol | Sender certificate minting and checking, what goes into the inner message (`docs/PROTOCOL.md` 6) |
| Groups | Sender keys (AES-256-CBC, XEd25519 signature) | libsignal-protocol | Group operations, bootstraps, membership root (BLAKE3), post-quantum group signatures (`docs/PROTOCOL.md` 13) |
| Signatures | XEd25519 for identity keys, device lists, delivery-token verify keys; ML-DSA-65 (FIPS 204, libcrux-ml-dsa 0.0.12) for the post-quantum identity, device keys, device list attestations, group objects and HELLO version 5; Ed25519 and SLH-DSA-SHA2-128s (FIPS 205, slh-dsa 0.2.0-rc.5) for the two transparency-log signatures. Classical and post-quantum signatures are required together. | libsignal-protocol, libcrux-ml-dsa, slh-dsa; Ed25519 checks use CryptoKit on Apple and ed25519-dalek on Android | Certificate and list formats, domain-separation tags and contexts (`crypto-core/src/pq.rs`, `crypto-core/src/pq_list.rs`, `device-list/`), `docs/PROTOCOL.md` 11.11, 11.12, 13.10, 7.14 |
| Delivery tokens, hashcash, digests, safety number | BLAKE3 for hashcash, delivery-token chains, group-op and group-bootstrap digests and the safety-number digits (BLAKE3-XOF); HKDF-SHA-512 derives the delivery-token signing key from the identity key (`crypto-core/src/store.rs`) | blake3, hkdf, sha2 | All of it (`crypto-core/`, `relay/`) |
| Channel to the relay | Hybrid handshake: X25519 plus ML-KEM-768 (libcrux-ml-kem 0.0.10) with KEM-based relay authentication; SHA-256, HKDF-SHA-256, HMAC-SHA-256 confirmation; ChaCha20-Poly1305 records | x25519-dalek, libcrux-ml-kem, hkdf, hmac, chacha20poly1305 | The handshake itself (`relay-channel/src/lib.rs`), not libsignal and not a library implementation of Noise or TLS (`docs/PROTOCOL.md` 7.14) |
| Backup file | Argon2id (128 MiB, 4 passes, 1 lane) of a 128-bit recovery key, then HKDF-SHA-256, then ChaCha20-Poly1305 per 64 KiB chunk | argon2, hkdf, chacha20poly1305 (CryptoKit twin on Apple) | File format and chunk authentication (`client-core/src/backup/file.rs`, `pizzini/pizzini/Backup/BackupFile.swift`, `docs/PROTOCOL.md` 21.2) |
| Phone-to-phone transfer | `Noise_NKpsk0_25519_ChaChaPoly_SHA256`: X25519, ChaCha20-Poly1305, SHA-256, HMAC-SHA-256 | x25519-dalek, chacha20poly1305, hmac, sha2 (CryptoKit twin on Apple) | A hand-written Noise implementation (`client-core/src/backup/transfer/noise.rs`, `pizzini/pizzini/Backup/TransferChannel.swift`) |
| Local database | SQLCipher 4.6.1: AES-256-CBC with an HMAC-SHA-512 per page, raw key. Apple: the key is Argon2id (64 MiB, 3 passes, 1 lane) of a 32-byte seed that is wrapped to the Secure Enclave (P-256 ECIES and, on iOS 26 and macOS 26 and later, hybrid with a Secure Enclave ML-KEM-1024 key). Android: HKDF-SHA-256 of a master key wrapped by an Android Keystore AES-GCM key. | SQLCipher (vendored), CryptoKit and Secure Enclave, Android Keystore, argon2 | Key hierarchy and wrap handling (`pizzini/pizzini/DBKey.swift`, `docs/ANDROID-APP.md`) |
| Passcodes | Argon2id (64 MiB, 3 passes, 1 lane), one stored hash per slot | argon2 | `pizzini/pizzini/AppPasscode.swift` |
| Relay state at rest | ChaCha20-Poly1305 with a random nonce per write, key file next to the data (defence in depth against operator mistakes, not against someone holding the machine) | chacha20poly1305 | `relay/src/encrypted_file.rs` |

Argon2id therefore has two parameter sets, not one: 64 MiB, 3 passes and 1 lane for the database key and the passcodes, 128 MiB, 4 passes and 1 lane for new backup files. A backup reader accepts at most 256 MiB and at least the database set (`client-core/src/backup/file.rs`, `PRODUCTION_PARAMS`, `MINIMUM_PARAMS`, `MAXIMUM_MEMORY_KIB`). Transport below all of this is Tor (Arti 0.48.0), whose circuit cryptography is classical. The parameters are per OWASP 2025 mobile guidance for the first set.

## Hard rules

- No new primitives. Every primitive comes from libsignal or from a named, pinned crate (table above). libsignal does the messaging protocol; the protocol code Pizzini composes itself is listed in the table so that a review covers it too.
- No phone-number-based identity, ever.
- No clearnet message transport. Documented exceptions are the transparency-log fetch from `raw.githubusercontent.com` over HTTPS and Apple's captive-portal probe when Tor bootstrap stalls.
- No analytics, telemetry, ads, or crash reporting. Third-party code is limited to open-source libraries such as libsignal and Arti.
- No automatic media loading. Pegasus 2021 was an iMessage zero-click via image parsing.
- Attachment preview defaults off. Strict mode renders no received bytes in Pizzini; the user saves to Files first. QuickLook and tap-to-render inline image thumbnails are explicit opt-ins that widen the parser surface.
- No auto-download of attachments. The chunked-attachment flow only fires once both peers are paired and the user is in the chat. No automatic thumbnail generation, no in-app archive extraction, no in-app PDF rendering.
- Attachment bytes live only in `Application Support/attachments/` with `FileProtectionType.completeUntilFirstUserAuthentication`, excluded from iCloud backup. Never `PHPhotoLibrary`, never `Documents/`.
- iOS Lockdown Mode must work.

## Architecture

Tor-only transport; a three-relay onion fleet with app-side fanout (rather than an OnionBalance frontend). The live relays currently share one host, operator and provider, so jurisdictional and independent-operator resilience remains future work. Numeric onion vanity prefixes (`pizzini2/3/4` are the live relays; the trailing digit is drawn from Tor v3 base32's `a-z` + `2-7` alphabet, so `pizzini5/6/7` are the unused slots); a bundled relay allowlist with a BYO override.

## Repo layout

```
pizzini/
├── pizzini/         iOS app (Xcode project, SwiftUI)
├── crypto-core/     Rust crate: libsignal wrapper, FFI surface
├── relay/           Rust crate: account-free Tor relay
├── swift/           Swift wrapper consuming the XCFramework
├── scripts/         Build helpers (XCFramework, reproducible relay builds)
├── Package.swift    SwiftPM manifest at repo root
├── Cargo.toml       Rust workspace
└── build/           generated XCFramework (gitignored)
```

## Building

```sh
# Rust workspace, including the PQXDH roundtrip example
cargo test --workspace
cargo run --example pqxdh_roundtrip -p pizzini-crypto-core

# iOS XCFramework (device + Apple Silicon simulator)
scripts/build-xcframework.sh                # release
PROFILE=debug scripts/build-xcframework.sh  # dev

# Only for the C tor fallback (PIZZINI_C_TOR=1 in the build environment):
# embedded C tor static library + headers, pinned by git tag v409.8.1 and a
# verified commit (TOR_PIN_COMMIT) to iCepa Tor.framework. Re-run with
# REBUILD=1 to refresh after a script bump. The default Arti build does
# not need it.
scripts/build-tor-xcframework.sh

# crypto-core with the Arti Tor client (feature `arti`, off by default so the
# plain workspace tests stay fast)
cargo test -p pizzini-crypto-core --features arti --locked

# iOS app and package-consumer tests on simulator
xcodebuild test -scheme pizzini -project pizzini/pizzini.xcodeproj \
  -destination 'platform=iOS Simulator,name=iPhone 17 Pro'
```

## Wiring crypto-core into the iOS app

The repo root is a SwiftPM package (`Package.swift`) that wraps the XCFramework. To consume it from the Xcode app target:

1. Run `scripts/build-xcframework.sh` once to produce `build/PizziniCryptoCore.xcframework`, which includes the Arti Tor client that `RelayClient` routes `.onion` targets through (a SOCKS5 proxy on a Unix domain socket inside the app container, no TCP port). Only for the C tor fallback (`PIZZINI_C_TOR=1`), also run `scripts/build-tor-xcframework.sh` once to produce `build/Tor.xcframework` and stage headers under `swift/Sources/PizziniTorObjC/torheaders/`.
2. In Xcode, choose *File → Add Package Dependencies… → Add Local…* and select the repo root.
3. On the `pizzini` app target, add `PizziniCryptoCore` to *Frameworks, Libraries, and Embedded Content*.
4. In Swift, `import PizziniCryptoCore`.

Regenerate the XCFramework whenever the Rust FFI changes; Xcode will pick up the new binary on next build.

## Status

Pizzini is at version 1.0. The protocol surface, storage layer, and relay fleet are feature-complete. An independent external security audit has not taken place yet; it stays an open item of the [release checklist](RELEASE-CHECKLIST.md). The store builds are free to try for 3 days and are then unlocked with one purchase; builds from this source lock nothing on Android (flavor `foss`). Report vulnerabilities as described in [SECURITY.md](SECURITY.md); how to verify a release is in [docs/VERIFYING.md](docs/VERIFYING.md); what is and is not protected is in [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).

Shipping today:

- PQXDH and Triple Ratchet end-to-end, sealed sender, recipient-issued v2 delivery tokens (BLAKE3 hash chains), and first-contact hashcash PoW.
- Multi-relay Tor onion fanout across a three-relay fleet, currently on one host in Germany (one operator, one provider; spreading it out is future work). App-side broadcast; libsignal's `SealedSenderResult.isDuplicate` handles receive dedup. APNs push registers on exactly one primary relay so an offline-recipient burst doesn't produce N wake-ups.
- Android push without Google: the relay can wake a device through UnifiedPush (`docs/PROTOCOL.md` 7.10a and 10.1). The client registers the HTTPS endpoint of its distributor (for example a self-hosted ntfy) and the relay POSTs a fixed wake-up marker (the 4 byte body `wake`, identical for every recipient, no message content) with the same trigger, coalescing and random delay as APNs. The endpoint is client-chosen, so the relay validates it as hostile input: https and port 443 only, public addresses only after its own name resolution, the connection pinned to the checked addresses, no redirects, no response read, no URL in logs, and no way to configure the guard off. The distributor learns the relay host's IP address and the time of each wake-up, nothing else; outbound push connections are direct, not over Tor. There is no FCM path.
- Persistent offline-message queue at each relay (ChaCha20-Poly1305, sender-chosen TTL up to 7 days, per-peer cap). APNs payloads carry no peer information; a Notification Service Extension increments the app-icon badge while the app is force-quit. Retention hardening against the iOS notification store (CVE-2026-28950 class): wake-ups carry a static collapse ID so Notification Center shows at most one content-free record instead of a per-message timeline, delivered banners are cleared on every app open, the duress wipe purges Notification Center, and an in-app advisory flags iOS builds that predate Apple's fix (where the OS itself may retain records the app asks it to drop).
- Group chat: sender-key fanout, explicit invitation accept and decline, chunked sealed-sender attachments, per-recipient outbox with ⏳ / ✓ / ✓✓ / 👁 / ✗ status, panic-mode wipe.
- Storage: SQLCipher v4.6.1, eleven normalised tables, Argon2id-stretched key derivation from a Secure-Enclave-wrapped seed. One-shot Keychain to SQLCipher migration with verify-before-delete.
- Global chat and message search with in-chat find-bar and deep-link to the cited row.
- New phone and backups: transfer straight from the old phone over the local network (QR code, Noise NKpsk0 channel, both users compare a six digit number; the old phone is erased only after the new one confirmed), and an encrypted backup file (128-bit recovery key, Argon2id, ChaCha20-Poly1305 per 64 KiB chunk) that you save with the Files app. Pizzini uploads nothing. After a restore or a lost session, an automatic session refresh repairs the conversation with each contact without changing the safety number. See `docs/DEVICES-AND-BACKUP.md` and `docs/PROTOCOL.md` 11.8 and 21.
- Mac app: native macOS build from the same sources (not Catalyst), mainly as a linked device of an iPhone; window capture protection via `NSWindow.sharingType`, Touch ID lock, Arti only. See [docs/MAC.md](docs/MAC.md).
- Linked devices: one account on up to five devices (iPhone, iPad), Signal-style. All devices share the identity key and each has its own device id, sessions and delivery-token chains; the account's device list is signed (XEd25519, strictly increasing counter) and sent to every contact, and a contact decrypts only envelopes from devices in the newest list it holds (refused before the ratchet is touched). Contacts encrypt each message once per device, your own messages are mirrored to your other devices as `sentTranscript`, read state as `readSync`, group sender keys go to every device of every member. Linking uses the transfer channel (QR, Noise NKpsk0, six digit number, Face ID on the main device). Relay protocol version 4 is spoken only when a second device exists, with a detected fallback to version 3 (`docs/PROTOCOL.md` 7.13.10, 11.9, 21.5). Every linked device can read and impersonate until removed; the duress passcode wipes only the device it is entered on, Settings offers "Remove all other devices". Design and deviations: [docs/DEVICES-AND-BACKUP.md](docs/DEVICES-AND-BACKUP.md).
- App-wide screenshot shield, unconditional: the app window's layer is reparented under a secure-text-entry render-suppressed layer (the view hierarchy itself is left untouched), with a runtime self-test and degraded-mode notice if the mask cannot resolve on the running iOS version. A separate live overlay blanks chat, group chat, contacts, attachment viewers, and settings while iOS reports recording or an external display.
- App-level biometric lock (Face ID and passcode), duress passcode with cryptographic-erasure wipe to a fresh-install state. Every chat / contact / key / outbox row is gone, and every setting — including the relay host and the screenshot-self-test cache — is reset to its fresh-install default, so a device imaged after the wipe is byte-for-byte indistinguishable from a clean install where Pizzini was never configured. (The non-duress "Reset everything" path deliberately keeps the relay host + UX prefs so an accidental tap doesn't strand the user re-onboarding.)
- Device-integrity warnings: jailbreak indicators, debugger attach in release builds, hook-framework dylib scan via `_dyld_image_*`. Detection only, never refuses to run, no telemetry.
- Reproducible relay builds via `scripts/build-relay-release.sh` (Docker-pinned `rust:1.95.0-bookworm`, offline `cargo vendor`, `--remap-path-prefix`, `SOURCE_DATE_EPOCH` pinned to the commit timestamp).
- Transparency log signed twice: Ed25519 and SLH-DSA-SHA2-128s (FIPS 205, hash-based). The app accepts an entry only if both signatures verify, so forging one needs a break of elliptic curves and of SHA-256.
- A `SOURCE-MANIFEST.txt` (SHA-256 of every source file) attached to every tagged release by CI.
- Strict App Transport Security: no ATS exception, and the two documented clearnet calls require TLS 1.3. Checked by `ATSPolicyTests` and in CI.

Pending:

- First independent audit. None has taken place. The complete source code is public under AGPL-3.0, and we invite security researchers to audit Pizzini and to report findings as described in [SECURITY.md](SECURITY.md).

Deliberately not adopted: App Attest as a relay gate. It would lock out builds from source and a future Android client, contact Apple outside Tor, and give relays a stable per-installation ID; reasons in [docs/APP-ATTEST.md](docs/APP-ATTEST.md).

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE).
