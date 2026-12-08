# Pizzini for Android: groundwork and plan

Status (2026-12-03): stages 0 to 4 of the shared Rust client core are done except the iOS migration and the Android screens
for devices, backup and transfer, see 3.4 to 3.7. The Android app in `android/app` runs the stage 2 API on the stage 3
SQLCipher store in Rust, with UnifiedPush, over Tor to the production relays and the post-quantum relay channel
(docs/ANDROID-APP.md; emulator runs, StrongBox and TEE untested on hardware). Section 6 below still lists the open items of
2026-12-02 and is older than this header. This page says what
exists, what the rest costs, and which security decisions an Android client
has to make differently from the iOS one. It belongs to ROADMAP Phase 3, item
2 ("Android app in Kotlin/Compose on the same Rust core, UniFFI instead of the
hand-written C ABI, shared with iOS. Reproducible build, F-Droid and Google
Play.").

Numbers in this page were measured in this repository on 2026-12-02 unless a
sentence says otherwise. Effort estimates are estimates, not measurements, and
are labeled as such.

## 1. What exists now

### 1.1 The UniFFI crate `pizzini-ffi` (`ffi-uniffi/`)

Additive: the iOS app, `Package.swift`, `scripts/build-xcframework.sh`, the
relay and the C ABI of `crypto-core` are untouched. The crate depends on
`pizzini-crypto-core` and `pizzini-device-list` and exposes the same
capabilities as the C ABI, as objects, records and typed errors.

| Area | API |
|---|---|
| Store object | `PizziniStore`: `create`, `from_identity`, `from_snapshot`; identity, bundles, `initiate_session` (PQXDH), `seal_send`, `seal_receive`, `peek_sealed_sender`, delivery tokens, sender keys (`sender_key_distribution_create`, `_process`, `group_encrypt`, `group_decrypt`), `snapshot`, `snapshot_export`, device keys, device lists, list fingerprints, device ids |
| Stateless | `blake3_hash`, `safety_number`, `hashcash_compute`, `hashcash_verify`, `argon2id_derive`, `verify_delivery_token`, `verify_identity_signature`, `slh_dsa_sha2_128s_verify`, `ed25519_verify`, `public_key_from_pem`, `transparency_verify_entry`, `device_list_*` |
| Tor | `tor_start`, `tor_status`, `tor_retire_circuits`, `tor_stop` (Arti, feature `arti`; without it every call returns `Unsupported`) |
| Errors | one sealed type `PizziniError`: `InvalidArgument`, `BadSignature`, `Unsupported`, `Protocol`, `Ratchet { sender }`, `DeviceGate`, `ListStale`, `ListKeyMismatch`, `ListFuture`, `Internal`. They map one to one to the `PIZZINI_ERR_*` codes. No libsignal message text and no key material is carried. |

One implementation, not two: every function that has a C ABI twin with real
logic (safety number, Argon2id with its DoS ceilings, SLH-DSA, delivery token
and identity signature verify, BLAKE3) calls that twin. Only the transparency
log line verification and the Ed25519 verify are new code; both implement the
rule of `scripts/verify-transparency-log.sh` (Ed25519 and SLH-DSA must both
verify, the signed message is `jq -cS` of the entry, a newline and `signed_at`).
That rule now exists in shell, Swift and Rust; a conformance test that runs all
three against the same lines is an open item (section 6).

### 1.2 The Gradle project (`android/`)

```
android/
  build-rust.sh            cargo for host and Android, then the Kotlin bindings
  uniffi-bindgen/          the generator, own Cargo.lock (see 1.4)
  settings.gradle.kts, build.gradle.kts, gradle/libs.versions.toml
  gradle/wrapper/          Gradle 9.8.2, distributionSha256Sum set
  core/                    library module app.pizzini.core
    build.gradle.kts       minSdk 29, compileSdk 36, abiFilters arm64-v8a, x86_64
    consumer-rules.pro     keep rules for JNA and the bindings
    src/test/kotlin/...    JVM unit tests against the host library
```

`core` packages the generated Kotlin (package `app.pizzini.ffi`), the two
`libpizzini_ffi.so` files and the JNA dependency. UniFFI Kotlin loads the
library through JNA: on a device through the JNA AAR, in JVM unit tests
through `jna.library.path` pointing at the host dylib.

Build and test:

```bash
export JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home
export ANDROID_HOME=/opt/homebrew/share/android-commandlinetools
cd android
./gradlew :core:test :core:assembleRelease
```

`-PrustArti=true` builds with the Arti feature (and enables the Arti test).
`cargo test --workspace` covers the Rust side without any Android tooling.

### 1.3 Measured results

| Item | Result |
|---|---|
| Rust tests, whole workspace | `cargo test --workspace` green; new crate adds 10 integration tests in `ffi-uniffi/tests/api.rs` |
| Kotlin JVM tests | 25 tests, 0 failures (`core/build/test-results/testDebugUnitTest`); one of them (Arti) runs only with `-PrustArti=true`, so 24 run by default |
| Release library without Arti | `libpizzini_ffi.so` 1.9 MB (arm64-v8a), 2.7 MB (x86_64); AAR 2.3 MB |
| Release library with Arti | 10.1 MB (arm64-v8a), 11.8 MB (x86_64) |
| ELF properties | needs only `libc.so`, `libm.so`, `libdl.so`; LOAD segments aligned to 0x4000 (16 KiB pages) |
| Arti on Android | builds and links for `aarch64-linux-android` and `x86_64-linux-android` with NDK 29.0.14206865 (clang 21, API 29), debug and release. The `third_party/sysinfo` patch (written for iOS) is harmless there. Bootstrapping was run on the HOST through the Kotlin bindings (`torStart`, `torStatus`: 100 percent, `ready`, within 20 s, SOCKS5 socket created). Not yet run on an Android device or emulator. |
| `cargo audit --deny warnings` with the CI ignore list | exit 0 with the new crate |

Transparency log: all 6 real entries of `transparency-log.ndjson` verify with
both operator keys from the Kotlin tests, and a flipped hash digit, a changed
`signed_at`, a missing SLH-DSA signature, swapped keys and a wrong key are all
rejected.

### 1.4 Supply chain of what was added

| Component | Version | Provenance checked on 2026-12-02 |
|---|---|---|
| `uniffi` and its runtime crates | 0.32.2, pinned with `=` | crates.io owners `badboy`, `mhammond`, `skhamis`, `bendk` (Mozilla engineers); repository `mozilla/uniffi-rs`, tag `v0.32.2` exists (commit 7bc621e); published 2026-09-23. 0.33.0 (2026-11-25) is not used: under two weeks old. |
| `uniffi-bindgen` (build tool) | 0.32.2, own tiny workspace `android/uniffi-bindgen/` with its own `Cargo.lock` | Kept out of the root lockfile on purpose: its `cli` feature pulls `askama`, which pulls `basic-toml` (RUSTSEC-2026-0374, unmaintained). In the root lockfile that single warning fails `cargo audit --deny warnings`. The tool is never linked into anything that ships. `build-rust.sh` refuses to run if the two version pins differ. |
| Root `Cargo.lock` delta | added `camino`, `fs-err`, `uniffi`, `uniffi_core`, `uniffi_internal_macros`, `uniffi_macros`, `uniffi_meta`, `uniffi_pipeline`, `pizzini-ffi` | no new advisory |
| Root `Cargo.lock` side effect | cargo re-resolved `derive-deftly-macros` from `sha3 0.10.9` (and `keccak 0.1.6`) to `sha3 0.12.0`, which was already in the lock | a build time proc macro dependency; mentioned so the diff is not a surprise |
| `ed25519-dalek` 3.0.0, `base64` 0.22, `serde_json`, `rand`, `libsignal-protocol` (same tag as crypto-core) | direct dependencies of `pizzini-ffi` | all already in `Cargo.lock` before |
| Gradle | 9.8.2 (2026-10-19); `distributionSha256Sum` 21bd5da2de49b642904077f38c0efdc7778e92b3ed0889392dca61b97e389607 equals the checksum Gradle publishes and the SHA-256 of the zip downloaded here | `gradle-wrapper.jar` SHA-256 621008afc4f5d59357fcf06ffa644dd5aade5e091bdc363742710445f73cdaf8 (equals the wrapper checksum Gradle publishes for 9.9.3, the version that generated it) |
| Android Gradle Plugin | 9.5.1 (2026-11-05), built in Kotlin support | from Google's Maven repository |
| JNA | 5.19.1 (`@aar` on device, jar for host tests) | Maven Central |
| JUnit | 4.13.2 | Maven Central |
| cargo-ndk | not used | `build-rust.sh` hands the NDK clang to cargo directly, which is all cargo-ndk does; one tool less to pin |

Not done yet: Gradle dependency verification (`gradle/verification-metadata.xml`).
It must be generated and committed before the first release build (section 5).

## 2. What lives only in Swift today

Measured with `wc -l` on `pizzini/pizzini`, `pizzini/pizziniNotificationService`
and `swift/Sources`. The app is 44,823 lines of Swift. Counting by imports: 22,021
lines import only Foundation or `PizziniCryptoCore` (this includes
`ChatStoreGroups.swift`, 2,702 lines, whose state is also view state), 17,603 are
UI or platform files (SwiftUI, UIKit, StoreKit, AVFoundation, BackgroundTasks,
UserNotifications and similar), and 6,139 are mixed (`ChatStore.swift` 5,793
lines and `BackupManager.swift` 346). The tests add 17,106 lines of XCTest.

The classification asks one question per component: is it protocol or state
logic (a candidate for the shared Rust core, so iOS and Android cannot drift
apart), or UI and OS glue (stays per platform)?

| Component | Files (lines) | What it is | Verdict |
|---|---|---|---|
| Relay wire format | `RelayWire.swift` (202) | pure encoders and parsers for HELLO v3 and v4, frames | Rust core |
| Relay client | `RelayClient.swift` (1,768) | per relay connection state machine, reconnect, heartbeat and cover frames, framing, fan out verdict; uses `NWConnection` | Rust core (tokio), dialing through Arti directly |
| SOCKS5 | `Socks5.swift` (200) | hand written SOCKS5 client to the Tor socket | disappears: Arti `DataStream` needs no SOCKS5 |
| Relay fleet | `RelayRegistry.swift` (185) | compile time list of onion descriptors | Rust core (one list, one release rule) |
| Inner envelope kinds | `InnerEnvelopeKind` in `RelayClient.swift`, `Models.swift` (830) | kinds `0x01` to `0x16`, bodies (PROTOCOL 11) | Rust core |
| Delivery token chains | `HashChainToken.swift` (368) | hash chain tokens, rollback of a minted token (PROTOCOL 8.2) | Rust core |
| Contact card | `ContactCard.swift` (297) | format, validation; also draws the QR image with CoreImage | codec in Rust core, QR drawing per platform |
| Session setup and refresh | `SessionRefresh.swift` (122), `ChatStore+SessionRefresh.swift` (132), bundle request, decoys inside `ChatStore.swift` | refresh rules (PROTOCOL 11.8), hashcash, decoy bundle answers | Rust core |
| Groups | `Group.swift` (694), `GroupOp.swift` (500), `GroupApply.swift` (690), `GroupBootstrap.swift` (331), `GroupEnvelope.swift` (159) | signed hash chained operations, replay, bootstrap (PROTOCOL 13) | Rust core, 2,374 lines of pure logic |
| Group orchestration | `ChatStoreGroups.swift` (2,702) | what to send to whom, when; mixed with UI state | split: sending and receiving rules into Rust, view state per platform |
| Message actions | `MessageActions.swift` (554), `MessageActionLedger.swift` (176) | reply, edit, delete for everyone, reaction rules (PROTOCOL 11.7) | Rust core |
| Message actions glue | `ChatStore+MessageActions.swift` (641), `MessageActionViews.swift` (410) | orchestration, UI | orchestration Rust, UI per platform |
| Outbox and row status | `Outbox.swift` (596) | retry state, `ChatRowStatus` derivation | Rust core |
| Attachments, protocol part | `FileChunkEnvelope.swift` (182), `AttachmentReassembler.swift` (414), `AttachmentTier.swift` (147), `FilenameSanitizer.swift` (118) | chunking, reassembly, size tiers, name rules (PROTOCOL 12) | Rust core |
| Attachments, platform part | `MetadataStripper.swift` (357, ImageIO, AVFoundation, PDFKit), `AttachmentSandbox.swift` (320), picker, thumbnail, copy (667) | media parsing, file protection, pickers | per platform; the metadata stripper is security relevant and needs an equivalent test corpus on Android |
| Device lists and linking | `DeviceList.swift` (263), `DeviceMessages.swift` (269), `AccountSync.swift` (292), `DeviceDirectory.swift` (257), `LinkProvisioning.swift` (83) | list handling, own device sync codecs, provisioning (PROTOCOL 11.9, 21.5); the list format is already shared in `pizzini-device-list` | Rust core (1,164 lines) |
| Device orchestration | `ChatStore+Devices.swift` (767), `+SiblingSync` (445), `+DeviceKeys` (311), `+Linking` (120), `+DeviceRelay` (83), `LinkFlow.swift` (114, `Network`), `LinkedDevicesViews.swift` (242) | whole `Devices/` directory is 3,374 lines | orchestration Rust, link transport and views per platform |
| Backup and transfer, protocol part | `BackupFile.swift` (370), `Snapshot.swift` (799), `RecoveryKey.swift` (131), `TransferSession.swift` (203), `TransferChannel.swift` (512) | file format, snapshot stream, Noise NKpsk0 channel written on CryptoKit | Rust core (2,015 lines); also what makes iPhone to Android transfer possible |
| Backup and transfer, platform part | `TransferNetwork.swift` (204, Bonjour), `TransferFlows.swift` (712), `BackupManager.swift` (346), views (900) | discovery and flow | per platform (Android uses NSD) |
| Storage | `Schema.swift` (454), `SQLiteStorage.swift` (1,392), `Storage.swift` (769), `StorageMigration.swift` (293), `Models.swift` (830), `PizziniDB` (626), SQLCipher amalgamation | schema v-numbered migrations, queries, models | Rust core, if the database moves (see 3.3) |
| Transparency log client | `TransparencyLog.swift` (655) | fetch and verify | verification already in `pizzini-ffi`; fetching per platform or in the relay client |
| Orchestrator | `ChatStore.swift` (5,793) | relay connections, receive path, send path, contacts, onboarding, wipes, import; holds UI state | split: protocol parts to Rust, UI state stays |
| Platform security | `DBKey.swift` (612), `AppPasscode.swift` (512), `PasscodeLockout*` (186), `LockManager.swift` (418), `DeviceIntegrity.swift` (271), screen capture and secure window files (about 900), `TextInputHardening.swift` (195) | Secure Enclave, Keychain, LocalAuthentication, UIKit window tricks | per platform (section 4) |
| Push | `PushNotifications.swift` (255), `BackgroundRefresh.swift` (191), `pizziniNotificationService` | APNs registration, badge counting | per platform (section 4.3) |
| Purchases | `Subscription.swift` (464) | optional StoreKit support purchases | per platform (Play Billing on Play, nothing on F-Droid) |
| UI | the remaining views (about 17,600 lines of SwiftUI and UIKit in total) | screens | per platform |
| C ABI wrapper | `PizziniCryptoCore.swift` (1,299) | Swift side of the C ABI | replaced by the UniFFI Swift bindings when iOS migrates |
| Tor | `PizziniTor` 2,335 (C tor controller 1,612, Arti controller 355), `PizziniTorObjC` 3,944 | C tor is the legacy path, Arti the target | C tor goes away; Arti control moves into the Rust client |

Note on the orchestrator rows: `ChatStore.swift` imports SwiftUI and UIKit but
about two thirds of it is relay, receive and send logic. The honest statement is
that the protocol logic is welded into the UI stores. That weld is the main cost
of an Android client: porting means untangling it, in whichever language the
result ends up.

### 2.1 Findings that change the plan

1. About 10,700 Swift lines of protocol and state logic sit outside the two big
   stores and are needed by an Android client (groups 2,374, message actions 730,
   devices 1,164, backup and transfer 2,015, relay client and wire 2,355, tokens
   368, attachments protocol 861, session 254, outbox 596), about 15,100 with the
   storage layer (4,364), and the protocol halves of `ChatStore.swift` (5,793) and
   `ChatStoreGroups.swift` (2,702) come on top. None of it can be shared today.
   Porting it by hand to Kotlin doubles every future protocol change and invites
   drift in exactly the places where a mistake is a security bug (ratchet
   persistence order, dedup before decrypt, token rollback).
2. The relay client dials the Tor SOCKS5 socket with `NWConnection` and a
   hand written SOCKS5 client. With Arti in process, a Rust relay client can use
   Arti's stream type directly: no SOCKS5, no Unix socket, no platform socket API,
   one connection state machine for both platforms.
3. PROTOCOL.md section 19 item 3 asked whether Android libsignal bindings expose
   the sealed sender USMC operations. Using the Rust libsignal through UniFFI makes
   the question moot: Android runs the same `crypto-core` code as iOS (this change).
4. The relay could wake only APNs. The 16 to 64 byte token limit of
   REGISTER_PUSH fits an APNs token but not an FCM token (about 160 characters) or
   a UnifiedPush endpoint URL. The relay and client core now carry UnifiedPush
   (4.3, PROTOCOL 7.10a and 10.1); FCM is not planned.
5. PROTOCOL.md section 18.2 lists the vectors that are still missing for an
   independent implementation. A shared Rust client core turns "Swift is the spec"
   into "Rust is the spec, both apps conform", but only if golden vectors are
   generated from the current Swift behavior first (section 3.2).

## 3. Architecture and order

### 3.1 Recommendation

Do not port the Swift app to Kotlin. Grow the Rust core upward until the
protocol and state logic lives in it, behind UniFFI, and make both apps thin.

```
Compose UI (Kotlin)            SwiftUI (Swift)
   ViewModels                     ChatStore (thin)
        |                              |
        +--------- UniFFI ------------+
                      |
              pizzini-client-core (new, Rust)
   wire, relay client + fanout, envelope kinds, tokens, session refresh,
   groups, message actions, outbox, attachments protocol, devices,
   backup and transfer, storage (later)
                      |
              pizzini-crypto-core (exists) + Arti + libsignal
```

The client core exposes one `Client` object with async methods and an event
stream (UniFFI 0.32 supports async functions and foreign callback traits;
Kotlin gets suspend functions, Swift gets async). The UI layers hold only view
state and platform services. Platform services are passed in as small foreign
traits: clock, secure storage for the wrapped DB key, notification poster,
file access. The Rust side never touches a Keystore or a Keychain itself.

iOS keeps working on the C ABI until a stage has parity tests; each stage then
moves iOS onto the same bindings and deletes the Swift copy. The Swift tests
(17,106 lines) are the specification: before a Swift component is removed, its
behavior is captured as golden vectors (inputs and exact output bytes recorded
from the Swift implementation) and replayed against the Rust implementation.
This also produces the vectors PROTOCOL.md 18.2 lists as missing.

### 3.2 Order

| Stage | Content | Why this order | Estimate (one senior engineer, calendar weeks) |
|---|---|---|---|
| 0 | UniFFI bindings for crypto-core, Gradle project, host tests (this change) | everything else stands on it | done |
| 1 | `client-core` v1: wire, relay client over Arti streams, relay fleet, envelope codec, tokens, contact card codec, bundle request with hashcash, session refresh, outbox, dedup and ACK. Android 1:1 text MVP on top. iOS drops `RelayClient`, `RelayWire`, `Socks5`, `RelayRegistry` (2,355 lines). | smallest slice that gives a working Android client and removes the largest duplicated state machine | 6 to 9, plus 2 to 3 for the iOS migration |
| 2 | groups, message actions, attachments protocol, receipts | next largest pure logic; groups alone are 2,374 lines plus orchestration | 6 to 8, plus 2 for iOS |
| 3 | storage in Rust (SQLCipher through rusqlite), shared schema and migrations | one schema and one migration history; do it after the logic is in Rust so the queries move once | 5 to 7, plus 2 to 3 for migrating existing iOS installs (the schema is versioned; the Rust code must open existing databases byte for byte) |
| 4 | devices and linking, backup, Noise transfer channel; iPhone to Android transfer | needs stages 1 to 3; the snapshot stream is platform neutral | 6 to 9 |
| UI | Compose screens, notifications, lock, QR scanning, settings, onboarding, localization (the iOS string catalog is 132,175 lines; Android needs the same languages as `strings.xml`, generated from the catalog) | runs in parallel with 1 to 4 once the `Client` API exists | 8 to 12 for parity with what the iOS app does today |
| Release | reproducible build, F-Droid, Play, verification page (section 5) | parallel | 3 to 5 |
| Review | security review of the Android surface; extend the external audit scope | before any public release | 2, plus the auditor |

An MVP (1:1 text, no groups, no devices, no backup) is stage 1 plus a reduced UI
plus release work: about 11 to 15 weeks. Full parity: about 30 to 45 weeks for
one engineer, about 5 to 7 months for two working in parallel (core and UI).
These are estimates with a wide band; the least certain items are the storage
migration for existing installs and the first Android release review.

Rejected alternative: a direct Kotlin port of the roughly 22,000 lines that import no UI framework. It
would start faster (no UniFFI async design, no Rust client core) and finish at
about the same calendar time for the first release, and then cost twice for
every protocol change from there on, with a second implementation of
security critical rules to audit.

### 3.3 Design points to settle early

1. Database in Rust or in Kotlin. Rust (rusqlite with SQLCipher) keeps one
   schema and migration history and lets the client core own transactions
   (ratchet persist before ACK, outbox updates). Kotlin with `sqlcipher-android`
   (Zetetic, binary AAR on Maven Central) keeps Room available but duplicates the
   schema and ships a prebuilt binary, which F-Droid's from source rule and the
   reproducibility goal both dislike. Recommendation: Rust. One known conflict to
   solve the way iOS did (see the comment in the root `Cargo.toml`): Arti's own
   SQLite must not collide with SQLCipher in the same library. In Rust the cleanest
   fix is to make `libsqlite3-sys` resolve to a single SQLCipher build for the
   whole dependency graph. Verified and implemented in stage 3, see 3.6.
2. Panics (decided and measured 2026-12-02). The Android library is built with
   `panic = "unwind"` (profiles `android-dev` and `android-release`, used by
   `android/build-rust.sh`); iOS and the relay stay on `abort`. Measurements:
   an exception thrown by a Kotlin listener became a panic in the UniFFI callback
   shim and ended the JVM with SIGABRT (exit 134) under `abort`; a panicking task
   under `abort` is exit 134 too, under `unwind` the supervisor of `pizzini-client-core`
   (`client::supervise`) restarts that one relay link and the process lives
   (`client-core/examples/panic_probe.rs supervised`). A panic inside an
   `extern "C"` function aborts under both strategies (exit 134), so `unwind`
   does not unwind into foreign frames. Cost: host release `libpizzini_ffi`
   2,002,432 to 2,449,088 bytes (+22 %); codec hot path 3.4 to 3.6 million
   iterations per second in both. In addition `ClientListener::on_event` returns
   `Result<(), ListenerError>` with `From<UnexpectedUniFFICallbackError>`, so a
   listener exception is an ordinary error even under `abort`. A panic that
   unwinds through a store poisons its mutex and every later call returns
   `Internal` (fail closed).
3. Memory. `crypto-core/src/tor/mod.rs` sets Arti's memory quota to 256 MiB.
   Measure on a low end Android device and consider a smaller value.
4. Secrets across the FFI. See 4.6.

### 3.4 Stage 1 progress (2026-12-02)

**Stage 1a (done):** crate `client-core` (`pizzini-client-core`): `wire` (every frame type both
directions, v3 and v4, strict `Direction::ToRelay` decoder with the relay's parse
rules, lenient client side `parse_incoming` as in Swift, incremental `FrameReader`),
`fleet` (onion validation, bundled fleet, token namespace, fanout verdict),
`hashcash`, `connector` (Arti stream with feature `arti`, loopback TCP with
`loopback-transport`), `client` (one link per relay: HELLO v3/v4, receive loop with
back pressure, cover traffic, push token re-registration, dial retries and budget,
per relay backoff 2 s to 60 s, fanout, supervisor). UniFFI: `PizziniClient` with
suspend methods and `ClientListener` in `ffi-uniffi/src/client.rs`.

**Stage 1b (done, iOS not migrated):** the rest of the stage 1 protocol, ported from the Swift files named in each
module header, with the Swift file and line of every copied rule in the doc comments:

| Module | What it holds | Swift source |
|---|---|---|
| `token` | hash chains, the 52 and 88 byte codecs, mint, rollback, relay scoped chain ids, stateless verify, the relay style validator | `HashChainToken.swift`, `ChatStore.swift` (rollback) |
| `card` | contact card parser (same checks in the same order), encoder, `?l=` list key fingerprint, "card for older apps" | `ContactCard.swift` |
| `envelope` | every inner kind `0x01` to `0x16`: chat, ack, read receipt, reply, edit, delete, reaction with the emoji rule, group tagged plaintext and group reference id, chain seed and refresh request, session refresh, sentTranscript, readSync, accountSync; `decode_inner` applies the rejection rules of each handler | `MessageActions.swift`, `GroupEnvelope.swift`, `Devices/DeviceMessages.swift`, `Devices/AccountSync.swift`, `ChatStore.swift` |
| `refresh` | the 10 minute and 3 per day limits, the receiver rule, the used bundle guard (last 8 digests per peer), and the state machine of bundle answers (replayed bundle dropped while pending, queue redelivery skipped) | `SessionRefresh.swift`, `ChatStore+SessionRefresh.swift`, `ChatStore.swift` |
| `outbox` | entries, status, retry schedule and expiry, ordering, the 24 hour post mortem, ACK scoping (F-PAIR-01), row status table, attachment and group rollups, read receipt cutoff, companion codec | `Outbox.swift`, `ChatStore.swift` (`runRetryWalk`, `handleAckPayload`) |
| `ledger` | the receive side dedup of message actions: tombstones and pending actions with the same windows and caps (retention `min(7 d, 48 h + queue TTL)`, 200 per chat and author, 2000 total, 16 and 128 pending) | `MessageActionLedger.swift` |
| `messenger` | the one to one choreography on `Client` and `DeviceStore`: add contact, bundle request with hashcash, bundle answer with cooldowns, chain serve with REGISTER_CHAIN before the seed, chain install, send with fail closed persistence and token rollback, ACK only after the host confirms (`confirm_received`), duplicate drop, outbox walk, session refresh, decoy for unknown requesters | `ChatStore.swift` and its extensions |

The ratchet state is handed to the host through a `Persister` before the event that carries a message and before every
frame that advanced a ratchet; if it returns false nothing encrypted leaves. The host owns storage (stage 3): contacts,
outbox and refresh log live in memory in this stage, `Messenger::contacts()` and `import_contact` are the seams.

UniFFI: `PizziniMessenger` (suspend `add_contact_card`, `send_text`, `confirm_received`, `tick`,
`start_session_refresh`; `MessengerListener`, `StatePersister`), `contact_card_parse`, `contact_card_encode`
in `ffi-uniffi/src/messaging.rs`. `PizziniStore` now shares its `DeviceStore` through an `Arc`.

**Golden vectors.** `pizzini/pizziniTests/ClientCoreGoldenVectorTests.swift` writes
`client-core/tests/vectors/client_core.json` (744 vectors, 2.5 MB; next to the 139 of `relay_wire.json`);
`client-core/tests/client_vectors.rs` replays every one against the Rust code, and 2 more checks of the Swift test pin
what a vector file cannot hold (the emoji table is compared with `Unicode.Scalar.Properties.isEmoji` of the simulator
runtime, so the Rust table cannot drift). `KNOWN_DIVERGENCES` is empty.

**Tests (2026-12-02, this change):** Rust `cargo test --workspace` 356 passed (client-core 60: 20 unit, 2 + 2 vector
replays, 5 + 3 hostile corpora with 150,000 inputs per family, 15 lifecycle, 9 + 4 end to end against the real relay);
Kotlin 34 passed (2 new, `PizziniMessengerTest`); Swift: 855 tests in 132 suites passed (852 before, 3 new in `ClientCoreGoldenVectorTests`). `messenger_e2e` and `PizziniMessengerTest`
were each run 10 times in a row, 10 of 10 green (the Rust one also 9 of 9 with three copies running in parallel).

**End to end test** (`client-core/tests/messenger_e2e.rs`, two relays so every frame arrives twice): first contact
(bundle request with hashcash, PQXDH, sealed sender, chain seeds), text both ways, no ACK before `confirm_received`,
exactly one message and one ACK although both relays deliver, a persister that refuses leaves nothing on the wire, one
side loses every session and the session refresh repairs it, a stranger's bundle request gets a 1860 byte decoy, the
refresh budget per contact.

**Spec and code disagreements found** (each one is fixed in the text and, where it was a bug, in Swift):
(1) the relay has no acknowledgment at all (PROTOCOL 7.12 says so): "ACK after the caller confirms persistence" is
the end to end ACK frame the application sends, `Link::send_ack`, not a relay feature;
(2) Swift allowed a device list up to 400 bytes in a v4 HELLO, the relay and PROTOCOL 7.13.2 say 381; Swift was fixed
(`RelayWire.maxDeviceListBytes`);
(3) `OnionHost.canonical` accepted U+212A KELVIN SIGN; fixed in Swift;
(4) Swift traps on a blob over 65,535 bytes, Rust returns an error (left: unreachable);
(5) a BUNDLE_REQUEST received by a client is read leniently in Swift (nonce ignored) and strictly by the relay; Rust keeps both;
(6) **Swift bug, fixed:** `ContactCard.validate` let a hex pair like `+a` through (its guard accepted any already lowercase
string and `UInt8(_:radix:)` takes a leading plus), so a card could decode to an identity that differs from its text; the
same in the `?l=` fingerprint; found while porting the parser and confirmed on the old code (`UInt8("+a", radix: 16)` is 10, and `"05+a...".lowercased() == itself`);
(7) **Swift bug, fixed:** the automatic outbox walk (`runRetryWalk`) counted a retry that reached a relay but left the
entry unrelayed, so a message a relay already held was re-sent up to ten times with fresh single use tokens; the manual
retry always flipped the entry. `OutboxEntry.recordRetry` now does it for both; PROTOCOL 9.5 said the right thing;
(8) Foundation's `whitespacesAndNewlines` contains U+200B ZERO WIDTH SPACE, which Unicode `White_Space` and Rust's `trim`
do not: a card wrapped in zero width spaces parses in Swift. Rust uses Swift's set (recorded as `card_trim_set`); PROTOCOL
4.2 now lists the set;
(9) `String(data:encoding: .utf8)` drops a leading U+FEFF. Chat text, reply and edit text, reaction emoji and account sync
names all decode that way; Rust does the same (`foundation_utf8`); PROTOCOL 11.1 says so;
(10) PROTOCOL 9.5 described the retry gap as growing from the last retry; the code measures from the original send
(`max(30 s, 60 s x retries)`); PROTOCOL 11.6 said the kind list is closed at `0x11` (it is `0x16`); both corrected;
(11) the chain seed an answering side sends right after a bundle is sealed with its old, broken session when the asker
needs a refresh, so the asker cannot read it (PROTOCOL 11.8, new paragraph "Chain served during a refresh");
(12) PROTOCOL.md cites `ChatStore.swift` lines from an older revision (the file grew by about 600 lines); not
rewritten here, the function names are what to search for.

**Deliberate differences of the Rust messenger** (none changes a byte on the wire): the chain seed is not shipped when no
relay took the REGISTER_CHAIN (Swift ships it anyway, and the peer's first token then meets an unknown chain); an outbox
entry counts as relayed when a socket write completed (`RelayOutcome::Ack`), Swift counts ready relays; frames of
linked devices and of the own identity are dropped with a diagnostic line until stage 4.

**Not done:** the iOS migration (Swift keeps its own copies; the vectors are what keeps both honest), groups,
attachments and the message action rules over a log (stage 2; the codecs are in), persistence of contacts, outbox
and chains (stage 3), linked devices (stage 4), an Arti run on a device, an end to end test over Tor, the
`FileChunkEnvelope` (opaque in `Inner::FileChunk`), the v3 or v4 HELLO decision of linked devices (`RelayWireDecision` in `DeviceMessages.swift`, stage 4).

**Open risks:** (a) the messenger state is not persisted by the core: a host that restarts has the ratchet snapshot
(`StatePersister`) but must save contacts and chains itself until stage 3; (b) the emoji table and the trim set are
copies of what the Swift runtime says today, a new Unicode version needs `scripts/gen-emoji-table.swift` and a
re-recording (the Swift test fails until then); (c) the vector file is 2.5 MB; (d) the end to end test uses two loopback
relays under distinct host names because the fanout keys relays by host; (e) the first contact proof of work costs
about 6.7 s in an unoptimised build (hash code is now built at opt-level 3 in `[profile.dev]`).

### 3.5 Stage 2 progress (2026-12-02): groups, message actions, attachments

**Done (iOS not migrated):** the pure rules are in modules next to the stage 1 ones, each rule citing the Swift file and
line; the orchestration is in `messenger/groups.rs`, `messenger/message_actions.rs`, `messenger/files.rs`.

| Module | What it holds | Swift source |
|---|---|---|
| `group` (`state`, `op`, `apply`, `bootstrap`, `policy`) | signed hash chained operations (`op_version` 2), the apply state machine with every signature, ordering, admin and member set root rule, bootstrap v2, sender key distribution id bookkeeping, the decisions of create, invite, remove, rename, accept, decline and rotate, what an incoming Create, bootstrap, SKDM or group message must satisfy | `Group.swift`, `GroupOp.swift`, `GroupApply.swift`, `GroupBootstrap.swift`, `GroupEnvelope.swift`, `ChatStoreGroups.swift` |
| `actions` | message log model, receive rules 1 to 10 of PROTOCOL 11.7, tombstones and waiting actions over `ledger`, sender stamping, withdrawal of superseded actions, delete cancelling the original | `MessageActions.swift`, `MessageActionFlow.swift` (new, extracted), `MessageActionLedger.swift`, `ChatStore+MessageActions.swift` |
| `attachment` | `FileChunkEnvelope` codec, chunker, filename sanitizer, tiers, the reassembler (caps, 24 hour memory, per sender isolation) | `Attachments/*` |
| `messenger::{groups, message_actions, files}` | create, invite, remove, rename, promote, demote, accept, decline, leave, rotate, resend keys; group text, reply and actions (kinds 0x06, 0x11), group file chunks (0x0A), bootstrap and SKDM distribution; rows per chat, edit, delete, reaction, reply, read receipts; 1:1 and group file send and receive | `ChatStoreGroups.swift`, `ChatStore.swift` |

UniFFI (`ffi-uniffi/src/messaging.rs`): `PizziniMessenger` gained `groups`, `group`, `create_group`, `invite_to_group`,
`remove_from_group`, `promote_to_admin`, `demote_from_admin`, `rename_group`, `accept_group_invitation`,
`decline_group_invitation`, `leave_group`, `rotate_group_chain`, `resend_group_keys`, `send_group_text`, `rows`,
`send_reply`, `send_edit`, `send_delete`, `send_reaction`, `mark_read`, `mark_group_read`, `send_file`,
`set_display_name`, `set_default_read_receipts`, `set_group_fanout_jitter_ms` and the events `RowAdded`,
`ActionApplied`, `GroupInvitation`, `GroupChanged`, `GroupRemoved`, `System`, `ReadReceipt`, `AttachmentComplete`.

**Golden vectors (recorded by Swift, replayed byte for byte, `KNOWN_DIVERGENCES` empty in all three):**
`client_groups.json` 309, `client_actions.json` 30 scenarios (about 560 steps), `client_attachments.json` 577; Swift
writers `GroupGoldenVectorTests`, `MessageActionRulesGoldenVectorTests`, `AttachmentGoldenVectorTests`.

**Swift fixes** (each with a test or vector): `FilenameSanitizer` was not idempotent (a name could stay hidden after
trimming, leading dot plus combining mark, cut by characters instead of bytes); `AttachmentReassembler` kept a slot for
24 hours for a rejected first chunk; `GroupOp` decoding dropped a leading BOM, so a group name starting with U+FEFF failed
its own signature at every receiver; `ChatGroup.apply` trapped at epoch `UInt64.max` (a bootstrap could set it);
`GroupBootstrap.intoChatGroup` accepted a peer twice; **`rotateMyGroupChain(signed:)`: the rotation after a
RemoveMember is no longer a signed operation** (every remaining member signed one at epoch + 1, the chains forked, see
PROTOCOL 13.6). The decision parts of `ChatStore+MessageActions.swift` moved into `MessageActionFlow.swift` without a
change of behaviour so the vectors run the real code.

**Spec and code disagreements fixed in PROTOCOL.md:** 11.7 (known limits against rule 10, system rows never a target,
the 256 cap counts removal markers, "oldest wins", retention in groups, pending application, sender side withdrawal,
the edited mark), 11.1 (bootstrap is 13.5), 12 (decoder check order, BOM, total size rule, expiry is a list the app
discards, 12.5 sanitizer, 12.6 tiers), 13.2 to 13.6 (BOM, check orders, queue behaviour, rotation after a remove).

**Deliberate differences of the Rust messenger:** a sender key sent to a member counts as sent only once a relay took
it (Swift records after sealing); the fan out of group legs is written after a random delay per leg like Swift, but the
ratchet is saved once before any leg leaves (Swift saves after the sender key encrypt only); a group send needs the
host to call `invalidate_restored_chains` after a restore instead of a holding queue; linked devices (mirroring, sibling
chains) stay stage 4.

**Tests (2026-12-02, this change):** `cargo test --workspace` 369 passed, 0 failed, three runs in a row; new end to end
file `client-core/tests/stage2_e2e.rs` (3 tests: three member group with a membership change and every action, 1:1
actions and a 3 chunk file, group file to two members) plus the 4 of `messenger_e2e`, 10 runs in a row, 10 of 10 green;
Kotlin 37 tests (3 new in `PizziniGroupsTest`), `PizziniGroupsTest` and `PizziniMessengerTest` 10 runs in a row, 10 of
10 green; Swift 861 tests in 135 suites passed (855 before, 6 new vector tests). `cargo audit --deny warnings` with the CI
ignore list is clean; the only new direct dependency is `icu_normalizer =2.4.0` (owners Manishearth and the
unicode-org release account, repository unicode-org/icu4x, published 2026-10-22, already in `Cargo.lock`), and
`libsignal-protocol` moved from dev to normal dependencies of `client-core`. `gradle/verification-metadata.xml` is unchanged.

**Not done / open risks (2026-12-03: (a), (d), (g) and the fork part of (c) are closed, see "Stage 4 follow up 2" in 3.7):** (a) housekeeping frames (group op, SKDM, bootstrap, read receipt) have no outbox entry and
no retry, as in Swift: a lost bootstrap or SKDM is repaired only by `resend_group_keys` or the next rotation; (b) group
legs are retried by the outbox walk until their TTL although receivers never acknowledge group traffic (Swift does the
same, they end as failed); (c) a RotateSenderKey signed by an older build after a remove can still fork a mixed group;
(d) any contact can fill the 1024 slot queue of future epoch ops with ops signed by throwaway keys (needs a design
decision, not changed); (e) group state, rows and the ledger are held in memory, the host persists them through
`groups()`, `rows()`, `ledger()` and the `import_*` calls until stage 3; `ChatGroup` has no serialized form yet;
(f) metadata stripping, the attachment sandbox and the voice note CAF parser stay per platform (the Android
equivalent of `MetadataStripper` needs its own test corpus); (g) group file transfers do not retry a lost chunk
(PROTOCOL 12, same as Swift).

**Android host, 2026-12-03 (docs/ANDROID-APP.md):** the first Android app uses all of the stage 2 API. For (e) the FFI crate now
has a serialized form for hosts: `ffi-uniffi/src/persist.rs` encodes rows, a `ChatGroup` and the ledger as versioned opaque blobs
(`export_rows`, `export_group`, `export_ledger` and their `import_*`), with decoders that check every count against the bytes
left (4 Rust tests: round trips, every cut, hostile counts, flipped bytes); it is a host seam, not the stage 3 storage. For (f)
the Android `MetadataStripper` has its own corpus (JPEG, PNG, WebP, GIF, HEIF, MP4 with GPS, maker data, serial numbers, XMP,
thumbnails and motion photo data; generated in the test). Found while doing it: a removed member is not sent the remove
operation (the broadcast goes to the members that remain, as in Swift), so she is not told; and group operations, sender keys
and invitations travel on the token chain of each contact without a retry, so a host should wait for the chains before it
creates or changes a group (a group created right after pairing lost its invitation in a test).

### 3.6 Stage 3 progress (2026-12-03): the SQLCipher store in Rust

**Done (iOS not migrated; the Android app is switched, see "Android switch" below):** crate `storage-core/` (package `pizzini-storage`), its own crate and not
a module of `pizzini-client-core`: the client core stays pure logic with no SQLite in its graph (the relay and every crate that
only needs the protocol do not link it), and the dependency runs one way: storage depends on the core's types and on the
`StateSink` trait the core defines (`client-core/src/state.rs`). The core only knows "commit this state together with the ratchet".

| Module | What it holds |
|---|---|
| `db` | one connection opened exactly like `Database.swift`: raw key through `sqlite3_key_v2` as `x'<64 hex>'`, never as a passphrase, the six opening pragmas in the same order, a smoke read that rejects a wrong key at once, `rekey`, `cipher_integrity_check` |
| `schema` and `migrations/*.sql` | `Schema.swift` ported: versions 1 to 6, one transaction, `user_version`, refusal of a newer database. The SQL files are the Swift text with Swift's own indentation rule applied, so `sqlite_master` is identical; a test compares them with `Schema.swift` whenever it is next to the crate |
| `repo` | every table the core uses, read and written like `SQLiteStorage.swift`: contacts and block list, messages and reactions, groups with members, device chains, pending ops and digests, outbox, action ledger, session refresh log, device store, meta |
| `store` | `Store`: the open database, a shadow of what was written (16 byte fingerprints), `StateSink`. One commit is one transaction |
| `shim` | the four crypto primitives behind the CommonCrypto stand-in (below), only on targets without CommonCrypto |

**SQLCipher parameters.** Read from a database the iOS test code wrote (`storage-core/tests/fixtures/ios/cipher.json`, produced by
`StorageFixtureTests.swift` through the real `Database`, `Migrator` and `SQLiteStorage` on the simulator) and compared in
`cipher_parameters_equal_what_the_ios_connection_reported`: SQLCipher 4.6.1 community, SQLite 3.46.1, provider CommonCrypto,
page size 4096, AES-256-CBC, HMAC-SHA512 per page (`cipher_hmac_pgno` le, salt mask 0x3a), KDF PBKDF2-HMAC-SHA512 with 256000
iterations (not applied to the key: the key is raw, only the per page HMAC key is derived from it with the 16 byte file salt),
plaintext header size 0 (the whole file is ciphertext from byte 0, the first 16 bytes are the salt), `journal_mode` WAL,
`synchronous` FULL, `foreign_keys` ON, `secure_delete` ON, `busy_timeout` 5000, `cipher_memory_security` ON. Everything is the
SQLCipher 4 default; iOS sets none of the cipher parameters.

**The key.** The host passes the 32 byte database key (on iOS the Argon2id output of the Secure Enclave wrapped seed, `DBKey.swift`,
unchanged). Rust never touches Keystore or Keychain. The hex form of the key lives in a buffer that is wiped on drop, and the UniFFI
entry points wipe the copy they were given.

**Same file both ways, measured.** `storage-core/tests/ios_fixtures.rs` opens the databases of every historic schema version
(`v1.db` to `v6.db`, each populated in every table, written by Swift) and compares every table with the Swift dump
(`vN.dump.json`, neutral JSON of all rows). A fresh Rust database has the same `sqlite_master` text as the iOS one. The other
way round: `tests/store.rs` (ignored test `write_rust_fixture_for_swift`) writes `tests/fixtures/rust/rust_v6.db` from a
`StateView`, and `StorageFixtureTests.readsRustDatabase` opens it with `SQLiteStorage._bootstrapForTesting`, requires the same
dump and runs every loader (`loadContacts`, `loadGroups`, `loadOutbox`, `loadActionLedger`, `loadSettings`, held messages, refresh
log). Regenerating the Swift fixtures changes only the random file salts.

**Migration coverage.** Each single step (1 to 2, 2 to 3, 3 to 4, 4 to 5, 5 to 6) runs on the database Swift wrote for that version
and must give exactly the tables and columns of the next Swift fixture. Each of v1 to v5 migrates forward to v6 with every old row
unchanged, new columns NULL and new tables empty. v1 migrated by Rust equals v1 migrated by the Swift `Migrator` (dump of the
file, `v1_migrated_to_v6.dump.json`). A failing step rolls back the whole run and leaves the version. A database with a higher
version is refused and left untouched (`NewerThanCode`, the rule of `SchemaCompatibility.refuseNewerData`).

**What is persisted and how.** `Messenger::set_sink(Arc<dyn StateSink>)`; from then on:

* `persist()` (before a ciphertext leaves, before an event that carries a message) commits the libsignal snapshot together with
  every other change in ONE transaction. The outbox entry that holds the sealed bytes is inserted before that commit and is part of
  it. Test `the_ratchet_and_the_outbox_entry_of_a_send_are_one_commit` records that the first commit holding the message id holds
  the snapshot; `nothing_leaves_when_the_commit_fails` shows that a refusing store means nothing reaches the wire.
* Contacts (with the 88 byte token chain), the outbox and the refresh log are handed out whole on every commit and written only
  when their fingerprint changed. Conversation logs, groups and the ledger are handed out only when they changed since the last
  successful commit (`Logs` and `Tracked` in `client-core/src/state.rs`); a failed commit marks them changed again.
* `Messenger::flush_state()` commits without a ratchet. The FFI pump calls it before every event it forwards, and `confirm_received`
  calls it before the ACK, so a message and its row are durable before the ACK leaves.
* Ownership of columns: the Rust core never overwrites a column it does not know (`contacts.verified_at`, `muted_at`,
  `last_seen_at`, `added_via`, `groups.last_seen_at`, the iOS only tables `settings`, the device tables). A new contact gets
  `added_via = 'unknown'`; `contacts.last_message_at` and `groups.last_message_at` follow the newest row.
* Row ids: a core row id is now 16 bytes (32 hex digits), and the BLOB of `messages.id` is those bytes, like a Swift `UUID`. The
  first eight bytes are a strictly increasing microsecond counter, the rest random: iOS reads a chat back ordered by `timestamp, id`,
  so two rows of one millisecond come back in the order they were made (found by the restart test, which failed once with a
  one second test clock and random ids). A 24 digit id of the interim persistence is stored with four zero bytes added.
* `Row.attachment` gained the fields the schema keeps (`filename`, `byte_size`, `mime`, `tier`, `is_inbound`).
* Not persisted yet: the texts queued behind a chain refresh (`pending_sends`, memory only as before; the iOS table `held_messages`
  is the place), the app settings row (`default_read_receipts`), the `bytes` column of rows (written as 0).

**UniFFI** (`ffi-uniffi/src/storage.rs`, `messaging.rs`): `PizziniStorage` (`open`, `schema_version`, `rekey`, `integrity_ok`,
`load_device_store`, `save_device_store`, `meta_get`, `meta_put`, `import_legacy`), `PizziniMessenger.with_storage(store, storage,
options, listener)` and `flush()`. New `PizziniError` cases `StorageWrongKey`, `StorageCorrupt` and `StorageNewer { on_disk, code }`.
The interim calls (`StatePersister`, `export_rows`, `import_rows`, `export_group`, `export_ledger`, `contact_states`) stay for one
release.

**One time migration of the Android sealed files.** `import_legacy(LegacyState)` takes the snapshot, `contact_states`, the `export_rows`
blobs, the `export_group` blobs and the `export_ledger` blob, decodes them with the `persist.rs` codecs and writes them in one
transaction together with a `meta` marker. A second call writes nothing; a damaged blob changes nothing and sets no marker. Tested in
Rust with blobs from the current codecs (`storage::tests` in `ffi-uniffi`) and in Kotlin with a messenger that ran the old way
(`PizziniStorageTest.theInterimPersistenceMovesIntoTheDatabaseOnce`: old messenger, `export_*`, import, a messenger on the database
talks to the peer with the same session and chain). The Android app's side of it (open, import, verify, delete the old files, fall back) is "Android switch" below.

**Android switch (2026-12-03, second part of stage 3).** The app (`android/app`, docs/ANDROID-APP.md "Persistence") now runs on
`PizziniMessenger.with_storage`. Decisions and what was measured:

* **Key.** The master key that the Android Keystore wraps (random 32 bytes, as before) goes through HKDF-SHA256 with a fixed label
  into the 32 byte raw SQLCipher key; the sealed attachment files keep the master key, so the two differ. **No Argon2id on
  Android.** iOS puts Argon2id (64 MiB, 3 passes, `DBKey.swift`) after the Secure Enclave wrapped seed; its job there is a per
  install salt that is rotated weekly without touching the Enclave key, and parameters that can be raised. The seed is already
  uniformly random, so stretching it adds no strength, and it would cost 64 MiB and a quarter of a second at every start and every
  push wake-up. Argon2id belongs where a passcode enters the key (4.1 item 6); `rekey` is in the FFI for that day. Key bytes are
  wiped in Kotlin right after `PizziniStorage.open` and in Rust on drop.
* **Import.** `import_legacy` stays the single transaction of 3.6. The app reads the old files read only, imports, copies its two small
  blobs into `meta`, closes, reopens the file, and compares the database with the old blobs (`PizziniStorage.verify_legacy`, row by
  row, snapshot byte for byte; counts and integrity check), then writes the mark. The old files go only after the first commit of the
  engine on the database. Any exception before the mark leaves the old files untouched and the app on them (the old engine code
  stays one release), with a calm line on the chat list and a new try at the next start; a crash at any step leaves the old state or
  the new one. Details and the test matrix: docs/ANDROID-APP.md.
* **Times.** The database keeps milliseconds; the interim blobs kept the full double. After the import a row time can differ by under a
  millisecond, so "read up to" marks gain one millisecond (otherwise a read row shows unread), and a test that compared blobs byte for
  byte now compares a view rounded to the millisecond.
* **ACK after persistence and a kill.** The ACK of a message is an Inner message to the sender, and the core never ACKs a duplicate.
  A kill between the commit and the ACK would leave the sender at "relayed" until the message expires. The app now writes an
  "owed ACK" before the ACK may leave and sends the remaining ones after a restart (`send_ack`, one FFI call, `emit_ack` returns
  whether a relay took it). Tested with a held ACK and a hard kill.
* **Cost of a commit by conversation size (open risk (c)).** `storage-core/tests/commit_cost.rs`, release profile, one new row in a
  conversation of N rows (the whole log is cloned and fingerprinted, one row is written): 100 rows 0.34 ms, 1,000 rows 0.5 ms,
  10,000 rows 2.7 ms (clone 0.3 ms), 50,000 rows 12.6 ms. Linear but small; the debug profile is about 25 times slower. The
  fingerprint was tried with SipHash instead of SHA-256 and gained a quarter in debug and nothing that matters in release, so it
  stayed as it was. What does grow visibly is the app's own `rebuild` (rows of a conversation from the core, mapped into screen rows,
  at every event): 68 ms per received message at 8,000 rows on the debug library of the JVM tests (1.2 ms at 100 rows). That is not
  storage, it was there before; the fix is to load only the newest rows of a chat (a page), which needs a range query in the FFI.
* **Start.** 10,000 messages in 50 chats: the app opens the database and builds the engine in about 0.2 s (JVM, debug library,
  median of 5); the one time import with verification takes 1.4 s.

**The Arti and SQLCipher conflict: decision and measurements.**

| Option | Result |
|---|---|
| Arti without its SQLite store | Not available: `tor-dirmgr` 0.48.0 depends on `rusqlite` unconditionally and `SqliteStore` is its only store (no file or memory alternative in the crate) |
| Two SQLite builds, one of them symbol prefixed | Not built: `rusqlite`'s extern declarations carry fixed names, so a prefixed copy needs rewritten objects or a forked `rusqlite`; the plain two copy case was measured on macOS on 2026-12-02 (hundreds of duplicate symbols) |
| **One `libsqlite3-sys` for the whole graph, built from the SQLCipher amalgamation iOS already vendors** | **chosen** |

`third_party/libsqlite3-sys/` is a copy of `libsqlite3-sys` 0.38.2 (the version the `rusqlite` 0.40.2 of Arti resolves) with another
`build.rs`, selected by `[patch.crates-io]`. Its README lists the differences from upstream: `build.rs`, `Cargo.toml`, one removed
`extern crate` line in `lib.rs`, the 20 MB of bundled sources removed. Apple targets without the codec link `-lsqlite3` exactly as
before (iOS and macOS link the amalgamation from Swift). Every other target compiles
`swift/Sources/PizziniSQLCipher/pizzini_sqlcipher.c` itself: with the codec (`SQLITE_HAS_CODEC`) for `pizzini-storage`, as plain
SQLite for a graph without it (Arti alone, as in the Linux CI job), with the same defines as `Package.swift`. The vendored source
and its sha256 pin are not touched. `crypto-core` no longer enables Arti's `static-sqlite` on any target.

The amalgamation has providers for CommonCrypto, OpenSSL, libtomcrypt and NSS. Android has none of them, and OpenSSL would add a
large C dependency to a reproducible build. So the unmodified CommonCrypto provider code is compiled, and the dozen CommonCrypto
calls it makes (HMAC, PBKDF2, AES-256-CBC without padding, random) are answered by `shim/pizzini_cc_shim.c`, which calls four function
pointers that `pizzini-storage` fills with `ring` (HMAC, PBKDF2, random) and RustCrypto `aes` and `cbc`. No cryptography is written
in this change; the primitives have known answer tests (RFC 6070, RFC 4231 and 2202, NIST SP 800-38A F.2.5). Android therefore runs
the same provider logic as iOS and, by the fixture tests, reads and writes the same file. `cargo test -p pizzini-storage --features
cc-shim` runs the whole fixture suite on the macOS host through this path.

Proof, run on 2026-12-03:

* `android/build-rust.sh --arti` builds `libpizzini_ffi.so` for `aarch64-linux-android` and `x86_64-linux-android` (NDK 29.0.14206865,
  API 29) with Arti and SQLCipher in the one library; `llvm-nm` shows `sqlite3_open_v2` and `sqlite3_key_v2` defined once in each
  library and the strings of `tor_dirmgr` are present. Debug profile sizes 362,131,160 (arm64-v8a) and 361,502,176 (x86_64) bytes with
  debug info; a release size was not measured.
* `cargo build -p pizzini-crypto-core --features arti --target aarch64-linux-android` (Arti with the plain, codec free amalgamation,
  what the Linux CI job builds) links.
* Host test `storage-core/tests/arti_coexistence.rs` (`--features arti-coexistence`, also in the `arti-tests` CI job): the encrypted
  database is open, the real Arti client starts in the same process and creates its directory cache, which is a plain SQLite file
  that the same SQLite reads without a key, and the encrypted database keeps working and verifies. The ignored live test bootstraps
  against the Tor network with the database in use: ready after 4.9 s with 24 encrypted writes meanwhile.
* `cargo test -p pizzini-crypto-core --features arti --test tor_arti` still passes on macOS (the Apple path is unchanged);
  `cargo tree -p pizzini-relay` contains no `sqlite` or `storage` crate, so the relay binary and its reproducible build are not
  affected.

**Tests (2026-12-03):** `cargo test --workspace --locked` 430 passed, 0 failed, three runs in a row (storage: `ios_fixtures` 11,
`store` 9 and 1 ignored writer, `android_path` 1, `arti_coexistence` 1 and 1 ignored live test; in `pizzini-ffi` 4 storage unit
tests; in `pizzini-client-core` the new `storage_e2e` 3, which ran 10 times in a row, 10 of 10 green). With `--features cc-shim` the
Mac host runs the whole storage suite through the Android crypto path plus 4 known answer tests of the primitives, all green. Kotlin:
43 passed and 1 skipped (the skip is the old Tor transport check without Arti), 6 of them new (`PizziniStorageTest`, 5 runs in a row,
5 of 5 green); Swift: 867 tests in 137 suites passed (864 before, 3 new in `StorageFixtureTests`), and the XCFramework builds with
`scripts/build-xcframework.sh`. `cargo audit --deny warnings` with the CI ignore list is clean.

**Supply chain.** New direct dependencies of `pizzini-storage`, all pinned with `=` (or locked) and all already in `Cargo.lock`:
`rusqlite` 0.40.2 (crates.io owners `thomcc` and `gwenn`, repository `rusqlite/rusqlite`), `libsqlite3-sys` 0.38.2 (same owners and
repository; here the patched copy), `ring` 0.17.14 (owner `briansmith`, repository `briansmith/ring`), `aes` 0.9.4 and `cbc` 0.2.1 (owners
`newpavlov` and the team `github:rustcrypto:block-ciphers`, repositories `RustCrypto/block-ciphers` and `RustCrypto/block-modes`), and `cc` 1.12.0
as the build dependency of the patched crate (owner `rust-lang-owner`, repository `rust-lang/cc-rs`). Newer upstream versions exist
(`rusqlite` 0.43.0, `libsqlite3-sys` 0.40.0); the pins follow what Arti 0.48.0 accepts (`rusqlite` below 0.41). `cargo audit
--deny warnings` with the CI ignore list is clean. `gradle/verification-metadata.xml` is unchanged (no new Gradle dependency).

**How iOS switches later without migrating user data.** The file, the key derivation (`DBKey.swift`: Argon2id from the Secure
Enclave wrapped seed), the pragmas and the schema are the same, so no user data moves:

1. Link `pizzini-storage` into the iOS library with `--features external-sqlcipher` (`libsqlite3-sys/pizzini-external`): Rust compiles
   no SQLite and uses the `sqlite3_*` symbols of the Swift target `PizziniSQLCipher`, which stays the one copy (on Apple the real
   CommonCrypto is used, no shim). Swift derives the 32 byte key as today and passes it to `Store::open`.
2. While both exist, Swift and Rust may open the same file (two connections in WAL with the same `busy_timeout`); every table has
   exactly one writer. The column ownership rule above is what makes a shared `contacts` or `groups` row safe.
3. Move table groups when the logic that owns them moves (the iOS migration of stages 1 and 2): contacts, outbox and refresh log with
   the messenger first; messages, reactions, groups and the ledger with the group and action logic; `settings`, `meta` and the device
   tables last (they have no Rust owner yet).
4. A new schema version is appended in `migrations/` and in `Schema.swift` in the same change until the Swift copy is gone;
   `migrations_match_the_swift_source` fails when the Swift file moves on. The weekly key rotation (`DBKey.rotateKeyMaterial`) keeps
   its Swift flow and calls `Store::rekey` instead of `Database.rekey` once Rust owns the connection.
5. What iOS has to know when it reads a file Rust wrote: row ids are 16 byte UUIDs (as before), contacts created by Rust have
   `added_via = 'unknown'`, `messages.bytes` is 0, rows with the same millisecond come back ordered by id, `held_messages` and
   `settings` are not written by Rust.

**Open risks of stage 3.** (a) The CommonCrypto stand-in and the patched `libsqlite3-sys` ran on macOS and were built for Android; **they
ran on an Android emulator on 2026-12-03** (`StorageOnDeviceTest`, see ANDROID-APP.md "Measured"), not yet on a phone, and the Linux CI build
of the patched crate (gcc) has not run yet. (b) The amalgamation is
SQLite 3.46.1 while `rusqlite` 0.40 can use newer functions through `modern_sqlite`; the patch uses the 3.34.1 bindings, so none is
used, and a `rusqlite` bump needs a look at `third_party/libsqlite3-sys/README.md`. (c) A commit clones every dirty conversation log
and hashes its rows; a row is written only when its fingerprint changed, but the clone and the hashing are linear in the log. Measured
(see "Android switch"): 2.7 ms at 10,000 rows in release, 12.6 ms at 50,000; not a problem, the app's own row mapping is the larger cost. (d) Rows of the interim persistence (random ids) that share a
millisecond come back ordered by id, not by arrival; rows made by this core come back in order. (e) Deleting by absence (outbox entries and groups that are in the shadow and no longer in the messenger)
assumes the host imported the whole state before `set_sink`; `with_storage` does it in that order, other hosts must too. (f) The
reproducibility of the Android library with the added C code was not re-measured (`CFLAGS` carries the same `-ffile-prefix-map` as
before).

### 3.7 Stage 4 progress (2026-12-03): backup, transfer and linked devices in Rust

**Done (iOS not migrated, Android app not switched).** Two parts, both in `pizzini-client-core` with the database side in `pizzini-storage`.

*Backup and transfer* (`client-core/src/backup/`, `storage-core/src/snapshot.rs`, `ffi-uniffi/src/backup.rs`): recovery key (8 groups of 4 Crockford
base32, tolerant parsing), Argon2id (128 MiB, 4 passes), backup file with ChaCha20-Poly1305 per 64 KiB chunk and index and total in the associated data,
snapshot export and import of the 18 tables of PROTOCOL 21.1 with every import rule of the Swift importer, and a Noise NKpsk0 handshake with the six digit
check number written on RustCrypto crates already in `Cargo.lock`. Both transfer state machines (new phone and old phone) run over a small async `Transport`
trait with an in-memory pair; the rules of 21.3 (old phone offline before the snapshot, outcome unknown, late confirmation) are in the state machines, the
countdown and the erase are events for the platform. Sockets, Bonjour or NSD and QR rendering stay platform glue. Attachment files go through an
`AttachmentFiles` trait the platform implements.

*Linked devices* (`client-core/src/devices/`, `messenger/devices.rs`, `messenger/siblings.rs`, `storage-core/src/devices.rs`, `ffi-uniffi/src/devices.rs`): device
directory and signed list v2 handling (receiver rules, counter rules, list key pinning, key change as remove plus add, id never reused), own list upkeep,
per-device bundles and chains, fan-out to the devices of a contact and to own siblings, sent transcripts, read sync, account sync with the stamp rules,
per-device ratchet repair, held frames (60 minutes, 20 frames, 4 per claimed account), half-linked timers (15 and 20 minutes), the restore rules (waiting for the
newest own list, the decision enum for a backup without a list key), `DeviceRemovedSelf` as an event, the HELLO v4 version choice and the relay marker M6,
and the linking provisioning (`LinkProvisioning`, `LinkSendFlow`) over the transfer channel of the backup part. The device tables persist through
`StateView.devices` into the existing schema v6 (no schema change).

**Golden vectors.** `client-core/tests/vectors/backup_core.json` (266 vectors) and `client_devices.json` (417 vectors), recorded by
`BackupGoldenVectorTests` and `DeviceGoldenVectorTests` (`TEST_RUNNER_PIZZINI_RECORD_VECTORS=1`), replayed byte for byte by `backup_vectors.rs` and
`devices_vectors.rs`. A backup Swift wrote is read by Rust and a backup Rust wrote (`client-core/tests/fixtures/rust/`) is restored by Swift
(`BackupRustFixtureTests`).

**Swift changes.** Backup: the new phone flow showed "cancelled" after "numbers differ" (now keeps "numbers differ"); a failed handshake while the new phone is
committed but unconfirmed no longer flips to "too many attempts"; a test only `fixedFileSalt` parameter of `BackupFileWriter`. Devices: no bug found; pure helpers
(`DeviceListTransition`, `AccountSyncRules`) were extracted so the vectors can record the decisions, behavior unchanged.

**Tests (2026-12-03).** `cargo test --workspace --locked`: 498 passed, 0 failed, three runs in a row by each workstream and a fourth by the lead. New: backup 43
integration tests (`backup_e2e`, `backup_transfer` 10 of 10 green each), devices `devices_e2e` 4 and `devices_linking` 2 (10 of 10 green each), 15 unit tests,
2 storage tests. All e2e tests run through the real relay binary with the STATUS registration barrier. Kotlin: 52 passed and 1 skipped for the whole suite after
`BackupTest` (7) and `LinkedDevicesTest` (2); each file 10 of 10 green. Swift: 871 tests, all green. `cargo audit --deny warnings` with the CI ignore list is clean.

**Supply chain.** No crate is new to the build; five were already in `Cargo.lock` and are now direct dependencies of `pizzini-client-core`, pinned with `=`: `argon2` 0.5.3,
`chacha20poly1305` 0.10.1, `hkdf` 0.12.4, `hmac` 0.12.1 (owners `newpavlov` and the RustCrypto teams, repositories under `RustCrypto/`), `x25519-dalek` 3.0.0
(owners `isislovecruft` and the dalek-cryptography x25519 maintainers, `dalek-cryptography/curve25519-dalek`). `pizzini-device-list` moved from dev dependency
to dependency. `gradle/verification-metadata.xml` is unchanged.

**Where spec and code disagreed, and what was done.** PROTOCOL 21.1 said 13 tables, the code writes and requires 18 (fixed). 21.1 named the cleared chain
columns of `contacts` only; `device_peers` has them too, and `device_backlog` is not in the snapshot (fixed). 11.8 and 21.4 said a restored side keeps working with
its chain or asks contacts in the usual way; the snapshot clears the outbound chain, so a restored phone cannot send until the contact answers with a bundle
(6 hour cooldown, 8.5) (fixed, measured in `backup_e2e`). DEVICES-AND-BACKUP implementation note 13 said 10 minutes for held frames, code and PROTOCOL 7.13 say 60
(fixed). 7.13: a contact's device 1 gets no per-device bundle request, and only a request a relay took counts for the 10 minute limit (added); restoring drops the
contacts' device lists too (added). The Rust transfer flag `invalidate_group_chains` was set for a transfer, Swift sets it only for backup and linked device imports: decided on 2026-12-03, Rust follows Swift (see the follow up below, PROTOCOL 21.4).

**Stage 4 follow up (2026-12-03): group traffic of linked devices, decisions, UniFFI.**

*Per device group chains (PROTOCOL 13.9), `messenger/groups.rs`, `siblings.rs`.* Every device has its own chain per group. Group housekeeping (operation, SKDM, bootstrap) goes to device 1 of each member and as companions to every other listed device (backlog when the channel is not ready); group legs likewise (file chunks best effort, no backlog); a received SKDM and group message use the envelope's verified device (`peer_ref(sender, device)`), so a chain of device 2 never replaces device 1's, and the device was proven by the member's signed list before the frame got here; an SKDM from a device other than 1 is answered with our chain for that device once; a removed device's chains are forgotten with the list change. Our own signed operations are mirrored to our other devices (`GroupOp` inner kind from a sibling, a mirrored `Create` is adopted: joined at once, own chain made and sent), group messages and actions and file chunks reach siblings as transcripts (`envelope::group_transcript_inner`, Swift `transcriptInner`), `mark_group_read` sends a read sync, accept, decline and leave are `accountSync` `0x07` and applied on the sibling with the same functions (guards unchanged: a decision for a group that is not an invitation here is ignored). A device other than 1 rotates unsigned. A send on a device that has no chain of its own (after a restore, a provisioning or a mirrored accept) makes one first when a member is reachable (`renew_group_chain_after_restore`; iOS holds the message in the database instead). The SKDM is NOT sent to our own other devices: they read our messages as transcripts and need no chain of ours (PROTOCOL 13.9; the task text and `DeviceFanout.groupDistributionTargets`, which Swift never calls, say otherwise).

*Decision: own group chains after a transfer.* Kept, as in Swift (PROTOCOL 21.4 gives the reason); the Rust core invalidated them for a transfer too, which was the only difference. `PostImportRules` (Swift) and `devices::restore::after_import` (Rust) agree through the `post_import` vectors.

*Golden vectors.* `post_import` (3) and `group_transcript_inner` (26) in `client_devices.json`, replayed by `devices_vectors.rs` (compare mode). The group model vectors already covered every device case (`client_groups.json`).

*Relay limit found by the end to end test.* The relay accepts 8 `BUNDLE_REQUEST` per recipient device and hour (relay constant). Five devices that all need channels to each other used to exceed it with duplicate requests: `ensure_device_channel` was entered by the pump (a list arrived) and by the tick at once, and both passed the 10 minute check before either recorded the request. The request is now claimed before the send (and given back when no relay took it). Left: a device that must open channels to many devices sends about two requests per other device (request plus the "back" request); an account whose contacts bring more than about 8 devices within an hour will see requests dropped (retried after 10 minutes).

*UniFFI.* `PizziniLinkSend` (+ `LinkHost`, `LinkPhaseRecord`) is the main device's linking flow over the transfer transport; the receiving side is `PizziniNewPhoneTransfer` with `LINKED_DEVICE`. `BackupSink` / `BackupSource` with `backup_write_to_sink` and `PizziniBackupReader.open_source` read and write a backup as a stream (the file is never written by us; blocks of at most 64 KiB), so the Storage Access Framework needs no temporary plaintext file. Kotlin: `LinkAndStreamTest`.

*X25519.* CryptoKit rejects every low order point itself (corecrypto error -7), so Swift needs no check of its own; `TransferChannelTests.lowOrderPointsAreRefused` holds it in place on the iOS runtime.

**Still not done.**

* An end to end test of the v3 only relay fallback (the real relay answers both versions; a fake relay is needed). The rule is covered by a unit test and the Swift vectors only.
* The Kotlin restore test cannot complete the session refresh (the 6 hour cooldown); the Rust e2e covers it.
* The new phone keeps its QR private key in memory until the flow is dropped.
* The Swift golden vector tests take about 70 seconds each; under heavy load several e2e suites in parallel were slow.
* ~~Two devices of one account that sign a group operation at the same epoch fork the operation chain~~ (closed 2026-12-03, see "Stage 4 follow up 2" below: only device 1 signs, and a contested epoch has a rule).

**Stage 4 follow up 2 (2026-12-03): the group operation chain under concurrency, queue flood, housekeeping that survives.** The review plan items 4, 5 and 7
(`pq-hardening-plan` section 4). Spec: PROTOCOL 13.3 (fork rule, queue lanes), 13.5 (resync), 13.7 (housekeeping), 13.9 (only device 1 signs), 11.9 (`accountSync` `0x09`).

* *Fork rule* (`group/apply.rs`, `contested_epoch`). Two ops at one epoch with the same parent are siblings: the lower rank wins, `(class, digest)` with
  RemoveMember and DemoteAdmin in class 0 so an admin who is being removed cannot undo it. A member keeps the state before each of its last 8 applied ops
  (memory only, never stored: **no schema change**) and, when the winner arrives second, takes back its own op and everything above it and applies the winner;
  the taken back ops come back in `ApplySideEffects::undone_ops` and device 1 signs its own again (`reissue_undone`). Ops built on a lost op are dropped quietly
  (`RejectedLostFork`, no integrity warning). After a restart, or past 8 ops, a contest is an equivocation as before and a resync heals it.
* *Resync* (`group/resync.rs`, `Messenger::resync_group`, FFI `resync_group`): the bootstrap snapshot of 13.5 sent to members that hold the group; taken from an
  admin the receiver already lists as admin, and only when it outranks the held state (higher epoch, or the same epoch with the lower digest). Builds from before
  ignore it (they ignored a snapshot of a held group already).
* *Only device 1 signs*: a device other than 1 asks device 1 over `accountSync` `0x09` (`forward_group_op`), the request waits in the backlog, device 1 serves it with the
  guards of a tap and mirrors the result (`serve_group_op_request`); `pending_group_requests()` and the events `GroupOpRequested` and `GroupOpSettled` show the wait.
* *Queue lanes*: 1008 slots for ops of a known operator (64 per operator), 16 for any other key (4 per operator), nothing evicted. A flood of 1152 ops from a contact
  that is no member leaves the genuine ops their slots (`groups_fork_e2e`, through the real relay with the loopback only test hook `send_raw_inner_for_test`).
* *Housekeeping and chunk copies*: op, SKDM and bootstrap for device 1 of a contact go through the device backlog (`send_housekeeping_queued`), in order, 7 days; chunk
  copies for other devices have a counted budget of their own (`send_chunk_to_device`, 32 items and 2 MiB per device). A group made right after pairing, before any
  token existed, now delivers (negative control: with the old `send_housekeeping` the invitation never arrives). No outbox entry: the outbox keeps sealed frames and
  the failure was that nothing could be sealed yet; receivers acknowledge no housekeeping and a relayed frame is never retried (F-501).
* *Tests*: `group_fork` (11, pure state machine), `groups_fork_e2e` (3, real relay), vectors `client_groups.json` re-recorded by Swift (fork contests in both orders,
  class 0, take back with undo list, lost digests, no undo state, queue lanes, resync), Kotlin `twoAdminsAtTheSameEpochEndOnOneChain`.
* *Open*: a device other than 1 of a new build cannot change a group while its device 1 is an older build (the request is ignored there); pending requests and the served
  ids are memory only (the request itself survives in the backlog); two admins on an older build still fork each other and are healed only by leaving and being added again.

## 4. Android security mapping

### 4.1 Database key wrap: Keystore and StrongBox

iOS (`pizzini/pizzini/DBKey.swift`): a 32 byte random seed is encrypted with a
Secure Enclave P-256 key (ECIES), the ciphertext sits in the Keychain as
`AfterFirstUnlockThisDeviceOnly`, the seed plus a per install salt go through
Argon2id (64 MiB, 3 passes, 1 lane), and the 32 byte output is the raw SQLCipher
key.

Android equivalent:

1. Generate an AES-256-GCM key in the Android Keystore with
   `setIsStrongBoxBacked(true)`, falling back to the TEE when StrongBox is not
   present (`PackageManager.FEATURE_STRONGBOX_KEYSTORE`). Read
   `KeyInfo.securityLevel` (API 31) and refuse or loudly flag a key that landed in
   software.
2. No user authentication requirement on this key. `setUnlockedDeviceRequired(true)` is set where the platform accepts it (as built
   2026-12-03): the Keystore refuses the unwrap while the device is locked, the database is opened once per process while the user
   has the phone unlocked and stays open, and a wake up that finds the process dead on a locked phone gets
   `KeyUnavailableException` (`Phase.Locked`), shows the content free notification and touches nothing.
3. The master seed is wrapped with that key (AES-GCM) and stored in a file under `noBackupFilesDir`. **As built, there is no Argon2id:**
   the SQLCipher key is `HKDF-SHA256(master, label)` (decision and reasons in 3.6, "Android switch"). The iOS Argon2id step guards
   nothing that a random 256 bit seed needs; it comes back, with its parameters stored beside the blob, when a passcode is mixed in
   (item 6).
4. Nothing leaves the device: the key is not exportable, the file is excluded from
   backup. This matches `ThisDeviceOnly`; a device transfer never moves the DB key,
   only the snapshot.
5. Erasure (the duress path): delete the Keystore alias and the file. The seed
   cannot be recovered without the key.
6. A passcode or biometric gate is a second layer: `BiometricPrompt` with a
   `CryptoObject` over a separate key that has `setUserAuthenticationRequired(true)`
   and Class 3 (`BIOMETRIC_STRONG`). The iOS lockout counters (`AppPasscode.swift`,
   `PasscodeLockout*`) need a store an attacker cannot roll back; whether the
   Keystore offers rollback resistance through a public API on the target API
   levels has to be checked before the design is fixed. Do not assume it.

Open question that is not an assumption: whether StrongBox on the cheaper
devices in the install base is available at all. The fallback is the TEE, which
is hardware backed on every Android 10 device that passed certification, but
shares the application processor's trust domain.

### 4.2 Screen protection: FLAG_SECURE and friends

Map of the iOS files (`ScreenCaptureShield`, `SecureScreenshotShield`,
`WindowSecureMask`, `PrivacyShieldWindow`, `ScreenCaptureMonitor`):

| Need | Android | Note |
|---|---|---|
| No screenshots, no screen recording, no cast of the chat | `WindowManager.LayoutParams.FLAG_SECURE` on every window, including dialogs and bottom sheets (each has its own window) | does not stop an accessibility service, a rooted device or a camera pointed at the screen |
| No content in the recents thumbnail | `FLAG_SECURE` covers it; `Activity.setRecentsScreenshotEnabled(false)` (API 33) as well | |
| Know that a screenshot happened | `Activity.ScreenCaptureCallback` (API 34, permission `DETECT_SCREEN_CAPTURE`) | cannot prevent, only inform |
| Hide from non secure displays and screen sharing in newer releases | `View.setContentSensitivity(CONTENT_SENSITIVITY_SENSITIVE)` (API 35) | additive to `FLAG_SECURE` |
| Hide content from accessibility services that are not accessibility tools | `View.setAccessibilityDataSensitive` (API 34) | verify the exact behavior on a device before relying on it |
| Keyboard learning | `EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING`, `TYPE_TEXT_FLAG_NO_SUGGESTIONS`, autofill off for the composer (`importantForAutofill=noExcludeDescendants`) | counterpart of `TextInputHardening.swift` |
| Clipboard | mark copied text sensitive (`ClipDescription.EXTRA_IS_SENSITIVE`, API 33) | |
| Lock screen notifications | notification `VISIBILITY_PRIVATE` or `SECRET` and a public version with no content | counterpart of the content free APNs payload |
| OS backups | `android:allowBackup="false"`, `dataExtractionRules` excluding every domain, `fullBackupContent` off | Auto Backup would copy files off the device |

The honesty layer of `DeviceIntegrity.swift` (banner instead of refusing to run)
carries over. Play Integrity would be the Android analogue of App Attest and is
rejected for the same reason as in `docs/APP-ATTEST.md`: it shuts out source
builds. Local checks only (debuggable build, `su` binaries, verified boot state
from a locally verified key attestation chain), reported to the user, never to
a server.

### 4.3 Push without Google, or with it

The relay wakes recipients through APNs only (`relay/src/apns.rs`, 482 lines;
PROTOCOL 10 and 19 item 1). On Android three modes are possible, and a build
flavor decides which are present.

| Mode | How | Google dependency | Leaks |
|---|---|---|---|
| UnifiedPush | the app registers with a distributor app (ntfy, NextPush and others) through the UnifiedPush connector library (Apache 2.0) and hands the relay an HTTPS endpoint URL; the relay POSTs a content free body | none | the distributor operator sees a wake up per message, with its timing; the relay needs outbound HTTPS to URLs a client chose |
| FCM | data only, high priority message through the FCM HTTP v1 API with a service account | Play Services in the app; Google as a party | Google sees the app instance and the timing of every wake up; same class of leak as Apple for APNs |
| No push | a foreground service keeps the Tor connection and the relay connections open, with a persistent notification | none | battery cost; the service type and its Android 14 and 15 start restrictions have to be checked |

Recommendation: flavor `fdroid` with UnifiedPush and the no push mode, flavor
`play` with FCM plus UnifiedPush, so the privacy preserving path is never absent.

Decision (2026-12-03): UnifiedPush only, no FCM, because the app uses no Google
services and has to work on F-Droid and on de-Googled phones. The relay and client
core part of it is written; the app part is in docs/ANDROID-APP.md (Push):

1. A platform tag in REGISTER_PUSH and DEREGISTER_PUSH (`u8 kind`: 1 APNs, 2 FCM
   reserved, 3 UnifiedPush) as a trailing byte, no protocol version bump: an old
   relay drops the new frame as having trailing bytes. Specified in PROTOCOL 7.10a;
   codec in `client-core/src/wire.rs`, client call `register_push_unified` through
   UniFFI. The legacy APNs layout is untouched. The encrypted token store keeps the
   APNs map as it was and adds a `unified_push` map to the same document, no
   migration.
2. (FCM sender: not planned.) The text below on FCM is kept as the record of why
   it was not chosen.
3. The UnifiedPush sender and its SSRF guard are `relay/src/unified_push.rs`:
   https and port 443 only, the relay resolves and checks every address, the HTTP
   client is pinned to the checked addresses, no redirects, no response body, short
   timeouts, bounded concurrency, a per host rate limit, no URL in logs. Rules and
   what the distributor learns: PROTOCOL 10.1. Switch off with
   `PIZZINI_RELAY_UNIFIED_PUSH=off`.

Original list, before the decision, for reference:

1. A platform tag in REGISTER_PUSH (`u8 kind`: 1 APNs, 2 FCM, 3 UnifiedPush)
   negotiated in protocol version 4, and a larger token limit (FCM tokens are about
   160 characters, endpoint URLs a few hundred bytes). The 16 to 64 byte rule, the
   all zero rule and the encrypted token store (`push_token_store.rs`, 589 lines)
   are per kind.
2. An FCM sender: OAuth2 from a service account key held only on the relay host,
   HTTP v1, high priority, data only, TTL and collapse key equivalent to the APNs
   headers (`apns-expiration` 300 s, one wake up per recipient, 0 to 25 s random
   delay, at most 1024 in flight, as in PROTOCOL 10).
3. A UnifiedPush sender and its SSRF guard. A client chosen URL is the dangerous
   part: accept `https` only, resolve and reject private, loopback, link local and
   metadata addresses, pin the resolved address for the request, no redirects,
   small response limit, short timeout, per recipient and global rate limits, and
   no logging of the URL.
4. Android has no counterpart to the Notification Service Extension badge
   arithmetic; the app computes the unread count itself when it runs. Badge counts
   stay off the wire as today.
5. The transparency log and the reproducible relay build (PROTOCOL 15) apply to
   the new relay build like to the current one. A relay that talks to FCM holds a
   Google service account secret; that is new state to describe in the threat
   model.

The client side registers on exactly one relay at a time (PROTOCOL 10), which
stays.

### 4.4 Tor through Arti

Result so far is in 1.3. What remains:

1. Run on a real device and an emulator: bootstrap time, the 16 KiB page layout,
   `AF_UNIX` path length (108 bytes on Linux; `/data/user/0/<package>/files/tor/s`
   is about 50), file locking in the Arti state directory on Android file systems.
2. Network changes: `ConnectivityManager.NetworkCallback` drives
   `tor_retire_circuits` and reconnects, the counterpart of
   `handleTorNetworkPathChanged` in `ChatStore.swift`.
3. Doze and App Standby: a connection cannot be held in the background without
   a foreground service; push wake ups (4.3) start a short service that reconnects,
   drains and sleeps.
4. With the Rust relay client of stage 1 the app does not need the SOCKS5
   socket at all. Until then Kotlin has to open the Unix socket (`LocalSocket`).
5. `docs/ARTI-BINARY-PROVENANCE.md` covers the iOS Arti build. The Android build
   adds NDK 29.0.14206865 and the `libsignal` and Arti sources already pinned by
   `Cargo.lock`; its provenance note belongs next to that file.

### 4.5 SQLCipher

Decided and built in stage 3 (3.6): the database lives in Rust (`pizzini-storage`), compiled from the same pinned SQLCipher
amalgamation the iOS app vendors, no prebuilt AAR, so F-Droid and the reproducibility check see source. The key is the raw 32 byte
Argon2id output of 4.1, passed to `sqlite3_key_v2` as `x'<64 hex>'`, never a passphrase string.

### 4.6 What Rust cannot wipe

UniFFI copies every `Vec<u8>` result into a `RustBuffer` that is freed, not
wiped, once Kotlin has read it, and the Kotlin `ByteArray` lives on a garbage
collected heap that may move it. The crate zeroizes what it owns (passphrase
inputs, snapshot and plaintext inputs it takes by value), as crypto-core does,
but it cannot do more. Rules for the Kotlin side:

1. Keep secrets in `ByteArray`, never in `String`; `fill(0)` them as soon as the
   next call has consumed them.
2. Prefer APIs where the secret never crosses: the identity key pair is only needed
   to rebuild a store, the store itself stays in Rust. The wrapped DB key flow of
   4.1 hands the seed to `argon2id_derive` and the result to SQLCipher, once.
3. In stage 1 the client core owns the store, so the identity key pair stops
   crossing the boundary at all.
4. A heap dump of the process is out of scope on a device that is not rooted;
   state this limit in the threat model rather than implying more.

## 5. Reproducible build, F-Droid and Google Play

### 5.1 What has to be deterministic

1. Rust: pinned toolchain (`rust-toolchain.toml`, 1.95.0), `--locked`, vendored
   crates (`cargo vendor`, offline build) with the git dependency on libsignal
   included, `--remap-path-prefix` for the checkout, the target directory, the
   Cargo home and the sysroot, `-ffile-prefix-map` for C code (ring and SQLite
   compile C). `android/build-rust.sh` does all of this for the Android targets.
   Measured: without the path mapping two builds in two target directories differ
   (the build script output directory of libsignal's generated sources is embedded
   in the library); with it, three builds in three places were bit identical (5.4).
2. NDK: pinned `29.0.14206865`, the same clang on every host (`darwin-x86_64`
   universal binary on macOS, `linux-x86_64` on Linux). A Linux and a macOS build
   of the same commit may still differ; the reference build for verification should
   be a container with a fixed image digest, like the relay build in
   `scripts/build-relay-release.sh`.
3. Gradle and AGP: pinned in the wrapper and the version catalog; AGP's APK and
   AAB output is reproducible when inputs are, provided timestamps in the zip are
   normalized (AGP does this) and the Kotlin and R8 versions are pinned.
4. Dependencies: generate `gradle/verification-metadata.xml` with
   `./gradlew --write-verification-metadata sha256 :core:assembleRelease`, commit
   it, and keep `--dependency-verification=strict`. Pin the JNA AAR the same way.
5. UniFFI: the generated Kotlin is produced by the pinned bindgen from the
   metadata inside the built library, so it is a function of the commit.

### 5.2 F-Droid

F-Droid builds from source on its own servers from a recipe in `fdroiddata`. For
this project that means: a recipe that checks out the tag, runs `cargo vendor`
(or uses a vendored tree committed to a release branch), installs the pinned NDK
through the recipe's `ndk:` field (check that 29.0.14206865 is offered, else
pin an earlier NDK and re-measure), and builds flavor `fdroid`. If the build is
reproducible, F-Droid can publish the APK signed with the project's own key,
which is the strongest result: users get the developer signature and a build
anyone could redo. Things to verify against F-Droid's scanner before the first
submission: the JNA AAR and any other prebuilt binary, `antifeatures` for the
optional support purchases (none in the `fdroid` flavor), and that no Google
Play Services class is in the `fdroid` flavor.

### 5.3 Google Play and Play App Signing

Play App Signing is mandatory for new apps: the project uploads an AAB signed with
an upload key, Google re-signs the APKs it serves with an app signing key it
holds. Consequences for reproducibility:

1. The APK a Play user gets is never byte identical to a developer build, because
   the signature differs and Google generates split APKs. Whole APK comparison is
   therefore not the verification story on Play.
2. What can be compared is content: the native libraries and the DEX. Native
   libraries are copied unchanged from the AAB, so the SHA-256 of
   `lib/arm64-v8a/libpizzini_ffi.so` in the installed split must equal the value
   published for the release. Dex may be re-optimized by Play; compare classes by
   the AAB the project built, not by the installed split.
3. Publish per release: the SHA-256 of every `.so`, of `classes.dex` of the AAB, the
   tag, and the Play app signing certificate fingerprint, next to
   `SOURCE-MANIFEST.txt` and in the transparency log style of the relay releases.
   `docs/VERIFYING.md` gets an Android section with the exact commands
   (`bundletool build-apks --connected-device`, `unzip -p`, `sha256sum`).
4. The recommended story to users: F-Droid for full reproducibility with the
   developer signature, Play for convenience with content level verification.

### 5.4 Reproducibility check run for this change

The same release build (`android/build-rust.sh --release`, arm64-v8a, no Arti)
was run three times on one machine: in the checkout with one Cargo target
directory, again with a second target directory, and a third time in a copy of the
checkout at a different path with a third target directory. All three produced
the same SHA-256 for `libpizzini_ffi.so`
(aa96242a4a5e5881fd14e4332c95da99716adba14c28fe69479c0ef6651f38ac). Before the
path mapping was added to `build-rust.sh`, a second target directory gave a
different hash (the output directory of libsignal's generated sources is
embedded in the library), so the mapping is needed and is what makes the result
hold.

What this does not show: identical output on another machine, another operating
system, or with Arti enabled (not run). That is what the `android-reproducible`
job in section 7 and a container based reference build are for.

## 6. Open items and risks

1. Everything on a device. Nothing here has run on an Android device or emulator
   yet. First check: instrumented test on the `android-35` emulator image that
   loads `libpizzini_ffi.so` and runs the Kotlin tests on device; then Arti
   bootstrap on device.
2. Conformance for the transparency log rule in three languages (shell, Swift,
   Rust): add a shared fixture directory and a test per implementation.
3. Gradle dependency verification metadata is not committed yet (5.1 item 4).
4. UniFFI 0.32.2 pinned; 0.33.0 is newer. Move after it has aged and after
   checking the changelog for generated code changes. The pin lives in two
   `Cargo.toml` files and `build-rust.sh` checks they agree.
5. AGP 9.5.1 with built in Kotlin is new; if the Compose plugin or a library
   lags, the fallback is AGP 8.13 with the Kotlin plugin.
6. `panic = "abort"` and a long lived Tor client (3.3 item 2).
7. JNA and R8: done 2026-12-08. The app's release builds with R8 and resource
   shrinking (`app/proguard-rules.pro`, `core/consumer-rules.pro`; `-Pr8=false`
   switches it off to narrow down a problem). DEX 42.7 MB to 4.1 MB. Run with
   the minified release on API 35 emulators: account, Tor to the three relays,
   pairing by pasted card, messages both ways, backup and restore, linking a
   device and the transfer to a new phone (two emulators on one Wi-Fi through
   `-wifi-server-port`/`-wifi-client-port`, the QR shown to the virtual scene
   camera as a poster), and the push wake-up through ntfy 1.25.2 from F-Droid
   with ntfy.sh (relay, distributor, PushReceiver, WakeSyncService, the message
   in the chat without opening the app).
8. Secrets in the JVM heap (4.6) are a property of the design, not a bug to fix.
9. The effort table is an estimate. The two least certain lines are the storage
   migration of existing iOS installs and the Android release review.
10. The iOS app has not been touched and does not use `pizzini-ffi`. Moving it is
    stage 1 of 3.2, not this change.

## 7. CI

`.github/workflows/android.yml` (added 2026-12-02). Public repository rules: GitHub's Linux runners only, no
secrets, no `pull_request_target`, read-only token, actions pinned by commit SHA. Job `android-core` validates the
Gradle wrapper, builds the Rust library for both Android targets, runs the Kotlin tests and builds the release AAR
with `--dependency-verification=strict` against `android/gradle/verification-metadata.xml`. That file was generated
on a Mac; the one platform-specific artifact, `aapt2`, also carries the checksum of its Linux jar, fetched from
dl.google.com (the macOS jar from the same place matches the checksum Gradle recorded). Job `android-reproducible`
builds the native library twice, in two checkouts and two target directories, and fails when the hashes differ.
`cargo audit` stays in `ci.yml`. An instrumented test job on an emulator can follow once there is an app to run
(nested virtualization is available on `ubuntu-24.04` runners through KVM).
