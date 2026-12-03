# Pizzini for Android: the app (module `android/app`)

Status: stage 2 features (2026-12-03). Chats with an iPhone running Pizzini over Tor (Arti in process) to the three production
relays: text, replies, edits, delete for everyone, reactions, read receipts, groups, files and photos. Built on the shared Rust
client core through UniFFI (docs/ANDROID.md, stages 0 to 2). Push through UnifiedPush (no Google services) is in; voice notes, linked devices and backup are not in this version.

## What the app does

1. Onboarding: what Pizzini is, then one button that makes the identity (`PizziniStore.create`) and saves it. No phone number,
   no account.
2. Own contact card as QR code and as copyable text (`contact_card_encode`). QR drawing and decoding with ZXing core
   (Apache-2.0, pure Java). Scanning uses CameraX and the luminance plane of each frame; there is no Google Play Services and
   no ML Kit in the app, so it runs on F-Droid and on phones without Google. A card can also be pasted.
3. Chat list and 1:1 chat: send text, receive, delivery state (sending, relayed, delivered, failed), rows for "secure session
   established" and "renewed". The ACK of a received message leaves only after the message was written to disk
   (`PizziniEngine.onReceived`: `flush()`, then `confirmReceived`). Safety number and rename per contact.
4. Message actions, in 1:1 chats and in groups (a long press on a bubble opens a secure menu): reply (a quote above the text,
   marked "edited" when the quoted message changed after the reply), edit (own text, 48 hours), delete for everyone (a
   tombstone row, an attached file is erased), reactions (the quick row and "More emoji": the same 38 emoji as `QuickReactions`
   on iOS, `ReactionEmoji`). The rules (what may be changed, the order of an action that arrives before its target, the tombstone
   ledger) are the core's; the app hides menu entries (`RowMapping`) and shows what the core refused. An action that arrives from
   an iPhone is applied to the row, not only acknowledged.
5. Read receipts: the global switch in Settings (off by default) and a choice per contact (default, on, off) in the contact info,
   as in `ChatView.swift`. A read mark under the last own message shows only when receipts are on for the chat; in a group it
   shows when every member's receipt covers the message.
6. Groups: create (choose contacts; the rules of `NewGroupSheet.swift`: a name, at least one contact, at most 50 members with
   the creator), invitations ("Join group" and "Decline"; a revoked invitation says so), the group chat with the name of each
   sender, group settings (members with admin and "waiting for keys" marks, rename, add member, promote, demote, remove, rotate my
   sender key, resend my key, leave group) under the rules of `GroupSettingsView.swift`: an admin acts on the others, the last
   admin cannot be removed or demoted. A removed member is not told (the core sends the operation to the members that remain, as
   on iOS): her copy keeps listing the group, nothing reaches her and her messages are not taken. System lines of the core
   ("... was added to this group", integrity warnings) show in the language of the phone when iOS has the same sentence
   (`SystemTexts`), otherwise as the core wrote them (English).
7. Files and photos, in 1:1 chats and groups: the attach button offers "Photo or video" and "File" through the system file
   picker (`ActivityResultContracts.OpenDocument`: no storage permission, only the one picked file is readable). The file is read
   with the size limit of the protocol (`attachment_max_bytes`, 64 MiB), its name goes through the sanitizer of the core, types
   that run when tapped are refused (`attachment_blocked_at_send`), and images and videos are cleaned of metadata before they leave
   (next section). A file with a warning (documents: hidden author info; executables) or with removed metadata asks once before
   it is sent. Received files are written sealed (`att-<row id>.blob`) before the transfer is acknowledged; images show a
   thumbnail (decoded from the sealed file when on screen, at most 16 MB and 512 px, kept in memory only). **Nothing opens a file
   by itself**: a tap opens a secure dialog (name, size, warning) whose one action is "Save a copy", which writes the decrypted
   bytes to a place the user picks with the system file picker (`CreateDocument`). There is no FileProvider and no component that
   hands a file to another app; a test fails when the manifest declares a provider or receiver.
8. Relays: the three bundled production relays (`trusted_relays()`, same onions as `RelayRegistry.swift`). The relay attestation
   screen shows each relay's STATUS answer and whether its `binary_sha256` is in the operator signed transparency log. The
   log and the two operator public keys are copied from the repository root into the APK at build time; every entry must verify
   with BOTH the Ed25519 and the SLH-DSA signature (`transparency_verify_entry`, the rule of `TransparencyLog.swift`). The log is
   not fetched at run time (the app opens no socket of its own), so a relay that runs a build newer than the app's log shows as
   "not in any signed log entry" until the app is updated. That errs towards distrust.
9. Stay reachable (Settings): an opt in foreground service keeps Tor and the relay links up while the app is closed.
10. Push notifications (Settings, [section below](#push-unifiedpush)): wake-ups through a UnifiedPush distributor app.

## Push (UnifiedPush)

The relays send a constant, content free wake-up to the HTTPS endpoint a device registered (docs/PROTOCOL.md 7.10a, 10.1). The
app is the connector side of the UnifiedPush Android protocol (spec AND_3: broadcasts, token per registration); the distributor app
(ntfy, NextPush, Sunup, ...) is a separate app, and the app itself never talks to a push server.

**Why an own implementation and not `org.unifiedpush.android:connector` 3.3.6** (Apache 2.0, codeberg.org/UnifiedPush/android-connector, published
to Maven Central by the UnifiedPush organisation): its POM pulls `com.google.crypto.tink:tink` (and protobuf) at runtime for RFC 8291 payload
decryption, which this app does not use (the wake-up body is a constant and is never read). A Google group id in the tree is rejected
by the build policy, and it would grow the strictly verified, reproducible build. The protocol part used here is five intents
(`push/UnifiedPushProtocol.kt`). Cost: protocol changes of the spec have to be followed by hand.

| Piece | Where | What |
|---|---|---|
| State machine | `push/PushController.kt` | no distributor, one (auto chosen), several (the user chooses), endpoint change, switch of distributor, UNREGISTERED, REGISTRATION_FAILED (new token on retry), uninstalled distributor. Pure Kotlin; `DistributorBus` (Android intents), `PushStore` (sealed storage), `PushSink` (engine) are its seams. |
| State | `push/PushState.kt` | one sealed blob `push`: enabled, distributor package, token, endpoint, "relays still have to forget" flag. `toString` never prints token or endpoint. |
| Intents | `push/AndroidDistributorBus.kt`, `push/PushReceiver.kt`, `push/RaiseToForegroundService.kt` | discovery by `queryBroadcastReceivers` for `...distributor.REGISTER` (manifest `queries`); explicit intents only; REGISTER carries the token, on Android 14+ the share-identity broadcast option, before that a dummy PendingIntent, and the AND_2 extras. |
| Relays | `engine/PushRegistrar.kt`, UniFFI `PizziniMessenger.register_push_unified` / `deregister_push` | REGISTER_PUSH kind 3 on every relay link when an endpoint exists (the core caches it per link and re-sends it after every reconnect; the registrar sends it again whenever the first relay comes online), DEREGISTER_PUSH when the user opts out or the distributor unregisters us, repeated until a relay link took it (survives a restart through the sealed flag). |
| Wake-up | `service/WakeSync.kt`, `service/WakeSyncService.kt`, `AppGraph.runWakeSync` | MESSAGE with our token starts a short foreground service (`specialUse`): Tor and links up (a lease in `AppGraph`), at most 75 s to get a relay link, then it stays until 8 s without a message, 110 s in all; before it releases the engine it waits (10 s at most) until every received message is persisted and acknowledged (`PizziniEngine.settleAcks`). Then the content free notification. A second wake-up during a sync causes one more pass, never two at once. |
| Notification | `service/Notifications.kt` | the only place that builds one: title "New message", channel "Messages", visibility secret, no sender, no text, no conversation. Posted when a message arrived, and when no relay could be reached in time (the wake-up itself says a message waits); not posted when the app connected and found nothing. If Android refuses the foreground service start, the same notification is posted without a sync. There is no "show nothing" switch in this app; the user can turn the channel off in Android. |

What the settings text says: the distributor learns that a wake-up arrived, when, and the address of the relay that sent it; never
sender, content or size. Without a distributor the app only receives while it is open or Stay reachable is on. The UnifiedPush
address is plain text, not a link.

Security notes: the endpoint is a capability (whoever holds it can make the distributor ring this phone, and learns when). It exists
only in the sealed `push` blob and in memory; it is sent only as REGISTER_PUSH over Tor, in no log, no exception message and no
UI text. Every broadcast of the (exported) receiver must carry the 128 bit token of the current registration (constant time compare)
and, on Android 14+, come from the chosen distributor's package; the body of a MESSAGE is never read. The old token stops working
at once on a switch of distributor. The relay refuses private and non-HTTPS endpoints itself (SSRF guard, PROTOCOL 10.1); the app
only pre-checks scheme, length and characters.

## Metadata stripping (`media/MetadataStripper.kt`)

Done on the bytes: no pixel is decoded or re-encoded, and a file that does not add up is refused, never sent unchanged.

| Format | Removed | Kept |
|---|---|---|
| JPEG | EXIF (GPS, make, model, serial, maker note, thumbnail), XMP, Photoshop and IPTC, comments, every other APPn, multi picture data, anything after the end of image (motion photo videos) | JFIF, ICC profile, Adobe marker, and a NEW 26 byte EXIF block that holds only the orientation (iOS keeps the orientation too) |
| PNG | tEXt, zTXt, iTXt (XMP), tIME, eXIf, every chunk that is not a rendering chunk | IHDR, PLTE, IDAT, IEND, tRNS, gAMA, cHRM, sRGB, iCCP, sBIT, bKGD, pHYs, the APNG chunks, a minimal eXIf with the orientation |
| WebP | EXIF, XMP, and the VP8X flags that announced them | VP8, VP8L, ALPH, ANIM, ANMF, ICCP, a minimal EXIF with the orientation |
| GIF | comment, plain text and every application block except the loop count | frames, delay (graphic control), NETSCAPE2.0 loop count |
| HEIF, AVIF | Exif, XMP (`mime`) and `uri ` items are overwritten with zeros IN PLACE and retyped `free`; top level `uuid`, `xml `, `udta` boxes likewise. No box changes its size and no offset moves | everything else: the picture is byte for byte the same |
| MP4, MOV | `udta`, `meta`, `uuid` and `xml ` boxes (where `©xyz` location atoms live), same in place treatment | tracks, timing |

A recognised container is cleaned whatever its file name says. A name that says image or video (jpg, png, webp, heic, gif, tiff, bmp,
mp4, mov ...) over bytes that cannot be cleaned (TIFF, BMP, a damaged file) is refused. Text, archives, documents and audio pass
through; documents carry the warning of their tier. **Not done on Android:** PDF document info (iOS clears it with PDFKit),
Office files, audio tags (ID3), voice notes. The sensor noise pattern of a camera stays in the pixels, as on iOS (the app says so).

Test corpus (`MetadataStripperTest`, `ImageFixtures`; generated in the test, nothing is checked in): a real JPEG and PNG from the
JVM encoders and a real 1x1 lossless WebP, each wrapped with GPS (48 51' 29.6" N, 2 17' 40.2" E as the three EXIF rationals), make,
model, serial number, maker note, software, an embedded thumbnail, XMP with GPS and an e-mail address, a Photoshop block, a comment
and (JPEG) motion photo bytes behind the picture; a GIF with comment and XMP blocks; a HEIF and an MP4 built box by box. The HEIF
carries no HEVC bitstream: its image item is opaque bytes, because the test needs the structure of a HEIC, not a codec (a HEIF
made by a phone camera was not available to the test and is the one gap in "real files"; the zeroing works on the item
table, which is what iOS and Android cameras write). The assertions: the corpus itself holds every secret (so "clean" proves
something), the output holds none of them (strings, and the two GPS blocks byte for byte), JPEG and PNG decode to the same pixels,
the orientation survives and nothing else of EXIF does, the WebP image chunk is byte identical and its RIFF size and flags are
right, the HEIF has the same size and untouched image bytes (also with the XMP in an `idat` box), stripping twice changes
nothing, and about 4,000 damaged variants (every third cut of every file, 600 random byte changes per file) give either a
deterministic result or `StripException`, never another exception.

## Persistence (interim until stage 3)

The Rust messenger keeps contacts, rows, groups and the ledger in memory. The host writes them through the calls of
`ffi-uniffi/src/persist.rs` (opaque, versioned blobs with bounds checked decoders) into the sealed storage:

| What | Blob | Written |
|---|---|---|
| libsignal state | `snapshot.blob` | before any ciphertext that advanced a ratchet leaves, and before the event of a received message (`StatePersister`) |
| contacts, chains, read receipt mode | `contacts.blob` | every `StateChanged`, and before an ACK |
| groups (`export_group`) | `state-groups.blob` | same |
| ledger (`export_ledger`) | `state-ledger.blob` | same |
| rows of one conversation (`export_rows`) | `state-rows-<sha256 of the scope>.blob` | when that conversation changed, and before an ACK |
| delivery states of own messages, file names, session lines, texts waiting for a chain, group read marks, the global receipt switch | `state-engine.blob` | every change |
| one file | `att-<row id>.blob` | when it completes (received) or is sent, before the ACK of its last chunk |

`PizziniEngine.flush()` writes only what changed (a SHA-256 of the last bytes per blob) and throws when the disk refuses; the ACK
of a received message is sent only when it returned. On start the engine imports contact states, groups, the ledger and every
conversation into the messenger BEFORE it connects, so the history is readable while Tor is down. `stop()` disconnects, waits until
the core has delivered no event for 150 ms (an event in flight can carry a sender key or a group operation; without the wait a
restart right after a membership change lost a sender key in testing) and then writes everything. After a restore of OLD
state, `renewGroupChains()` calls `invalidate_restored_chains` and mints a new own chain in every group (tested).

Group operations and keys travel on the token chain of each member and are not retried by the core, so the engine waits (up to 20 s)
for the chains of the people concerned before it creates a group, invites, accepts or changes a group (without it a group
created right after pairing sometimes lost its invitation in testing).

After a restart the outbox of the core is empty: own messages that were not confirmed show as "expired before reaching them",
and so do texts that waited for a token chain. The own row of a text is created by the core after the frame was written; a
crash between the two leaves a sent message without a row at the sender.

## Known limits (also in the app)

* A hard kill (not `stop()`) between a ratchet snapshot and the next flush can leave the group state a few milliseconds older than
  the snapshot: a sender key that arrived in that window is unknown to the group state, and that member's messages show as
  undecryptable until the member uses "Resend my key". This is risk (a) of docs/ANDROID.md 3.5, narrowed and not closed.
* The chat logs of the first version (`chat-*.log`) are not read any more and not converted; the files stay until Reset identity.
* Push needs a UnifiedPush distributor app and a relay build that lists UnifiedPush (all three production relays since 2026-12-03).
  Without a distributor, messages arrive while the app is open or Stay reachable is on; in between they wait on the relays until
  they expire. Wake-ups are best effort: the distributor, the push server behind it and Android's background limits all sit between.
* A push wake-up that arrives while the phone has not been unlocked since a restart finds the Keystore closed: it is dropped (the
  token cannot be checked), the next one after unlock works.
* The relay's wake-up is not RFC 8291 encrypted although the UnifiedPush spec says messages are. Distributors forward the body
  as it is (ntfy does); a distributor that rejects unencrypted bodies would never deliver. Not tested against every distributor.
* Delivery states of files and group messages come from the outbox of the core and are unknown after a restart (shown as sent).
* Group messages show one rolled up state (the worst leg); receivers do not acknowledge group traffic, so it ends as "sent".
* Tested against the Rust core and a loopback relay (and the production relays in the earlier version); not yet tested against a real
  iPhone in this change. The new screens (chat bubbles, menus, group screens) were built and checked through their view models,
  the engine and the row mapping; they were not clicked through on a device.
* Android 15 limits a foreground service of type `dataSync`; Stay reachable uses `specialUse`, which Google Play asks to be
  justified. For F-Droid and sideloading this is no issue.

## Security posture

| Item | What is done |
|---|---|
| Storage | `SealedFileStorage`: AES-256-GCM blobs (`javax.crypto`, no prebuilt crypto library, no SQLCipher), random 32 byte database key, wrapped by an AES-GCM key in the Android Keystore (StrongBox when present, else TEE; `setUnlockedDeviceRequired(true)` where the platform accepts it). Settings shows the level the key landed in and flags software only keys (the emulator is one). Each sealed unit carries its file name as associated data: a blob moved to another name, or changed, fails to open (also an attachment passed off as a state blob). Received and sent files are sealed the same way. Writes are synced before the call returns. Not covered: deleting a file or restoring an old copy of one (rollback); stage 3 is where that is solved. |
| Replaceable | everything goes through `AppStorage` (one interface), stage 3 replaces the implementation |
| Backup | `allowBackup=false`, `dataExtractionRules` and `fullBackupContent` exclude every domain; tested |
| Screens | `FLAG_SECURE` on the activity, on every dialog (`SecureAlertDialog`, `SecureDialog`, `SecureMenuDialog`; no other dialog or popup is allowed by a test, there are no pop up menus), `setRecentsScreenshotEnabled(false)`, content sensitivity on API 35. `adb screencap` of the running app is black (checked). |
| Files | picked through the system file picker only (no storage permission); cleaned before sending ([metadata stripping](#metadata-stripping-mediametadatastripperkt)); stored sealed; never opened by the app, only saved where the user says; no FileProvider, no receiver |
| Network | `INTERNET` is used by Arti inside the native library only. `NoDirectNetworkTest` fails when app code references a socket, URL, HTTP, WebView, Firebase, Play Services or ML Kit API, a networking library is declared, cleartext is allowed, or the permission list grows. The instrumented Tor test installs a `SocketImplFactory` that counts `java.net.Socket` creations and asserts zero. `cleartextTrafficPermitted=false`. |
| Telemetry | none: no analytics, no crash reporter, no Google services |
| Keyboard, clipboard | message field asks the keyboard not to learn (`IME_FLAG_NO_PERSONALIZED_LEARNING`); copied card text is marked sensitive (API 33) |
| Notifications | content free "New message", visibility secret, built in one place (`Notifications.kt`); after a push wake-up or while Stay reachable is on |
| Exported components | exactly two besides the launcher activity: `PushReceiver` (every intent needs the secret token) and the empty `RaiseToForegroundService`; `NoDirectNetworkTest` asserts it |
| Secrets in memory | the JVM heap cannot be wiped (docs/ANDROID.md 4.6); a heap dump of a running, rooted device is out of scope |

## Layout

```
android/app/
  build.gradle.kts            applicationId com.bytepotato.pizzini, namespace app.pizzini.android, minSdk 29, compileSdk 37
  localization/keys.json      which iOS strings the app uses, and the NEW ones
  src/main/kotlin/app/pizzini/android/
    AppGraph.kt               start phases, one place that decides when Tor and the links run
    engine/                   PizziniEngine (messenger + storage rules), RowMapping (rows of the core to screen rows, pure),
                              EngineState (the engine's own bookkeeping blob), TorRuntime (Arti), Messaging (what the UI sees)
    media/                    MetadataStripper (images, video containers), AttachmentPrep (limits, names, warnings, strip)
    storage/                  AppStorage, SealedFileStorage
    security/                 Sealer, KeyWrapper (Android Keystore)
    trust/                    TransparencyLog
    qr/                       QrCodes (ZXing)
    service/                  ReachabilityService (Stay reachable), WakeSyncService + WakeSync (push wake-up), Notifications
    push/                     UnifiedPush connector: protocol, state machine, receiver
    ui/                       Compose screens (chat, groups, settings), view models, secure dialogs, theme (monochrome like iOS)
  src/test/                   JVM tests, including real pizzini-relay processes on loopback
  src/androidTest/            emulator tests: Keystore, window flags, Tor, production relays
```

## Additions to the Rust side for this app

Stage stays "the shared core owns the rules"; the additions are the seams a host needs (each listed here):

* `ContactStateRecord`, `PizziniMessenger.contact_states()` and `import_contact_state()` (first version): the chain of delivery
  tokens and the contact stamps, so a restart needs no new bundle exchange. `ContactStateRecord` carries the display name and the
  read receipt mode.
* `ffi-uniffi/src/persist.rs` (new, 4 Rust tests: round trips, every cut of a blob, hostile counts, flipped bytes): the codecs
  behind `export_rows`/`import_rows`, `export_group`/`import_group`, `export_ledger`/`import_ledger`.
* `PizziniMessenger`: `invalidate_restored_chains()`, `set_read_receipts_mode()`, `group_row_status()` (rolled up state and
  "read by all" of a group message), `attachment_delivery()` (state of a file sent to one contact).
* Records: `RowRecord.group_message_id` and `edited_at`, `GroupMemberRecord.added_by`, `GroupRecord.created_at`.
* Stateless: `attachment_sanitize_filename`, `attachment_tier`, `attachment_blocked_at_send`, `attachment_is_desktop_executable`,
  `attachment_max_bytes` (the Swift and Rust rules, one implementation).
* `PizziniMessenger.register_push_unified(endpoint)` and `deregister_push()` (push, REGISTER_PUSH kind 3 and DEREGISTER_PUSH on every relay link; wrap the client core calls that already existed).
* `client-core`: `Messenger::group_message_status()` and `Messenger::attachment_status()`, read only views of the outbox.

## Strings

`tools/localization/android-strings.mjs` turns `pizzini/Localization/<code>.json` into `values*/strings.xml` for all 24
languages, for exactly the keys in `android/app/localization/keys.json`. Resource name = slug of the key plus six hex digits of its
SHA-256; `%@` becomes `%1$s`, `%lld` and `%u` become `%1$d`; plural objects become `<plurals>`; output is sorted and
byte-stable. `--check` (CI) fails when a committed file is stale, `--selftest` checks the generator, `--index` lists
name and key. Strings that are new on Android are listed under `"new"` in `keys.json` with a translator comment; until
`android/app/localization/new/<code>.json` exists for a language, Android shows English for them. This change uses 91 more
iOS strings unchanged (`existing`: 111 to 202) and adds four new ones (read receipts explanation, "Couldn't create the group.",
"Save a copy", "Couldn't save this file."). The push section adds twelve more new ones and uses "Try again" from iOS.

## Build and test

```bash
export JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home
export ANDROID_HOME=/opt/homebrew/share/android-commandlinetools
cd android
./gradlew :core:test :app:testDebugUnitTest          # JVM: storage, QR, stripper, view models, engine against a loopback relay
./gradlew :app:assembleRelease                       # unsigned release APK (no signing config; never commit a key)
./gradlew -PrustProfile=release :app:assembleDebug :app:assembleDebugAndroidTest   # for the emulator (small libraries)
```

Emulator (headless, always kill it afterwards):

```bash
avdmanager create avd -n pizzini35 -k "system-images;android-35;google_apis;arm64-v8a" -d pixel_6
emulator -avd pizzini35 -no-window -no-audio -no-snapshot &
adb install -r -t app/build/outputs/apk/debug/app-debug.apk app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb shell am instrument -w -e class app.pizzini.android.TorRelayTest com.bytepotato.pizzini.test/androidx.test.runner.AndroidJUnitRunner
adb emu kill
```

Dependency verification is strict (`android/gradle/verification-metadata.xml`). Regenerate from an empty cache:

```bash
G=$(mktemp -d); GRADLE_USER_HOME=$G ./gradlew --no-daemon --write-verification-metadata sha256 \
  :core:test :app:testDebugUnitTest :core:assembleRelease :app:assembleRelease :app:assembleDebug :app:assembleDebugAndroidTest
```

then add the Linux jar checksum of each `aapt2` version (dl.google.com/dl/android/maven2) and verify with
`--dependency-verification=strict` and a second empty cache.

## Dependencies added (all pinned exactly, all from Maven Central or Google's Maven)

* `com.google.zxing:core` 3.5.4 (2025-11-11): publisher ZXing project, repository github.com/zxing/zxing, tag `zxing-3.5.4` exists, the
  jar is PGP signed on Maven Central, Apache-2.0, pure Java.
* AndroidX (Google): activity-compose 1.13.0, compose foundation, ui 1.12.1, material3 1.4.0, lifecycle 2.11.0, CameraX 1.6.2;
  test: runner 1.7.0, ext-junit 1.3.0.
* Kotlin 2.4.21 (JetBrains) and its Compose compiler plugin; kotlinx-coroutines-test 1.10.2.

Nothing was added for the stage 2 features: the metadata stripper is plain Kotlin on the bytes, the pickers are
`androidx.activity` contracts the app already used, the thumbnails use the platform decoder. `verification-metadata.xml` is unchanged.
Not added: SQLCipher, any HTTP client, any Google Play Services or Firebase artifact, any image library.

## Measured

2026-12-03, MacBook, JVM tests against real `pizzini-relay` processes on loopback:

* JVM: 125 tests (`:core` 37 with 1 skipped, `:app` 88; the app had 47), all green. New: `MetadataStripperTest` 11,
  `AttachmentPrepTest` 7, `RowMappingTest` 8, `EngineStateTest` 5, `ViewModelsTest` +8 (12), `SealedFileStorageTest` rewritten for state blobs and sealed files (12; the chat log tests went with the logs), and the engine
  test is 9 tests now (first contact and restart; reply, edit, reaction and delete between two engines with a restart of both and a
  byte for byte comparison of rows and ledger; read receipts per contact and global; a three member group with a removal, a restart
  of Carol before she answers and of Bob and Alice afterwards, and a rename; renewing group chains; photo, a 150 KB file in three
  chunks and a group file with delete for everyone; a bad blob and unconfirmed state at start; the two refusals).
* Timing sensitive tests: `PizziniEngineTest` was run 10 times in a row after the last fix, 10 of 10 green (9 tests each). Before
  that fix 2 of 3 runs failed once each, and both were real: a reaction that reached the sender before its own row existed (the
  core ignores a reaction without a target; the test now waits for the row) and a file or reply sent right after pairing before the
  token chain was installed (the engine now waits up to 8 s for the chain, as it does for group operations).
* `cargo test --workspace`: 373 passed, 0 failed (356 before the stage 2 work, 369 with it, 4 new here).
* Reproducibility: `:app:assembleRelease` in two copies of the working tree at different paths with two Cargo target directories,
  strict dependency verification: both unsigned APKs 65,653,762 bytes, SHA-256
  48127a48365a8a2a809e605773e930b4aaab095c6c8d848c8a320f6f8c793846 (same machine only; CI repeats it on Linux).
* Emulator (`android-35 google_apis arm64-v8a`, headless, killed afterwards): the debug app installs, onboarding, home with relays
  online through Tor, Settings with the read receipts switch, a contact added by pasting a card, the chat with its attach menu
  (Photo or video, File), New group, a created group with its settings (members with the waiting for keys mark, rename dialog,
  rotate key, leave dialog), and the group still there after `am force-stop` and a restart. Read through `uiautomator dump`
  (screenshots are black: `FLAG_SECURE`). No crash in the log. Two phones talking to each other were not run.
* Earlier measurements of the first version (2026-12-02, same emulator): Tor bootstrap to 100 percent 4.1 s, first production relay
  connected 2.0 s later; two engines through the production relays over Tor: first contact 1.6 s, text 0.7 s, delivery 1.1 s.

## Open risks

* Not run against an iPhone yet; the wire behavior is that of the Rust core, which replays the Swift golden vectors (stage 2: groups,
  actions and attachments included).
* The Keystore on the emulator is software only; StrongBox and TEE paths are untested on hardware.
* R8 is off (JNA and UniFFI keep rules untested in a minified build), so the APK is large.
* The platform decoder (`BitmapFactory`) reads the thumbnails of files from other people; a bug in it is a bug in Android. The
  limits (16 MB, 100 megapixels, 512 px) are the app's part.
* The stripper's HEIF path is tested on a built structure, not on files of a real camera; AVIF is treated like HEIF by the same
  rule and was not tested separately. Video containers other than MP4/MOV, and all audio, pass through.
* Process death while a token chain advanced but before `StateChanged` was written would reuse token indexes; the window is
  milliseconds, but what the relay does with a reused index (and whether a chain refresh then repairs it) was not tested.
* Tor and the links stop when the app leaves the screen and Stay reachable is off; there is no Doze handling beyond the foreground service.
* The push path was tested with fakes (state machine, registrar, wake-up sync on virtual time) and by the manifest test; it was not run against a real distributor app or an emulator, and no engine test registered with a loopback relay (the relay accepts only public HTTPS endpoints outside its own tests).
* `compileSdk 37` is required by the current AndroidX releases; CI installs `platforms;android-37.0`.
