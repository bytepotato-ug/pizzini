# Pizzini for Android: the app (module `android/app`)

Status: stage 2 features on the stage 3 database (2026-12-03). Chats with an iPhone running Pizzini over Tor (Arti in process) to the three production
relays: text, replies, edits, delete for everyone, reactions, read receipts, groups, files and photos. Built on the shared Rust
client core through UniFFI (docs/ANDROID.md, stages 0 to 2). Push through UnifiedPush (no Google services) is in, and so are voice notes (since 2026-12-12, section "Voice notes"); linked devices, encrypted backup and device transfer are (section "Moving an account"). Data lives in the
SQLCipher database of the Rust core (the same file format as the iOS app); installs of the earlier releases are moved into it once.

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

## Voice notes (since 2026-12-12)

A voice note is an ordinary attachment (docs/PROTOCOL.md 12.4): `voice-note.caf`, `audio/opus`, Opus in a Core Audio Format
file, 16 kHz mono, about 24 kbit/s, 20 ms packets, at most five minutes. Android records and plays it with the platform Opus
codec (`c2.android.opus.encoder` and `.decoder`, present on every Android 10+ device, minSdk is 29); there is no library and no
native code of our own for it. The CAF container is written and read in Kotlin (`voice/CafAudio.kt`).

| Piece | Where | What |
|---|---|---|
| Container | `voice/CafAudio.kt` | Bounds-checked reader and filter, rule for rule `CAFAudio.swift` (only `desc`, `chan`, `kuki`, `pakt`, `data` survive; duration from `desc` and `pakt`; a note is playable only when the header says Opus, one or two channels, at most 305 s, and the data chunk is at most `ceil(duration) * 8000 + 16384` bytes). Writer in Apple's layout, including Apple's 28 byte Opus `kuki` and the packet table with priming frames. |
| Codec | `voice/OpusCodec.kt` | `AudioRecord` (voice communication source) into the Opus encoder, packets kept in memory; the CAF is built from them. Decoding builds `csd-0` (OpusHead), `csd-1` (pre-skip) and `csd-2` (80 ms pre-roll) from the CAF header and plays through `AudioTrack` (media usage, speech). |
| Rules | `voice/VoiceNoteMachine.kt` | `VoiceNoteMachine.swift` ported: press and hold, slide left 80 dp to cancel, shorter than 1 s is discarded with a hint, the five minute limit keeps a draft that is never sent on its own; going to the background, a lost touch, an interruption, a recorder failure and the wipe discard and never send. |
| Screen | `voice/VoiceNotes.kt`, `ui/VoiceNoteViews.kt`, `ChatScreen` | The microphone sits where the send button is when the field is empty. The microphone permission is asked at the first press, never at start. A received note shows its duration from the header (no decoder); the audio is decoded only on a tap of play. A tap elsewhere on the tile opens the usual file dialog ("Save a copy"). |

Interop with the iPhone, measured on 2026-12-12 (not on two phones yet):

* A file made by Apple's AudioToolbox (`afconvert -f caff -d opus@16000 -b 24000`, the framework the iPhone recorder uses) is the
  test fixture. The Android writer, fed Apple's packets, produces Apple's file byte for byte once its `info` and `free` chunks are
  dropped (`CafAudioTest.theWriterProducesApplesLayoutByteForByte`). The Apple file decodes on the emulator (`VoiceNoteCodecTest`).
* A note encoded on the emulator was decoded on macOS 27 with `afconvert` (AudioToolbox): 40,000 of 40,000 samples, the level of
  the input (RMS 11,329 for a half scale sine) and the tone rising from about 440 to 880 Hz as encoded.
* Engine test over the loopback relay: Apple's note travels as `voice-note.caf`/`audio/opus`, byte for byte, playable at the
  receiver (`PizziniEngineTest.aVoiceNoteTravelsAsTheAttachmentAnIphoneSends`).
* In the app on the `android-35` emulator: the permission prompt, a 3 s recording sent over Tor through the production relays to the
  review contact ("Delivered to their phone"), playback on tap, slide to cancel and the short press hint.

Where the decoding happens: the codec components run in Android's `media.swcodec` process (user `mediacodec`, seccomp-confined), not in the
app; the app only hands packets over (measured on the emulator: `c2.android.opus.decoder` in pid 484, `media.swcodec`). So a bug in the
Opus decoder is a bug in a sandboxed system service, not in Pizzini's process.

Differences to iOS: iOS plays a received note in process only with the attachment preview setting "Inline thumbnail"; Android has
no such setting (image thumbnails are decoded on screen too), so a received note is decoded after a tap of play, always after the
header check. The recording is kept in memory, not in a temporary file. Not tested: a real microphone (the emulator records
silence), Bluetooth headsets, a call interrupting a recording (Android has no interruption callback here; the recording ends when
the app leaves the screen).

## Push (UnifiedPush)

The relays send a constant wake-up to the HTTPS endpoint a device registered: a POST whose body is the fixed 4 byte marker `wake`, the same for every recipient and without message content (docs/PROTOCOL.md 7.10a, 10.1). The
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

## Persistence (stage 3: the SQLCipher database of the Rust core)

Since 2026-12-03 the app keeps its data in one SQLCipher database, `pizzini.db` in `noBackupFilesDir/pizzini/`, the file format and
schema of the iOS app (docs/ANDROID.md 3.6). The Rust core owns it: `PizziniMessenger.with_storage` loads everything when the
engine is built and commits the libsignal snapshot, the outbox, and every changed contact, row, group and ledger entry in ONE
transaction before a ciphertext leaves and before a received message is announced.

| What | Where | Written by |
|---|---|---|
| libsignal state (identity, sessions, ratchets) | `device_store` | the core, in the same transaction as the outbox entry or the row it belongs to |
| contacts (name, chain of delivery tokens, session, block, read receipt mode) | `contacts`, `blocked_identities` | the core. The name goes in through `set_display_name` when the user adds or renames |
| rows, reactions, edits, deletes, file metadata (name, size, type, tier) | `messages`, `message_reactions` | the core |
| groups, members, sender key ids, ledger, outbox, refresh log | `groups*`, `action_*`, `outbox`, `session_refresh_log` | the core |
| delivery state of own messages, session lines, texts waiting for a chain refresh, group read marks, the global receipt switch, when a contact was added and what was read | `meta` key `app.state.engine` (`EngineState`) | the engine, when it changed |
| ACKs owed to senders | `meta` key `app.state.owed` (`OwedAcks`) | the engine, before each ACK may leave (below) |
| push registration | `meta` key `app.state.push` | `PushController` |
| files of attachments | `att-<row id>.blob`, sealed (AES-GCM, the file key, the file name is part of what authenticates it) | the engine |

The attachment columns of `messages` hold the metadata only (`attachment_filename`, `attachment_byte_size`, `attachment_mime`,
`attachment_tier`, `attachment_is_inbound`), as on iOS; the bytes stay in the sealed files. `attachment_sandbox_path` stays NULL:
the file of a row is found by its row id, never by a stored path, so no path of a past install can point outside the app. The
app still keeps the file name and size in its own blob because `RowRecord` does not carry them yet (see Open risks).

**The key** (`security/DatabaseKey.kt`). The random 32 byte master key of the app, wrapped by the Android Keystore key
(StrongBox where present, `setUnlockedDeviceRequired(true)` where the platform accepts it), as before. The database key is
`HKDF-SHA256(master, salt 32 zero bytes, info "pizzini-sqlcipher-key-v1")`; the sealed attachment files keep the master key
itself, so the two keys differ. The master key is unwrapped for the moment of the derivation, the derived key is passed to
`PizziniStorage.open` and both byte arrays are wiped (`fill(0)`) at once; Rust wipes its own copies. **No Argon2id**, and the
reason is in `DatabaseKey.kt`: the input is a uniformly random 256 bit secret, so a memory hard function adds nothing to it (iOS
uses Argon2id mainly for a per install salt that can be rotated weekly without touching the Secure Enclave key), and it would
cost 64 MiB and a quarter of a second at every start and every push wake-up. When an app passcode becomes part of the key,
Argon2id over passcode and master key goes in at that place and `PizziniStorage.rekey` moves the file.
A wake-up before the first unlock after a restart still fails safe: the Keystore refuses the unwrap (`KeyUnavailableException`),
`AppGraph` is in `Phase.Locked`, the wake-up shows the content free notification, nothing was opened or written (tested).

**Adaptive key relaxation** (`security/AdaptiveKeyWrapper.kt`). Measured 2026-12-12 on a Samsung Galaxy S10 (Android 12, API 31, no
StrongBox, secure PIN lock screen): after the phone was locked and unlocked with face or fingerprint, a freshly started process
gets `InvalidKeyException` from a `setUnlockedDeviceRequired(true)` key for as long as the phone stays unlocked; only an unlock with
PIN, pattern or password releases it (keystore2 of Android 12 without KeyMint biometric unlock support). A running process is not
affected. The app therefore keeps the strict key where it works and relaxes it per device: an `InvalidKeyException` while
`KeyguardManager.isDeviceLocked` is false writes the marker `noBackupFilesDir/pizzini-keystore-compat` and shows
`Phase.LockedNeedsCredential` (own text: unlock once with PIN, pattern or password, then Try again). After that unlock, once the
storage opened, `relax` moves `dbkey.wrap` (and `lock.key`, if present) to a second key without `setUnlockedDeviceRequired`
(aliases `pizzini.dbkey.v2`, `pizzini.lock.v2`, blob version byte 2): wrap with the new key, unwrap and compare (round trip), atomic
replace of the blob, marker "database relaxed", and only then delete the strict alias. A crash at any step leaves a blob that one of
the two keys opens (the blob says which); the next start repeats or finishes the job (`AdaptiveKeyWrapperTest` stops it after every
step). Settings then says that the key is no longer tied to the unlocked state of the phone. Trade-off: the relaxed key is still
hardware backed and never leaves the Keystore, but it can be used while the phone is locked by code running as this app (no
other app and no copy of the files can use it); phones where the strict key works keep the stricter protection. Reset and the duress
wipe delete both aliases and the marker. Untested on a device in this change (JVM tests with fake keys only).

**The one time import** (`storage/StorageOpener.kt`). On the first start after the update the sealed files of the earlier
releases (`snapshot.blob`, `contacts.blob`, `state-*.blob`) are moved into the database:

1. open (a database left by an earlier attempt that never got its mark is deleted first), 2. read the old files (read only),
3. `import_legacy` (one transaction: snapshot, contacts, rows, groups, ledger), 4. copy the engine and push blobs into `meta`
(the row ids of attachments gain four zero bytes, as the core does; the "read up to" marks gain one millisecond so a row that was
read does not show as unread after the core rounds row times to the millisecond), 5. close and OPEN AGAIN (a fresh connection:
what is on the disk), `integrity_check`, row counts, `verify_legacy` (the snapshot byte for byte; every contact, group, row,
reaction, edit and delete mark compared; times to the millisecond; the ledger sizes), the blobs read back, 6. write the mark
(`app.migrated.v1` in the database) and the sidecar `migrated.v1`. Only then is the database the copy that counts.
The old files are deleted by `OpenedStorage.finishMigration()`, which `AppGraph` calls after the engine on the database has run
its first commit (`flushNow`), the snapshot file last. Attachment files and the key file stay.

Failure handling, all tested (`StorageMigrationTest`): an exception at any step before the mark deletes the new database and
returns the old files as the storage; the engine then runs on them as before (interim mode, the code that wrote them is still
in the engine for one release), the Home screen says so calmly, and the next start tries again. A crash (an `Error` the app
code does not catch) at each of the ten steps leaves either the old state (old files byte for byte, no mark) or the new one (mark
and sidecar); the next start finishes the job from wherever it stopped, and the result equals a run without a crash. A marked
database that does not open is an error, never a reason to start again from half deleted files (the sidecar remembers).
A locked device stops before any file is touched.

**ACK after persistence, and a kill in between.** A received message is committed first (the core flushes before it announces
the event), then its ACK is written into the `owed` blob, then the ACK may leave (`confirm_received`, which flushes again before
it sends). The entry is removed when `confirm_received` returned. If the process dies in between, the entry is still there at the
next start and is sent as soon as a relay is up (`PizziniMessenger.send_ack(peer, device, message id)`, to the sender's device the message came from, as every ACK). This is needed because the core
drops a redelivered duplicate without an ACK (the Swift rule it ports), and the sender retries the same bytes: without the list
the sender would never see "delivered" for a message that was stored. `AckAfterPersistenceTest` holds the ACK, kills the engine
(no flush, no clean shutdown), starts a new one on the same files, and checks that the text is there once, that the sender sees
it delivered, and that both directions go on with the restored ratchet. What is not covered is the few microseconds between the
core's commit and the write of the owed entry.

Group operations, sender keys and invitations still travel on the token chain of each contact and are not retried by the core, so
the engine still waits for the chains before it creates or changes a group.

After a restart the outbox is on disk: a message that was not confirmed is retried by the core's own timer and shows as sending until
a relay takes it or the core expires it. Only texts that waited behind a chain refresh (memory only in the core) show as "expired
before reaching them".

## Moving an account: linked devices, backup, transfer (2026-12-03, stage 4 in the app)

All of it runs on the shared core (`ffi-uniffi/src/devices.rs`, `backup.rs`); the app adds the screens, the platform glue and the
decisions below. The flows mirror the iOS ones (`LinkedDevicesViews.swift`, `BackupViews.swift`, `TransferViews.swift`) and reuse their
texts; the few that name an iPhone or the Files app are new Android texts (`keys.json`, "new").

1. **Linked devices** (`ui/DevicesScreens.kt`, `ui/AccountViewModels.kt`, `transfer/`). Settings, "Linked devices": the list (`PizziniEngine.ownDevices`,
   fed by `DeviceListChanged`), remove one or all others (main device only), "Link a new device". The Android app is either side:
   as the main device it confirms with the screen lock, scans the new device's code (the existing camera flow), shows the check
   number, and `LinkSendFlow` (`PizziniLinkSend`) sends the account; as the new device, "Link to my main device" on the first
   screen (`NewPhoneFlow`, kind `LINKED_DEVICE`, with the device's own key from `newDeviceKeyPair`) shows the code and, after
   CONFIRMED, `AppGraph.finishImport("linked_device", devicePrivate)` puts the private key into the received store, opens it as
   device N (the engine reads `store.localDevice()` and speaks HELLO 4 from the start) and runs `afterImport` and
   `establishSessionsAfterLinking` once a relay is up (and again after a restart until done, `post_import_task`). The main device
   calls `ensureOwnDeviceList` once per run (it makes the post-quantum identity, the list key and the first signed list; before
   this change the Android app never did). A linked device that is removed (`DeviceRemovedSelf`) erases itself like "Reset identity"
   and says so on the first screen.
2. **Backup** (`backup/`, `ui/BackupScreens.kt`). Recovery key shown once (8 groups, three typed back), the set key kept in the
   sealed database (`BackupStore`, blob `backup`; the counterpart of the iOS Keychain item), the file written with
   `backupWriteToSink` to a `CreateDocument` stream (`StreamSink`: no plaintext or temporary file of ours, a failed or unverifiable
   backup deletes the document), then read back with the set key (`ChannelSource`, random access on the file descriptor; a provider
   that cannot seek makes the verification, and so the backup, fail). Reminder daily or weekly as an in app banner. Restore on a
   fresh install: "Restore from backup" on the first screen, the file via `OpenDocument`, the recovery key typed; the core verifies
   in one pass and imports in one transaction and drops every restored session; then `finishImport("backup")` opens the identity and
   `postImportRun(RESTORE)` renews the sessions, one contact every 2 seconds. A backup from before device keys asks first (the
   iOS text and "Restore this backup anyway"). **Attachment files travel**, in backups and transfers, in the snapshot format of
   PROTOCOL 21.1 (`incoming|outgoing/<dir>/<file>`), so an iPhone reads an Android backup and the other way round. The core got a host
   callback for files (`AttachmentFiles` in `ffi-uniffi/src/backup.rs`; `backup_write_to_sink_with_files`, `restore_with_files`,
   `with_files` on both transfer objects): `SealedAttachmentFiles` opens each sealed `att-<row>.blob`, decrypts it in memory and hands it
   to the stream one block at a time, and on import seals each incoming file under this phone's key as soon as it is complete (no
   plaintext file anywhere), then links it to its row after the commit and writes its name, type and size into the engine blob. The rows
   of this app keep no sandbox path, so the export gives every row with an attachment the path `<in|out>/<row id hex>/a-<file name>`
   (`virtual_path_provisioning`, the SQL replaces `attachment_sandbox_path` of the `messages` select); a restore into a folder, as the
   iOS importer does it, writes exactly those files (tested).
3. **Device transfer** (`transfer/`, `ui/TransferScreens.kt`). Old phone: Settings, "Transfer to a new phone"; new phone: first screen,
   "Transfer from my old phone". The offline rules of PROTOCOL 21.3 are kept: `OldPhoneOps.goOffline` sets the engine's
   `offlineHold` (nothing can start Tor or the links, not the screen, the service, a wake up or "reconnect now"), "in doubt"
   (`TransferDoubt`, sealed in the database, with the QR material and the snapshot hash for the ten minute question) is persisted
   before END on the old phone and at commit on the new one, and after every relaunch the decision screen comes before anything
   else. A new phone that committed and could not confirm listens again for ten minutes after a relaunch (`NewPhoneFlow.resumeCommitted`,
   `resume_committed` in the client core) and answers the old phone's late question. Wi-Fi or Ethernet only (`NetworkPolicy`: no cellular, no VPN), the peer must be loopback, link-local or private
   (`isLocalAddress`, checked on both sides of the connection), Android's NSD (`_pizzini-xfer._tcp`) finds the service.
4. **Security parity.** The safety number screen now shows the device list key and the post-quantum identity with their captions
   (`Messaging.identityLines`); the session replacement strip, the re-pair in person flow (my code / scan their code) and the relay
   refusal notice were already in. The verified, scanned and pasted state (engine state version 3, `ContactMeta.source` and `verifiedAt`) has
   its banner on the safety number screen, the strip above the message box, "They match" and "Mark as not verified"; the one-time line
   "The safety number ... changed" is made when `takeSafetyNumberUpgrade` says so (only for a contact that had a version 1 number).

**The one exception to "the app opens no socket".** The transfer needs a TCP connection between two phones, so exactly two files may
use `java.net.Socket`, `ServerSocket`, `InetSocketAddress` and `android.net.nsd`: `transfer/TransferNet.kt` and
`transfer/NsdDiscovery.kt`. `NoDirectNetworkTest` names them, forbids everything else in them, and checks that the peer address
is tested and that the network is Wi-Fi or Ethernet without a VPN. They move bytes the core has already encrypted (Noise NKpsk0 with
the code of the QR); they never touch the internet, a relay or Tor. No new permission or dependency.

## Purchase

Two product flavors (`android/app/build.gradle.kts`, dimension `store`):

- `play`: the build for Google Play. Contains Play Billing and the permission `com.android.vending.BILLING`.
- `foss` (default): the same app without the billing library. It locks nothing and shows no offer.

The trial lasts 3 days (`store/Unlock.kt`, `UnlockRules`). It starts with the button on the welcome screen. One number is stored for it (`trialStart` in the preferences `pizzini.ui`); a wipe removes it with everything else. Reinstalling therefore starts a new trial. That is accepted: preventing it would need a device identifier.

The purchase is the one-time product `unlock`. Google Play keeps it with the Google account; the app asks Play at every start and on every return to the foreground, so a refund takes effect too.

Without trial or purchase these are locked: sending messages, voice messages and files, adding contacts, creating groups. Receiving, reading, backup, transfer, the app lock and every way of deleting always work. Until Play has answered once, nothing is locked.

The billing library brings Google's transport library, which would send usage metrics. Its services and receivers are removed from the merged manifest (`app/src/play/AndroidManifest.xml`).

## FAQ (Settings, FAQ)

`ui/Faq.kt` (model, text splitter) and `ui/FaqScreen.kt` (screen) port `FAQView.swift`: same questions, order and groups, a Basics/Advanced
switch (kept in the saved screen state only, nothing is stored), plain text, no links, no pop ups. Texts come through the normal string
pipeline: the iOS key where the answer is true on Android too, an Android text under "new" in `keys.json` where it is not. Left out:
panic mode and device integrity warnings (no Android counterpart); the advanced part of "Running your own relay" (it tells how to enter a
custom relay, which Android has not). Android texts: QR code, notifications (UnifiedPush), screenshots (FLAG_SECURE), deleting, message
actions, relay visibility (advanced), own relay, transparency log (bundled, never fetched, shown only), received files, media stripping,
documents, blocked types, executable files, backup and transfer, linked devices, crypto primitives, threat model. The duress passcode
answer is an Android text (Keystore, UnifiedPush, typed into the lock screen field, no biometric of its own). Voice notes are not in the message actions answer yet; add a paragraph with that feature.
`FaqTest` pins the section list against `FAQView.swift` (a new iOS section fails it until placed), iPhone-only wording, and facts
that tie to the code (48 hours, thumbnail limits, FLAG_SECURE).

## Known limits (also in the app)

* Risk (a) of docs/ANDROID.md 3.5 (a kill between a ratchet snapshot and the next write of the group state) is closed on the
  database: the snapshot and the group state are one transaction. It stays on an install that runs on the old files (interim mode).
* The chat logs of the first version (`chat-*.log`) are not read any more and not converted; the files stay until Reset identity.
* Push needs a UnifiedPush distributor app and a relay build that lists UnifiedPush (all three production relays since 2026-12-03).
  Without a distributor, messages arrive while the app is open or Stay reachable is on; in between they wait on the relays until
  they expire. Wake-ups are best effort: the distributor, the push server behind it and Android's background limits all sit between.
* A push wake-up that arrives while the phone has not been unlocked since a restart finds the Keystore closed: it is dropped (the
  token cannot be checked), the next one after unlock works.
* The relay's wake-up is not RFC 8291 encrypted although the UnifiedPush spec says messages are. Distributors forward the body
  as it is (ntfy does); a distributor that rejects unencrypted bodies would never deliver. Not tested against every distributor.
* Delivery states of files and group messages come from the outbox of the core; it is on disk now, so they are known after a restart
  for as long as the core keeps the entry (an entry that has expired or was pruned shows as sent, as before).
* Group messages show one rolled up state (the worst leg); receivers do not acknowledge group traffic, so it ends as "sent".
* Tested against the Rust core and a loopback relay (and the production relays in the earlier version); not yet tested against a real
  iPhone in this change. The new screens (chat bubbles, menus, group screens) were built and checked through their view models,
  the engine and the row mapping; they were not clicked through on a device.
* Android 15 limits a foreground service of type `dataSync`; Stay reachable uses `specialUse`, which Google Play asks to be
  justified. For F-Droid and sideloading this is no issue.

## Security posture

| Item | What is done |
|---|---|
| Storage | SQLCipher (the iOS amalgamation, AES-256-CBC with an HMAC-SHA512 per page, raw key, `secure_delete`, WAL, `synchronous` FULL; the crypto provider is the CommonCrypto code of the amalgamation with a stand-in of four primitives from `ring` and RustCrypto, docs/ANDROID.md 3.6). The database key is derived (HKDF) from a random 32 byte master key wrapped by an AES-GCM key in the Android Keystore (StrongBox when present, else TEE; `setUnlockedDeviceRequired(true)` where the platform accepts it). Settings shows the level the key landed in and flags software only keys (the emulator is one). Attachment files stay sealed AES-256-GCM files with the master key and their file name as associated data. Every commit is durable before the call returns. A rollback of the local state is detected at open (docs/PROTOCOL.md 21.6): the database carries a generation raised by every commit, the number is also kept in a file signed under a Keystore key of the current epoch (a new key at every start and every time the app goes to the background, the earlier ones deleted), and a database older than that number makes the core drop every session, owe a session refresh towards every contact and show one calm notice. What is left: a copy of the whole directory put back within one epoch, or together with the Keystore database by an attacker with root, is not seen; Android has no public API to request a rollback resistant key. |
| Replaceable | everything goes through `AppStorage` (one interface): `DatabaseAppStorage` (stage 3) and `SealedFileStorage` (the fallback of one release) |
| Backup | `allowBackup=false`, `dataExtractionRules` and `fullBackupContent` exclude every domain; tested |
| Screens | `FLAG_SECURE` on the activity, on every dialog (`SecureAlertDialog`, `SecureDialog`, `SecureMenuDialog`; no other dialog or popup is allowed by a test, there are no pop up menus), `setRecentsScreenshotEnabled(false)`, content sensitivity on API 35. `adb screencap` of the running app is black (checked). |
| Files | picked through the system file picker only (no storage permission); cleaned before sending ([metadata stripping](#metadata-stripping-mediametadatastripperkt)); stored sealed; never opened by the app, only saved where the user says; no FileProvider, no receiver |
| Network | `INTERNET` is used by Arti inside the native library only. `NoDirectNetworkTest` fails when app code references a socket, URL, HTTP, WebView, Firebase, Play Services or ML Kit API, a networking library is declared, cleartext is allowed, or the permission list grows. The instrumented Tor test installs a `SocketImplFactory` that counts `java.net.Socket` creations and asserts zero. `cleartextTrafficPermitted=false`. |
| Permissions | The manifest declares `INTERNET` (Arti only, see Network), `ACCESS_NETWORK_STATE` (the manifest states no reason), `CAMERA` (scanning a card or pairing QR code with CameraX), `RECORD_AUDIO`, `POST_NOTIFICATIONS`, `FOREGROUND_SERVICE` and `FOREGROUND_SERVICE_SPECIAL_USE` (the wake-up sync and Stay reachable) (`android/app/src/main/AndroidManifest.xml:7-14`). **`RECORD_AUDIO` is for voice notes** (since 2026-12-12, section "Voice notes"): it is asked for at the first press of the microphone button, never at start; the microphone records only while the button is held, the recording is kept in memory and not in a temporary file, it ends and is discarded when the app leaves the screen, and the note travels as an ordinary sealed attachment (`ui/VoiceNoteViews.kt:62-96 (VoiceNoteBinding)`, `voice/VoiceNotes.kt`). Any text that lists the microphone as an Apple-only permission is out of date. |
| Telemetry | none: no analytics, no crash reporter, no Google services |
| Keyboard, clipboard | message field asks the keyboard not to learn (`IME_FLAG_NO_PERSONALIZED_LEARNING`); copied card text is marked sensitive (API 33) |
| Notifications | content free "New message", visibility secret, built in one place (`Notifications.kt`); after a push wake-up or while Stay reachable is on |
| Exported components | exactly two besides the launcher activity: `PushReceiver` (every intent needs the secret token) and the empty `RaiseToForegroundService`; `NoDirectNetworkTest` asserts it |
| Secrets in memory | the JVM heap cannot be wiped (docs/ANDROID.md 4.6); a heap dump of a running, rooted device is out of scope |

## App passcode and duress passcode (2026-12-12)

Port of the iOS lock (`AppPasscode.swift`, `LockManager.swift`, `PasscodeLockoutPolicy.swift`, `LockOverlayView.swift`, `SecuritySettingsView.swift`), code in `lock/`, `ui/LockScreen.kt`, `ui/PasscodeSection.kt`.

| Piece | Where | What |
|---|---|---|
| Rules | `lock/PasscodeRules.kt` | minimum 6 characters; duress within one typo (optimal string alignment distance, code points) of the app passcode is refused; lockout policy 5 free attempts, then 1, 2, 4 ... up to 60 s, permanent above 50 (no wipe); real and duress leave the same lockout state |
| Verifier | `lock/PasscodeVerifier.kt` | Argon2id from the core (`argon2id_derive`, M=64 MiB, T=3, P=1, 32 bytes), slot = salt(32) + hash(32), constant time compare, `check` always runs two derivations (unset slot: zero dummy), duress beats real |
| Storage | `lock/LockState.kt` | one fixed 144 byte record (both slots, attempts, last failure, auto lock time) sealed with `Sealer` under a random key that the Keystore wraps (alias `pizzini.lock.v1`); written after every attempt in every branch; nothing is created before a passcode is set |
| Lock | `lock/LockController.kt` | cold start locked when a passcode exists; time away measured with `elapsedRealtime` (not the wall clock); return without a note locks (fail closed); rotation does not lock; entries are serialised |
| Screen | `ui/LockScreen.kt` | replaces every screen while locked (nothing below is composed), inside the activity window so `FLAG_SECURE` applies; settings forms are `SecureDialog`s |
| Wipe | `lock/DuressWipe.kt`, `AppGraph.DuressSteps` | order: stop services, push registration, notifications; Keystore keys (database wrapper, rollback epoch keys, lock key; retried, confirmed with `keyExists`); lock state; engine close and all files, caches, preferences; back to onboarding. The lock drops only after the wipe. Real unlock and duress both take 3.0 s (`LATENCY_CEILING_MILLIS`) |

Differences from iOS, on purpose: no Face ID, so the passcode is optional and can be turned off; changing or removing it asks for the current one; setting an app passcode equal to the duress one is refused; a real unlock really waits the 3 s ceiling (on iOS the lock drops at once on a real unlock, which defeats the equalisation). Not ported: the retry of an incomplete wipe at the next foreground (PZ-M13). A regular "Reset identity" keeps the passcodes, as on iOS.

Measured: JVM tests in `src/test/.../lock/` (see Build and test; counts in the commit message). Not run: any emulator or device, so the Keystore paths (`keyExists`, alias deletion), the real lock screen and the rotation rule are untested on Android.

## Layout

```
android/app/
  build.gradle.kts            applicationId com.bytepotato.pizzini, namespace app.pizzini.android, minSdk 29, compileSdk 37
  localization/keys.json      which iOS strings the app uses, and the NEW ones
  src/main/kotlin/app/pizzini/android/
    AppGraph.kt               start phases, one place that decides when Tor and the links run
    engine/                   PizziniEngine (messenger + storage rules), RowMapping (rows of the core to screen rows, pure),
                              EngineState (the engine's own bookkeeping blob), OwedAcks (ACKs to send after a kill), TorRuntime (Arti),
                              Messaging (what the UI sees)
    media/                    MetadataStripper (images, video containers), AttachmentPrep (limits, names, warnings, strip)
    storage/                  AppStorage, DatabaseAppStorage (stage 3), StorageOpener (open + one time import), SealedFileStorage (attachments,
                              and the fallback), LegacyNames
    security/                 Sealer, KeyWrapper (Android Keystore), DatabaseKey (HKDF)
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
* Stage 3 switch (each small): `PizziniStorage.verify_legacy(legacy)` (compares the database with the blobs that were imported, returns
  what differs, never message text), `PizziniStorage.stored_counts()` (counts in the file), `legacy_group_id(blob)` (the id inside a
  group blob, to find its rows), `PizziniMessenger.send_ack(peer, device, message id)` with `Messenger::send_ack` and `emit_ack` returning
  whether a relay took the ACK. The import itself (`import_legacy`) is from the stage 3 storage work.

## Blocking and chat search

**Blocking** (`Messaging.setBlocked`, `PizziniEngine`): the core owns the flag (`Messenger::set_blocked`, `ContactStateRecord.blocked`). A blocked
contact is dropped at every receive gate of the core (no row, no unread, no ACK path from the app) and `send_text` refuses it; the engine also
answers `SendResultUi.Blocked` before it tries. Unlike iOS, which deletes the contact row and keeps only an identity list, the core keeps the contact,
so the Blocked contacts list (Settings) shows the name plus the short identity, and unblocking brings the chat back with its old rows and session.
`Messaging.contacts` excludes blocked contacts (chat list, new group, add member); `blockedContacts` lists them. Block is on the Safety number screen
(secure confirmation with the iOS text); a blocked chat that is still open shows a strip with Unblock. A card of a blocked contact is refused with the
iOS wording. Linked devices: after a successful change the engine calls `sync_block_changed`; the receiving device applies it under the core's rule
(`block_change_allowed`: only for a known contact or while the unknown block list is small). Not done: blocks synced from another device for an identity
that is no contact here live in the core's `blocked_unknown` set, which the FFI does not list, so they are not shown.

**Search** (`search/ChatSearch.kt`, port of `ChatSearch.swift`, tests `ChatSearchTest`): on the chat list (Search button) and inside a chat (Search
button, find bar with n of m, previous, next, wrap). Case and diacritics are ignored (NFD, marks removed, lower case, with a map back to the original text
for snippets and highlights), the query is trimmed, rows are matched by text and file name, deleted rows, notes, session rows, unsent rows, blocked contacts
and pending group invitations are skipped, newest first, at most 200 hits, snippet of 80 characters around the first match. A hit opens
`chat/<scope>/<row>/<query>` at that row with the query in the find bar. Everything is in memory over the rows the engine already holds: no index, nothing
stored, the query is not saved with the screen state. A range query in the FFI would only be needed for very large histories; not built.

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

The JVM tests run the core in the Cargo profile `android-dev` (root `Cargo.toml`), which builds all cryptography crates (ML-DSA, ML-KEM, SLH-DSA,
the hashes, Argon2id, the curves and ciphers) at opt-level 3 and everything else debuggable; the post-quantum signatures of the first device list
would otherwise take seconds per call and make the end to end tests unreliable. The engine tests run with the device list on, as the app does.

On demand, `PIZZINI_LOOP=120 PIZZINI_LOAD=8 PIZZINI_RELAY_DIAG=1 ./gradlew :app:testDebugUnitTest --tests '*theFirstTextOfAFreshPairIsNeverLostLoop*' -i`
pairs two fresh engines per round and sends one first text, with 8 busy threads. On a lost text it prints both sides' events and diagnostic
lines and the relay's routing log. It found the lost first text of 2026-12-08: delivery tokens of one chain must reach the relay in the order
they were minted (`client-core/src/ship_order.rs`).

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

### Stage 3 switch to the database (2026-12-03)

* JVM: `:core` 44 tests (1 skipped), `:app` 143, all green, strict dependency verification (nothing was added to
  `verification-metadata.xml`). The 121 earlier app tests stay (the engine test now runs on the database; blob byte comparisons became
  a view rounded to the millisecond, because the database keeps milliseconds). New: `StorageMigrationTest` 10 (a whole install made by
  the interim engine against a real relay, with 24 digit row ids, a photo, a group, reactions, an edit, a delete and a waiting text;
  a crash at each of the migration steps and at the first and third file deletion; an error at each step; a conversation that does
  not decode; a stale database of an earlier attempt; a marked database that does not open; a locked device; a fresh install),
  `DatabaseStorageTest` 7 (HKDF against RFC 5869 vectors 1 and 3, key, blobs, sealed files, the old attachment name, wipe, identity),
  `AckAfterPersistenceTest` 3 (a kill between receive and ACK, a kill right after a send, and a reaction that waits at the relay
  while its owner is stopped), `StoragePerformanceTest` 2. Rust: `cargo test --workspace --locked` 433 passed, 0 failed (430 before);
  new: `verify_legacy` and `stored_counts` (`ffi-uniffi`), `commit_cost` (`storage-core`, prints the table of 3.6).
* `PizziniEngineTest` plus the migration and ACK tests (22 tests) were run 10 times in a row after the last fix: 9 of 9 green (run 1 was
  killed from outside by a Gradle stop). Before the fix of the constructor race 3 of 9 runs failed once each. Two real races were found by that loop and fixed: a first event of the core refreshed the contact list
  while the constructor was still filling it (the contact kept an empty name and "read up to now"); the constructor now fills under
  the same lock, and the app keeps the name a second time in its own blob. A contact named before it exists in the core keeps its name.
* Emulator (`android-35 google_apis arm64-v8a`, headless, killed afterwards), `-PrustProfile=release -PrustArti=true`:
  `StorageOnDeviceTest` 2 of 2: SQLCipher opens, encrypts (no SQLite header), keeps data and rejects another key through the Keystore
  key (software only on the emulator); an install of the old format (contact, 20 rows, an attachment file) moves into the database,
  the unread count and the file survive, and the old files are deleted after the first commit. The Tor test over the production relays
  was started on the database but did not finish within the time given (no result, not a failure): treat it as not run.
* Reproducibility: `:app:assembleRelease` from two copies of the working tree at different paths with two Cargo target directories,
  strict dependency verification: both unsigned APKs 65,512,830 bytes, SHA-256
  1166201129a73211ef91e0c582ffca5e5e0360d4009a61a05cb2ce610c790d56 (same machine only; CI repeats it on Linux).
* Numbers (JVM on a workstation, debug library; compare with each other): start on 10,002 messages in 51 chats 0.2 s (median of 5),
  the one time import with verification 1.4 s; showing a conversation per received message 1.2 ms at 100 rows, 17 ms at 2,000,
  68 ms at 8,000; the commit itself (release library) 2.7 ms at 10,000 rows, 12.6 ms at 50,000 (docs/ANDROID.md 3.6).

**Ordering rule (connect only after everything is loaded).** The engine refuses to connect before its state is loaded (`restored`,
checked in `start`, `reconnect` and `run`); every path that connects (the screen, Stay reachable, the push wake-up sync) goes through
`start`. In database mode the core loads contacts, rows, groups, ledger, outbox and refresh log inside `PizziniMessenger.with_storage`
before the engine object exists. The interim persistence did not have a gap of this kind in the engine (it also imported everything in
the constructor, before `start`) and filled its contact list before it imported anything into the core, so the constructor race
found for the database mode (see above) was never seen there. `AckAfterPersistenceTest.aReactionThatWaitsAtTheRelay...` restarts the owner of a message while a reaction to it waits at the
relay and checks that it is applied; it passes on the Mac and could not be made to fail by changing only the order, so the CI failure of
`repliesEditsReactions...` (Linux, 60 s) is not explained by an ordering gap in the engine; the likelier cause was the unsynchronized
constructor race (an empty contact name and a contact list rebuilt from a half filled map), now closed.

## Open risks

* Not run against an iPhone yet; the wire behavior is that of the Rust core, which replays the Swift golden vectors (stage 2: groups,
  actions and attachments included).
* The Keystore on the emulator is software only; StrongBox and TEE paths are untested on hardware.
* R8 is on by default for the release build: `isMinifyEnabled` and `isShrinkResources` both take the value of `r8`, which is true unless `-Pr8=false` is passed (`android/app/build.gradle.kts:69-71 (release)`). The JNA and UniFFI keep rules (`app/proguard-rules.pro`, `core/consumer-rules.pro`) were run in the minified release on API 35 emulators (docs/ANDROID.md 6, item 7). Not measured: the minified release on a physical device, a release built with `-Pr8=false` is meant only for narrowing down a problem (comment in `android/app/build.gradle.kts`).
* The platform decoder (`BitmapFactory`) reads the thumbnails of files from other people; a bug in it is a bug in Android. The
  limits (16 MB, 100 megapixels, 512 px) are the app's part.
* The stripper's HEIF path is tested on a built structure, not on files of a real camera; AVIF is treated like HEIF by the same
  rule and was not tested separately. Video containers other than MP4/MOV, and all audio, pass through.
* Process death while a token chain advanced but before `StateChanged` was written would reuse token indexes; the window is
  milliseconds, but what the relay does with a reused index (and whether a chain refresh then repairs it) was not tested.
* Stage 3: the database mode ran on an emulator, not on a phone; StrongBox and TEE are untested on hardware. `RowRecord` does not carry the
  file name, size and type of an attachment, so the app keeps them in its own blob although the database has the columns (a small FFI
  change, and then the blob can go). Every event rebuilds the whole conversation (`m.rows` mapped): 68 ms at 8,000 rows; a page of the
  newest rows needs a range query in the FFI. The few microseconds between the core's commit and the write of the owed ACK are not
  covered. The interim engine code and `persist.rs` stay for one release and then go.
* Tor and the links stop when the app leaves the screen and Stay reachable is off; there is no Doze handling beyond the foreground service.
* The push path was tested with fakes (state machine, registrar, wake-up sync on virtual time) and by the manifest test, and on 2026-12-08 end to end on an emulator with ntfy 1.25.2 (F-Droid) and ntfy.sh: the relay's wake-up reached the closed app, WakeSyncService fetched the message. That run found that `RaiseToForegroundService` must return a binder: with `null` ntfy saw the binding die and dropped every MESSAGE. No engine test registers with a loopback relay (the relay accepts only public HTTPS endpoints outside its own tests).
* `compileSdk 37` is required by the current AndroidX releases; CI installs `platforms;android-37.0`.
