# Pizzini for Android: the app (module `android/app`)

Status: first usable version (2026-12-02). 1:1 text chats with an iPhone running Pizzini, over Tor (Arti in process) to the
three production relays. Built on the shared Rust client core through UniFFI (docs/ANDROID.md, stages 0 and 1). Groups,
attachments, reactions, linked devices, backup and push are not in this version.

## What the app does

1. Onboarding: what Pizzini is, then one button that makes the identity (`PizziniStore.create`) and saves it. No phone number,
   no account.
2. Own contact card as QR code and as copyable text (`contact_card_encode`). QR drawing and decoding with ZXing core
   (Apache-2.0, pure Java). Scanning uses CameraX and the luminance plane of each frame; there is no Google Play Services and
   no ML Kit in the app, so it runs on F-Droid and on phones without Google. A card can also be pasted.
3. Chat list and 1:1 chat: send text, receive, delivery state (sending, relayed, delivered, failed), rows for "secure session
   established" and "renewed". The ACK of a received message leaves only after the message was written to disk
   (`PizziniEngine.onReceived`, then `confirmReceived`). Safety number and rename per contact.
4. Relays: the three bundled production relays (`trusted_relays()`, same onions as `RelayRegistry.swift`). The relay attestation
   screen shows each relay's STATUS answer and whether its `binary_sha256` is in the operator signed transparency log. The
   log and the two operator public keys are copied from the repository root into the APK at build time; every entry must verify
   with BOTH the Ed25519 and the SLH-DSA signature (`transparency_verify_entry`, the rule of `TransparencyLog.swift`). The log is
   not fetched at run time (the app opens no socket of its own), so a relay that runs a build newer than the app's log shows as
   "not in any signed log entry" until the app is updated. That errs towards distrust.
5. Stay reachable (Settings): an opt in foreground service keeps Tor and the relay links up while the app is closed.

## Known limits (also in the app)

* No push. The relay wakes APNs only (docs/ANDROID.md 4.3). Messages arrive while the app is open or Stay reachable is on; in
  between they wait on the relays until they expire.
* The messenger's outbox is in memory in the Rust core (stage 3). A text that never reached a relay before the process died
  is shown as failed after the restart, not as pending.
* Tested against the Rust core and the production relays; not yet tested against a real iPhone in this change.
* Android 15 limits a foreground service of type `dataSync`; Stay reachable uses `specialUse`, which Google Play asks to be
  justified. For F-Droid and sideloading this is no issue.

## Security posture

| Item | What is done |
|---|---|
| Storage | `SealedFileStorage`: AES-256-GCM records (`javax.crypto`, no prebuilt crypto library, no SQLCipher), random 32 byte database key, wrapped by an AES-GCM key in the Android Keystore (StrongBox when present, else TEE; `setUnlockedDeviceRequired(true)` where the platform accepts it). Settings shows the level the key landed in and flags software only keys (the emulator is one). Each sealed unit carries its file name and frame number as associated data: moving, reordering or changing a record fails. Writes are synced before the call returns. Not covered: deleting whole frames at the end of a log, or restoring an old copy of a file (rollback); stage 3 is where that is solved. |
| Replaceable | everything goes through `AppStorage` (one interface), stage 3 replaces the implementation |
| Backup | `allowBackup=false`, `dataExtractionRules` and `fullBackupContent` exclude every domain; tested |
| Screens | `FLAG_SECURE` on the activity, on every dialog (`SecureAlertDialog`, no other dialog or popup is allowed by a test), `setRecentsScreenshotEnabled(false)`, content sensitivity on API 35. `adb screencap` of the running app is black (checked). |
| Network | `INTERNET` is used by Arti inside the native library only. `NoDirectNetworkTest` fails when app code references a socket, URL, HTTP, WebView, Firebase, Play Services or ML Kit API, a networking library is declared, cleartext is allowed, or the permission list grows. The instrumented Tor test installs a `SocketImplFactory` that counts `java.net.Socket` creations and asserts zero. `cleartextTrafficPermitted=false`. |
| Telemetry | none: no analytics, no crash reporter, no Google services |
| Keyboard, clipboard | message field asks the keyboard not to learn (`IME_FLAG_NO_PERSONALIZED_LEARNING`); copied card text is marked sensitive (API 33) |
| Notifications | content free "New message", visibility secret; only while Stay reachable is on |
| Secrets in memory | the JVM heap cannot be wiped (docs/ANDROID.md 4.6); a heap dump of a running, rooted device is out of scope |

## Layout

```
android/app/
  build.gradle.kts            applicationId com.bytepotato.pizzini, namespace app.pizzini.android, minSdk 29, compileSdk 37
  localization/keys.json      which iOS strings the app uses, and the NEW ones
  src/main/kotlin/app/pizzini/android/
    AppGraph.kt               start phases, one place that decides when Tor and the links run
    engine/                   PizziniEngine (messenger + storage rules), TorRuntime (Arti), Messaging (what the UI sees)
    storage/                  AppStorage, SealedFileStorage
    security/                 Sealer, KeyWrapper (Android Keystore)
    trust/                    TransparencyLog
    qr/                       QrCodes (ZXing)
    service/                  ReachabilityService (Stay reachable)
    ui/                       Compose screens, view models, theme (monochrome like iOS)
  src/test/                   JVM tests, including a real pizzini-relay on loopback
  src/androidTest/            emulator tests: Keystore, window flags, Tor, production relays
```

One Rust addition for this app: `ContactStateRecord`, `PizziniMessenger.contact_states()` and `import_contact_state()` in
`ffi-uniffi/src/messaging.rs`. They let the host store the chain of delivery tokens and the contact stamps and load them after a
restart, so a restart needs no new bundle exchange (the cursor of the token chain must survive; it is written on every
`StateChanged` event and when the engine stops).

## Strings

`tools/localization/android-strings.mjs` turns `pizzini/Localization/<code>.json` into `values*/strings.xml` for all 24
languages, for exactly the keys in `android/app/localization/keys.json`. Resource name = slug of the key plus six hex digits of its
SHA-256; `%@` becomes `%1$s`, `%lld` and `%u` become `%1$d`; plural objects become `<plurals>`; output is sorted and
byte-stable. `--check` (CI) fails when a committed file is stale, `--selftest` checks the generator, `--index` lists
name and key. Strings that are new on Android are listed under `"new"` in `keys.json` with a translator comment; until
`android/app/localization/new/<code>.json` exists for a language, Android shows English for them.

## Build and test

```bash
export JAVA_HOME=/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home
export ANDROID_HOME=/opt/homebrew/share/android-commandlinetools
cd android
./gradlew :core:test :app:testDebugUnitTest          # JVM: storage, QR, view models, engine against a loopback relay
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

Not added: SQLCipher, any HTTP client, any Google Play Services or Firebase artifact.

## Measured (2026-12-02, MacBook, emulator `android-35 google_apis arm64-v8a`, headless)

* Reproducibility: `:app:assembleRelease` twice, in two copies of the checkout with two Cargo target directories, strict
  dependency verification: both unsigned APKs 63,172,750 bytes, SHA-256
  a2281c4bba8082930420092cf5116e60c04e10632d0950f446c728d791ca1bc3 (same machine only; CI repeats it on Linux).
* Tor bootstrap to 100 percent 4.1 s, first production relay connected 2.0 s later, its STATUS answer 0.2 s after that; the
  relay's `binary_sha256` (7940933e...) is in the signed log.
* Two engines in one process through the production relays over Tor: first contact 1.6 s, text 0.7 s, delivery confirmation
  1.1 s, reply 0.4 s; zero `java.net.Socket` created. Whole test 13 s.
* JVM: 47 tests (engine test against a loopback relay 8 of 8 runs green), `cargo test --workspace` 356 passed.
* Real app on the emulator: onboarding, home with "All relays online." Screenshots are black (`FLAG_SECURE`).

## Open risks

* Not run against an iPhone yet; the 1:1 wire behavior is that of the Rust core, which replays the Swift golden vectors.
* The Keystore on the emulator is software only; StrongBox and TEE paths are untested on hardware.
* R8 is off (JNA and UniFFI keep rules untested in a minified build), so the APK is large.
* Process death while a token chain advanced but before `StateChanged` was written would reuse token indexes; the window is
  milliseconds, but what the relay does with a reused index (and whether a chain refresh then repairs it) was not tested.
* Tor and the links stop when the app leaves the screen and Stay reachable is off; there is no Doze handling beyond the foreground service.
* `compileSdk 37` is required by the current AndroidX releases; CI installs `platforms;android-37.0`.
