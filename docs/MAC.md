# Pizzini for Mac

Status: built and unit tested; since 2026-12-02 also run signed with a development profile on a registered Mac (MacBook M5 Max): keychain and Secure Enclave tests pass and the app starts. Push, linking with a real iPhone and a Mac App Store archive are still open (see "Not yet verified").
Roadmap: Phase 3, item 1 ("Mac app from the same SwiftUI code base").

The Mac app is a native macOS app (not Mac Catalyst, not "Designed for iPad") built from the same sources and the same
Xcode target as the iPhone app. Same bundle ID `com.bytepotato.pizzini` (one purchase for both, one APNs topic), macOS 15
as the deployment target (the generation of iOS 18), Apple silicon and Intel.

Its main use is as a **linked device of an iPhone**: the Mac shows a code, the iPhone scans it
(`docs/DEVICES-AND-BACKUP.md` section 3). Onboarding offers that first. Using the Mac as an account of its own is
possible and tucked under "Other ways to start".

## How the build is put together

- **One target, three SDKs.** `SUPPORTED_PLATFORMS = iphoneos iphonesimulator macosx`, `SDKROOT = auto`. Platform
  specific build settings use `[sdk=macosx*]` (entitlements, runpath). The UI tests stay iOS only.
- **Same sources, `#if os(iOS)` / `#if os(macOS)` only where needed.** The seam is `PlatformSupport.swift` (lifecycle
  notification names, haptics, pasteboard, audio session, push registration, a few SwiftUI modifiers that exist on one
  system only). Anything with a security consequence is not hidden in that seam: it has its own file under `Mac/` or is
  iOS only on purpose.
- **Rust core.** `scripts/build-xcframework.sh` builds `aarch64-apple-darwin` and `x86_64-apple-darwin` with the `arti`
  feature and lipos them into one `macos-arm64_x86_64` slice next to the iOS slices (`BUILD_MACOS=0` skips it,
  `MACOS_ARCHS=arm64` builds Apple silicon only). One cargo run per target: a single run with several `--target`
  flags that includes the host triple fails on Xcode 27 / macOS 27 ("can't find crate for proc_macro_error_attr3").
  `MACOSX_DEPLOYMENT_TARGET` is deliberately not set for cargo: with Xcode 27's linker it makes the host proc-macro
  dylibs unloadable ("mis-aligned LINKEDIT string pool"). The C objects are pinned to macOS 15 through
  `CFLAGS_<target>`; one blake3 object still reports a newer minimum at link time (a warning, nothing runs there that
  needs the newer OS).
- **SQLite.** `crypto-core/Cargo.toml` no longer enables `static-sqlite` on macOS either: the bundled SQLite collided
  with the SQLCipher amalgamation (hundreds of duplicate `sqlite3_*` symbols). Arti's `sqlite3_*` references resolve to
  the amalgamation, as on iOS.
- **Package.swift.** `.macOS(.v15)`. The C tor targets (`TorCore`, `PizziniTorObjC`) are now declared only when
  `PIZZINI_C_TOR=1` (declared and unused they still made Xcode demand `build/Tor.xcframework`, which a clean checkout
  does not have), and even then only for iOS. **Tor on the Mac is Arti only.**
- **Localization.** `catalog.mjs` extracts keys from an iOS build, so strings that exist only in Mac code are invisible
  to it. `node tools/localization/catalog.mjs` therefore builds the Mac app as well and takes its keys (since 2026-12-02 by default; `--no-macos` skips it for quick iterations only, a catalog written that way loses the Mac-only strings).

## What differs on macOS, and why

| Area | iOS | macOS | Why |
|---|---|---|---|
| Window layout | tab bar, one stack per tab | `NavigationSplitView`: contacts and groups in the sidebar, chat in the detail column; "My code" sheet; Settings in their own window | Mac convention; the sidebar is the same `ContactsListView` |
| Settings | tab | `Settings` scene (Command-comma), with its own lock and shield layers | A separate window is not covered by the main window's overlays |
| Menus | none | File > New Chat (Command-N), Pizzini > Lock Now (Command-L), Window > Open Pizzini (Command-0); "New Window" removed | one window, one store. Guideline 2.4.5: the main window can always be reopened from a menu. A `WindowGroup` plus the Dock reopen handler plus the explicit command |
| Closing the window | n/a | the app keeps running (relay connection, APNs) | the Dock click and the command bring the window back |
| Screenshot and capture protection | secure text field layer trick (`WindowSecureMask`), self test, degraded banner | `NSWindow.sharingType = .none` on every window the app owns, applied the moment a window exists (`MacWindowGuard`) | a documented API, stronger than the iOS trick. Measured on macOS 27: `screencapture -l <window id>` of the running app fails with "could not create image from window" |
| Privacy shield | separate `UIWindow` at alert level | opaque black borderless child window over every app window (title bar included) while the app is inactive, and over a minimised window (the Dock keeps a snapshot) | Mission Control, App Expose and the Dock thumbnail would otherwise show a chat |
| Recording monitor | `UIScreen.isCaptured`, external display scenes | stand-in that never fires | there is no public signal on macOS; the protection is the window server exclusion above |
| App lock | Face ID / passcode | `LAPolicy.deviceOwnerAuthentication`: Touch ID, Apple Watch or the login password; same app passcode and duress code | same `LockManager` |
| Auto lock clock | `CLOCK_UPTIME_RAW` (stops in sleep) | `CLOCK_MONOTONIC_RAW` (counts sleep) | a lid closed for an hour must count as an hour |
| Sleep | n/a | sleep and screen sleep start the auto-lock clock and raise the shield before the screen goes dark | a sleeping Mac is an unattended Mac |
| Modals when locking | `dismiss` on the root view controllers | `endSheet` on every attached sheet | same effect |
| Background connection | closed on background, `BGAppRefreshTask`, APNs | kept open while the app runs, App Nap disabled (`beginActivity`, idle system sleep still allowed); APNs and the NSE cover the time the app is not running | macOS has no `BGTaskScheduler` and no suspension to outlive |
| Keychain | data-protection keychain implicitly | `kSecUseDataProtectionKeychain = true` on every query, including the Secure Enclave key (`DBKey`) | the legacy file keychain has no accessibility classes and no Secure Enclave keys with access control |
| Text input | UITextField flags, input assistant bar | `NSTextView` flags (autocorrect, substitutions, completion, link and data detection, smart insert) and Writing Tools off, applied on begin-editing and re-checked each event loop pass | same threat: learned text on disk, plus Writing Tools |
| Clipboard | `UIPasteboard`, local only, 60 second wipe | `NSPasteboard` with `.currentHostOnly` (no Universal Clipboard), the concealed and transient marker types for clipboard managers, same 60 second wipe if nobody replaced the item | parity |
| Attachments | PHPicker, document picker, "Save to Files" | one open panel, "Save as" panel, drag and drop of files into a chat (open panel type list is the same allowlist) | no PHPicker on macOS |
| Quick Look | `QLPreviewController` | `QLPreviewView` in a sheet, only when the user enabled preview | same opt in |
| QR scanner, camera | yes | **none**: no scanner, no camera entitlement, no camera usage string. Contacts are added by pasting a contact link. Linking another device and transferring to a new phone start by scanning and are not offered on a Mac | a Mac is linked from the iPhone |
| Voice notes | `AVAudioSession` | no session (macOS has none); microphone entitlement | |
| Haptics | taps | none, and the setting is not offered | nothing to feel |
| Device integrity | jailbreak files, debugger, hook dylibs | no jailbreak check (the iOS indicators are normal on a Mac); debugger check in release builds and the hook dylib scan skipping `/System`, `/usr/lib`, `/Library/Apple` | the sandbox, hardened runtime and signature are enforced by the kernel |
| State restoration | n/a | off (`restorationBehavior(.disabled)`, `NSQuitAlwaysKeepsWindows`, secure restorable state off) | a restored window would reopen on the last chat |

## Entitlements (`pizzini-macOS.entitlements`, `pizziniNotificationService-macOS.entitlements`)

| Entitlement | Reason |
|---|---|
| `com.apple.security.app-sandbox` | App Store, and the extension must be sandboxed |
| `network.client` | relay connections over Tor (Arti), the transparency log fetch |
| `network.server` | linking: the new device (the Mac) listens on the local network for the iPhone that scanned its code (Bonjour `_pizzini-xfer._tcp`, `NSLocalNetworkUsageDescription`) |
| `device.audio-input` | voice notes |
| `files.user-selected.read-write` | attachments chosen or saved in panels, drag and drop, encrypted backup files |
| `application-groups` = `$(TeamIdentifierPrefix)group.com.bytepotato.pizzini` | badge counter shared with the extension |
| `developer.aps-environment` | APNs (spelled differently from iOS) |
| none for camera, contacts, location, photos library, USB, Bluetooth | not used |

The extension has the sandbox and the app group only.

**App group form.** iOS keeps `group.com.bytepotato.pizzini`. macOS uses the team-prefixed
`N3WYDR67GB.group.com.bytepotato.pizzini`: that form needs no portal registration and never raises the macOS 15 "would like
to access data from other apps" prompt that an unprovisioned `group.` identifier does. `SharedAppGroup.identifier`
(app) and its mirror in `NotificationService.swift` switch on `os(macOS)`; `MacPlatformTests` pins the app side.

**Keychain access group.** No explicit `keychain-access-groups`: the data-protection keychain uses the application
identifier, which the provisioning profile supplies.

## Secure Enclave and DBKey

`DBKey` creates and finds the Secure Enclave key with `kSecUseDataProtectionKeychain`. All Macs that run macOS 15 have a
Secure Enclave (Apple silicon, or an Intel Mac with a T2 chip), so there is no software fallback and none is added.
The chain is: random 32 byte seed, wrapped to the device, then Argon2id, then the SQLCipher key. The Argon2id and SQLCipher
steps and the weekly salt rotation (`PRAGMA rekey`) did not change; only how the seed is wrapped did.

### Hybrid seed wrap (iOS 26 / macOS 26 and later)

The seed used to be wrapped with the Secure Enclave P-256 key only (ECIES). Someone who images a seized device and later has a
quantum computer could recover the P-256 private key from its public key and open that wrap. On OS versions where CryptoKit
has `SecureEnclave.MLKEM1024` (iOS 26.0, macOS 26.0, the SDK says so in `CryptoKit.swiftinterface`) the seed is now wrapped
to two keys at once (`DBKeyHybridWrap.swift`, format version 2):

- Key: HKDF-SHA256 over `ecdhSecret (32) || mlkemSecret (32)`, with the recipient public keys, the ephemeral key and the KEM
  ciphertext in the info string. Changing either secret changes the key, so the wrap is at least as strong as the stronger
  scheme. The seed is sealed with AES-256-GCM, header and ciphertexts as AAD.
- ECDH is an ephemeral software P-256 key against the existing Secure Enclave P-256 key (`app.pizzini.db-wrap-key`).
  ML-KEM-1024 encapsulation uses the public key; decapsulation runs in the Secure Enclave. The ML-KEM handle (an opaque blob,
  useless off this device) is the Keychain row `db-key-wrap-kem`, after first unlock, this device only, like every other row.
- Item: the row `db-key-wrap` holds `"PZDBW" || version 2 || suite 1 || ephemeral P-256 (65) || ML-KEM ciphertext (1568) ||
  AES-GCM box (60)`, 1700 bytes. A legacy row is a bare ECIES blob and starts with 0x04, so the two cannot be confused. A
  magic with a version or suite this build does not know is never touched and reported as unrecoverable, not overwritten.
- Older OS: no ML-KEM, so the P-256 ECIES wrap is written and read exactly as before, and `db-key-wrap-kem` is never created.
  If the Secure Enclave refuses an ML-KEM key on a capable OS, the legacy wrap is kept and the next launch tries again.
- Migration: the first launch on a capable OS rewraps an existing seed. Steps: persist the ML-KEM handle, build the hybrid
  item in memory and open it again through the real keys, replace `db-key-wrap` in one Keychain update, read it back and open
  it once more (on mismatch the legacy item is put back). The database key does not change, so no rekey. The old item is
  REPLACED, not deleted: if `db-key-wrap` were missing, an older build would find a database without key material and unlink it
  (`SQLiteStorage.bootstrap`, orphan check 1).
- One way: after the update an older build cannot read the item. It fails the unwrap, shows the "key material unavailable"
  screen and deletes nothing; installing the current version again opens the database. The legacy ciphertext is deliberately not
  kept, since it would be the quantum-breakable copy. Nothing else reads the row: the Notification Service Extension does not
  link `DBKey` and never touches the seed, the Argon2id salt or the database key.
- Erasure: `eraseKeyMaterial` deletes `db-key-wrap`, then `db-key-wrap-kem`, then the rest. Without either handle the seed is gone.

Tested with software keys on the simulator and in the macOS CI job (combiner, format round trip, tampering, migration at every
crash point, rollback, older OS path); the Secure Enclave ML-KEM key itself can only be exercised on a device.

### Attachment files are outside the database

The Mac app uses the same attachment code as iOS (`pizzini/pizzini/Attachments/AttachmentSandbox.swift`). Received and sent files, and the chunk
files of a transfer that is still arriving, are plain files under `Application Support/attachments/` inside the app's sandbox container. They are
not encrypted with the database key; the SQLCipher key chain above covers the database only. The code asks for the file protection class
`completeUntilFirstUserAuthentication` and sets the backup exclusion flag on the directory. Whether the file protection class has an effect on
macOS, beyond FileVault of the volume, was not checked. The duress wipe erases the key material first and then deletes the attachment directory as a
separate file deletion (`pizzini/pizzini/Storage.swift:549-640 (eraseAndReinitialize)`), so the key erase does not cover the files (docs/SECURITY-MODEL.md 7).

### Rollback detection of the local database

The Mac app runs the same code as iOS (`RollbackGuard.swift`, protocol in docs/PROTOCOL.md 21.6). The counter outside the database
is a Keychain item of the data-protection keychain (`rollback.generation`, this device only, not synchronized), so it needs the
same provisioning profile as the key material: a host without one has no counter, the guard then reports "counter failing"
and detects nothing, and the tests that need the real item skip themselves (`KeychainTestSupport`). The weekly `rekey` and the
`VACUUM` of the key rotation are no state change (the TEMP triggers fire on row changes only). The Notification Service Extension
never opens the database and never touches the counter, so there is no second writer; the recovery runs in `ChatStore.init` of
the main app, before the relay connection. A Migration Assistant copy to a new Mac brings the database but not the device-only
items: the database key is gone as well, which is the existing "key material unavailable" screen, not a rollback alarm.

## Tests

Unit tests run on `platform=macOS` too. iOS only suites are wrapped in `#if os(iOS)` (BGTaskScheduler, UIScreen capture,
UITextField hardening) and have Mac counterparts where the behaviour exists (`MacPlatformTests`,
`TextInputHardeningMacTests`, `ScreenCaptureMonitorMacTests`). Tests that need real keychain items skip themselves with
a reason when the host has no provisioning profile (`KeychainTestSupport`).

## Signed local build on a registered Mac

Measured 2026-12-02 on a MacBook M5 Max registered as a development device (App Store Connect device `7JHQSJKSF3`,
platform MAC_OS) with two `MAC_APP_DEVELOPMENT` profiles for `com.bytepotato.pizzini` and its NotificationService
extension, signed with that Mac's own Apple Development certificate. A local xcconfig selects them per target:

```
CODE_SIGN_STYLE = Manual
DEVELOPMENT_TEAM = N3WYDR67GB
CODE_SIGN_IDENTITY = Apple Development
PIZZINI_PROFILE_pizzini = <uuid of the app profile>
PIZZINI_PROFILE_pizziniNotificationService = <uuid of the extension profile>
PROVISIONING_PROFILE = $(PIZZINI_PROFILE_$(TARGET_NAME))
APS_ENVIRONMENT = development
```

`xcodebuild test ... -destination 'platform=macOS' -xcconfig <that file>`: all 847 unit tests pass and none of the
keychain tests skips, so the data-protection keychain, the Secure Enclave key of `DBKey` and the passcode slots work on
macOS. The app starts, opens its encrypted store and shows onboarding; no -34018. Another Mac needs its own device
registration and its own development certificate; profiles are per Mac and are not committed.

**Onboarding is not a sheet on macOS.** AppKit refuses to quit while a sheet is attached to a window ("App termination
blocked by modal sheet" in the log, measured): with onboarding as a sheet, a new user could not quit with Command-Q.
It replaces the window content instead (`OnboardingPresenter` in ContentView.swift).

## Not yet verified on real hardware

- **Mac App Store archive and upload.** The macOS development profile is in place and accepts both app group forms
  (`group.com.bytepotato.pizzini` and `N3WYDR67GB.*`), with Push Notifications (development); a distribution profile
  and an upload have not been done yet.
- **Push on macOS**: token registration, the extension, the badge reconciliation.
- **Linking end to end** with a real iPhone (Mac listening, Bonjour, local network prompt, Noise channel).
- **Capture protection against ScreenCaptureKit based tools** (screen sharing, recorders): `sharingType = .none` is
  proven for `screencapture`; whether macOS 27 honours it for every capture API is not.
- **Dark mode, window resizing and Dock reopen behaviour** were looked at only in the error and empty states.
- **Touch ID prompt** (`LockManager`), voice notes with the microphone prompt, drag and drop of files into a chat
  Mission Control and Dock minimise covers.
- **Intel**: the x86_64 slice builds and links into the universal XCFramework; it was not run.
