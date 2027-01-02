# Pizzini roadmap: from private beta to flagship

Status: draft, 2026-12-01, updated 2026-12-03 (see "Done on 2026-12-03, and what remains"). Nothing here is committed work until a phase is started.

## Goal

A messenger that a security researcher, a journalist and a normal person can all
recommend without footnotes. Fully open source (AGPL-3.0-or-later, already the
case), verifiable, and pleasant enough for daily use.

The method: take what the strongest projects do best, adopt it where it fits
Pizzini's hard rules (README, "Hard rules"), and say so openly where we decline.

## Where Pizzini stands (measured 2026-12-01)

Ahead of most:

- Hybrid post-quantum key agreement (X25519 + ML-KEM-1024, PQXDH) and the
  SPQR triple ratchet via libsignal. bitchat has no post-quantum cryptography
  at all (`BRING_THE_NOISE.md` lists "Kyber integration plans").
- No phone number (a stable public identity key instead of a number), Tor-only
  transport, sealed sender, account-free relays with bounded encrypted queues
  (`docs/SECURITY-MODEL.md` 6), hashcash on first contact, signed transparency
  log, reproducible relay builds.
- Device hardening: SQLCipher with Secure-Enclave-derived key, duress wipe to a
  fresh-install state, screenshot and capture shields, no automatic media.

Missing for a flagship:

| Area | Gap |
| --- | --- |
| Platforms | iOS and a native Mac app (`docs/MAC.md`). Android: a native app on Google Play (`docs/ANDROID-APP.md`) on a shared Rust client core that holds the relay protocol, envelopes, tokens, groups, message actions, attachments, storage (SQLCipher), backup, transfer and linked devices (`docs/ANDROID.md`): 1:1 and group chats over Tor, files and photos, UnifiedPush, linked devices, backup and transfer, and since 2026-12-12 voice notes (interoperable with the iPhone), app passcode and duress passcode, blocking, chat search and the full FAQ. Not yet: the iOS app on the shared core. |
| Everyday features | Voice notes, replies, edits, delete for everyone and reactions are built (Phase 2, item 1; `docs/PROTOCOL.md` 11.7). Open: verification on real devices and on a second phone. |
| Devices | Device transfer, encrypted backup and session refresh are built (Phase 2, item 2; `docs/DEVICES-AND-BACKUP.md` sections 1 and 2, `docs/PROTOCOL.md` 11.8 and 21). Open: a real two-phone run. Linked devices are built (`docs/DEVICES-AND-BACKUP.md` section 3, `docs/PROTOCOL.md` 7.13, 11.9, 21.5) and the live relays speak protocol 4 since 2026-12-02 (transparency log entry 6); open: a real run with two devices. |
| Calls | None. |
| Offline | No transport without internet. |
| Metadata | Relays see recipient address, timing, size. One operator runs all relays. Since 2026-12-03 the link to the relays runs through a post-quantum channel with pinned keys (`docs/PROTOCOL.md` 7.14), which keeps it from a recording of Tor traffic but not from the relays. |
| Authentication | Classical XEd25519 signatures remain, and since 2026-12-03 post-quantum layers sit next to them: pair key, ML-DSA-65 identity, device lists, group signatures, relay channel. Limits (trust on first use, protection only between builds that have them, version 2 groups) are in `docs/SECURITY-MODEL.md`. The transparency log is signed with Ed25519 and SLH-DSA since 2026-12-01. |
| Trust | No external audit yet. |
| Languages | The iOS app and the Android app ship in 24 languages (English and 23 translations; `Localizable.xcstrings`, `android/app/localization/`). |
| Operations | Relays deleted on 2026-10-23 (onion keys backed up, see "Phase 0"). |

## Done on 2026-12-03, and what remains

Details of what protects what, and the limits, are in `docs/SECURITY-MODEL.md`.

Done:

- Shared Rust client core, stages 3 and 4 (`docs/ANDROID.md` 3.6 and 3.7): the SQLCipher store in Rust, backup, transfer and linked devices in the core, group traffic of linked devices, only device 1 signs group operations, a fork rule for contested epochs, a two lane queue for operations that arrive early.
- Android app on Rust storage (`docs/ANDROID-APP.md`), with UnifiedPush.
- Security hardening, phases 0 to 5 of the internal review: session replacement guard (`docs/PROTOCOL.md` 11.8), per-contact pair key (11.10), post-quantum identity `Q_id` with pinned fingerprint and safety number v2 (11.11, 14), post-quantum device lists, device keys and version 3 group signatures (11.12, 13.10), post-quantum relay channel with HELLO version 5 (7.14), hybrid P-256 and ML-KEM-1024 wrap of the database seed on iOS and macOS 26 and later (`docs/MAC.md`).
- Relay hardening: bundle request limits per requester and per recipient device, bounded HELLO replay set, a pin of `Q_id` at the relay with a refusal notice (7.6, 7.4, 7.14.5).
- Relay releases with transparency log entries 8 and 9 (entry 9 is relay build `6e10234`, which carries the channel keys), both signatures verified.

Remains:

- Android screens for linked devices, backup and transfer (the core has them).
- The iOS app on the shared core.
- Rollback detection of local storage: done on 2026-12-03 (PROTOCOL 21.6). Open: measuring it on a real iPhone and Android phone, and Keystore rollback resistance on Android, which has no public API.
- Tests on real devices: the Secure Enclave ML-KEM wrap, Android StrongBox and TEE, a run between two phones for transfer, backup and linking, Android against a real iPhone.
- Cutting off plain relay connections with `PIZZINI_RELAY_REQUIRE_CHANNEL`, once old app versions are out of use. The relays accept plain connections today (7.14.4, 7.14.10).
- Loading the relay channel keys through systemd credentials with the next relay release: relay 6e10234 refuses the credentials directory because it demands mode 0400 there (7.14.8); the first rollout runs on `PIZZINI_RELAY_CHANNEL_KEYS`.
- Channel key fingerprints in the signed log entries, and the app checking them (7.14.7).
- Publishing the pins needed to rebuild a relay release (`docs/VERIFYING.md` 2a).
- Independent relay operators, an external audit.

## What we take from whom

| Source | Adopt | Decline |
| --- | --- | --- |
| Signal | libsignal (done), linked devices (Sesame), RingRTC for calls (AGPL, compatible), encrypted backups, reproducible Android builds, published protocol specs | Phone numbers, central account server |
| bitchat (iOS code is public domain) | Arti in process instead of C tor, Bluetooth mesh as an offline transport, per-release source manifest (`docs/VERIFYING-A-BUILD.md` there), fail-closed Tor with stall detection, rotating on-air IDs | Nostr as message transport (public relays, secp256k1, no PQ), Cashu wallet, public channels and feeds. bitchat Android is GPL-3: ideas only, no code |
| SimpleX | Recipient-chosen, rotating delivery queues so no long-lived ID exists on any relay; anyone can run a relay and pick it | |
| Briar | Store-and-forward sync over Bluetooth and local Wi-Fi when the internet is down | |
| Threema | Paid app without phone number, published audits, open source client | |
| Molly | Passphrase-locked database and RAM wipe (largely done already) | |
| Session | | Dropped forward secrecy. Counter-example, cited in the FAQ |

## Phases

Order matters more than dates. Each phase ends with a public release and a
changelog that names what was adopted from whom.

### Phase 0: foundation

1. Clean up branches: `fix/logic-review-findings` is 12 commits ahead of and
   13 behind `main`; merge or close it. Review `wip/*` and
   `claude/cve-2026-28950-privacy-*`, then delete what has landed.
2. Update libsignal from v0.93.2 to the current release; re-run the full test
   suite and the PQXDH roundtrip example.
3. Bring the relays back from the backup taken on 2026-10-23 so the onion
   addresses stay the same (`pizzini2/3/4…onion`). Three small servers.
4. Evaluate Arti in process (bitchat's `localPackages/Arti` and
   `docs/ARTI-BINARY-PROVENANCE.md` as reference). Client side only; relays
   can stay on C tor. Decide on measured bootstrap time, binary size and
   onion-client stability, not on taste.
5. Localization infrastructure (string catalog), then the 24 house languages.
6. Write the protocol specification (`docs/PROTOCOL.md`) with test vectors, so
   a second client can be built from the document alone.

### Phase 1: trust

Started 2026-12-01. Done: items 1 to 4 (item 3 as a decision, see
`docs/APP-ATTEST.md`). Item 5: applications drafted, not yet sent.

1. Per-release `SOURCE-MANIFEST.txt` (tag, commit, tree hash, SHA-256 per file)
   from CI, plus `docs/VERIFYING.md`.
2. Transparency log and operator key on SLH-DSA (hash-based, independent of
   lattices) alongside Ed25519, both verified.
3. App Attest and strict ATS (release gates already listed in the README).
   Strict ATS is in place. App Attest is declined as a relay gate
   (`docs/APP-ATTEST.md`): it would shut out source builds and Android,
   talk to Apple outside Tor and give relays a stable ID.
4. `SECURITY.md`, `/.well-known/security.txt` on pizzini.app, public hall of
   fame for reports.
5. External audit. Apply to the Open Technology Fund Red Team Lab and to
   NLnet/NGI first; both fund audits of open source privacy tools. Paid audit
   only if both decline, and only after Daniel's yes.

### Phase 2: everyday messenger

1. Voice notes (Opus), replies, edits, delete for everyone, reactions complete. Built with tests and translated into all 23 languages; still to do before it counts as done: a test on real devices (microphone, screenshot shield, context menus).
2. Encrypted backup and device transfer (QR-initiated, local network). Built with tests, including session refresh, and translated; still to do before it counts as done: a run between two real phones.
3. Linked devices (iPhone + iPad + Mac), following Signal's Sesame model. Built with tests and translated, relays on protocol 4 since 2026-12-02; still to do: a real run with two devices.

### Phase 3: platforms

1. Mac app from the same SwiftUI code base. Built as a native macOS app (`docs/MAC.md`), translated, and run signed with a development profile on a registered Mac (keychain and Secure Enclave tests pass); still to do before it counts as done: push and linking against a real iPhone, and a Mac App Store archive.
2. Android app in Kotlin/Compose on the same Rust core (UniFFI instead of the
   hand-written C ABI, shared with iOS). Reproducible build, F-Droid and Google
   Play. Plan and stages in `docs/ANDROID.md`: the protocol and state logic moves
   into a shared Rust client core instead of being ported to Kotlin. Done
   (2026-12-02): stage 0 (UniFFI bindings, Kotlin module, CI with a
   reproducibility check), stage 1 (relay wire format and client, envelopes,
   tokens, contact cards, session refresh, outbox) and stage 2 (groups, message
   actions, attachments), each replaying golden vectors recorded by the Swift
   app; a first Android app for 1:1 text over Tor (`docs/ANDROID-APP.md`). Done
   (2026-12-03): the Android app on the stage 2 API, push for Android
   (UnifiedPush, `docs/PROTOCOL.md` 7.10a), storage in Rust (stage 3) and devices
   and backup in the core (stage 4). Next: the Android screens for devices,
   backup and transfer, then the iOS app moves onto the shared core.
3. No web client, deliberately: a browser cannot hold keys the way the Secure
   Enclave or StrongBox do. Stated in the FAQ.

### Phase 4: metadata and offline

1. Recipient-chosen, rotating delivery queues (SimpleX model) so relays never
   see a stable recipient ID.
2. Size padding to fixed buckets for every frame type.
3. Independent relay operators: relay operator guide, Docker image, signed
   relay directory, user-selectable custom relays.
4. Bluetooth mesh transport (bitchat model) carrying the same sealed-sender
   envelopes, with rotating on-air IDs from day one.

### Phase 5: calls

1. Voice calls over Tor (Opus at low bitrate, RingRTC as the base).
2. Video only as an explicit opt-in with a direct connection, after a clear
   warning that it reveals the IP address to the peer.

## Open decisions for Daniel

1. Business model, decided 2026-12-26: free download, 3 days with everything,
   then one in-app purchase at 1.99 EUR, no subscription, at Apple and Google
   Play. Open: whether to offer free builds via F-Droid (flavor `foss`).
2. Name: "pizzini" are the coded notes of a Mafia boss. Memorable, but a press
   and app-review risk for a messenger that wants to be taken seriously.
3. Restart of operations at all (Phase 0, step 3 costs three small servers).
