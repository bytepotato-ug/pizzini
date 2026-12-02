# Backup, device transfer and linked devices: design

Status: sections 1 and 2 are **implemented** (2026-12-02, see "Implementation
status" below, wire formats in `docs/PROTOCOL.md` 11.8 and 21). Section 3 (linked
devices) is **implemented on the client** (2026-12-02, see "Implementation status
and deviations (section 3)" at the end, wire formats in `docs/PROTOCOL.md` 7.13,
11.9 and 21.5; the relay side was done before). Roadmap Phase 2, items 2 and 3.
Each part lists the wire changes, so `docs/PROTOCOL.md` can be updated in the same
change that implements it.

The three features build on each other, so they ship in this order:

1. Session refresh (prerequisite for both others).
2. Device transfer and encrypted backup.
3. Linked devices.

## Implementation status and deviations (sections 1 and 2)

Code: `pizzini/pizzini/SessionRefresh.swift`, `ChatStore+SessionRefresh.swift`,
`pizzini/pizzini/Backup/`, `crypto-core/src/store.rs` (`SealReceiveError::Ratchet`),
schema v4. Tests: `SessionRefreshTests`, `SnapshotTests`, `BackupFileTests`,
`RecoveryKeyTests`, `TransferChannelTests`, `BackupHardeningTests` and the Rust tests in `crypto-core`.

Where the implementation differs from, or adds to, the design text below:

1. **Session refresh travels on the no-token chain-seed frame** (frame 13), not
   as an ordinary SEND. After a restore the contact's chain for us is gone, and
   a SEND without a token is dropped by the relay. The receiver accepts kinds
   `0x0B` and `0x12` on that frame (PROTOCOL.md 7.8).
2. **Detecting "authentic but undecryptable"** needed a crypto-core change: a new
   FFI entry `pizzini_store_seal_receive_v2` returns `PIZZINI_ERR_RATCHET` with
   the verified sender and reports whether the inner message was a PreKey
   message. A changed identity key (`UntrustedIdentity`) is deliberately not a
   ratchet failure.
3. **Bundle cooldown.** The contact's 6-hour bundle-serve cooldown still applies
   to the BUNDLE_REQUEST of a refresh. A refresh attempted inside that window
   gets no bundle and is retried at the next failure within the rate limits
   (1 per 10 minutes, 3 per day). Not changed here: relaxing the cooldown would
   weaken the one-time pre-key budget it protects.
4. **The transfer handshake is Noise NKpsk0, not plain NK**: the QR's random code
   is the pre-shared key, so only someone who saw the QR can start one.
   **Added: a six digit check number** derived from the handshake hash, shown on
   both phones; both users confirm it before any data moves. Without it, whoever
   connected first after the QR was photographed would be accepted as the old
   phone.
5. **The backup cipher is ChaCha20-Poly1305** (the design allowed either AEAD),
   Argon2id with 128 MiB, 4 passes (the database key: 64 MiB, 3). The app keeps
   the derived set key (not the recovery key) in the Keychain, `ThisDeviceOnly`,
   so later backups need no typing, and a per-file random salt gives each file
   its own key. The duress wipe erases that key.
6. **What the snapshot contains** (PROTOCOL.md 21.1): the SQLCipher tables including
   the libsignal store, the delivery outbox (so delivery ticks survive) and the
   attachment files that chat rows reference. The delivery-token chain cursors
   and serve timestamps of every contact are written as NULL; fresh chains are
   minted, registered and shipped after the import (transfer) or together with
   the session refresh (restore).
7. **`onboarding_completed` and the Face ID flag are reset** by the import, so the
   new phone finishes the notification and lock steps of onboarding itself.
8. **Backup reminder** is an in-app banner plus the setting; Pizzini sends no
   notification for it.
9. `NSBonjourServices` is an array and cannot be written as an `INFOPLIST_KEY_*`
   build setting; it lives in `pizzini/pizzini-Info-Bonjour.plist`, merged into the
   generated Info.plist. `NSLocalNetworkUsageDescription` is an `INFOPLIST_KEY`.
10. **A connection that drops after everything was sent is "outcome unknown", not
    a failure** (PROTOCOL.md 21.3, rules 4 and 5). The old phone stays offline
    (persisted, survives a relaunch) and asks the user; the new phone, if it
    committed, stays offline too and tells the user to erase the old phone. A
    late confirmation over a fresh handshake with the same QR material can settle
    it within 10 minutes, also after a relaunch (the material is in the Keychain,
    this device only, 10 minutes). This closes the case where a reset TCP connection on the
    LAN left both phones with one identity and a message that said "nothing was
    erased, try again".
11. **The old phone is fully offline before the snapshot** (PROTOCOL.md 21.3, rule 1),
    the new phone goes online only after CONFIRMED was sent, and the old phone
    erases itself after a 10 second countdown with a Stop button. The scan screen
    warns to scan only the code on one's own new phone.
12. **A restored backup never reuses its sessions.** Every session is dropped
    before the first connection and replaced through the refresh of section 1;
    messages typed meanwhile are held in the encrypted database (table
    `held_messages`, schema 5) and survive a relaunch. Group sender keys: the
    restored own chain is forgotten, a new chain is minted and distributed once a
    member session exists, group messages are held until then (PROTOCOL.md 11.8).
13. **Settings from a snapshot are checked** (relay host, auto-lock), the screenshot
    self-test cache is dropped, expired ledger entries are not restored, and a
    table added after a backup was written may be absent from that backup.
14. **Creating a backup and changing the recovery key ask for Face ID or the
    passcode.** The set key stays on the phone, so this phone can create and read
    its own backups until it is erased or the key is replaced; the recovery key is
    what a new phone needs. The wipe counts a failed erase of that key as an
    incomplete wipe and removes backup files, spools and import staging.
15. **Refresh abuse:** replays of old PreKey envelopes do not trigger a refresh
    (PROTOCOL.md 11.8), and a bundle is used at most once per peer.

## 1. Session refresh

### Problem

When the inner ratchet decryption fails for a sealed envelope whose outer
sealed-sender layer verified, the reference client only logs it
(`pizzini/pizzini/ChatStore.swift`, "sealed decrypt failed"). A device restored
from a backup, or a peer that lost its session, would then lose every message
silently and forever.

### Design

- On a ratchet failure from a known, unblocked contact, the receiver archives
  the broken session, fetches the contact's pre-key bundle (BUNDLE_REQUEST,
  section 7.6 of the protocol, with the usual hashcash) and sends one message of
  a new inner kind `sessionRefresh` (empty body) as a PreKey message. The peer's
  libsignal replaces its session on processing it.
- Rate limit: at most one refresh per contact per 10 minutes, and at most
  3 per contact per day, so a stream of garbage cannot make us burn the peer's
  one-time pre-keys.
- Both sides show one system row in the chat: "The secure session was renewed.
  Messages sent in the last moments may be missing." The safety number does not
  change (same identity keys); the app says so in the row.
- The outer sealed-sender sender must be a contact; otherwise nothing happens
  (no oracle for strangers).

Wire change: one new inner kind, body empty. Receiver rule: process only as a
PreKey message; a `sessionRefresh` on an existing session is a no-op.

## 2. Device transfer and encrypted backup

### What is transferred

One snapshot of the SQLCipher database (contacts, chats, attachments the user
kept, settings, and the libsignal store including the identity key and the
sessions) plus the attachment files. The passcode, duress passcode, Secure
Enclave key wrap and APNs token are device-bound and are set up again on the new
device.

### Device transfer (phone to phone, both present)

1. New phone: "Transfer from my old phone" shows a QR code with a fresh X25519
   public key, a 32-byte random code and the new phone's local network service
   name.
2. Old phone scans it (after Face ID / passcode). Both connect over the local
   network (Network.framework, Bonjour, peer to peer Wi-Fi allowed, no
   internet). The channel is a Noise `NK`-style handshake: the old phone knows
   the new phone's static key from the QR, the code binds it to this session.
   Every byte is encrypted and authenticated (ChaCha20-Poly1305).
3. The old phone goes offline, streams the snapshot and the attachments, then,
   after a short countdown the user can stop, deletes its own identity and data
   with the same cryptographic erasure as the duress wipe, but only after the new
   phone confirmed the complete, verified snapshot (hash over all chunks). If the
   answer never arrives it stays offline and asks the user (implementation note 10).
4. Only then the new phone re-registers with the relays (HELLO with the same identity),
   registers fresh delivery-token chains and ships the seeds to every contact,
   and registers its own APNs token.

Why the old phone must stop: two devices with the same identity and the same
ratchet states would fork the sessions. Only one copy may stay active.

No relay, no Apple service and no internet sees any of it.

### Encrypted backup (one device, for loss or a phone without the old one)

- The user turns it on in Settings. The app generates a 128-bit recovery key and
  shows it once as 8 groups of 4 characters (base32, no ambiguous letters). The
  user writes it down; the app asks for three of the groups again before it
  enables backups.
- Backup file: the same snapshot, encrypted with a key derived by Argon2id from
  the recovery key (fixed salt per backup set, parameters at least as strong as
  the database key), AES-256-GCM or ChaCha20-Poly1305 in 64 KiB chunks with the
  chunk index and total count in the associated data, so truncation, reordering
  and swapping are detected.
- Where it goes: a folder the user chooses through the Files app (an external
  drive, a USB stick, a cloud provider if they want). Pizzini itself uploads
  nothing anywhere. The app reminds the user if the newest backup is older than
  the interval they picked (off, daily, weekly).
- Restore: on a fresh install, "Restore from backup", pick the file, type the
  recovery key. Sessions in the backup are older than the peers' state, so the
  app drops every restored session, holds outgoing messages until a new one
  exists and sends `sessionRefresh` to every contact after the restore; section 1
  also runs for any message it cannot decrypt.
  The FAQ says plainly that messages sent between the backup and the restore are
  lost.
- The duress wipe does not touch backup files the user stored elsewhere; the
  FAQ says so, because a backup on a seized laptop is outside the app's reach.

Wire change: none besides section 1.

## 3. Linked devices (iPhone, iPad, later Mac)

### Model

The Signal model: every device of an account shares the account's identity key
pair, and each device has its own device id (1 = primary) and its own libsignal
sessions. A peer encrypts each message once per device of the recipient. The
safety number stays the same no matter how many devices are linked.

### Device list

- Signed device list: `u8 version=1 || u32 counter || u8 n || n × (u8 device_id ||
  u64 added_at)`, XEd25519 over `u16_be(len(tag)) || "pizzini.device-list.v1" ||
  list`, signed with the identity key. The counter strictly increases; a peer
  keeps the highest list it has seen.
- Distributed to every contact in a new inner kind `deviceList` and included in
  the bundle response. Maximum 5 devices.
- A peer accepts sealed envelopes only from `(identity, device_id)` pairs in the
  newest list it holds for that contact.

### Relay changes (protocol version 4)

- HELLO v4 carries `device_id` (u8) inside the signed bytes. The relay keeps
  routes, offline queues, push tokens and delivery-token chains per
  `(peer_id, device_id)` instead of per `peer_id`. Version 3 clients map to
  device 1, so old apps keep working during the rollout.
- SEND carries the destination device id. The relay never learns how many
  devices an account has beyond the routes it sees connect.

### Sending

- To a contact: one sealed envelope per device in the contact's list.
- To yourself: a new inner kind `sentTranscript` (`[16] message_id || u64 sent_at
  || u16blob recipient_peer || body of the original kind`) to each of your own
  other devices, so every device shows the full conversation. Read state syncs
  the same way (`readSync`).
- Groups: sender-key distribution messages go to every device of every member;
  group messages themselves stay one sender-key ciphertext per sending device,
  fanned out pairwise as today.

### Linking flow

1. New device: "Link to my iPhone" shows a QR with a fresh X25519 key and a code.
2. Primary scans it, confirms with Face ID, and sends over the relay (sealed to a
   one-time provisioning address derived from the QR, or over the local network
   as in section 2) a provisioning message: identity key pair, the next device
   id, contacts, settings and, if the user wants, recent history.
3. Primary publishes a new device list. Contacts start encrypting to the new
   device with their next message.
4. Unlinking: primary publishes a list without the device; the removed device
   wipes itself when it sees the list. A lost device is removed the same way.

### Security notes for the FAQ

- Every linked device holds the identity key. Anyone who controls one linked
  device can read new messages and impersonate the account until the device is
  removed. The device list is visible in Settings and every change shows a
  system row in all chats.
- The duress passcode wipes only the device it is entered on; the FAQ must say
  so, and Settings offers "Remove all other devices" next to it.

## Order of implementation and tests

Each part ships with: protocol section update, codec tests with malformed input,
receiver-rule tests, a two-simulator end to end run, the FAQ update, and the
translations for every new string (translator plus reviewer per language).

## Implementation status and deviations (section 3)

Code: `pizzini/pizzini/Devices/` (`DeviceList`, `DeviceMessages`, `DeviceDirectory`,
`ChatStore+Devices`, `ChatStore+DeviceRelay`, `ChatStore+Linking`, `LinkProvisioning`,
`LinkFlow`, `LinkedDevicesViews`), `swift/Sources/PizziniCryptoCore/RelayWire.swift` and
`RelayClient.swift`, `crypto-core/src/store.rs` (device ids, receive gate, store v4),
schema v6. Tests: `crypto-core/tests/linked_devices.rs`, `LinkedDevicesCodecTests`,
`RelayWireV4Tests`, `MultiDeviceConversationTests`, `LinkedDevicesStorageTests`,
`LinkProvisioningTests`, `RelayLinkedDevicesIntegrationTests` (needs a local relay).

Where the implementation differs from, or adds to, the design text above:

1. **The device list is never inside the bundle response.** The bundle format rejects
   trailing bytes, so a list in it would break every older app. The signed list travels
   in its own sealed `deviceList` envelope, sent when it changes and each time a chain
   from that contact is installed. A contact without a list is device 1.
2. **Only device 1 publishes lists**, for every account. All devices hold the identity
   key and could sign one, so this is an application rule, not a cryptographic one
   (the FAQ says so). A lost primary cannot be replaced by promoting a linked device;
   restoring a backup as device 1 is the way.
3. **Linking uses the transfer channel only** (local network, Noise NKpsk0, check
   number), not a relay mailbox. The provisioning is a snapshot of kind 3 (21.5).
   It contains a NEW libsignal store for the new device, never the main device's.
4. **The new list is signed before linking and published after CONFIRMED**, byte for
   byte; a failed link publishes nothing and a new device that had imported wipes itself.
5. **Relay protocol version.** The live relays run version 3. Device 1 speaks version 4
   only when a device other than 1 exists anywhere it talks; the detection and the
   fallback are in 7.13.10. A linked device cannot use a version 3 relay.
6. **Transcripts cover one-to-one chat text and replies.** Edits, deletes and reactions
   are not mirrored to the other devices; attachments and group messages sent from one
   device do not appear on the others (a group message reaches the members' devices, not
   our own other devices). The history copy at linking time is text only, 30 days, optional.
7. **Group state is not synchronised between our devices.** A linked device starts
   with the groups of the provisioning snapshot but forgets the main device's sender-key
   chains and makes its own when it first sends; a membership change made on one of our
   devices reaches the other only through the group operations the other members send
   (their fan-out includes all our devices). Distribution of our sender keys, group
   operations and bootstraps goes to every device of every member.
8. **A device that is removed erases itself only when it receives the new list** (cryptographic
   erasure, `duressWipe`). A lost device that never connects keeps its data until then, but
   contacts stop encrypting to it as soon as they hold the new list, and its sessions
   are dropped on the main device.
9. **Per-device ratchet failures** are repaired by dropping that device's session and
   asking for a new bundle (rate limited to one request per 10 minutes); the
   `sessionRefresh` envelope (section 1) is used for device 1 only.
10. **Contacts on older apps** reach only the main device and cannot answer a bundle
    request of a linked device, so a linked device and such a contact cannot talk until the
    contact updates. The main device always works.
11. **The duress passcode wipes only the device it is entered on**; Settings offers
    "Remove all other devices" next to it, and the footer and the FAQ say so.

