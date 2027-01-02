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
   build setting; it lives in `pizzini/pizzini-Info-Bonjour.plist` (Mac) and
   `pizzini/pizzini-Info-iOS.plist` (iPhone, iPad), merged into the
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
    **The pair key is the exception that comes along** (PROTOCOL.md 11.10): it is
    part of the libsignal store blob in the snapshot, so the restored phone still
    holds the key it made with each contact, its first PreKey message carries the
    initiation tag, and the contact accepts the refresh without a prompt. A backup
    made before the key existed, or a reinstall without a backup, has no key: a
    contact that holds one holds the refresh and tells its user to scan the code
    of this phone again in person: one phone shows a pairing code, the other scans it (PROTOCOL.md 11.10, "Re-pairing in person").
    **So does the post-quantum identity** (PROTOCOL.md 11.11): the seed of `Q_id`
    and everything this phone pinned of each contact (the fingerprint, the
    verified key) are in the same store blob, so the restored phone has the same
    fingerprint its contacts pinned, its first PreKey message carries a valid
    proof, and they accept it without a prompt. A backup made before the key
    existed has none: loading never makes one, the restore flow can ask
    (`blob_lacks_pq_identity`), and a reinstall with the identity key only makes a
    NEW `Q_id` that contacts which pinned the old fingerprint refuse until this
    phone's card (a pairing code carries it, `?q=`) is scanned again in person.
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

One snapshot of the SQLCipher database (contacts, chats, the rows of attachments
the user kept, settings, and the libsignal store including the identity key and
the sessions) plus the attachment files. On iOS and macOS the files are not in
the database but plain files in the attachment directory (SECURITY-MODEL 7), so
the snapshot reads them from there and the receiving phone writes them there
again; on Android they are sealed files (ANDROID-APP.md, Persistence). The passcode, duress passcode, Secure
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

Every device of an account shares the account's identity key pair (the safety
number stays the same no matter how many devices are linked) and has its own
device id (1 = primary), its own libsignal sessions, and, since the review of
2026-12-02, **its own device key pair**. A peer encrypts each message once per
device of the recipient.

The identity public key (33 bytes) is the account's peer id (PROTOCOL 3): one
stable public key, the same in every contact card, on every relay and on every
linked device. It is not pairwise and not a hash; what is per contact are the
sessions and the pair key (PROTOCOL 11.10), and what is per device are the device
id, the device key and the sessions.

The first design (shared identity key only) could not enforce removal: there is
no server with per-device accounts as in Signal, so any holder of the identity
key, including a removed, stolen or half-linked device, could sign a sender
certificate for any device id, open fresh pre-key sessions as device 1, publish
a device list, and lock every later removal out with a huge counter. The model
now has three keys, each with one job:

| Key | Held by | Job |
|---|---|---|
| Identity key | all devices | the account: safety number, certificate, pre-key signatures, first signature of a list |
| Device key | one device, never leaves it (not in backups, transfers or provisioning) | proves that THIS device sent an envelope or published a bundle |
| List key | device 1 only, plus its encrypted backup and transfer snapshot | signs every device list |

What this guarantees, exactly: a device that is not in the list a contact holds,
or that holds only the identity key, cannot send to that contact as the account
or as any device id, cannot publish a bundle for any id, and cannot publish or
block a device list. What it does not: it does not erase what a removed device
already holds (identity key, sessions it had, messages it received), it does
not help a contact that has not received the new list, a stolen device that is
still listed stays valid until it is removed, and the first list a contact ever
sees is trusted (see "The TOFU window").

### Device list

- Signed list, format version 2 (docs/PROTOCOL.md 11.9): `u8 version=2 || u32
  counter || [33] list_pub || u8 n || n x (u8 device_id || u64 added_at || [33]
  device_pub)`, followed by two XEd25519 signatures over that body, with context
  tags: one by the identity key, one by the list key named in `list_pub`.
- **List key.** The account has one list key pair, made with the account and
  held by device 1. The first list an account ever publishes carries the list
  public key and both signatures; every later list names the same key. A
  contact **pins the list key of the first list it accepts** and afterwards
  accepts lists only under that key. Every list carries `list_pub` (a list is
  self-contained; the design said "the first list" only). The primary publishes
  its first list (device 1 only) before any device is linked, and includes it
  with the first envelopes to every contact that understands device keys.
- **Counter** = `max(last_published + 1, unix seconds)`. A receiver accepts a
  strictly greater counter and refuses one more than two days ahead of its own
  clock. A primary restored from a backup (its own copy of the list is behind
  the contacts') still publishes above what contacts hold.
- **The TOFU window.** A contact pins the first valid list that reaches it. An
  attacker who holds the identity key (a stolen or copied device) and reaches a
  contact BEFORE the account's real first list can pin a list key of its own for
  that contact. The window is closed for a contact once it accepted one list;
  the safety number comparison is the only remedy for a contact that never got
  the real one. It is why the first list is published before the first link.
- Distributed in the sealed inner kind `deviceList` to contacts that have shown
  they understand device keys, and attached to the first three envelopes to each
  recipient after a change (a restored primary or a new device reaches a contact
  that has not seen its list). Maximum 5 devices.
- A peer accepts sealed envelopes from `(identity, device_id)` only if the
  newest list it holds names that device AND the envelope carries a valid proof
  by the device key the list names.

### Sender authentication per device

- The sealed-sender certificate stays as it was (self-signed by the identity
  key). A certificate cannot carry the device proof, because whoever holds the
  identity key mints certificates. The proof is a signature by the device key
  over (sender identity, sender device, recipient identity, recipient device,
  the sealed contents), carried in the sealed-sender `group_id` field, which
  older apps ignore. Deviation from "extend the certificate": a proof bound to
  the contents also stops a device that sees a valid envelope (for instance the
  transcripts a primary sends to its own devices) from replaying it as another
  recipient's or reusing its certificate.
- The receive gate checks the proof against the stored list before any ratchet
  state changes. An accounts without a list (older app, single device) keeps
  today's behaviour: device 1, no proof demanded.
- A bundle of device `d` carries a proof by `d`'s device key (appended, `u16 64
  || sig`) for requesters known to understand device keys; a contact refuses a
  bundle for a listed identity without a valid proof, so a removed device cannot
  publish bundles for any id. Other requesters get the unchanged bundle.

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
  || u16blob recipient || inner plaintext of the original kind`) to each of your own
  other devices, so every device shows the full conversation: text, replies, edits,
  deletions, reactions, voice notes and files, in chats and in groups (3.6). Read state
  syncs the same way (`readSync`), and changes to contacts, blocks, group decisions and
  one setting travel as `accountSync` (kind `0x16`).
- Groups: every device has its own sender-key chain; sender-key distribution messages go
  to every device of every member, group messages stay one sender-key ciphertext per
  sending device, fanned out pairwise to every device of every member (PROTOCOL 13.9).

### 3.6 What your devices share (own-device sync)

The rule of thumb: what you DO on one device shows on all of them; how one device is
set up stays on that device. Decided as follows, and the FAQ says the same in plain words.

| Synchronised | Wire |
|---|---|
| Messages you send in a chat or a group: text, replies | `sentTranscript` |
| Edits, deletions for everyone, reactions (and taking a reaction back) | `sentTranscript`, same ordering rules as a peer's action |
| Voice notes and files (while the other device is reachable) | `sentTranscript`, one per chunk |
| Delete for me, delete chat | `accountSync` messageRemoved, chatCleared |
| What you have read (contacts and groups) | `readSync` |
| A contact added, renamed, verified (safety number), muted, deleted; message timer; read receipt mode of a chat; block and unblock | `accountSync` contactAdded, contactChanged, contactRemoved, blockChanged |
| A group you create, add to, remove from, rename, change roles in | the signed group operation, mirrored (PROTOCOL 13.9) |
| An invitation accepted or declined, a group left | `accountSync` groupDecision |
| Send read receipts by default | `accountSync` settings |

| Not synchronised, and why |
|---|
| App passcode, duress passcode and Face ID or Touch ID: a device with its own lock is a security decision of that device, and the duress passcode wipes only the device it is entered on. |
| Notification, badge, appearance, haptics, panic mode, relay choice: how a device behaves, not what the account has. |
| The "no automatic media" and preview setting: a looser setting on one device must not loosen the other. A file you sent yourself is shown on your other devices like the sender's copy; a file you receive is judged by each device's own setting. |
| Sessions, ratchets, delivery chains, sender keys: every device has its own (11.9). |
| History from before a device was linked (except the optional text of the last days at linking), and anything made while a device was unreachable for longer than the backlog (3 days for messages and actions, 7 for account changes, 1 for read state). A file is not kept in a backlog at all. |
| A decision about a group invitation that reaches a device before the invitation does. |

Conflicts: replacing changes (a contact's name, a block, the default) are last writer wins by the
sending device's clock, per object; two changes within clock skew of each other may resolve either
way, and a device with a clock far off loses or wins every conflict (changes stamped more than a
day ahead are refused). Edits and reactions use the stamp of the action as for a peer's.

### Linking flow

1. New device: "Link to my iPhone" makes a device key pair of its own and shows a
   QR with a fresh X25519 key, a code and the PUBLIC half of the device key.
2. Primary scans it, confirms with Face ID, builds the new list (device id never
   assigned before, the new device's key, counter from the clock, signed with
   identity key and list key) and sends over the local network (as in section 2)
   a provisioning: identity key pair, the list, contacts and settings, and, if
   the user wants, recent history. No list key, no device key, no session. The
   store it receives carries the account's pair root and each contact's
   contribution (PROTOCOL.md 11.10), so its first session with every contact can
   carry the initiation tag. A device linked before the root existed gets the
   root from the primary on the first envelopes between them. The same store
   carries the account's post-quantum identity (the seed of `Q_id`) and what the
   primary pinned of each contact (PROTOCOL.md 11.11), so the new device's first
   sessions carry a valid post-quantum proof under the fingerprint the contacts
   pinned; a device linked before the key existed receives the seed from the
   primary in a tail record. The store also carries the attestations the primary
   holds (what each contact's `Q_list` attested, and the primary's own), so the
   new device pins them and from then on takes device lists only together with
   their attestation (PROTOCOL.md 11.12). `Q_list` is NOT in the provisioning
   (like the list key). `Q_dev` is a key of the device alone: the new device makes
   its own, in the Secure Enclave where there is one, never exported, and
   registers it with device 1 on its first envelopes to it; device 1 then signs a
   new list and a new attestation that name it (until then the device is attested
   without one and is held to the classical proof).
3. The new device imports, puts its own device key into the store it received and
   confirms. The primary publishes the list it already signed. Contacts start
   encrypting to the new device with their next message.
4. **Half-linked devices.** The new device erases itself 15 minutes after the
   import unless it received an envelope from device 1 (proven by device 1's
   key) in that time. The primary repeats the list and the channel set-up every
   minute until the new device answers, and removes a device that never answered
   within 20 minutes.
5. Unlinking: primary publishes a list without the device and drops that device's
   session, channel row and backlog; its id is never reused. The removed device
   wipes itself when it sees the list; that needs both devices to be connected
   at the time of the removal, a device that is offline then keeps what it
   holds. A lost device is removed the same way.
6. Restoring or transferring the primary: the snapshot has the list key but not
   the device key; the restored primary makes a new device key and republishes
   the list at once (counter from the clock), attaching it to its first
   envelopes so contacts adopt it without a second channel.

### Security notes for the FAQ

- Every linked device holds the identity key and can read new messages and write
  as the account until it is removed. Contacts accept an envelope only from a
  device that proves it holds the key their list names for it, and a list only
  under the pinned list key, so a removed device that stays offline keeps a copy
  of the identity key and what it already received, but cannot send as the
  account, sign a list or read new messages. It can still read what it has. A
  full fresh start (nobody can ever act as an old copy) needs a new identity,
  which changes the safety number. The FAQ says exactly this.
- The device list is visible in Settings and every change shows a system row in
  all chats.
- The duress passcode wipes only the device it is entered on. On a linked device
  the footer says that the main device can remove it. On the main device it says
  to remove other devices first, and that a wiped main device can no longer
  remove them until it is restored from a backup.
- Metadata (documented in the FAQ and PROTOCOL 11.9): a relay sees that an
  account receives more than one copy of each message, and the copies for our own
  other devices leave right after each send.

## Order of implementation and tests

Each part ships with: protocol section update, codec tests with malformed input,
receiver-rule tests, a two-simulator end to end run, the FAQ update, and the
translations for every new string (translator plus reviewer per language).

## Implementation status and deviations (section 3)

Code: `pizzini/pizzini/Devices/` (`DeviceList`, `DeviceMessages`, `DeviceDirectory`,
`ChatStore+Devices`, `ChatStore+DeviceRelay`, `ChatStore+Linking`, `LinkProvisioning`,
`LinkFlow`, `LinkedDevicesViews`), `swift/Sources/PizziniCryptoCore/RelayWire.swift` and
`RelayClient.swift`, `crypto-core/src/store.rs` and `crypto-core/src/device_list.rs` (device ids, device and list keys, proofs,
receive gate, store v5), `Devices/ChatStore+DeviceKeys.swift` (half-linked timer, held envelopes, own list upkeep),
schema v6. Tests: `crypto-core/tests/linked_devices.rs`, `crypto-core/tests/device_keys.rs`, `DeviceKeysTests`,
 `LinkedDevicesCodecTests`,
`RelayWireV4Tests`, `MultiDeviceConversationTests`, `LinkedDevicesStorageTests`,
`LinkProvisioningTests`, `RelayLinkedDevicesIntegrationTests` (needs a local relay);
own-device sync: `Devices/AccountSync.swift`, `Devices/ChatStore+SiblingSync.swift`, `Devices/Storage+AccountSync.swift`,
`Group.swift` (per-device chains), tests `AccountSyncCodecTests`, `SiblingSyncReceiveTests`,
`OwnDeviceSyncThreeDeviceTests`, `GroupDeviceChainTests`.

Where the implementation differs from, or adds to, the design text above:

1. **The device list is never inside the bundle response.** The bundle format rejects
   trailing bytes, so a list in it would break every older app. The signed list travels
   in its own sealed `deviceList` envelope, sent when it changes and each time a chain
   from that contact is installed. A contact without a list is device 1.
2. **Only device 1 publishes lists**, for every account, and this is now cryptographic:
   only device 1 holds the list key, and contacts pin it. (The first version of this
   section said it was an application rule only; the security review of 2026-12-02 found
   that a removed device could sign a list as device 1 and lock out every removal.) A lost
   primary cannot be replaced by promoting a linked device; restoring a backup as device 1
   is the way, and the backup carries the list key.
3. **Linking uses the transfer channel only** (local network, Noise NKpsk0, check
   number), not a relay mailbox. The provisioning is a snapshot of kind 3 (21.5).
   It contains a NEW libsignal store for the new device, never the main device's, and
   neither list key nor device key. The new device's PUBLIC key reaches the primary in
   the QR code (version 2 of the code); its private key never moves, except inside the
   device itself from its throw-away store into the provisioned one.
4. **The new list is signed before linking and published after CONFIRMED**, byte for
   byte; a failed link publishes nothing and a new device that had imported wipes itself.
5. **Relay protocol version.** The live relays run version 3. Device 1 speaks version 4
   only when a device other than 1 exists anywhere it talks; the detection and the
   fallback are in 7.13.10. A linked device cannot use a version 3 relay.
6. **Transcripts cover everything a user does in a chat** (since 2026-12-02): text, replies, edits,
   deletions, reactions and file chunks (voice notes are files), in one-to-one chats and groups, plus
   `readSync` for groups and `accountSync` for chats, contacts, blocks, group decisions and the read
   receipt default (3.6, PROTOCOL 11.9). Not covered: files while the other device is unreachable
   (no backlog for chunks), captions (a received file has none either), and history from before linking
   apart from the optional text of the last days. Before this, only text and replies were mirrored and
   `deleteChat`, blocks, renames and so on stayed on one device.
7. **Group state is synchronised between our devices.** Our own signed group operations are mirrored to
   our other devices (they apply them like any member), a group `Create` made on one device is joined
   on the others without an invitation, accept, decline and leave are `accountSync`. Every device has
   a sender-key chain of its own; a member's chains are recorded per device (schema v6 table
   `group_device_chains`, added to v6 because v6 was not released), a device other than 1 rotates
   without a signed operation, and an SKDM from a device other than 1 is answered with our chain for
   that device (PROTOCOL 13.9). A linked device still starts with the groups of the provisioning
   snapshot, forgets the main device's chains and makes its own when it first sends. The membership
   operations other members send reach every device of ours through their fan-out, as before.
   Limits: two devices signing at the same epoch fork the operation chain (as two admins would); an
   operation or decision that arrives before the group does is dropped. A device transfer keeps the own chains of every group, a restored backup forgets them (PROTOCOL 21.4).
8. **A device that is removed erases itself only when it receives the new list** (cryptographic
   erasure, `duressWipe`). A lost device that never connects keeps its data and a copy of the
   identity key until then. Contacts stop encrypting to it as soon as they hold the new
   list, it can no longer pass their receive gate, and its session, channel row and backlog
   are dropped on the main device (and its id is never reused).
9. **Per-device ratchet failures** are repaired by dropping that device's session and
   asking for a new bundle (rate limited to one request per 10 minutes); the
   `sessionRefresh` envelope (section 1) is used for device 1 only.
10. **Contacts on older apps** reach only the main device and cannot answer a bundle
    request of a linked device, so a linked device and such a contact cannot talk until the
    contact updates. The main device always works.
11. **The duress passcode wipes only the device it is entered on.** On the main device Settings
    offers "Remove all other devices" next to it; the footer tells the main device to remove other
    devices first and that a wiped main device cannot remove them until it is restored from a backup.
    On a linked device the footer says that only this device is wiped and that the main device can
    remove it (the button does not exist there). The FAQ says all of this.
12. **Device lists go only to contacts that have shown device-key support** (a list of theirs, or an
    envelope with a proof). An older app would show "unknown envelope" for a list. A contact
    therefore learns of our list with the first envelope after it first shows support.
13. **Held envelopes (L11).** A relay deletes an envelope once delivered; chat messages are retried
    by the sender's outbox, housekeeping envelopes are not. A frame refused by the device gate
    (`PIZZINI_ERR_DEVICE_GATE`) is held in memory for 60 minutes (at most 20, at most 4 per claimed account, PROTOCOL 7.13) and tried again when a
    list is adopted. A restart loses it; the sender's retry or the next attached list covers that.
14. **Phantom devices (L9).** A contact can list up to five devices with made-up keys. A channel
    that is not ready after seven days is given up (no more bundle requests) until a list names
    the device anew, and the backlog for a device keeps at most its newest 100 envelopes.
15. **Relay protocol marker (M6).** A relay is held to be version 3 only after two failed
    version 4 attempts at least a minute apart, each followed by a version 3 STATUS answer, and
    only for 15 minutes (7.13.10).
16. **Not fixed / limits.** The TOFU window (above). A listed device that is stolen with its own key
    stays valid until removed. A removed device that never connects keeps what it has. A removal
    does not reach a contact that never receives the new list. A restored linked device (not a
    primary) is treated like a half-linked one and erases itself after 15 minutes unless the
    primary has republished its key, which only a restore of the primary can do; restoring a linked
    device from a backup is not a supported path. Relays can see more than one route per account and
    the timing of the copies for our own devices.

## Second security review (2026-12-02, evening): what changed

Findings of a second review of the device-key work, and what was done (details in
PROTOCOL 7.13.2, 7.13.2a and 11.9):

1. **Relay route takeover (high).** HELLO v4 is signed twice, by the identity key and by
   the device key, and carries the device key and the newest device list. The relay pins the
   list key per peer id (first valid list, trust on first use) and the device key per
   `(peer, device)`; it admits a device only if the newest pinned list names it with exactly
   that key, drops the live connection and push token of a device a newer list removes, and
   refuses HELLO v3 for a peer whose device 1 is pinned. The list parser and verifier are one
   crate (`device-list/`) used by clients and relay. Everything is bounded (50,000 peers, 180
   days, about 700 bytes a record). Tests: `relay/tests/linked_devices.rs` (takeover with a
   wrong key, a removed device, a replayed list, an older list, a list under another key, v3
   after pinning, restart) and `relay/src/device_auth_store.rs`.
2. **Restoring a backup that predates device keys (high).** Loading a store never makes a list
   key. The restore stops before anything is written, explains that contacts pinned the old
   key, and offers: a newer backup, a new identity, or restoring anyway (then a new key is
   made and every chat says what it means).
3. **Receive order (medium).** A device list attached to an envelope is adopted before the
   gate decides (ratchet step on a copy of the stores; kept only if the list clears the
   gate). Held envelopes (chain seeds included) are kept for an hour, at most 4 per account.
4. **TOFU window (medium).** The contact card carries a 16 byte fingerprint of the list key
   (`?l=`); scanning pins it. The safety-number screen shows it as a second line (the safety
   number itself is unchanged) or says that the contact has no device list yet.
   `proof_capable` is set only after a proof was verified. A card with the field is not
   readable by older apps; the profile has a switch for a card without it.
5. **List size outside the padding (medium).** The attached list sits in the padded plaintext
   after the real bytes, only when it fits the bucket the message needs anyway; the `group_id`
   proof is always 65 bytes.
6. **A restored primary wiping itself (medium).** Device 1 is never erased by a list. It adopts
   a newer own list (also from a linked device) and publishes its key into it.
7. **Restore and linked devices (medium).** A restored primary whose backup knew linked
   devices waits up to five minutes for the newest own list from them; the highest id in the
   newest list raises the "never reuse" mark; a changed key under the same id is handled as
   remove plus add (not for device 1).
8. **accountSync (medium).** Stamps are clamped to five minutes ahead and stored only after
   a validated apply; `chatCleared` never moves "last seen" past now; block changes for
   unknown identities are bounded.

Documented limits: group operations are signed by the identity key only; a contact whose
clock is more than two days behind refuses real lists; a relay that refuses version 4 makes
linked devices unusable (denial of service, nothing readable); a primary lost without a
backup means a new identity; restoring an old backup erases devices linked after it unless
the primary hears from them; contacts on older apps get none of the device-key protection;
a stolen but still listed device acts as the account until removed (it can delete chats on
all devices). The relay's pin is trust on first use.
