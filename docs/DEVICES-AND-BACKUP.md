# Backup, device transfer and linked devices: design

Status: design, 2026-12-02. Roadmap Phase 2, items 2 and 3. Nothing here is
implemented yet. Each part lists the wire changes, so `docs/PROTOCOL.md` can be
updated in the same change that implements it.

The three features build on each other, so they ship in this order:

1. Session refresh (prerequisite for both others).
2. Device transfer and encrypted backup.
3. Linked devices.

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
3. The old phone streams the snapshot and the attachments, then deletes its
   own identity and data with the same cryptographic erasure as the duress wipe,
   but only after the new phone confirmed the complete, verified snapshot (hash
   over all chunks).
4. The new phone re-registers with the relays (HELLO with the same identity),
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
  app runs section 1 for every contact on the first message it cannot decrypt,
  and proactively sends `sessionRefresh` to every contact after the restore.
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
