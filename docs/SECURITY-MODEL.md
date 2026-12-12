# Pizzini security model

Status: 2026-12-03, written against `main` with rollback detection (21.6); revised 2026-12-12 (what a peer id is in 4, the relay retention table in 6, attachment files in 7, the review boundary in 0). This page is for users and
reviewers. It says, layer by layer, what protects the data today, against which
attacker, and what does not. It makes no claim that `docs/PROTOCOL.md` does not
make. Where a protection is implemented but was not exercised on real hardware,
or is not in `main` yet, it says so. The numbers in brackets are PROTOCOL
sections. If this page and PROTOCOL disagree, PROTOCOL is the specification and
this page has a bug: report it (`SECURITY.md`).

## 0. Read this first

1. **A protection applies from the app version that contains it.** An older
   build of the app, or a contact on an older build, gets none of the newer
   protections, and a relationship is protected only once both sides run a build
   that has them and have exchanged messages or a card (11.10 open limit 2, 11.11
   open limit 2). Nothing here is retroactive for traffic that was recorded
   earlier.
2. **One operator runs all three relays**, on one server in Germany since
   2026-12-01 (README, 20 item 25). Three onion addresses protect against one
   relay process failing, not against that server, that operator or that
   provider. Every statement below about "the relay" holds for all three.
3. **No external audit has taken place yet** (README, Status).
4. **Evidence.** "Tested" means a test in the repository exercises it, with
   software keys or on a simulator or emulator. Nothing in this page is claimed
   as measured on a real phone unless it says "measured on a device". The
   Secure Enclave ML-KEM wrap, StrongBox and the Android Keystore paths, and a
   run between two real phones (transfer, backup, linking) are not measured on
   devices in the documents of `main`.
5. **What a review has to cover.** libsignal is the messaging protocol (key
   agreement, ratchet, sealed sender, sender keys). It is not all the
   cryptography: Pizzini's own code defines the pair key, the relay channel,
   the backup file, the Noise handshake of the phone-to-phone transfer, the
   post-quantum signature formats, the delivery-token chains and the key
   hierarchy of the local database, each on named primitive crates. The README
   section "Cryptography: who is responsible for what" lists the dependency and
   the Pizzini code for each area. Argon2id has two parameter sets: 64 MiB, 3
   passes for the database key and the passcodes, 128 MiB, 4 passes for new
   backup files (7, 8).

## 1. The attackers

| Attacker | What they can do |
|---|---|
| **Recorder** | Records encrypted traffic today (Tor links, relay storage, a seized backup file) and tries to decrypt it later, possibly with a quantum computer ("record now, decrypt later"). |
| **Curve25519 breaker** | Can compute a private Curve25519 key from a public one, either with a classical algorithm or with a quantum computer. Whoever holds a contact's identity key can sign as them. A removed or stolen linked device is in practice the same attacker, because it still holds the account's identity key (11.10, 11.11). Peer ids, device keys and onion addresses are public keys on that curve. |
| **Active network attacker with a route** | Can take over a contact's relay route, serve a bundle in their name or send a first message (PreKey message) in their name. Combined with the Curve25519 breaker this is the dangerous case (11.10 first paragraph). |
| **Relay operator** | Runs the relays. Sees every connection, every peer id, every route, timing and sizes. Can modify the relay program. |
| **Device thief** | Holds a phone or a copy of its storage. |
| **Malicious group member or admin** | Signs or forwards group operations. |

A **lattice break** (ML-KEM or ML-DSA broken, Curve25519 intact) is not a primary
model. Everything post-quantum in Pizzini sits next to a classical primitive, and
both must verify or both secrets are mixed, so a lattice break alone takes
protection back to the classical level but not below it.

## 2. Summary

| Layer | Protected today against | Not protected against |
|---|---|---|
| Message contents and attachments | Recorder, including a later quantum computer (PQXDH with ML-KEM-1024, SPQR) | A compromised end device; metadata, see relays |
| Who your contact is (authentication) | Curve25519 breaker and route takeover, for contacts you paired with a card that carries the post-quantum fingerprint, or that you already talked to under the pair key, on builds that have both | First contact without a card (trust on first use), a contact whose app lacks the feature, a removed device inside the limits of 11.11 and 11.12 |
| Device lists and groups | Curve25519 breaker and removed device, for accounts and groups that show post-quantum material from the start | Groups made before all members supported it (they stay on version 2, 13.10), old builds |
| Link to the relays | Recorder of Tor traffic, impersonation of a relay by someone who broke only Curve25519 or only the lattice key | The relay itself, Tor's own circuit crypto and traffic analysis, clients without the pinned keys |
| Local database | Device thief with a copy of the storage (SQLCipher, hardware wrapped key); on iOS and macOS 26 and later also a later quantum computer | A thief with the unlocked device; an older copy put back together with its outside counter (21.6 limits) |
| Backup and device transfer | Recorder and quantum computer (symmetric keys, a secret in the QR) | Loss of the recovery key or the QR; stale data returning after a restore |
| Relay software | Silent swap of a release (reproducible build, log signed twice) | A running relay that lies about itself, an operator who signs a bad build |

## 3. Message contents and attachments

**What protects them.** libsignal's PQXDH: a hybrid of X25519 and ML-KEM-1024
(FIPS 203), then the Triple Ratchet, which is the Double Ratchet plus SPQR, libsignal's
post-quantum ratchet. The pinned libsignal requires SPQR on
every session (2). Attachments, voice notes, reactions and group messages travel
inside those sessions as ordinary sealed messages (12, 13.6); sender keys of a
group are delivered inside the pairwise sessions. Envelopes are padded to
buckets (6.2).

**Against whom.** A recorder who keeps every envelope: to read it later the
attacker must break X25519 and ML-KEM-1024 together. Sessions are forward
secret through the ratchet.

**What does not hold.**

* The outer sealed sender layer is libsignal's and uses Curve25519. PROTOCOL
  does not claim it is post-quantum and neither does this page. It hides the
  sender from the relay; it is not claimed against a recording that is opened
  after a break of Curve25519.
* The content of a message is only as safe as the two end devices.
* A message encrypted under an established session stays confidential even if
  authentication is later attacked. Authentication of new sessions is the next
  section.

## 4. Who your contact is

**What a peer id is.** The peer id of an account is its libsignal identity public
key, 33 bytes (`0x05` and a Curve25519 point), shown as 66 hex characters in the
contact card (3, 4.1). It is a stable public key. It is not a hash, not random
per contact and not a pairwise value: the same peer id is in every contact card
the account hands out, it is the name the account has on every relay, and every
linked device of the account shares it (7.13). Whoever holds two cards of one
account can see that both belong to the same account. What is different per
relationship are the sessions, the sender certificate use and the pair key
(11.10), which is a secret derived from two contributions and is never used as an
identifier.

Authentication is the hard part, because a break of Curve25519 lets whoever
holds a contact's identity key sign in their name. Pizzini therefore adds
three mechanisms and a guard to the classical XEd25519 signatures. Every classical signature
stays and every added check must pass as well.

**Layer 0: classical.** XEd25519 identity signatures, the sealed sender
certificate, the device proof (11.9). This is what an app without the newer
features relies on. Under a break of Curve25519 it gives no protection.

**Session replacement guard (11.8).** A first message that would replace a
working session is decided before the ratchet is touched. It is accepted only
if there is no session, or it is the answer to a bundle we served to exactly
that device within 24 hours, or the user accepted it. Otherwise it is held, the
old session stays, and the user is shown the safety number and asked. This
stops an unsolicited takeover. It does not stop one that follows a bundle the
victim's contact served, which is what the next two layers are for.

**Layer 1: the pair key (11.10, "phase 1").** The two accounts derive a shared
secret from a value each side keeps secret, and exchange it inside their
post-quantum protected session. After a side has seen a valid confirmation, every new
session and every bundle from that contact must carry a tag computed from it. The
tag is HMAC-SHA-256, a symmetric primitive. Someone who has only the identity
key does not know it.

* Holds under a break of Curve25519 or a quantum computer **for relationships
  that already existed**, once both sides run a build with the pair key and have
  exchanged a few envelopes.
* Does not protect the first contact (11.10 open limit 1). Does not stop a
  removed linked device, which holds the pair root (open limit 4).
* A contact that reinstalled without a backup, or restored an older one, is held
  and must be paired again in person: one phone shows a pairing code, the other
  scans it. The code carries a fresh secret, because a scan of the ordinary card
  proves who stands in front of you and not who made a held message (11.10).

**Layer 2: the post-quantum identity (11.11, "phase 2").** Every account has an
ML-DSA-65 key `Q_id` and a certificate. Its fingerprint `F` (SHA-256) rides in
the contact card (`?q=`). The scanner pins `F`. From then on that contact is
**required**: its bundles and its first messages must carry an ML-DSA-65 proof
under the key `F` names, and no flag on the wire can clear that. An attacker
who broke Curve25519 but does not hold `Q_id` can neither serve a bundle nor
open a session toward anyone who pinned `F`.

**Safety number v2 (14).** Once both fingerprints are known, the 60 digit safety
number also covers them. It changes exactly once per contact, the app says so
in the chat, and a verified contact has to be compared again. v1 numbers never
covered `F`, so they say nothing about the post-quantum identity.

**What exactly holds, and what depends on having pinned before.**

| Situation | Under a break of Curve25519 |
|---|---|
| Card with `?q=` scanned before the attacker became active | `F` pinned: protected by layer 2 |
| Existing contact on builds with the pair key, envelopes exchanged | Protected by layer 1 (symmetric) |
| Contact you only know from a card without `?q=` | The first certificate seen is pinned (trust on first use); protected afterwards by layer 1 only (11.11, "Delivery of C") |
| First contact, no card, nothing exchanged before | Trust on first use: not protected |
| Contact on an older build | Layer 0 and the replacement guard only; nothing is required of it (11.11) |
| Contact that reinstalled without a backup, or whose backup predates these keys | Held; the card or a pairing code must be scanned again in person |

* An attacker who broke Curve25519 **before** you pinned can pin their own
  certificate: the classical half of the certificate binds nothing then, and the
  binding is as good as the pin (11.11 "Certificate and fingerprint").
* A lattice break of ML-DSA alone returns protection to layers 0 and 1, because
  both signatures must verify (11.11 open limit 5).

## 5. Device lists and groups

**Device lists (11.12, "phase 3").** A list of the devices of an account is
signed classically and, for accounts that show post-quantum material, carried
inside an attestation signed by `Q_list` (held by device 1 only) and bound to
`Q_id`. Once a contact has verified one attestation, that account is required:
a classical list alone is ignored. This closes forged lists, including the one
that makes a victim's linked devices erase themselves. Each device also has a
post-quantum device key `Q_dev`. On iOS and macOS 26 and later it lives in the
Secure Enclave (not measured on a device). It signs the first message of a
session and the co-signature of group operations, so a removed device, which
keeps the identity key and `Q_id`, cannot open a session as a listed device or
sign group objects.

**Groups (13).**

* Only device 1 of an account signs group operations (13.9). Other devices ask
  device 1. This removes the self-inflicted forks between two devices of one
  account.
* Version 3 operations and bootstraps carry a `Q_id` and a `Q_dev` signature of
  device 1 next to the classical one (13.10). Verification happens before
  anything else touches the object. A group is on version 2 or 3 from its
  creation for ever; a version 3 group refuses version 2 objects, so it cannot be
  downgraded by an operation without the block.
* Two admins who sign at the same epoch are decided by a fork rule (13.3): an
  operation that takes authority away (remove, demote) ranks first, then the
  smaller BLAKE3 digest. Members keep the state before their last 8 operations
  in memory only.
* The queue for operations that arrive ahead of their epoch has two lanes, so
  throwaway keys cannot push out genuine operations (13.3).

**What does not hold.**

* **Groups made before every invitee supported version 3 stay on version 2** and
  keep the limit of 13.9: a removed or stolen device can still sign an admin
  operation there. There is no upgrade, only a new group (13.10, 20 item 26). The apps identify version 2 as classical authentication in group settings.
* A bundle carries no `Q_dev` proof, so a removed device that also takes over the
  route of device 1 can serve a bundle (11.12 open limit 3, 20 item 27).
* A restored primary requires an authenticated remote own-list update when its
  backup contains the own-list PQ pin. A backup made before that pin retains
  the classical restore window (11.12 open limit 4).
* The fork rule needs the held state: after a restart, or when a contest is more
  than 8 operations deep, it falls back to "equivocation", healed by an admin
  snapshot. In a mixed group, members on an old build can stay on the losing
  branch (13.3).
* Every group member must be a contact of every other member (13.1, 20 item 8).
* Group messages have no delivery acknowledgment (20 item 9).

## 6. The link to the relays

**What protects it (7.14).** A relay is reached through a Tor onion service. A
v3 onion address is an Ed25519 public key and Tor's circuit crypto is X25519, so
a recording of Tor traffic is readable after a break of Curve25519, and with a
broken curve anyone could publish a descriptor and be "the relay". Inside the Tor
stream, Pizzini runs its own channel:

* the app pins each relay's static public keys (1,217 bytes: X25519 and an
  ML-KEM-768 encapsulation key), compiled into the app and never fetched;
* a one round trip handshake mixes two X25519 results and two ML-KEM-768
  secrets. The relay proves it holds **both** static private keys, so a
  Curve25519 break alone or a lattice break alone cannot impersonate it. Ephemeral
  keys give forward secrecy against both: stealing the relay's static keys later
  reveals nothing about a recorded session;
* every byte after the handshake is an authenticated ChaCha20-Poly1305 record;
* HELLO version 5 is valid only inside a channel and is signed by the identity
  key, the device key and `Q_id`, over bytes that include the channel binding, so
  it cannot be replayed on another connection even by someone who holds the
  relay's keys.

**Downgrade rules (7.14.6).** A client that holds a pinned key for a relay never
connects to it without the channel and never writes a plaintext frame. A client
without a pinned key for a relay (a build that predates the lists) speaks the old
protocol.

**Deployed since 2026-12-03.** The three relay instances hold channel keys
(relay build `6e10234`) and the apps list their public halves. Plain connections
are **still accepted** by the relays, because older apps need them; cutting them
off is a later switch (`PIZZINI_RELAY_REQUIRE_CHANNEL`, 7.14.4). Until then an
app build without the key lists is on the old path and is not protected by
the channel.

**Relay side pin (7.14.5).** The relay pins the `Q_id` fingerprint of a peer id
at its first v5 HELLO (trust on first use). While a pin is live, a plain HELLO or
a different fingerprint for that peer id is refused, and the owner gets a short
notice. A pin lapses after 7 days without a HELLO under the pinned fingerprint,
so an account that came back without its `Q_id` can return, and someone who
registered first with a broken classical key must keep connecting weekly to hold
the pin.

**What the relay still sees.**

* The peer id of every connected account, and the same peer id on every relay
  (20 item 25). Connection times, which of the (at most 5) devices connect, the
  device list of a connecting account (7.13.7), the destination of every frame,
  sizes and timing. The sealed envelopes it forwards are opaque to it. The
  sender is not a field of a SEND frame (7.13.7), but the frame arrives on a
  connection whose HELLO names a peer id, so do not rely on the relay being
  unable to link them (this last point is inference, not a PROTOCOL statement).
  It never sees a client IP address because all connections arrive from Tor (1).
* The channel keeps this from a recording of Tor traffic, **not from the relay**.
  With one operator and one peer id on all three relays, linking needs no effort.
* There is no padding at the channel layer, only the envelope buckets (7.14.11).
* A relay operator can modify the relay program. Reproducible builds and the log
  (section 9) make that detectable only for builds the operator did not sign.

**What Tor itself still is.** Classical. Tor's ntor handshake and onion service
identities use Curve25519 and Ed25519. The channel protects the contents of the
Tor stream and the relay's authenticity. It does not make Tor's circuit crypto
post-quantum and does not address traffic analysis.

**Request limits at the relay (7.1, 7.4, 7.6, 7.13.6).**

| Limit | Value |
|---|---|
| Concurrent connections | 4,096 |
| Frame rate per connection | burst 256, refill 64 per second, excess delayed |
| HELLO window and replay | within 60 s of the relay clock; replay set 200,000 entries, 16 per peer id; a fresh HELLO is never refused for a full set |
| Bundle requests | 12 per requester per `(to_id, to_device, hour)`, 64 per recipient device per hour, at most 320 per account per hour |
| Chain seed delivery | 4 per 60 s per sender device and destination device, 256 destinations per connection |
| Devices per peer id | 5 |
| Offline queue | 100 frames per device, global caps (9.4), at most 7 days |

These bound abuse. They are not a defence against an operator.

**What the relay keeps, and for how long (retention table).** A relay has no
accounts, but it is not stateless. Every record below is keyed by a peer id (and
with version 4 by a device id), so the records of one account can be tied
together by whoever runs the relay. Six stores are written to disk, each an
encrypted file with its own key file beside it (ChaCha20-Poly1305, mode 0600; the
key sits next to the data, so this protects against a careless copy of one file,
not against someone who has the machine). The rest is process memory and is gone
after a restart. Line numbers are at the commit named in PROTOCOL 0; the paths
are relative to the repository root.

| Record | What it holds | Where | Lifetime and bound | Evidence |
|---|---|---|---|---|
| Offline queue | Sealed SEND, ACK and CHAIN_SEED_DELIVERY frames for a recipient who is not connected: the frame as received (opaque ciphertext, routing ids, the sender's token and `ttl`) | `pending.bin`, `pending.key` | Until the recipient connects and drains it, or the frame's expiry: the sender's `ttl` clamped to 60 s to 7 days, removed by a GC every 5 minutes and skipped at drain and on load. At most 100 frames per recipient device, 1,024 distinct queues, 16,384 frames, 64 MiB; when a global cap is hit the new frame is refused | `relay/src/main.rs:478 (MAX_PENDING_PER_PEER)`, `relay/src/main.rs:494-496 (MAX_PENDING_DISTINCT_PEERS)`, `relay/src/main.rs:501 (MAX_PENDING_TTL)`, `relay/src/main.rs:2576-2580 (clamp_ttl)`, `relay/src/main.rs:503 (PENDING_GC_INTERVAL)`, `relay/src/pending_store.rs:61-62 (PENDING_FILE_NAME)`, `relay/src/pending_store.rs:495-504 (drain)`, `relay/src/pending_store.rs:517-523 (gc_expired)` |
| Push registrations | Per `(peer id, device id)`: an APNs device token (16 to 64 bytes) or the HTTPS endpoint URL of a UnifiedPush distributor (at most 512 bytes), and the time of the last registration | `push_tokens.bin`, `push_tokens.key` | 30 days from the last registration, purged on load and every hour; removed by DEREGISTER_PUSH and when a newer device list drops the device. The store has no entry-count cap of its own (it has no `MAX_` constant besides the age); an entry needs a connection whose HELLO was admitted | `relay/src/push_token_store.rs:55-56 (TOKENS_FILE_NAME)`, `relay/src/push_token_store.rs:71 (MAX_TOKEN_AGE)`, `relay/src/push_token_store.rs:317 (gc_expired)`, `relay/src/main.rs:2795-2808 (spawn_push_tokens_gc)`, `relay/src/main.rs:1679-1687 (handle_connection)`, `relay/src/main.rs:473-474 (MIN_PUSH_TOKEN_BYTES)`, `relay/src/unified_push.rs:53 (MAX_ENDPOINT_BYTES)` |
| Delivery-token chain state | Per `(peer id, device id, chain id)`: the registered root, the chain length, the last accepted index and value, the time of registration and of last use. No message content | `chain_validators.bin`, `chain_validators.journal`, `chain_validators.key` | Dropped after 90 days without use (GC every hour). At most 32 chains per peer device, 100,000 in all, length at most 2^20 | `relay/src/chain_validator_store.rs:34-48 (FILE_NAME)`, `relay/src/chain_validator_store.rs:68 (MAX_CHAIN_LENGTH)`, `relay/src/chain_validator_store.rs:88-93 (MAX_CHAINS_PER_PEER)`, `relay/src/chain_validator_store.rs:401 (gc_expired)`, `relay/src/main.rs:602-605 (CHAIN_VALIDATOR_IDLE_TTL)` |
| Bundle-request counters | Accepted BUNDLE_REQUEST counts per recipient device and wall-clock hour, and per requester | `bundle_req_rate.bin`, `bundle_req_rate.key` | Hour buckets older than 2 hours are dropped (GC every 30 minutes and on load). At most 200,000 requester entries | `relay/src/bundle_req_rate_store.rs:45-46 (FILE_NAME)`, `relay/src/bundle_req_rate_store.rs:57 (BUCKET_RETENTION_HOURS)`, `relay/src/bundle_req_rate_store.rs:62 (MAX_REQUESTER_ENTRIES)`, `relay/src/bundle_req_rate_store.rs:194 (gc_stale)`, `relay/src/main.rs:939 (BUNDLE_REQ_RATE_GC_INTERVAL)` |
| Device authentication pins | Per peer id: the pinned device-list key, the counter and device keys of the newest list, the pinned key per device id, the time last seen. Public keys only | `device_auth.bin`, `device_auth.key` | Dropped after 180 days without a HELLO (GC every hour). At most 50,000 peers | `relay/src/device_auth_store.rs:44-46 (FILE_NAME)`, `relay/src/device_auth_store.rs:52-54 (MAX_PEERS)`, `relay/src/device_auth_store.rs:278 (gc)`, `relay/src/main.rs:2742-2760 (spawn_device_auth_maintenance)` |
| Post-quantum identity pins | Per peer id: the 32-byte fingerprint of the `Q_id` certificate and the time of the last accepted version 5 HELLO | `pq_pins.bin`, `pq_pins.key` | A pin binds for 7 days after the last version 5 HELLO with that fingerprint; the record is dropped after 90 days. At most 50,000 peers | `relay/src/pq_pin_store.rs:30-32 (FILE_NAME)`, `relay/src/pq_pin_store.rs:36 (MAX_PEERS)`, `relay/src/pq_pin_store.rs:42 (PIN_IDLE_SECS)`, `relay/src/pq_pin_store.rs:45 (MAX_AGE_SECS)`, `relay/src/pq_pin_store.rs:187 (gc)` |
| Routes | Per live connection `(peer id, device id)`: the writer channel and the protocol version | Memory | The connection; gone on disconnect and on restart | `relay/src/main.rs:613-620 (Route)`, `relay/src/main.rs:636 (Routes)` |
| Verify keys | Per peer id: the delivery-token verify key from its HELLO and when it was last used | Memory | 30 days after last use (GC every hour); at most 500,000 | `relay/src/main.rs:697 (VerifyKeys)`, `relay/src/main.rs:703 (VERIFY_KEY_TTL)`, `relay/src/main.rs:718 (MAX_VERIFY_KEYS)` |
| HELLO replay set | `(peer id, nonce)` of recent HELLOs | Memory | 120 s window, GC every 15 minutes; at most 200,000 entries and 16 per peer id | `relay/src/main.rs:369 (HELLO_REPLAY_WINDOW)`, `relay/src/main.rs:739 (MAX_HELLO_REPLAYS)`, `relay/src/main.rs:744 (MAX_HELLO_REPLAYS_PER_PEER)` |
| SEND duplicate set | `(sending peer id, 32-byte hash of the sealed envelope)` | Memory | 5 minutes; at most 10,000 | `relay/src/main.rs:782 (SendDedupeKey)`, `relay/src/main.rs:791 (SEND_DEDUPE_WINDOW)`, `relay/src/main.rs:800 (SEND_DEDUPE_MAX_ENTRIES)` |
| Chain-seed rate map | Times of recent CHAIN_SEED_DELIVERY frames per `(sender id, destination id)` | Memory | 60 s window (GC every 5 minutes); at most 16,384 entries | `relay/src/main.rs:813 (CHAIN_SEED_DELIVERY_RATE_WINDOW)`, `relay/src/main.rs:851 (CHAIN_SEED_RATE_MAX_ENTRIES)` |
| Frame-rate bucket | A token bucket per connection | Memory (connection task) | The connection | `relay/src/main.rs:319-320 (FRAME_RATE_BURST)` |
| Push wake-ups in flight | The recipients that have a wake-up task running | Memory | Until that task ends; at most 1,024 | `relay/src/main.rs:2934 (MAX_INFLIGHT_PUSH)` |

Not kept: message plaintext, a sender field in a SEND frame, client IP addresses
(all connections arrive from Tor on loopback), any record of a hashcash proof
(it is checked from the recipient id and the hour and forgotten). A release build
does not print peer-aware diagnostics (`relay/src/main.rs:1-14 (module doc)`); logs of the
operating system, the Tor daemon and the host are outside the relay program and
are covered by the operator's own log rules, not by this table. Relay key files
of the operator (the post-quantum channel keys, 7.14) are not per user and not
listed. The table was checked against the code on 2026-12-12; the store tests
for restart survival and expiry are `pending_store.rs` `round_trip_persist_and_reload`,
`expired_frames_dropped_on_load`, `gc_expired_drops_in_place`, and the matching
`persists_*` and `*_reload` tests of the other five stores.

## 7. Local storage

**iOS and macOS.** Contacts, chats, keys, the outbox and the settings rows are
in an SQLCipher database. Its key comes from a random 32 byte seed that is
wrapped to the device, then Argon2id (64 MiB, 3 passes, 1 lane), then the SQLCipher
key. The salt rotates weekly (MAC.md).

**Attachment files are outside the database.** On iOS and macOS a received or
sent file, and the chunk files of a transfer that is still arriving, are plain
files under `Application Support/attachments/` (`incoming/` and `outgoing/`).
They are not encrypted with the database key. On iOS each is created with the
file protection class `completeUntilFirstUserAuthentication`, and the directory
is excluded from device backups (`pizzini/pizzini/Attachments/AttachmentSandbox.swift`,
`AttachmentReassembler.swift`). So the statement "a thief with a copy of the
storage cannot read it" covers the database but for attachments rests on the
operating system's file protection alone; on macOS the same code runs and this
page does not claim the iOS class has the same effect (not checked). Voice
notes are attachments and follow the same rule; a recording that is not sent is
kept in the temporary folder until it is discarded (PROTOCOL 12.4).

**What the wipe erases.** The duress wipe and "Reset everything" first erase the
key material (the seed wrap in the Keychain, the backup set key), which makes the
database unreadable. They then delete the attachment directory, stop and delete a
voice recording in progress, unlink the database files and clear the app-wide
preferences (`pizzini/pizzini/Storage.swift:549-640 (eraseAndReinitialize)`, steps 1 to 5). The
key erase is cryptographic. The attachment deletion is an ordinary file deletion
that follows it: the key erase does not cover the attachment files, and what a
deleted file leaves on flash is up to the operating system. A wipe that is
interrupted between the key erase and the file deletion leaves attachment
files that no database row points at; the only caller of the deletion is the wipe
itself (`AttachmentSandbox.eraseEverything`), so the next launch does not remove
them.

* **iOS and macOS 26 and later:** the seed is wrapped to two keys at once: an
  ephemeral P-256 key against the Secure Enclave P-256 key, and ML-KEM-1024 with
  decapsulation in the Secure Enclave. The wrapping key is derived from both, so
  breaking P-256 alone does not recover the seed. This answers a thief who images
  a device now and has a quantum computer later.
* **Older OS versions:** P-256 only. That wrap is breakable by a later quantum
  computer. Nothing is done about it on those versions.
* The migration is one way: an older build cannot read the new item and deletes
  nothing.
* **Not measured on a device:** the code is tested with software keys on the
  simulator and in macOS CI. The Secure Enclave ML-KEM key itself can only be
  exercised on a device and has not been, in the documents of `main`. The P-256
  Secure Enclave path was run on a Mac with a development profile (ROADMAP).
* The duress passcode erases key material and resets the app to a fresh install
  state (README). Erasure is cryptographic: without the wrap handles the seed is
  gone.

**Android.** The random 32 byte master key is wrapped by an Android Keystore
AES-GCM key (StrongBox where present, else the TEE). The SQLCipher key is derived
from it with HKDF-SHA-256 (no Argon2id, ANDROID-APP.md). Attachment files are
separate files (`att-<row id>.blob`), not rows of the database, but each one is
sealed with AES-GCM under the master key itself, so on Android they are encrypted
at rest and, as the master key is wrapped by the Keystore key that the duress wipe
deletes first, not readable after it (ANDROID-APP.md, "Persistence", "App passcode
and duress passcode"; the deletion order is theirs, not re-measured here). The wrap is symmetric, so it has
no P-256 style quantum weakness. **Not measured on hardware:** the Keystore on the
emulator is software only; StrongBox and TEE are untested (ANDROID-APP.md, Open
risks).

**Rollback detection (21.6).** The database carries a generation that is raised
on every write to ratchet, token and state tables, and the same number is kept
outside the database: on iOS and macOS a device-only Keychain item that is in no
backup, on Android a file signed with a Keystore HMAC key that is replaced at every
start. A database older than that number is treated as a rollback: every session is
dropped and renewed as after a restored backup, nothing is sent on an old ratchet,
and the user sees one notice. A crash between commit and counter write only makes
the outside value lag and raises no alarm. Limits (21.6): a copy taken together
with its outside value is not seen (on iOS that needs restoring Keychain items as
well; Android has no public Keystore rollback resistance, so a copy put back
within one key epoch, or a root restore that includes the Keystore, is not seen);
commits that change only message bodies or reactions do not raise the generation;
a Mac build signed without a provisioning profile has no counter and reports that.
Not measured on a real phone.

**What local protection does not do.** It does not protect an unlocked device,
a device whose OS is compromised, or data that is still in memory. Detection of
jailbreak and debuggers is advisory only (README).

## 8. Backup and device transfer

**Transfer (21.3).** Phone to phone over the local network. The new phone shows a
QR code with a fresh X25519 public key and a fresh 32 byte code. The handshake is
`Noise_NKpsk0_25519_ChaChaPoly_SHA256`, with the code as pre-shared key, so an
attacker without the QR cannot complete it, and by the construction of the
pattern a recording is not readable without that code even if X25519 is broken
(a property of the pattern, not separately tested). Both phones show a six
digit check number that the users confirm. The old phone goes offline before the
snapshot is read and erases itself only after the new one confirmed.

**Backup file (21.2).** A 128 bit recovery key, Argon2id (128 MiB, 4 passes),
HKDF, ChaCha20-Poly1305 per 64 KiB chunk, with the header and position
authenticated in every chunk. Everything is symmetric. Pizzini uploads nothing.

**What does not hold.**

* Whoever photographs the QR code while a transfer starts, or holds the backup
  file and the recovery key, has everything. The recovery key is shown once and
  never stored.
* A backup is a copy of one moment: messages deleted for everyone and chats
  removed after it come back (21.4).
* A backup made before the pair key or `Q_id` existed does not carry them: the
  restore flow asks, and contacts that pinned the old fingerprint need the card
  scanned again in person (11.10, 11.11).
* After a restore every session is dropped and re-made, own group chains are
  re-made, and sending to a contact can wait for that contact's bundle answer
  (6 hour cooldown, 11.8, 21.4).
* A linked device holds everything the account holds until it is removed
  (DEVICES-AND-BACKUP.md). `Q_dev` and `Q_list` are left out of exports, so a
  restored or transferred device is a new device to its contacts.
* The Android app has backup, transfer and linked devices since 2026-12-03
  (ANDROID-APP.md, "Moving an account"). Attachment files are decrypted in memory
  into the stream and sealed again on import, never written as plaintext. Its
  transfer connection is the one place where the app itself opens a socket (two
  files, local addresses only).

## 9. Relay releases

* The relay is built reproducibly in a pinned Docker toolchain
  (`scripts/build-relay-release.sh`). Source releases carry a
  `SOURCE-MANIFEST.txt`.
* Each released binary's SHA-256 is signed twice, with Ed25519 and with
  SLH-DSA-SHA2-128s (hash based, FIPS 205), and committed to
  `transparency-log.ndjson`. The app accepts an entry only if **both** signatures
  verify, so forging one needs a break of elliptic curves and of SHA-256. Checked on 2026-12-03 with `scripts/verify-transparency-log.sh`:
  all 9 entries verify with both. Entries 8 and 9 were added on
  2026-12-03; entry 9 is build `6e10234`, the one that carries the channel.

**Limits.**

* The binary digest a relay reports is computed by the relay itself (15.1,
  20 item 17). A modified relay can report a signed digest. The log proves a build
  was signed at some point, not that it is what runs. It is append-only with no
  revocation.
* The default log URL is fetched over clearnet, which exposes the app's IP address
  to the host (15.3, 20 item 17).
* Only relay builds are covered, not the apps (15.1).
* The pins to rebuild a relay (base image digest, apt pins, Debian snapshot) are
  not yet published in the repository, so an outsider cannot reproduce a digest
  yet (VERIFYING.md).
* The log entries do not yet carry the fingerprints of the relay channel keys,
  and the app does not check them (7.14.7). A published channel key can be
  compared against the key list in the source, not against a signed record.
* The signing keys are the operator's. A signed bad build would verify.

## 10. Not protected: the limits in one list

From PROTOCOL 20 and the open limits of 7.14, 11.10, 11.11, 11.12, 13.9 and
13.10.

1. **Metadata.** Relays see peer ids, routes, timing and sizes. One operator,
   one server, one provider run all three relays (20 item 25, README). Every
   HELLO to every relay names the same peer id.
2. **Trust on first use** wherever no card with `?q=` was scanned: first contact,
   the first certificate or attestation seen, the relay's pin of `F`.
3. **Builds and contacts.** Protections apply from the version that has them.
   Older builds, and contacts on them, are on the classical level. Downgrade
   resistance is state held after the first proof, not a promise before it.
4. **Removed or stolen linked devices.** They keep the identity key, `Q_id`, the
   pair root and everything that was synced. The device proof and `Q_dev` limit
   what they can sign, not what they already hold (11.10, 11.11, 11.12).
5. **Version 2 groups** and the classical windows of 11.12 open limits 3 and 4.
6. **Plain relay connections are still accepted** by the relays until
   `PIZZINI_RELAY_REQUIRE_CHANNEL` is switched on. Credentials based loading of
   the relay channel keys (so the key is not in an operator named directory)
   arrives with the next relay release (7.14.8).
7. **Tor** is classical and sees nothing of the content, but is the transport.
   Traffic analysis is out of scope.
8. **Attestation is self-reported** and the log is fetched over clearnet (20
   item 17).
9. **The sealed sender layer** is classical and not claimed to be post-quantum.
10. **A lattice break** of ML-KEM or ML-DSA alone removes the post-quantum layer
    it breaks and nothing more (each is next to a classical primitive).
11. **Rollback detection has limits** (21.6): a copy restored together with its outside counter is not seen, and Android has no Keystore rollback resistance. Older iOS
    and macOS versions wrap the database seed with P-256 only.
12. **Clock dependence is silent**: a wrong clock closes connections without a
    message (20 item 23).
13. **Not exercised on real devices:** the Secure Enclave ML-KEM wrap, Android
    StrongBox and TEE, transfer, backup and linking between two real phones,
    Android against a real iPhone with every feature.
14. **No external audit**, and no independent relay operator yet.

## 11. How to check

* Relay log: `scripts/verify-transparency-log.sh` (needs OpenSSL 3.5 or later),
  `docs/VERIFYING.md`.
* Protocol detail: `docs/PROTOCOL.md`. Storage: `docs/MAC.md`,
  `docs/ANDROID-APP.md`. Devices and backup: `docs/DEVICES-AND-BACKUP.md`.
* A false security claim in this page or in PROTOCOL is a vulnerability under
  `SECURITY.md`.
