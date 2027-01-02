# Pizzini Protocol Specification (as implemented)

Status: descriptive specification derived from the source tree, not a design document.
Where this document and README.md or docs/security-audit/THREAT-MODEL.md disagree, the code is authoritative and this document follows the code.
Where the code does not determine a behavior, the text says "Unspecified in code".

Protocol version 4 (linked devices, section 7.13) is **ready on the relay side and pending on the client side**: the relay accepts version 3 and version 4 side by side, no app speaks version 4 yet. Everything outside section 7.13 and the notes that point to it describes version 3, which remains fully supported.

Audience: an independent team building a second, interoperable Pizzini client (for example Android) from this document alone.

## 0. Conventions

- All integers on the wire are big-endian unless stated otherwise.
- `u8`, `u16`, `u32`, `u64` are unsigned integers of that width. `[N]` is exactly N raw bytes. `||` is concatenation.
- `u16blob(x)` means `u16 length || x`. `u32blob(x)` means `u32 length || x`.
- Every normative statement cites its source as `path:line` (or `path:first-last`) relative to the repository root, followed by the name of the enclosing declaration in parentheses, for example `relay/src/main.rs:245 (PORT)`. The name is what stays findable when lines shift: search for it if the lines no longer match. Repository line numbers refer to commit `7f107cc` (2026-12-12, the tip of `main` when they were checked); later commits shift lines, so read citations at that commit (`git show 7f107cc:<path>`). `python3 scripts/check-protocol-citations.py` re-checks every citation against the working tree (file exists, lines inside the file, the named declaration still encloses or occurs in the cited lines); pass `--libsignal <checkout>` to include the libsignal citations. A few passages cite functions by name instead of lines (7.13, 7.14).
- libsignal citations are written `libsignal@v0.108.8:path:line`. They refer to commit `b248c7c0fff748b3a105cdd224e9205144996b6c` of github.com/signalapp/libsignal, the pin recorded in `Cargo.lock:3046 (libsignal-protocol)` and `crypto-core/Cargo.toml:27 (libsignal-protocol)`. The line numbers were read from a local checkout of that commit.
- "MUST" marks a rule the reference implementation enforces on receipt (a deviation is rejected or dropped). "Observed" marks behavior of the reference implementation that no peer enforces.
- A "peer id" is the 33-byte serialized libsignal `IdentityKey` public key (section 3). The terms peer id, identity public key and `identity_pub` are used interchangeably.
- "Relay" is the Rust server in `relay/`. "Reference client" is the Swift app in `pizzini/` plus `swift/Sources/PizziniCryptoCore/`. "crypto-core" is the Rust library in `crypto-core/` that wraps libsignal and is called from Swift through the C ABI in `crypto-core/include/pizzini_crypto_core.h`.

## 1. Architecture

```
 Client A ---Tor v3 onion, TCP 7777---> Relay 1 ---\
    |  (SOCKS5 to an embedded Tor)     Relay 2 ----+--- Client B
    +--- same frames, broadcast to every ready relay ---/
```

- Transport is Tor only. The reference client dials a v3 onion service on port 7777 through a local SOCKS5 proxy (embedded Tor) and refuses any non-onion host (`swift/Sources/PizziniCryptoCore/RelayClient.swift:618-650 (connect)`, `swift/Sources/PizziniCryptoCore/RelayRegistry.swift:106-138 (canonical)`, `relay/src/main.rs:245 (PORT)`).
- The relay listens on `127.0.0.1:7777` by default; a system Tor `HiddenServicePort` forwards to it (`relay/src/main.rs:1-14 (module doc)`, `relay/src/main.rs:259 (DEFAULT_BIND)`). The relay never sees a client IP address (all connections arrive from loopback).
- The relay keeps no accounts. It routes opaque frames by peer id, queues frames for offline peers, and fires a content-free APNs wake-up (`relay/src/main.rs:1-14 (module doc)`, `relay/src/main.rs:96-105 (module doc)`).
- Message confidentiality and authentication are end to end: libsignal PQXDH, the libsignal Triple Ratchet (Double Ratchet plus SPQR), and libsignal sealed sender, wrapped by crypto-core (section 6).
- Every outbound frame is broadcast to every currently ready relay of a fixed compile-time fleet; the receiver deduplicates through the ratchet (section 9).

Sequence for a first contact and one message (details in later sections):

1. A and B exchange contact cards out of band (QR or pasted text). Each side MUST add the other as a contact (section 4); this registers the peer id in the local libsignal "peers" list that gates sealed-sender receipt (section 6.5).
2. A computes a hashcash proof and sends BUNDLE_REQUEST (frame 3) to B. B (who has A as a contact) answers with BUNDLE_RESPONSE (frame 4, a pre-key bundle), registers a fresh delivery-token hash chain with its relays (frame 12), and ships the chain seed to A inside a sealed envelope over CHAIN_SEED_DELIVERY (frame 13).
3. A processes the bundle (PQXDH) and now holds a session to B and a chain of delivery tokens for B. B symmetrically requests A's bundle if it has no session yet.
4. A pads and ratchet-encrypts a plaintext whose first byte is an inner kind (section 11), wraps it in a sealed-sender envelope, and sends SEND (frame 2) with a 52-byte delivery token to every ready relay.
5. The relay validates the token, forwards the frame verbatim to B if connected or queues it (and pushes a wake-up), and B decrypts and answers with an ACK frame (frame 6).

## 2. Cryptographic dependencies and pinned versions

| Item | Value | Source |
|---|---|---|
| libsignal | tag v0.108.8, feature `mlkem1024` in crypto-core | `crypto-core/Cargo.toml:27 (libsignal-protocol)`, `Cargo.lock:3046 (libsignal-protocol)` |
| Key agreement | PQXDH: X25519 plus ML-KEM-1024 (FIPS 203, libsignal key type byte `0x0A`) | `crypto-core/src/store.rs:297-302 (BUNDLE_VERSION)`, `crypto-core/src/store.rs:1279 (publish_bundle)`, `libsignal@v0.108.8:rust/protocol/src/kem.rs:216-253 (KeyType)` |
| Ratchet | libsignal Triple Ratchet: Double Ratchet plus SPQR (spqr 1.7.0), version V1 required by both sides | `libsignal@v0.108.8:rust/protocol/src/ratchet.rs:83-90 (initialize_initiator_session)`, `libsignal@v0.108.8:rust/protocol/src/ratchet.rs:146-151 (initialize_recipient_session)`, `Cargo.lock:4984-4986 (spqr)` |
| Sealed sender | libsignal sealed sender V1, version byte `0x11`, called through the USMC-level API | `libsignal@v0.108.8:rust/protocol/src/sealed_sender.rs:631-635 (SEALED_SENDER_V1_MAJOR_VERSION)`, `libsignal@v0.108.8:rust/protocol/src/sealed_sender.rs:973-1029 (sealed_sender_encrypt_from_usmc)` |
| Post-quantum identity signatures | ML-DSA-65 (FIPS 204) through `libcrux-ml-dsa =0.0.12` (Cryspen, owners franziskuskiefer, keks, team github:celabshq:crates; fixes RUSTSEC-2026-0076, -0077 and -0125), one FIPS 204 context string per use, hedged signing; `ml-dsa =0.1.2` (RustCrypto) only as a dev-dependency to cross-check it. Adds a second copy of `libcrux-intrinsics 0.0.10`, `-macros 0.0.4`, `-platform 0.0.4`, `-secrets 0.0.8`, `-sha3 0.0.12`, `-traits 0.0.10` and `hax-lib 0.4.2`, because 0.0.12 pins them exactly and `libcrux-ml-kem 0.0.10` pins the older ones | `crypto-core/Cargo.toml`, `crypto-core/src/pq.rs` |
| Identity signatures | XEd25519 (libsignal `PrivateKey::calculate_signature` / `PublicKey::verify_signature`) over Curve25519 keys | `crypto-core/src/lib.rs:1915 (pizzini_store_identity_sign_v2)`, `crypto-core/src/lib.rs:1738 (pizzini_verify_identity_signature_v2)`, `relay/src/main.rs:3456-3459 (verify_hello_signed)` |
| Hash for application layer | BLAKE3 (hashcash, hash chains, group digests, safety number, relay-scoped chain id) | `crypto-core/src/hashcash.rs:51-55 (hashcash_verify)`, `relay/src/chain_validator_store.rs:369 (validate_for)`, `pizzini/pizzini/Group.swift:385 (memberSetRoot)` |
| Transparency-log signature | two signatures over the same bytes, BOTH required: plain Ed25519 (RFC 8032, not XEd25519) and SLH-DSA-SHA2-128s (FIPS 205, hash based, context string `pizzini-transparency-log-v1`) | `pizzini/pizzini/TransparencyLog.swift` (`verify`, `TransparencyLogConfig`), `scripts/sign-transparency-entry.sh`, `scripts/verify-transparency-log.sh` |

Implications for a second client:

- libsignal at this version REQUIRES SPQR on every session: the minimum accepted SPQR version equals the current one ("Require that all clients speak SPQR") (`libsignal@v0.108.8:rust/protocol/src/ratchet.rs:87 (initialize_initiator_session)`). A client built on an older libsignal without SPQR cannot establish a session with the reference client.
- Pizzini does not use the stock `SealedSessionCipher`-style API. It builds an `UnidentifiedSenderMessageContent` whose `contents` field has a Pizzini-specific layout (section 6.4) and calls `sealed_sender_encrypt_from_usmc` / `sealed_sender_decrypt_to_usmc` (`crypto-core/src/store.rs:3464-3488 (seal_send)`, `crypto-core/src/store.rs:3563 (seal_receive)`). A second client needs access to the same USMC-level operations. Whether the Android bindings of libsignal expose them is Unspecified in code. The crypto-core C ABI (`crypto-core/include/pizzini_crypto_core.h`) is a complete reference for the required operations.
- libsignal protocol messages carry a version nibble. `CIPHERTEXT_MESSAGE_CURRENT_VERSION` is 4 and 3 is the minimum for pre-Kyber messages (`libsignal@v0.108.8:rust/protocol/src/protocol.rs:19-21 (CIPHERTEXT_MESSAGE_CURRENT_VERSION)`).

## 3. Identities and keys

### 3.1 Identity key

- The long-term identity is a libsignal `IdentityKeyPair` generated by `IdentityKeyPair::generate` (`crypto-core/src/store.rs:1032 (fresh)`). It is a Curve25519 key (libsignal DJB type prefix `0x05`).
- The public half is serialized as 33 bytes: `0x05 || 32-byte Curve25519 u-coordinate`. This 33-byte string is the peer id, the relay routing key, and the basis of libsignal addresses (`crypto-core/src/store.rs:1154-1158 (identity_public_bytes)`, `pizzini/pizzini/ContactCard.swift:219-227 (validate)`).
- The peer id is a stable public identity key. It is not a hash of anything, not random per contact and not pairwise: every contact card of the account carries the same peer id (4.1), the account has the same name on every relay, and every linked device of the account shares it (7.13). Two cards of one account are therefore linkable by anyone who sees both. What is per relationship are the sessions and the pair key of 11.10; the pair key is a secret that authenticates new sessions and is never an identifier (`crypto-core/src/pair.rs:64-81 (derive_key)`).
- The private half is serialized by libsignal `IdentityKeyPair::serialize()` and never leaves the device (`crypto-core/src/store.rs:1150-1152 (identity_keypair_bytes)`). The reference client persists a snapshot of the entire store, including the identity key pair, as one blob in its SQLCipher database (`pizzini/pizzini/Storage.swift:251-273 (persist)`, `crypto-core/src/store.rs:3993-4123 (serialize)`). Comments in `pizzini/pizzini/ChatStore.swift:260-268 (keychainWriteFailing)` still speak of a Keychain write; `swift/Sources/PizziniCryptoCore/Keychain.swift` exists for other items (accessibility "after first unlock, this device only", not synchronizable). Storage layout is client-local and not part of the wire protocol.
- Signatures made with the identity key are XEd25519, 64 bytes. They are used for: HELLO (section 7.4), pre-key bundle signatures (section 5), the sealed-sender certificate chain (section 6.3), and signed group operations and bootstraps (section 13). Comments in the source that call these "Ed25519" are imprecise (see section 20).

### 3.2 Libsignal address naming

- Every peer, including the local identity, is addressed to libsignal as `ProtocolAddress(name = lowercase hex of the 33-byte identity public key, device_id = 1)` (`crypto-core/src/store.rs:310 (DEVICE_ID)`, `crypto-core/src/store.rs:4944-4958 (address_for)`).
- An identity has one to five devices (`MAX_DEVICES = 5`). Device 1 is the primary and the only device of an account that never linked another one, which is also every peer on a build that predates linked devices. A linked device uses the SAME identity key pair and the name of the identity, with its own `device_id` (2 to 5), its own registration id, pre-keys, Kyber pre-keys, sessions and sender keys; sessions are therefore `ProtocolAddress(hex identity, device)` and never shared between devices. How the devices of an account are listed and trusted: section 11.9. The relay keeps one route per `(peer id, device id)` (7.13). Version 3 text of this bullet: "exactly one device per identity".
- **Device-qualified peer reference (FFI).** Every crypto-core call that takes a peer identity also accepts 34 bytes: the 33-byte identity followed by one device byte (2 to 5). A plain 33-byte identity means device 1. `seal_receive` returns the sender in the same form (34 bytes only for a device other than 1). The Swift wrapper splits it again (`Session.peerReference`, `Session.splitPeerReference`); host code never sees the suffix.
- The hex name is not a valid libsignal ServiceId string, so libsignal omits its optional `addresses` field from `SignalMessage` (inferred from `libsignal@v0.108.8:rust/protocol/src/protocol.rs:236-250 (serialize_addresses)`; no test in the repository pins this). A second client SHOULD use the same naming to stay byte-compatible with reference-client behavior.

### 3.3 Pre-keys and registration id

- Each call that produces a bundle (section 5) generates a fresh one-time EC pre-key, a fresh signed EC pre-key and a fresh ML-KEM-1024 pre-key, stores them, and increments three counters (`crypto-core/src/store.rs:1245-1309 (publish_bundle)`). IDs start at 1 and wrap past `u32::MAX` back to 1 (`crypto-core/src/store.rs:4918-4921 (next_id)`).
- The registration id is `(random u16 & 0x3FFF) | 1` (`crypto-core/src/store.rs:4914-4916 (registration_id)`). Not validated by any peer.
- Old pre-keys are never pruned in code (no removal call in `publish_bundle`). Unspecified in code: eventual pruning.

### 3.4 Delivery-token verify key (vestigial)

- The store derives a second Curve25519 key pair: `HKDF-SHA512(salt = none, IKM = IdentityKeyPair::serialize(), info = "pizzini.delivery-token.v1")` expanded to 32 bytes, interpreted as a libsignal `PrivateKey` (`crypto-core/src/store.rs:351 (DELIVERY_TOKEN_HKDF_INFO)`, `crypto-core/src/store.rs:1192-1211 (delivery_token_keypair)`). Its 33-byte public key is the "delivery token verify key".
- The key is sent in every HELLO (section 7.4) and embedded in every bundle (section 5). The relay checks only its length (33 bytes) and stores it; no code path uses it to verify anything (`relay/src/main.rs:3199-3204 (parse_hello_full)`, `relay/src/main.rs:1699-1715 (handle_connection)`, compare `relay/src/main.rs:2679-2710 (check_delivery_token)`). The reference client stores the bundle's copy per contact and uses it only to detect "peer rotated identity" (`pizzini/pizzini/ChatStore.swift:5789-5860 (relayClient)`).
- Interop consequence: another client MAY send any 33-byte value, but SHOULD keep it stable across bundles from the same identity, because the reference client drops its outbound token chain to a peer whenever the stashed value changes (`pizzini/pizzini/ChatStore.swift:5857-5859 (relayClient)`). Derivation from the identity key is not required for interoperability, because nothing verifies the derivation.

### 3.5 Other key material (local only)

SQLCipher database key derivation (Argon2id, parameters floor in `crypto-core/include/pizzini_crypto_core.h:127-156 (PIZZINI_ARGON2ID_MIN_SALT_LEN)`), Secure Enclave wrapping and passcode logic are local to the reference client and are not protocol. Unspecified in code beyond the Argon2id FFI bounds. The 32 byte seed under the Argon2id step is wrapped to the device: on iOS 26 / macOS 26 and later hybrid (format version 2: AES-256-GCM under HKDF-SHA256 over an ephemeral P-256 ECDH secret and an ML-KEM-1024 secret, the latter decapsulated inside the Secure Enclave, so a quantum break of P-256 alone does not open it); below that P-256 ECIES only. Layout and rules: `docs/MAC.md`, section "Secure Enclave and DBKey".

## 4. Contact card and QR

### 4.1 Format

```
pizzini1://<peerIdHex>@<host>:<port>
```

- `peerIdHex` is exactly 66 hex characters (33 bytes). Emitted in lowercase (`pizzini/pizzini/ContactCard.swift:34-41 (encoded)`).
- The reference client emits an EMPTY host and port 7777, so a card reads `pizzini1://<66 hex>@:7777`. Rationale in code: pairing a stranger must not pin them to the sender's custom relay (`pizzini/pizzini/ChatStore.swift:269-290 (myCard)`, `pizzini/pizzini/ChatStore.swift:34 (relayPort)`). The host is informational; a receiver MUST NOT adopt it as its own relay (`pizzini/pizzini/ChatStore.swift:2188-2191 (addContact)`). Consequently relay discovery is out of band: both peers must share at least one relay of the compile-time fleet (section 9.1).
- Since devices got keys a card MAY carry `?l=<32 hex>` directly after the port: the list-key fingerprint of the account, the first 16 bytes of `SHA-256("pizzini.list-key-fp.v1" || list_pub)` (`list_key_fingerprint` in `device-list/src/lib.rs`). The scanner pins it for the new contact (`DeviceStore::pin_list_fingerprint`): a device list for that identity is then accepted only under a key with this fingerprint, which closes the trust-on-first-use window of 11.9 for that contact. A card without it (made by an older app, or switched to "card for older apps" in the profile) still parses, and the contact is then pinned on first use as before. **A card WITH the field is not readable by an app older than this version** (its port parser refuses the suffix), which is why the profile has the switch.
- A card MAY also carry `q=<64 hex>`: the post-quantum fingerprint `F` of the account (11.11), written `?q=<64 hex>` or, behind the list key, `?l=<32 hex>&q=<64 hex>` (`l` first, each at most once, nothing else). The scanner pins it BEFORE it asks for the contact's bundle (`DeviceStore::pin_pq_fingerprint`), so the answer is checked against it. A scan of a card with another fingerprint replaces what was pinned: a person stood in front of the user. A card with `?q=` is not readable by an app older than this version (its port parser refuses the suffix, exactly as it refuses `?l=` on an even older app), which is why the profile switch "Card for older apps" now leaves out both fields. A refusal names the post-quantum field only if the query contains a `q=` part, so every card an older app refused keeps its reason. Golden vectors: `client_core.json`, names `card_*pq*`.
- The QR is the card string, QR error-correction level M (`pizzini/pizzini/ContactCard.swift:302-310 (qrImage)`).

### 4.2 Validation (reference parser)

The parser is `ContactCard.validate` (`pizzini/pizzini/ContactCard.swift:101-238 (validate)`). In order:

1. UTF-8 length at most 4096 bytes.
2. Trim leading and trailing whitespace and newlines; reject empty. The set is Foundation's `whitespacesAndNewlines`: Unicode `White_Space` (`U+0009` to `U+000D`, `U+0020`, `U+0085`, `U+00A0`, `U+1680`, `U+2000` to `U+200A`, `U+2028`, `U+2029`, `U+202F`, `U+205F`, `U+3000`) plus `U+200B` ZERO WIDTH SPACE, which `White_Space` does not contain (found by the golden vector `card_zwsp_around`; the whole set is the vector `card_trim_set`). A second implementation that trims with its language's `trim()` refuses a card the reference accepts.
3. NFKC normalization must leave the string unchanged, and every scalar must be in `0x20..=0x7E`.
4. Must start with the literal `pizzini1://`.
5. Exactly one `@`; the port is after the LAST `:`; the host part must contain no `:`.
6. The identity part, lowercased, must be exactly 66 characters, all hex digits (uppercase accepted on input). Until 2026-12-02 the reference parser also let a pair like `+a` through (its guard accepted any already lowercase string, and Swift's `UInt8(_:radix:)` takes a leading plus), so a card could decode to an identity that differs from the text; fixed in `ContactCard.swift`, the same holds for the 32 digits after `?l=`. Vectors `card_id_plus_pair`, `card_list_key_plus_pair`.
7. The 33 decoded bytes must not be all zero and must not be 33 copies of one byte.
8. The first byte MUST be `0x05` (libsignal DJB key type).
9. The port must parse as `u16` and be greater than 0. An optional `?l=` and exactly 32 hex characters may follow the port (nothing else may); any other suffix is refused.

Host is NOT validated beyond rule 5 (empty is accepted). The host is not required to be an onion address.

Semantic checks applied after parsing: reject the own identity, reject blocked identities, treat an existing contact as a bundle-retry trigger rather than a duplicate (`pizzini/pizzini/ChatStore.swift:2128-2170 (evaluatePastedContact)`).

### 4.3 What adding a contact does

`addContact` (`pizzini/pizzini/ChatStore.swift:2192-2231 (addContact)`):

1. Creates a contact record with the 33-byte identity.
2. Calls `register_peer` (FFI `pizzini_store_register_peer`) so the identity enters the crypto-core peers list (`crypto-core/src/store.rs:1412-1425 (register_peer)`).
3. If any relay is connected, starts the first-contact bundle request (section 5.3).

Registration is a hard precondition for receiving: crypto-core refuses to open a sealed envelope from an identity not in its peers list (`crypto-core/src/store.rs:3577-3598 (seal_receive)`). Therefore BOTH peers must have scanned or pasted each other's card before the handshake completes. If only A has added B, A's BUNDLE_REQUEST reaches B and B answers with decoy bytes (section 5.4).

How a card travels (screen to camera, clipboard, any other channel) is not specified beyond the string format. Out-of-band authenticity is the user's job; the safety number (section 14) is the only in-protocol check.

## 5. Pre-key bundle

### 5.1 Wire format, `BUNDLE_VERSION = 3`

Produced by `encode_bundle` (`crypto-core/src/store.rs:5043-5072 (encode_bundle)`), parsed by `decode_bundle` (`crypto-core/src/store.rs:5135-5194 (decode_bundle)`).

```
u8   version = 3
u32  registration_id
u32  device_id                       (the id of the local device that publishes the bundle: 1 for the primary, 2 to 5 for a linked device (7.13); the decoder requires 1..=255)
u8   has_one_time_prekey             (encoder always 1; decoder accepts any non-zero as true)
 if has_one_time_prekey:
   u32 one_time_pre_key_id
   u16blob one_time_pre_key_public   (33 bytes: 0x05 || X25519 public)
u32  signed_pre_key_id
u16blob signed_pre_key_public        (33 bytes)
u16blob signed_pre_key_signature     (64 bytes, XEd25519)
u32  kyber_pre_key_id
u32blob kyber_pre_key_public         (1 + 1568 = 1569 bytes: 0x0A || ML-KEM-1024 public key)
u16blob kyber_pre_key_signature      (64 bytes, XEd25519)
u16blob identity_key                 (33 bytes)
u16blob delivery_token_verify_key    (decoder requires exactly 33 bytes)
```

- `device_id` is the local device field of the publishing store, not a constant: `publish_bundle` writes `local_device` (`crypto-core/src/store.rs:1296-1298 (publish_bundle)`), and the linked-device test reads 2 from the bundle of a second device and 1 from a primary's (`crypto-core/tests/linked_devices.rs:55-66 (bundle_carries_the_local_device_and_session_lands_on_it)`). An implementation that only ever writes 1 interoperates with a primary but cannot publish a bundle for a linked device.
- The decoder MUST reject: any version other than 3, a `device_id` that does not fit `u8` or is zero, a `delivery_token_verify_key` length other than 33, and any trailing bytes (`crypto-core/src/store.rs:5138-5177 (decode_bundle)`).
- Signatures: `signed_pre_key_signature = XEd25519_identity(signed_pre_key_public.serialize())` over the 33 serialized bytes, and `kyber_pre_key_signature = XEd25519_identity(kyber_pre_key_public.serialize())` over the 1569 serialized bytes (`crypto-core/src/store.rs:1261-1263 (publish_bundle)`, `crypto-core/src/store.rs:1280-1282 (publish_bundle)`). The initiator's libsignal verifies both against the bundle identity key during `process_prekey_bundle` (`libsignal@v0.108.8:rust/protocol/src/session.rs:241-250 (process_prekey_bundle)`).
- Computed bundle size (not measured): 1867 bytes with all fields present, from the layout above: two 64-byte XEd25519 signatures (signed pre-key, ML-KEM pre-key) and a 1569-byte ML-KEM public key. This is the base bundle, `BUNDLE_LEN` (`crypto-core/src/store.rs:317-320 (BUNDLE_LEN)`; `crypto-core/src/store.rs:5763 (bundle_length_matches_a_real_bundle)` pins it against `publish_bundle`). The proof of the device key (`u16 len(64) || signature`, a third 64-byte signature, 11.9) and the pair tag are optional additions after these fields and are counted separately (`crypto-core/src/store.rs:321-324 (BUNDLE_PROOF_FIELD_LEN)`); they are not part of the 1867 bytes. Version 2 bundles (draft Kyber, key type `0x08`) are wire-incompatible; BUNDLE_VERSION was bumped to 3 for that reason (`crypto-core/src/store.rs:297-302 (BUNDLE_VERSION)`).
- Served to a contact that announced a post-quantum identity (or whose fingerprint we pinned), the bundle ends with the PQ trailer of 11.11: `block || u32 block length || "pqb1"`, after the device proof and the pair tags. `split_bundle_extras` strips it first, so every older reader of this layout is unchanged; an older app never gets one. Its size, 8,695 bytes, is part of every length rule below.
- The bundle is carried as the unframed tail of a BUNDLE_RESPONSE frame (section 7.7). The relay does not parse it.

### 5.2 Initiating a session from a bundle

`initiate_session(peer_identity, bundle)` (`crypto-core/src/store.rs:1311-1405 (initiate_session)`):

1. Decode the bundle (5.1).
2. The 33-byte `peer_identity` supplied by the caller (the BUNDLE_RESPONSE `from_id`) MUST equal the bundle's `identity_key`; otherwise reject (`crypto-core/src/store.rs:1322-1328 (initiate_session)`).
3. Call libsignal `process_prekey_bundle(peer_addr, local_addr, ..., bundle, now, rng)` with the hex-named addresses of 3.2 (`crypto-core/src/store.rs:1384-1393 (initiate_session)`). This performs PQXDH and creates the outgoing Triple Ratchet session.
4. Add the peer to the peers list.

libsignal facts relevant to the handshake: the PQXDH KDF label is `"WhisperText_X25519_SHA-256_CRYSTALS-KYBER-1024"` with 32 discontinuity bytes `0xFF` prepended to the secret input (`libsignal@v0.108.8:rust/protocol/src/pqxdh.rs:73-82 (derive)`, `libsignal@v0.108.8:rust/protocol/src/pqxdh.rs:200 (pqxdh_initiate)`). An outgoing session whose first PreKey message has not been acknowledged for more than 30 days stops encrypting (`libsignal@v0.108.8:rust/protocol/src/consts.rs:25 (MAX_UNACKNOWLEDGED_SESSION_AGE)`, `libsignal@v0.108.8:rust/protocol/src/session_management.rs:105-116 (message_encrypt)`).

Each side initiates its own outgoing session: A processes B's bundle and B processes A's bundle, so two sessions (one per direction) exist; libsignal merges them (`pizzini/pizzini/ChatStore.swift:5755-5757 (relayClient)`, test `crypto-core/tests/pqxdh.rs:149 (bidirectional_session_falls_back_to_whisper)`).

### 5.3 Exchange through the relay

Requester (the side that scanned a card) `requestBundleWithHashcash` (`pizzini/pizzini/ChatStore.swift:2291-2315 (requestBundleWithHashcash)`):

1. Compute the hashcash challenge and proof (section 8.1) off the main thread.
2. Broadcast BUNDLE_REQUEST (frame 3) to every ready relay (section 7.6).

Responder on receipt of a forwarded BUNDLE_REQUEST (`pizzini/pizzini/ChatStore.swift:5689-5762 (relayClient)`):

1. If `from_id` is blocked: ignore.
2. If `from_id` is not a contact: emit a decoy (5.4) and stop.
3. If the same contact was served a bundle less than 6 hours ago (`Contact.chainServeCooldown`): ignore (`pizzini/pizzini/Models.swift:387 (chainServeCooldown)`).
4. Generate a bundle (`publish_bundle`, rotating all three pre-keys), broadcast BUNDLE_RESPONSE (frame 4) to every ready relay, stamp "last served".
5. Mint and deliver a delivery-token chain (section 8.2): REGISTER_CHAIN to every ready relay, then a sealed CHAIN_SEED_DELIVERY (frame 13). If no libsignal session to the requester exists yet, delivery is deferred until one does (`pizzini/pizzini/ChatStore.swift:3490-3531 (serveChain)`, `pizzini/pizzini/ChatStore.swift:3550-3562 (maybeServePendingChain)`).
6. If the responder has no session to the requester, send its own BUNDLE_REQUEST (`pizzini/pizzini/ChatStore.swift:5755-5757 (relayClient)`).

Requester on receipt of BUNDLE_RESPONSE (`pizzini/pizzini/ChatStore.swift:5764-5888 (relayClient)`):

1. Drop if from a blocked peer or an unknown peer.
2. Extract the verify key from the bundle. If a session is already established and the extracted key equals the stashed key, skip `initiate_session` (relay redelivery is at-least-once and a second `process_prekey_bundle` on the same bundle fails because the one-time pre-key is consumed).
3. Otherwise call `initiate_session` and mark the session established. If the stashed key changed, discard the outbound token chain for that peer.

BUNDLE_REQUEST and BUNDLE_RESPONSE are NOT queued by the relay. Both parties must be connected to a shared relay at the same time (`relay/src/main.rs:96-101 (module doc)`, `relay/src/main.rs:2284-2297 (read_loop)`, `relay/src/main.rs:2326-2343 (read_loop)`).

### 5.4 Decoy bundle response

If an unknown, unblocked peer sends BUNDLE_REQUEST, the reference client answers with a BUNDLE_RESPONSE whose bundle field is random bytes of exactly the length a real answer to that requester would have (1867 bytes, or 1933 for a requester that holds the answering device's list or has shown it understands bundle proofs, 11.9; `DeviceStore::bundle_length_for`, `pizzini_store_bundle_length_for`), after a random delay of 900 to 1100 ms, at most once per 6 hours per requesting peer id and at most one per minute overall (`pizzini/pizzini/ChatStore.swift:2332-2442 (decoyBundleFallbackSize)`). The purpose is to hide contact-list membership from the relay, which sees the frame length: a decoy and a real answer are the same size on the wire (measured with the real relay in `client-core/tests/session_replacement_e2e.rs` and `pizzini/pizziniTests/SessionReplacementTests.swift`). A receiver sees a bundle that almost always fails the version check (a random first byte equals 3 with probability 1/256, after which parsing fails on the following fields) and drops it. **With a post-quantum identity** the first answer to a contact known from a card is 10,628 bytes (1867 + 66 proof + 8,695 trailer), so a decoy for an unknown requester has that length when the answering app holds a post-quantum identity (`DeviceStore::bundle_length_for`); answers to contacts without one stay 1867 or 1933, shorter than any decoy (a limit: a relay can tell a contact of an older app from a stranger by size until older apps are gone). Measured with the real relay in `client-core/tests/session_replacement_e2e.rs`. A second client is not required to emit decoys to interoperate, but SHOULD NOT answer unknown requesters with a real bundle.

## 6. Session setup and message encryption

### 6.1 Layering

```
application plaintext   = inner_kind(1) || body                     (section 11)
padded plaintext        = u32_be(len) || plaintext || 0x00 padding   (6.2)
ratchet ciphertext      = libsignal message_encrypt(padded)          (SignalMessage v4 or PreKeySignalMessage)
USMC contents           = message_id(16) || is_prekey(1) || ratchet ciphertext
sealed envelope         = sealed_sender_encrypt_from_usmc(USMC)      (version byte 0x11 || protobuf)
relay frame             = SEND/ACK/CHAIN_SEED_DELIVERY header || sealed envelope
```

### 6.2 Padding

`pad_plaintext` (`crypto-core/src/store.rs:175-213 (PADDING_BUCKETS)`):

- Buckets: 256, 1024, 4096, 16384, 65536, 262144 bytes.
- `needed = len(plaintext) + 4`. Select the smallest bucket `>= needed`; fail if none (plaintext longer than 262140 bytes).
- Output: `u32_be(len) || plaintext || zeros`, total length equal to the bucket.

`unpad_plaintext` (`crypto-core/src/store.rs:279-295 (unpad_plaintext)`): read the `u32` length, require `len <= padded.len() - 4`, return that slice. The receiver does NOT check that the trailing bytes are zero. The tail may hold records after the real bytes (`u8 type || u16 len || body`): the attached device list (type 1, 11.9) and, since the pair key, a contribution (2), an initiation tag (3) and a pair root (4), 11.10; `unpad_plaintext_with_tail` reads them.

Observed: a full attachment chunk (section 12) exceeds 65536 bytes after its headers and therefore uses the 262144 bucket.

### 6.3 Sealed-sender certificate (self-issued)

There is no certificate authority. Each client issues its own sender certificate (`crypto-core/src/store.rs:3255-3302 (ensure_sender_certificate_inner)`):

- `ServerCertificate::new(key_id = 1, public = identity_public, signing_key = identity_private)`.
- `SenderCertificate::new(sender_uuid = lowercase hex of the 33-byte identity, sender_e164 = None, key = identity_public, device_id = the local device id (1 unless this install is a linked device), expiration = now_ms + 30 days, signer = that server certificate, signing_key = identity_private)`.
- Refreshed when expired or within 7 days of expiry (`crypto-core/src/store.rs:339-346 (SENDER_CERT_TTL_MS)`). Refuses to mint when the system clock is before 2020-01-01 (`crypto-core/src/store.rs:4930-4942 (MIN_SANE_EPOCH_MILLIS)`).
- The receiver validates the certificate with the CLAIMED sender's identity public key as the trust root at the receiver's current time (`crypto-core/src/store.rs:3600-3615 (seal_receive)`). So the certificate proves only "signed by the key it names"; authentication comes from that key being a registered contact (6.5). Clock skew greater than the remaining certificate validity makes validation fail.

### 6.4 Sending (`seal_send`)

`crypto-core/src/store.rs:3318-3489 (seal_send)`, FFI `pizzini_store_seal_send` (`crypto-core/src/lib.rs:1189-1240 (pizzini_store_seal_send)`):

1. Ensure a valid sender certificate (6.3).
2. Pad the plaintext (6.2).
3. `message_encrypt(padded, peer_addr, local_addr, session_store, identity_store, now, rng)`. Produces a `PreKeySignalMessage` until the peer has replied, a `SignalMessage` afterwards.
4. `is_prekey = (ciphertext type == PreKey)`.
5. `contents = message_id(16) || is_prekey(1: 0x00 or 0x01) || ciphertext bytes`.
6. `UnidentifiedSenderMessageContent::new(ciphertext_type, certificate, contents, ContentHint::Default, group_id = None)`.
7. `sealed_sender_encrypt_from_usmc(peer_addr, usmc, identity_store, rng)`. Output is the sealed envelope: version byte `0x11` followed by the protobuf `UnidentifiedSenderMessage` (`ephemeral_public`, `encrypted_static`, `encrypted_message`) (`libsignal@v0.108.8:rust/protocol/src/sealed_sender.rs:1019-1028 (sealed_sender_encrypt_from_usmc)`).

`message_id` is 16 random bytes chosen by the host per message (`pizzini/pizzini/ChatStore.swift:3570-3575 (makeMessageId)`). It is only an acknowledgment correlator (section 11.3). It is inside the sealed envelope; the relay never sees it.

### 6.5 Receiving (`seal_receive`)

`crypto-core/src/store.rs:3559-3774 (seal_receive)`, FFI `pizzini_store_seal_receive` (`crypto-core/src/lib.rs:2014-2252 (pizzini_store_seal_receive)`). Order of checks:

1. `sealed_sender_decrypt_to_usmc` with the local identity. Failure: internal error.
2. Extract the claimed sender identity from the certificate key (33 bytes).
3. Contact gate: the claimed identity MUST be in the peers list (constant-time membership). Otherwise: bad-signature error. This happens BEFORE any ratchet state changes.
4. Validate the certificate against the claimed identity as trust root. Failure: bad-signature error.
5. `contents` MUST be at least 18 bytes (16 id, 1 flag, at least 1 ratchet byte).
6. The `is_prekey` byte MUST equal "outer message type is PreKey"; otherwise reject.
7. Parse `PreKeySignalMessage` or `SignalMessage` and call libsignal `message_decrypt` with `sender_addr = hex(claimed)`, `local_addr`, session, identity, pre-key, signed-pre-key and Kyber pre-key stores.
8. Unpad (6.2).
9. If libsignal reports `DuplicatedMessage`, return `is_duplicate = true`, empty plaintext, and still the sender and message id. The host MUST NOT re-emit an ACK in that case (`pizzini/pizzini/ChatStore.swift:5088-5114 (handleSealedFrame)`).

The FFI computes buffer sizes with a non-mutating peek before the destructive ratchet step so a buffer-too-small retry is safe (`crypto-core/src/store.rs:3506-3537 (peek_sealed_lengths)`). A host-language port does not need this.

After a successful decrypt the reference client persists the full store BEFORE any further handling (`pizzini/pizzini/ChatStore.swift:5041-5046 (handleSealedFrame)`), and symmetrically refuses to put an encrypted frame on the wire if persisting the advanced ratchet failed (`pizzini/pizzini/ChatStore.swift:2578-2602 (sendV2)`). This is a safety rule against ratchet desynchronization, not a wire rule.

### 6.6 Libsignal operations a second client needs

Outbound and inbound pairwise path: `IdentityKeyPair::generate`, `KeyPair::generate`, `kem::KeyPair::generate(MLKEM1024)`, `PreKeyRecord`, `SignedPreKeyRecord`, `KyberPreKeyRecord`, `process_prekey_bundle`, `message_encrypt`, `message_decrypt`, `ServerCertificate`, `SenderCertificate`, `UnidentifiedSenderMessageContent`, `sealed_sender_encrypt_from_usmc`, `sealed_sender_decrypt_to_usmc`, `SenderCertificate::validate`. Group path: `create_sender_key_distribution_message`, `process_sender_key_distribution_message`, `group_encrypt`, `group_decrypt` (`crypto-core/src/store.rs:3128-3224 (sender_key_distribution_create)`). Session and store behavior not listed in the repository (identity trust policy on a changed identity key, `base_keys_seen` for Kyber pre-key reuse) is libsignal in-memory-store behavior; the Kyber `base_keys_seen` set is not part of the crypto-core snapshot (`crypto-core/src/store.rs:3993-4122 (serialize)`, `libsignal@v0.108.8:rust/protocol/src/storage/inmem.rs:247-265 (mark_kyber_pre_key_used)`).

## 7. Relay protocol

### 7.1 Connection

1. The client resolves the relay set (section 9.1) and, per relay, opens a connection to a local SOCKS5 proxy (embedded Tor: a Unix domain socket with Arti, loopback TCP `127.0.0.1` with the C tor fallback).
2. SOCKS5 greeting `05 01 00` (version 5, one method, NO AUTH). Then CONNECT with address type `0x03` (domain name): `05 01 00 03 len host port_u16_be`, where `host` is the lowercase `<56 base32 chars>.onion` string and `port` is 7777 (`swift/Sources/PizziniCryptoCore/Socks5.swift:24 (clientGreeting)`, `swift/Sources/PizziniCryptoCore/Socks5.swift:37-56 (connectRequest)`). Domain-name mode is mandatory: the client does not resolve onion names itself. Local SOCKS retries (first descriptor fetch may fail): up to 4 retries 5 s apart; overall dial budget 7 minutes (`swift/Sources/PizziniCryptoCore/RelayClient.swift:556-576 (maxSocksRetries)`).
3. (A client that pins a post-quantum channel key for this relay first runs the handshake of 7.14 on the stream and sends everything after SOCKS, the HELLO included, as records of that channel; the rest of this section describes the plain stream.) On SOCKS reply `REP = 0x00` the client immediately sends HELLO (7.4), then REGISTER_PUSH if a push token is cached, and marks the relay connected. The relay sends NO reply to HELLO. A rejected HELLO is visible only as connection close (`swift/Sources/PizziniCryptoCore/RelayClient.swift:1018-1020 (readSocksConnectReply)`, `relay/src/main.rs:1591-1597 (handle_connection)`).
4. After the state becomes connected the reference client sends STATUS_REQUEST (`pizzini/pizzini/ChatStore.swift:4726 (relayClient)`) and elects the push primary (section 10).
5. A valid onion host: ASCII-only, NFKC-stable, exactly `<56 chars of [a-z2-7]>.onion`, case-insensitive on input, canonicalized to lowercase (`swift/Sources/PizziniCryptoCore/RelayRegistry.swift:106-138 (canonical)`). No clearnet fallback exists (`swift/Sources/PizziniCryptoCore/RelayClient.swift:636-649 (connect)`).

Timeouts enforced by the relay: HELLO must arrive within 30 s of accept; afterwards the connection is closed if no frame arrives within 30 minutes (`relay/src/main.rs:278 (HELLO_READ_TIMEOUT)`, `relay/src/main.rs:293 (FRAME_READ_TIMEOUT)`, `relay/src/main.rs:1585-1587 (handle_connection)`, `relay/src/main.rs:1890-1895 (read_loop)`). The reference client emits a COVER frame whenever it has sent nothing for 30 s (checked every 15 s), so an idle connected client stays well inside the 30 minute limit (`swift/Sources/PizziniCryptoCore/RelayClient.swift:1524-1572 (startCoverTimer)`).

Per-connection frame-rate limit: token bucket with burst 256 and refill 64 per second; excess frames are delayed, not dropped (`relay/src/main.rs:319-320 (FRAME_RATE_BURST)`, `relay/src/main.rs:1837-1848 (throttle)`, `relay/src/main.rs:1904-1907 (read_loop)`). At most 4096 concurrent connections (`relay/src/main.rs:271 (DEFAULT_MAX_CONNECTIONS)`).

A second HELLO for a peer id that already has a live connection replaces the older route; the old connection's writer is dropped (`relay/src/main.rs:1730-1738 (handle_connection)`). With protocol version 4 a route is per `(peer id, device id)`, and a version 3 connection is device 1 (7.13).

### 7.2 Framing

```
frame = u32 payload_len || payload          payload_len <= 1,048,576
payload = u8 frame_type || body
```

- `payload_len` greater than 1 MiB: the relay closes the connection (`relay/src/main.rs:463 (MAX_FRAME_BYTES)`, `relay/src/main.rs:3949-3959 (read_frame)`). The client treats a received frame larger than 1 MiB as a failure of that relay (`swift/Sources/PizziniCryptoCore/RelayClient.swift:367 (maxFrameBytes)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:1660-1671 (drainFrames)`).
- A zero-length frame (no type byte): the relay closes the connection (`relay/src/main.rs:1896-1898 (read_loop)`).
- An unknown frame type from a client: the relay closes the connection (`relay/src/main.rs:2509 (read_loop)`). An unknown frame type from the relay: the reference client ignores it (`swift/Sources/PizziniCryptoCore/RelayClient.swift:1758-1760 (handleFrame)`).
- The relay never sends an error frame. Every rejection is a silent drop of that one frame (connection stays open) or a connection close (section 7.12).

### 7.3 Frame type catalogue

| Type | Name | Direction | Queued offline | Token required |
|---|---|---|---|---|
| 1 | HELLO | client to relay | no | no |
| 2 | SEND | client to relay, relay to client | yes | 52-byte v2 token |
| 3 | BUNDLE_REQUEST | client to relay, relay to client | no | hashcash |
| 4 | BUNDLE_RESPONSE | client to relay, relay to client | no | no |
| 5 | REGISTER_PUSH | client to relay | n/a | no |
| 6 | ACK | client to relay, relay to client | yes | 52-byte v2 token |
| 7 | reserved (was TOKEN_ISSUE) | none | n/a | n/a |
| 8 | STATUS_REQUEST | client to relay | n/a | no |
| 9 | STATUS_RESPONSE | relay to client | n/a | n/a |
| 10 | COVER | client to relay | n/a | no |
| 11 | DEREGISTER_PUSH | client to relay | n/a | no |
| 12 | REGISTER_CHAIN | client to relay | n/a | no |
| 13 | CHAIN_SEED_DELIVERY | client to relay, relay to client | yes (7 days) | no, rate limited |

Sources: `relay/src/main.rs:372-377 (FRAME_TYPE_HELLO)`, `relay/src/main.rs:377-379 (FRAME_TYPE_ACK)` (slot 7), `relay/src/main.rs:386-387 (FRAME_TYPE_STATUS_REQUEST)`, `relay/src/main.rs:396 (FRAME_TYPE_COVER)`, `relay/src/main.rs:405 (FRAME_TYPE_DEREGISTER_PUSH)`, `relay/src/main.rs:413 (FRAME_TYPE_REGISTER_CHAIN)`, `relay/src/main.rs:452 (FRAME_TYPE_CHAIN_SEED_DELIVERY)`; client side `swift/Sources/PizziniCryptoCore/RelayClient.swift:302-354 (frameTypeHello)`.

The catalogue and the layouts in 7.4 to 7.10 are version 3. Types 2, 3, 4, 6 and 13 have a version 4 form with device bytes (7.13.3); the other types are identical in both versions.

The relay forwards SEND, ACK, BUNDLE_REQUEST, BUNDLE_RESPONSE and CHAIN_SEED_DELIVERY to the recipient as the identical frame bytes it received (type byte included, no fields rewritten, including the sender's `ttl` and `token` fields) (`relay/src/main.rs:2183 (read_loop)`, `relay/src/main.rs:2285 (read_loop)`, `relay/src/main.rs:2330 (read_loop)`, `relay/src/main.rs:2467 (read_loop)`). The recipient therefore sees frames that begin with the same `to_id` and, for 3, 4 and 13, a `from_id`. This holds for a version 3 recipient fed by a version 3 sender; in every other combination the relay renders the frame in the layout of the receiving connection (7.13.1).

### 7.4 HELLO (type 1), client to relay, MUST be the first frame

```
u8      protocol_version = 3
u16blob peer_id                    (the 33-byte identity public key)
u16blob verify_key                 (33 bytes; section 3.4)
u64     timestamp_seconds          (unix time at signing)
u16blob nonce                      (exactly 16 random bytes)
u16blob signature                  (exactly 64 bytes)
```

No trailing bytes allowed (`relay/src/main.rs:3189-3296 (parse_hello_full)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:1300-1397 (sendHello)`).

Signed message (XEd25519 by the identity private key; this is the FFI `identity_sign_v2` with tag `pizzini.hello.v3`):

```
signed = u16_be(16) || "pizzini.hello.v3" || peer_id || verify_key || u64_be(timestamp) || nonce
```

(`relay/src/main.rs:346 (HELLO_SIGNING_TAG)`, `relay/src/main.rs:3300-3323 (build_hello_signing_payload)`, `crypto-core/src/lib.rs:1884-1929 (pizzini_store_identity_sign_v2)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:1344-1372 (sendHello)`.)

Relay verification, in order (`relay/src/main.rs:3427-3483 (verify_hello_signed)`):

1. `protocol_version == 3`, else close. Versions 1 and 2 are rejected (`relay/src/main.rs:326 (PROTOCOL_VERSION)`, `relay/src/main.rs:3191-3196 (parse_hello_full)`).
2. `|timestamp - relay_now| <= 60` seconds, else close.
3. `peer_id` decodes as a libsignal `IdentityKey` (33 bytes with a valid type byte).
4. The signature verifies against `peer_id` over `signed`.
5. `(peer_id, nonce)` was not seen before (replay set kept in memory; entries older than 120 s are dropped on every insert and by a task every 15 minutes; capacity 200,000 entries and 16 live entries per `peer_id`. A HELLO that passes is ALWAYS recorded: when the set is full after dropping expired entries, the oldest live entry is evicted, the peer's own oldest first when that peer already holds 16, so one identity can only displace itself. A fresh HELLO is never refused because of a cap, because refusing would let anyone with free identity keys lock honest clients out. Trade-off: under a flood of more than 200,000 HELLOs per 2 minutes the oldest recorded nonces lose replay protection for the rest of their window. That matters only against an attacker who can capture a HELLO, which travels end to end inside the onion service, so in practice the relay operator itself) (`relay/src/main.rs:369 (HELLO_REPLAY_WINDOW)`, `relay/src/main.rs:728 (HELLO_REPLAY_GC_INTERVAL)`, `relay/src/main.rs:739 (MAX_HELLO_REPLAYS)`, `relay/src/main.rs:3473-3482 (verify_hello_signed)`).

A client MUST therefore have a clock within 60 seconds of the relay and MUST use a fresh random nonce on every HELLO.

The relay also accepts HELLO version 4, which adds a device id inside the signed bytes under the tag `pizzini.hello.v4` (7.13.2), and, inside the post-quantum channel only, HELLO version 5 (7.14.5). Version 3 verification is exactly as listed above.

After a successful HELLO the relay: stores `verify_key` in a memory table (unused for validation), installs the route for `peer_id`, and forwards every non-expired queued frame for `peer_id` in arrival order (`relay/src/main.rs:1699-1750 (handle_connection)`, `relay/src/main.rs:2635-2673 (drain_pending)`).

### 7.5 SEND (type 2) and ACK (type 6)

Identical layout; the type distinguishes the intent. The relay treats them identically.

```
u16blob to_id        (recipient peer id, at most 64 bytes)
u32     ttl_seconds
u16blob token        (must be exactly 52 bytes, section 8.2)
...     sealed_ciphertext   (rest of frame; the sealed-sender envelope of section 6)
```

(`relay/src/main.rs:3819-3834 (parse_sealed)`, `relay/src/main.rs:3733-3739 (read_peer_id)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:1172-1187 (writeRoutedSealed)`.) The sender's own peer id is NOT in the frame. The sender chooses `ttl_seconds`; the client clamps it to 604,800 (7 days) before sending and the relay clamps it to the range 60 seconds to 7 days (`swift/Sources/PizziniCryptoCore/RelayClient.swift:370 (maxTTLSeconds)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:1181 (writeRoutedSealed)`, `relay/src/main.rs:2576-2580 (clamp_ttl)`).

Relay processing (`relay/src/main.rs:2098-2218 (read_loop)`):

1. Parse; on error drop.
2. Validate the token against the recipient's registered chain (8.3); on failure drop silently.
3. Dedupe: compute `BLAKE3(sealed_ciphertext)`; if `(sender_peer_id, hash)` was seen within the last 5 minutes, drop silently. The key excludes the token because a retry mints a new token (`relay/src/main.rs:3602-3629 (dedupe_check_and_insert)`, `relay/src/main.rs:791 (SEND_DEDUPE_WINDOW)`, `relay/src/main.rs:800 (SEND_DEDUPE_MAX_ENTRIES)`). Note that the token check in step 2 has already consumed a chain index for the dropped duplicate (section 20, item 12).
4. If the recipient is connected and its writer is alive: hand it the frame. If the hand-off fails, fall through to the queue.
5. Otherwise enqueue (9.4) and, if the recipient is still not connected, trigger a push wake-up (section 10).

On a version 4 connection the layout of SEND and ACK carries a destination device byte after `to_id` (7.13.3); a version 3 frame addresses device 1.

The receiving client strips `to_id`, `ttl` and `token` and passes the sealed envelope up (`swift/Sources/PizziniCryptoCore/RelayClient.swift:1695-1713 (handleFrame)`). It does not check that `to_id` equals its own peer id; sealed-sender decryption is the real check.

ACK frames carry a sealed envelope whose inner kind is `0x02 ack` (section 11.3). The relay does not generate acknowledgments: there is no relay-level SEND acknowledgment, success reply or error frame.

### 7.6 BUNDLE_REQUEST (type 3)

```
u16blob to_id        (the peer whose bundle is requested, at most 64 bytes)
u16blob from_id      (the requester; MUST equal the HELLO peer id)
u64     hashcash_nonce
```

No trailing bytes (`relay/src/main.rs:3773-3788 (parse_bundle_request)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:1189-1196 (requestBundle)`). Relay rules (`relay/src/main.rs:2220-2298 (read_loop)`):

1. `from_id` MUST equal the connection's HELLO peer id (anti-spoof), else drop.
2. The hashcash proof MUST verify (section 8.1), else drop.
3. Rate limits, two counters per hour (persisted counter for the recipient, in memory for the requester). (a) Per requester: at most 12 requests per `(from_id, to_id, to_device, hour)`, counted per account, not per sending device. The requester is authenticated by rule 1, so it cannot be spoofed. (b) Per recipient device: at most 64 requests per `(to_id, to_device, hour)` that passed (a); a request refused by (a) does not count here. Over either cap: drop. Reasoning: an account with 5 devices that sets up channels to one device of another account sends one request per device, a restore or linking burst adds one refresh request per device, plus retries; that peaks near 10, so 12. One requester can therefore spend at most 12 of the recipient's 64 and can no longer block first contact, session refresh or device linking of a device for everybody (before: a single cap of 8 per recipient device, which one requester could exhaust alone). Exhausting (b) needs at least 6 distinct requester identities. The table of requester counters is capped at 200,000 keys; when it is full a new requester is not counted by (a) (only (b) applies) so a swarm of new identities cannot lock out honest ones (`relay/src/main.rs` `bundle_req_admit`).
4. If `to_id` is connected: forward the frame. Otherwise drop. Never queued.

### 7.7 BUNDLE_RESPONSE (type 4)

```
u16blob to_id
u16blob from_id      (MUST equal the HELLO peer id)
...     bundle       (rest of frame, section 5.1)
```

(`relay/src/main.rs:2300-2344 (read_loop)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:1198-1205 (sendBundle)`.) `from_id` mismatch: drop. Recipient offline: drop. No hashcash and no token. Parsing only checks the two ids (`relay/src/main.rs:3741-3752 (parse_routed)`). Unsolicited responses are not rejected by the relay.

### 7.8 CHAIN_SEED_DELIVERY (type 13)

```
u16blob to_id
u16blob from_id      (MUST equal the HELLO peer id)
...     sealed_ciphertext   (a sealed envelope whose inner kind MUST be 0x0B)
```

(`relay/src/main.rs:2345-2508 (read_loop)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:1214-1221 (sendChainSeedFrame)`.) Purpose: deliver the first chain seed of a pair before any delivery token exists (`relay/src/main.rs:414-428 (FRAME_TYPE_CHAIN_SEED_DELIVERY)`). Relay rules:

1. `from_id` spoof check as above.
2. Each connection may target at most 256 distinct `to_id` values (`relay/src/main.rs:823 (CHAIN_SEED_DELIVERY_MAX_DISTINCT_TO_IDS)`, `relay/src/main.rs:2381-2390 (read_loop)`).
3. Per `(from_id, to_id)` at most 4 frames per 60 seconds, sliding window; global map capped at 16,384 pairs (`relay/src/main.rs:812-813 (CHAIN_SEED_DELIVERY_RATE_CAP)`, `relay/src/main.rs:851 (CHAIN_SEED_RATE_MAX_ENTRIES)`, `relay/src/main.rs:2391-2454 (read_loop)`).
4. Online recipient: forward. Offline: enqueue with a fixed TTL of 7 days, using the seed admission class (new peer queues allowed only while fewer than 3/4 of the distinct-peer cap are in use) (`relay/src/main.rs:2476-2483 (read_loop)`, `relay/src/pending_store.rs:212-214 (seed_distinct_peers_cap)`, `relay/src/pending_store.rs:363-372 (enqueue_seed)`). No push wake-up is sent for this frame type (`relay/src/main.rs:2491-2495 (read_loop)`).

Receiver rule, enforced by the reference client and not by the relay: the sealed envelope MUST decrypt, the sender MUST be a contact and not blocked, and the inner kind MUST be `0x0B` or `0x12` (session refresh, 11.8, which needs no delivery token because the sender has just replaced its session and holds no chain for this peer); anything else is dropped without installing chain state (`pizzini/pizzini/ChatStore.swift:4829-4931 (handleChainSeedFrame)`).

### 7.9 REGISTER_CHAIN (type 12)

```
[16] chain_id
[32] root
u32  length
```

No trailing bytes (`relay/src/main.rs:3861-3887 (parse_register_chain)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:1230-1235 (sendRegisterChain)`). The chain is bound to the HELLO peer id; the frame carries no peer id. The HELLO peer id MUST be 33 bytes. Registration rules (`relay/src/chain_validator_store.rs:254-306 (register)`):

- `length` MUST be in `1..=1,048,576` (`relay/src/chain_validator_store.rs:68 (MAX_CHAIN_LENGTH)`).
- Re-registering the same `(peer, chain_id)` with the same root and length is a no-op; with different values it is refused (conflict). Existing entries are never overwritten.
- At most 32 chains per peer id and 100,000 in total; excess refused (`relay/src/chain_validator_store.rs:88 (MAX_CHAINS_PER_PEER)`, `relay/src/chain_validator_store.rs:93 (MAX_TOTAL_CHAINS)`).
- A chain with no successful presentation for 90 days is garbage-collected (`relay/src/main.rs:602 (CHAIN_VALIDATOR_IDLE_TTL)`).
- There is no registration acknowledgment. All failures are silent (`relay/src/main.rs:1996-2050 (read_loop)`).

### 7.10 REGISTER_PUSH (type 5), DEREGISTER_PUSH (type 11), STATUS (8, 9), COVER (10)

REGISTER_PUSH body: `u16blob token`, no trailing bytes. The token MUST be 16 to 64 bytes and MUST NOT be all zero or all one repeated byte; otherwise dropped (`relay/src/main.rs:3895-3919 (parse_register_push)`, `relay/src/main.rs:473-474 (MIN_PUSH_TOKEN_BYTES)`). Stored encrypted, replaced on re-register, entries older than 30 days purged (`relay/src/push_token_store.rs:71 (MAX_TOKEN_AGE)`). The reference client re-sends it on every connect when a token is cached (`swift/Sources/PizziniCryptoCore/RelayClient.swift:1409 (streamReady)`).

DEREGISTER_PUSH body: empty (a frame of exactly one byte), which removes the device's registration of any kind. Any trailing byte other than a valid kind (7.10a): dropped. Idempotent (`relay/src/main.rs:2051-2097 (read_loop)`).

REGISTER_PUSH body with a trailing kind byte (UnifiedPush endpoints for Android) is specified in 7.10a. The layout above is the legacy APNs layout and is accepted unchanged.

STATUS_REQUEST body: empty; trailing bytes are ignored (`relay/src/main.rs:1910-1924 (read_loop)`). STATUS_RESPONSE (type 9, relay to client):

```
u8      frame_type = 9
u8      protocol_version      (3)
u8      git_dirty             (0 clean, 1 dirty, 2 unknown)
u16blob crate_version         (UTF-8)
u16blob git_sha               (UTF-8, normally 40 hex chars)
u8      binary_sha256_len     (always 32)
[32]    binary_sha256         (SHA-256 of the relay executable file, read once at startup)
```

(`relay/src/main.rs:170-231 (capture)`, `relay/src/main.rs:234-243 (STATUS_RESPONSE)`, client parse `swift/Sources/PizziniCryptoCore/RelayClient.swift:1743-1757 (handleFrame)`.) The data is self-reported by the relay; see section 15.

COVER body: exactly 256 bytes of arbitrary content (frame total 257). A COVER frame of any other length closes the connection. The relay discards it (`relay/src/main.rs:458 (COVER_PAYLOAD_LEN)`, `relay/src/main.rs:1933-1954 (read_loop)`). The reference client fills it with random bytes (`swift/Sources/PizziniCryptoCore/RelayClient.swift:1558-1572 (maybeSendCover)`).

### 7.10a REGISTER_PUSH and DEREGISTER_PUSH with a push kind (UnifiedPush)

A device has at most one push registration. The registration is either an APNs device token (7.10) or a UnifiedPush endpoint, a URL of the user's distributor (ntfy, NextPush and others) that the relay POSTs to (10.1). The kind is a trailing byte; its absence is the legacy layout.

```
REGISTER_PUSH, legacy (APNs), unchanged byte for byte:
u8      frame_type = 5
u16blob token                       (16 to 64 bytes, rules of 7.10)

REGISTER_PUSH with a kind:
u8      frame_type = 5
u16blob value
u8      kind                        (1 = APNs, 3 = UnifiedPush)
```

| kind | value | rules |
|---|---|---|
| none | APNs token | exactly 7.10. A frame without the kind byte means APNs. |
| 1 | APNs token | same as none. Clients do not need to send it; the relay accepts it. |
| 2 | reserved | FCM. Not implemented. Dropped as an unknown kind. |
| 3 | endpoint URL | UTF-8 and printable ASCII only (no space, no control byte, no non-ASCII; an internationalised name is sent as punycode). 12 to 512 bytes before and after normalisation. Scheme `https`, no username or password, no fragment, port 443 only (an explicit `:443` is accepted and normalised away). The host is a public DNS name with at least one dot, or a public IP literal. Names `localhost`, `*.localhost`, `*.local`, `*.internal`, `*.localdomain`, `*.home.arpa`, `*.lan`, `*.test`, `*.invalid`, `*.example` and single label names are refused, and so is every IP literal in the refused ranges of 10.1. The relay stores the normalised URL (lower case scheme and host, default port removed). |
| any other | n/a | dropped |

A body with bytes after the kind byte, an unknown kind, a value that fails its kind's rules, or (kind 3) an endpoint the relay refuses, is dropped like any malformed REGISTER_PUSH: logged, connection kept, nothing stored, nothing sent back. A relay that runs with UnifiedPush switched off (`PIZZINI_RELAY_UNIFIED_PUSH=off`) drops kind 3 the same way. Registering again replaces the device's earlier registration of either kind (an APNs token is replaced by an endpoint and the other way round), refreshes its 30 day lifetime, and is stored per `(peer_id, device_id)` as in 7.13.

```
DEREGISTER_PUSH, legacy (one byte frame): removes the device's registration, whatever its kind
u8      frame_type = 11

DEREGISTER_PUSH with a kind (two byte frame):
u8      frame_type = 11
u8      kind                        (1 or 3)
```

With a kind byte only a registration of that kind is removed; a registration of the other kind stays. Any other length, or a kind other than 1 and 3, is dropped. Idempotent.

Version handling. There is no new protocol version, no new frame type and no capability negotiation (section 16 says the code has none). Compatibility rests on the old parsers refusing the new bytes: a relay without UnifiedPush parses REGISTER_PUSH as `u16blob` plus end of body and drops a frame with the kind byte as "trailing bytes", and it drops a two byte DEREGISTER_PUSH for the same reason. Nothing is stored and the connection stays open, so a UnifiedPush client that registers with an old relay is not harmed and gets no wake-ups from that relay. REGISTER_PUSH is never answered, so a client cannot tell the two cases apart from the wire; the registration is only effective at relays that run a build which lists UnifiedPush (the operator's transparency log entry names the commit). Legacy iOS frames are accepted unchanged by old and new relays.

Storage (`relay/src/push_token_store.rs`). APNs registrations stay in the `entries` map of the encrypted store document exactly as before. UnifiedPush registrations are written to a separate `unified_push` map (`endpoint`, `last_refreshed_unix`) of the same document, and the field is absent while there are none. The document version stays 2 and no migration runs: an existing store file loads unchanged and keeps every APNs entry, and a relay without UnifiedPush that reads a file written by a newer one ignores the extra map (it has no UnifiedPush wake-ups and loses no iOS registration). Lifetime (30 days from the last registration), the hourly purge, removal when a device is removed from a list (7.13) and the encryption at rest are the same for both kinds.

### 7.11 What the relay validates and what it ignores

- Validated: HELLO (7.4; version 4 adds the device id range, 7.13.2), spoofing of `from_id` for types 3, 4, 13 (version 4 also `from_device`, and the range of `to_device`, 7.13.3), hashcash (3), token (5, 6), peer-id length at most 64 bytes in `to_id`/`from_id` for types 2, 3, 4, 6, 13 (`relay/src/main.rs:516-522 (MAX_PEER_ID_BYTES)`, `relay/src/main.rs:3733-3739 (read_peer_id)`), frame size, COVER size.
- Never inspected: the sealed envelope, the sender identity of SEND/ACK, message ids, kinds.
- The relay holds, encrypted at rest and keyed by a local key file: offline queue, push tokens, chain validator state, bundle-request counters, device authentication pins and post-quantum identity pins. In memory only: routes, verify keys, HELLO replay set, SEND dedupe set, chain-seed rate map, frame-rate buckets. Each record, what it holds and how long it lives is in the retention table of docs/SECURITY-MODEL.md section 6 (`relay/src/main.rs:1-14 (module doc)`, `relay/src/encrypted_file.rs`).

### 7.12 Failure handling summary

| Condition | Relay action |
|---|---|
| First frame is not HELLO, or HELLO malformed, wrong version, stale, bad signature, replayed | close connection |
| Zero-length frame, frame over 1 MiB, unknown type, second HELLO, STATUS_RESPONSE from client, COVER with wrong length | close connection |
| Malformed SEND/ACK/BUNDLE_*/CHAIN_SEED/REGISTER_* frame | drop frame |
| Bad or replayed token, unknown chain, out-of-range index (SEND/ACK) | drop frame |
| Bad hashcash, rate cap exceeded, `from_id` spoof | drop frame |
| Recipient offline for BUNDLE_REQUEST / BUNDLE_RESPONSE | drop frame |

(`relay/src/main.rs:1588-1597 (handle_connection)`, `relay/src/main.rs:1896-1898 (read_loop)`, `relay/src/main.rs:1909 (read_loop)`, `relay/src/main.rs:1931 (read_loop)`, `relay/src/main.rs:1943-1949 (read_loop)`, `relay/src/main.rs:2509 (read_loop)`, and the `continue` branches at `relay/src/main.rs:1959-1961 (read_loop)`, `relay/src/main.rs:2102-2126 (read_loop)`, `relay/src/main.rs:2225-2275 (read_loop)`.)

Version 4 adds these rows (7.13): a HELLO with a device id outside 1 to 5, or with a version byte other than 3 or 4, closes the connection; an addressed frame with `to_device` outside 1 to 5, or with a `from_device` that is not the HELLO device, is dropped; a token that belongs to the chain of another device is dropped.

Clients cannot distinguish a dropped frame from an accepted one. The reference client records "relayed" when its socket write completes (`pizzini/pizzini/Outbox.swift:32-36 (relayedAt)`, `pizzini/pizzini/ChatStore.swift:2626-2635 (sendV2)`) and treats the end-to-end ACK (11.3) as the only proof of delivery. The Swift enum `RelayOutcome.nack(reason:)` has no corresponding relay frame (`swift/Sources/PizziniCryptoCore/RelayClient.swift:1817-1841 (RelayOutcome)`).

### 7.13 Protocol version 4: linked devices

Status: **relay side and reference client implemented.** The relay implements everything in this section (`relay/src/main.rs`, `relay/src/devices.rs`, the four stores, tests in `relay/tests/linked_devices.rs` and in the modules). The reference client speaks version 4 (`swift/Sources/PizziniCryptoCore/RelayWire.swift`, `RelayClient.swift`), but only when it has a reason to and the relay is not known to refuse it (7.13.10); the live relays still run version 3. Citations in this section name functions instead of lines.

Version 4 changes only how the relay addresses state. Every route, offline queue, push token, delivery-token chain and bundle-request counter that was keyed by `peer_id` is keyed by `(peer_id, device_id)`. The device list, the per-device sessions and the inner kinds `deviceList` and `sentTranscript` are end to end matters between clients and are invisible to the relay.

#### 7.13.1 Versions side by side, and the compatibility guarantee

- The relay accepts HELLO version 3 (7.4) and HELLO version 4 (7.13.2). The version of a connection is the version of its HELLO and cannot change. Any other version byte closes the connection.
- A version 3 connection is **device 1**. Everything a version 3 client does keeps its meaning: the frame layouts of 7.5 to 7.9 are unchanged, the relay sends it the bytes a version 3 relay would have sent, and STATUS_RESPONSE reports `protocol_version = 3` to it.
- A version 4 connection uses the version 4 layouts of 7.13.3 for the five addressed frame types (2, 3, 4, 6, 13). The other types (1, 5, 8, 9, 10, 11, 12) keep their layout in both versions. A frame in the layout of the other version is malformed and handled like any malformed frame (dropped, 7.12). STATUS_RESPONSE reports `protocol_version = 4` to a version 4 connection; nothing else in its layout changes.
- A HELLO version 3 is **refused for a peer id that has a pinned device key for device 1** (7.13.2a): the identity key is held by every device of the account, a removed one too, and a version 3 HELLO carries no device key, so accepting it would be the way around device authentication. A peer that never sent a version 4 HELLO is unaffected (version 3 byte for byte as before). A primary that has once spoken version 4 therefore must keep speaking it (the reference client does, as soon as a second device was ever assigned).
- Version 3 and version 4 connections talk to each other through device 1. The relay renders each frame, when it hands it to a connection or drains it from a queue, in the layout of the receiving connection:
  - version 3 sender to a device-1 version 4 receiver: the relay inserts `to_device = 1` after `to_id` and, for types 3, 4, 13, `from_device = 1` after `from_id`;
  - version 4 sender to a version 3 receiver: the relay removes those bytes. A version 3 receiver never sees a frame addressed to a device other than 1, because it can only be device 1;
  - a version 3 sender can only address device 1.
- Queued frames are stored in the version 4 layout (the canonical form) whatever their sender spoke, and rendered when drained. A device that upgrades from version 3 to version 4 therefore finds its queue intact.

#### 7.13.2 HELLO v4 (type 1)

```
u8      protocol_version = 4
u16blob peer_id                    (33 bytes, a libsignal IdentityKey, as in 7.4)
u16blob verify_key                 (33 bytes, as in 7.4)
u64     timestamp_seconds
u16blob nonce                      (exactly 16 random bytes)
u8      device_id                  (1 to 5; 1 is the primary device)
u16blob device_pub                 (33 bytes: the public key of this device, 11.9)
u16blob list                       (0 bytes, or a signed device list of the account, at most 381 bytes, 11.9)
u16blob identity_signature         (exactly 64 bytes)
u16blob device_signature           (exactly 64 bytes)
```

No trailing bytes. Both signatures (XEd25519, the identity signature by the identity private key as `identity_sign_v2` with the tag, the device signature by the device private key over the identical input) cover the same bytes:

```
signed = u16_be(16) || "pizzini.hello.v4" || peer_id || verify_key || u64_be(timestamp) || nonce
         || u8 device_id || device_pub || u16_be(len(list)) || list
```

(Changed on 2026-12-02, before any relay ran version 4: the first layout had the identity signature only. The tag is the same because that layout was never deployed.)

Relay verification is the list of 7.4 with these differences, in this order: the version byte is 3 or 4; for version 4 the device id MUST be in `1..=5` (else close), `device_pub` MUST be 33 bytes and `list` at most 381 bytes; the clock, key decoding and identity signature checks are the same, with the version 4 signed message; **the device signature MUST verify under `device_pub`**; the replay key is still `(peer_id, nonce)`, so a nonce used on one device cannot be reused on another; then the device authentication of 7.13.2a. The tag and the device byte are the whole of the domain separation: a version 3 signature does not verify as version 4 and the other way round, and a captured version 4 HELLO cannot be relabelled with another device id (both are tested). Device key, device id and list are inside the signed bytes, so none can be swapped or stripped.

After a successful HELLO the relay installs the route for `(peer_id, device_id)`, registers the verify key for `peer_id` (account level, as before), and forwards the non-expired frames queued for `(peer_id, device_id)` in arrival order.

#### 7.13.2a Device authentication: what the relay pins

The identity key is held by every device of an account, so a HELLO signed by it alone proves the account and not the device: a removed device could connect as device 1, drain that device's queue (a relay deletes a frame once delivered), replace its push token and fill its chain cap. The relay therefore keeps, per peer id (`relay/src/device_auth_store.rs`):

- the **list key**, pinned the first time the relay sees a valid signed list for the peer (trust on first use, the same as a contact's), with the counter and the device keys of the newest list seen under it;
- the **device key** pinned for each device id on first sight.

A list in a HELLO is verified with the code the clients use (`pizzini-device-list`: format, identity signature under `peer_id`, list signature under the key the list names, counter at most two days ahead of the relay's clock). A list that fails any check is treated as absent (it does not refuse the HELLO by itself). Admission of `(peer, device, K)`:

1. A valid list is adopted if the peer has no pinned list, or it names the pinned list key and its counter is strictly greater. A list under another key, or not newer, is ignored (replay, older list). A first list that names another key for a device whose key is already pinned is not adopted.
2. If the peer has a pinned list: the device MUST be named in it with exactly `K`. A device absent from the newest list is refused; a different key for the same `(peer, device)` is accepted only together with a newer list, signed by the pinned list key, that names it.
3. If the peer has no pinned list: device 1 is pinned on first sight (a different key for it is refused), every other device is refused (it can only exist with a list).
4. A newer list that no longer names a device closes that device's live connection and drops its push token. Its queued frames stay until they expire (they are sealed for that device).

A HELLO refused here closes the connection without any frame, like any refused HELLO (the reference client reads that as "relay may not speak version 4", 7.13.10; two attempts with spacing decide, and a primary that has confirmed version 4 once never falls back). The records are bounded: at most 50,000 peer ids (a record is at most about 700 bytes of JSON, under 40 MB), a record not touched for 180 days is dropped, and at the cap a NEW peer id cannot use HELLO version 4 (version 3 still works for it) until a record ages out. The store is an encrypted file like the other four (`device_auth.bin`, key `device_auth.key`, flushed with them every few seconds; a pin lost to a crash in that window is pinned again by the next HELLO; absent in a version 3 state directory, which then simply has no pins).

Limits, honestly: the relay's pin is trust on first use. A holder of the identity key who connects with version 4 BEFORE the legitimate primary ever did (on that relay) pins its own keys first, and the primary is then refused until the records age out or the operator deletes `device_auth.bin`; this needs the identity key and is the same window the clients have for a contact's first list. A relay that is made to speak version 3 only (an operator choice) leaves linked devices unusable, which is a denial of service by the operator and nothing more: no message can be read. A relay now sees the device list of every peer that presents one: the number of devices and their public keys (no names, no contact identities).

#### 7.13.3 Addressed frames in version 4

All five types put the destination device directly after the destination id, and types 3, 4, 13 put the sender device directly after `from_id`.

```
SEND (2), ACK (6):
  u16blob to_id
  u8      to_device           (1 to 5)
  u32     ttl_seconds
  u16blob token               (52 bytes, 8.2)
  ...     sealed_ciphertext   (rest of frame)

BUNDLE_REQUEST (3):
  u16blob to_id
  u8      to_device
  u16blob from_id             (MUST equal the HELLO peer id)
  u8      from_device         (MUST equal the HELLO device id)
  u64     hashcash_nonce

BUNDLE_RESPONSE (4):
  u16blob to_id
  u8      to_device
  u16blob from_id             (MUST equal the HELLO peer id)
  u8      from_device         (MUST equal the HELLO device id)
  ...     bundle              (rest of frame, 5.1)

CHAIN_SEED_DELIVERY (13):
  u16blob to_id
  u8      to_device
  u16blob from_id             (MUST equal the HELLO peer id)
  u8      from_device         (MUST equal the HELLO device id)
  ...     sealed_ciphertext   (inner kind 0x0B)
```

Length limits are unchanged (`to_id` and `from_id` at most 64 bytes, BUNDLE_REQUEST without trailing bytes). The relay hands the frame to its destination in the layout of the destination connection (7.13.1); on a version 4 destination the bytes are the sender's, so `to_device` is the receiving device and `from_device` the sending device, and a version 4 receiver may rely on `from_device` (for example to address its BUNDLE_RESPONSE).

**How a version 4 client addresses a device.** A client sends one frame per destination device and chooses the device from the newest signed device list it holds for the contact (`docs/DEVICES-AND-BACKUP.md`, section 3). The sealed ciphertext is a separate sealed-sender envelope per device (separate libsignal session), the token comes from the chain that destination device registered, and the relay never copies a frame from one device to another. To reach a device that is offline the same frame is queued for that device. A frame whose `to_device` is outside `1..=5` is dropped, so no state can ever exist for a sixth device.

**What a version 3 sender means.** Its frame has no device field and is delivered to device 1 of `to_id`, with `from_device = 1`.

#### 7.13.4 Per-device semantics of every frame

| Frame | Behavior in version 4 |
|---|---|
| HELLO (1) | One route per `(peer_id, device_id)`. A new HELLO for the same pair replaces the old route (the old connection stays open but receives nothing more, as in 7.1). Different devices of one peer are connected at the same time. A version 3 HELLO and a version 4 HELLO for device 1 replace each other. |
| SEND (2), ACK (6) | Token validated against the chain registered for `(to_id, to_device, chain_id)`; a chain of another device does not authorize the frame, and a refused frame consumes no index. Dedupe key is `(sender peer_id, sender device_id, BLAKE3(sealed))` (the sender device is the device of the connection that sent it; it is not in the frame). Forward to the route of `(to_id, to_device)` or queue for that device. |
| BUNDLE_REQUEST (3) | `from_id` and `from_device` MUST match the HELLO. Hashcash is verified exactly as in 8.1: the challenge depends on `to_id` and the hour only, not on the device, so one proof can be presented for any device of that peer. The hourly caps of 7.6 rule 3 are counted per `(from_id, to_id, to_device, hour)` (12) and per `(to_id, to_device, hour)` (64, persisted). Forwarded to the route of `(to_id, to_device)`, never queued. A client that wants bundles for n devices of a contact sends n requests. |
| BUNDLE_RESPONSE (4) | `from_id` and `from_device` MUST match the HELLO. Forwarded to `(to_id, to_device)` if connected, else dropped. The bundle belongs to the answering device. |
| REGISTER_PUSH (5), DEREGISTER_PUSH (11) | Layout unchanged (7.10a adds an optional kind byte to both). The registration is stored for the HELLO `(peer_id, device_id)` and replaces that device's token only; DEREGISTER_PUSH removes only that device's token. Two devices of one account normally hold two different APNs tokens. |
| STATUS (8, 9), COVER (10) | Per connection, as before. STATUS_RESPONSE echoes the connection's protocol version (7.13.1). |
| REGISTER_CHAIN (12) | Layout unchanged. The chain is bound to the HELLO `(peer_id, device_id)`: it validates frames addressed to that device and no other. The same `chain_id` may exist for two devices of a peer. The per-peer cap of 32 chains is counted per `(peer_id, device_id)`; the global cap of 100,000 is unchanged. Re-registering an identical chain is a no-op. |
| CHAIN_SEED_DELIVERY (13) | `from_id` and `from_device` MUST match the HELLO. Forwarded to `(to_id, to_device)` or queued for that device with the 7 day TTL and the seed admission class of 7.8. Rate limits are per device pair, see 7.13.6. Every device that sends to another device needs its own seed, so there is one chain per ordered pair `(sending device, receiving device)`; the relay does not enforce that, the registering device decides whom it hands a seed to. |

#### 7.13.5 Offline queue and wake-ups per device

- Queues are per `(peer_id, device_id)` with the caps of 9.4 applied per queue: at most 100 frames per device queue (oldest evicted), and the global limits count device queues (1024 distinct queues, 16,384 frames, 64 MiB; the seed class may open new queues only below three quarters of the 1024).
- A SEND or ACK produces **at most one** queued frame and **at most one** wake-up, for the addressed device only (section 10). Wake-ups coalesce per device: one in flight per `(peer_id, device_id)`, so two devices of one account are woken independently and one device is woken at most once at a time.
- The token of the addressed device pays for that frame. The relay never fans a frame out to the other devices of the recipient.

#### 7.13.6 Limits and the absence of new amplification

| Limit | Value |
|---|---|
| Devices per peer id | 5, structurally: `device_id` outside `1..=5` is refused at HELLO and on every addressed frame, so a peer id can hold at most 5 live routes, 5 offline queues, 5 push tokens and 5 chain sets |
| Route per `(peer_id, device_id)` | 1, newest HELLO wins |
| Offline queue | 100 frames per `(peer_id, device_id)`; global caps as in 9.4, counting device queues |
| Untokened seeds in an offline queue | At most 16 queued CHAIN_SEED_DELIVERY frames per sending account in one `(peer_id, device_id)` queue, and at most 50 (half the queue) from all senders together. Past a limit the relay evicts a seed: the sender's own oldest at 16, otherwise the oldest of the sender holding the most seeds. A token-authorised frame is never evicted by a seed, and one arriving at a full queue evicts a seed first. A seed arriving at a queue full of token-authorised frames is dropped. |
| Chains | 32 per `(peer_id, device_id)`, 100,000 in total |
| Bundle requests | 12 per `(from_id, to_id, to_device, hour)` and 64 per `(to_id, to_device, hour)` (7.6), so at most 320 per account per hour |
| CHAIN_SEED_DELIVERY rate | 4 per 60 s per `(from_id, from_device, to_id, to_device)` pair, so at most 20 per 60 s from one sending device to one peer; global map of 16,384 pairs |
| CHAIN_SEED_DELIVERY destinations | 256 distinct `(to_id, to_device)` per connection (this bounds the queues the no-token pipe can open) |
| SEND or ACK | one frame addresses one device, one token, one queued frame, one wake-up |

Seed share per queue (relay behaviour, no wire change). The 16 per sender covers the legitimate peak: an account with 5 devices that hands this device one chain seed and one session refresh (11.8) each is 10 frames, plus a re-minted chain or two. One sender can therefore only displace its own seeds, never token-authorised frames or other senders' seeds. A swarm of distinct identities is bounded differently: CHAIN_SEED_DELIVERY carries neither hashcash nor a token, so a sender pays only for an identity key (free), a connection (4096 per relay), the 4 per 60 s per pair rate and the 256 destinations per connection. A swarm can fill the 50 seed slots of a queue and push out honest seeds (the heaviest sender loses first, so a sender with few seeds goes last), but it cannot touch token-authorised frames, grow a queue past 100 frames or exceed the global caps (the seed class may open queues only below three quarters of the distinct-queue cap). The sender tag of a queued seed is stored with the frame; frames written by an older relay carry none and are treated as token-authorised.

Everything not listed here keeps the value of sections 7 to 10. For a version 3 client (device 1 to device 1) every limit has the value it had before.

#### 7.13.7 What the relay learns

Beyond version 3 the relay learns exactly this: the device id each connection announces in its signed HELLO, hence how many of the (at most 5) devices of a peer id connect and when; the destination device id of each frame (it names a route the relay already sees); the sender device id in types 3, 4, 13 (next to the `from_id` the relay already sees); and which device queues are non-empty. For SEND and ACK the sender is still not in the frame, and the sender device id is used only for the in-memory dedupe key. Since HELLO carries the device key and the newest device list (7.13.2a) it also learns the device list of each peer id that connects: how many devices, their ids and public keys (no names, kinds or contacts). It learns nothing about which device sent or read a message, or about device names or kinds. Devices are linked for the relay only by sharing a peer id, which it could always see.

#### 7.13.8 Stored state, migration and rollback

The four persistent stores (offline queues, push tokens, chain validators with their journal, bundle-request counters) are keyed per device. On disk the composite key is written as text:

| Store | Version 2 key | Older key (device 1) |
|---|---|---|
| `pending.bin` | `<peer hex>:<device>` | `<peer hex>` |
| `push_tokens.bin` | `<peer hex>:<device>` | `<peer hex>` |
| `bundle_req_rate.bin` | `<peer hex>:<device>:<hour>` | `<peer hex>:<hour>` |
| `chain_validators.bin` and `.journal` | `<peer hex>:<device>:<chain hex>` | `<peer hex>:<chain hex>` |

A fifth store, `device_auth.bin` (7.13.2a), is new in version 4 and has no older form: a version 3 state directory has no such file and starts with no pins.

Every document carries `"version": 2`; a document without the field was written by a version 3 relay. Loading rules:

1. A key without a device is read as device 1. A device outside `1..=5` makes that one entry unreadable and it is skipped (the load does not fail).
2. The offline queue of a version 3 document holds frames in the version 3 layout. They are converted to the canonical layout for device 1 while loading (insertion of `to_device = 1` and, for types 3, 4, 13, `from_device = 1`); a frame that is not a well-formed addressed frame is dropped, nothing else is.
3. When a legacy document (or, for chains, a legacy journal) is found, the relay first copies the old file once to `<file>.pre-v4` (for example `pending.bin.pre-v4`; never overwritten, mode 0600), then rewrites the file in the version 2 format with the next flush (the chain store compacts at startup). Chain cursors advanced in a legacy journal survive.
4. Nothing is lost: queued frames, push tokens, chains with their cursors and the hourly counters of a version 3 state directory all belong to device 1 afterwards. This is covered by a test that loads a state directory written by the previous relay code (`relay/tests/fixtures/legacy-state-v3`).

**Rollback to a version 3 relay** is not automatic: a version 3 binary cannot read the new keys. Stop the relay, copy each `*.pre-v4` file over its original (for the chain store both `chain_validators.bin.pre-v4` and `chain_validators.journal.pre-v4`), and start the old binary. State created for devices 2 to 5 and everything written after the upgrade is lost in that case.

#### 7.13.9 What a client does

- Send HELLO v4 with its device id (a single device account may stay on version 3 as long as the relay still accepts it).
- Mint and register chains per device, hand out seeds per sending device and receiving device, and address every SEND, ACK, BUNDLE_* and CHAIN_SEED_DELIVERY frame with the version 4 layouts.
- Register an APNs token per device.
- Treat `from_device` of a received frame as informational: the authority for who sent a message is the sealed-sender envelope and the sender's device list, as before.
- Keep using one relay set for all devices of an account (section 9.1).

The reference client does all of this: per-device chains (one chain per ordered pair of sending and receiving device, registered by the receiving device on its own connection), seeds shipped to the sending device with the version 4 chain-seed frame, a BUNDLE_REQUEST per device with the hashcash of 8.1 (one proof can serve any device of the peer, 7.13.4), and one APNs token per device.

#### 7.13.10 Speaking version 4 to a relay that may only know version 3

A version 3 relay answers a HELLO with version 4 by closing the connection and sending nothing (7.12). It does not say why, and a HELLO refused for any other reason (a clock more than 60 seconds off, a bad signature) looks identical. The client therefore decides like this (`RelayWireDecision` in the app, tests in `LinkedDevicesCodecTests`):

1. **When version 4 is used at all.** A device other than 1 always speaks version 4 (there is no version 3 form of it). Device 1 speaks version 4 only if the account or any contact has a device other than 1 in the device list the client holds; otherwise it speaks version 3, exactly as before, which every deployed relay accepts. A single-device account on a build with linked devices is thus byte-compatible with the previous build on the wire.
2. **Probe.** The client sends HELLO version 4 and, once connected, the usual STATUS_REQUEST. A relay that runs version 4 answers STATUS_RESPONSE with `protocol_version = 4` (7.13.1): that is the positive answer to the HELLO, recorded as "relay speaks version 4".
3. **Fallback.** If the connection ends before the relay sent a single frame after a version 4 HELLO, the client records "version 4 closed unanswered" and dials version 3 next. This alone proves nothing, and a single such event proves nothing either (a dropped connection on a healthy version 4 relay looks the same).
4. **Proof.** A relay is recorded as "version 3 only" only after TWO independent pieces of evidence: each is a version 4 attempt that ended unanswered followed by a version 3 connection that stayed up and answered STATUS_REQUEST with `protocol_version = 3`, and the two are at least 60 seconds apart (a second failure within the minute is the same event; the first piece is forgotten after 30 minutes; any version 4 STATUS answer clears it). Until the second piece exists, the next attempt probes version 4 again. Once recorded, the mark lasts 15 minutes (it was 6 hours; a transient network event must not keep a healthy relay on version 3 for a quarter of a day). During that time device 1 stays on version 3 towards this relay, and devices other than 1 cannot be reached through it; frames for them are not sent through it (`RelayClient.canAddress(device:)`). After 15 minutes, and after every app start, version 4 is tried again, so a relay that was upgraded is picked up.
5. **Linking** is offered regardless; the screen says when no relay has confirmed version 4 yet. A linked device cannot connect to a version 3 relay at all and reports a clear failure instead of a silent one (the HELLO is refused locally).

### 7.14 The post-quantum channel and HELLO version 5

Status: implemented in the relay (`relay/src/main.rs`, `relay/src/channel_keys.rs`, `relay/src/pq_pin_store.rs`, `relay/src/pq_verify.rs`), in the shared channel crate (`relay-channel/`), in the Rust client core (`client-core/src/client.rs`, `wire.rs`, `fleet.rs`) and in the Swift client (`swift/Sources/PizziniCryptoCore/RelayChannel.swift`, `RelayClient.swift`, `RelayWire.swift`, `RelayRegistry.swift`). The Android app reaches it through the UniFFI client (`ffi-uniffi/src/client.rs`). **Deployed since 2026-12-03:** the three relay instances hold channel keys (relay 6e10234, plain connections still accepted) and the app lists their public halves (`RelayChannelKeys.bundledHex` and `BUNDLED_PQ_KEYS`), so a build with these lists opens every connection to them with the channel (7.14.7). Production check over Tor: `client-core/tests/production_channel.rs`.

#### 7.14.1 What it is for, and the pinned key

A relay is reached through a Tor onion service. A v3 onion address is an Ed25519 public key and the circuit crypto is X25519, so a recording of that traffic is readable once Curve25519 is broken (the HELLO with the peer id, delivery tokens, sizes and timing), and with a broken curve anyone can publish a descriptor for the onion and be "the relay". The same break would also let anyone who recorded the HELLO read the peer id and delivery tokens in it. The channel runs INSIDE the Tor stream and rests on keys the app pins itself, so it does not depend on the onion address for authentication or on Tor's circuit crypto for confidentiality.

What the app pins per relay is the public half of the relay's static keys, 1,217 bytes: `u8 version (1) || X25519 public key (32) || ML-KEM-768 encapsulation key (1184)`. It is written as lowercase hex in the app lists. The ML-KEM key must pass the FIPS 203 input validation (modulus check) before it is used; a blob that does not is refused, never silently dropped. The key id (8 bytes) is `SHA-256("pizzini.relay-chan.v1.key-id" || blob)[..8]`; the fingerprint (32 bytes, for the transparency log entry and for reading aloud) is `SHA-256("pizzini.relay-chan.v1.fingerprint" || blob)`.

#### 7.14.2 The handshake

A one round trip handshake with a hybrid key exchange and a KEM based authentication of the relay (Noise `NK` shaped, the relay proves it holds the static ML-KEM decapsulation key as in KEMTLS). Why this and not a library Noise pattern or a TLS: the primitives are the ones the repository already pins (`libcrux-ml-kem` 0.0.10, `x25519-dalek`, `chacha20poly1305`, `hkdf`, `hmac`), a PQ Noise pattern would need a new dependency, and the relay needs no certificate and no signature (an ML-DSA signature of the relay would add 3.3 KB and a second long term key for nothing the KEM does not prove).

```
msg1  client -> relay (2313 bytes)
      0x91 || key_id (8) || e_c (X25519 ephemeral, 32) || ek_c (ML-KEM-768 ephemeral, 1184) || ct_s (1088)
      ct_s = Encaps(S_ek)                          -> ss_s
msg2  relay -> client (1152 bytes)
      e_r (X25519 ephemeral, 32) || ct_c (1088) || confirm (32)
      ct_c = Encaps(ek_c)                          -> ss_c

dh_es = X25519(e_c, S_x)      dh_ee = X25519(e_c, e_r)                 (an all zero result is refused)
h1    = SHA-256("pizzini.relay-chan.v1.transcript" || pinned blob || msg1)
h2    = SHA-256(h1 || e_r || ct_c)
prk   = HKDF-Extract(salt = h2, ikm = dh_es || dh_ee || ss_s || ss_c)
k_c2s, k_s2c, k_confirm, binding = HKDF-Expand(prk, label, 32), labels "pizzini.relay-chan.v1.c2s", ".s2c", ".confirm-key", ".binding"
confirm = HMAC-SHA-256(k_confirm, "pizzini.relay-chan.v1.confirm" || h2)
```

The two kinds of secret cover different attackers. `dh_es` and `ss_s` depend on the relay's STATIC keys and authenticate it: an impostor needs BOTH the X25519 static secret and the ML-KEM decapsulation key, so a Curve25519 break alone (the onion key recovered from the address) or a lattice break alone cannot impersonate the relay (tests `a_relay_that_does_not_hold_the_pinned_keys_cannot_complete`). `dh_ee` and `ss_c` depend only on EPHEMERAL keys and give forward secrecy against both: recording the traffic and later stealing the relay's static keys reveals nothing unless the ephemeral ML-KEM is also broken. The pinned blob is part of the transcript, so the keys are bound into every derived secret. ML-KEM decapsulation of a wrong ciphertext does not fail (implicit rejection), it derives a different secret; the `confirm` tag is how the client notices, and a client that sees a bad tag closes the connection. The client stays anonymous at this layer: its identity travels in the HELLO, inside the first encrypted record, bound to `binding`.

Randomness is supplied by the caller (OS random in the app and the relay, fixed values in the vectors). The `msg1` of a replayed capture makes the relay answer with fresh ephemeral keys, and the replayer cannot derive the record keys (test `a_replayed_msg1_gives_the_replayer_nothing`). msg1 costs the relay one ML-KEM decapsulation, one encapsulation and two X25519 operations (measured 122 microseconds in a release build), bounded by the connection cap and the 30 second handshake timeout like a legacy HELLO.

#### 7.14.3 Records

After msg2 every byte in both directions is a record: `u16 len || ChaCha20-Poly1305(key of that direction, nonce = 4 zero bytes || u64 counter, aad = the two length bytes, plaintext of at most 16,384 bytes)`, so a record is at most 16,402 bytes and costs 18 bytes of overhead. `len` must be between 16 and 16,400, else the connection is closed. The counters start at 0 per direction, a record that does not authenticate, arrives out of order or is truncated by a tamper ends the connection. The plaintext stream carries the ordinary relay frames of 7.2 (`u32 len || type || body`) unchanged, in any chunking; the frame size limit, the frame rate limit and every rule of 7.1 to 7.13 apply to the plaintext.

#### 7.14.4 What the relay does

The first byte of a connection decides, without consuming it: `0x00` is a legacy stream (the high byte of a frame length of at most 1 MiB), `0x91` is msg1 of a channel, anything else closes. A channel stream with no key loaded closes (it names a key the relay does not have). msg1 naming an unknown key id closes without an answer. The handshake and the HELLO each have the 30 second timeout of 7.1. A relay with `PIZZINI_RELAY_REQUIRE_CHANNEL=1` refuses legacy streams; it is off until the operator decides to cut old apps off, and the relay refuses to start with the flag and no key. A key directory that was named (`PIZZINI_RELAY_CHANNEL_KEYS`) and is unusable (unreadable, no key file, a file readable by group or others, a bad file) stops the relay at startup: it must not come up and silently offer only the plain path. At startup the relay prints each key id and fingerprint.

#### 7.14.5 HELLO version 5

Valid only inside a channel (a v5 HELLO on a legacy stream closes the connection: it cannot name a channel binding). It is the version 4 HELLO followed by two blobs:

```
u8 version = 5 || [version 4 fields: peer_id, verify_key, timestamp, nonce, device_id, device_pub, list, identity signature, device signature] ||
u16blob q_cert (exactly 5,371 bytes, the certificate of 11.11) || u16blob q_sig (exactly 3,309 bytes, ML-DSA-65 by Q_id)
```

All three signatures (identity key, device key, `Q_id`) cover the same bytes: `u16_be(16) || "pizzini.hello.v5" || peer_id || verify_key || u64 timestamp || nonce || device_id || device_pub || u16_be(len(list)) || list || binding (32) || F (32)`, where `binding` is the channel binding of 7.14.2 and `F = SHA-256("pizzini.pq-id-fp.v1" || certificate body)` is the fingerprint of the certificate. `Q_id` signs those bytes verbatim under the FIPS 204 context `pizzini.pq.hello.v1`. Binding the channel means a HELLO cannot be replayed on another connection even by someone who holds the relay's keys, and signing `F` means the signature names the key it belongs to.

The relay verifies, in this order (`verify_hello_v5`): the certificate speaks for `peer_id` (classical XEd25519 under that identity key, ML-DSA proof of possession; the same check as 11.11), the timestamp window of 7.4, the identity and device signatures over the v5 bytes, the replay set of 7.4, then the `Q_id` signature, then device admission of 7.13.2 (unchanged), and last the pin below. **The relay verifies `Q_id` only against the certificate it is shown and against its own earlier pin of `F` for this peer id.** It cannot check `F` against any outside record (a contact card is not available to it), so the first v5 HELLO of a peer id pins whatever certificate it carries (trust on first use, the same stance as the device key pins). Nothing was added that is linkable beyond what the relay already holds: `F` is a function of the account whose peer id is in every HELLO (20 item 25), and the relay stores nothing but `peer id -> F` and a time (`relay/src/pq_pin_store.rs`, encrypted at rest like the other stores, at most 50,000 peers, dropped after 90 days).

**Pin rules.** While a pin is live (renewed by a v5 HELLO with the pinned `F` within the last 7 days): a v5 HELLO naming another `F` is refused, and a version 3 or 4 HELLO for that peer id is refused (a version byte is not a way around it), inside a channel or not. A refused HELLO never plants a pin (the pin is committed after every other check). A pin that was not renewed for 7 days no longer binds: version 3 and 4 are admitted again and another `F` replaces it. That is the way out for an account that came back without its `Q_id` (an old backup, 11.11): its queue (7 days, the longest an offline frame lives) is gone by then, so a longer pin would protect nothing more. The price is the usual one of trust on first use, and the 7 days are the longest such an account can be locked out of a relay that pinned another identity. The lapse counts from the last HELLO with the pinned `F` only, never from a refused attempt: someone who registered first, for example with a broken classical identity key, must keep connecting at least once a week to hold the pin, which shows in the operator's connection counts, and a legitimate account that reconnects with its own `F` is the one that holds it.

#### 7.14.5a The refusal notice

When the pin refuses a HELLO the relay sends one frame before it closes: `u8 type 14 (REFUSED) || u8 reason || u8 days`. `reason` is 1 (another `Q_id` is pinned for this peer id), 2 (a version 3 or 4 HELLO for a peer with a live pin), 3 (the relay's pin table is full, no statement about this account); `days` is the whole days (1 to 7, rounded up) until the pin lapses if the pinned identity stops connecting, 0 when none. It is sent only after the identity signature (and for v5 the certificate and `Q_id` signature) verified, so only the holder of the peer's keys learns it, and it carries no `F`, no time and nothing about other peers. It is checked before device admission, so it also covers a restored device. Frame type 14 never comes from a client; an app that does not know it ignores it (7.2) and sees the close, as before. The reference client reads it, stops retrying at the ordinary backoff (it waits sixty times the ordinary ceiling, one hour, before the next attempt; a manual reconnect tries at once), and tells the user calmly that this relay remembers a different post-quantum identity, when that resolves, and that other relays may still work.

The v5 connection addresses its frames like version 4 (`wire version 4`); STATUS_RESPONSE reports `protocol_version = 4`.

#### 7.14.6 Downgrade rules

1. **A client that holds a pinned key for a relay never connects to it without the channel.** Every connection opens with msg1; a failure (the relay closes, a wrong msg2, a timeout) ends the attempt and is retried only as a channel attempt. No plaintext relay frame is ever written without an established session (Swift: `writeFrame` returns without sending; Rust: the connector hands the frame code only the plaintext side of the channel). A relay that predates the channel closes on msg1 (it reads `0x91......` as a frame longer than 1 MiB), which a client with a pinned key treats as a failure.
2. **A client without a pinned key for a relay** speaks the plain protocol exactly as before. That is the state until the keys are shipped, and the state of an app build that predates this section.
3. **HELLO version.** On a connection that is a channel the HELLO is version 5 when the account has a `Q_id`, else 4, whatever the configured `helloVersion` is. A client never sends v5 outside a channel. `RelayWireDecision` (7.13.10) is not consulted for a relay with pinned keys: such a relay speaks version 4 by construction. Without pinned keys a configured 5 counts as 4.
4. **Relay side:** the pin of 7.14.5 refuses plain HELLOs for a peer that has a live pin; `PIZZINI_RELAY_REQUIRE_CHANNEL` refuses plain streams altogether. Both are off or empty until used.

#### 7.14.7 How the app learns relay keys, and rotation

The pinned keys are compiled into the app and nowhere else (`RelayChannelKeys.bundledHex` in `RelayRegistry.swift`, `BUNDLED_PQ_KEYS` in `fleet.rs`; the two lists must carry the same keys, `bundledKeysAreValid` checks that each blob validates). They are never fetched at run time, the posture of the relay list itself. The transparency log entry of each relay build should carry the fingerprints of the keys the relay holds, as an extra field of the signed entry (`"channel_keys": {"de": ["<64 hex>"], ...}`; the entry is signed byte for byte, so no code change is needed to add a field), so a published key can be compared against a signed record; the app does not check this yet.

**Rotation** (new relay key, new app list): (1) generate the new key on the relay host next to the old one (`scripts/deploy/relay-channel-keygen.sh`) and restart the instance: it now serves both (msg1 names the key id); (2) release an app that lists `[new, old]`, newest first; the client uses the first and moves to the next one after a failed handshake, so a relay that has not got the new key yet, or no longer has the old one, heals itself within one retry; (3) later release an app that lists only `[new]`; (4) once the old app versions are out of use, delete the old key file and restart. An app that still pins only a retired key stops connecting to that relay until it is updated; that is the downgrade rule working, not a bug, and it is why step (4) waits. A compromised relay key is rotated the same way with step (4) done at once.

#### 7.14.8 Where the relay's private keys live

On the relay host only, one key per relay INSTANCE (the three onions of the shared host are three instances, `pizzini-relay@de`, `@no`, `@us`, each with its own key). `scripts/deploy/relay-channel-keygen.sh <instance>` runs the relay binary's own `channel-keygen`, which writes `pizzini-channel-<key id>.key` (hex of `version || X25519 secret || ML-KEM seed`, mode 0400), installs it as a systemd credential `/etc/credstore/pizzini-channel-<instance>-<key id>.key` (root, 0400) and prints the public half. `pizzini-relay@.service` has `ImportCredential=pizzini-channel-%i-*`: systemd hands each file to the service in `$CREDENTIALS_DIRECTORY` (a private tmpfs, readable only by the service user), and the relay loads every `pizzini-channel-*.key` there (or from `PIZZINI_RELAY_CHANNEL_KEYS` when that is set, for tests, non systemd setups and the first rollout of 2026-12-03, which runs on it; in such an operator named directory the loader refuses a file readable by group or others, so 0400. Inside the credentials directory systemd gave the service the loader accepts the 0440 that systemd always sets, group read but never world bits or write bits; relay 6e10234 demanded 0400 there too and refused the credential, fixed in the next relay release). `pizzini-relay channel-pub <dir or file>` prints the public half again. The secret never leaves the host and is in no repository. It is not part of the state directory, so the state backups of the relay do not contain it; a lost key is a rotation (7.14.7).

#### 7.14.9 Sizes and cost (measured)

Handshake: msg1 2,313 bytes up, msg2 1,152 bytes down, 3,465 bytes in all, and ONE extra round trip before the HELLO (over an onion service typically 0.3 to 1 s, once per connection). Records add 18 bytes each. A HELLO v5 is 8,952 bytes (device 1, no list) to 9,333 (full list) against about 165 for a v3 HELLO, because it carries the 5,371 byte certificate and the 3,309 byte signature on every connection. CPU in a release build on an Apple silicon Mac (`cargo test --release -p pizzini-relay-channel -- --ignored --nocapture measure_handshake_cost`): client 84 microseconds for msg1 plus 45 for msg2, relay 122; the HELLO v5 adds two ML-DSA-65 verifications at the relay (about 0.1 ms each) and one signature at the client.

#### 7.14.10 Compatibility

A relay with a key serves both kinds of client on the same port: an old app (legacy stream, HELLO v3 or v4) works unchanged until the relay drops it (`PIZZINI_RELAY_REQUIRE_CHANNEL`, or the pin of 7.14.5 for an account that moved to v5), and a channel client reaches an old relay only if it pins no key for it (then it is the plain protocol). Frames are rendered in the layout of the RECEIVING connection as before, so a v5 client and a v3 client exchange frames through one relay (tests `old_clients_and_channel_clients_both_get_in_and_talk_to_each_other`, `a_pinned_key_gives_a_channel_and_a_v5_hello_that_the_relay_verifies`, and in Swift `RelayChannelIntegrationTests`). The relay state directory gains one file, `pq_pins.bin` (with `pq_pins.key`); a rollback to the previous relay binary ignores it, and the older binary then admits plain HELLOs for pinned accounts again.

#### 7.14.11 What it does not do

(1) It authenticates the relay, not the user: the client's identity is the HELLO. (2) The relay still sees the peer id, the routes and the sealed envelopes it forwards; the channel keeps that from a recording of Tor traffic, not from the relay. (3) Every HELLO to every relay still names the same peer id (20 item 25). (4) Trust on first use of `F` at the relay, and the 7 day window of 7.14.5. (5) The key list is in the app: a key is only as trustworthy as the release that ships it and the operator who generated it on the host. (6) Frame sizes are visible to a Tor observer who breaks the Tor layer in the future only as record sizes; there is no padding at this layer. (7) A lattice break of ML-KEM alone does not open the channel (the X25519 secrets are mixed in), and neither does a Curve25519 break alone.

## 8. Anti-abuse mechanisms

### 8.1 First-contact hashcash (BUNDLE_REQUEST)

Algorithm:

```
hour      = floor(unix_time_seconds / 3600)
challenge = BLAKE3( "pizzini.hashcash.bundle.v1" || u16_be(len(to_id)) || to_id || u64_be(hour) )   // 32 bytes
proof     = nonce (u64) such that BLAKE3( challenge || u64_be(nonce) ) has >= 22 leading zero bits
```

- `to_id` is the 33-byte peer id of the peer whose bundle is requested (the recipient of the request), not the requester.
- Leading zero bits are counted from the most significant bit of byte 0 of the digest (`relay/src/main.rs:2900-2911 (leading_zero_bits)`).
- Difficulty 22 bits, enforced by the relay (`relay/src/main.rs:592 (HASHCASH_BITS)`, `crypto-core/src/hashcash.rs:26 (HASHCASH_DEFAULT_BITS)`, `swift/Sources/PizziniCryptoCore/PizziniCryptoCore.swift:2026 (defaultBits)`). The reference prover scans nonces upward from 0 and returns the first valid one (`crypto-core/src/hashcash.rs:35-46 (hashcash_compute)`); any valid nonce is accepted. The FFI refuses a request above 26 bits (`crypto-core/src/lib.rs:1430 (HASHCASH_FFI_MAX_BITS)`).
- The relay accepts a proof for the current hour or the previous hour of ITS clock (`relay/src/main.rs:2878-2898 (current_hour_bucket)`). The client re-reads the hour right before computing (`pizzini/pizzini/ChatStore.swift:2297-2300 (requestBundleWithHashcash)`).
- The challenge construction is mirrored in `relay/src/main.rs:2863-2872 (build_hashcash_challenge)` and `pizzini/pizzini/ChatStore.swift:2464-2473 (hashcashChallenge)`, and pinned by a unit test with fixed inputs (`relay/src/main.rs:4897-4916 (f301_challenge_bytes_match_ios_encoder)`).
- Documentation in several files still says 18 bits; the enforced value is 22 (section 20, item 1).

### 8.2 Delivery tokens v2: hash chains

Purpose: the recipient authorizes senders to deposit frames on the relay without the relay learning the sender.

Chain construction (recipient side, `pizzini/pizzini/HashChainToken.swift:199-216 (mintChain)`):

```
seed     = 32 random bytes
chain_id = 16 random bytes                      // "base chain id"
H(x)     = BLAKE3(x)                            // 32-byte output, unkeyed, no domain tag
root     = H^length(seed)                       // length applications of H
length   = 16384 by default
token[i] = H^(length - i)(seed)                 // i = 1..length ; token[length] = seed ; H(token[i+1]) = token[i]
```

(`pizzini/pizzini/HashChainToken.swift:48 (defaultLength)`, `pizzini/pizzini/HashChainToken.swift:222-228 (nextToken)`, `pizzini/pizzini/HashChainToken.swift:347-354 (applyHash)`.) The in-code comment at `pizzini/pizzini/HashChainToken.swift:196-198 (mintChain)` says SHA-256; the code uses BLAKE3 (`Blake3.hash`) and the relay uses BLAKE3 (`relay/src/chain_validator_store.rs:369 (validate_for)`).

Wire token presented on every SEND and ACK (52 bytes):

```
[16] chain_id_for_this_relay        (section 8.4)
u32  index                          (1-based, MUST be >= 1)
[32] value                          (token[index])
```

(`pizzini/pizzini/HashChainToken.swift:162-192 (wireSize)`, `relay/src/main.rs:533-565 (TOKEN_V2_CHAIN_ID_LEN)`.) Any other token length is rejected by the relay (`relay/src/main.rs:2686-2691 (check_delivery_token)`). Index 0 is rejected.

Seed delivery payload (88 bytes), carried as `0x0B || payload` in a sealed envelope (11.5):

```
[16] chain_id   [32] seed   [32] root   u32 length   u32 next_index (MUST be 1)
```

(`pizzini/pizzini/HashChainToken.swift:80-95 (chainWireSize)`, `pizzini/pizzini/HashChainToken.swift:97-147 (decodeChain)`.) The receiver checks only: size 88, `length > 0`, `1 <= next_index <= length + 1`, and `next_index == 1` for a delivery. It does NOT recompute `root` from `seed`, and it does not bound `length` (`pizzini/pizzini/HashChainToken.swift:115-120 (decodeChain)`). The owner (minting side) registers `root` with the relay; the consumer derives tokens from `seed`.

Roles: the RECIPIENT of future messages mints the chain, registers `(chain_id_scoped, root, length)` with every ready relay (frame 12), and delivers `(chain_id, seed, length)` to the SENDER. The sender presents tokens on each frame it deposits for the recipient. There is one chain per ordered pair of peers (one for A-sends-to-B, one for B-sends-to-A).

### 8.3 Relay-side validation

State per `(recipient peer id, chain_id)`: `root`, `length`, `last_index` (initially 0), `last_value` (initially `root`) (`relay/src/chain_validator_store.rs:295-302 (register_for)`). For a presented `(chain_id, index, value)` addressed to `to_id` (`relay/src/chain_validator_store.rs:315-394 (validate)`):

1. Unknown `(to_id, chain_id)`: reject.
2. `index == 0`, `index <= last_index`, or `index > length`: reject (replay or out of range).
3. `delta = index - last_index`; if `delta > 64`: reject without hashing (`relay/src/chain_validator_store.rs:80 (MAX_VALIDATE_STEPS)`, `relay/src/chain_validator_store.rs:348-350 (validate_for)`).
4. Compute `H^delta(value)`; it MUST equal `last_value` (constant-time compare). Otherwise reject without advancing.
5. On success set `last_index = index`, `last_value = value`, persist durably (append-only journal) BEFORE the frame is accepted.

Consequences: a sender may skip up to 63 indices (lost frames) but must otherwise present strictly increasing indices; every accepted frame permanently consumes its index, including frames later dropped by the dedupe step (7.5) or never delivered. Once `index == length` is consumed the chain is exhausted and a new chain must be minted.

The hash step has no domain separation and no `chain_id` binding; the code records this as an open audit decision (`relay/src/chain_validator_store.rs:353-368 (validate_for)`, `pizzini/pizzini/HashChainToken.swift:323-340 (applyHash)`). There is no chain version field anywhere on the wire, so a change of the step cannot be introduced compatibly.

### 8.4 Relay-scoped chain ids

To stop a token captured at one relay from being replayed at another, the id sent to relay R is derived from the base id and R's address (`pizzini/pizzini/HashChainToken.swift:230-263 (relayScopedChainID)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:653-662 (deliveryTokenNamespace)`):

```
namespace(R)      = "pizzini.relay-target.v2" || u32_be(len(host)) || host || u16_be(port)
scoped_id(R, id)  = first 16 bytes of BLAKE3( "pizzini.delivery-token.relay-chain-id.v2"
                                              || u32_be(len(namespace(R))) || namespace(R) || id )
```

`host` is the canonical lowercase onion string including `.onion` (UTF-8 bytes), `port` is the relay port (7777). The chain value and root are NOT scoped; only the id changes. REGISTER_CHAIN to relay R and every token presented to R use `scoped_id(R, base_chain_id)` (`pizzini/pizzini/ChatStore.swift:1670-1678 (relayScopedV2TokenWire)`, `pizzini/pizzini/ChatStore.swift:3412-3421 (sendChainSeedDelivery)`).

### 8.5 Chain lifecycle (reference-client behavior)

- Initial chain: minted by the recipient when it answers a BUNDLE_REQUEST from a contact (5.3), at most once per 6 hours per contact (`pizzini/pizzini/Models.swift:387 (chainServeCooldown)`, `pizzini/pizzini/ChatStore.swift:3490-3531 (serveChain)`).
- Registration is sent only at mint time and only to the relays that are ready at that moment. There is no re-registration when another relay connects later (`pizzini/pizzini/ChatStore.swift:3412-3421 (sendChainSeedDelivery)`). Unspecified in code: recovery when a relay missed the registration (section 20, item 13).
- Rotation threshold: the consumer asks for a new chain when more than 80% of the chain is used, `(next_index - 1) > length * 4 / 5` (`pizzini/pizzini/HashChainToken.swift:69 (Chain)`). The request is a sealed SEND with inner kind `0x0C` carrying one token, at most once per hour per contact (`pizzini/pizzini/ChatStore.swift:3048-3078 (chainRotationRequestCooldown)`, `pizzini/pizzini/ChatStore.swift:3366-3405 (sendChainRefreshRequest)`). The owner answers with a new chain unless it served the same contact less than 30 minutes ago (`pizzini/pizzini/Models.swift:400 (chainRefreshCooldown)`, `pizzini/pizzini/ChatStore.swift:3269-3287 (handleChainRefreshRequest)`). A newly installed chain replaces the old one (`pizzini/pizzini/ChatStore.swift:3295-3331 (handleChainSeedDelivery)`).
- Exhaustion: when the chain is missing or exhausted the consumer queues user messages and issues a BUNDLE_REQUEST (with hashcash) to obtain a fresh chain (`pizzini/pizzini/ChatStore.swift:3157-3180 (refreshChainAndQueue)`, `pizzini/pizzini/ChatStore.swift:5664-5687 (recoverChainAfterExhaustion)`).
- A token index is "consumed" only if a frame carrying it reached the wire path; on local encrypt or persistence failure the cursor is rolled back (`pizzini/pizzini/ChatStore.swift:3232-3260 (rollbackV2DeliveryToken)`).

## 9. Multi-relay fanout, deduplication, offline queue

### 9.1 Relay set

- The reference client ships a compile-time fleet of three onion relays on port 7777 and connects to all of them in parallel (`swift/Sources/PizziniCryptoCore/RelayRegistry.swift:158-190 (trusted)`):
  - `pizzini2rblrswjmq7axintrq55lhnqwudf7vawckrt3toqps26vxxyd.onion` (label Germany)
  - `pizzini3gqotemflwi3i5sq73bqntk4thllpmfu6fmnbezlprsy5wmid.onion` (label Norway)
  - `pizzini4cape4upnom4xbaugbyewdlcey5wnczcnxwuwibd3butsuyad.onion` (label USA)
- A user may instead configure one custom onion relay ("BYO"); then the fleet is not used (`pizzini/pizzini/ChatStore.swift:1123-1138 (relayTargets)`).
- The contact card carries no relay address (4.1), so two peers can only communicate when they share at least one relay. A second client MUST ship the same list (or let the user configure the same relay) to interoperate. How the list would change over time is Unspecified in code; the registry comment says changes ship with app releases (`swift/Sources/PizziniCryptoCore/RelayRegistry.swift:1-27 (RelayDescriptor)`).

### 9.2 Outbound fanout

Every outbound SEND, ACK, BUNDLE_REQUEST, BUNDLE_RESPONSE, CHAIN_SEED_DELIVERY and REGISTER_CHAIN is written to every relay whose connection is "ready" (`pizzini/pizzini/ChatStore.swift:1601-1605 (broadcastToRelays)`, `pizzini/pizzini/ChatStore.swift:1681-1716 (sendSealedToRelays)`). A bundled relay is ready only if connected AND its attestation verdict is verified or unverifiable; an unevaluated or mismatching bundled relay is excluded from outbound traffic (`pizzini/pizzini/ChatStore.swift:328-341 (readyRelays)`, `pizzini/pizzini/ChatStore.swift:1624-1646 (shouldUseRelayForOutbound)`). For SEND/ACK the token is re-scoped per relay (8.4); the sealed ciphertext is identical on all relays.

### 9.3 Inbound deduplication

The same sealed envelope may arrive via several relays and may be redelivered by a relay's queue. Deduplication is done by libsignal: a replayed ratchet message returns `DuplicatedMessage`, surfaced as `is_duplicate = true` (6.5). The reference client drops duplicates and does not send another ACK for them (`pizzini/pizzini/ChatStore.swift:5088-5114 (handleSealedFrame)`). The `message_id` is NOT a receive-side dedupe key (`pizzini/pizzini/ChatStore.swift:5222-5230 (handleChatPayload)`).

### 9.4 Offline queue (relay)

- Applies to SEND, ACK (with the sender's `ttl`) and CHAIN_SEED_DELIVERY (7 days). Never to BUNDLE_* (`relay/src/main.rs:2187-2211 (read_loop)`, `relay/src/main.rs:2471-2483 (read_loop)`).
- Per recipient (with protocol version 4: per recipient device, 7.13.5): at most 100 frames; when full the OLDEST frame is evicted. Global: at most 1024 distinct recipient queues, 16,384 frames, 64 MiB; when a global cap would be exceeded the new frame is refused and nothing is evicted (`relay/src/main.rs:478 (MAX_PENDING_PER_PEER)`, `relay/src/main.rs:494-496 (MAX_PENDING_DISTINCT_PEERS)`, `relay/src/pending_store.rs:336-489 (enqueue)`).
- Expiry: `expires = relay_unix_now + clamp(ttl, 60 s, 7 d)`. The stored frame is the original frame bytes including the ORIGINAL `ttl` field (the field is not decremented). A GC task removes expired frames every 5 minutes and expired frames are skipped at drain time (`relay/src/main.rs:2539-2541 (enqueue_pending)`, `relay/src/main.rs:503 (PENDING_GC_INTERVAL)`, `relay/src/pending_store.rs:495-510 (drain)`).
- Drain on HELLO: all live frames in arrival order, then the queue is removed from the store even if a write fails midway (frames after a failed write are lost) (`relay/src/main.rs:2635-2673 (drain_pending)`).
- Persistence is deferred: the encrypted queue file is rewritten by a task every 5 seconds when dirty, so a crash can lose the last few seconds of enqueues or re-deliver a drained frame (`relay/src/main.rs:512 (STORE_FLUSH_INTERVAL)`, `relay/src/pending_store.rs:176-182 (PendingStore)`, `relay/src/pending_store.rs:502-507 (drain)`).
- The reference client's per-contact TTL options are 1 hour, 1 day (default), 3 days and 7 days (`pizzini/pizzini/Models.swift:350-374 (defaultTTLSeconds)`). The TTL is local: the recipient is not told which TTL was chosen (no field carries it inside the sealed payload).

### 9.5 Sender retry behavior

(`pizzini/pizzini/Outbox.swift:227-267 (shouldRetry)`, `pizzini/pizzini/ChatStore.swift:5489-5537 (runRetryWalk)`.) The reference client keeps an outbox entry per sent frame. It re-sends only entries that never left a socket (`relayedAt` unset), at most 10 times, each time with a freshly minted token for the same sealed ciphertext. A retry is due when the time since the ORIGINAL send exceeds `max(30 s, 60 s x retries so far)`, so the attempts come at about 30, 60, 120, 180 seconds and on (not at a gap that grows from the last retry, which an earlier version of this text said). An entry whose age exceeds its TTL without an ACK is marked failed (the walk runs every 30 seconds). An entry that was written to at least one relay is never re-sent; it resolves on ACK or on TTL expiry. Until 2026-12-02 the automatic walk did not honour the last rule: a retry that reached a relay only counted itself and left the entry unrelayed, so the same message was sent again up to ten times, each with a fresh single use token and one more queued duplicate at the recipient; `OutboxEntry.recordRetry` now flips the entry on the first retry that reaches a relay, as the manual retry always did (vectors `record_retry_*`). Terminal entries are removed 24 hours after delivery or failure.

## 10. Push wake-ups

- The relay can wake an offline recipient via APNs (`relay/src/apns.rs`, iOS) or, since the UnifiedPush change, by a constant POST to the HTTPS endpoint the device registered (`relay/src/unified_push.rs`, Android without Google services, 7.10a and 10.1). There is no FCM path; kind 2 is reserved. A 16 to 64 byte blob registered the legacy way is an APNs token and the relay only talks to APNs with its configured `apns-topic` bundle id (`relay/src/apns.rs:50-58 (ApnsConfig)`, `relay/src/apns.rs:322 (send_wakeup_to)`).
- With protocol version 4 the push token, the trigger and the coalescing are per `(peer id, device id)`: a SEND or ACK to one device wakes that device only, at most once (7.13.5).
- Trigger: a SEND or ACK was queued and the recipient is not connected after the enqueue (`relay/src/main.rs:2187-2211 (read_loop)`). CHAIN_SEED_DELIVERY, BUNDLE_*, and frames delivered to a live connection trigger nothing.
- Dispatch: after a random delay of 0 to 25 seconds; one in-flight wake-up per recipient (coalesced) and at most 1024 in flight globally; failures are only logged (`relay/src/main.rs:2921 (PUSH_JITTER_MAX)`, `relay/src/main.rs:2934 (MAX_INFLIGHT_PUSH)`, `relay/src/main.rs:2979-2997 (try_admit)`, `relay/src/main.rs:3031-3114 (maybe_send_push)`).
- Payload (static, content free): `{"aps":{"alert":"New message","sound":"default","mutable-content":1}}`. Headers: `apns-push-type: alert`, `apns-expiration: now + 300`, `apns-collapse-id: new-message` (`relay/src/apns.rs:118 (PUSH_EXPIRATION_SECS)`, `relay/src/apns.rs:130 (COLLAPSE_ID)`, `relay/src/apns.rs:140-151 (wakeup_headers)`, `relay/src/apns.rs:157-173 (wakeup_body)`). It contains no sender, message or count information.
- Client side: the reference client registers its token on exactly one relay at a time (the first ready relay) and sends DEREGISTER_PUSH to every other relay (`pizzini/pizzini/ChatStore.swift:1247-1261 (electPushPrimary)`, `pizzini/pizzini/ChatStore.swift:1107-1110 (publishPushToken)`). A Notification Service Extension raises the app badge by one per push, capped at five above the last value written by the main app, using a shared App Group (`pizzini/pizziniNotificationService/NotificationService.swift:21-91 (didReceive)`, `pizzini/pizzini/PushNotifications.swift:165-172 (application)`). The extension does no network or decryption work. This is iOS UI behavior, not protocol.
- After a wake-up the app opens its relay connections; queued frames drain on HELLO (7.4).

### 10.1 UnifiedPush wake-ups (Android without Google services)

The Android app registers a UnifiedPush endpoint (7.10a) instead of an APNs token; no Firebase, no Google service and no key of the operator is involved. The trigger, the per recipient coalescing, the global cap of 1024 wake-ups in flight and the 0 to 25 second random delay are those of the APNs path above, shared by both kinds. What differs is the request:

- Request: `POST` to the stored URL with the constant body `wake` (4 bytes, the same for everybody, no message data, no sender, no recipient id, no size hint, no count), headers `TTL: 300`, `Urgency: high`, `Content-Type: application/octet-stream` and the `Content-Length` and `Host` a client must send. No user agent, no cookie, no authorization. `TTL` is the same 5 minutes as `apns-expiration` and stays far below the offline queue TTL.
- Timeouts and retries: 5 s to connect, 8 s per request, 5 s to resolve the name. A network error, a timeout, 429 or a 5xx answer is retried after 2 s and after 8 s more, so at most three attempts. Any other answer is final. 2xx is delivered. 404 and 410 mean the endpoint is gone: the relay removes the registration, but only if the device still holds that same endpoint (a device that registered a new one in between keeps it). Failures are logged with the outcome class and the recipient's 4 byte prefix; the URL is never logged.
- Bounds: at most 64 HTTP attempts in flight at once across all recipients, at most 1200 wake-ups per destination host and minute (a public distributor such as ntfy.sh receives many; the cap stops the relay from being used as a hammer against one host), at most 4096 hosts tracked.
- No response data is used: redirects are not followed, the response body is never read (it is capped at zero bytes and the connection is closed), connections are not reused, no proxy from the environment is used, HTTP clients are built per attempt.

SSRF guard. The URL is chosen by a client, so the relay treats it as hostile input. It is validated when registered (7.10a) and again before every wake-up, and the connection goes only to an address the relay itself checked:

1. The name is resolved by the relay. Every returned address must be public; one refused address in the answer refuses the name (a mixed answer is how a hostile DNS server tries its luck). The HTTP client is then pinned to exactly the checked addresses and never resolves the name itself, so an answer that changes between check and connect (DNS rebinding) cannot lead to a different address. TLS validates the certificate against the host name with the public web PKI roots; the relay trusts no other CA. An IP literal is checked directly.
2. Refused IPv4 ranges: 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10 (carrier grade NAT), 127.0.0.0/8, 169.254.0.0/16 (link local, cloud metadata), 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved, includes 255.255.255.255). Every spelling of an IPv4 address (hexadecimal, octal, decimal, short forms, percent encoded) is normalised by URL parsing before the check.
3. IPv6 is accepted only inside 2000::/3 (global unicast) and then not inside 2001::/23 (Teredo, benchmarking, ORCHID), 2001:db8::/32 (documentation), 2002::/16 (6to4) or 3fff::/20 (documentation). That alone refuses ::/96 (unspecified, loopback, IPv4 compatible), 64:ff9b::/96 (NAT64), fc00::/7 (unique local), fe80::/10 (link local), fec0::/10 and ff00::/8 (multicast). An IPv4 mapped address (`::ffff:a.b.c.d`) is judged by the IPv4 rules for a.b.c.d.
4. `https` only, port 443 only, no credentials, no fragment, no redirects, URL length at most 512 bytes.

The guard cannot be switched off by configuration or by a frame. The only relaxation (loopback addresses, another port, an extra trusted CA) exists in `cfg(test)` code of the relay and is not compiled into a normal build.

What the push provider learns. The operator of the distributor (and the host that serves the endpoint) sees the relay host's IP address, the time of each wake-up, and the endpoint, which it issued itself. It does not see a sender, a recipient identity, a message, its size or a count, and the body is a constant. Wake-ups for one device are visible to it as a series of timestamps, so it can tell roughly how often the device receives messages while offline, exactly the class of leak the APNs path has towards Apple. The relay connects directly from its host: outbound push connections do not go through Tor (the relay is not behind Tor for outbound traffic), so the provider learns the relay's address rather than a Tor exit. A user who does not want to share that with a public distributor runs one of their own. The distributor also knows the Android device or its connection; that is not Pizzini data and not observable by the relay.

## 11. Inner envelope (application plaintext)

### 11.1 Layout

The plaintext handed to the padding and ratchet layer (section 6.2) is:

```
u8 kind || body
```

`kind` values (`swift/Sources/PizziniCryptoCore/RelayClient.swift`, enum `InnerEnvelopeKind`):

| Kind | Name | Body | Sent over |
|---|---|---|---|
| `0x01` | chat | raw UTF-8 text, no length field | SEND |
| `0x02` | ack | `[16]` message_id being acknowledged | ACK frame |
| `0x03` | reserved (was token refill request) | none | none |
| `0x04` | readReceipt | `[16]` highest read message_id | SEND |
| `0x05` | fileChunk | `FileChunkEnvelope` (section 12) | SEND |
| `0x06` | groupChat | `[16] group_id || SenderKeyMessage` | SEND |
| `0x07` | groupKeyDistribution | `[16] group_id || SenderKeyDistributionMessage` | SEND |
| `0x08` | groupOp | signed `GroupOp` bytes (section 13.2) | SEND |
| `0x09` | groupBootstrap | `[16] group_id || GroupBootstrap` (section 13.5) | SEND |
| `0x0A` | groupFileChunk | `[16] group_id || SenderKeyMessage` over a `FileChunkEnvelope` | SEND |
| `0x0B` | chainSeedDelivery | 88-byte chain (section 8.2) | CHAIN_SEED_DELIVERY (frame 13) |
| `0x0C` | chainRefreshRequest | empty | SEND |
| `0x0D` | reply | `[16] target_id \|\| UTF-8 text` (11.7) | SEND |
| `0x0E` | edit | `[16] target_id \|\| UTF-8 new text` (11.7) | SEND |
| `0x0F` | deleteForEveryone | `[16] target_id` (11.7) | SEND |
| `0x10` | reaction | `[16] target_id \|\| u8 len \|\| UTF-8 emoji` (11.7) | SEND |
| `0x11` | groupAction | `[16] group_id \|\| SenderKeyMessage` over a tagged action plaintext (11.7, 13.6) | SEND |
| `0x12` | sessionRefresh | empty (11.8) | CHAIN_SEED_DELIVERY (frame 13) |
| `0x13` | deviceList | signed device list of the sender's account (11.9) | SEND |
| `0x14` | sentTranscript | copy of a message another device of the sender's own account sent (11.9) | SEND |
| `0x15` | readSync | read position of another device of the sender's own account (11.9) | SEND |
| `0x16` | accountSync | a change of account level state made on another device of the sender's own account (11.9) | SEND |
| `0x17` | pqIdentity | the sender's post-quantum identity certificate, exactly 5,371 bytes (11.11) | SEND |

An empty plaintext or an unknown kind byte after a successful decrypt: the reference client records a visible system row "Received an unknown envelope" in that contact's chat and processes nothing else (`pizzini/pizzini/ChatStore.swift:5115-5128 (handleSealedFrame)`). The ratchet has already advanced.

The kind byte is checked on receipt, not the frame type: an ACK-typed frame carrying any kind is dispatched by kind, and the frame type distinction is ignored (`pizzini/pizzini/ChatStore.swift:5207-5211 (handleSealedFrame)`). Kind `0x0B` is additionally dispatched when it arrives on a SEND (`pizzini/pizzini/ChatStore.swift:5183-5184 (handleSealedFrame)`), but a CHAIN_SEED_DELIVERY frame accepts only kinds `0x0B` and `0x12` (7.8, 11.8).

Receive gates applied to every sealed envelope before dispatch (`pizzini/pizzini/ChatStore.swift:5009-5114 (handleSealedFrame)`): decrypt (6.5); persist the ratchet; drop silently if the sender is on the local block list; drop if the sender is not in the contact list; drop duplicates.

**Text decoding, for every kind that carries text** (chat, reply, edit, reaction emoji, the names of an account sync): the reference decodes with Foundation's `String(data:encoding: .utf8)`, which is strict UTF-8 and also DROPS a leading `U+FEFF` (read as a byte order mark). A body `EF BB BF 41` is the text `A`. A second implementation that keeps the mark shows other text than the reference for the same bytes; the Rust core drops it (vectors `inner_chat_bom`, `inner_reply_bom`, `inner_reaction_bom_emoji`, `inner_account_sync_contact_added_bom_name`). "Empty after trimming" for a reply or an edit uses the same whitespace set as 4.2 (with `U+200B`).

### 11.2 Chat (0x01)

- Body is the UTF-8 text. A body that is not valid UTF-8 is displayed as a placeholder; no error is raised (`pizzini/pizzini/ChatStore.swift:5215-5216 (handleChatPayload)`). No maximum length is enforced other than the padding limit (262,140 bytes of plaintext including the kind byte) and what the user interface allows. Unspecified in code: UI input limit.
- The sender trims leading and trailing whitespace and refuses empty text (`pizzini/pizzini/ChatStore.swift:2482-2485 (send)`).
- After display the receiver sends an ACK for the frame's `message_id` (11.3).

### 11.3 ACK (0x02) and delivery states

- The receiver of a chat or file chunk replies with a SEND-class frame of type ACK (frame 6) whose sealed plaintext is `0x02 || message_id` where `message_id` is the 16-byte id from the USMC contents of the message being acknowledged (`pizzini/pizzini/ChatStore.swift:5595-5662 (emitAck)`). The ACK itself is encrypted with a new random `message_id`, uses a delivery token from the chain it holds for the original sender, and carries a TTL of 24 hours (`pizzini/pizzini/ChatStore.swift:3566 (defaultTTLSeconds)`, `pizzini/pizzini/ChatStore.swift:5645-5651 (emitAck)`).
- ACK is not sent for: duplicates, blocked or unknown peers, read receipts, ACKs, group traffic (`pizzini/pizzini/ChatStore.swift:5088-5114 (handleSealedFrame)`, `pizzini/pizzini/ChatStore.swift:5169-5184 (handleSealedFrame)`; group chat handlers do not call `emitAck`). File chunks are acknowledged per chunk, including malformed ones (`pizzini/pizzini/ChatStore.swift:5295-5301 (handleFileChunkPayload)`).
- On receipt of an ACK the sender looks up the outbox entry by id and marks it delivered, only if the ACK's authenticated sender equals the entry's recipient (`pizzini/pizzini/ChatStore.swift:5450-5482 (handleAckPayload)`). The payload MUST be exactly 16 bytes after the kind byte.
- Delivery states shown by the reference client: pending (not yet written to any relay), relayed (written to at least one relay), delivered (ACK received), failed (TTL expired without ACK) (`pizzini/pizzini/Outbox.swift:195-208 (OutboxEntry)`).

### 11.4 Read receipt (0x04)

- Body: 16 bytes, the `message_id` of the newest peer message the reader has seen in that chat (`pizzini/pizzini/ChatStore.swift:3729-3812 (emitReadReceiptIfEnabled)`).
- Receipts are optional. Each contact has a mode `followDefault`, `alwaysOn` or `alwaysOff`; the global default is off (`pizzini/pizzini/Models.swift:257-263 (effectiveReadReceiptsEnabled)`, `pizzini/pizzini/Models.swift:735 (init)`). The sender emits a receipt only when its effective setting for that contact is on, and a receiver MUST drop a receipt when its own effective setting for that contact is off (anti-spoof symmetry) (`pizzini/pizzini/ChatStore.swift:3748-3753 (emitReadReceipt)`, `pizzini/pizzini/ChatStore.swift:5392-5407 (handleReadReceiptPayload)`).
- A receipt marks every locally sent message to that contact with timestamp less than or equal to the cited message as read. A malformed (not 16 byte) receipt is ignored (`pizzini/pizzini/ChatStore.swift:5393 (handleReadReceiptPayload)`). Receipts are sent once, not retried (`pizzini/pizzini/ChatStore.swift:3755-3762 (emitReadReceipt)`).

### 11.5 chainSeedDelivery (0x0B), chainRefreshRequest (0x0C)

See 8.2 and 8.5. `0x0C` has an empty body; the sealed envelope itself is the signal.

### 11.6 Features with NO wire representation

The following do not exist in the protocol as implemented (no inner kind, no frame, no field): typing indicators, receiver-visible disappearing-message timers, delivery or read state for group messages other than per-leg read receipts, presence, profile data, avatar, display-name exchange. Replies, edits, delete for everyone and reactions exist since Phase 2 (11.7); voice notes are ordinary attachments (12.4). Searching `pizzini/pizzini/*.swift` and `swift/Sources/PizziniCryptoCore/*.swift` found no other kinds; the kind enumeration in `swift/Sources/PizziniCryptoCore/RelayClient.swift` is closed at `0x16` (an earlier text of this line said `0x11`; kinds `0x12` to `0x16` came with session refresh and linked devices).

The "per-message TTL" setting is the relay queue TTL of section 9.4 plus the sender's own expiry bookkeeping; it is not transmitted to the peer and the receiver applies no corresponding timer (the frame `ttl` is ignored by the receiving client, `swift/Sources/PizziniCryptoCore/RelayClient.swift:1701-1704 (handleFrame)`). Display names are chosen locally; a group member's display name travels only inside group operations (13.2).

### 11.7 Message actions: reply, edit, delete for everyone, reaction

Phase 2. These kinds are not understood by builds older than Phase 2; such a build records the visible system row "Received an unknown envelope" (11.1) and changes nothing, so a message stays as it was. Acceptable in the private beta.

**Target id.** Every action names its target by a 16-byte reference id:

- 1:1 chat message (text or reply): its `message_id` (6.4), which sender and receiver both hold. For a sent message this is the id in the sender's outbox, for a received one it is the id of the USMC it arrived in.
- Attachment (file, photo, voice note): its `attachment_id` (12.1).
- Group text or reply: `group_ref = SHA-256("pizzini.group-ref.v1" || group_id || sender_identity(33) || SenderKeyMessage)[0..16]`. A group message is one SenderKeyMessage received byte for byte by every member, but each pairwise leg carries its own random `message_id`, so no leg id can name the message group-wide. Sender and receivers compute `group_ref` alike from the ciphertext. A group row's `message_id` is never a valid group reference.

**1:1 layouts** (the body after the kind byte; all integers are single bytes, all text is UTF-8):

```
0x0D reply     [16] target_id || u64 sent_at_ms || text                  text: 1 .. 32768 bytes, not whitespace only
0x0E edit      [16] target_id || u64 sent_at_ms || new_text              same limits
0x0F delete    [16] target_id || u64 sent_at_ms                          nothing after the timestamp
0x10 reaction  [16] target_id || u64 sent_at_ms || u8 len || emoji       len 0 = remove (no emoji bytes); else len = byte length of the emoji, 1 .. 32
```

An emoji is exactly one extended grapheme cluster, at most 32 bytes, made only of emoji scalars (Emoji property), joiners (U+200D), variation selectors (U+FE0F), skin tones, regional indicators, tag characters and the keycap mark U+20E3. ASCII digits, `#` and `*` count only as keycap bases. Controls, bidirectional controls and letters are invalid. The receiver rejects a body that is too short, has trailing bytes (delete, reaction), a length byte that does not match the remaining bytes, invalid UTF-8 or an invalid emoji; a rejected body changes nothing.

**Group layout.** Kind `0x11` has the body `[16] group_id || SenderKeyMessage`, exactly like `0x06` (13.6). The plaintext inside the SenderKeyMessage is:

```
u8 tag_version (0x01) || u8 action (1 reply, 2 edit, 3 delete, 4 reaction) || the 1:1 body of that action
```

A separate kind was chosen over a tag inside `0x06` plaintext because `0x06` plaintext is bare UTF-8 with no type byte: an older client would render a tagged action as garbage text, while an unknown kind is dropped with the "unknown envelope" row. A receiver that does not know `tag_version` ignores the action. Group traffic is not acknowledged (11.3). The sender-key sender (13.6), which libsignal binds to the authenticated pairwise sender, is the author of the action.

**Receiver rules** (`pizzini/pizzini/MessageActions.swift`, `MessageActionRules`; the host calls them after the gates of 11.1, or of 13.6 for groups):

1. Authorship. Edit and delete consider only rows written by the authenticated sender of the action: in a 1:1 chat the rows received from that peer, in a group the received rows whose recorded sender equals the sender-key sender. Rows the sender did not author, including every row of the local user, are invisible to these two actions: a wrong-author target and an unknown target are indistinguishable and both change nothing. A reaction may target any row except a system row (system rows are never a target of any action), and is stored under the reactor's identity, never under another.
2. Unknown target: no error row. A reaction is ignored; an edit or delete is kept until the target arrives (rule 10).
3. Window. Edit and delete are accepted only while `now - row_timestamp <= 48 hours`, where `row_timestamp` is the time the row was created on the receiving phone (send time on the sender's phone). Reactions and replies have no window.
4. Edit replaces the text, sets an "edited" mark and keeps no history. Only text rows (not attachments, not system rows, not tombstones) are editable. Empty or oversize replacement text is ignored.
5. Delete replaces the row by a tombstone: text, attachment metadata, reply link, reactions and the "edited" mark are cleared, the deleted time is recorded and the attachment bytes are erased from the app sandbox. The row, its ids and its timestamp stay so that acknowledgments and later references still resolve. A tombstone is final: a later edit or reaction for it is ignored and nothing resurrects it. A repeated delete is ignored.
6. Reaction: one per (message, reactor), the newest replaces the older one, `len 0` removes it; tombstones take none. The cap of 256 counts stored entries, removal markers included: with 256 entries (markers or not) a reaction from a reactor not yet on the message is ignored, while a removal is always stored, so it is the markers that can use up the cap. The cap is on entries, not on visible reactions.
6a. Ordering. `sent_at_ms` is the sender's clock, big endian, milliseconds since 1970. The receiver takes `min(sent_at_ms, its own clock)` as the action time. A sender never stamps an edit or reaction earlier than its own previous one on the same target, even if its clock moved backwards (`max(now, previous + 1 ms)`), so its own actions are not refused as stale. Known limit: if a sender's clock runs ahead of the receiver's, two reordered actions can both clamp to their arrival times and the older one then wins; this affects only the sender's own edits and reactions. An edit is applied only if its action time is not older than the last applied edit of that row; a reaction only if it is not older than the reactor's last reaction or removal on that row (a removal is remembered as a marker, so an older reaction that arrives after it stays removed). Older actions are ignored as stale. Clamping to the receiver's clock means a sender cannot date an action into the future to lock a message against its own later edits.
7. Reply is an ordinary message row carrying the target reference. The quote is resolved when the row is drawn: a missing or deleted target shows "Original message not available". If the quoted message was edited after the reply was sent (`edited_at` later than the reply row), the quote shows "edited", because the text is no longer what the replier saw.
8. When two rows carry the same reference id (a peer may choose the `message_id` of its own messages freely), the first row in log order (the oldest) wins. For edit and delete the candidates are only the rows the sender wrote; a reaction takes the first row of any author. A deleted row is still found, so once the first row is a tombstone a later action naming the same reference is refused as already deleted and never reaches the second row.
9. Retransmission after a delete. `handleChatPayload` deliberately does not deduplicate on `message_id` (F-PAIR-03) and a sender retry is re-encrypted, so a retry can arrive after the delete. For every delete that is applied, the receiver stores the references of the row (message id, group reference id, attachment id) in a **tombstone list** keyed by chat and author. An inbound text, reply or completed attachment whose reference is in that list, from the same author in the same chat, creates no row; it is still acknowledged. Entries expire after `min(7 days, 48 hours + queue TTL)` (in a group the queue TTL is not known per member and the full 7 days apply); a delete that was waiting in the pending list and is applied when its target arrives leaves a tombstone as well; at most 200 per chat and author, 2000 in total; they live in the encrypted database (table `action_tombstones`) and are removed with the chat.
10. Action before target. The three relays fan frames out, so an edit or delete can arrive before the message it names. If the target is unknown (and no row of any author holds that reference, and the reference is not tombstoned) the receiver keeps `(chat, target, author, kind, text, sent_at)` in a **pending list**: at most 16 per chat and author, 128 in total, expiring like tombstones, a waiting delete replaces waiting edits, a newer edit replaces an older one, an edit older than the waiting one is dropped and an edit that arrives while a delete waits is dropped (table `action_pending`). An action is kept only if no non-system row of any author holds the reference: a row of another author blocks it (it is a wrong author, rule 1), a system row does not count. When a text, reply or attachment row arrives, the waiting actions that name one of its references and were sent by the same author are applied through rules 1 to 6a in order (edits, then delete). The acknowledgement is sent in every case and does not depend on whether the target is held.
11. Storage. Schema version 3 adds the two tables of rules 9 and 10, written together with the row they belong to where that matters (a tombstone and the removal of its reactions are one transaction). The database is opened with `PRAGMA secure_delete = ON`, so deleted content is zeroed in the file; pages still in the write-ahead log are zeroed when it is merged. A database whose schema version is NEWER than the app (for example after installing an older build over a newer one) is never wiped: the app refuses to open it, deletes nothing (database, key material and passcode stay as they are) and shows "This version of Pizzini is older than your data. Install the current version from the App Store or TestFlight." This holds only for builds that contain this rule; earlier builds wiped on a version mismatch.

**Acknowledgment.** Kinds `0x0D` to `0x10` are acknowledged exactly like chat (11.3) and the ACK is sent whether or not the action changed anything, including for malformed bodies and unknown targets. Reasoning: an ACK only stops the sender's retries; sending it unconditionally means it reveals nothing about which messages the receiver holds, and a reaction needs it as much as any other kind, because without an ACK the outbox would retry it until its TTL. `0x11` is not acknowledged (groups, 11.3).

**Sender behavior.** The sender applies the same rules to its own rows before sending (author = own rows, same window), applies the action locally only after it was handed to the transport, and withdraws a not yet acknowledged earlier edit, delete or reaction for the same target from its outbox when it issues a newer one (a delete also withdraws an earlier edit), so a delayed retry cannot overtake its successor. This is done for one-to-one chats only: group actions are not acknowledged (11.3), nothing of them sits in the outbox to withdraw, and the stamping rule of 6a is the only protection. The local stamp is `now`, or `previous + 1 ms` when the sender's own previous edit or reaction on that target is not earlier than `now`. Delete for everyone also cancels the original message and its attachment chunks if they are still unacknowledged. "Delete for me" is local only and has no wire representation.

**What the relay learns.** Nothing beyond a sealed SEND of a normal size class (6.2): kind, target, text and emoji are inside the ratchet ciphertext. Replies and edits are padded like chat; delete and reaction fall into the smallest bucket.

**Known limits.** Actions are requests: a modified client can ignore them and a recipient may already have read, copied or photographed the content. Ordering relies on the sender's clock (6a): a sender whose clock jumps backwards between two actions can make the later one stale. An edit or delete that arrives before its target is kept only for the retention of rule 10 and within its caps (16 and 128); past them, or once expired, it is lost and the target stays as sent.

### 11.8 Session refresh (`0x12`)

Purpose: repair a session that one side lost or that diverged (a device restored from a backup, a reinstall with the identity restored, a peer that lost its session state). Body: empty. The envelope is sent as a PreKey message on the CHAIN_SEED_DELIVERY frame (7.8), so it needs no delivery token.

**Trigger (sender side).** `seal_receive` (6.5) verified the outer layer (the claimed sender is in the peers list and the certificate validates) but `message_decrypt` failed for a reason other than a duplicate, an untrusted identity, or a consumed one-time or Kyber pre-key on a PreKey message. The last case is what a replay of an old authentic PreKey envelope looks like after its first copy was processed; the FFI reports it as a plain failure (`PIZZINI_ERR_INTERNAL`), so a relay cannot force refreshes by replaying envelopes (`DuplicatedMessage`, which covers a replayed ratchet message and old counters, was already reported as a duplicate). The FFI reports this as `PIZZINI_ERR_RATCHET` with the verified 33-byte sender (`pizzini_store_seal_receive_v2`, `crypto-core/src/lib.rs`); it is never produced for an unknown sender, a failed certificate, a malformed envelope or a changed identity key, so there is no oracle for strangers. The host acts only if the sender is a known contact and not blocked.

**Flow.**

1. Rate limit, persisted across restarts (`session_refresh_log`): at most one attempt per contact per 10 minutes and three per contact per 24 hours. The attempt is recorded before anything is sent.
2. BUNDLE_REQUEST to the contact with the usual hashcash (7.6, 8.1). The reference client remembers the attempt as pending for 5 minutes.
3. On the BUNDLE_RESPONSE the client processes the bundle even though a session exists and the verify key is unchanged (this bypasses the "already established" shortcut of the normal pairing path). A bundle that arrives after the 5 minute window still finishes the refresh when the contact has no session and an attempt towards it was recorded in the last 24 hours (the request met the contact's bundle cooldown, see "Limits"; a client that has no session keeps asking for the contact's bundle, the Android host every ten minutes): it is handled exactly like the answer to a pending refresh, with a fresh chain shipped in step 4 (`SessionRefresher::on_bundle`, `client-core/src/refresh.rs`; `unfinishedSessionRefresh`, `pizzini/pizzini/ChatStore+SessionRefresh.swift`). The iOS client asks again for the bundle of every contact without a session on each relay connect. libsignal archives the old session record. BUNDLE_RESPONSE carries no request id (7.7), so the response cannot be matched to the request on the wire. The reference client accepts one only inside the 5 minute pending window of its own request and never uses a bundle twice for the same peer: the SHA-256 digests of the last 8 bundles used per peer are kept (`BundleReplayGuard`), and a bundle already used is dropped while the refresh stays pending. Limit: a replayed bundle this phone never saw before (recorded while it was offline, or from before a restore) is not recognised; the damage is bounded by the rate limit of step 1.
4. The client encrypts one `sessionRefresh` envelope with the new session, persists the session, and sends it as CHAIN_SEED_DELIVERY. After a restore or a transfer it also ships a fresh delivery-token chain (8.5).

**Receiver rule.** The envelope counts only if it arrived as a PreKey message (`SealReceived.was_prekey`, `pizzini_store_seal_receive_v2` `out_is_prekey`) and its body is empty. The core has then replaced the session while processing the PreKey message (it decided to, see "Session replacement" below); the host marks the session established and shows the system row at most once per 10 minutes. A `sessionRefresh` that arrives as an ordinary ratchet message, or with a body, is a no-op.

**Session replacement.** libsignal makes the session built from a PreKey message the active one whenever the session it replaces has been answered by the peer. A PreKey message that names a bundle nobody asked for would therefore swap a working session for one whose keys the sender chose. The core decides before the ratchet step touches anything (`session_replacement_decision`, `crypto-core/src/store.rs`; `pizzini_session_replacement_decide`). Inputs: whether the message is a PreKey message; the session record for the sender's (identity, device) in libsignal's store (`has_session`; `known_by_peer`, true when the active session has no pending pre-key of ours, i.e. the peer answered it; `base_key_known`, true when the message's base key is already the base key of the active or an archived session); whether a served-bundle window matches; whether the user accepted. In this order:

| Verdict | Code | When | Effect |
|---|---|---|---|
| NotReplacing | 0 | not a PreKey message, or its base key is already known (a retransmitted initiation) | normal decrypt |
| NoSession | 1 | no active session with that device (first contact, a new device, a forgotten session, a restored store) | accepted |
| Unacknowledged | 2 | the active session is one this device started and the peer has not answered (simultaneous initiation) | accepted, libsignal orders the two sessions by session id |
| ServedBundle | 3 | the message names exactly the one-time pre-key id, signed pre-key id and Kyber pre-key id of a bundle this device served to that (identity, device) in the last 24 hours and that was not used yet | accepted, the entry is spent |
| UserAccepted | 4 | the user accepted the held session of that (identity, device) in the last 10 minutes | accepted once, the acceptance is spent |
| Hold | 5 | none of the above | refused |

This table is the first of two gates. From a contact that proved it holds the pair key (11.10), a PreKey message that passes it (verdicts 1 to 4) must also carry the initiation tag, or it is held the same way.

A refused envelope decrypts nothing and changes no state. `seal_receive` returns `SessionReplacement { sender, sender_device }`; the C ABI returns `PIZZINI_ERR_SESSION_REPLACEMENT` (-11) from `pizzini_store_seal_receive_v2` with the device qualified sender in `out_sender` (v1 reports it as `PIZZINI_ERR_INTERNAL`); UniFFI raises `PizziniError::SessionReplacement`. The served-bundle entries and the acceptances are kept in the store snapshot (a window is recorded only for a requester device we hold a session with, since any other requester is accepted without one and a flood of requests could otherwise push a contact's window out; at most the newest 4 per device and 256 in all, the heaviest device giving up its oldest first; acceptances at most 16; the 24 hour and 10 minute expiries are pruned when the snapshot is written and when it is loaded; a bundle is spent by the first PreKey message that builds on it, and the spent state is saved with the ratchet step), so a restart does not lose them; a backup or transfer export carries none. They are keyed per device (a bundle served to device 2 of a contact does not open the door for its device 1), and every `publish_bundle_for` writes one, so the answers of 5.3 and of the linked device channels (11.9) are covered by the same rule. A refresh this device starts itself opens no window: the peer answers it with a bundle and never sends this device a PreKey message in return; a peer that wants a new session of its own first asks for this device's bundle. A sender that passes the contact gate, the certificate and the device gate is still held if it fails this rule.

The host keeps what was held and asks the user. The frames of one contact device are kept (one copy of each, at most 8 per device and 32 in total, 24 hours, in the store snapshot as an opaque blob the host encodes: frames up to 32 KiB, 500 KiB in all, none in an export; a relayed frame is never sent again by its sender, so a frame lost with the process would be lost for good; a held frame is never acknowledged; `client-core/src/replacement.rs`, `pizzini/pizzini/SessionReplacement.swift`). A system row appears at most once per 10 minutes per contact device: "This contact started a new secure session. Their new messages are on hold and your current session stays in place. Check the safety number with them, then accept or ignore the new session." The chat shows a strip with three choices: the safety number, "Accept new session" and "Ignore". Accept: the host calls `accept_session_replacement` on the core, then processes the held frames again, oldest first (the first PreKey message replaces the session, the acceptance is spent), and shows "You accepted the new secure session with this contact." Ignore: the frames are dropped, the old session stays, and the host shows "You ignored the new secure session. The current session stays in place." A frame from an unknown or blocked contact, or from one of our own devices (whose channels are reset and requested again, 11.9), is dropped without a row. A contact that really lost its session (a restore, a transfer, a new install with the identity restored) asks for our bundle first and is accepted by the ServedBundle rule; if the peer used a bundle older than 24 hours, its messages stay held until the user accepts. Only the app process decrypts and serves bundles (the iOS notification extension reads a badge count and touches no session state), so there is one writer of these windows. Golden vectors: `client-core/tests/vectors/client_replacement.json`.

**Both sides show the same system row:** "The secure session was renewed. Messages sent in the last moments may be missing. Your safety number did not change." The identity keys are the same, so the safety number (14) does not change.

**Restored state is never used.** After a restored backup (21.4) every libsignal session is dropped before the first connection and each contact is marked as needing a new session. A dropped session cannot encrypt, so no code path can send with a restored ratchet; a message typed meanwhile is held (one-to-one chats) and sent when the new session exists. A refused or rate-limited refresh therefore leaves the contact waiting, never on the restored ratchet.

**Group sender keys after a restore.** The restored chain of our own is never used again: every group forgets its current distribution id and the member-set bookkeeping of what was shipped. A message typed in the group is held in the encrypted database (`held_messages`, schema 5, included in snapshots) until at least one member has a pairwise session again; then a new chain is minted with a new distribution id through the normal signed `rotateSenderKey` op, its SKDM is sent over the new pairwise sessions, and the held messages go out under it. Receiving needs no special step: the stored chains of the members are older than theirs, and libsignal decrypts a sender-key message that is ahead of the stored iteration (up to 2000 steps ahead); beyond that it recovers at the sender's next rotation. One-to-one messages typed while a session is missing are held the same way.

**Chain served during a refresh.** The bundle answer to the refresh request is followed by a chain seed from the answering side (8.5), sealed with the answering side's EXISTING session, which is the broken one for the side that asked. That seed cannot be read there; the answering side's 6 hour chain cooldown is spent on it. Both clients therefore serve a fresh chain under the new session as soon as an incoming refresh renewed the session, past the cooldown, when they had served a chain to that contact before (`on_incoming_refresh`, `client-core/src/messenger.rs`; `handleSessionRefreshEnvelope`, `pizzini/pizzini/ChatStore+SessionRefresh.swift`); this is bounded by the session replacement gate, which a contact passes once per served bundle. A restored side then can send right after the refresh (measured in `client-core/tests/backup_e2e.rs`). The rest of this paragraph describes clients before that change. The side that asked therefore keeps working with the chain it already holds for that contact (a refresh keeps the contact state; a RESTORE does not: the snapshot clears the outbound chain, 21.1, so a restored side cannot send to a contact or acknowledge until that contact serves a chain with a bundle answer, which the 6 hour cooldown can delay, measured in `client-core/tests/backup_e2e.rs`) and ships its own chain with `reshipChain`. A side that lost the contact state as well as the sessions has no chain until the cooldowns pass (measured in `client-core/tests/messenger_e2e.rs`: with the contact state kept, the refresh completes and text flows both ways; in a first version of that test the reinstalled side kept nothing and had no chain 60 seconds after the refresh; by the cooldown rules of 8.5 it gets one with the next bundle answer, at the earliest 6 hours after the last).

**Limits.** The contact's bundle cooldown (6 hours between bundle responses to the same requester) applies unchanged: a refresh attempt inside that window gets no bundle and fails quietly; the attempt still counts against the budget. This is the usual case of a restore on the day of pairing. Both clients finish such a refresh with the first bundle after the cooldown (step 3), so the contact recovers by itself at most 6 hours after it last served us a bundle (`a_restore_inside_the_contacts_cooldown_finishes_once_the_cooldown_is_over`). Messages in flight under the old session may be lost; libsignal tries archived session states for late arrivals.

### 11.9 Linked devices: device list, sentTranscript, readSync, accountSync

Model: all devices of an account share the identity key pair; each has its own device id (1 = primary, at most 5), own libsignal sessions and own delivery-token chains (3.2, 7.13). A peer encrypts every message once per device of the recipient. The safety number (section 14) does not change.

**Keys.** Three kinds of key take part. (1) The account's **identity key pair**, shared by all devices as before (it signs the sealed-sender certificate, the pre-key signatures and the safety number). (2) A **device key pair** per device (XEd25519 over Curve25519, libsignal `PrivateKey`), made on the device, never leaving it: it is not in the transfer snapshot, in a backup, or in a linking provisioning (21.1, 21.5); a restored or newly linked device makes a new one. (3) One **list key pair** per account, made with the account's first store, held by device 1 only (and inside the encrypted backup and transfer snapshot, so that a restored or transferred primary keeps publishing; never in a provisioning to a linked device).

**Device list (`0x13`), format version 2.**

```
body      = u8 version(2) || u32 counter || [33] list_pub || u8 n
            || n x (u8 device_id || u64 added_at || [33] device_pub)
signed    = body || u16 64 || identity_sig || u16 64 || list_sig
identity_sig = XEd25519 by the account identity key over
               u16_be(31) || "pizzini.device-list.v2.identity" || body
list_sig     = XEd25519 by the list key named in `list_pub` over
               u16_be(27) || "pizzini.device-list.v2.list" || body
```

`added_at` is unix seconds, entries are written in ascending `device_id`, `counter` is a big endian `u32`, every key is a 33 byte libsignal public key. Decoder rules (all violations: drop): version 2 (version 1, the unreleased first format, is refused); `1 <= n <= 5`; exact length `39 + 42n + 4 + 128`; `device_id` in `1..=5`, strictly ascending; device 1 present; every key parses as a public key; both signature lengths 64. The list carries `list_pub` in EVERY list, not only the first: a list is self-contained, and the pinning rule below makes the first one special. Deviation from the first design text ("the first list carries the key"): carrying it always lets any list be verified on its own (a contact that missed the first one, an attached list, a restore).

**Counter.** `counter = max(last_published + 1, unix seconds)`, saturating at `u32::MAX` (`DeviceStore::next_list_counter`). The receiver keeps the counter of the newest list it accepted and accepts only a strictly greater one, and refuses one more than two days ahead of its own clock (`CounterTooFar`, so a primary with a wrong clock cannot pin contacts far in the future). The converse is a known limit: a CONTACT whose own clock is more than two days behind the real time refuses the real lists of everybody (their counters are unix seconds), the relay likewise treats such a list as absent; nothing breaks silently, the device list simply does not update until the clock is right (the safety-number screen then keeps showing the older list). Because the counter follows the clock, a primary restored from an old backup (whose copy of its own list is behind the contacts') publishes a list that is still above everything contacts hold, which was the failure of a plain `+1` counter.

**Receiver rules for a list** (`DeviceStore::apply_device_list`, then `DeviceListPolicy.decide` in the host), in this order: (1) the owner is the VERIFIED sealed-sender identity of the envelope (or of the envelope that carried it, see "attached lists"); none is taken from the payload; (2) host: the envelope's device must be in the newest list we hold for that identity, or, for an identity we hold no list for, be device 1; (3) host: the envelope's device must be 1, except that the primary of the account accepts the newest own list from any listed linked device (it is signed by the list key only the primary holds, so who forwards it does not matter); (4) core: format, then `identity_sig` under the owner's identity key, then `list_sig` under the `list_pub` the list names; (5) core: **list key pinning (trust on first use)**. The first list accepted for an identity pins its `list_pub`; every later list must name the same key (`ListKeyMismatch` otherwise, the list is ignored and a contact sees a system row); (6) core: counter strictly greater and not more than two days ahead; (7) host: if the owner is OUR OWN identity and the list does not name this device with THIS device's key, a device other than 1 was removed and erases itself (cryptographic erasure as in the duress wipe, for this device only). **Device 1 never erases itself because of a list**: it is the device that signs them. A restored primary has a new device key and finds, from a linked device, a list newer than its backup that does not name that key; it adopts the list and publishes its key into it ("Restoring a backup on the primary" below). Otherwise the list replaces the stored one, the receive gate follows it, sessions with devices that left the list are dropped together with their channel rows and backlog, and a system row is shown.

**The TOFU window, honestly.** A contact pins whichever valid list reaches it first. The primary therefore publishes its first list (device 1 only) when the account is created or the app first starts after this version, BEFORE any device is linked, and a contact receives it as soon as it has shown that its app understands device keys (a list of its own, or an envelope with a proof). Until then the contact holds no list and treats the account as a single device, as before. An attacker holding the identity key who reaches a contact in that window with a list under an attacker-held list key can pin it. That requires the identity key, hence a stolen or copied device, and a contact that has not yet accepted any list from the account; after the first list it is closed for that contact. Nothing but the safety number comparison closes it for a contact who never received the real first list. **Closed at pairing since 2026-12-02:** the contact card carries the list-key fingerprint (4.1) and the scanner pins it, so the first list must be under that key; the safety-number screen shows the pinned fingerprint as a second line to compare (the safety number itself does not change), or a note when the contact has no list yet. A contact paired from a card without the field (an older app) keeps the window, and gets none of the device-key protection until it updates.

**Device proof on every envelope.** The sealed-sender certificate is signed by the identity key, which every device (including a removed one) holds, so it proves the account, not the device. Every sealed envelope therefore carries, in the `group_id` field of the sealed-sender message content (which Pizzini does not otherwise use, and which older apps ignore), always exactly `u8 1 || [64] sig` (65 bytes, nothing after it) where `sig` is the sender device's XEd25519 signature over `u16_be(23) || "pizzini.device-proof.v1" || sender_identity || u8 sender_device || recipient_identity || u8 recipient_device || contents` (`contents` is the message-id, is-pre-key byte and ratchet ciphertext block inside the sealed envelope). Binding the recipient and the exact contents means a copy of an envelope cannot be reused for another recipient or message. **Receive gate (extended):** after the certificate checks and before any ratchet state is touched, for an identity with a device list under rule (4) to (6): the device must be listed (else `UnknownDevice`), and the proof must verify under the device key the list names for it (else `DeviceProof`). Both are reported as `PIZZINI_ERR_DEVICE_GATE` (`-7`), a code distinct from a forgery, so the host can hold the frame (below). An identity with no device list keeps the old behaviour: device 1 only, no proof demanded (an older app, or a single-device account that has not published yet). The gate of an identity without keys can still be set by `pizzini_store_set_peer_devices` (legacy); a keyed list supersedes it. For our own identity the gate is the same, and an envelope from our own device id is always refused.

**Attached lists.** The newest own list rides along in the first three envelopes sent to each recipient DEVICE after every list change, **inside the padded plaintext** (6.2), directly after the real bytes and before the zero tail: `u8 1 || u16_be len || signed list`. The padded plaintext is `u32 real_len || real bytes || tail`; an app that predates the attachment reads `real_len` bytes and ignores the tail, so nothing breaks, and the envelope has the size it would have had anyway. The list is attached ONLY if it fits the bucket the message already needs (a longer message that would need the next bucket does not carry it: a bucket that grew would show the relay that a list is inside). A single device list is 213 bytes and one for two devices 255, so in practice a message of about 40 characters or more in the smallest bucket (256) never carries one, and messages of a few hundred bytes do. (An earlier version put the list after the proof in `group_id`; the size of that field showed list changes and the number of devices to the relay, finding 5 of the second review.)

**Receive order.** The inner plaintext is readable only after the ratchet step, so the receiver cannot read an attached list before the gate. It does this (`DeviceStore::seal_receive`): certificate and contact checks; device range and own-device check; the gate with the lists it holds; **if the gate refuses (`UnknownDevice` or `DeviceProof`), the ratchet step is taken on a copy of the libsignal stores**, and only if the plaintext carries a list that verifies (rules (4) to (6)), is newer and now lets the device and its proof through, is the copy kept and the list adopted. In every other case the real state is untouched and the refusal is reported (`-7`). Cost: one copy of the stores on that path; an attacker needs a valid certificate of a contact to reach it. When the gate passes the first time, an attached list is adopted after the ratchet step as before. After every receive the host compares the core's list counter for the sender with its own and persists the newer list (`pizzini_store_peer_list_wire`).

**`proof_capable` (the sender "understands device keys")** is set only after a proof was VERIFIED against a list we hold, never from the mere presence of a proof field (anyone can write one). A contact whose list we hold is capable by that fact.

**Bundle proof.** A pre-key bundle of device `d` served to a requester is followed, when the requester is known to understand device keys (we hold its list, or one of its envelopes carried a proof), by `u16 64 || sig`, `sig` = the device key of `d` over `u16_be(23) || "pizzini.bundle-proof.v1" || bundle`. Any other requester gets the bundle exactly as before, which older apps parse (the bundle format rejects trailing bytes). `initiate_session`: for an identity with a keyed list the bundle must name a listed device and carry a valid proof by that device's key, else it is refused; so a removed or never-listed device cannot publish a bundle for any device id, and the plain entry point cannot be used to dodge the check. For an identity without a list no proof is required. A requester that holds a pair key with this account (11.10) additionally gets `u16 32 || HMAC(K_pair, label || bundle)` behind the proof, and refuses a bundle from such an account without it.

**Who may send a list.** Only device 1 holds the list key; the host additionally keeps "only device 1 publishes". A removed or stolen linked device holds the identity key but neither the list key nor device 1's device key, so it cannot sign a list, cannot make lists unremovable by counter (`0xFFFFFFFF`, refused by rule (5) and (6)), and cannot make a sibling erase itself with a forged list.

**Held envelopes.** A relay deletes an envelope once it has delivered it (the queue is drained and persisted before delivery returns), and housekeeping envelopes (lists, bundles, chain seeds) are not retried by the sender, while chat messages are (the outbox resends the same sealed bytes until an ack). An envelope refused with `-7` is therefore kept in memory by the receiver for sixty minutes (at most 20, one copy of each, **at most 4 per claimed account**, so one device that floods cannot push everybody else's frames out; when full the oldest frame of the account holding most goes) and decrypted again whenever a device list is adopted. A frame from a new device that overtakes its list, including a chain seed, is thus not lost within that hour. (The claimed account is read from the envelope after the certificate checks passed, `pizzini_store_peek_sealed_sender`; a removed device holds the identity key and can still fill its own account's 4 places.)

**Restoring a backup on the primary.** A backup holds the list as it was when the backup was made, the list key, and no device key (a restore makes a new one). Contacts hold the newest list. Three rules keep a restore from damaging the account (second review, findings 2, 6 and 7): (1) the store never makes a list key by itself when it loads; a backup written before device keys (store version 4) has none, restoring it would make a NEW key and every contact that pinned the old one would refuse every list of the account from then on, so the restore stops, explains this and offers: restore a newer backup, start a new identity, or restore anyway (then a new key is made, the contacts that saved the old one ignore lists until each pair adds each other again, and every chat shows a line saying so); (2) a restored primary whose backup knew linked devices (any device id above 1 was ever assigned) does NOT publish at once: it waits up to five minutes for the newest own list from those devices (they attach it to what they send), adopts it, and publishes its new key INTO it; a list published from the backup's old copy would drop every device linked after the backup, and those devices erase themselves when a list does not name them. A primary whose backup knew no linked device publishes at once; a device linked after such a backup is not known to it and erases itself. After a device transfer (phone to phone, nothing stale) the new primary publishes at once; (3) the highest device id in the newest own list raises the primary's "never hand out again" mark (ids are handed out lowest first, so every id up to the highest one has been assigned), so an id the backup did not know is not reused. A list that names the same id with another key is the old device removed and a new one added (its session, channel and chains go), except for device 1 (its new key after a restore or transfer is repaired by the session refresh). When the backup preserves the own-list PQ pin, classical remote responses cannot advance the list. The response must include the authenticated list object under the pinned key.

**Distribution.** The primary sends its signed list in a `deviceList` envelope to every device of every contact that has shown it understands device keys (an older app would display an unknown message type) and to every other device of its own account (old and new list, so a removed device learns it). It sends it again to a contact the first time that contact shows device-key support after a list change. A contact is sent the current list again each time a delivery-token chain from that contact is installed (first contact, rotation), because only then a token for it exists; a list that is not newer is ignored by the receiver. A list does not travel inside the pre-key bundle: the bundle format (5.1) rejects trailing bytes, so older apps would fail to parse it; the list always arrives sealed. A contact without a list is a single-device peer. The relay stops serving a removed device as soon as it reads a HELLO with the new list and then delivers nothing to it, so the primary dials again only after each relay has answered a STATUS request that it queued behind the notice (at most 5 seconds). A device that is not connected at that moment, or a removal made while the primary is not connected, does not reach the removed device this way.

**sentTranscript (`0x14`).** A copy of what one device of the account did in a chat, delivered to every other device of the same account so each shows the whole conversation.

```
[16]    message_id     see below
u64     sent_at        unix milliseconds
u16blob recipient      33 bytes: a contact's identity, or 16 bytes: a group id
...     inner          an inner plaintext, kind byte first, at least 1 byte, at most 262,144 bytes
```

Allowed inner kinds, and only these (every other kind, in particular `0x02`, `0x04`, `0x06` to `0x0C`, `0x11` to `0x16`, makes the transcript invalid, so it can never become a general tunnel): `0x01` chat text, `0x05` one chunk of a file or voice note (a `FileChunkEnvelope`, section 12), `0x0D` reply, `0x0E` edit, `0x0F` delete for everyone and `0x10` reaction (the bodies of 11.7, with their own `sent_at_ms`). The inner plaintext is the one the original sender put on the wire to the contact, byte for byte, for a one-to-one chat. For a group (`recipient` is a group id) it is the PLAINTEXT of the message, never the sender-key ciphertext: `0x01` the text, and an action is the 1:1 form of 11.7 (kind byte and body), not the tagged form of the group action; the receiving device holds no sender-key chain of the sending device and needs none.

`message_id`: for `0x01`, `0x0D` and `0x05` in a one-to-one chat the id the original envelope carried (the receiver shows the row under this id, so that later actions and the contact's read receipts name it); for a group text or reply the group reference id (11.7: the first 16 bytes of SHA-256("pizzini.group-ref.v1" || group_id || sender_identity || SenderKeyMessage)) computed by the sender, so both devices name the row the same way; for every other kind a random id. A file or voice note is named by the `attachment_id` inside its chunks.

Receiver rules (`ChatStore.handleSentTranscript`): accepted only if the verified sender is OUR OWN identity, its device is not ours and is named in our own device list (`DeviceReceiveRules.isOwnSibling`); the decoder is strict; `sent_at` at most one day ahead and not older than 8 days; the contact or group exists (a group we do not hold is ignored); then by kind:

- text and reply: a row of side "me" with timestamp `sent_at` and the given id, unless a row with that id exists (idempotent) or the message was deleted for everyone before its copy arrived (tombstone of author "us", 11.7); the reply link is the `target` of the reply body (the 8 byte `sent_at_ms` of the body is NOT part of the text);
- edit, delete for everyone, reaction: applied with the rules of an action by the local user (`MessageActionRules.apply`, actor `.local`: only rows of ours can be edited or deleted, the reaction is ours, newer-wins by the body's `sent_at_ms` clamped to the receiver's clock, the 48 hour window). An edit or delete whose target is not here yet is kept (pending, author "us") and applied when the target arrives; a delete leaves a tombstone, exactly as for a peer's action;
- file chunk: fed to a reassembler of its own (namespace `sibling`, keyed by contact or group), complete when all chunks are there; the result is a row of side "me", kind attachment, `isInbound = false`: it behaves like the sender's own copy, so the "no automatic media" and preview settings of this device, which guard what contacts send, do not hide it. Captions are not part of the chunks (a received attachment has none either).

A device without a ready channel to a sibling gets text, replies and actions from a backlog (newest 100 per device, 3 days). Chunks of a file are NOT put in the backlog (up to 1024 chunks would not fit): a device that is not reachable while the file is sent never gets it. The sender sends one transcript per other own device, after each message, reply, edit, deletion, reaction or chunk it sends to a contact or a group.

**readSync (`0x15`).**

```
u16blob scope        33 bytes: a contact's identity, or 16 bytes: a group id
[16]    up_to        message id of the newest message read (all zero for a group)
u64     read_at      unix milliseconds
```

Same sender rule as the transcript. The receiver moves the "last seen" mark of that contact, or of that group, forward to `read_at` (never beyond now, never backwards). Read receipts to the contact stay a matter of the device on which the chat is opened; a read receipt from the contact reaches every device of ours (sent to each).

**accountSync (`0x16`).** A change of state that belongs to the account and not to a chat, made on one device and applied on the others.

```
u8   version        1
u8   type
u64  stamp          unix milliseconds on the sending device
...  body           by type; exact length, nothing after it
```

All numbers are big endian, `u16blob` is a `u16` length and that many bytes, a name is UTF-8 of at most 512 bytes, a scope is a `u16blob` of 33 bytes (contact) or 16 bytes (group). Every decoder is strict: unknown version or type, a length that does not fit, a flag or enumerated value out of range, text that is not UTF-8, and trailing bytes are all refused.

| Type | Name | Body |
|---|---|---|
| `0x01` | chatCleared | scope. Delete chat: rows with a timestamp at or before `stamp` are removed (and their files); later ones stay |
| `0x02` | messageRemoved | scope `||` `[16]` reference id. Delete for me: the row that this reference names (11.7) is removed here |
| `0x03` | blockChanged | `[33]` identity `||` `u8` 0 or 1. Block (the contact row goes, as for a local block) or unblock |
| `0x04` | contactAdded | `[33]` identity `||` `u8` source (0 scan, 1 paste, 2 unknown) `||` `u64` added_at `||` `u16blob` name `||` `u16blob` signed device list of the contact (at most 512 bytes, may be empty) |
| `0x05` | contactChanged | `[33]` identity `||` `u64` verified_at (0: not verified) `||` `u64` muted_at (0: not muted) `||` `u32` message timer in seconds `||` `u8` read receipt mode (0 follow default, 1 on, 2 off) `||` `u16blob` name |
| `0x06` | contactRemoved | `[33]` identity |
| `0x07` | groupDecision | `[16]` group id `||` `u8` 1 accepted, 2 declined, 3 left |
| `0x08` | settings | `u8` n (1 to 8) `||` n times (`u8` key `||` `u8` value); key 1: read receipts on by default (0 or 1); a key at most once |
| `0x09` | groupOpRequest | `[16]` group id `||` `[16]` request id `||` `u8` op kind (1 to 6: Create, AddMember, RemoveMember, Rename, PromoteAdmin, DemoteAdmin) `||` `u32` payload length `||` the payload of that op kind (13.2). A device other than 1 asks device 1 to sign the operation (13.9); for a Create the group id is the one the asking device chose. Only device 1 acts on it; every other device ignores it. A request is done once per request id, with the guards of the action (admin, contact, member rules). No last writer stamp |

Receiver rules (`ChatStore.handleAccountSync`), in this order: sender rule as for the transcript (own identity, another device of ours, named in our list); strict decode; the stamp is clamped to five minutes ahead of the receiver's clock (a stolen device that is still listed cannot pin an object to a stamp nobody can beat, nor empty a chat "up to" a time that has not come: `chatCleared` never moves the "last seen" mark beyond now); for the replacing changes (`0x03`, `0x05`, `0x08`) last writer wins per object (per identity for `0x03` and `0x05`, one object for `0x08`): the change is applied only if its stamp is greater than the newest stamp this device holds for the object, whether that came from the sibling or from a change made here (the stamp is stored when a change is sent, and, for a received change, only AFTER it was validated and applied, in the `meta` table, key `sync.<object>`; a change that was refused leaves no stamp); the others apply once and are idempotent. A receiver never answers a sync with a sync. Apply rules: `0x04` creates the contact only if it is unknown, not blocked and not ourselves, with `session_established = 0`; this device registers the peer, adopts the list if its signatures verify and asks for bundles of the contact's devices (every device has its own sessions); `0x03` applies only to a contact we hold, to an identity already blocked, or while the block list has fewer than 100 entries (a device that is not what it seems cannot fill the list); `0x05` applies only to a known contact and only with a timer of 1 second to 7 days; `0x07` accepted applies only to a group that is still an invitation here (it then joins and makes this device's own sender-key chain, 13.9), declined only to an invitation, left to a joined group (the chain is rotated as for a local leave); `0x08` sets the default; `0x01` and `0x02` apply to the contact or group they name if it exists.

What is synchronised and what is not is decided here and in DEVICES-AND-BACKUP 3.6. Never synchronised, because each is a decision of one device: the app passcode, the duress passcode and its settings, Face ID or Touch ID, notification and badge settings, appearance, haptics, panic mode, the relay choice and the "no automatic media" and preview setting, and everything that is state of one libsignal store (sessions, ratchets, delivery chains, sender keys).

**Restore and lists.** Dropping every restored session (11.8) preserves device lists and key pins for contacts that already have a PQ list pin. Other contacts relearn their device lists. All restored contacts still need a fresh session.

**Removal and ids.** Publishing a list without device `d` drops, on the primary, the libsignal session of `d`, its channel row and its backlog; a contact that adopts such a list does the same. Device ids 2 to 5 are each assigned at most once for the life of the identity (`assigned_ids` in the store); an id is never reused after removal, so a new device cannot inherit a session, a backlog entry or a list slot, and an account that used all four is full: only a new identity gives ids again. Phantom devices (a contact's list can name up to five, with keys the contact made up) cost us a bundle request every ten minutes (one that a relay took counts, an attempt that never left does not; a contact's device 1 gets no per-device request at all, its session is the ordinary first-contact or refresh one, because a second request would spend the 6 hour bundle allowance of 8.5 and break the refresh) and a backlog of at most 100 envelopes per device for at most seven days; a channel that is not ready after a week is given up until a list names it anew.

**Metadata a relay sees.** Fan-out puts one envelope per device on the wire: a relay learns that an account has more than one device (it sees more than one route and, per message, more than one SEND to the same account), and sees the copies for our own other devices (`sentTranscript`, read syncs) leave right after each message we send, which marks them as ours. Contents stay sealed. The timing pattern is not hidden.

**Fan-out.** To a contact: one sealed envelope per device in the contact's newest list, each its own libsignal ciphertext, each with the delivery token of THAT device's chain, each addressed with the destination device id (v4 SEND) and the same `message_id`. The envelope for device 1 is the legacy path and is sent on version 3 and version 4 connections alike. A device without a session or chain yet gets the message from a local backlog (kept at most 7 days) once its bundle exchange and chain delivery completed. Acks go back to the device the message came from. Group sender-key distribution messages, group operations and group bootstraps go to every device of the member; group chat envelopes are one pairwise envelope per device.

**Channel setup per device.** Bundle request, bundle response and chain seed are the frames of 7.6 to 7.8 in their version 4 form (7.13.3). A device asks only for bundles of devices named in the list it holds and answers only devices named in the list it holds for the asker; a bundle must name the device that sent it (bytes 5 to 8 of the bundle) and, for an identity with a keyed list, carry that device's proof. One bundle serves one session (a replayed bundle is ignored). The 6 hour serve cooldown applies per device.

**Compatibility.** A contact on a build that predates linked devices never sends a list, sends as device 1 and is addressed as device 1 (frames in the version 3 layout where the relay requires it). A linked device can only talk to contacts that have the new build, because only they can address device 2 and answer a bundle request for it; until a contact has updated, that contact reaches the account through the primary only.

### 11.10 Pair key (the continuity key of two accounts)

**What it is for.** The session replacement guard (11.8) stops a PreKey message nobody asked for. It cannot stop one that follows a bundle the victim's contact served: someone who holds a contact's classical identity private key (a break of Curve25519, or a removed linked device that still has it) and also takes over that contact's relay route requests a bundle as them, and the contact serves it. The pair key closes this for every relationship that existed before the attacker became active. Both accounts exchange a secret inside their PQ protected session; afterwards every new session and every bundle between them must prove knowledge of it. An attacker who only holds the identity key does not know it. Nothing here is a new primitive: HKDF-SHA-256 and HMAC-SHA-256 (`crypto-core/src/pair.rs`; the golden vectors `client_pair.json` pin them across Swift and Rust).

**The key.** Each account has a 32 byte **pair root**, made at random by the primary device the first time it needs it and never sent to a contact. The root lives in the libsignal store snapshot, so it travels where the identity key travels: in the provisioning of a linked device (`share_pair_state_with`, `pizzini_store_share_pair_state`), in backups and in transfers (an export carries it), and from the primary to a device that was linked before the root existed, in a tail record (below). Account `A`'s contribution toward account `B` is `c_A(B) = HMAC(root_A, "pizzini.pair-contribution.v1" || id_B)`. It is derived, not drawn per contact, so every device of an account contributes the same 32 bytes without any per contact synchronisation (deviation from the first design, which drew a random value per contact and device: two devices of one account would have made two different contributions). `K_pair = HKDF-SHA-256(ikm = c_lo || c_hi, info = "pizzini.pair-key.v1" || id_lo || id_hi)`, `lo` and `hi` ordered by the 33 identity bytes. The key is per account pair; it is never stored, only the contact's contribution is, and the key is derived when needed.

**Tail records.** The padded plaintext (6.2) is `u32 real_len || real bytes || tail`. The tail is a sequence of records `u8 type || u16_be len || body`, ended by a zero type or the end of the buffer. Type 1 is the attached device list (11.9) and stays first when present, because an app that predates the pair key reads only a record of type 1 at the very start of the tail and ignores everything else. New types: **2, contribution**: `u8 version(1) || [32] c_sender(recipient)`, plus `[16] confirm` once the sender holds the key; **3, initiation tag**: `[32] tag`; **4, pair root**: `u8 version(1) || [32] root`, sent only by the primary to another device of its own account; **5, repair key**: `u8 version(1) || [33] contact || [32] key`, between devices of one account (re-pairing, below). The order on the wire is list, contribution or root, repair key, then the tag. A decoder takes the first record of each type, skips unknown types by length, skips a known type with a wrong length or version, and ends the walk at a truncated record (the golden vectors include each of these). Only the tag is mandatory: contribution, root and list are written only if they fit the bucket the message already needs (a bucket that grew would show the relay that something is inside), the tag makes the bucket grow if it must. An app without the pair key never reads types 2 to 4 and never sends them.

**Tail records 6 to 8** (post-quantum identity, 11.11): **6, capability** `u8 version(1)`; **7, initiation proof**; **8, `Q_id` seed** between devices of one account. The rules below apply to them unchanged (first of each type wins, unknown types are skipped by length). Records 9 to 12 (post-quantum device lists, 11.12) follow the same rules.

**Making the key (existing contacts after an update, and new ones).** There is no separate message. Every envelope to a contact carries our contribution record while there is room, and the receiver adopts the first contribution it sees from that contact (a different one later is ignored, see "Re-pairing"). A device that holds both contributions can derive `K_pair`; from then on its records carry a **key confirmation** `confirm = first 16 bytes of HMAC(K_pair, "pizzini.pair-confirm.v1" || id_sender || id_recipient)`. A receiver that verifies a confirmation under its own key knows the contact holds the same key and **starts to require tags from it**. This is state, not a flag a downgrade could clear: once a contact is confirmed, a PreKey message or bundle from it without the proof is refused, whatever else is on the wire. Requiring tags only after a valid confirmation is what keeps a contact that has not computed the key yet from being locked out. The first records need no extra envelope: for a pair that already talks, the first two envelopes each way are enough (measured in the tests: after the first envelope of each side Alice requires tags from Bob, after a few more both do). A record without confirmation is sent at most 8 times per contact and process start, one with confirmation at most 16 times while the contact has not confirmed, and 3 more times after it did. A contact on an app without the pair key never confirms: nothing is ever required from it and nothing changes (the pair is protected by 11.8 only).

**Initiation tag.** A PreKey message from a contact that was confirmed must carry in its tail (type 3) `tag = HMAC(K_pair, input)` with `input = u16 len || "pizzini.init-auth.v1" || u16 len || sender id || u8 sender device || u16 len || recipient id || u8 recipient device || u8 has_pre_key || u32 pre_key_id || u32 signed_pre_key_id || u8 has_kyber || u32 kyber_pre_key_id || u16 len || base key || SHA-256(KEM ciphertext)`. The sender reads the ids, the base key and the KEM ciphertext from the pending pre-key of its own session record (the session it just built and the peer has not answered), the receiver from the PreKey message. Deviation from the first design, which hashed the KEM public key: the sender no longer has the public key once libsignal processed the bundle, and the ciphertext binds the very encapsulation the receiver decrypts. The tag sits inside the ciphertext, so no one sees it, and it names one base key and one set of pre-keys, so it cannot be moved to another session. Every message of a session that the peer has not answered yet is a PreKey message and carries the same tag. The sender device and the recipient device are bound: a removed device that holds `K_pair` (it holds everything the account holds) is not stopped by the tag, it is stopped by the device proof (11.9), which the tag does not replace.

**Receiver.** The ratchet step needs the plaintext to read the tag, so it is taken on a copy of the libsignal stores (`DeviceStore::seal_receive`), exactly like the device gate path. The tag is required when the contact is confirmed, the message is a PreKey message, and it would install a session (the verdict of 11.8 is not "NotReplacing": a retransmission of an initiation that was already processed installs nothing). A missing or wrong tag changes nothing and is reported like a held replacement (`SessionReplacement`, `PIZZINI_ERR_SESSION_REPLACEMENT`), whatever the served-bundle window says. The tag is checked in addition to 11.8, never instead of it: a valid tag without a window or an acceptance is held too, so a removed device that holds `K_pair` gets no more than before. This holds also for a PreKey message from a new device of the contact (verdict NoSession): without the tag it is refused.

**Bundle tag.** A bundle served to a contact that holds the key carries, after the device proof, `u16 32 || HMAC(K_pair, "pizzini.bundle-auth.v1" || bundle)` (the bundle without proof and tag; a bundle with the tag always carries the proof too). A requester that holds the key and has had the contact's confirmation refuses a bundle from it without a valid tag before anything changes (`initiate_session` fails, `PIZZINI_ERR_PAIR_AUTH` (-12), UniFFI `PizziniError::PairAuth`). The length of a decoy follows (`bundle_length_for`): 1867, 1933 with the proof, 1967 with the tag, the same as a real answer to that requester.

**Linked devices.** The key is per account pair and every device of an account derives it from the same pair root. A new device gets root and contributions in its provisioning and authenticates its first sessions with every contact from the first envelope. A device linked before the root existed (an older app made the link) receives the root from the primary in a type 4 record on the first three envelopes per process, which the primary sends to every other device of its own account; it adopts the root only from device 1 and only if it has none. Until it has the root it sends no contribution and no tag, and a contact that requires the key holds its first session (below). A removed device keeps the root and the contributions (it keeps the identity key too); the device proof remains the guard against it.

**Backup, transfer, restore.** The pair state is part of the libsignal store blob and therefore of the `device_store` table of every snapshot kind. A restore from a backup made after the key existed brings the key with it: the restored device drops its sessions (21.4), asks for a bundle (the contact serves it with the tag and opens its window), and its PreKey message carries the tag, so the contact accepts it without any prompt. A backup made before the key existed has no key: the contact, which holds it, holds the refresh and the user is sent to the QR scan (below). Simultaneous refreshes need nothing special: each side's PreKey message carries a tag and each side verifies the other's.

**Re-pairing in person (a contact that lost the key).** A contact that reinstalled with the identity restored but no backup, or restored an old backup, has no key (or a different root and so a different contribution). Its PreKey message has no tag and is held, a bundle it serves has no tag and is refused, and a different contribution is ignored. The held session is **not** offered for "accept": a thief of the identity key passes the safety number check. A scan of the contact's ordinary QR card does not help either, and this is the part the design had wrong in its first form: **the card and the safety number are the same for the real contact and for someone who holds its identity key, so a scan proves who stands in front of the user and says nothing about who made a held PreKey message.** Adopting the held session after a scan could adopt the attacker's. The step in person therefore carries a fresh secret that the attacker cannot know:
1. **Pairing code.** One phone shows a code, the other scans it. Text: `pizzini-repair1:<64 hex secret>:<contact card>`. The secret is 32 random bytes made when the code is shown (`new_repair_offer`), valid ten minutes, at most four at a time, not persisted. Either person may show and either may scan; the flow is the same, only who shows decides whose store holds the offer.
2. **Scanner** (`accept_repair_secret`): `K' = HKDF-SHA-256(ikm = secret, info = "pizzini.pair-repair.v1" || id_lo || id_hi)` replaces whatever pair state it had for that contact and counts as confirmed (a person stood in front of it). Everything the host held from that contact (frames, refused bundles) is **dropped, not replayed**. The scanner then starts a session refresh (not held back by the refresh budget): bundle request, bundle, PreKey message carrying the initiation tag under `K'`.
3. **Shower** answers the bundle request without the 6 hour cooldown while its code is live, and serves a bundle with a second tag, `HMAC(K', label || bundle)`, under the key of its newest live secret and the requester's identity (a requester accepts a bundle if any tag verifies under its key; every contact gets the second tag while a code shows, so no one can tell who scanned; the decoy length follows). When the scanner's PreKey message arrives, it is accepted if its tag verifies under the key a live secret makes with the sender (the receiver also tries them when it requires tags from that contact). The shower then adopts `K'`, spends the secret, marks the contact confirmed, and drops what it held from it. A PreKey message from someone who did not see the code carries no valid tag and stays held.
4. **Late frames.** Untagged PreKey messages the contact sent before the scan may still arrive: for ten minutes after a pairing they are dropped quietly, no banner, no row.
5. **All devices.** A device that holds a repair key for a contact is "dirty" until it has passed it on: it attaches `u8 type 5 || u16 len || u8 version(1) || [33] contact || [32] K'` to its first 8 envelopes per process to each of its own other devices; a device adopts it only from its own account (a sibling envelope, which passed the device gate) and then passes it on in turn. So after the iPhone pairs again, a linked Mac or tablet gets `K'` through the sibling channel, and the contact's other devices get it from the contact's device that scanned or showed. A device without the key holds its sessions with that contact like any other until it arrives.
6. **Platforms.** A phone shows and scans (`QRScannerView`, camera). The Mac app has no camera in the app: it shows its code, the contact's phone scans it, which is the whole flow; a Mac that is a linked device of an iPhone gets the key from the iPhone as in 5. Android shows (dialog with the QR code) and scans (camera dialog, or the camera of the add contact screen, which recognises a pairing code). A pasted pairing code is accepted by no screen: nothing says the person is present.
Deleting a contact forgets its state.

**Open limits.** (1) First contact (TOFU) is not protected: the key exists only after the first envelopes. (2) A relationship is unprotected until both sides run an app with the pair key and have exchanged envelopes; a downgrade before that moment is the situation of 11.8. (3) A contact whose backup predates the key, or who reinstalls without a backup, needs one pairing in person (a code shown and scanned). (4) A removed linked device keeps `K_pair` (see above). (5) A classical break also breaks the device keys in the lists, so toward a contact that holds a list the device proof is no stronger than the identity key; the pair key does not change that for contacts the attacker has never been a device of, but it does close the case the proof cannot: contacts without a list.

### 11.11 Post-quantum identity (`Q_id`)

**What it is for.** Phase 0 (11.8) and the pair key (11.10) protect a relationship that existed before an attacker became active. They cannot protect a first contact, and everything they do rests on Curve25519 signatures and key agreement staying hard: someone who holds a contact's classical identity key (a break of Curve25519, or a removed device) and its relay route can serve a victim a bundle in the contact's name. Every account therefore also has a post-quantum identity `Q_id`, an ML-DSA-65 key (11.11 uses FIPS 204 with a context string per use and hedged signing, see `crypto-core/src/pq.rs`). Its fingerprint `F` rides in the contact card, the scanner pins it, and from then on a bundle and the first message of every session from that contact must be signed under the key `F` names. An attacker who broke Curve25519 but does not hold `Q_id` can neither serve a bundle nor open a session toward anyone who pinned `F`. Review of the first design (2026-12-03), and what changed from it, is at the end of this section.

**The key.** `Q_id` is a 32 byte seed (FIPS 204 `xi`, the same value CryptoKit calls `seedRepresentation`); the 4,032 byte signing key is derived whenever it is needed and wiped. It lives in the store snapshot (optional trailer, marker `2`, after the pair state), so it travels exactly where the identity key travels: in the provisioning of a linked device (`share_pair_state_with`), in backups and in transfers (an export carries it, and the pins), and, for a device linked before the key existed, from the primary in a tail record type 8 (`u8 version(1) || [32] seed || u64 created_at`, the first three envelopes per process and device, accepted only from device 1 of our own account and only if the device has none). Only the primary makes it (`generate_pq_identity`, called from `ensure_own_device_list` on every host), and loading a store NEVER makes one: a restored backup written before the key has none, and a silently made new key would lock the account out of every contact that pinned the old one (same rule as the list key, 11.9). A reinstall with the identity key only makes a new `Q_id`: contacts that pinned the old fingerprint refuse it until the card is scanned again in person (below).

**Certificate and fingerprint.** `C = u8 version(1) || [33] identity || [1952] Q_id public key || u64 created_at (ms)`, 1,994 bytes, followed by `u16 64 || XEd25519 under the identity key over "pizzini.pq-cert.v1" || C` and `u16 3309 || ML-DSA-65 under Q_id over C, context "pizzini.pq.cert.v1"` (proof of possession), 5,371 bytes in all. `F = SHA-256("pizzini.pq-id-fp.v1" || C)`, the full 32 bytes; it does not depend on the signatures. The classical half binds nothing under a Curve25519 break (the attacker can bind the victim's classical key to its own `Q_id`): the binding is exactly as good as the pin.

**What is signed.** (1) A bundle: `Q_id` signs `F || bundle` where `bundle` is the base bundle exactly as `publish_bundle` made it (5.1: signed pre-key, ML-KEM-1024 pre-key and its XEd25519 signature, identity key, delivery verify key), context `pizzini.pq.bundle.v1`. It is carried as the PQ trailer: `u8 version(1) || u32 5371 || C || u16 3309 || signature`, then `u32 block length || "pqb1"`, last of all. (2) The first PreKey message of a session: `Q_id` signs `F || init_tag_input` (the phase 1 input: both identities and devices, the pre-key ids, the base key, SHA-256 of the KEM ciphertext, 11.10), context `pizzini.pq.init.v1`. It is a REQUIRED tail record (type 7) like the initiation tag: `u8 version(1) || u8 flags (bit 0: certificate follows) || u16 3309 || signature [|| u32 5371 || C]`. Every message of a session the peer has not answered is a PreKey message and carries it. The certificate is included unless this process already served the contact a bundle with ours.

**Pin and state (downgrade resistance by state).** Per contact the store keeps `F` (from a card, or the first valid certificate seen: trust on first use), the verified `Q_id` public key, `seen` (a valid certificate was presented once), `capable` (the contact announced it understands this) and `delivered`. A contact is **required** once `F` is pinned or `seen`: its bundles and its PreKey messages that install a session must carry a valid proof, and no flag on the wire, no missing field and no old app's behaviour can clear that. Only an explicit act clears it: scanning a card again (replaces `F`), or deleting the contact (`pq_reset`; dropping sessions, as a restore does, keeps it). A contact that never announced anything is not required to prove anything and is served the plain bundle: older apps interoperate exactly as before, protected by 11.8 and 11.10 only. The announcement is tail record 6 (`capable`), sent in the first 16 envelopes per process and contact until the contact announced itself, or `?q=` in its card, or a valid certificate. Nothing is ever added to a bundle for a requester that did not announce it (an older app would reject the bundle), and the capability does not make anything required.

**Receiver rules.** `initiate_session` (`pq_check_bundle`): a bundle with a block must verify (certificate for that identity, matching the pinned `F` and the verified key, signature over `F || bundle`); a required contact's bundle without a valid block is refused with `PIZZINI_ERR_PQ_AUTH` (-13, `PizziniError::PqAuth`) before anything changes, whatever else it carries. The certificate is committed only after libsignal accepted the bundle. `seal_receive` (`init_required`, `init_proofs_valid`): for a PreKey message that would install a session (the verdict of 11.8 is not "NotReplacing") from a required contact the ratchet step is taken on a copy of the stores and kept only if the proof verifies under the pinned key or under the certificate the record carries (which must match `F`); otherwise nothing changes and the frame is held (`SessionReplacement`), whatever the served-bundle window says. It is checked IN ADDITION to 11.8 and the pair tag, never instead of them. A held frame of a required contact is never offered for "accept": the app sends the user to scan the contact's card (`needs_pair_again`, extended to required contacts). A proof from a contact that is not required, with a valid certificate, pins it on first use.

**Re-pairing in person (a contact whose `Q_id` changed).** A contact that reinstalled with the identity key only has a new `Q_id`, so everything it sends is refused by someone who pinned the old fingerprint. The way back is the pairing code of 11.10, which now carries the card with `?q=`: whoever SCANS a code pins the fingerprint in it (`pair_again_with_code`); whoever SHOWS a code accepts the new key of the person who scanned it: a PreKey message whose initiation tag verifies under the key the live code's secret yields (the secret only the person in front of the screen knows) and whose proof record carries a certificate that verifies for that identity and signs this very initiation replaces the pin (`pq_repair_proof`, in `adopt_repair_offer`, before the code is spent). Someone who holds the identity key but did not see the code gets nothing from a live code (measured, `pairing_in_person_with_a_code_replaces_the_pin...`).

**Delivery of `C` inside a session.** A contact that announced itself, and was not sent the certificate yet, gets inner kind `0x17` (exactly 5,371 bytes) once, from device 1 (`pq_certificate_for_delivery`, persisted `delivered`). The receiver pins it on first use or checks it against `F` (`accept_pq_certificate`); a different certificate than the one held is refused (`PqAuthRefused`). This is what pins a contact whose card had no `?q=`; the pin is protected by 11.10, not by anything better.

**Mixed first contact.** A scans a card with `?q=` of B; B scanned a card of A without it (A's profile switch). B pinned `F_A` and refuses a plain bundle from A; A served B before it knew B announced itself. Fixed in the messenger (`reserve_bundle_after_pq_announce`): once A's session with B exists, which carries B's certificate, A answers B's request again, with the proof and without the 6 hour cooldown. Measured: `a_first_contact_where_only_one_side_scanned_a_card...`.

**Sizes and limits** (checked): relay frame cap 1 MiB (`relay/src/main.rs`, `MAX_FRAME_BYTES`); BUNDLE_RESPONSE carries the bundle unframed (10,628 bytes for a first answer to a card contact, at most 10,696 with every tag; 1,867 to an older app); SEND carries sealed envelopes of 4,096, 16,384 bytes and up, buckets as 6.2, so the first message of a session is in the 4,096 bucket at least and in the 16,384 bucket with the certificate; the relay queue (100 frames per peer, 16,384 frames, 64 MiB) is not affected; `u16` tail lengths hold 8,688. Swift `readBlob` retries a too small buffer, and `RelayClient.maxFrameBytes` is 1 MiB. **The relay needs no change**: bundles and sealed envelopes are opaque to it. Decoy: 5.4. Padding: the initiation proof is a REQUIRED tail record, so the bucket grows (3,313 bytes: from 256 to 4,096; with the certificate 16,384).

**Backup, transfer, linking.** The seed and every pin are in the store blob of every kind (export included); a restore from a backup made after the key existed has the same `F`, so contacts accept it without a prompt (measured, `d1_...`); a backup made before has none, and the restore flow offers `blob_lacks_pq_identity` (the host decides, as for the list key); a linked device holds the same `Q_id` (provisioning) and its sessions carry valid proofs (measured, `d2_...`). A removed device keeps `Q_id` (it holds everything the account holds): the device proof (11.9) remains the guard against it, and since phase 3 the `Q_dev` of 11.12 is what ends its signatures on group objects and on first messages.

**Review of the first design, and what was changed.** (1) `Q_dev` (a per device key, proof of bundle and initiation, Secure Enclave `SecureEnclave.MLDSA65` on iOS and macOS 26 and later) is NOT in phase 2. Without a post-quantum device list every device holds `Q_id`, so a `Q_dev` signature is verifiable only through a certificate that `Q_id` signs, and a removed device keeps a valid one: it adds about 8.5 KB per bundle and 3.3 KB per first message and no protection until phase 3 binds `Q_dev` in the list. The wire leaves room (`version` byte in the block, the record and the certificate). On the platform question: CryptoKit offers `MLDSA65.PrivateKey(seedRepresentation:publicKey:)` with `signature(for:context:)` and `PublicKey.isValidSignature(_:for:context:)`, and `SecureEnclave.MLDSA65.PrivateKey` with `dataRepresentation`, no seed export and signing only, all iOS and macOS 26 (SDK 27.2 `CryptoKit.swiftinterface`): an enclave key cannot be `Q_id` (every device must hold it) and is right for `Q_dev`; the app targets iOS 18 and macOS 15, so the shared code is in Rust and CryptoKit is only a cross-check. (2) The first design said the bundle signature covers the bundle; it now also covers `F`, so a signature names the key it belongs to. (3) The first design carried the certificate only in the bundle; a PreKey message that arrives before the receiver ever fetched the sender's bundle (mutual first contact is two independent exchanges) could not be verified. The initiation proof therefore carries the certificate when the sender did not serve the contact one. (4) The first design delivered `C` to existing contacts by a tail record; 5.4 KB does not fit a bucket without growing it, so it is an inner message (0x17). (5) A decoy must be as long as the first answer to a card contact, or a relay tells a contact from a stranger by size alone (it could already, by 66 and 34 bytes). (6) A required contact refuses a plain bundle, so a mixed first contact deadlocked until the 6 hour cooldown ended; fixed as above. (7) The first design did not say what a restore without `Q_id` does; it never makes one silently, and the contact needs the card again.

**Open limits.** (1) First contact without a card (`?q=` absent) is trust on first use of the first certificate seen. (2) A relationship is unprotected until both sides run an app with this and have exchanged an envelope or a card. (3) A reinstall without a backup, or a backup older than the key, needs the card scanned again in person. (4) A removed linked device keeps `Q_id`. (5) A lattice break of ML-DSA is out of scope: the classical signature stays next to it everywhere, both must verify. (6) Device lists and groups are covered since 11.12 and 13.10 (phase 3), and the relay link since 7.14 (phase 4). What remains there: the relay pins `F` at the first v5 HELLO (trust on first use) and the pin lapses after 7 days (7.14.5); plain connections are still accepted by the relays and by builds without the pinned key lists (7.14.6, 7.14.10); the relay still sees the peer id (20 item 25).

### 11.12 Post-quantum device lists, device keys and group signatures (`Q_list`, `Q_dev`)

**What it is for.** Phase 2 (11.11) makes a first contact, a bundle and a new session depend on `Q_id`. Two things stay classical after it, and both fall with Curve25519: the **device list** (11.9) and the **group operations** (13). A list is signed by the identity key and the list key, so whoever recovers both can add a device to an account, or leave a victim's linked devices out of a list so that they erase themselves (rule (7) of 11.9). A group operation is signed by the identity key alone, so a removed or stolen device, which holds the identity key and `Q_id` (every device does), can sign an admin operation (13.9, "Limit"). This section closes both for every relationship whose parties show post-quantum material, without a relay change: nothing here touches the relay, its list store or the 381 byte limit of HELLO v4.

**The keys.**

| Key | Holder | Persisted | Signs |
|---|---|---|---|
| `Q_list` (ML-DSA-65) | device 1 only | store snapshot, backup, transfer; never a provisioning (like the list key) | the attestation of a device list |
| `Q_dev` (ML-DSA-65) | one device | on iOS and macOS 26 and later in the Secure Enclave (`SecureEnclave.MLDSA65`, an opaque handle in the Keychain, never exported); elsewhere a 32 byte seed in the device's store, left out of a backup, a transfer and a provisioning (`serialize_export`), like the device key | the device proof of a first PreKey message, the co-signature of a group operation or bootstrap, the registration of a linked device |

`Q_list` is made by the primary next to the list key (`generate_pq_list_key`, from `ensure_own_device_list`) and never by loading a store: a backup that predates it makes `blob_lacks_pq_identity` true and the restore flow asks, as for `Q_id`, because a silently made new `Q_list` would lock the account out of every contact that pinned the old one. `Q_dev` is made with the store and again whenever a store is loaded without one (a restored or transferred device is a new device). A host with a hardware key registers it with `set_pq_device_signer(public key, callback)`; the core asks for signatures and never sees the key, and the registration is not persisted (the host repeats it after every load). If the key is replaced (a new device, a failed enclave), the attestation below changes and the primary signs a new one.

**Stored.** An optional trailer of the store snapshot, marker `3`, after the post-quantum trailer of 11.11: `u8 flags (bit 0 Q_list seed, bit 1 Q_dev seed)`, the 32 byte seeds (and `u64` creation time of `Q_list`), `u32` registered linked devices (`u8 id || [1952] public key`), `u32` attestations (`u16 identity || [1952] Q_list public key || u32 counter || u8 n || n x (id || [32] hash) || [32] SHA-256 of the attested list`). The `Q_dev` seed is left out of an export (backup, transfer, provisioning). A store without the trailer loads as before (an older snapshot); `PqPeer` gains one flag bit (support announced).

**The attestation (inner kind `0x18`).** The classical list stays what it was; its attestation is a second object that carries the classical list inside, so the two always arrive and are checked together (no ordering problem between two envelopes) and never pass through the relay's list store:

```
object  = u8 version(1) || u16 len || list (the signed classical list of 11.9, byte for byte)
          || u8 n || n x (u8 device_id || [32] H(Q_dev public key))
          || [1952] Q_list public key || u16 3309 lc_sig || u16 3309 att_sig
H(pk)   = SHA-256("pizzini.pq-dev-hash.v1" || pk)            all zero: the device has no Q_dev (an older app)
lc_sig  = ML-DSA-65 by Q_id, context "pizzini.pq.listkey.v1", over F || identity || Q_list public key
att_sig = ML-DSA-65 by Q_list, context "pizzini.pq.list.v1", over F || identity || SHA-256(list) || n || n x (id || H)
```

`F` is the fingerprint of the account's `Q_id` certificate (11.11), so both signatures name the key they belong to. 8,824 bytes for one device, 8,899 for two, at most about 9.1 KB: an envelope in the 16,384 byte bucket. The device ids of the object are exactly the ids of the list inside. The counter is the list's counter: when only the set of `Q_dev` keys changes (a linked device registered), the primary signs a new classical list with the next counter and a new attestation, so every host's "once per list counter" bookkeeping stays as it is.

**Binding, pin, state.** `lc_sig` ties `Q_list` to the account through `Q_id`, which a contact pinned from the card (`?q=`) or on first use (11.11): whoever pinned `F` before an attacker was active has pinned `Q_list` too, and an attacker who broke Curve25519 but does not hold `Q_id` cannot present a `Q_list` that binds. The first attestation that verifies **pins** `Q_list` for that account (trust on first use of `Q_id`); a later object under another `Q_list` is refused. Downgrade resistance is state, as in 11.11: from the first verified attestation the account is **required**, and a classical list of it is adopted only together with an attestation (a classical list alone, or attached inside an envelope, is ignored without a trace, so a contact does not see a system row for the classical copy the genuine owner sends next to the attestation). A missing certificate does not clear anything; it keeps the object until the certificate is known (`take_pending_pq_list`). Device 1 with a saved own-list pin requires remote own-list updates to prove the same binding. The exact list it authored locally is eligible for local adoption while it still holds the pinned key. At the same counter, an attestation can fill missing device hashes for the same list. Replacing or dropping an already authenticated device hash requires a newer counter. Linked devices pin the attestation of their own account from the provisioning (`share_pq_lists_with`) and require it from then on, which is what makes "a forged list leaves a linked device out, so it erases itself" fail.

**Receiver rules** (`stage_pq_device_list`, then `apply_device_list`), in this order: the owner is a contact (or, on a linked device, our own account) and its `Q_id` certificate is known; `lc_sig` verifies under the pinned `Q_id`; `Q_list` equals the pinned one; `att_sig` verifies; the classical list verifies with all the rules of 11.9 (identity signature, list signature, list key pin, counter not more than two days ahead); the attested devices are exactly the listed ones; the list is not older than the attestation held (an equal counter must be the same list). If the list is the one already held (a `Q_dev` changed, nothing else) the attestation is committed at once; otherwise it is held in memory until the host's ordinary list handling adopts the list inside, which pins and commits it (`apply_device_list` consults it). Everything the host did with a classical list (the checks of the envelope's device, the removal of a device, the system rows) therefore stays the host's, unchanged.

**Distribution.** Device 1 sends the object to a contact only after it showed it understands it, and once per list counter: every contact device announces it with **tail record 9** (`u8 version(1)`) on its first 16 envelopes per process and peer, independent of what the peer announced (a peer learns about us from what we send); an app of phase 2 skips the unknown record by length, and an object is never sent to it (an older app would show an unknown message type). The object goes out wherever a classical list goes (each list change, a contact that announced itself, a delivery-token chain installed), to each contact's device 1 and, with the classical list, to every device of the account old and new: **a removed device receives the attested list too**, because a linked device that pinned the account requires one, and the object is how it learns it must erase itself. It travels after the certificate (`0x17`) when both are due.

**Device proof on a first PreKey message (tail record 10).** For a device the attestation names with a nonzero hash, a PreKey message that would install a session must carry `u8 version(1) || u16 1952 Q_dev public key || u16 3309 signature`: ML-DSA-65 under `Q_dev`, context `pizzini.pq.devinit.v1`, over the same input as the initiation proof of 11.11 (`F` of the sender, both identities and devices, the pre-key ids, the base key, SHA-256 of the KEM ciphertext). `H(public key)` must equal the attested hash. It is required **in addition to** the pair tag, the `Q_id` proof and the classical device proof, never instead of them; a message without it is held like any refused replacement. A device listed with the zero hash (an older app linked to a newer primary) is held to the classical proof only. A removed device holds the identity key and `Q_id` but no `Q_dev` of a listed device, so under a break of Curve25519 it still cannot open a session as one.

**Registration of a linked device's `Q_dev` (tail record 11).** The linked device sends `u8 version(1) || u16 1952 public key || u16 3309 signature` (ML-DSA-65 under that key, context `pizzini.pq.devreg.v1`, over `identity || device id || public key`: proof of possession) to device 1 on its first four envelopes per process while its own attestation does not name its key. It is a required record (the bucket grows). Device 1 takes it only from a listed device of its own account, through the device gate, and then signs a new list and a new attestation (`own_pq_attestation_stale`, the host publishes on its next upkeep). Until then the device is attested with the zero hash. Linking needs no change: the new device receives the pins in its provisioning and registers afterwards.

**A restored or transferred primary (tail record 12).** Its device key and `Q_dev` are new, the contacts hold the old ones, and its first PreKey message would be held until an attestation arrives that needs the session that message opens. Device 1 therefore attaches its newest attestation to a PreKey message as **record 12** (the object, a required record: the bucket grows to 65,536 bytes) when the receiver announced support and this process has not handed the object to the host for it. The receiver verifies and adopts it **before** it checks the proof of the same message (`adopt_attached_pq_object`, on the stores' copy path of 11.8). The restore flow of 11.9 is otherwise unchanged: the restored primary publishes its new key into a newer list first, and now into a newer attestation.

**Compatibility, stated precisely.**

- An app of phase 2 (or older) sees nothing new: it is never sent `0x18`, tail records 9 to 12 are skipped by length, and it requires nothing of a phase 3 app. A phase 3 app takes its classical lists as before, requires no attestation of an account that never showed one, and puts it in version 2 groups only (13.10).
- A phase 3 device linked to a phase 2 primary has no `Q_dev` in the attestation and registers nowhere; contacts hold it to the classical proof.
- A phase 2 device linked to a phase 3 primary is attested with the zero hash. Its contacts do not demand a `Q_dev` proof from it, so it is protected classically only. It never pins an attestation (it does not understand `0x18`), so it keeps taking classical lists, including the one that removes it.
- A contact that already pinned an attestation and loses `Q_list` on the other side (a restore that made a new one) refuses every list of the account until the card is scanned again: the same consequence as a new list key (11.9), and the same host prompt.

**Sizes.** Attestation 8.8 to 9.1 KB (a 16,384 byte envelope). The PQ block of a group object 8,576 bytes (13.10). A first PreKey message to a contact that holds our attestation: 35 (pair tag) + 3,316 (11.11 proof) + 5,269 (record 10) bytes, plus the certificate of 11.11 (5,375) when due: the 16,384 byte bucket; with record 12 the 65,536 byte bucket.

**Open limits.** (1) A contact that has not announced support, or that never saw an attestation, is on 11.9 alone. (2) The first attestation of an account whose `Q_id` was not pinned from a card is trust on first use of that certificate. (3) A removed device keeps `Q_id`; against a classical break of Curve25519 it is stopped from signing group objects and from opening sessions as a listed device by `Q_dev`; it can still sign a bundle's `Q_id` half (bundles carry no `Q_dev` proof: a removed device that also takes over the relay route of device 1 can serve a bundle). (4) A restored primary with a saved own-list pin only adopts a newer remote list authenticated under the saved `Q_list`. It can still publish its own locally signed list. A backup from before the pin retains the classical restore window. A sibling that sends only a classical list cannot advance a pinned restore, so the primary may fall back to republishing its backed-up device state after the existing wait. (5) A group object or attestation that arrives before the certificate or attestation of its operator is dropped (a group object) or kept (an attestation); a member that missed a group operation is healed by the next admin snapshot. (6) A lattice break of ML-DSA is out of scope: the classical signature stays next to every post-quantum one, both must verify.

**Not reviewed away, checked:** an attestation for one list cannot be moved to another (the signature covers the list's digest, the devices, `F` and the identity), nor to another account (identity and `F`); the registration cannot be replayed for another device id (device id and public key are signed); a record 10 proof cannot be moved to another session (it signs the initiation facts), nor made by a device whose attested hash differs.

## 12. Attachments

An attachment is a sequence of independent sealed messages of kind `0x05` (1:1) or `0x0A` (group). There is no separate attachment encryption layer, no attachment key and no blob store: confidentiality and authentication are those of the sealed pairwise messages (or the sender-key messages) carrying each chunk (`pizzini/pizzini/ChatStore.swift:2870-2895 (shipPreparedAttachment)`). The only integrity check on the assembled file is that the chunk sizes add up to `total_size` (12.3); there is no hash of the file. The Rust implementation is `client-core/src/attachment.rs`, replayed against `client-core/tests/vectors/client_attachments.json`.

### 12.1 `FileChunkEnvelope` wire layout

```
[16] attachment_id         (random)
u64  total_size            (full assembled length in bytes)
u32  chunk_index           (0-based)
u32  chunk_count           (sender-asserted)
u16  mime_len     ; mime            (UTF-8, informational)
u16  filename_len ; filename        (UTF-8, sanitized by the sender)
...  chunk_bytes           (rest)
```

(`pizzini/pizzini/Attachments/FileChunkEnvelope.swift:5-18 (FileChunkEnvelope)`, `pizzini/pizzini/Attachments/FileChunkEnvelope.swift:155-173 (decode)`.) For 1:1 this body follows the kind byte `0x05`. For groups it is the plaintext passed to `group_encrypt` and has NO kind byte (`pizzini/pizzini/ChatStoreGroups.swift:1076-1093 (shipPreparedGroupAttachment)`, `pizzini/pizzini/Attachments/FileChunkEnvelope.swift:5-8 (FileChunkEnvelope)`).

Decoder requirements (`pizzini/pizzini/Attachments/FileChunkEnvelope.swift:181-208 (Cursor)`), checked in this order, the first failure is the error:

1. The fixed header (`attachment_id`, `total_size`, `chunk_index`, `chunk_count`, 32 bytes) must be complete.
2. `chunk_count` in `1..=1024`.
3. `total_size <= 1024 * 65536` (64 MiB).
4. `chunk_index < chunk_count`.
5. `mime_len <= 256` (checked before the MIME bytes are read, so an oversized length is reported as oversized even when the data is also short), then the MIME bytes must be present.
6. `filename_len <= 1024` (same), then the filename bytes must be present.
7. `len(chunk_bytes) <= 65536`; the rest of the buffer is the chunk, which may be empty.

- Invalid UTF-8 in mime or filename decodes to the empty string. Valid UTF-8 keeps its content except that one leading byte order mark (`EF BB BF`) is dropped, a Foundation behavior of `String(data:encoding:.utf8)` that a second implementation has to repeat.
- The decoder does not check `chunk_bytes` against `total_size` and does not look at the characters of the file name; both are the receiver's job (12.3).

### 12.2 Sender behavior

- Chunk size: 65,536 bytes of file content per chunk; the last chunk may be shorter; at least one chunk (`pizzini/pizzini/Attachments/FileChunkEnvelope.swift:44 (maxChunkPlaintextBytes)`, `:122-148 (encode)`, `pizzini/pizzini/ChatStore.swift:2921-2938 (shipPreparedAttachment)`). An empty file is one empty chunk. A file that needs more than 1024 chunks (more than 64 MiB) is refused at send (`ChatStore.swift:2924 (shipPreparedAttachment)`); the chunk count is `ceil(size / 65536)`, never zero.
- `attachment_id` is 16 random bytes (`pizzini/pizzini/ChatStore.swift:2912-2916 (shipPreparedAttachment)`). Every chunk of the transfer carries the same `attachment_id`, `total_size`, `chunk_count`, mime and filename.
- The reference client strips metadata (EXIF and similar) from the file before chunking (`pizzini/pizzini/Attachments/MetadataStripper.swift`), sanitizes the file name (maximum 255 bytes, `pizzini/pizzini/Attachments/FilenameSanitizer.swift:14 (maxLength)`; the rules are in 12.5), and refuses to send `.mobileconfig`, `.shortcut` and `.svg` (`pizzini/pizzini/ChatStore.swift:2871 (shipPreparedAttachment)`, `pizzini/pizzini/Attachments/AttachmentTier.swift:68 (isBlockedAtSend)`). These are sender policies, not wire rules.
- A caption is NOT transmitted: the receiver creates an attachment row with empty text (`pizzini/pizzini/ChatStore.swift:5334 (handleFileChunkPayload)`).
- Every chunk is one sealed SEND with its own `message_id` and one delivery token (a 10 MB file uses about 160 tokens). The client refuses to start a transfer unless the chain has at least as many tokens left as chunks (`pizzini/pizzini/ChatStore.swift:2849 (shipPreparedAttachment)`).
- Because each chunk plaintext exceeds 65,536 bytes once headers and the kind byte are included, it is padded into the 262,144 byte bucket (6.2); a sealed chunk is roughly 262 KB on the wire, below the 1 MiB frame limit (`crypto-core/src/store.rs:175 (PADDING_BUCKETS)`).

### 12.3 Receiver behavior (reference client, partly enforced and partly local policy)

(`pizzini/pizzini/Attachments/AttachmentReassembler.swift:186-367 (feed)`.) Checks run in this order and the first one that fails drops the chunk (the message is still acknowledged):

- State key: `sender_identity || attachment_id`, so a chunk from a different sender with the same `attachment_id` is a separate transfer: it never adds to, overwrites or erases another sender's transfer (the same holds for the stored files, 12.4). 1:1 chats, groups and sibling devices use three separate reassemblers (`pizzini/pizzini/ChatStore.swift:482-496 (reassembler)`), so the same sender and id never meet across them.
- Finished transfers are remembered for 24 hours (the memory is reaped when the next chunk arrives); any chunk for that key within the 24 hours is rejected as a duplicate. At exactly 24 hours the memory is gone and the id can be opened again.
- A first chunk creates the transfer, but only if the sender has fewer than 32 open transfers (else the chunk is dropped). If that first chunk is then rejected by one of the later checks, no transfer is left behind.
- Every later chunk MUST carry identical `total_size`, `chunk_count`, `filename` and `mime` (the filename as sent, before sanitizing); any difference rejects that chunk. A `chunk_index` not below `chunk_count` is rejected the same way.
- Duplicate chunk indices are rejected, whatever their bytes.
- A chunk longer than `total_size` is rejected. Chunk sizes are otherwise free: they need not be 65,536 bytes, only add up.
- 256 MiB of incomplete data across all senders: a chunk that would push the stored bytes of all open transfers past 256 MiB (equal is allowed) is dropped; once the stored bytes already equal the budget even an empty chunk is dropped. Finished and discarded transfers free their bytes.
- Assembly happens when `chunk_count` distinct chunks have arrived, in index order. If the chunk sizes do not add up to exactly `total_size` the whole transfer is dropped (the sender can start over with the same id); otherwise it completes.
- An incomplete transfer expires 24 hours after its FIRST chunk (later chunks do not extend it). Expiry is a listing, not an automatic action: the app asks which transfers are past it (strictly more than 24 hours) and discards them (every 30 seconds, `pizzini/pizzini/ChatStore.swift:5558 (runRetryWalk)`); until it does, the transfer still accepts chunks and can complete. Discarding does not forget a finished transfer.
- The receiver re-sanitizes the file name (12.5) and classifies the file type locally from its extension (12.6).

For group attachments the receiver applies the same sender-key membership and distribution-id gates as for group chat (13.6) (`pizzini/pizzini/ChatStoreGroups.swift:1237-1363 (handleGroupFileChunk)`). The app also remembers the group id of a transfer under `sender || attachment_id` on its first chunk; a later chunk with another group id discards the partial transfer and is dropped.

### 12.4 Voice notes

A voice note is an ordinary attachment (12.1) with the MIME `audio/opus` and the file name `voice-note.caf`: Opus in a Core Audio Format container, 16 kHz mono, about 24 kbit/s, at most 5 minutes (about 0.9 MB). There is no separate kind. The sender keeps only the CAF chunks `desc`, `chan`, `kuki`, `pakt` and `data` (every other chunk, for example `info`, `uuid` or `free`, is dropped before chunking). The receiver reads the duration from the `desc` and `pakt` chunks with a bounds-checked parser and decodes nothing until the user taps play; it plays only a file whose header says Opus, one or two channels and a duration of at most 305 seconds, and whose `data` chunk is at most `ceil(duration) * 8000 + 16384` bytes (64 kbit/s, more than twice what the recorder produces; a header that describes a short note in front of a large payload is never handed to the decoder). The sender refuses to send a CAF that does not parse (it cannot know what metadata it carries). Playback in Pizzini follows the attachment preview setting: a voice note received from a peer is read and decoded in-process only with "Inline thumbnail"; with "Off" it is a plain file (save to Files) and with "QuickLook" it opens in Apple's previewer. A note the user recorded is always playable.

Recording: press and hold. A recording that reaches 5 minutes, or that cannot be handed to the sender (no relay, no session), is kept as a draft in the temporary folder and sent only by an explicit tap; it is discarded when the chat is left, on background, on a cancelled touch or on the duress wipe, and leftover temporary recordings are deleted at launch.

Storage of attachment files: an inbound file is stored under `attachments/incoming/<h>/<name>` with `h` the first 16 bytes of SHA-256("pizzini.attachment-dir.v1" || len || chat kind and authenticated sender || attachment_id) in hex, so two senders that choose the same `attachment_id` never share a directory. On iOS and macOS these files are plain files outside the SQLCipher database: they are not encrypted with the database key, iOS creates them with file protection class `completeUntilFirstUserAuthentication` and excludes the directory from device backups (`pizzini/pizzini/Attachments/AttachmentSandbox.swift:40-79 (root)`), and the chunk files of a transfer still arriving sit next to them (`pizzini/pizzini/Attachments/AttachmentReassembler.swift:159-325 (feed)`). The wipe erases the database key first and deletes the directory afterwards as a separate file deletion (`pizzini/pizzini/Storage.swift:549-640 (eraseAndReinitialize)`), so the key erase does not cover them. Android seals each attachment file with AES-GCM under the master key instead (docs/ANDROID-APP.md, Persistence). Erasing (delete for everyone or for me) removes the single file the row's recorded path names, and only if no other row of any chat points at it; the wire `attachment_id` is never used to find files. Rows written before this change keep their old path `incoming/<attachment_id hex>/<name>`. Nothing else about voice notes is on the wire: they are replied to, reacted to and deleted for everyone by `attachment_id` (11.7).

### 12.5 File name sanitizer

Sender and receiver both run it (`pizzini/pizzini/Attachments/FilenameSanitizer.swift`; the receiver on the name claimed in the first chunk, so the wire name is untrusted). One pass: Unicode NFC; drop U+202A..U+202E and U+2066..U+2069 (bidi controls), `/`, `\`, U+0000, every scalar below U+0020 and U+007F (other scalars, including C1 controls, U+200B, U+2028, U+FEFF and the Unicode forms of slash and dot, stay); strip leading `.` scalars; trim Unicode space separators (Zs: U+0020, U+00A0, U+1680, U+2000..U+200A, U+202F, U+205F, U+3000) from both ends; if nothing is left (or only `.` or `..`) the name is `untitled`; if longer than 255 UTF-8 bytes, keep the text after the last `.` as the extension and shorten the stem by whole grapheme clusters until name plus `.ext` fits in 255 bytes (an extension of 254 bytes or more is itself cut, by whole grapheme clusters, to 255 bytes). The function repeats the pass until the result stops changing (byte comparison), so `sanitize(sanitize(x)) == sanitize(x)`; one pass alone is not idempotent (`" .bashrc"` loses the space but keeps the dot, a cut name can end in a space, removing a scalar can leave a pair that NFC joins). A second implementation must repeat the pass. The golden vectors hold a corpus of about 170 names.

### 12.6 Type tiers

The tier is a local, informational classification of the sanitized name by its extension, lowercased with per scalar case mapping (`pizzini/pizzini/Attachments/AttachmentTier.swift`). The extension is the text after the last `.`, empty when there is none. First match wins: `codeOnTap` (`mobileconfig`, `shortcut`, `svg`, `exe`, `dll`, `bat`, `cmd`, `command`, `applescript`, `scpt`, `app`, `msi`, `ps1`, `vbs`, `jar`), `authorLeakingDoc` (`pdf`, `doc`, `docx`, `xls`, `xlsx`, `ppt`, `pptx`, `iwa`, `pages`, `numbers`, `key`, `epub`), `mediaStripAndWarn` (`jpg`, `jpeg`, `heic`, `heif`, `png`, `webp`, `tiff`, `tif`, `gif`, `mp4`, `mov`, `m4v`, `mp3`, `m4a`, `wav`, `aac`), `archive` (`zip`, `7z`, `tar`, `gz`, `tgz`, `bz2`, `tbz2`, `xz`, `rar`), else `textFamily`. The two gates use a different extension rule: the last non-empty piece of the name split at `.`, so a name without a dot is its own extension and a trailing dot is ignored. The send gate blocks `mobileconfig`, `shortcut` and `svg`; the receive banner marks the desktop executables (`exe`, `dll`, `bat`, `cmd`, `command`, `applescript`, `scpt`, `app`, `msi`, `ps1`, `vbs`, `jar`). None of this is on the wire.

## 13. Groups

Groups are a client-side construct: the relay sees only pairwise sealed SENDs. Messages use libsignal sender keys; membership and roles are managed by signed, hash-chained operations that every member replays.

### 13.1 Model and constants

- `group_id`: 16 random bytes chosen by the creator (`pizzini/pizzini/ChatStoreGroups.swift:100-102 (createGroup)`).
- At most 50 active members. Member counts are encoded in one byte and decoders reject counts above 50 (`pizzini/pizzini/Group.swift:243 (maxMembers)`, `pizzini/pizzini/GroupOp.swift:363 (decode)`, `pizzini/pizzini/GroupBootstrap.swift:229 (decode)`).
- Roles: `0x00 member`, `0x01 admin` (`pizzini/pizzini/GroupOp.swift:418-432 (wireByte)`). Member status values on the bootstrap wire: `0x00 active`, `0x01 pendingSKDM`, `0x02 removed` (`pizzini/pizzini/GroupBootstrap.swift:348-365 (MemberStatus)`).
- Every group member MUST be a 1:1 contact of every other member for the group to function: the sender-key distribution, ops, bootstraps and messages are all delivered as pairwise sealed envelopes, and the pairwise receive path rejects senders that are not contacts (`crypto-core/src/store.rs:3577-3598 (seal_receive)`). The reference client does not send to a member that is not a contact (`pizzini/pizzini/ChatStoreGroups.swift:2623-2631 (broadcastGroupOp)`, `pizzini/pizzini/ChatStoreGroups.swift:2644-2648 (broadcastSenderKeyDistribution)`). The creator may only invite its own contacts (`pizzini/pizzini/ChatStoreGroups.swift:83-89 (createGroup)`).
- Sender-key distribution ids are random UUIDs, one per member per rotation (`pizzini/pizzini/ChatStoreGroups.swift:169 (createGroup)`, `pizzini/pizzini/ChatStoreGroups.swift:1461 (rotateMyGroupChain)`).

### 13.2 Signed group operation (`GroupOp`, `op_version = 2`)

Wire format (`pizzini/pizzini/GroupOp.swift:10-75 (GroupOp)`, `pizzini/pizzini/GroupOp.swift:172-201 (encodedHeader)`, `pizzini/pizzini/GroupOp.swift:235-268 (decode)`):

```
HEADER (signed):
  u8   op_version = 2
  [16] group_id
  u64  epoch
  [32] parent_digest             BLAKE3 of the previous op's full signed bytes; all zero for Create
  [33] operator_identity         the signer's identity public key
  u64  timestamp_millis          unix milliseconds, chosen by the operator, not validated by receivers
  [32] prior_member_set_root     section 13.4; BLAKE3 of the empty member set for Create
  u8   op_kind
  u32  payload_len
  ...  payload
TRAILER:
  [64] signature                 XEd25519 over (u16_be(len(tag)) || tag || HEADER), tag = "pizzini.group.op.v2"
```

The decoder rejects: a version other than 2, any short field, an unknown `op_kind`, a malformed payload, and trailing bytes. Receivers drop undecodable ops (`pizzini/pizzini/GroupOp.swift:235-268 (decode)`, `pizzini/pizzini/ChatStoreGroups.swift:1597-1600 (handleGroupOp)`).

The signing context tag is `pizzini.group.op.v2` (`swift/Sources/PizziniCryptoCore/PizziniCryptoCore.swift:1244 (SignatureContext)`). The signature is produced by FFI `identity_sign_v2` and checked by `verify_identity_signature_v2`, which prepend `u16_be(tag_len) || tag` to the message (`crypto-core/src/lib.rs:1703-1743 (pizzini_verify_identity_signature_v2)`, `crypto-core/src/lib.rs:1884-1929 (pizzini_store_identity_sign_v2)`).

`op_kind` values and payloads (`pizzini/pizzini/GroupOp.swift:43-75 (GroupOp)`, `pizzini/pizzini/GroupOp.swift:318-404 (encodedPayload)`):

| Kind | Name | Payload |
|---|---|---|
| `0x01` | Create | `u16blob name` (UTF-8); `u8 member_count`; per member: `[33] peer_id`, `u8 role`, `u16blob display_name` |
| `0x02` | AddMember | `[33] peer_id`, `u8 role`, `u16blob display_name` |
| `0x03` | RemoveMember | `[33] peer_id` |
| `0x04` | Rename | `u16blob name` |
| `0x05` | PromoteAdmin | `[33] peer_id` |
| `0x06` | DemoteAdmin | `[33] peer_id` |
| `0x07` | RotateSenderKey | `[16] new_distribution_id` |

Strings are UTF-8 with a `u16` byte-length prefix, at most 65535 bytes, and invalid UTF-8 is rejected (`pizzini/pizzini/GroupOp.swift:478-493 (writeUTF8U16LenBlob)`). A string keeps its bytes exactly, a leading U+FEFF included: the Swift decoder used `String(data:encoding:)`, which dropped a leading byte order mark, so an op or bootstrap whose name started with one decoded to other bytes and failed its own signature at every receiver (fixed 2026-12-02; vectors `op_decode_rename_bom_prefix`, `op_verify_bom_name_valid`). The Rust implementation is `client-core/src/group.rs`, replayed against `client-core/tests/vectors/client_groups.json`.

### 13.3 Apply rules (`ChatGroup.apply`)

(`pizzini/pizzini/GroupApply.swift:160-299 (apply)`, `pizzini/pizzini/GroupApply.swift:592-610 (isAuthorised)`.) Checks in this order; each failure rejects the op:

1. `op.group_id` equals the local group.
2. The signature verifies under tag `pizzini.group.op.v2` against `operator_identity`. Done before any epoch logic.
3. Epoch: expected next epoch is `current_epoch + 1`. A group at epoch `2^64 - 1` takes no further op and rejects every one as malformed ("group epoch exhausted"); Swift trapped on `current_epoch + 1` there, and a bootstrap could set that epoch (fixed 2026-12-02, and a bootstrap at that epoch is now refused, 13.5).
   - Lower: if the local identity is known and listed and the op epoch is below the epoch at which the local user joined, reject as "pre-join history" (without a local identity this check does not exist); else compare against the cached digest for that epoch (cache of the last 16,384 digests, the window slides to the newest 16,384 epochs): the same digest is a duplicate, and no cached digest (the join epoch of a bootstrapped member, an epoch out of the window) is a duplicate too. A different digest is a **contested epoch**, decided by the fork rule below.
   - Higher: queue and report "queued" even when the queue refused it; replay after the gap closes. A copy of a queued op is not queued twice, and a Create is never queued. Two lanes, so a flood cannot displace a genuine op (2026-12-03; before, any op whose signature verified took a slot, 1024 in all, and 300 throwaway keys with a few ops each filled the queue): ops of a **known operator** (a member row of the group, removed rows included, or the peer an already queued AddMember of a current admin names) share 1008 slots, at most 64 per operator; ops of any other key share 16 slots, at most 4 per operator, and never take a slot of the first lane. Nothing is evicted. The small lane exists because an op of a member added in the gap that is still to close (the AddMember has not arrived yet) is genuine, and relays deliver the ops of two senders in either order. On replay the queue is sorted by epoch, undecodable entries and entries at or below the current epoch are dropped, the next epoch is applied through the same gates as a fresh op (signature, parent, authorization, member set root, mutation) and an op that fails any of them is dropped for good.

   **Fork rule (2026-12-03).** Two ops at the same epoch with the same parent (two admins, or two devices of one account in a build that still lets them sign) used to fork the chain for good: each member kept the one it saw first and called the other an equivocation. Now they are siblings and every member that sees both keeps the same one. The rank of an op is the pair `(class, digest)`, smaller wins: `class` is 0 for RemoveMember and DemoteAdmin (an op that takes authority away) and 1 for every other kind, `digest` is the BLAKE3 of the signed bytes compared as bytes. The class comes first so that an admin who is being removed cannot undo it with an op he signs at the same epoch (the digest can be ground at will, the kind cannot). A member holds the state before each of its last 8 applied ops (**memory only, never stored**) and applies this to an op B with `B.epoch <= current_epoch` whose digest differs from the one applied at that epoch:
   1. B's parent is the digest of epoch `B.epoch - 1` (a sibling) and the state before the op we applied at `B.epoch` is held and has that digest as its last digest, else B is an equivocation (as before, with the warning), unless B's parent is the digest of an op that lost a contested epoch here (see 4): then B lost with it, `rejected lost fork`, no warning.
   2. B ranks behind or equal to the op applied here: `rejected lost fork` (nothing changes, nobody is warned). The digest of B is remembered as lost.
   3. B outranks it: B is applied to a copy of the state before ours, through every gate of this section (signature, authorization, member set root, mutation). If it applies, the copy replaces the group: the op at that epoch and every op above it are **taken back** (members, name, epoch and digest go back, the digest cache above the epoch is dropped, local sender key bookkeeping stays except that members the restored state does not list lose their chains), B is applied, and the outcome is `applied` with the epoch of B, the epoch it was applied at as `reorg` and the taken back ops (oldest first) in the side effects. If B does not apply, nothing changed and the outcome is the refusal of the gate.
   4. The digests of the taken back ops are remembered as lost (256 kept), so ops built on them that arrive later are dropped quietly (1). The same holds for an op whose parent is not the current last digest at `current_epoch + 1` (step 4 of this section) when that parent is a lost digest.
   **A reissue ahead of the winner (2026-12-09).** The op an admin signs again after a take back (see below) can reach a member that still holds the admin's own losing op `L` at epoch `n` and has not seen the winner `W` yet. Such an op `Y` (epoch `n + 1`, parent not the last digest and not a lost digest) is **parked** instead of rejected as an equivocation when all of these hold: the operator of `Y` signed `L`; `L` is a kind the host signs again (AddMember, RemoveMember, PromoteAdmin, DemoteAdmin, Rename) and `Y` is the same kind with the same target (the same `peer_id`, for a Rename the same `new_name`), as the host signs it again; and the operator is authorised in the state held now. RotateSenderKey and any other op of the same author stay equivocations. What happens to a parked `Y`: when `W` replaces `L` and the parent of `Y` is the digest of `W`, `Y` goes through every gate again (an operator that `W` demoted or removed is refused then); if any other op is applied at `n + 1` first, `Y` is dropped silently; if the queue is replayed while the member is still at `n` (a resync that puts it on the branch of `L`), `Y` is dropped with the equivocation warning; otherwise it stays parked, within the queue limits (64 per operator). The rule needs the held state, which is memory only: after a restart it does not apply and `Y` is an equivocation as before (a resync heals). **Remaining gaps:** a take back of more than one op above the contested epoch (the reissue of the second op is at `n + 2` and parked as any future op, but the first reissue is ahead of `W` like `Y`); and an op of a third admin on top of `W` that reaches a member before `W` stays an equivocation there. In both cases the group is healed by a resync (13.5).
   Without the held state (after a restart, or more than 8 ops above the contested epoch) the contest is an equivocation as before, and the group is healed by a resync (13.5).
   What the host does after a take back: it re-issues the ops it signed itself that were taken back (AddMember, RemoveMember, PromoteAdmin, DemoteAdmin, Rename; not a rotation, whose chain id reached the members with the sender key) through the same entry points a tap uses, so every guard applies again (a rename to the name the winner already set is refused, a member that is already added is refused); on device 1 only, which is the only device that signs (13.9). The applied winner has the usual effects (13.3 end, warnings, chain rotation).
   **Older builds** know none of this: they keep the op they saw first, call the other an equivocation and warn. A group of new builds only converges whatever the order of arrival; in a mixed group the members on the old build can stay on the losing branch. They are healed by leaving and being added again; a resync does nothing for them (13.5).
4. `parent_digest` equals the local `last_op_digest`, else equivocation.
5. Authorization: RotateSenderKey may be signed by any non-removed member (it affects the signer's own chain only); AddMember, RemoveMember, Rename, PromoteAdmin and DemoteAdmin need a non-removed admin; Create is never applied through this path.
6. `prior_member_set_root` equals the receiver's own `member_set_root` (13.4), else the op is rejected with a "member set mismatch".
7. State change, with rules: AddMember refuses an already active member and refuses to exceed 50 active members (a removed member may be re-added: the existing row is replaced with `joinedAtEpoch` = op epoch, status pendingSKDM, `addedBy` = operator); RemoveMember refuses an unknown or already removed member and refuses to remove the last admin (also when an admin removes himself); PromoteAdmin and DemoteAdmin refuse a target that is not an active member, DemoteAdmin refuses the last admin; Rename replaces the group name (an empty name applies, only the UI refuses it); RotateSenderKey stores the operator's new distribution id and keeps the superseded one (at most 4 per member) for in-flight messages, except that an op of the local identity applied on a device other than 1 leaves the own chain alone. Removing and re-adding a member forgets all its recorded chains (all devices, superseded ids) and, on removal, drops it from the set of members our SKDM went to. A RemoveMember tells the host to rotate its own chain when the local user stays and to clear it when the local user is the target; an AddMember reports the new member (not the local user) so the host can warn about a member that is not a contact.

After success `current_epoch = op.epoch`, `last_op_digest = BLAKE3(signed op bytes)`.

Create (not via `apply`) (`pizzini/pizzini/GroupApply.swift:796-858 (create)`, `pizzini/pizzini/ChatStoreGroups.swift:1609-1676 (handleGroupOp)`): `epoch == 0`, `parent_digest` all zero, the operator MUST be in the member list, member ids unique, count at most 50; the operator's role is forced to admin; all members start as pendingSKDM, joined at epoch 0, added by the operator (the operator included); the digest of the Create is the group's `last_op_digest` and its epoch 0 digest; the group is created at the op's timestamp. On receipt, checked in this order: the sender MUST be the operator (no forwarding), the operator MUST be a contact (unless the sender is our own identity, 13.9), no group with that id exists, the signature MUST verify, the local identity MUST be in the member list, and the structural rules above hold. The `prior_member_set_root` of a Create is not checked. A received group enters the "pending invitation" state (13.7).

Non-Create ops MAY be forwarded by third parties (the immediate sender need not be the operator); the signature is the authority (`pizzini/pizzini/ChatStoreGroups.swift:1692-1700 (handleGroupOp)`).

### 13.4 Member-set root

```
member_set_root = BLAKE3( "pizzini.group.member-set.v1"
                          || u32_be(count)
                          || for each member sorted ascending by peer_id bytes:
                               [33] peer_id || u8 role || u64_be joined_at_epoch
                               || u8 status_byte || [33] added_by )
status_byte = 0x00 if removed, 0x01 for active and pendingSKDM
added_by    = 33 zero bytes if absent
```

The list includes removed members (their rows remain). Display names are excluded (`pizzini/pizzini/Group.swift:312-386 (memberSetRoot)`, `pizzini/pizzini/GroupOp.swift:443-448 (canonicalRootByte)`). The root of the empty set (used by Create) is `BLAKE3("pizzini.group.member-set.v1" || u32_be(0))`.

### 13.5 Bootstrap snapshot (`GroupBootstrap`, `bootstrap_version = 2`)

Sent by an inviting admin to a newcomer, before the AddMember op (`pizzini/pizzini/ChatStoreGroups.swift:224-302 (inviteToGroup)`). Wire format (`pizzini/pizzini/GroupBootstrap.swift:30-59 (GroupBootstrap)`, `pizzini/pizzini/GroupBootstrap.swift:118-168 (encodedHeader)`, `pizzini/pizzini/GroupBootstrap.swift:217-280 (decode)`):

```
HEADER (signed):
  u8   bootstrap_version = 2
  [16] group_id
  u64  current_epoch
  [32] last_op_digest
  [33] operator_identity
  u64  timestamp_millis
  [32] member_set_root            root of the members list below
  u16blob display_name            group name
  u8   member_count               at most 50
  per member:
    [33] peer_id
    u8   role                      0 member, 1 admin
    u8   status                    0 active, 1 pendingSKDM, 2 removed
    u64  joined_at_epoch
    u8   has_added_by              0 or 1 (other values are rejected)
    [33] added_by                  only if has_added_by = 1
    u16blob display_name
TRAILER:
  [64] signature                  XEd25519, tag "pizzini.group.bootstrap.v2"
```

Carried as inner kind `0x09`: `group_id (16) || bootstrap bytes`, and the envelope `group_id` MUST equal the snapshot's.

Receiver rules (`pizzini/pizzini/ChatStoreGroups.swift:1803-1901 (handleGroupBootstrap)`), checked in this order: the body splits into `group_id || bootstrap` and the bootstrap decodes; the envelope group id equals the snapshot's; the immediate sender MUST equal `operator_identity`; the operator MUST be a contact; the signature MUST verify; `member_set_root` MUST equal the recomputed root of the listed members; the operator MUST be an active admin in the snapshot; the local identity MUST be listed; a snapshot for a group the receiver already has is ignored; no peer may be listed twice and the epoch may not be `2^64 - 1` (both added 2026-12-02: a Create refuses a duplicate member too, two rows would keep the root from ever matching the honest members again, and the last epoch takes no op, 13.3). The new group starts in the pending-invitation state with epoch and digest taken from the snapshot (the digest cache holds that one entry), empty queue, no sender key chains, `created_at` the snapshot's timestamp, and no history. A snapshot that lists the local user as removed is adopted; accepting is what is refused (13.7). The signing tag is `pizzini.group.bootstrap.v2` (`swift/Sources/PizziniCryptoCore/PizziniCryptoCore.swift:1252 (SignatureContext)`).

**Resync (2026-12-03).** An admin can send the snapshot of a group to members that already hold it; the bytes are the bootstrap above, unchanged, and builds from before this rule ignore a snapshot of a group they hold (so they are neither healed nor harmed). A receiver that holds the group checks, in this order: the body splits and the bootstrap decodes; the envelope group id equals the snapshot's and the local group's; the immediate sender equals `operator_identity`; the operator is a contact; the signature verifies; the member set root of the listed members equals the claimed root; the operator is an active admin in the snapshot; the local identity is listed; no peer is listed twice and the epoch is not `2^64 - 1`; **the operator is an active admin in the state the receiver holds** (a removed or never admin cannot overwrite the group); and the snapshot **outranks** the state held: a higher epoch, or the same epoch with a lower last op digest (every member picks the same one of two forks; a copy of the state held is not newer). Then the receiver takes the snapshot's name, members (rows exactly as listed, except that a pending member whose chain we hold is active), epoch and last digest. The digest cache becomes that one entry, the undo state is dropped, the queue of future ops is replayed. Kept from the old state: the invitation flag, the own chain and every recorded chain of a member that is listed with the same join epoch and not removed; a member that is removed, newly listed or listed with another join epoch loses its chains, a peer no longer listed too. Effects as for an applied op: members added warn when they are no contacts, someone removed while the local user stays rotates the own chain (unsigned, 13.6), the local user listed as removed clears the own chain, and a system line says an admin resynchronised the group. Sending: device 1 of an admin, to every device of every active member but the sender (housekeeping, 13.7). It also repairs an invitation that was lost (a member that does not hold the group takes it as an invitation). A resync is not an op: it carries no chain, it is the admin's word, which the receiver accepts only from an admin it already knows and only forward.

### 13.6 Sender keys, messages, distribution

- Sender-key chains are libsignal sender keys, one chain per (member, distribution id). `sender_key_distribution_create(distribution_id)` creates the sender's chain on first call and returns the `SenderKeyDistributionMessage` (SKDM); repeated calls with the same id re-export the existing chain (`crypto-core/src/store.rs:3128-3145 (sender_key_distribution_create)`). The receiver feeds the SKDM to `process_sender_key_distribution_message` keyed by the authenticated sender identity address (`crypto-core/src/store.rs:3152-3171 (sender_key_distribution_process)`).
- SKDM travels pairwise as inner kind `0x07`: `group_id || SKDM` (`pizzini/pizzini/GroupEnvelope.swift:50-64 (encodeKeyDistribution)`). Receiver rules: the group MUST exist locally; the sender MUST be a non-removed member; the distribution id MUST NOT already be bound to that sender in a different local group; then the id is recorded for `(sender, group)` and a pending member becomes active (`pizzini/pizzini/ChatStoreGroups.swift:1938-2025 (handleGroupKeyDistribution)`).
- Group message actions (replies, edits, deletes, reactions) use kind `0x11` with the same body shape and the same receiver ladder as `0x06`, and a versioned tag in the plaintext (11.7).
- Group message: `group_encrypt(distribution_id, plaintext)` where plaintext is the UTF-8 text (no kind byte), then the `SenderKeyMessage` bytes are wrapped as `0x06 || group_id || SenderKeyMessage` and sent as one pairwise sealed SEND to each active member except the sender, each leg with its own random `message_id` and its own delivery token (`pizzini/pizzini/ChatStoreGroups.swift:621-866 (sendGroupMessage)`, `crypto-core/src/store.rs:3179-3197 (group_encrypt)`). The reference client spreads the legs over a random 0 to 25 second jitter window (`pizzini/pizzini/ChatStoreGroups.swift:739 (fanOutGroupPayload)`). A leg whose recipient has no token chain is skipped and reported locally (`pizzini/pizzini/ChatStoreGroups.swift:757-763 (LegContext)`).
- `SenderKeyMessage` layout is libsignal's: one version byte, a protobuf with `distribution_uuid` (field 1, 16 bytes), `chain_id`, `iteration`, `ciphertext`, then a 64-byte XEd25519 signature (`libsignal@v0.108.8:rust/protocol/src/protocol.rs:512-575 (SenderKeyMessage)`, `libsignal@v0.108.8:rust/protocol/src/proto/wire.proto:30-35 (SenderKeyMessage)`). The reference client extracts the distribution id by assuming bytes `[1] = 0x0A` and `[2] = 0x10` followed by 16 UUID bytes and fails closed otherwise (`pizzini/pizzini/GroupEnvelope.swift:143-158 (distributionId)`).
- Receiver rules for a group message (`pizzini/pizzini/ChatStoreGroups.swift:2092-2272 (handleGroupChat)`): the group MUST exist; the sender MUST be a non-removed member; the ciphertext's distribution id MUST be the one recorded for `(sender, group)` or one of its recently superseded ids (the client keeps a history of 4), and MUST NOT be bound to the same sender in another group; while the invitation is pending the message is decrypted (to keep the chain in sync) but not rendered. The envelope `group_id` is only a routing hint; the distribution-id check prevents cross-group splicing.
- Rotation: a member rotates its own chain after 256 messages or 7 days since the last rotation, and whenever it applies a RemoveMember for someone else (so the removed member cannot read new messages from anyone). Rotation means: new random distribution id, a signed RotateSenderKey op (epoch + 1) broadcast to all active members, and the new SKDM pairwise to all of them (`pizzini/pizzini/Group.swift:249-256 (rotationTimeThreshold)`, `pizzini/pizzini/ChatStoreGroups.swift:1454-1525 (rotateMyGroupChain)`, `pizzini/pizzini/GroupApply.swift:753-759 (mutateRemoveMember)`). A removed member's old chains remain stored but the member is no longer sent anything. **The rotation that follows a RemoveMember carries no RotateSenderKey op** (fixed 2026-12-02): every remaining member rotates at that moment, and when each signed an op at epoch + 1 they signed different ops for the same epoch, which every receiver rejected as an equivocation. The operation chains of the members then differed for good and a later admin op of one side never applied on the other (found by the stage 2 end to end test: with three members, remove one, and the next rename was rejected). Such a rotation is the unsigned form of 13.9 (new distribution id, SKDM to every remaining member); the receiver learns the id from the SKDM. Rotation after 256 messages or 7 days still signs an op. Older builds still sign the op after a remove, so a mixed group can still fork there. Residual risk of the unsigned form: the new distribution id now reaches a receiver only through the SKDM (the signed op used to carry it a second time). If that one SKDM is lost, the receiver drops the sender's new-chain messages (`acceptsDistId`) until the key is sent again, by the next rotation or the recovery action `resendGroupKeys`. Old-chain messages stay readable meanwhile: a receiver keeps up to 4 superseded ids per member (`distIdHistoryDepth`). Tested in `pizzini/pizziniTests/GroupRemoveRotationTests.swift` (with a control test that shows the fork of the signed form).

### 13.7 Invitations: accept and decline

- A received Create or bootstrap puts the group in the "pending invitation" state: no sender-key chain is minted, no SKDM is sent, the composer is disabled (`pizzini/pizzini/ChatStoreGroups.swift:1663-1674 (handleGroupOp)`, `pizzini/pizzini/GroupBootstrap.swift:328-330 (intoChatGroup)`).
- ACCEPT: clears the flag; the client mints its own distribution id, creates its chain and sends its SKDM pairwise to every active member (`pizzini/pizzini/ChatStoreGroups.swift:475-495 (acceptGroupInvitation)`, `pizzini/pizzini/ChatStoreGroups.swift:2307-2354 (enrolMyChainOnFirstJoin)`). Acceptance is refused locally if the user was already removed.
- DECLINE: deletes the group locally. NOTHING is sent to the admin or to other members; remaining members continue to see the user as pending until an admin removes them (`pizzini/pizzini/ChatStoreGroups.swift:497-513 (declineGroupInvitation)`). There is no wire message for accept or decline other than the SKDM that acceptance causes.
- LEAVE: rotates the own chain when one exists, then deletes the group locally; other members are not told (`pizzini/pizzini/ChatStoreGroups.swift:582-609 (leaveGroup)`). Removal requires an admin RemoveMember op.
- Adding a member (admin): sign an AddMember op at `epoch + 1`, apply it locally, send a bootstrap snapshot of the post-AddMember state to the newcomer FIRST, broadcast the op to all active members and the newcomer, and send the admin's SKDM to the newcomer (`pizzini/pizzini/ChatStoreGroups.swift:224-302 (inviteToGroup)`).
- After applying any op, each client sends its own SKDM to active members that have not yet received it, then members who are not 1:1 contacts of the local user are noted with a warning row (`pizzini/pizzini/ChatStoreGroups.swift:2436-2477 (ensureMySKDMReachesActiveMembers)`, `pizzini/pizzini/ChatStoreGroups.swift:2356-2434 (applyPostMutationSideEffects)`).
- **Housekeeping does not get lost (2026-12-03).** An operation, a sender key distribution and a bootstrap used to be sent once: with no delivery token for the contact yet (a group made right after pairing), no ready session, or no relay that took the frame, it was dropped and only a resend of the keys or the next rotation repaired it. Now such a frame for device 1 of a contact goes through the device backlog (PROTOCOL 7.13): sent at once when the channel is ready, else kept in plain (the inner message, sealed when it leaves) for at most 7 days and 100 frames per device and sent when the channel is ready and again until a relay takes it. The order to one contact is kept: while older frames wait, a new one waits behind them (an SKDM of a group the invitee does not hold yet is dropped, so a Create must leave before the key). A sender key counts as sent to a member once it left or is kept. This is no outbox entry: the outbox keeps sealed frames, and the failure here is that nothing can be sealed yet. Receivers do not acknowledge housekeeping and the reference client never retries a frame a relay took (F-501), so an entry would only end as failed. Companion copies for the other devices of a member follow the same rules as before (13.9). **File chunk copies** for another device (our own transcripts, a contact's other devices, the companions of a group chunk) have a backlog of their own, small and counted apart: at most 32 chunk copies and 2 MiB per device, 6 hours, so a small file or a voice note reaches a device that comes back and a 64 MiB catch up cannot push a list or an account sync out of the 100 slots; a chunk over the budget is dropped and the reassembler discards the half file after 24 hours.
- With linked devices (13.9): accepting, declining and leaving are mirrored to the account's other devices as `accountSync` `0x07`, which is no message to the group.
- Group read receipts reuse the 1:1 `0x04` receipt toward each sender individually (`pizzini/pizzini/ChatStoreGroups.swift:529-560 (markGroupRead)`).

### 13.9 Groups and several devices of one account

**Limit, stated plainly (second review, 2026-12-02), closed for version 3 groups (13.10):** group operations of version 2 (13.2 to 13.4) are signed by the account's IDENTITY key only. A removed or stolen device holds it, so per-device keys do not cover version 2 operations: such a device can still sign an operation as one of our admin accounts. Sender keys and envelopes are covered by the device proof (11.9). A group on version 3 adds the `Q_id` and `Q_dev` signatures of device 1 to every operation and bootstrap (13.10, 11.12), which a removed device cannot make. Groups made before all members understood version 3 stay on version 2 and keep this limit.

Each device of a member has its own sender-key chain (own distribution id, own chain state); libsignal keys a received chain by (sender identity, sender device), so chains of two devices of one identity never collide there.

- **Receiving (member with devices).** The pairwise envelope of an SKDM names its sending device. A chain of device 1 is recorded as before (`memberDistributionIds`, with the history of 4 superseded ids); a chain of a device 2 to 5 is recorded per device (`deviceDistributionIds`, table `group_device_chains`, with the same superseded history). The distribution id check of 13.6 accepts the current chain of any device of the sender, and a chain of any device counts as "bound to this sender" for the cross-group check. Decryption uses the sending device of the envelope. A chain of device 2 never replaces the chain of device 1, which was the failure of a per-identity record. When a member or one of its devices is removed, its chains are forgotten.
- **Sending.** A message is encrypted once with the chain of the sending device and sent as one pairwise envelope per device of every member (companions). A linked device makes its own chain with the same rules as a restored one: it holds a group message until a chain exists (`groupNeedsFreshChain`). The iOS app holds the message in its database; the Rust client core instead makes the chain at the moment of the send (a new distribution id, a signed rotation on device 1, an unsigned one elsewhere) when at least one member has a pairwise session to carry it, and refuses the send otherwise.
- **Rotation without an operation.** Device 1 rotates as in 13.6 (signed RotateSenderKey, epoch + 1). A device other than 1 rotates by a new distribution id and a new SKDM to every device of every member and signs NO operation: the operation chain has the same writer per account for this, so two devices cannot fork it. A RotateSenderKey operation made by our own device 1 and applied on our device 2 does not touch the chain of device 2.
- **SKDM to a device.** When an SKDM arrives from a device other than 1, the receiver sends its own current chain to THAT device (inner `0x07` to one device, once per device and chain; remembered in memory only), because whatever it sent to the member earlier did not reach a device that did not exist yet. The peer-level "have I sent it" mark of 13.6 is unchanged for device 1.
- **Our own devices.** Group messages, replies, edits, deletions, reactions and file chunks sent from one of our devices reach the others as transcripts (11.9) in the clear, so a device does not need the chain of another device of ours. Signed group operations we make (create, add, remove, rename, role changes, device 1 rotation) are mirrored as kind `0x08` to our other devices, which apply them like any member (the operator is our identity, the sender is a sibling). A group `Create` that arrives this way, from our own identity and device, is not an invitation: the group is joined at once and this device makes its own chain and sends it to the members. Accepting or declining an invitation and leaving a group are mirrored as `accountSync` `0x07`; a device that accepts makes its own chain and sends it to all members' devices.
- **Only device 1 signs (2026-12-03).** Two devices of one account that signed at the same epoch forked the chain. Now a device other than 1 does not sign an operation (create, add, remove, rename, promote, demote; the rotation of its own chain was unsigned already): it sends device 1 a request, `accountSync` type `0x09` (11.9), and device 1 does what a tap on it would do, with its own guards, and mirrors the result as before. The asking device lists the request as pending until the operation (or its effect) is in the group, and drops it after 7 days; the request waits in the backlog (7 days) while device 1 is offline and is done once (request ids are remembered, in memory). Two admins that sign at one epoch are decided by the fork rule (13.3). **Compatibility:** device 1 of an older build ignores the request (an unknown `accountSync` type is refused by its decoder), so a device other than 1 of a new build can only change a group once device 1 has the new build; a device other than 1 of an older build still signs, which the fork rule now settles when it contests another op.
- **Limits.** A group operation or message that reaches a device before the group does (the invitation, or a mirrored `Create`, is still in flight) is dropped and not replayed; a decision (accept, decline) mirrored to a device that does not hold the invitation yet is ignored, and that device shows the invitation until the user decides there. A group message from a member reaches a device of ours only if that device holds the chain of the member's device (it asks by sending its own chain, to which the member answers, above); until then the device shows an undecryptable message as for any missing SKDM.

### 13.10 Version 3 operations and bootstraps (post-quantum signatures)

**What it adds.** A group operation (13.2) and a bootstrap (13.5) of version 2 are signed by the identity key alone. Version 3 adds, behind the classical signature, a **post-quantum block** that both a break of Curve25519 and a removed device cannot make, closing the limit named in 13.9. The block is `u16 3309 Q_id signature || u16 1952 Q_dev public key || u16 3309 Q_dev signature`, 8,576 bytes (`pq_list::GroupBlock`). The `Q_dev` is always the one of **device 1**: only device 1 signs operations (13.9), so no device id is needed in the header.

```
op v3 / bootstrap v3 = the v2 bytes with the version byte 3 (header, then the 64 byte XEd25519 signature) || block
prefix               = header || XEd25519 signature
Q_id sig             = ML-DSA-65, context "pizzini.pq.group.v1",     over kind || F || prefix
Q_dev sig            = ML-DSA-65, context "pizzini.pq.group.dev.v1", over kind || F || prefix || H(Q_dev public key)
kind                 = 1 operation, 2 bootstrap
```

The digest of an operation (the parent digest of the next, the fork rule of 13.3) is BLAKE3 of all the signed bytes, block included. Signatures are hedged, so two signings of one operation differ; only device 1 signs, so no fork comes from that. An operation of version 3 is about 8.8 KB (the 16,384 byte envelope bucket, 256 before); a bootstrap of a full group (50 members) about 13.3 KB (the same bucket).

**Verification** (`pq_verify_group`, at the one place a host takes an operation or bootstrap from the wire, before it does anything else with it, a resync snapshot included): the operator's `Q_id` certificate and attestation are known; the hash of the carried `Q_dev` public key equals the hash the operator's attestation names for device 1 (nonzero); both ML-DSA signatures verify. Anything else is refused. A removed device holds the identity key and `Q_id`, so it can make the classical signature and the first post-quantum one, but not the `Q_dev` of device 1: the operation is refused. Missing material (no certificate or no attestation of the operator yet) is not "invalid" but cannot be checked: the object is dropped and a member that missed an operation is healed by the next admin snapshot (13.5). Operations that arrive ahead of their epoch are checked on arrival, before they are parked; a flood of operations under throwaway keys therefore cannot reach the queue of a version 3 group.

**A group is on one version, from its Create on, for good.** The Create is version 3 when the creator can sign it (`pq_group_ready`: device 1 with `Q_id`, `Q_dev`, and its attestation naming that `Q_dev`) and **every** invitee is group capable (`pq_group_capable`: its certificate and an attestation naming a `Q_dev` for its device 1 are held, and it announced support); otherwise it is version 2. The group records the version (`ChatGroup.pq`; the SQLite row of the group has no column for it, so one marker byte, 3, follows the packed recipients in `my_skdm_recipients`; the Rust persistence blob has one trailing byte). Then, in both directions: an operation or snapshot of the other version than the group's is refused (`group version mismatch`; a resync snapshot with `Structural`), so version 3 cannot be downgraded by an operation without the block, and version 2 groups are never upgraded. A member who cannot read version 3 operations (an older app, an attestation not held) cannot be added to a version 3 group: the operator refuses the invitation (`GroupRefused`).

**Compatibility, stated precisely.** An older app (and a phase 2 app) does not decode version 3: `GroupOp.decode` and `GroupBootstrap.decode` return nil for an unknown version, the object is dropped and logged (20, item 7). It is therefore never sent one: it can only be in groups made before all members were capable, which stay on version 2 with all their old protection and limit (13.9), and a new group that includes it is version 2. There is no upgrade of an existing group; a group that wants version 3 is made anew. A linked device of a member follows the group: it takes the mirrored operations of its own account (the operator is its own identity, checked against the attestation of its own account that it pinned) and asks device 1 to sign (13.9).

**Open limits.** The operator's device 1 must be the device that signed; if device 1 is replaced (a transfer), the new device's new `Q_dev` must be attested before its operations verify (the restore flow of 11.12 does this first). A group whose members' attestations are not all held cannot verify every operation; healing is by snapshot. Hedged signing makes the bytes of a re-signed operation differ, so an operation that device 1 signed twice (for example by two retries) would fork at its epoch; the host signs once per intent, as for version 2.

## 14. Safety numbers (SAS)

Local, symmetric 60-digit code derived from the two identity public keys (`crypto-core/src/lib.rs:1312-1421 (SAFETY_NUMBER_IDENTITY_LEN)`). Nothing is exchanged over the wire.

```
(lo, hi) = (a, b) sorted by bytewise lexicographic order of the 33-byte keys
h        = BLAKE3 hasher
h.update("pizzini.safety-number.v1")
h.update(0x21 0x21)                       // the two key lengths, 33 each
h.update(lo); h.update(hi)
xof      = first 48 bytes of h's BLAKE3 extendable output
for i in 0..12:
    word  = u32_be(xof[4i .. 4i+4])
    group = word mod 100000
    digits[5i .. 5i+5] = group as 5 decimal digits, zero padded, most significant first
```

**Safety number v2** (post-quantum identity, 11.11): when both fingerprints are known, `h.update("pizzini.safety-number.v2")`, `h.update(0x21 0x21 0x20 0x20)`, then `lo`, `hi`, `F_lo`, `F_hi` (each fingerprint ordered with the identity it belongs to), same extraction. Until both are known the number stays v1; it changes exactly once per contact, and the app says so in the chat (one system line, once, remembered in the store, `DeviceStore::take_safety_number_upgrade`): "The safety number with this contact changed because it now includes your post-quantum identities.", and for a contact that had been verified: "... Compare it with them again to verify." The Safety number screen shows the contact's fingerprint and whether the digits cover it (`pqIdentityBlock`). A comparison between a phone on v1 and one on v2 shows different digits, which is why the screen says which it shows.

Output: 60 ASCII digits. Display: twelve groups of five separated by single spaces (`swift/Sources/PizziniCryptoCore/PizziniCryptoCore.swift:1646-1748 (SafetyNumber)`). Inputs MUST both be 33 bytes. The reference app shows the number and lets the user mark the contact verified; verification is a local flag (`pizzini/pizzini/ChatStore.swift:2233-2278 (markVerified)`, `pizzini/pizzini/SafetyNumberView.swift`). The comparison channel is up to the users.

## 15. Transparency log and relay attestation

### 15.1 What it attests

The log lists SHA-256 digests of released relay binaries. The client asks a relay for its self-reported binary digest (STATUS_RESPONSE, 7.10) and compares it with the log. It covers relay builds only: it does not cover the iOS app, any Android app, or the onion keys (`pizzini/pizzini/TransparencyLog.swift:46-68 (TransparencyLog)`, `pizzini/pizzini/ChatStore.swift:4980-5006 (computeAttestationVerdict)`).

### 15.2 Log format

NDJSON, one signed entry per line, blank lines ignored, unparseable lines skipped (`pizzini/pizzini/TransparencyLog.swift`). Each line:

```
{"entry":{"binary_sha256":"<64 hex>","binary_size":<int>,"git_sha":"<40 hex>"},"signed_at":"<RFC 3339 UTC>","sig_b64":"<base64 of 64 bytes>","sig_slh_dsa_b64":"<base64 of 7,856 bytes>"}
```

(Repository sample `transparency-log.ndjson`; all 9 lines of 2026-12-03 carry both signatures.) Both signatures cover the same byte string `canonical_entry || 0x0A || signed_at`, where `canonical_entry` is the entry object serialized as compact JSON with keys sorted lexicographically (equivalent to `jq -cS`: `{"binary_sha256":...,"binary_size":...,"git_sha":...}`), `signed_at` is the string as it appears in the file, and there is no trailing newline (`scripts/sign-transparency-entry.sh`, `scripts/verify-transparency-log.sh`).

- `sig_b64`: plain Ed25519 (RFC 8032, pure) over those bytes.
- `sig_slh_dsa_b64`: SLH-DSA-SHA2-128s (FIPS 205, pure, not the pre-hash variant; public key 32 bytes, signature 7,856 bytes) over the same bytes with the FIPS 205 context string `pizzini-transparency-log-v1` (`SLH_CONTEXT` in the signing and verifying scripts, `TransparencyLogConfig.pqSignatureContext` in the app). It rests on SHA-256 alone, so forging an entry needs a break of elliptic curves and of the hash.

An entry is valid only if BOTH verify. A line without `sig_slh_dsa_b64` is not valid (the app reports it as `pqSignatureMissing`, the script as `MISSING`).

Pinned operator verification keys, both in the app (`TransparencyLogConfig`) and in the repository root: Ed25519 public key `QlHwZ2S6RoU2B4J7ucPYAZueCIbiJaFZsyVawnhylpg=` (base64 of the 32 raw bytes), matching `operator-key.pub.pem`; SLH-DSA-SHA2-128s public key `NH/CXOKZsf1k2y7IAeyKmk5u/Q67J+UefjwqIqLzj1k=` (base64 of the 32 raw bytes, the last 32 bytes of the DER in `operator-key-slh-dsa.pub.pem`). `scripts/verify-transparency-log.sh` checks every line with OpenSSL 3.5 or later (`-rawin`, and `context-string` for SLH-DSA) and exits 0 only if every entry passes both.

### 15.3 Client verification and fetch

- A relay's reported digest is "verified" when some entry that is valid (both signatures, 15.2) has an equal `binary_sha256` (case-insensitive) (`pizzini/pizzini/TransparencyLog.swift`). An app without both pinned keys cannot verify any entry.
- Verdict handling: no operator key configured, not evaluated; log empty or fetch failed, "unverifiable" (traffic still allowed); digest not in the log, "mismatch" (a bundled relay is then excluded from outbound traffic) (`pizzini/pizzini/ChatStore.swift:4965-5006 (relayClient)`, `pizzini/pizzini/ChatStore.swift:1624-1646 (shouldUseRelayForOutbound)`).
- Log URL: `https://raw.githubusercontent.com/bytepotato-ug/pizzini/main/transparency-log.ndjson` (`pizzini/pizzini/TransparencyLog.swift:283 (logURLString)`). `http://` is accepted only for an onion host (`pizzini/pizzini/TransparencyLog.swift:301-330 (logURL)`). The fetch is clearnet for the default URL.
- Rollback defense on each fetch: the new log must have at least as many valid entries (valid meaning both signatures) as the cached one, must contain every previously cached valid digest, and its newest valid `signed_at` must not be older than a persisted high-water mark; an unparseable newest timestamp is rejected (`pizzini/pizzini/TransparencyLog.swift:547-597 (fetchAndCache)`, `pizzini/pizzini/TransparencyLog.swift:392-457 (watermarkDefaultsKey)`).

## 16. Versioning and unknown-version handling

| Layer | Version identifier | Unknown or mismatched value handling | Source |
|---|---|---|---|
| Relay HELLO | `u8 protocol_version = 3` | relay closes the connection; v1 and v2 refused | `relay/src/main.rs:3191-3196 (parse_hello_full)` |
| HELLO signature | tag string `pizzini.hello.v3` | a signature under another tag fails verification | `relay/src/main.rs:346 (HELLO_SIGNING_TAG)` |
| STATUS_RESPONSE | carries `protocol_version` | client stores it for display, does not reject | `swift/Sources/PizziniCryptoCore/RelayClient.swift:1743-1757 (handleFrame)` |
| Relay frame type | byte | relay closes on unknown type from clients; client ignores unknown from relay; 7 reserved | `relay/src/main.rs:2509 (read_loop)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:1758-1760 (handleFrame)` |
| Pre-key bundle | `u8 version = 3` | decoder rejects any other version | `crypto-core/src/store.rs:5138-5142 (decode_bundle)` |
| Store snapshot (local only) | `u8 version`, 1 to 3 | newer than 3 refused | `crypto-core/src/store.rs:4389-4393 (from_serialized)` |
| Sealed sender | libsignal version byte `0x11` | libsignal decides | `libsignal@v0.108.8:rust/protocol/src/sealed_sender.rs:631-635 (SEALED_SENDER_V1_MAJOR_VERSION)` |
| libsignal ratchet messages | version nibble, current 4 | libsignal decides | `libsignal@v0.108.8:rust/protocol/src/protocol.rs:19-21 (CIPHERTEXT_MESSAGE_CURRENT_VERSION)` |
| Inner envelope | first plaintext byte (`kind`) | unknown kind: visible system row in the chat, nothing else | `pizzini/pizzini/ChatStore.swift:5115-5128 (handleSealedFrame)` |
| GroupOp | `op_version = 2` and tag `.v2` | decode returns nil, op dropped, only logged | `pizzini/pizzini/GroupOp.swift:237-238 (decode)`, `pizzini/pizzini/ChatStoreGroups.swift:1597-1600 (handleGroupOp)` |
| GroupBootstrap | `bootstrap_version = 2` and tag `.v2` | decode returns nil, dropped | `pizzini/pizzini/GroupBootstrap.swift:219-220 (decode)` |
| GroupOp / GroupBootstrap v3 | `op_version = 3` / `bootstrap_version = 3`, same tags, post-quantum block behind the classical signature (13.10) | a v2 decoder returns nil, dropped; a group refuses an object of the other version than its own | `client-core/src/group/op.rs`, `pizzini/pizzini/GroupOp.swift` |
| Post-quantum device list object | inner kind `0x18`, `u8 version = 1` (11.12) | wrong version, length or order: refused, nothing changes; an older app is never sent one | `crypto-core/src/pq_list.rs` |
| Delivery token | length (52 bytes = v2) | other lengths rejected; no version field | `relay/src/main.rs:2686-2691 (check_delivery_token)` |
| Hashcash | tag `pizzini.hashcash.bundle.v1` | different tag gives a different challenge, proof fails | `relay/src/main.rs:597 (HASHCASH_CHALLENGE_TAG)` |
| Safety number | tag `pizzini.safety-number.v1` | a different tag yields different digits | `crypto-core/src/lib.rs:1357 (SAFETY_NUMBER_DOMAIN_TAG)` |
| Member-set root | tag `pizzini.group.member-set.v1` | different tag yields a different root, ops rejected | `pizzini/pizzini/Group.swift:347 (memberSetRoot)` |

The code contains no capability negotiation. The push kind byte of REGISTER_PUSH and DEREGISTER_PUSH (7.10a) is the one extension that uses no version bump: an old relay drops the frame as having trailing bytes. Version bumps are designed as hard breaks: each wire-format change bumps both a version byte and a signature context tag in lockstep so that old and new messages cannot be confused (`pizzini/pizzini/GroupOp.swift:36-41 (GroupOp)`, `relay/src/main.rs:333-346 (HELLO_SIGNING_TAG)`).

## 17. Size limits and constants

| Constant | Value | Source |
|---|---|---|
| Relay port | 7777 | `relay/src/main.rs:245 (PORT)` |
| Relay frame length limit | 1,048,576 bytes | `relay/src/main.rs:463 (MAX_FRAME_BYTES)` |
| Peer id length (wire) | 33 bytes; relay accepts up to 64 in routed fields | `relay/src/main.rs:522 (MAX_PEER_ID_BYTES)` |
| HELLO clock skew | 60 s | `relay/src/main.rs:360 (HELLO_MAX_CLOCK_SKEW_SECS)` |
| HELLO nonce / signature | 16 / 64 bytes | `relay/src/main.rs:364 (HELLO_NONCE_LEN)`, `relay/src/main.rs:371 (HELLO_SIG_LEN)` |
| HELLO timeout / idle timeout | 30 s / 30 min | `relay/src/main.rs:278 (HELLO_READ_TIMEOUT)`, `relay/src/main.rs:293 (FRAME_READ_TIMEOUT)` |
| Per-connection frame rate | burst 256, 64 per second | `relay/src/main.rs:319-320 (FRAME_RATE_BURST)` |
| Max concurrent connections | 4096 | `relay/src/main.rs:271 (DEFAULT_MAX_CONNECTIONS)` |
| COVER body | 256 bytes, client interval 30 s | `relay/src/main.rs:458 (COVER_PAYLOAD_LEN)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:366 (coverInterval)` |
| Message action text (reply, edit) | 1 to 32768 bytes UTF-8 | `pizzini/pizzini/MessageActions.swift` |
| Reaction emoji | one grapheme cluster, at most 32 bytes | `pizzini/pizzini/MessageActions.swift` |
| Edit and delete window | 48 hours | `pizzini/pizzini/MessageActions.swift` |
| Reactions per message | 256 | `pizzini/pizzini/MessageActions.swift` |
| Voice note | at most 5 minutes, `audio/opus`, `voice-note.caf` | `pizzini/pizzini/VoiceNotes/VoiceNoteMachine.swift` |
| SEND dedupe window / entries | 5 min / 10,000 | `relay/src/main.rs:791 (SEND_DEDUPE_WINDOW)`, `relay/src/main.rs:800 (SEND_DEDUPE_MAX_ENTRIES)` |
| Queue per peer / peers / frames / bytes | 100 / 1024 / 16,384 / 64 MiB | `relay/src/main.rs:478 (MAX_PENDING_PER_PEER)`, `relay/src/main.rs:494-496 (MAX_PENDING_DISTINCT_PEERS)` |
| Queue TTL clamp | 60 s to 7 days | `relay/src/main.rs:2576-2580 (clamp_ttl)` |
| UnifiedPush endpoint length | 12 to 512 bytes (7.10a), same 30 day age limit | `relay/src/unified_push.rs` |
| Push token length / age limit | 16 to 64 bytes / 30 days | `relay/src/main.rs:473-474 (MIN_PUSH_TOKEN_BYTES)`, `relay/src/push_token_store.rs:71 (MAX_TOKEN_AGE)` |
| Hashcash difficulty / FFI cap | 22 bits / 26 bits | `relay/src/main.rs:592 (HASHCASH_BITS)`, `crypto-core/src/lib.rs:1430 (HASHCASH_FFI_MAX_BITS)` |
| Bundle requests per hour | 12 per requester per `(to_id, to_device)` and 64 per recipient device (7.6 rule 3, 7.13.6) | `relay/src/main.rs` (`BUNDLE_REQ_PER_REQUESTER_PER_HOUR`, `BUNDLE_REQ_PER_RECIPIENT_PER_HOUR`) |
| Chain-seed rate | 4 per 60 s per (from, to); 256 distinct targets per connection | `relay/src/main.rs:812-813 (CHAIN_SEED_DELIVERY_RATE_CAP)`, `relay/src/main.rs:823 (CHAIN_SEED_DELIVERY_MAX_DISTINCT_TO_IDS)` |
| Token | 52 bytes: 16 id, 4 index, 32 value | `relay/src/main.rs:533-535 (TOKEN_V2_CHAIN_ID_LEN)` |
| Chain length: default / max registered | 16,384 / 1,048,576 | `pizzini/pizzini/HashChainToken.swift:48 (defaultLength)`, `relay/src/chain_validator_store.rs:68 (MAX_CHAIN_LENGTH)` |
| Max index jump per presentation | 64 | `relay/src/chain_validator_store.rs:80 (MAX_VALIDATE_STEPS)` |
| Chains per peer / total | 32 / 100,000 | `relay/src/chain_validator_store.rs:88 (MAX_CHAINS_PER_PEER)`, `relay/src/chain_validator_store.rs:93 (MAX_TOTAL_CHAINS)` |
| Chain idle expiry | 90 days | `relay/src/main.rs:602 (CHAIN_VALIDATOR_IDLE_TTL)` |
| Chain serve cooldown / refresh cooldown | 6 h / 30 min | `pizzini/pizzini/Models.swift:387 (chainServeCooldown)`, `pizzini/pizzini/Models.swift:400 (chainRefreshCooldown)` |
| PQ trailer of a bundle / certificate / ML-DSA-65 signature / public key | 8,695 / 5,371 / 3,309 / 1,952 bytes | `crypto-core/src/pq.rs` |
| Initiation proof record (without / with the certificate) | 3,313 / 8,688 bytes in the tail, so a first PreKey message is in the 4096 bucket at least, the 16384 bucket with the certificate | `crypto-core/src/pq.rs`, `crypto-core/src/store.rs` |
| Padding buckets | 256, 1024, 4096, 16,384, 65,536, 262,144 bytes | `crypto-core/src/store.rs:175 (PADDING_BUCKETS)` |
| Sender certificate validity / refresh margin | 30 days / 7 days | `crypto-core/src/store.rs:339 (SENDER_CERT_TTL_MS)`, `crypto-core/src/store.rs:346 (SENDER_CERT_REFRESH_MARGIN_MS)` |
| Message id | 16 bytes | `crypto-core/src/lib.rs:1187 (PIZZINI_MESSAGE_ID_LEN)` |
| Device id | 1 | `crypto-core/src/store.rs:310 (DEVICE_ID)` |
| Group max members | 50 | `pizzini/pizzini/Group.swift:243 (maxMembers)` |
| Group rotation | 256 messages or 7 days | `pizzini/pizzini/Group.swift:249-256 (rotationTimeThreshold)` |
| Pending group ops | 1024 total, 64 per operator | `pizzini/pizzini/Group.swift:280 (pendingOpsCap)`, `pizzini/pizzini/Group.swift:290 (pendingOpsPerOperatorCap)` |
| Attachment chunk / count / total | 65,536 bytes / 1024 / 64 MiB | `pizzini/pizzini/Attachments/FileChunkEnvelope.swift:44-64 (maxChunkPlaintextBytes)` |
| Attachment partial lifetime | 24 h | `pizzini/pizzini/Attachments/AttachmentReassembler.swift:78 (partialTTL)` |
| Outbox retries | 10, min gap 30 s growing 60 s per retry | `pizzini/pizzini/Outbox.swift:227-267 (shouldRetry)` |
| Per-contact TTL options | 1 h, 1 day (default), 3 days, 7 days | `pizzini/pizzini/Models.swift:350-374 (defaultTTLSeconds)` |
| Decoy bundle size / per-peer cooldown | the length of a real answer to that requester (1867 or 1933 bytes) / 6 h | `crypto-core/src/store.rs` `BUNDLE_LEN`, `pizzini/pizzini/ChatStore.swift` `makeDecoyBundle` |
| libsignal limits | 25,000 forward jumps, 2000 cached message keys, 5 receiver chains, 3 archived sessions, 5 sender-key states, 30 day unacknowledged pre-key session | `libsignal@v0.108.8:rust/protocol/src/consts.rs:8-25 (MAX_FORWARD_JUMPS)` |

## 18. Existing tests that can serve as vectors, and missing vectors

No file in the repository contains literal known-answer vectors (a fixed input together with a recorded expected output) for the cryptographic constructions below, with one exception: the signed transparency-log entries (18.1). This document therefore contains no invented vectors. The tests listed are the nearest existing material.

### 18.1 Existing material

Deterministic fixtures with literal bytes:

- `relay/src/main.rs:4177-4194 (status_response_encoding_is_stable)` `status_response_encoding_is_stable`: STATUS_RESPONSE byte layout for fixed inputs (version string, sha string, hash `0x42` repeated), checked field by field.
- `transparency-log.ndjson` with `operator-key.pub.pem`: four real signed entries. The signature input rule of 15.2 was checked against the first line with `openssl pkeyutl -verify -pubin -rawin` while writing this document and verified. Entries 2 to 4 were not individually checked.
- `swift/Tests/PizziniCryptoCoreTests/Socks5Tests.swift:14-155 (greetingExactBytes)`: fixed SOCKS5 greeting and reply byte strings.
- `pizzini/pizziniTests/ContactCardValidateTests.swift:27-89 (ContactCardValidateTests)` and `pizzini/pizziniTests/ContactCardTypeByteTests.swift`: accepted and rejected card strings.
- **Recorded vectors, since 2026-12-02:** `client-core/tests/vectors/relay_wire.json` (139 vectors: every relay frame in versions 3 and 4, the HELLO signing payload, the onion rules, the relay scoped namespace, the hashcash challenge, the fanout verdict) and `client-core/tests/vectors/client_core.json` (about 740 vectors: hash chains and the 52 and 88 byte codecs, relay scoped chain ids, the contact card parser, every inner envelope kind with its rejection rules, message action layouts, the group tagged plaintext, the emoji check, session refresh limits, the outbox rules and rollups, the action ledger). Both are written by Swift (`pizzini/pizziniTests/RelayWireGoldenVectorTests.swift`, `pizzini/pizziniTests/ClientCoreGoldenVectorTests.swift`, re-recorded with `TEST_RUNNER_PIZZINI_RECORD_VECTORS=1`) and replayed byte for byte by `client-core/tests/golden.rs` and `client-core/tests/client_vectors.rs`.

Tests that fix inputs and compare two code paths, so they pin layout and arithmetic but record no expected digest:

- Hashcash challenge: `relay/src/main.rs:4897-4916 (f301_challenge_bytes_match_ios_encoder)` builds the challenge for peer id `0x05` repeated 33 times and hour `0x1234567890abcdef` in two ways and compares; `relay/src/main.rs:4919-4933 (f301_tag_bitflip_changes_digest)` shows the tag matters; `relay/src/main.rs:4400-4429 (hashcash_accepts_within_clock_skew_window)` accepts a proof within the clock window; `crypto-core/src/hashcash.rs:75-101 (round_trips_at_easy_difficulty)` and `crypto-core/src/lib.rs:4581 (poc_f702_hashcash_bits_capped_at_max)` cover prover and FFI cap.
- Hash chain: `relay/src/chain_validator_store.rs:1126-1134 (chain_primitive_is_blake3)` (`chain_primitive_is_blake3`, seed `0x42` repeated 32 times, length 2, root equals BLAKE3 applied twice); `relay/src/chain_validator_store.rs:723-752 (round_trip_register_and_validate)` (register and validate with chain id `0xBB` x16 and peer `0xAA` x33), `:890-952 (validate_tolerates_gap_in_index_sequence)` (gap tolerance and the 64 step cap); `relay/src/main.rs:4456-4493 (parse_v2_token_round_trip)` (52 byte token codec, index 0 rejected); `relay/src/main.rs:4495-4581 (v2_check_delivery_token_accepts_then_rejects_replay)` (accept then replay reject); `relay/src/main.rs:4584-4693 (v2_relay_scoped_chain_id_blocks_sibling_token_preemption)` (relay-scoped chain ids); `pizzini/pizziniTests/HashChainTokenTests.swift:14-330 (mintShape)` (chain construction, validator, wire codec, 88 byte chain codec); `pizzini/pizziniTests/HashChainTokenTests.swift:338 (relayScopedChainIDsDoNotCross)` (relay-scoped ids).
- HELLO: `relay/src/main.rs:4271-4389 (build_v3_hello_body)` (field-level rejects), `relay/src/main.rs:4696-4888 (fresh_identity)` (signed HELLO accepted, replay, skew, squatting, wrong key, bad prefix).
- Relay parsers and limits: `relay/src/main.rs:4072-4164 (build_send_v2)` (SEND and routed-frame parsing, peer id bound, no panic on arbitrary input), `relay/src/main.rs:5148-5169 (chain_seed_delivery_body_parses_via_parse_routed)` (CHAIN_SEED_DELIVERY body parses like BUNDLE_RESPONSE), dedupe `relay/src/main.rs:5242-5367 (send_dedupe_returns_true_on_second_observation)`, frame rate `relay/src/main.rs:5506-5597 (pzm6_frame_rate_allows_full_burst_with_no_delay)`, queue and TTL clamp `relay/src/main.rs:4242-4252 (clamps_ttl_to_seven_days)`, offline queue `relay/src/pending_store.rs:718-1120 (drain_removes_peer_queue_from_store)`.
- Padding: `crypto-core/src/store.rs:6600-6659 (pad_plaintext_fills_smallest_bucket)` (bucket selection and rejection), `crypto-core/src/store.rs:6659-6726 (seal_send_hides_message_length)` (sealed length hiding and padded round trip).
- Bundle: `crypto-core/src/store.rs:5340 (bundle_round_trips_through_wire_format)` (round trip through the wire format), `crypto-core/src/store.rs:5329 (bundle_identity_mismatch_rejected)` (identity mismatch), `crypto-core/src/store.rs:5286 (decode_bundle_never_panics_on_arbitrary_input)` (no panic on arbitrary input).
- Sessions and sealed sender: `crypto-core/tests/pqxdh.rs:18 (pqxdh_roundtrip_in_memory)` and `:149 (bidirectional_session_falls_back_to_whisper)`, `crypto-core/tests/sealed_sender.rs:35 (self_issued_sealed_sender_round_trips_five_messages)`, `:94 (sealed_sender_rejects_cert_signed_by_a_different_identity)`, `:190 (sealed_sender_state_survives_device_store_serialize_round_trip)`, `crypto-core/src/store.rs:5397-5537 (seal_round_trips)`, `crypto-core/tests/fix_review.rs:68-452 (f101_third_call_with_replayed_sealed_returns_duplicate)`, `crypto-core/tests/audit_probes.rs:38-216 (buffer_too_small_silently_advances_ratchet_via_ffi)`. Randomized; they check behavior, not bytes.
- Sender keys: `crypto-core/tests/group_cipher.rs:38-227 (three_member_group_round_trip)`, `swift/Tests/PizziniCryptoCoreTests/GroupCipherTests.swift:18-100 (threeMemberRoundTrip)`.
- Safety number: `crypto-core/src/lib.rs:4645-4759 (safety_number_is_60_ascii_digits)` (60 digits, order independence, per-pair difference, argument errors). No expected digit string is recorded.
- Groups: `pizzini/pizziniTests/GroupOpTests.swift:24-310 (createRoundTrip)` (round trips of every op kind, member-set root properties, signature and digest checks), `pizzini/pizziniTests/GroupBootstrapTests.swift`, `pizzini/pizziniTests/GroupApplyTests.swift`, `pizzini/pizziniTests/GroupSenderKeyBindingTests.swift`, `pizzini/pizziniTests/GroupReceiveTrustAnchorTests.swift`, `pizzini/pizziniTests/GroupInvitationTests.swift`.
- Attachments: `pizzini/pizziniTests/AttachmentTests.swift:274-330 (FileChunkEnvelopeTests)` (`FileChunkEnvelope` codec), `pizzini/pizziniTests/AttachmentDiskBudgetTests.swift`.
- Outbox and ACK: `pizzini/pizziniTests/OutboxAckScopingTests.swift`, `pizzini/pizziniTests/OutboxReconnectDedupeTests.swift`, `pizzini/pizziniTests/TtlExpiryBoundaryTests.swift`, `pizzini/pizziniTests/ChainRefreshCooldownTests.swift`.
- Transparency log: `pizzini/pizziniTests/TransparencyLogTests.swift:13-192 (parsesWellFormed)`, `pizzini/pizziniTests/TransparencyLogURLSchemeTests.swift`, `pizzini/pizziniTests/RelayAttestationPolicyTests.swift`.

### 18.2 Vectors still missing for interoperability

A second implementation cannot be validated byte for byte today. Needed, each as input bytes plus expected output bytes generated once by the reference implementation and committed:

1. HELLO: fixed identity key pair (or fixed private key), timestamp, nonce; the exact `signed` byte string and the frame bytes. XEd25519 is randomized, so the vector must contain a signature that verifies rather than a signature to reproduce; include the verification inputs.
2. Hashcash: a `(to_id, hour)` pair, the 32-byte challenge (recorded since 2026-12-02: `hashcash_challenge_*` in `relay_wire.json`), and a nonce with at least 22 leading zero bits plus its digest (still missing).
3. Hash chain: a seed and chain length, the root, tokens for chosen indices, the 52-byte wire token, the 88-byte seed-delivery payload, the relay-scoped chain id for a fixed host and port (namespace bytes and result). **Recorded since 2026-12-02** (`chain_root_*`, `chain_walk_*`, `chain_default_at_*`, `token_decode_*`, `seed_delivery_decode_*`, `scoped_id_*`, `validator_*` in `client_core.json`, and `namespace_*` in `relay_wire.json`).
4. Pre-key bundle: a complete bundle (about 1867 bytes by the layout of 5.1) with the private material needed to complete a PQXDH handshake, so another implementation can decode, process and then decrypt a first PreKey message.
5. A complete sealed envelope (version byte `0x11` with protobuf) with the recipient identity private key, showing the USMC fields (certificate, `message_id || is_prekey || ratchet bytes`), and the decrypted padded plaintext.
6. Padding: expected padded output for at least one plaintext in each bucket and a rejection case at 262,141 bytes.
7. Safety number: two identity public keys and the expected 60 digits.
8. `GroupOp` of each kind, the signed header bytes, the digest, a `GroupBootstrap`, and the member-set root for a small member set, including the empty set.
9. `FileChunkEnvelope` bytes for a one-chunk and a multi-chunk file.
10. Group sender-key: an SKDM, a `SenderKeyMessage` for it, and the `0x06` envelope body.
11. Relay frames: byte-exact examples of every frame type of section 7. **Recorded since 2026-12-02** (`relay_wire.json`).
12. Transparency log: a documented test key (not the operator key) with entries whose canonical JSON includes edge cases (large `binary_size`, characters needing escapes), to pin the canonicalization equivalence between `jq -cS` and a second implementation.
13. A full first-contact transcript (QR, BUNDLE_REQUEST, BUNDLE_RESPONSE, REGISTER_CHAIN, CHAIN_SEED_DELIVERY, first SEND, ACK) with deterministic randomness, which is impossible today because libsignal randomness is not injectable through the FFI (`crypto-core/src/store.rs:1030-1043 (fresh)`).

## 19. Unspecified in code

The code does not determine the following; a second implementation must decide or obtain a decision from the reference maintainers:

1. Any push mechanism other than APNs and UnifiedPush (7.10a, 10.1). The relay has no FCM path (kind 2 is reserved), and a client cannot discover whether a relay supports UnifiedPush other than by the commit named in the transparency log.
2. How the relay fleet list evolves, and how a client learns about a new relay without an app update; whether a client may refuse or accept relays outside the list when a card names none (4.1, 9.1).
3. Whether Android bindings of libsignal expose the USMC-level sealed-sender operations that Pizzini relies on (section 2).
4. Multi-device behavior for one identity (3.2 shows the relay supports one live connection per peer id and `DEVICE_ID` is fixed at 1). Device transfer (21.3) moves the identity and wipes the old install; linked devices are designed in `docs/DEVICES-AND-BACKUP.md` section 3 and are not implemented.
5. Identity change handling: what the client does when a known contact's identity key changes is libsignal in-memory-store behavior combined with a local "identity reset" banner; the wire has no identity-rotation message. A peer that loses its identity can only be re-added as a new contact (`pizzini/pizzini/ChatStore.swift:5849-5860 (relayClient)` handles a changed bundle verify key by dropping the token chain).
6. The maximum length of chat text accepted in the UI, and any receive-side maximum other than the padding bucket limit (11.2).
7. Behavior when two different relays disagree (for example one relay has the chain registered and another does not): no negotiation; frames rejected by one relay are silently dropped there (7.12, 20 item 13).
8. Retention of old pre-keys and Kyber pre-keys after use; pruning policy (3.3).
9. The in-protocol meaning of `timestamp_millis` in group operations: it is signed but unvalidated (13.2).
10. Time synchronization requirements beyond the explicit checks: HELLO 60 seconds, hashcash current or previous hour, sender-certificate validity of 30 days.
11. Whether the offline queue is also durable against relay disk loss: persistence is deferred and best effort (9.4).
12. Local database, Secure Enclave and passcode design; not protocol (3.5).
13. Any rate limit of REGISTER_CHAIN (the relay has none besides the chain caps) (7.9).
14. How the embedded Tor is configured (`swift/Sources/PizziniTor`, `swift/Sources/PizziniTorObjC`); this document specifies only the SOCKS5 contract (7.1).

## 20. Known gaps and inconsistencies

Items where code paths disagree, comments disagree with code, or interoperability would be fragile. Numbering is stable; other sections refer to it.

1. Stale documentation of the relay protocol and hashcash difficulty. The module comment at `relay/src/main.rs:16-94 (module doc)` describes "wire protocol v2", an 18-bit hashcash, a HELLO without a possession proof, and a SEND token described as an Ed25519 signature; its frame list omits frames 8 to 11 and 13, which are documented only at their constants (`relay/src/main.rs:380-452 (FRAME_TYPE_STATUS_REQUEST)`). The code speaks version 3 (`relay/src/main.rs:326 (PROTOCOL_VERSION)`), 22 bits (`relay/src/main.rs:592 (HASHCASH_BITS)`) and 52-byte hash-chain tokens (`relay/src/main.rs:2686 (check_delivery_token)`). The same 18-bit statement appears in `crypto-core/src/lib.rs:1423-1426 (HASHCASH_FFI_MAX_BITS)` and `crypto-core/include/pizzini_crypto_core.h:111-120 (HASHCASH_FFI_MAX_BITS)`, while the constant is 22 (`crypto-core/include/pizzini_crypto_core.h:198 (HASHCASH_DEFAULT_BITS)`). `crypto-core/src/hashcash.rs:14 (module doc)` says 18. The Swift comment estimating "about 16 s" at 22 bits (`swift/Sources/PizziniCryptoCore/PizziniCryptoCore.swift:2014-2015 (Hashcash)`) contradicts the "about 1 s" in `relay/src/main.rs:573-575 (HASHCASH_BITS)` and `crypto-core/src/hashcash.rs:18-19 (HASHCASH_DEFAULT_BITS)`; measured cost is not recorded in the repository. `docs/relay-architecture.md` is cited in code (`swift/Sources/PizziniCryptoCore/RelayClient.swift:1821 (ack)`) but does not exist in `docs/`.
2. Signature algorithm naming. Comments call the identity signatures "Ed25519" (`relay/src/main.rs:370 (HELLO_SIG_LEN)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:137-140 (protocolVersion)`, `pizzini/pizzini/ContactCard.swift:91 (validate)`), but identity keys are Curve25519 keys of libsignal type `0x05` and signatures are XEd25519 produced and verified by libsignal (`crypto-core/src/lib.rs:1915 (pizzini_store_identity_sign_v2)`, `relay/src/main.rs:3454-3459 (verify_hello_signed)`). A plain Ed25519 verifier will not verify them. Only the transparency-log Ed25519 signature is plain Ed25519; the same entries also carry an SLH-DSA-SHA2-128s signature (15.2), and the post-quantum signatures elsewhere are ML-DSA-65 (11.11).
3. `HashChainToken.mintChain` documents SHA-256 (`pizzini/pizzini/HashChainToken.swift:196-198 (mintChain)`) but computes BLAKE3 via `applyHash` (`pizzini/pizzini/HashChainToken.swift:208 (mintChain)`, `pizzini/pizzini/HashChainToken.swift:347-354 (applyHash)`). The relay uses BLAKE3. BLAKE3 is the only correct choice.
4. `SenderKeyMessage` comment error and version pin. `pizzini/pizzini/GroupEnvelope.swift:133-142 (distributionId)` says the message ends with an 8-byte MAC and was pinned at libsignal v0.93.2; at v0.108.8 the message ends with a 64-byte XEd25519 signature (`libsignal@v0.108.8:rust/protocol/src/protocol.rs:522 (SenderKeyMessage)`, `libsignal@v0.108.8:rust/protocol/src/protocol.rs:540-546 (new)`). The extraction of the distribution id by fixed offsets is correct only while the protobuf serializer emits field 1 first; any implementation producing `SenderKeyMessage` through libsignal does. A hand-written encoder could break the reference client's cross-group check, which fails closed (drops the message).
5. Legacy v1 delivery-token API remains. `pizzini_store_mint_delivery_token`, `pizzini_verify_delivery_token` and `DELIVERY_TOKEN_*` constants (84-byte signed tokens) are still exported (`crypto-core/include/pizzini_crypto_core.h:366-382 (DELIVERY_TOKEN_NONCE_LEN)`, `crypto-core/include/pizzini_crypto_core.h:1003-1015 (pizzini_store_mint_delivery_token)`, `crypto-core/include/pizzini_crypto_core.h:1107-1132 (pizzini_verify_delivery_token)`) but no Swift code calls them and the relay rejects every token that is not 52 bytes (`relay/src/main.rs:2686-2691 (check_delivery_token)`). The `deviceRekey` signature context is likewise defined and unused (`swift/Sources/PizziniCryptoCore/PizziniCryptoCore.swift:1253-1254 (SignatureContext)`).
6. `verify_key` is vestigial. HELLO and bundles carry a 33-byte delivery-token verify key that no relay path uses (3.4). Relay comments still describe v1 token verification against it (`relay/src/main.rs:1692-1698 (handle_connection)`).
7. Group forward-compatibility claim does not match behavior. `pizzini/pizzini/GroupOp.swift:77-82 (GroupOp)` says receivers on old versions "skip unknown ops with a needs-upgrade warning"; `GroupOp.decode` returns nil for an unknown version or kind and the handler only logs (`pizzini/pizzini/GroupOp.swift:235-268 (decode)`, `pizzini/pizzini/ChatStoreGroups.swift:1597-1600 (handleGroupOp)`). A client that does not understand an op will also fail the parent-digest chain for all later ops of that group, since it never advances `last_op_digest`.
8. Members that are not contacts. UI strings describe members the user has "not personally verified" and the group code distinguishes `isOneOnOneContact` (`pizzini/pizzini/ChatStoreGroups.swift:2416-2433 (applyPostMutationSideEffects)`), but pairwise receive rejects any sender not in the peers list (`crypto-core/src/store.rs:3577-3598 (seal_receive)`) and the sender code refuses to send to non-contacts (`pizzini/pizzini/ChatStoreGroups.swift:2623-2631 (broadcastGroupOp)`). Operationally a group requires every pair of members to be contacts; the admin check at creation covers only the admin's own contacts (`pizzini/pizzini/ChatStoreGroups.swift:83-89 (createGroup)`). Invitees that are contacts of the admin but not of each other cannot exchange messages. Unspecified in code: how the reference client surfaces this.
9. Group messages have no delivery acknowledgment: `handleGroupChat` receives the pairwise `message_id` but never emits ACK (`pizzini/pizzini/ChatStoreGroups.swift:2092-2272 (handleGroupChat)`). The sender's per-leg outbox entries therefore have no source of a "delivered" state; the TTL walk marks them failed at expiry (`pizzini/pizzini/ChatStore.swift:5493-5499 (runRetryWalk)`) and only read receipts mark them read (`pizzini/pizzini/ChatStore.swift:5436-5446 (handleReadReceiptPayload)`). How the interface presents this is Unspecified in code.
10. Attachment partial lifetime (24 hours, `pizzini/pizzini/Attachments/AttachmentReassembler.swift:75-78 (partialTTL)`) is described as matching the relay maximum TTL, but the relay maximum is 7 days (`relay/src/main.rs:501 (MAX_PENDING_TTL)`). A chunk delivered after 24 hours from the first chunk is discarded with its siblings.
11. Silent failure semantics (7.12, 8.3). The relay sends no error frames, so a sender cannot tell a rejected token, unknown chain, hashcash failure or rate limit from success. `RelayOutcome.nack` exists in Swift without a relay counterpart (`swift/Sources/PizziniCryptoCore/RelayClient.swift:1817-1841 (RelayOutcome)`). Relay attestation fails closed for bundled relays that never answer STATUS_REQUEST (`pizzini/pizzini/ChatStore.swift:1624-1646 (shouldUseRelayForOutbound)`), which is a client policy and must be copied if the fleet is to be treated identically.
12. A token index is consumed before the dedupe check. `check_delivery_token` advances the chain cursor (`relay/src/main.rs:2114-2126 (read_loop)`) and the dedupe test runs afterwards (`relay/src/main.rs:2153-2166 (read_loop)`). A retry of an already accepted SEND carries a fresh token, passes the token step, then is dropped as a duplicate: one index is spent per such retry. The reference client only retries entries that never left a socket (`pizzini/pizzini/Outbox.swift:227-231 (shouldRetry)`), so this is a leak rather than a loop; a second client with an aggressive retry policy would drain chains faster.
13. Chain registration is not repeated. REGISTER_CHAIN goes only to the relays ready at mint time (`pizzini/pizzini/ChatStore.swift:3412-3421 (sendChainSeedDelivery)`). A relay that was unreachable then, or that lost state, answers every later SEND from that peer with a silent drop ("unknown chain", `relay/src/main.rs:2699-2702 (check_delivery_token)`). Recovery relies on a new chain after exhaustion or rotation; nothing re-registers an existing chain. Chains also expire from the relay after 90 days without use (`relay/src/main.rs:602 (CHAIN_VALIDATOR_IDLE_TTL)`) while the client keeps its copy.
14. Hash-chain step has no domain separation or chain id binding, and the wire has no chain version (8.3). Both implementations carry an "AUDIT-DECISION-NEEDED" comment and the same bare `BLAKE3(value)` (`relay/src/chain_validator_store.rs:353-368 (validate_for)`, `pizzini/pizzini/HashChainToken.swift:323-340 (applyHash)`). Any change breaks every deployed chain unless a version field is introduced first.
15. The seed-delivery receiver accepts `root` and `length` as given (`pizzini/pizzini/HashChainToken.swift:115-120 (decodeChain)`): a delivery whose `root` does not equal `H^length(seed)`, or whose `length` exceeds the relay's 1,048,576 limit, installs a chain whose tokens the relay will reject. The reference sender never produces one.
16. Decoy size. A decoy has exactly the length of a real answer to that requester (5.4): 1867 bytes for a requester without the answering device's list, 1933 with the bundle proof. The BUNDLE_RESPONSE is not padded to a bucket, so the two lengths still differ from each other, but a decoy never differs from the real answer to the same requester.
17. Attestation is self-reported. The binary digest in STATUS_RESPONSE is computed by the relay process itself (`relay/src/main.rs:170-197 (capture)`), so a modified relay can report any digest. The transparency log (entries signed with Ed25519 and SLH-DSA, both required, 15.2) authenticates published digests, not running code, and it does not yet carry the relay channel key fingerprints (7.14.7). The default log URL is fetched over clearnet (`pizzini/pizzini/TransparencyLog.swift:283 (logURLString)`, `pizzini/pizzini/TransparencyLog.swift:523-533 (fetchAndCache)`), which is an IP exposure to the hosting provider independent of Tor.
18. Canonical JSON for the log signatures (Ed25519 and SLH-DSA sign the same bytes, 15.2) is produced by `jq -cS` at signing time and re-created by Apple's `JSONSerialization` with sorted keys and no slash escaping at verification (`pizzini/pizzini/TransparencyLog.swift:196-230 (decodeEntry)`). Equivalence for numbers, Unicode escapes and large integers is not tested beyond the current three-field entries. A second client must produce exactly `{"binary_sha256":...,"binary_size":...,"git_sha":...}` with no whitespace.
19. Padding interacts with attachments: every full chunk lands in the 262,144 byte bucket, roughly four times the chunk size on the wire (12.2). Group chunks carry both a sender-key signature and pairwise padding. No code adapts the bucket choice.
20. libsignal state not persisted: the Kyber pre-key `base_keys_seen` replay set lives only in the in-memory libsignal store and is not in the crypto-core snapshot (`crypto-core/src/store.rs:3993-4122 (serialize)`, `libsignal@v0.108.8:rust/protocol/src/storage/inmem.rs:247-265 (mark_kyber_pre_key_used)`), so the behavior of a replayed first PreKey message after a restart is Unspecified in code and untested here.
21. Single device and single route: a second connection with the same peer id evicts the first without notice (`relay/src/main.rs:1730-1738 (handle_connection)`). Two installs restored from the same identity would fight for the route.
22. Offline-queue durability is best effort: queue writes are batched every 5 seconds (`relay/src/main.rs:512 (STORE_FLUSH_INTERVAL)`), a drain removes the whole queue before delivery completes (`relay/src/main.rs:2657-2666 (drain_pending)`), and a connection that dies mid-drain loses the remaining frames. The sender-side retry rules (9.5) do not cover an entry that reached any relay.
23. Clock dependence is high and silent: HELLO within 60 seconds of the relay clock, hashcash hour equal to the relay's current or previous hour, sender certificate validated at the receiver's clock, group `timestamp_millis` unvalidated. A client with a wrong clock fails with a closed connection or dropped frames and no diagnostic.
24. Contact card host is accepted without validation and ignored (`pizzini/pizzini/ContactCard.swift:148-152 (validate)`, `pizzini/pizzini/ChatStore.swift:2188-2191 (addContact)`). A card from another implementation that includes a host will parse; the host will be ignored.
25. Stable routing identifier: every HELLO to every relay names the same long-term peer id (`relay/src/main.rs:3117-3145 (ParsedHello)`, `swift/Sources/PizziniCryptoCore/RelayClient.swift:1327-1335 (sendHello)`), so relays that collude, or that are run by one operator as the bundled fleet is, can link a peer's connections across relays and sessions. This is a design property, recorded because a second client cannot change it without breaking routing. The channel of 7.14 hides the peer id from anyone who records the Tor traffic, not from the relays; HELLO v5 adds only `F`, which is a function of the same account (7.14.5), and a per connection value (the channel binding) that no relay stores.
26. A group is on version 2 or 3 from its Create on and never changes (13.10). A group made before every member announced support for post-quantum device lists, for example right after pairing, before the first attestation arrived, stays on version 2 with the limit of 13.9; there is no upgrade, only a new group. An app that wants version 3 for a new group waits until `pq_group_capable` holds for every invitee, which the reference apps do not do (they fall back to version 2 silently).
27. A bundle carries no `Q_dev` proof (11.12, open limit 3), and a backup made before the own-list PQ pin still has the classical restore window (11.12, open limit 4).
28. The persistence of a group's version has no column: a marker byte behind the packed recipients in `my_skdm_recipients` (13.10). A proper column needs a migration in the schema history Swift and Rust share (`Schema.swift`, `storage-core/src/migrations`).

## 21. Snapshot, encrypted backup and device transfer

Design: `docs/DEVICES-AND-BACKUP.md` section 2. Code: `pizzini/pizzini/Backup/`. Nothing in this section touches the relay protocol; the only wire change is 11.8.

### 21.1 Snapshot stream

One byte stream (big endian), cut into chunks of exactly 65,536 bytes (the last chunk is shorter, never empty):

```
stream  = header table{18} files trailer
header  = "PZSNAP01" || u32 schema_version || u8 kind (1 transfer, 2 backup) || u64 created_at_ms || u16 table_count (18)
table   = 0x01 || u16 name_len || name || u16 column_count || (u16 len || column name)* || u32 row_count || row*
row     = per column: 0x00 NULL | 0x01 i64 | 0x02 u32 len, UTF-8 | 0x03 u32 len, bytes | 0x04 f64 bits
files   = 0x03 || u32 file_count || (0x02 || u16 path_len || path || u64 size || bytes)*
trailer = 0xFF || SHA-256("pizzini.snapshot.v1" || every byte before the 0xFF)
```

Tables, in this order (parents before children): `settings`, `device_store`, `contacts`, `blocked_identities`, `groups`, `group_members`, `group_device_chains`, `group_pending_ops`, `group_op_digests`, `messages`, `message_reactions`, `outbox`, `held_messages`, `device_lists`, `linked_devices`, `device_peers`, `action_tombstones`, `action_pending`. `device_store` holds the libsignal store blob (identity key pair, registration id, pre-keys, every session, sender keys, peers list; `crypto-core/src/store.rs`). Files are the attachment files that `messages.attachment_sandbox_path` points at, path form `incoming|outgoing/<dir>/<file>`.

**Not in the snapshot** (device-bound or local bookkeeping): the `meta` and `session_refresh_log` tables, the app passcode, the duress passcode, the Secure Enclave key wrap and database key material, the APNs token. **Rewritten while exporting and again while importing**, whatever the stream says: `settings.biometric_lock_enabled = 0` and `settings.onboarding_completed = 0` (the new install runs the lock step of onboarding itself), `settings.qr_block_effective` and `settings.qr_block_tested_os_version` = NULL (the screenshot self-test belongs to the old device and OS), and `contacts.outbound_token_chain`, `last_chain_served_at`, `last_bundle_served_at` = NULL, and the same three columns of `device_peers` (delivery-token chains are relay state; fresh ones are set up after the import, 21.4). The table `device_backlog` (envelopes waiting for a device) is not in the snapshot either; the Rust core (`client-core/src/backup`) and the Swift app agree on 18 tables, the earlier count of 13 was never what the code wrote. **Checked while importing:** `settings.relay_host` must be empty (the built-in relays) or a canonical v3 onion address, anything else becomes empty; `settings.auto_lock_timeout` must be a known value, else five minutes. Rows of `action_tombstones` and `action_pending` whose `expires_at` already passed are not imported.

**Import rules.** Verification and application are two passes. Pass 1 reads every chunk and checks the trailer hash, with nothing written. Pass 2 parses the stream and writes in ONE transaction (`BEGIN IMMEDIATE`) after emptying the tables; attachment files go to a staging directory and are moved into place just before `COMMIT`; any failure rolls back, removes moved files and the staging directory. The importer refuses: an install that already has contacts, groups, messages, outbox rows, blocked identities or ledger entries; a `schema_version` newer than the app's (older ones import with column defaults, and may lack tables added after they were written: a snapshot of the app's own schema version must carry every table); a phone with less free space than twice the stream plus 16 MiB; a text or blob value over 32 MiB; table names or order other than above; a column the local table does not have; attachment paths that are not the exact three-component form (no `.`, `..`, empty or backslash component); more than 100,000 files, one file over 512 MiB or a stream over 16 GiB. An invalid `attachment_sandbox_path` in a message row is replaced by NULL.

### 21.2 Backup file

```
header, 112 bytes
  [8] "PIZZBKUP"   u16 version = 1   u16 flags = 0
  u32 argon2id memory KiB   u32 iterations   u32 parallelism
  [32] set_salt   [32] file_salt
  u32 chunk_size = 65536   u32 chunk_count   u64 total_plaintext_length   u64 created_at_ms
records, chunk_count times
  u32 ciphertext_length (= plaintext length + 16)   ChaCha20-Poly1305 ciphertext || 16-byte tag
```

Keys: `set_key = Argon2id(recovery_key[16], salt = set_salt, m, t, p)` (32 bytes). New backups use m = 131,072 KiB (128 MiB), t = 4, p = 1; the database key uses 64 MiB, 3, 1. A reader refuses m below 65,536 KiB, t below 3, p below 1 and m above 262,144 KiB, t above 10, p above 4, before running the KDF. `file_key = HKDF-SHA-256(ikm = set_key, salt = file_salt, info = "pizzini.backup.v1.file-key", 32)`. `set_salt` is fixed for all backups made under one recovery key; `file_salt` is random per file, so no nonce repeats under one key.

Chunk `i` (0-based): nonce = `00 00 00 00 || u64_be(i)`; associated data = the 112 header bytes `|| u32_be(i) || u32_be(chunk_count)`. Because the header (which carries the count and the total length) and the position are authenticated in every chunk, a removed tail, reordered or swapped chunks, chunks spliced from another file and any header change fail authentication. Every chunk except the last is exactly 65,536 plaintext bytes; the lengths must add up to `total_plaintext_length`; nothing may follow the last record. Chunk 0 failing reads as "wrong key or damaged"; later chunks as damaged.

The plaintext of all chunks is the snapshot stream of 21.1 with kind 2.

**Recovery key.** 128 random bits, shown once. Encoding: the 16 key bytes plus a 4-byte check value (first 4 bytes of SHA-256("pizzini.recovery-key.v1" || key)) = 20 bytes = 160 bits, written as 32 characters of Crockford base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`, no I, L, O, U) in 8 groups of 4. Input is case-insensitive, ignores spaces and hyphens, reads `O` as `0` and `I`, `L` as `1`. The app asks the user to retype 3 random groups before it enables backups, never stores the recovery key and keeps only `set_key`, `set_salt` and the parameters in the Keychain (`ThisDeviceOnly`). Making a new recovery key starts a new backup set; older files stay readable only with the old key.

### 21.3 Device transfer channel

Transport: TCP over Bonjour (`_pizzini-xfer._tcp`), `includePeerToPeer`, cellular prohibited, the path must run over Wi-Fi or wired Ethernet and must not include a tunnel (a VPN's interface), and a peer that resolved must have a loopback, link-local or private address. The new phone listens only while the transfer screen is open and stops after the first completed handshake. A failed handshake drops only that connection and the listener keeps listening; after 10 failed attempts it stops and the user is told someone may be interfering.

QR on the new phone: `pizzini-transfer:1:` + base64url(`u8 version = 1 || [32] X25519 public key || [32] code || service name (UTF-8, 8 to 32 bytes of [A-Za-z0-9-])`). Key pair, code and service name (`pz-` + 16 hex digits) are fresh for every transfer.

Handshake: `Noise_NKpsk0_25519_ChaChaPoly_SHA256`. The new phone is the responder with the QR's static key (`<- s`), the 32-byte code is the psk (`psk0`). Prologue = `"pizzini.transfer.v1" 00 service_name 00 SHA-256(code)`. Messages (each sent as `u16_be length || bytes`, length 48 to 256): `-> psk, e, es` with payload `[01]`, `<- e, ee` with payload `[01]`; then `Split()`. The initiator sends with the first cipher state, the responder with the second. The handshake hash feeds a six-digit check number: `HKDF-SHA-256(ikm = h, salt = empty, info = "pizzini.transfer.check-number", 4)` read as a big-endian u32, modulo 1,000,000, zero padded. Both phones display it, each with the instruction that the other phone must show the same number right now; the user confirms on both before any data is sent (the old phone reads its database only after its own confirmation and the new phone sends READY only after its own). The old phone warns before scanning that only the code on one's own new phone, in front of one, may be scanned. A failed handshake closes the connection.

Transport frames: `u32_be length || ChaCha20-Poly1305(type || body)`, nonce = `00 00 00 00 || u64_le(counter)` per direction (Noise convention), no associated data, length at most 131,072. A replayed, dropped, duplicated or reordered frame fails authentication.

| Type | Name | Body | Direction |
|---|---|---|---|
| `0x10` | READY | empty (the new phone's user confirmed the check number) | new to old |
| `0x01` | BEGIN | `u32 chunk_count \|\| u64 total_length \|\| u8 kind` | old to new |
| `0x02` | CHUNK | `u32 index \|\| chunk bytes` (index strictly sequential from 0) | old to new |
| `0x03` | END | `[32]` stream hash (the trailer value) | old to new |
| `0x11` | CONFIRMED | `[32]` the same hash, sent after the import committed | new to old |
| `0x12` | REJECTED | `u8 reason` (1 invalid stream, 2 hash, 3 import failed, 4 not empty, 5 newer app, 6 not enough space) | new to old |
| `0x1F` | ABORT | empty | either |

The new phone checks BEGIN (`chunk_count = ceil(total_length / 65536)`) and that it has room for the stream, then the position and size of every chunk, the total length, the END hash against the verified stream (pass 1 of 21.1), imports (pass 2), and only then sends CONFIRMED. Received chunks are spooled to a temporary file sealed under an ephemeral in-memory key.

**Offline rules (one identity, one phone at a time).**

1. The old phone goes fully offline before the snapshot is read: after both users confirmed the number, the relays are torn down, every reconnect path (foreground, background refresh, network change, settings) is blocked, and the session is parked so nothing can encrypt. No message is handled, acknowledged or sent after the snapshot, so the ratchet state on the new phone is the last one; messages that arrive meanwhile wait at the relays for the new phone. If the transfer fails before END was sent, or the new phone answers REJECTED or ABORT, the old phone comes back online.
2. The new phone stays off the relays, with the fresh install's throw-away identity too, from the start of the flow. It connects with the imported identity only after CONFIRMED was sent.
3. After the old phone received CONFIRMED with its own hash it counts down 10 seconds, with an "Erase now" and a "Stop" button, and then performs the duress wipe (`ChatStore.duressWipe`, the same cryptographic erasure as the duress passcode). "Stop" (the user does not recognise the other device) keeps the phone offline and offers to erase it or to make a new identity; the data was already handed over.
4. **Outcome unknown.** Everything after the last byte before END is a state in which the old phone cannot know whether the new phone committed (a connection reset by anyone on the LAN looks like this). Right before END the old phone persists "transfer in doubt" (a defaults flag that survives a relaunch); any failure after that which is not an explicit REJECTED or ABORT keeps it OFFLINE. It does not offer "try again". It tells the user that the transfer may have completed and offers: erase this phone; "the transfer did not work" (after the user looked at the new phone: this phone goes back online); and "ask the new phone again". The new phone, if it committed but could not send CONFIRMED, persists the same flag with the role "new", stays offline, says that its copy of the Pizzini is now live and that the old phone must be erased, and offers "I erased the old phone" (it goes online) and "erase this copy and start over". After a relaunch both phones show these screens before anything else.
5. **Late confirmation.** For 10 minutes the new phone in that state listens again on the same Bonjour service with the same key and code (same failed-attempt cap). The old phone connects again (a new handshake with the same QR material) and sends CONFIRMED carrying the hash of the snapshot it sent as the question "did you commit this?". The new phone answers CONFIRMED with the same hash only if it equals the hash it committed, and closes without an answer otherwise. A matching answer releases the old phone to wipe (step 3) and the new phone to go online. The old phone retries every 20 seconds for 10 minutes and on request; after a relaunch it can too: the QR material and the snapshot hash are kept only in the Keychain (`ThisDeviceOnly`), expire after 10 minutes and are erased when the outcome is settled and by the wipe. Once they expired only the manual choices remain, and the screen says so.

The old phone wipes only after a CONFIRMED whose hash equals its own; every other outcome leaves its data intact. If both phones ever held the identity, the user was told which one to erase and neither is online until they decide.

### 21.4 After an import

The new install connects to the relays with the imported identity (HELLO as before, section 7.4) and registers its own APNs token, after the old phone was told to erase itself (21.3). The follow-up work is recorded in the standard defaults until it was done for the last contact, and is carried out one contact every 2 seconds, so a restore with many contacts does not start many hashcash computations and bundle requests at once. Because delivery-token chain cursors are not in the snapshot: after a transfer it mints, registers and ships a fresh chain to every contact (8.5), and gets chains from contacts only with their next bundle answer (8.5, 6 hour cooldown), so after a restore sending to a contact waits for that answer; after a restore every session is first dropped (11.8, "Restored state is never used") and a session refresh (11.8) is started towards every contact, because the backup's sessions are older than the peers'. A backup is a copy of one moment: messages deleted for everyone and chats removed after it come back (the expired ledger entries of 21.1 do not). The decrypt-failure trigger of 11.8 repairs any contact the proactive refresh missed.

**Own group sender key chains after an import (decided 2026-12-03).** The own chain of every group (`my_current_distribution_id`, the chain state in the libsignal blob) is forgotten, and a new one made and distributed when this device first sends, after a **restored backup** and after a **provisioning snapshot** (21.5); it is **kept after a device transfer**. Reason: a sender key chain is a ratchet that must never be used by two devices, because two plaintexts under one chain key reuse a keystream. A backup is older than the members' copies of the chain, so reusing it repeats keys they consumed. A provisioning snapshot carries the main device's chain, which the main device keeps using. A transfer is different: the old phone goes offline before the snapshot is read, handles and sends nothing after it (21.3 rule 1), comes back online only if the transfer failed before END (then the new phone never went live), stays offline when the outcome is unknown, and erases itself after CONFIRMED. The snapshot is therefore the last state of that chain anybody used, and the members' copies are in step with it. The same argument already kept the pairwise sessions across a transfer (21.3), and invalidating the chains would only force a rotation and an SKDM to every device of every member without closing any hole. The rule is `PostImportRules.plan(for:)` in Swift and `devices::restore::after_import` in Rust, replayed by the `post_import` vectors of `client_devices.json` (before this decision the Rust core invalidated on a transfer as well, Swift did not).

### 21.5 Linking a device: the provisioning snapshot

The new device shows the same QR code as a transfer (21.3: Noise NKpsk0, six digit check number, local network only) and the main device scans it after Face ID or the passcode. The stream is a snapshot of kind `3` (`linkedDevice`) in the format of 21.1, announced in BEGIN as `kind = 3`; a receiver that expects kind 3 refuses any other kind and the other way round. Differences from a transfer snapshot:

- `device_store` holds a NEW libsignal store for the new device (the account identity key pair, the assigned device id, the device lists), not the main device's: no session, pre-key or sender key of the main device is copied, and NO list key. It holds no device key either: the new device made its own before the link and shows its public half in the QR code (version 2 of the transfer QR code: `2 || key || code || device_pub(33) || service name`); the main device lists exactly that key for it, and after the import the new device puts its private half into the store it received.
- `contacts` are written with `session_established = 0`.
- `device_lists` holds the lists of all contacts and our own NEW list (11.9, version 2), already signed under the identity and list keys and naming the new device with its key; the main device publishes exactly these bytes after CONFIRMED, if no other list was published in between.
- `linked_devices` lists all our devices with their names and marks the new one as local.
- `outbox`, `held_messages`, `device_peers` are empty. `messages` and `message_reactions` are empty unless the user chose to copy the text of the last 30 days; attachments never travel.

Order of events: handshake, both users confirm the check number, READY, snapshot (the main device builds it only now), CONFIRMED by the new device after it verified and committed. Only after CONFIRMED the main device stores and distributes the new list (11.9). If anything fails before CONFIRMED, nothing is published and a new device that already imported erases itself (it never went online). **Half-linked devices.** CONFIRMED can be lost after the new device committed and the main device never published. The new device therefore records the time of the import and erases itself 15 minutes later unless, in that time, it received an envelope from device 1 (proven by device 1's listed key) while its own device key is named in its own list; the check runs every 30 seconds and at launch. The main device, after publishing, repeats the list to the new device and the channel set-up every minute until the new device has answered; after 20 minutes without an answer it publishes a list without the device (by then the device has erased itself), and the id stays used. The new device then connects with HELLO version 4 and its device id, and for every contact asks for a bundle and builds its own sessions (retried every 90 seconds, up to five times, because the contact's app may not have the new list yet). It forgets the main device's group chains (a new chain is created and distributed when it first sends in a group). Unlinking publishes a list without the device; the removed device erases itself when it receives it. Unlinking is what ends the device's ability to act as the account for contacts that hold the new list: it can no longer pass the gate, sign a list or a bundle. It does not take the identity key or the data back from a device that never connects.


### 21.6 Rollback of the local state

Not a wire matter, but it decides whether a restored copy of the local database may be used, next to 21.4. An older copy of the database (a file level restore of the app container, a forensic image put back, a careless copy) would bring back ratchet state the peers have already moved past: message keys and SPQR state used again for new plaintext, delivery token indexes the relay has seen, a removed device, a block and a duress wipe undone. The app detects it at open and fails safe. Swift: `RollbackGuard.swift`, `ChatStore+Rollback.swift`. Rust and Android: `storage-core/src/rollback.rs`. Both use the same rows and the same decision table.

- **Generation in the database.** The `meta` row `rollback.gen` (ASCII decimal in the blob) is raised by TEMP triggers (they live on the connection, not in `sqlite_master`) on every insert, update and delete of every table except `messages` and `message_reactions`, inside the transaction of the change. Rows `rollback.%` of `meta` never raise it. So every commit that writes ratchet, token, contact, outbox, device, block, group, ledger or settings state raises it, whoever writes (the messenger, the host, an import), never without the data it belongs to, and an older file carries an older number. The two message tables are left out on purpose: they are the bulk of an import (a trigger per row costs about 25 microseconds, measured: 20,000 rows in one transaction took 394 ms against 24 ms in a debug build) and hold no ratchet or token state; every commit that matters writes one of the other tables as well. A commit that changed only message bodies or reactions therefore does not raise the generation by itself. A commit of one ratchet snapshot costs 0.01 ms more with the trigger.
- **The same number outside the database**, where a copy of the database does not go: on iOS and Mac a Keychain item (`app.pizzini` / `rollback.generation`, after first unlock, this device only, not synchronized, therefore in no backup and on no other device), on Android a file signed with an HMAC under a Keystore key of the current EPOCH (a new epoch key at every start and every time the app goes to the background, the earlier ones deleted, so a file of an earlier epoch cannot be verified whatever the directory looks like). It is written AFTER each commit that raised the generation, once per commit, never inside an open transaction.
- **Comparison at open.** Database generation `d`, outside value `s`. `d = s`: in sync. `d > s`: a crash between the commit and the write of the outside value (the order is commit first, so the outside value can only lag); the value catches up, no alarm. `d < s`, or the outside value is missing or cannot be verified while the database has a generation: **regression**. A database without a generation and without an identity is new or wiped and takes over the outside value silently; one with an identity and no generation, while the outside value is missing, is an install from before the guard and takes over silently.
- **Fail safe on a regression**, the steps of a restored backup (21.4): every libsignal session is dropped, every contact needs a new PreKey session, the delivery token chains and the own group chains are forgotten (`Store::invalidate_restored_sessions` in Rust, `ChatStore.invalidateRestoredSessions` in Swift) before anything connects; the restored primary waits for the newest own device list; a session refresh towards every contact is owed (the post import task `restore`). What is owed is recorded in the database (`rollback.task`, `rollback.notice`) until it was done, so a start that dies in between continues it; the database becomes the new baseline of the outside value. The user gets one calm notice. Nothing is sent with an old ratchet at any point: on iOS the recovery runs in `ChatStore.init` before the device gates and the relay connection; if the sessions cannot be dropped the app does not connect and shows the restore error.
- **A legitimate restore is not a rollback.** An import (backup, transfer, provisioning) writes through the same connection, so it only raises the generation and the outside value follows. A wipe or a reset removes the database and starts a new one that takes over the outside value.
- **Limits, stated.** A copy that takes the outside value along is not seen: on iOS an attacker who can restore Keychain items as well (not possible without a jailbreak), on Android a copy of the directory made and put back within one epoch (since the app was last started or sent to the background) or, with root, together with the Keystore database; Android has no public API to ask for a rollback resistant key (checked in the API 36 `android.jar`), so deleting an epoch key is durable against anything that only restores the app's own data. A crash between the commit and the write of the outside value, followed by a restore of exactly the commit before it, is not seen. A counter that cannot be written (Keychain error) does not stop the app; `counterFailing` / `rollbackCounterFailing` say so and the next commit tries again.
